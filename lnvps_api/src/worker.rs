use crate::chain::{ChainExplorer, OutPoint};
use crate::host::{FullVmInfo, VmHostClient, get_host_client};
use crate::notifications::{Notification, NotificationChannel, build_channels, send_email};
use crate::provisioner::{VmLocation, VmProvisioner};
use crate::settings::{ProvisionerConfig, Settings, SmtpConfig, TelegramConfig, WhatsAppConfig};
use crate::ssh_client::SshClient;
use crate::subscription::SubscriptionHandler;
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Days, NaiveDate, TimeDelta, Utc};
use hickory_resolver::TokioResolver;
use lnvps_api_common::{
    BlackholeWorkFeedback, ChannelWorkCommander, InMemoryKeyValueStore, JobFeedback, KeyValueStore,
    NetworkProvisioner, RedisConfig, RedisKeyValueStore, RedisWorkCommander, RedisWorkFeedback,
    SCANNED_KEY_FAMILIES, SnapshotAction, TrafficRecorder, UpgradeConfig, VmHistoryLogger,
    VmRunningState, VmRunningStates, VmStateCache, WorkCommander, WorkFeedback, WorkJob,
    WorkJobMessage, capture_is_complete, merge_ssh_host_keys, op_fatal, parse_ssh_host_keys,
    quota_period,
    retry::{OpError, Pipeline, RetryPolicy},
    upgrade_bandwidth,
};
use lnvps_db::{
    BulkMessageTarget, CpuArch, CpuFeature, CpuMfg, DiskInterface, DiskType, IntervalType, LNVpsDb,
    LineItemType, PaymentMethod, RouterTunnelTraffic, Subscription, SubscriptionLineItem,
    SubscriptionPayment, Vm, VmHistoryActionType, VmHost, VmHostDisk, VmHostKind, VmIpAssignment,
    VmOsImage,
};
use log::{debug, error, info, warn};
use nostr_sdk::Client;
use payments_rs::currency::{Currency, CurrencyAmount};
use serde::Deserialize;
use std::collections::HashMap;
use std::ops::{Add, Sub};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// Name of the host-info binary for x86_64 (expected in same directory as current executable)
pub const CLIENT_RECORD_RETENTION_DAYS: u32 = 395;

const HOST_INFO_BINARY_NAME_X86_64: &str = "lnvps-host-info";
/// Name of the host-info binary for arm64 (expected in same directory as current executable)
const HOST_INFO_BINARY_NAME_ARM64: &str = "lnvps-host-info-arm64";
/// Remote path where the binary will be uploaded and executed on hosts
const HOST_INFO_REMOTE_PATH: &str = "/tmp/lnvps-host-info";

/// Get the path to the host-info binary for x86_64 (in same directory as current executable)
fn get_host_info_path() -> Option<std::path::PathBuf> {
    let current_exe = std::env::current_exe().ok()?;
    let exe_dir = current_exe.parent()?;
    Some(exe_dir.join(HOST_INFO_BINARY_NAME_X86_64))
}

/// Get the path to the host-info binary for the specified architecture
fn get_host_info_path_for_arch(arch: CpuArch) -> Option<std::path::PathBuf> {
    let current_exe = std::env::current_exe().ok()?;
    let exe_dir = current_exe.parent()?;
    let binary_name = match arch {
        CpuArch::ARM64 => HOST_INFO_BINARY_NAME_ARM64,
        _ => HOST_INFO_BINARY_NAME_X86_64, // Default to x86_64
    };
    Some(exe_dir.join(binary_name))
}

/// Whether an unpaid payment should still block deletion of a never-paid
/// resource, or of the subscription that would bill it.
///
/// A payment blocks deletion while its invoice is unexpired, but also — for
/// on-chain payments — once a deposit has been detected in the mempool
/// (`external_id` holds the deposit outpoint `{txid}:{vout}`): confirmation
/// can land well after the 1h quote expiry, and purging in that window
/// would lose the customer's payment (issue #194).
pub(crate) fn payment_blocks_unpaid_deletion(
    p: &SubscriptionPayment,
    now: DateTime<Utc>,
    onchain_grace: TimeDelta,
) -> bool {
    !p.is_closed()
        && (p.expires > now
            || (matches!(
                p.payment_method,
                PaymentMethod::OnChain | PaymentMethod::FixedFloat | PaymentMethod::Scruple
            ) && (p.external_id.is_some() || p.expires + onchain_grace > now)))
}

pub(crate) async fn onchain_unpaid_purge_grace(db: &dyn LNVpsDb) -> TimeDelta {
    let hours = db
        .list_payment_method_configs()
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|c| c.get_provider_config())
        .filter_map(|c| c.as_onchain().map(|o| o.unpaid_purge_grace_hours))
        .max()
        .unwrap_or(24);
    TimeDelta::hours(hours as i64)
}

/// Why a detected deposit can no longer confirm.
#[derive(Debug, PartialEq, Eq)]
enum DepositDead {
    /// No longer known to the network: replaced and evicted everywhere.
    Evicted,
    /// The coins it spends were taken by this other, confirmed transaction.
    Replaced(String),
}

/// Whether a detected deposit transaction can still confirm.
///
/// Two ways to be sure it cannot. It is gone from the network, which is what a
/// replaced transaction looks like from outside; or one of the coins it spends
/// has since been spent by a *different* transaction that has confirmed. The
/// confirmation requirement matters: a conflicting spend sitting in the mempool
/// can itself be replaced, and clearing on that would race the customer's
/// wallet.
async fn deposit_dead(explorer: &dyn ChainExplorer, txid: &str) -> Result<Option<DepositDead>> {
    let Some(inputs) = explorer.tx_inputs(txid).await? else {
        return Ok(Some(DepositDead::Evicted));
    };
    for input in &inputs {
        let spend = explorer.outspend(input).await?;
        match spend.spent_by {
            Some(by) if by != txid && spend.confirmed => {
                return Ok(Some(DepositDead::Replaced(by)));
            }
            _ => {}
        }
    }
    Ok(None)
}

/// How long a never-paid subscription is kept before it is purged.
///
/// Generous on purpose. A lightning invoice has expired many times over by
/// then, but a bank transfer or a late on-chain send has not, and the cost of
/// waiting is a dead row while the cost of being early is deleting an order the
/// customer is still paying for.
const NEVER_PAID_SUBSCRIPTION_TTL: TimeDelta = TimeDelta::hours(24);

/// How long to wait before scanning a VM's host keys again while the capture is
/// still missing keys.
const HOST_KEY_SCAN_RETRY_SECS: u64 = 3600;

#[derive(Default)]
struct SweepBudget {
    starts: u32,
    syncs: u32,
}

fn autostart_attempt_key(vm_id: u64) -> String {
    format!("vm-reconcile-start:{vm_id}")
}

fn autostart_seen_running_key(vm_id: u64) -> String {
    format!("vm-seen-running:{vm_id}")
}

fn autostart_sync_key(vm_id: u64, desired: bool) -> String {
    format!("vm-autostart-sync:{vm_id}:{}", desired as u8)
}


const HOST_KEY_NEW_VM_WINDOW: TimeDelta = TimeDelta::minutes(30);

/// Key holding when a VM's host keys were last scanned.
fn host_key_attempt_key(vm_id: u64) -> String {
    format!("worker-host-keys-attempt-{vm_id}")
}

/// One SSH session to a node, shared by every host key scan aimed at it.
///
/// A fleet check walks every VM on a node in turn; connecting per VM would pay
/// a handshake per guest, and a node that is down would be dialled once per VM
/// it carries. A failed connect is remembered so the rest of that node's VMs
/// are skipped rather than retried.
#[derive(Default)]
enum HostSshSession {
    #[default]
    Idle,
    Connected(Box<SshClient>),
    Failed,
}

impl HostSshSession {
    async fn get_or_connect(&mut self, host: &VmHost) -> Option<&mut SshClient> {
        if let Self::Idle = self {
            let ssh_key = host.ssh_key.as_ref()?;
            let ssh_user = host.ssh_user.as_deref().unwrap_or("root");
            let mut ssh = SshClient::new();
            let ssh_host = lnvps_api_common::host::extract_host_from_url(&host.ip);
            if let Err(e) = ssh
                .connect_with_key((ssh_host.as_str(), 22), ssh_user, ssh_key.as_str())
                .await
            {
                warn!("[host-keys] connect to {} failed: {}", host.name, e);
                *self = Self::Failed;
                return None;
            }
            *self = Self::Connected(Box::new(ssh));
        }
        match self {
            Self::Connected(ssh) => Some(ssh),
            _ => None,
        }
    }
}

/// Host info output from lnvps-host-info utility
#[derive(Debug, Deserialize)]
struct HostInfoOutput {
    cpu_mfg: String,
    cpu_arch: String,
    cpu_features: Vec<String>,
    #[allow(dead_code)]
    cpu_model: Option<String>,
    #[allow(dead_code)]
    gpu_mfg: String,
    #[allow(dead_code)]
    gpu_model: Option<String>,
    #[allow(dead_code)]
    gpu_features: Vec<String>,
}

/// Primary background worker logic
/// Handles deleting expired VMs and sending notifications
#[derive(Clone)]
pub struct Worker {
    settings: WorkerSettings,
    db: Arc<dyn LNVpsDb>,
    subscription_handler: SubscriptionHandler,
    notification_channels: Vec<Arc<dyn NotificationChannel>>,
    vm_history_logger: VmHistoryLogger,
    traffic_recorder: TrafficRecorder,
    vm_state_cache: VmStateCache,
    work_commander: Arc<dyn WorkCommander>,
    feedback: Arc<dyn WorkFeedback>,
    kv: Arc<dyn KeyValueStore>,
    http_client: reqwest::Client,
    referral_payouts: crate::referral::ReferralPayoutHandler,
    refunds: crate::refund::VmRefundHandler,
    chain_explorer: Option<Arc<dyn crate::chain::ChainExplorer>>,
    ip_orders: Arc<lnvps_api_common::ip_provider::IpOrderService>,
    deposits: Arc<crate::payments::onchain::OnChainPaymentHandler>,
    notification_guard: Arc<NotificationGuard>,
}

#[derive(Clone)]
pub struct WorkerSettings {
    pub delete_after: u16,
    pub smtp: Option<SmtpConfig>,
    pub telegram: Option<TelegramConfig>,
    pub whatsapp: Option<WhatsAppConfig>,
    pub provisioner_config: ProvisionerConfig,
    pub redis: Option<RedisConfig>,
    pub nostr_hostname: Option<String>,
    /// Minimum accrued BTC referral commission (satoshis) before an automated
    /// Lightning payout is attempted. `None` disables automated Lightning
    /// referral payouts.
    pub referral_min_payout_sats: Option<u64>,
    /// Minimum accrued BTC referral commission (satoshis) before an automated
    /// on-chain payout is attempted. `None` disables automated on-chain
    /// referral payouts.
    pub referral_min_onchain_payout_sats: Option<u64>,
    /// Maximum next-block fee rate (sat/vByte) tolerated for on-chain referral
    /// payouts; batches are deferred above this.
    pub referral_max_onchain_fee_per_vbyte: u64,
    /// Minimum fiat-settled referral commission (satoshis at the quote) before
    /// an automated converted payout is attempted. `None` disables them.
    pub referral_min_fiat_payout_sats: Option<u64>,
    pub referral_commission_hold_days: u64,
    /// Source of the on-chain fee-rate estimate for the cap above.
    pub referral_fee_estimator: crate::settings::FeeEstimatorConfig,
    /// Source of chain lookups used to spot replaced deposits.
    pub chain_explorer: crate::settings::ChainExplorerConfig,
    /// LNVPS's control identity, for calling marketplace nodes. `None` in a
    /// deployment with no nostr key: such a worker patches its own hosts and
    /// leaves nodes' hardware as last reported.
    pub node_control: Option<lnvps_api_common::node_control::NodeControl>,
    pub sanctions: lnvps_api_common::sanctions::SanctionsConfig,
    pub notification_window_secs: u64,
    pub notification_max_per_user: u32,
}

struct NotificationGuard {
    window: TimeDelta,
    max_per_user: usize,
    sent: std::sync::Mutex<HashMap<u64, Vec<(DateTime<Utc>, Option<String>)>>>,
    dropped: std::sync::atomic::AtomicU64,
}

impl NotificationGuard {
    fn new(window_secs: u64, max_per_user: u32) -> Self {
        Self {
            window: TimeDelta::seconds(window_secs as i64),
            max_per_user: max_per_user as usize,
            sent: Default::default(),
            dropped: Default::default(),
        }
    }

    fn is_repeatable_reminder(title: Option<&str>) -> bool {
        title.is_some_and(|t| {
            t.ends_with("] Expired")
                || t.contains("] Expires in ")
                || t.ends_with("] Expiring Soon")
                || t.contains("] Deletion in ")
        })
    }

    fn admit(&self, user_id: u64, title: Option<&str>, now: DateTime<Utc>) -> bool {
        if !Self::is_repeatable_reminder(title) {
            return true;
        }
        let mut sent = self.sent.lock().unwrap_or_else(|e| e.into_inner());
        let entries = sent.entry(user_id).or_default();
        entries.retain(|(at, _)| now - *at < self.window);
        let duplicate = entries.iter().any(|(_, t)| t.as_deref() == title);
        if duplicate || entries.len() >= self.max_per_user {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        entries.push((now, title.map(str::to_string)));
        true
    }

    fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, std::sync::atomic::Ordering::Relaxed)
    }
}

impl From<&Settings> for WorkerSettings {
    fn from(val: &Settings) -> Self {
        WorkerSettings {
            delete_after: val.delete_after,
            smtp: val.smtp.clone(),
            telegram: val.telegram.clone(),
            whatsapp: val.whatsapp.clone(),
            provisioner_config: val.provisioner.clone(),
            redis: val.redis.clone(),
            nostr_hostname: val.nostr_address_host.clone(),
            referral_min_payout_sats: val.referral.as_ref().map(|r| r.min_payout_sats),
            referral_min_onchain_payout_sats: val
                .referral
                .as_ref()
                .and_then(|r| r.min_onchain_payout_sats),
            referral_max_onchain_fee_per_vbyte: val
                .referral
                .as_ref()
                .map(|r| r.max_onchain_fee_per_vbyte)
                .unwrap_or(50),
            referral_min_fiat_payout_sats: val
                .referral
                .as_ref()
                .and_then(|r| r.min_fiat_payout_sats),
            referral_commission_hold_days: val
                .referral
                .as_ref()
                .map(|r| r.commission_hold_days)
                .unwrap_or(30),
            referral_fee_estimator: val
                .referral
                .as_ref()
                .map(|r| r.fee_estimator.clone())
                .unwrap_or_default(),
            chain_explorer: val.chain_explorer.clone(),
            sanctions: val.sanctions.clone(),
            notification_window_secs: val.notification_window_secs,
            notification_max_per_user: val.notification_max_per_user,
            node_control: val.nostr.as_ref().and_then(|n| {
                match lnvps_api_common::node_control::NodeControl::new(&n.nsec) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        error!("The marketplace control key is unusable: {e}");
                        None
                    }
                }
            }),
        }
    }
}

/// Whether LNVPS polls this router to refresh its cached state.
///
/// Not every enabled router is one LNVPS connects to. An `lvd` route server
/// fetches its own configuration and is often behind a NAT nothing here can
/// traverse, so building a client for it is a fatal error *by design*. Polling
/// one anyway logged that error every minute, forever, about a machine that was
/// working perfectly -- and a log that cries wolf once a minute is the first
/// thing blamed when something real breaks.
///
/// There is nothing to refresh either: the tunnel, BGP session and route state
/// the sampler caches is all read *from* the router, and this kind is never
/// asked.
///
/// A predicate rather than an inline filter because the sampler swallows and
/// logs its errors, so a test driving the loop cannot tell a skipped router
/// from a failed one. This can be asserted directly.
pub fn is_pollable(router: &lnvps_db::Router) -> bool {
    router.enabled && !matches!(router.kind, lnvps_db::RouterKind::Lvd)
}

pub const NODE_QUIET_AFTER: chrono::Duration = chrono::Duration::minutes(10);
const NODE_QUIET_SWEEP: chrono::Duration = chrono::Duration::minutes(5);
pub const PROBE_FAILURES_TO_CORDON: u64 = 3;

impl Worker {
    const CHECK_VMS_SECONDS: u64 = 30;

    pub async fn new(
        db: Arc<dyn LNVpsDb>,
        work_commander: Arc<dyn WorkCommander>,
        subscription_handler: SubscriptionHandler,
        node: Arc<dyn payments_rs::lightning::LightningNode>,
        onchain: Option<Arc<dyn payments_rs::onchain::OnChainProvider>>,
        settings: impl Into<WorkerSettings>,
        vm_state_cache: VmStateCache,
        nostr: Option<Client>,
    ) -> Result<Self> {
        let vm_history_logger = VmHistoryLogger::new(db.clone());
        let traffic_recorder = TrafficRecorder::new(db.clone());
        let settings = settings.into();
        let fee_estimator =
            crate::fee_estimate::build_fee_estimator(&settings.referral_fee_estimator);
        let kv: Arc<dyn KeyValueStore> = if let Some(c) = &settings.redis {
            Arc::new(RedisKeyValueStore::new(&c.url).await?)
        } else {
            Arc::new(InMemoryKeyValueStore::new())
        };

        let referral_payouts = crate::referral::ReferralPayoutHandler::new(
            db.clone(),
            node.clone(),
            work_commander.clone(),
            settings.referral_min_payout_sats,
            onchain,
            settings.referral_min_onchain_payout_sats,
            settings.referral_max_onchain_fee_per_vbyte,
            fee_estimator,
            subscription_handler.pricing_engine().rates(),
            settings.referral_min_fiat_payout_sats,
            kv.clone(),
        )
        .with_commission_hold(chrono::Duration::days(
            settings.referral_commission_hold_days as i64,
        ));

        let refunds = crate::refund::VmRefundHandler::new(
            db.clone(),
            node,
            subscription_handler.pricing_engine(),
        )
        .with_gateway_directory(subscription_handler.gateways().clone());

        let feedback: Arc<dyn WorkFeedback> = if let Some(c) = &settings.redis {
            Arc::new(RedisWorkFeedback::new(&c.url).await?)
        } else {
            Arc::new(BlackholeWorkFeedback)
        };
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;

        let notification_channels = build_channels(&settings, nostr.as_ref(), &http_client);
        let chain_explorer = crate::chain::build_chain_explorer(&settings.chain_explorer);

        let ip_orders = Arc::new(lnvps_api_common::ip_provider::IpOrderService::new(
            db.clone(),
            work_commander.clone(),
        ));

        let deposits = Arc::new(
            crate::payments::onchain::OnChainPaymentHandler::for_settlement(
                db.clone(),
                subscription_handler.clone(),
            )
            .with_screening(crate::payments::onchain::DepositScreening::new(
                &settings.sanctions,
                &settings.chain_explorer,
                db.clone(),
                work_commander.clone(),
            )),
        );

        Ok(Self {
            notification_guard: Arc::new(NotificationGuard::new(
                settings.notification_window_secs,
                settings.notification_max_per_user,
            )),
            deposits,
            chain_explorer,
            ip_orders,
            db,
            subscription_handler,
            vm_state_cache,
            notification_channels,
            kv,
            feedback,
            vm_history_logger,
            traffic_recorder,
            settings,
            work_commander,
            http_client,
            referral_payouts,
            refunds,
        })
    }

    pub fn commander(&self) -> Arc<dyn WorkCommander> {
        self.work_commander.clone()
    }

    pub fn feedback(&self) -> Arc<dyn WorkFeedback> {
        self.feedback.clone()
    }

    pub async fn get_last_check_vms(&self) -> Result<DateTime<Utc>> {
        let Some(v) = self.kv.get("worker-last-check-vms").await? else {
            return Ok(DateTime::UNIX_EPOCH);
        };
        let timestamp = if v.len() == 8 {
            u64::from_le_bytes(v.as_slice().try_into()?)
        } else {
            0
        };
        let date = DateTime::from_timestamp(timestamp as _, 0).unwrap();
        Ok(date)
    }

    pub async fn set_last_check_vms(&self, last_check_vms: DateTime<Utc>) -> Result<()> {
        let t = last_check_vms.timestamp() as u64;
        self.kv
            .store("worker-last-check-vms", &t.to_le_bytes())
            .await?;
        Ok(())
    }

    pub async fn get_last_check_subscriptions(&self) -> Result<DateTime<Utc>> {
        let Some(v) = self.kv.get("worker-last-check-subscriptions").await? else {
            return Ok(DateTime::UNIX_EPOCH);
        };
        let timestamp = if v.len() == 8 {
            u64::from_le_bytes(v.as_slice().try_into()?)
        } else {
            0
        };
        Ok(DateTime::from_timestamp(timestamp as _, 0).unwrap())
    }

    pub async fn set_last_check_subscriptions(&self, ts: DateTime<Utc>) -> Result<()> {
        let t = ts.timestamp() as u64;
        self.kv
            .store("worker-last-check-subscriptions", &t.to_le_bytes())
            .await?;
        Ok(())
    }

    /// Handle subscription lifecycle state by dispatching to per-line-item handlers.
    /// 1. Expiring soon: attempt NWC auto-renewal; notify user; call on_expiring_soon per line item
    /// 2. Expired: call on_expired per line item
    /// 3. Grace period exceeded: notify user; call on_grace_period_exceeded per line item
    async fn handle_subscription_state(
        &self,
        sub: &Subscription,
        last_check: DateTime<Utc>,
    ) -> Result<()> {
        let Some(expires) = sub.expires else {
            return Ok(());
        };

        // How far ahead of expiry the "expiring soon" auto-renewal / warning
        // window opens. Capped at half the billing interval so a subscription
        // that was just renewed (new expiry = now + interval) is NOT immediately
        // "expiring soon" again. Without the cap, a short interval (e.g. 1-day
        // billing) with a fixed 1-day lead re-enters the window the moment it is
        // paid, and the next worker tick auto-renews it seconds later — a
        // double charge (VM 1828).
        let lead = expiry_lead_window(sub);
        let lead_descr = format_lead_window(lead);

        let line_items: Vec<_> = self
            .db
            .list_subscription_line_items(sub.id)
            .await?
            .into_iter()
            .filter(|li| li.is_active())
            .collect();
        let sub_notification_subject = self.sub_notification_subject(sub, &line_items).await;
        let sub_notification_descr = Self::sub_notification_message(sub, &line_items);

        // --- Expiring soon ---
        // Users are warned at each reminder milestone that fits inside the
        // billing interval (7 days, 3 days, 1 day out for a monthly VM), so
        // there is time to act before the VM stops. Only subscriptions that have
        // NOT yet expired can be "expiring soon"; `due_reminder` enforces that,
        // which matters when `last_check` is stale (e.g. a freshly-started worker
        // whose last check defaults to the unix epoch) and would otherwise starve
        // the expired/grace branches below.
        let now = Utc::now();
        if let Some(due) = due_reminder(sub, now, last_check) {
            // The final reminder is the one that also drives auto-renewal; the
            // earlier ones are notice only.
            let is_final_reminder = due <= lead;

            // Attempt auto-renewal using the user's account credit or default
            // saved payment method (NWC Lightning wallet or Revolut card),
            // dispatched by provider.
            let mut auto_renewed = false;

            if sub.auto_renewal_enabled {
                let has_method = self
                    .db
                    .list_user_payment_methods(sub.user_id, None)
                    .await
                    .map(|m| m.iter().any(|pm| pm.enabled))
                    .unwrap_or(false);
                // A credit balance the user opted into is also a renewable
                // method, so it counts even when no saved method exists.
                let has_credit = self
                    .subscription_handler
                    .credit_covers_renewal(sub.id)
                    .await
                    .unwrap_or(false);
                if (has_method || has_credit) && !is_final_reminder {
                    // It will renew itself before it expires; an "expiring soon"
                    // warning a week out would just be wrong.
                    return Ok(());
                }
                if has_method || has_credit {
                    info!("Attempting auto-renewal for subscription {}", sub.id);
                    match self.subscription_handler.auto_renew(sub.id).await {
                        Ok(payment) => {
                            info!("Successfully auto-renewed subscription {}", sub.id);
                            // An hourly subscription renews every hour; a notice
                            // each time would be 24 messages a day. It is only
                            // worth telling the customer when renewal fails.
                            if sub.interval_type == IntervalType::Hour {
                                return Ok(());
                            }
                            let paid_with = if payment.external_data.as_str()
                                == crate::subscription::CREDIT_FUNDED_MARKER
                            {
                                "your account credit"
                            } else {
                                "your saved payment method"
                            };
                            self.queue_notification(
                                sub.user_id,
                                format!("Your subscription is being automatically renewed using {}.\n{}", paid_with, sub_notification_descr),
                                Some(format!("[{}] Auto-Renewed", sub_notification_subject)),
                            ).await;
                            auto_renewed = true;
                        }
                        Err(e) => {
                            warn!("Auto-renewal error for subscription {}: {}", sub.id, e);
                            self.queue_notification(
                                sub.user_id,
                                format!(
                                    "Your subscription will expire soon.\nAutomatic renewal failed: '{}'\nPlease renew manually in the next {}.\n{}",
                                    e, lead_descr, sub_notification_descr
                                ),
                                Some(format!("[{}] Expiring Soon", sub_notification_subject)),
                            )
                            .await;
                            auto_renewed = true;
                        }
                    }
                }
            }

            // Send a plain expiry warning whenever auto-renewal was not attempted
            // (auto_renewal off, or no saved payment method).
            if !auto_renewed {
                let grace = self.grace_period(sub);
                self.queue_notification(
                    sub.user_id,
                    format!(
                        "Your subscription expires in {} ({}).\nPlease renew before then to avoid interruption.\n{}\n{}",
                        format_lead_window(due),
                        format_timestamp(expires),
                        deletion_warning(expires, grace),
                        sub_notification_descr
                    ),
                    Some(format!(
                        "[{}] Expires in {}",
                        sub_notification_subject,
                        format_lead_window(due)
                    )),
                )
                .await;
            }
        } else if expires.add(self.grace_period(sub)) < Utc::now() {
            // mark subscription as not-active
            let mut sub = sub.clone();
            sub.is_active = false;
            self.db.update_subscription(&sub).await?;

            self.queue_notification(
                sub.user_id,
                format!(
                    "Your subscription has been cancelled.\n{}",
                    sub_notification_descr
                ),
                Some(format!("[{}] Cancelled", sub_notification_subject)),
            )
            .await;
            for li in &line_items {
                match self.subscription_handler.make_line_item_handler(li).await {
                    Ok(h) => {
                        if let Err(e) = h.on_grace_period_exceeded(&sub, li).await {
                            warn!(
                                "on_grace_period_exceeded failed for line item {}: {}",
                                li.id, e
                            );
                        }
                    }
                    Err(e) => warn!("Failed to build handler for line item {}: {}", li.id, e),
                }
            }
        } else if expires < Utc::now() {
            // Subscription is expired but still within the grace window. Fire the
            // "expired" handling exactly once.
            //
            // For a real-time crossing this is the first check after `expires`
            // (`expires >= last_check`). For subscriptions that expired *before*
            // `last_check` — retroactive/admin expiry, clock changes, or worker
            // downtime — the simple `expires >= last_check` edge guard would never
            // fire, leaving the VM running until the grace period elapsed. We instead
            // detect whether the expiry was already handled (via VM history) so we act
            // once rather than re-stopping/re-notifying every CheckSubscriptions cycle.
            let already_handled = self
                .subscription_expiry_already_handled(sub, &line_items, last_check)
                .await;
            if self.all_vps_line_items_deleted(&line_items).await {
                return Ok(());
            }
            let grace = self.grace_period(sub);
            if !already_handled {
                self.queue_notification(
                    sub.user_id,
                    format!(
                        "Your subscription has expired.\n{}\n{}",
                        deletion_warning(expires, grace),
                        sub_notification_descr
                    ),
                    Some(format!("[{}] Expired", sub_notification_subject)),
                )
                .await;
                for li in &line_items {
                    match self.subscription_handler.make_line_item_handler(li).await {
                        Ok(h) => {
                            if let Err(e) = h.on_expired(sub, li).await {
                                warn!("on_expired failed for line item {}: {}", li.id, e);
                            }
                        }
                        Err(e) => warn!("Failed to build handler for line item {}: {}", li.id, e),
                    }
                }
            } else if let Some(days_expired) = post_expiry_reminder_due(expires, now, last_check) {
                // Daily countdown for the whole grace period, so a user who
                // missed the expiry notice still has a running clock in front of
                // them until the data is gone.
                let days_left = days_until_deletion(expires, grace, now);
                self.queue_notification(
                    sub.user_id,
                    format!(
                        "Your subscription expired {} ago and your services are suspended.\n{}\nRenew now to restore them.\n{}",
                        format_days(days_expired),
                        deletion_warning(expires, grace),
                        sub_notification_descr
                    ),
                    Some(format!(
                        "[{}] Deletion in {}",
                        sub_notification_subject,
                        format_days(days_left)
                    )),
                )
                .await;
            }
        }

        Ok(())
    }
}

/// Pre-expiry reminder offsets, longest first.
///
/// A single warning one day out was not enough notice: users on holiday or with
/// a slow payment method lost VMs they intended to keep. Each milestone that
/// fits inside the billing interval produces one notification.
const REMINDER_MILESTONES: [TimeDelta; 3] =
    [TimeDelta::days(7), TimeDelta::days(3), TimeDelta::days(1)];

/// Reminder offsets applicable to `sub`, nearest-to-expiry first.
///
/// Milestones longer than half the billing interval are dropped (a 3-day
/// subscription should not be warned 7 days out, it did not exist yet), and the
/// auto-renewal lead window is always included as the final reminder.
fn reminder_milestones(sub: &Subscription) -> Vec<TimeDelta> {
    let lead = expiry_lead_window(sub);
    let half = subscription_interval(sub) / 2;
    let mut out: Vec<TimeDelta> = REMINDER_MILESTONES
        .into_iter()
        .filter(|m| *m <= half && *m > lead)
        .collect();
    out.push(lead);
    out.sort();
    out
}

/// The reminder milestone crossed in `(last_check, now]`, if any.
///
/// Returns the nearest-to-expiry crossed milestone so that a worker resuming
/// after downtime sends one accurate reminder rather than a burst of stale ones.
fn due_reminder(
    sub: &Subscription,
    now: DateTime<Utc>,
    last_check: DateTime<Utc>,
) -> Option<TimeDelta> {
    let expires = sub.expires?;
    if expires <= now {
        return None;
    }
    reminder_milestones(sub).into_iter().find(|m| {
        let at = expires - *m;
        at <= now && at > last_check
    })
}

/// Whole days since expiry when a daily post-expiry reminder is due this tick,
/// i.e. when a day boundary after `expires` was crossed in `(last_check, now]`.
fn post_expiry_reminder_due(
    expires: DateTime<Utc>,
    now: DateTime<Utc>,
    last_check: DateTime<Utc>,
) -> Option<i64> {
    let days = (now - expires).num_days();
    if days < 1 {
        return None;
    }
    if last_check < expires + TimeDelta::days(days) {
        Some(days)
    } else {
        None
    }
}

/// Whole days left before deletion, rounded up so any remaining time reads as at
/// least one day, floored at zero. The exact deletion timestamp is in the
/// message body, so the rounding is only for the headline.
fn days_until_deletion(expires: DateTime<Utc>, grace: TimeDelta, now: DateTime<Utc>) -> i64 {
    const DAY: i64 = 24 * 60 * 60;
    let secs = (expires + grace - now).num_seconds();
    if secs <= 0 { 0 } else { (secs + DAY - 1) / DAY }
}

/// One-line warning naming the date the services are deleted.
fn deletion_warning(expires: DateTime<Utc>, grace: TimeDelta) -> String {
    format!(
        "If it is not renewed, your services and all their data are permanently deleted on {}.",
        format_timestamp(expires + grace)
    )
}

fn format_timestamp(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

fn format_days(days: i64) -> String {
    format!("{} day{}", days, if days == 1 { "" } else { "s" })
}

/// Grace period (days) for a subscription, tiered by subscription age. Lives in
/// `lnvps_api_common` so the API layer can surface the resulting deletion date;
/// re-exported here for the worker/subscription callers.
pub use lnvps_api_common::{grace_period_days_for_sub, grace_period_for_sub};

/// Approximate duration of one billing interval for a subscription.
///
/// Calendar months/years are approximated (30/365 days) — this is only used to
/// cap the auto-renewal lead window, where day-level precision is irrelevant.
fn subscription_interval(sub: &Subscription) -> TimeDelta {
    let amount = sub.interval_amount.max(1) as i64;
    match sub.interval_type {
        IntervalType::Hour => TimeDelta::hours(amount),
        IntervalType::Day => TimeDelta::days(amount),
        IntervalType::Month => TimeDelta::days(30 * amount),
        IntervalType::Year => TimeDelta::days(365 * amount),
    }
}

/// How far ahead of expiry the "expiring soon" auto-renewal / warning window
/// opens.
///
/// Defaults to one day, but is capped at **half the billing interval** so that
/// a freshly-renewed subscription (new expiry = `now + interval`) does not fall
/// straight back inside the window. Without the cap, any interval ≤ the fixed
/// 1-day lead (e.g. 1-day billing) re-enters the window the instant it is paid,
/// and the next worker tick auto-renews it seconds after purchase — a double
/// charge (VM 1828).
fn expiry_lead_window(sub: &Subscription) -> TimeDelta {
    const MAX_LEAD: TimeDelta = TimeDelta::days(1);
    MAX_LEAD.min(subscription_interval(sub) / 2)
}

/// Human-readable description of a lead window for renewal notifications,
/// e.g. `"1 day"` or `"12 hours"`.
fn format_lead_window(lead: TimeDelta) -> String {
    let hours = lead.num_hours().max(1);
    if hours % 24 == 0 {
        let days = hours / 24;
        format!("{} day{}", days, if days == 1 { "" } else { "s" })
    } else {
        format!("{} hour{}", hours, if hours == 1 { "" } else { "s" })
    }
}

impl Worker {
    /// Applying interface plans to route servers.
    ///
    /// A thin accessor rather than a field: the realiser holds only the
    /// database, so constructing one per call costs an `Arc` clone and keeps
    /// the worker from carrying a service it uses in four places.
    fn tunnels(&self) -> crate::provisioner::wg::TunnelProvisioner {
        crate::provisioner::wg::TunnelProvisioner::new(self.db.clone())
            .with_feedback(self.feedback.clone())
    }

    /// Grace period (in days) for a subscription, tiered by subscription age.
    /// Newer subscriptions get shorter grace windows so resources aren't held open
    /// for days after a brand-new VM expires.
    ///
    /// | Age (days) | Grace (days) |
    /// |------------|---------------|
    /// | ≤ 1        | 1             |
    /// | ≤ 7        | 2             |
    /// | ≤ 28       | 7             |
    /// | ≤ 180      | 14            |
    /// | > 180      | delete_after  |
    fn grace_period(&self, sub: &Subscription) -> TimeDelta {
        grace_period_for_sub(sub, Utc::now(), self.settings.delete_after)
    }

    async fn all_vps_line_items_deleted(&self, line_items: &[SubscriptionLineItem]) -> bool {
        let mut any = false;
        for li in line_items {
            if li.subscription_type != LineItemType::Vps {
                continue;
            }
            match self.db.get_vm_by_line_item_including_deleted(li.id).await {
                Ok(vm) if vm.deleted => any = true,
                _ => return false,
            }
        }
        any
    }

    /// Whether the one-shot "expired" handling for `sub` has already run.
    ///
    /// VPS line items are authoritative: a VM-history `Expired` entry recorded at
    /// or after the subscription's `expires` means we already stopped/notified, so
    /// the worker must not fire again. For subscriptions without a VPS line item we
    /// fall back to the edge-trigger semantics (`expires < last_check` ⇒ a previous
    /// cycle handled it) since there is no VM history to consult.
    async fn subscription_expiry_already_handled(
        &self,
        sub: &Subscription,
        line_items: &[SubscriptionLineItem],
        last_check: DateTime<Utc>,
    ) -> bool {
        let Some(expires) = sub.expires else {
            return true;
        };
        let mut has_vps = false;
        let mut has_deleted_vps = false;
        for li in line_items {
            if li.subscription_type != LineItemType::Vps {
                continue;
            }
            let vm = self.db.get_vm_by_line_item_including_deleted(li.id).await;
            if let Ok(vm) = &vm
                && vm.deleted
            {
                has_deleted_vps = true;
                continue;
            }
            has_vps = true;
            let Ok(vm) = vm else {
                continue;
            };
            if let Ok(history) = self.db.list_vm_history(vm.id).await
                && history.iter().any(|h| {
                    matches!(h.action_type, VmHistoryActionType::Expired) && h.timestamp >= expires
                })
            {
                return true;
            }
        }
        if has_vps {
            // VPS line item(s) present but no Expired entry yet — not handled.
            false
        } else if has_deleted_vps {
            true
        } else {
            // No VM history to consult; approximate prior handling with the edge guard.
            expires < last_check
        }
    }

    /// Get the subscription notification subject line
    async fn sub_notification_subject(
        &self,
        sub: &Subscription,
        line_items: &Vec<SubscriptionLineItem>,
    ) -> String {
        if line_items
            .iter()
            .all(|l| l.subscription_type == LineItemType::Vps)
        {
            if let Ok(vm) = self.db.get_vm_by_subscription(sub.id).await {
                return format!("VM{}", vm.id);
            }
        }
        format!("Sub #{}", sub.id)
    }

    /// Get the subscription notification message body, describe the line items / services
    fn sub_notification_message(
        sub: &Subscription,
        line_items: &Vec<SubscriptionLineItem>,
    ) -> String {
        let interval_str = match sub.interval_type {
            IntervalType::Hour => {
                if sub.interval_amount == 1 {
                    "per hour".to_string()
                } else {
                    format!("every {} hours", sub.interval_amount)
                }
            }
            IntervalType::Day => {
                if sub.interval_amount == 1 {
                    "per day".to_string()
                } else {
                    format!("every {} days", sub.interval_amount)
                }
            }
            IntervalType::Month => {
                if sub.interval_amount == 1 {
                    "per month".to_string()
                } else {
                    format!("every {} months", sub.interval_amount)
                }
            }
            IntervalType::Year => {
                if sub.interval_amount == 1 {
                    "per year".to_string()
                } else {
                    format!("every {} years", sub.interval_amount)
                }
            }
        };

        let mut msg = format!("Subscription: {}\n\nServices:\n", sub.name);

        for li in line_items {
            let formatted_amount = if let Ok(cur) = Currency::from_str(&sub.currency) {
                CurrencyAmount::from_u64(cur, li.amount).to_string()
            } else {
                li.amount.to_string()
            };

            let formatted_setup_amount = if let Ok(cur) = Currency::from_str(&sub.currency) {
                CurrencyAmount::from_u64(cur, li.setup_amount).to_string()
            } else {
                li.amount.to_string()
            };

            msg.push_str(&format!(
                "- {} — {} {}",
                li.name, formatted_amount, interval_str
            ));
            if li.setup_amount > 0 {
                msg.push_str(&format!(" + {} setup fee", formatted_setup_amount));
            }
            msg.push('\n');
            if let Some(ref desc) = li.description {
                msg.push_str(&format!("  {}\n", desc));
            }
        }

        if let Some(ref desc) = sub.description {
            msg.push_str(&format!("\nNote: {}\n", desc));
        }

        msg
    }

    /// Probe one marketplace node that is due one.
    ///
    /// Proving a node can carry a customer means building a customer's VM on it:
    /// everything else LNVPS can see is what the operator's machine chooses to
    /// report. A passing probe is what enables the backing host, which is the
    /// point at which real customers can be placed there.
    ///
    /// One node per run. A probe puts real load on hardware LNVPS does not own,
    /// and a sweep that probed the whole fleet at once would arrive as a
    /// thundering herd on the operators least able to absorb it.
    #[cfg(feature = "linux-ssh")]
    pub async fn alert_quiet_marketplace_nodes(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<u64>> {
        let mut alerted = Vec::new();
        for node in self
            .db
            .list_all_marketplace_nodes(Some(lnvps_db::MarketplaceNodeStatus::Approved))
            .await?
        {
            let Some(seen) = node.last_seen else {
                continue;
            };
            let quiet = now - seen;
            if quiet > NODE_QUIET_AFTER && quiet <= NODE_QUIET_AFTER + NODE_QUIET_SWEEP {
                self.queue_admin_notification(
                    format!(
                        "Marketplace node {} ({}) has not called LNVPS since {seen}",
                        node.id, node.name
                    ),
                    Some("Marketplace node quiet".to_string()),
                )
                .await;
                alerted.push(node.id);
            }
        }
        Ok(alerted)
    }

    pub async fn probe_marketplace_node(&self) -> Result<()> {
        let due = crate::provisioner::probe_candidates(&self.db, chrono::Utc::now()).await?;
        let Some(node) = due.into_iter().next() else {
            return Ok(());
        };
        let proven_before = self.has_passed_a_probe(node.id).await?;
        if let Some(failure) = self.underlay_failure(&node).await? {
            warn!("Marketplace node {} failed its probe: {}", node.id, failure);
            crate::provisioner::record_unspecified(
                &self.db,
                node.id,
                crate::provisioner::ProbeResult::failed(failure),
            )
            .await?;
            self.cordon_if_failing(node.id).await?;
            return Ok(());
        }

        // A probe that could not be run at all must not abort the sweep: this
        // runs from `handle_job`, whose error stops the rest of the batch, so
        // one unreachable node would take `CheckVms`, `CheckSubscriptions` and
        // every other queued job down with it. What went wrong is already a
        // health row for whoever looks at the node.
        let result =
            match crate::provisioner::run_probe(&self.db, &self.settings.provisioner_config, &node)
                .await
            {
                Ok(result) => result,
                Err(e) => {
                    warn!("Marketplace node {} could not be probed: {}", node.id, e);
                    return Ok(());
                }
            };
        self.admit_after_probe(node.id, proven_before, &result)
            .await
    }

    async fn admit_after_probe(
        &self,
        node_id: u64,
        proven_before: bool,
        result: &crate::provisioner::ProbeResult,
    ) -> Result<()> {
        if !result.passed() {
            // Recorded, not acted on. One bad probe is a bad afternoon — a
            // backup job, a noisy neighbour — and taking a node out of service
            // for it would make the marketplace hostile to the people it needs.
            // Suspension on a trend is increment 12's job.
            warn!(
                "Marketplace node {} failed its probe: {}",
                node_id,
                result.failure.as_deref().unwrap_or("unknown")
            );
            self.cordon_if_failing(node_id).await?;
            return Ok(());
        }

        // The gate: a host is only enabled once a VM has actually run on it.
        if proven_before {
            return Ok(());
        }
        let Some(host) = self.db.get_marketplace_node_host(node_id).await? else {
            return Ok(());
        };
        if !host.enabled {
            info!(
                "Marketplace node {} carried a probe VM in {}ms; enabling host {}",
                node_id,
                result.provision_ms.unwrap_or_default(),
                host.id
            );
            self.db
                .update_host(&VmHost {
                    enabled: true,
                    ..host
                })
                .await?;
        }
        Ok(())
    }

    async fn underlay_failure(&self, node: &lnvps_db::MarketplaceNode) -> Result<Option<String>> {
        let Some(control) = self.settings.node_control.as_ref() else {
            return Ok(None);
        };
        let Some(tunnel) = crate::provisioner::MarketplaceTunnels::new(self.db.clone())
            .get_tunnel(node)
            .await?
        else {
            return Ok(None);
        };
        let Some(host) = self.db.get_marketplace_node_host(node.id).await? else {
            return Ok(None);
        };
        Ok(match control.status(node, &host).await {
            Ok(status) => crate::provisioner::underlay_shortfall(&tunnel.pool, status.underlay_mtu),
            Err(e) => Some(format!("could not read the node's status: {e:#}")),
        })
    }

    async fn cordon_if_failing(&self, node_id: u64) -> Result<bool> {
        let (recent, _) = self
            .db
            .list_marketplace_node_health(node_id, PROBE_FAILURES_TO_CORDON, 0)
            .await?;
        if recent.len() < PROBE_FAILURES_TO_CORDON as usize || recent.iter().any(|h| h.passed) {
            return Ok(false);
        }
        let Some(host) = self.db.get_marketplace_node_host(node_id).await? else {
            return Ok(false);
        };
        if !host.enabled {
            return Ok(false);
        }
        warn!(
            "Marketplace node {node_id} failed {PROBE_FAILURES_TO_CORDON} probes in a row; \
             disabling host {}",
            host.id
        );
        let host_id = host.id;
        self.db
            .update_host(&VmHost {
                enabled: false,
                ..host
            })
            .await?;
        self.queue_admin_notification(
            format!(
                "Marketplace node {node_id} failed its last {PROBE_FAILURES_TO_CORDON} probes; \
                 host {host_id} is disabled until an admin re-enables it. Latest: {}",
                recent[0].failure.as_deref().unwrap_or("unknown")
            ),
            Some("Marketplace node cordoned".to_string()),
        )
        .await;
        Ok(true)
    }

    async fn has_passed_a_probe(&self, node_id: u64) -> Result<bool> {
        const PAGE: u64 = 500;
        let mut offset = 0;
        loop {
            let (rows, total) = self
                .db
                .list_marketplace_node_health(node_id, PAGE, offset)
                .await?;
            if rows.iter().any(|h| h.passed) {
                return Ok(true);
            }
            offset += rows.len() as u64;
            if rows.is_empty() || offset >= total as u64 {
                return Ok(false);
            }
        }
    }

    // (see `is_pollable` below for which routers this skips)
    /// Poll every enabled router to refresh cached tunnel/BGP session/route state
    /// and record per-tunnel traffic samples.
    ///
    /// Only tunnel traffic counters are sampled into the time-series table; BGP
    /// sessions and routes are refreshed as cached state (no byte counters exist
    /// for BGP). All route/tunnel queries used here are bounded and full-table safe.
    pub async fn sync_router_state(&self) -> Result<()> {
        let routers = self.db.list_routers().await?;
        for router in routers.iter().filter(|r| is_pollable(r)) {
            if let Err(e) = self.sync_one_router(router.id).await {
                error!("Failed to sync router {}: {}", router.id, e);
            }
        }
        Ok(())
    }

    async fn sync_one_router(&self, router_id: u64) -> Result<()> {
        let router = crate::router::get_router(&self.db, router_id)
            .await
            .map_err(|e| anyhow!("failed to load router {}: {}", router_id, e))?;

        // Tunnels: refresh cached inventory and record traffic samples
        if let Some(tr) = router.tunnel() {
            match tr.list_tunnels().await {
                Ok(tunnels) => {
                    for t in &tunnels {
                        if let Err(e) = self.db.upsert_router_tunnel(&t.to_db(router_id)).await {
                            warn!(
                                "Failed to cache tunnel {} on router {}: {}",
                                t.name, router_id, e
                            );
                        }
                    }
                }
                Err(e) => warn!("Failed to list tunnels on router {}: {}", router_id, e),
            }
            match tr.tunnel_traffic().await {
                Ok(traffic) => {
                    for tt in traffic {
                        let sample = RouterTunnelTraffic {
                            id: 0,
                            router_id,
                            tunnel_name: tt.name,
                            rx_bytes: tt.rx_bytes,
                            tx_bytes: tt.tx_bytes,
                            sampled_at: Utc::now(),
                        };
                        if let Err(e) = self.db.insert_router_tunnel_traffic(&sample).await {
                            warn!("Failed to record traffic on router {}: {}", router_id, e);
                        }
                    }
                }
                Err(e) => warn!(
                    "Failed to read tunnel traffic on router {}: {}",
                    router_id, e
                ),
            }

            // Reconcile every pool this router terminates. This is where drift
            // is actually caught: a peer wiped by a reboot, a stale key left
            // behind, or a guest address assigned since the last push. Doing it
            // on the existing router poll rather than on every VM change keeps
            // guest addressing correct without wiring a route-server call into
            // the provisioning path.
            match self.db.list_tunnel_pools(None).await {
                Ok(pools) => {
                    for pool in pools
                        .iter()
                        .filter(|p| p.router_id == router_id && p.enabled)
                    {
                        if let Err(e) = self.tunnels().reconcile_peers(pool.id).await {
                            warn!("Failed to reconcile tunnel pool {}: {}", pool.id, e);
                        }
                    }
                }
                Err(e) => warn!("Failed to list tunnel pools for router {router_id}: {e}"),
            }
        }

        // BGP: refresh cached session state (no traffic counters)
        if let Some(bgp) = router.bgp() {
            match bgp.list_sessions().await {
                Ok(sessions) => {
                    for s in &sessions {
                        if let Err(e) = self.db.upsert_router_bgp_session(&s.to_db(router_id)).await
                        {
                            warn!(
                                "Failed to cache BGP session {} on router {}: {}",
                                s.name, router_id, e
                            );
                        }
                    }
                }
                Err(e) => warn!("Failed to list BGP sessions on router {}: {}", router_id, e),
            }

            // Routes: refresh the cached route table (locally-originated prefixes
            // plus a detected default route). Passing an empty candidate set returns
            // all locally-originated prefixes, which is inherently small. The whole
            // snapshot is replaced atomically, so multiple routes to the same prefix
            // (ECMP / differing next-hops) are preserved.
            //
            // Only refresh the cache when the originated-routes query succeeds, so a
            // transient failure does not wipe the cached snapshot.
            match bgp.originated_routes(&[]).await {
                Ok(originated) => {
                    let mut routes: Vec<_> = originated
                        .iter()
                        .map(|r| r.to_db(router_id, false))
                        .collect();
                    match bgp.default_routes().await {
                        Ok(default_routes) => {
                            routes.extend(default_routes.iter().map(|r| r.to_db(router_id, true)))
                        }
                        Err(e) => warn!(
                            "Failed to detect default route on router {}: {}",
                            router_id, e
                        ),
                    }
                    if let Err(e) = self.db.replace_router_bgp_routes(router_id, &routes).await {
                        warn!("Failed to cache routes on router {}: {}", router_id, e);
                    }
                }
                Err(e) => warn!(
                    "Failed to list originated routes on router {}: {}",
                    router_id, e
                ),
            }
        }

        Ok(())
    }

    /// Enable/disable a BGP session on a router and refresh its cached state.
    pub async fn toggle_bgp_session(
        &self,
        router_id: u64,
        session_id: &str,
        enabled: bool,
    ) -> Result<()> {
        let router = crate::router::get_router(&self.db, router_id)
            .await
            .map_err(|e| anyhow!("failed to load router {}: {}", router_id, e))?;
        let bgp = router.bgp().context("router does not support BGP")?;
        bgp.set_session_enabled(session_id, enabled)
            .await
            .map_err(|e| anyhow!("failed to toggle BGP session: {}", e))?;
        // Refresh cached session state so the admin API reflects the change.
        // The upsert only sets `enabled` on first import; for existing rows the
        // database flag is authoritative, so persist the requested value here.
        //
        // The cache is keyed by session *name*, but `session_id` is the backend
        // id (the BIRD protocol name or RouterOS `.id`) — these differ on
        // Mikrotik. Resolve the cache key from the listing so the persist targets
        // the right row; fall back to `session_id` when the session can't be
        // found (on BIRD the id equals the name).
        let mut cache_name: Option<String> = None;
        if let Ok(sessions) = bgp.list_sessions().await {
            for s in &sessions {
                if s.id == session_id {
                    cache_name = Some(s.name.clone());
                }
                if let Err(e) = self.db.upsert_router_bgp_session(&s.to_db(router_id)).await {
                    warn!("Failed to refresh BGP session cache: {}", e);
                }
            }
        }
        let cache_name = cache_name.as_deref().unwrap_or(session_id);
        self.db
            .set_router_bgp_session_enabled(router_id, cache_name, enabled)
            .await
            .map_err(|e| anyhow!("failed to persist BGP session enabled flag: {}", e))?;
        Ok(())
    }

    /// Remove a tunnel interface from a router, after its pool is deleted.
    ///
    /// Idempotent: an interface that is already gone is the desired state, not
    /// a failure to retry forever.
    pub async fn remove_tunnel_interface(&self, router_id: u64, interface: &str) -> Result<()> {
        let router = crate::router::get_router(&self.db, router_id)
            .await
            .map_err(|e| anyhow!("failed to load router {}: {}", router_id, e))?;
        let tr = router.tunnel().context("router does not support tunnels")?;

        let existing = tr
            .list_tunnels()
            .await
            .map_err(|e| anyhow!("failed to list tunnels: {}", e))?
            .into_iter()
            .find(|t| t.name == interface);
        let Some(existing) = existing else {
            info!("Tunnel interface {interface} is already gone from router {router_id}");
            return Ok(());
        };

        let id = existing.id.as_deref().unwrap_or(interface);
        tr.remove_tunnel(id)
            .await
            .map_err(|e| anyhow!("failed to remove tunnel interface: {}", e))?;
        // Drop the observed-state row too, or the admin API keeps reporting an
        // interface that is gone.
        match self.db.list_router_tunnels(router_id).await {
            Ok(cached) => {
                for t in cached.iter().filter(|t| t.name == interface) {
                    if let Err(e) = self.db.delete_router_tunnel(t.id).await {
                        warn!("Failed to drop tunnel from cache: {}", e);
                    }
                }
            }
            Err(e) => warn!("Failed to read tunnel cache: {}", e),
        }
        Ok(())
    }

    /// Install or replace the static default route on a router, then refresh the
    /// cached route table so the admin API reflects the change.
    pub async fn set_router_default_route(&self, router_id: u64, next_hop: &str) -> Result<()> {
        let router = crate::router::get_router(&self.db, router_id)
            .await
            .map_err(|e| anyhow!("failed to load router {}: {}", router_id, e))?;
        let bgp = router.bgp().context("router does not support BGP")?;
        bgp.set_default_route(next_hop)
            .await
            .map_err(|e| anyhow!("failed to set default route: {}", e))?;
        if let Err(e) = self.sync_one_router(router_id).await {
            warn!(
                "Failed to refresh router {} state after set: {}",
                router_id, e
            );
        }
        Ok(())
    }

    /// Remove the static default route(s) from a router, then refresh the cached
    /// route table so the admin API reflects the change.
    pub async fn clear_router_default_route(&self, router_id: u64) -> Result<()> {
        let router = crate::router::get_router(&self.db, router_id)
            .await
            .map_err(|e| anyhow!("failed to load router {}: {}", router_id, e))?;
        let bgp = router.bgp().context("router does not support BGP")?;
        bgp.clear_default_route()
            .await
            .map_err(|e| anyhow!("failed to clear default route: {}", e))?;
        if let Err(e) = self.sync_one_router(router_id).await {
            warn!(
                "Failed to refresh router {} state after clear: {}",
                router_id, e
            );
        }
        Ok(())
    }

    /// Run the line item on-payment handling for a payment another process
    /// already marked paid.
    ///
    /// Re-marking it paid here would extend the subscription a second time, so
    /// an unpaid payment is a routing bug and is refused rather than completed.
    pub async fn refresh_sanctions_lists(&self) -> Result<()> {
        if !self.settings.sanctions.enabled {
            return Ok(());
        }
        let fetcher = lnvps_api_common::sanctions::SanctionsListFetcher::new(
            self.db.clone(),
            self.settings.sanctions.clone(),
        )?;
        let mut failed: Vec<String> = fetcher
            .refresh()
            .await
            .into_iter()
            .filter_map(|(source, r)| r.err().map(|e| format!("{source}: {e:#}")))
            .collect();
        failed.extend(lnvps_api_common::sanctions::stale_sources(
            &self.db.list_sanctions_lists().await?,
            chrono::Utc::now(),
        ));
        let released = self.deposits.rescreen_unscreened_deposits().await?;
        if released > 0 {
            info!(
                "Released {} deposits held only for want of screening",
                released
            );
        }
        if !failed.is_empty() {
            self.work_commander
                .send(WorkJob::SendAdminNotification {
                    title: Some("Sanctions list refresh failed".to_string()),
                    message: format!(
                        "The daily sanctions list refresh failed or a list is missing or stale. Screening keeps using the last stored version.\n{}",
                        failed.join("\n")
                    ),
                })
                .await?;
        }
        Ok(())
    }

    pub async fn apply_subscription_payment(&self, payment_id: &str) -> Result<()> {
        let id = hex::decode(payment_id)?;
        let payment = self.db.get_subscription_payment(&id).await?;
        if !payment.is_paid {
            bail!("Subscription payment {} is not paid", payment_id);
        }
        let result = self.subscription_handler.apply_payment(&payment).await?;
        // No Lightning node here to cancel the invoices with; they are already
        // expired in the database, so they can no longer settle.
        info!(
            "Expired {} competing upgrade payments",
            result.expired_competing_upgrades.len()
        );
        Ok(())
    }

    pub async fn check_subscriptions(&self) -> Result<()> {
        let last_check = self.get_last_check_subscriptions().await?;
        let time_since = Utc::now().signed_duration_since(last_check);
        if time_since.num_seconds() < Self::CHECK_VMS_SECONDS as i64 {
            debug!(
                "Skipping CheckSubscriptions - only {}s since last check",
                time_since.num_seconds()
            );
            return Ok(());
        }

        let subscriptions = self.db.list_lifecycle_subscriptions().await?;
        for sub in &subscriptions {
            if let Err(e) = self.handle_subscription_state(sub, last_check).await {
                error!("Failed to handle subscription {} state: {}", sub.id, e);
            }
        }

        if let Err(e) = self.check_never_paid_subscriptions().await {
            error!("Failed to sweep never-paid subscriptions: {}", e);
        }

        let dropped = self.notification_guard.take_dropped();
        if dropped > 0 {
            warn!(
                "Dropped {} duplicate or over-limit notifications this cycle",
                dropped
            );
        }

        self.set_last_check_subscriptions(Utc::now()).await?;
        Ok(())
    }

    /// Purge subscriptions whose first payment never arrived.
    ///
    /// Nothing else revisits these. `handle_subscription_state` reads
    /// `list_lifecycle_subscriptions`, which is active-with-an-expiry, and an
    /// abandoned checkout is neither, so without this an order that was never
    /// paid for lives in the database for good. For a VPN plan that is worse
    /// than clutter: `create_vpn_plan` returns an existing plan whenever its
    /// state is not `Expired`, and `Unpaid` is not `Expired`, so the customer
    /// stays pinned to a subscription at the price it was created at with no
    /// way to get a current one.
    ///
    /// VMs are deliberately not touched here. `check_vms` already purges
    /// never-paid ones on its own (shorter) clock, and it has to — it has a
    /// hypervisor to talk to, which this does not.
    pub async fn check_never_paid_subscriptions(&self) -> Result<()> {
        let now = Utc::now();
        let subs = self
            .db
            .list_never_paid_subscriptions(NEVER_PAID_SUBSCRIPTION_TTL.num_seconds() as u64)
            .await?;
        for sub in &subs {
            if let Err(e) = self.purge_never_paid_subscription(sub, now).await {
                error!("Failed to purge never-paid subscription {}: {}", sub.id, e);
                self.queue_admin_notification(
                    format!("Failed to purge never-paid subscription {}:\n{}", sub.id, e),
                    Some(format!("Subscription {} Purge Failed", sub.id)),
                )
                .await;
            }
        }
        Ok(())
    }

    /// Release one never-paid subscription's product rows, then the subscription.
    ///
    /// Never paid means never provisioned, for every product: the operator's
    /// gate gives a `BillingState::Unpaid` deployment no cluster objects at
    /// all, and the VPN planner's peer set is joined through `is_setup`. So
    /// there is nothing running to tear down here, only rows to remove.
    async fn purge_never_paid_subscription(
        &self,
        sub: &Subscription,
        now: DateTime<Utc>,
    ) -> Result<()> {
        // Re-read: a payment may have settled between the listing snapshot and
        // now, and purging then would delete a subscription the customer has
        // just paid for.
        let current = self.db.get_subscription(sub.id).await?;
        if current.is_setup {
            info!(
                "Subscription {} was paid since last check, keeping it",
                sub.id
            );
            return Ok(());
        }

        let payments = self.db.list_subscription_payments(sub.id).await?;
        let grace = onchain_unpaid_purge_grace(self.db.as_ref()).await;
        if payments
            .iter()
            .any(|p| payment_blocks_unpaid_deletion(p, now, grace))
        {
            info!(
                "Subscription {} has pending or detected unpaid payments, keeping it",
                sub.id
            );
            return Ok(());
        }

        let line_items: Vec<_> = self
            .db
            .list_subscription_line_items(sub.id)
            .await?
            .into_iter()
            .filter(|li| li.is_active())
            .collect();
        if line_items
            .iter()
            .any(|li| li.subscription_type == LineItemType::Vps)
        {
            return Ok(());
        }

        // Whether the subscription row itself still needs removing at the end.
        // `hard_delete_app_deployment` takes it with the deployment when it
        // bills nothing else, so a second delete would be pointless.
        let mut purged_with_product = false;
        for li in &line_items {
            match li.subscription_type {
                LineItemType::Vpn => {
                    if let Some(plan) = self.db.get_vpn_subscription_by_line_item(li.id).await? {
                        info!("Purging never-paid VPN plan {}", plan.id);
                        self.db.delete_vpn_subscription(plan.id).await?;
                    }
                }
                LineItemType::App => {
                    let deployment = self.db.get_app_deployment_by_line_item(li.id).await?;
                    info!("Purging never-paid app deployment {}", deployment.id);
                    self.db.hard_delete_app_deployment(deployment.id).await?;
                    purged_with_product = true;
                }
                LineItemType::MarketplaceNodeFee => {
                    // The node itself is not the customer's order here, the fee
                    // is: unlisting it would destroy an operator's registration
                    // over an unpaid listing fee. Only the billing link goes.
                    let mut node = self.db.get_marketplace_node_by_line_item(li.id).await?;
                    node.subscription_line_item_id = None;
                    self.db.update_marketplace_node(&node).await?;
                }
                // IP range and ASN subscriptions cascade off the line item, and
                // DNS hosting has no product row at all.
                _ => {}
            }
        }

        if !purged_with_product {
            self.db.hard_delete_subscription(sub.id).await?;
        }
        info!("Purged never-paid subscription {}", sub.id);
        Ok(())
    }

    async fn handle_vm_state(&self, state: Result<VmRunningState>, vm: &Vm) -> Result<()> {
        match state {
            Ok(s) => {
                // Every path that reads a VM's state funnels through here, so
                // this is the one place traffic has to be sampled from. It runs
                // before the cache write only because the cache takes ownership
                // of the state.
                self.traffic_recorder.record_best_effort(vm.id, &s).await;
                self.vm_state_cache.set_state(vm.id, s).await?;
            }
            Err(e) => {
                warn!("Failed to get VM{} state: {}", vm.id, e);
                if !vm.deleted
                    && self
                        .vm_expires(vm)
                        .await
                        .map(|e| e > Utc::now())
                        .unwrap_or(false)
                {
                    self.recover_missing_vm(vm).await?;
                }
            }
        }
        Ok(())
    }

    /// A VM was not where the database said it would be: find it, or rebuild it.
    ///
    /// Which host a VM sits on is not something a check should depend on. A VM
    /// absent from its recorded host is much more often one whose placement
    /// drifted (a hand-run migration, a failed one that landed anyway) than one
    /// that was destroyed, so the check re-points the database at the host that
    /// actually has it and reads the state from there, in the same pass.
    ///
    /// Rebuilding is reserved for the case where every enabled host answered
    /// and none of them has this VM. Spawning on weaker evidence tried to build
    /// a second copy of a live customer VM; it only failed because Proxmox ids
    /// are cluster-wide, and the failed spawn's rollback then wiped the live
    /// VM's MAC address.
    async fn recover_missing_vm(&self, vm: &Vm) -> Result<()> {
        let provisioner = self.subscription_handler.vm_provisioner();
        match provisioner.locate_vm(vm).await {
            // `locate_vm` has already corrected the placement; read the state
            // from where the VM really is so this pass is not wasted.
            Ok(VmLocation::Host(host_id)) => {
                if host_id == vm.host_id {
                    warn!(
                        "VM {} is on host {} after all; treating the failed state read as transient",
                        vm.id, host_id
                    );
                    return Ok(());
                }
                info!(
                    "VM {} was recorded on host {} but runs on host {}; placement corrected",
                    vm.id, vm.host_id, host_id
                );
                let moved = self.db.get_vm(vm.id).await?;
                let host = self.db.get_host(moved.host_id).await?;
                let client =
                    get_host_client(&self.db, &host, &self.settings.provisioner_config).await?;
                match client.get_vm_state(&moved).await {
                    Ok(s) => self.vm_state_cache.set_state(moved.id, s).await?,
                    Err(e) => warn!(
                        "VM {} still unreadable on host {} after reconciling placement: {}",
                        moved.id, host.id, e
                    ),
                }
                Ok(())
            }
            Ok(VmLocation::Nowhere) => self.spawn_vm_internal(vm).await,
            Ok(VmLocation::Ambiguous(hosts)) => {
                warn!(
                    "VM {} exists on more than one host ({:?}); not rebuilding it",
                    vm.id, hosts
                );
                Ok(())
            }
            Ok(VmLocation::Unknown) => {
                warn!(
                    "VM {} not found, but some hosts could not be polled; not rebuilding it",
                    vm.id
                );
                Ok(())
            }
            Err(e) => {
                // Never fall through to a spawn here: not knowing where a VM is
                // is the one state in which building another one is worst.
                warn!(
                    "Could not establish where VM {} lives ({}); not rebuilding it",
                    vm.id, e
                );
                Ok(())
            }
        }
    }

    /// Resolve the authoritative expiry for a VM from its subscription.
    async fn vm_expires(&self, vm: &Vm) -> Option<DateTime<Utc>> {
        self.db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .ok()?
            .expires
    }

    /// Discover VMs present on a host that aren't tracked in the database.
    ///
    /// A host VM is "unmanaged" when it maps to a database id (i.e. is within
    /// the managed id range) that has no live (non-deleted) VM record. Host VMs
    /// outside the managed range (e.g. Proxmox vmid < 100) can't be imported and
    /// are omitted.
    async fn list_unmanaged_vms(&self, host_id: u64) -> Result<Vec<lnvps_api_common::HostVmSpec>> {
        let host = self.db.get_host(host_id).await?;
        let client = get_host_client(&self.db, &host, &self.settings.provisioner_config).await?;
        let all = client.list_host_vms().await?;

        let mut unmanaged = Vec::new();
        for spec in all {
            let Some(mapped) = spec.mapped_vm_id else {
                // Outside the managed id range, not importable
                continue;
            };
            // A probe is LNVPS's own VM on the operator's machine, not something
            // to offer for import. Its domain name parses to an id past any
            // AUTO_INCREMENT column, which is what keeps the two apart — but
            // parsing is not enough of a guard on its own.
            if crate::provisioner::is_probe(mapped) {
                continue;
            }
            match self.db.get_vm(mapped).await {
                Ok(vm) if !vm.deleted => continue, // already tracked
                _ => unmanaged.push(spec),
            }
        }
        Ok(unmanaged)
    }

    /// Check VM state from hypervisor and update cache
    /// Lifecycle enforcement (stop/delete) is handled by subscription lifecycle handlers.
    async fn check_vm(&self, vm: &Vm) -> Result<()> {
        debug!("Checking VM: {}", vm.id);
        let host = self.db.get_host(vm.host_id).await?;
        let client = get_host_client(&self.db, &host, &self.settings.provisioner_config).await?;
        self.handle_vm_state(
            client
                .get_vm_state(vm)
                .await
                .map_err(|e| anyhow!("VM state error {e}")),
            vm,
        )
        .await?;

        // Placement may have just been corrected, and the remaining steps talk
        // to the host: scanning SSH host keys from the node the VM left reads
        // the wrong machine, or nothing at all.
        let vm = self.db.get_vm(vm.id).await.unwrap_or_else(|_| vm.clone());
        let host = match self.db.get_host(vm.host_id).await {
            Ok(h) => h,
            Err(e) => {
                warn!("Failed to load host {} for VM {}: {}", vm.host_id, vm.id, e);
                return Ok(());
            }
        };
        self.reconcile_vm_dns(&vm).await;
        self.capture_vm_ssh_host_keys(&vm, &host, &mut HostSshSession::default())
            .await;
        Ok(())
    }

    /// Best-effort capture of a VM's SSH host keys, so a customer can verify
    /// the host on first connect instead of trusting whatever key answers.
    ///
    /// Scanned from the Proxmox node rather than from here: the VM's address is
    /// often not routable from the API, and the node is already trusted with
    /// the VM. Only public keys are read — nothing runs inside the guest.
    ///
    /// Runs on the periodic VM check rather than at spawn: the keys do not
    /// exist until cloud-init has generated them and sshd is up, and a VM whose
    /// keys were never captured (or were cleared by a reinstall) self-heals on
    /// the next pass. A VM whose capture already covers every algorithm is
    /// skipped, so this costs nothing for a healthy VM.
    async fn capture_vm_ssh_host_keys(&self, vm: &Vm, host: &VmHost, ssh: &mut HostSshSession) {
        if vm.deleted || host.ssh_key.is_none() {
            return;
        }
        let captured = vm
            .ssh_host_keys
            .as_deref()
            .map(parse_ssh_host_keys)
            .unwrap_or_default();
        if capture_is_complete(&captured) {
            return;
        }
        if !matches!(
            self.vm_state_cache.get_state(vm.id).await.map(|s| s.state),
            Some(VmRunningStates::Running)
        ) {
            return;
        }
        let Some(ip) = self.vm_scan_address(vm).await else {
            return;
        };
        // A guest that blocks port 22, never runs sshd, or offers fewer
        // algorithms than a scan asks for would otherwise be scanned on every
        // check for the life of the VM. One attempt per hour still captures
        // the keys within an hour of the guest becoming reachable.
        let attempt_key = host_key_attempt_key(vm.id);
        let fresh = captured.is_empty() && self.vm_booted_recently(vm.id).await;
        if !fresh
            && let Ok(Some(v)) = self.kv.get(&attempt_key).await
            && v.len() == 8
        {
            let last = u64::from_le_bytes(v.as_slice().try_into().unwrap_or_default());
            // A clock stepped backwards leaves a stamp in the future; wait it
            // out rather than panic.
            let waited = (Utc::now().timestamp() as u64).saturating_sub(last);
            if waited < HOST_KEY_SCAN_RETRY_SECS {
                return;
            }
        }
        let now = Utc::now().timestamp() as u64;
        if let Err(e) = self.kv.store(&attempt_key, &now.to_le_bytes()).await {
            warn!("[host-keys] vm {}: failed to record attempt: {}", vm.id, e);
        }
        let Some(ssh) = ssh.get_or_connect(host).await else {
            return;
        };
        // Bounded so an unreachable or half-open guest cannot hold the check.
        let scan = match ssh
            .execute(&format!(
                "ssh-keyscan -T 5 -t {} {ip}",
                SCANNED_KEY_FAMILIES.join(",")
            ))
            .await
        {
            Ok((_, out)) => out,
            Err(e) => {
                warn!("[host-keys] vm {}: keyscan failed: {}", vm.id, e);
                return;
            }
        };
        // A non-zero exit still prints the keys it did get, so the output is
        // what decides. A scan opens one connection per algorithm and can time
        // out on some of them, so what came back is merged into what is stored
        // rather than replacing it, and a short capture is scanned again later.
        if parse_ssh_host_keys(&scan).is_empty() {
            debug!("[host-keys] vm {}: no keys in scan of {}", vm.id, ip);
            return;
        }
        let merged = merge_ssh_host_keys(&ip, vm.ssh_host_keys.as_deref(), &scan);
        if Some(merged.as_str()) == vm.ssh_host_keys.as_deref() {
            return;
        }
        if let Err(e) = self.db.set_vm_ssh_host_keys(vm.id, Some(&merged)).await {
            warn!("[host-keys] vm {}: failed to store keys: {}", vm.id, e);
        }
    }

    async fn vm_booted_recently(&self, vm_id: u64) -> bool {
        let cutoff = Utc::now() - HOST_KEY_NEW_VM_WINDOW;
        self.db
            .list_vm_history(vm_id)
            .await
            .map(|history| {
                history.iter().any(|h| {
                    matches!(
                        h.action_type,
                        VmHistoryActionType::Created
                            | VmHistoryActionType::Started
                            | VmHistoryActionType::Reinstalled
                    ) && h.timestamp >= cutoff
                })
            })
            .unwrap_or(false)
    }

    /// The address to scan a VM's host keys on: its first assigned IP, v4
    /// preferred because a node without IPv6 egress cannot reach the other.
    async fn vm_scan_address(&self, vm: &Vm) -> Option<String> {
        // Assignments are stored as CIDR; ssh-keyscan wants the bare address.
        // Parsed rather than trimmed: the result is interpolated into a command
        // on the host, so only something that is definitely an address goes in.
        let addrs: Vec<std::net::IpAddr> = self
            .db
            .list_vm_ip_assignments(vm.id)
            .await
            .ok()?
            .into_iter()
            .filter(|i| !i.deleted)
            .filter_map(|i| i.ip.split('/').next()?.parse().ok())
            .collect();
        addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
            .map(|a| a.to_string())
    }

    /// Best-effort reconciliation of missing DNS records for a VM's IPs.
    ///
    /// DNS is best-effort during spawn (a failed forward/reverse record must not
    /// block or tear down a deploy — notably OVH rejects a PTR until the forward
    /// name resolves). VMs whose records failed to create then self-heal here on
    /// the periodic VM check. For healthy VMs (all refs present) this is a cheap
    /// no-op that makes no provider API calls.
    async fn reconcile_vm_dns(&self, vm: &Vm) {
        let provisioner = self.subscription_handler.vm_provisioner();
        let network = &provisioner.network;

        let mut ips = match self.db.list_vm_ip_assignments(vm.id).await {
            Ok(i) => i,
            Err(e) => {
                warn!("[dns-reconcile] failed to list ips for vm {}: {}", vm.id, e);
                return;
            }
        };
        for a in &mut ips {
            let range = match self.db.get_ip_range(a.ip_range_id).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let want_fwd = range.forward_dns_server_id.is_some() && a.dns_forward_ref.is_none();
            let want_rev = range.reverse_dns_server_id.is_some() && a.dns_reverse_ref.is_none();
            if !want_fwd && !want_rev {
                continue;
            }

            let mut changed = false;
            if want_fwd {
                match network.update_forward_ip_dns(a).await {
                    Ok(_) => changed = true,
                    Err(e) => warn!("[dns-reconcile] forward failed for {}: {}", a.ip, e),
                }
            }
            if want_rev {
                match network.update_reverse_ip_dns(a).await {
                    Ok(_) => changed = true,
                    Err(e) => warn!("[dns-reconcile] reverse failed for {}: {}", a.ip, e),
                }
            }
            if changed && let Err(e) = self.db.update_vm_ip_assignment(a).await {
                warn!(
                    "[dns-reconcile] failed to persist dns refs for {}: {}",
                    a.ip, e
                );
            }
        }
    }

    async fn reconcile_desired_state(
        &self,
        vm: &Vm,
        state: &VmRunningStates,
        client: &dyn VmHostClient,
        migrating: bool,
        boot_time: Option<i64>,
        budget: &mut SweepBudget,
    ) {
        if vm.deleted || vm.disabled || migrating {
            return;
        }
        let live = match self.db.get_vm(vm.id).await {
            Ok(v) => v,
            Err(_) => return,
        };
        let unexpired = self
            .vm_expires(&live)
            .await
            .map(|e| e > Utc::now())
            .unwrap_or(false);
        if live.deleted || live.disabled || !unexpired {
            return;
        }
        let cfg = &self.settings.provisioner_config.autostart;
        self.reconcile_autostart(&live, client, budget).await;
        if *state == VmRunningStates::Running {
            self.note_seen_running(vm.id, boot_time).await;
            return;
        }
        if !live.desired_running || *state != VmRunningStates::Stopped {
            return;
        }
        let Some(boot) = boot_time else {
            return;
        };
        if boot <= self.last_running_evidence(vm.id).await {
            return;
        }
        if budget.starts >= cfg.starts_per_sweep {
            return;
        }
        let key = autostart_attempt_key(vm.id);
        let (failures, last) = self.read_autostart_attempt(&key).await;
        let now = Utc::now().timestamp() as u64;
        if now.saturating_sub(last) < cfg.retry_secs(failures) {
            return;
        }
        budget.starts += 1;
        info!(
            "VM {} was running before its host booted and is stopped, starting it",
            vm.id
        );
        match client.start_vm(&live).await {
            Ok(()) => {
                self.store_autostart_attempt(&key, 0, now).await;
                if let Err(e) = self
                    .vm_history_logger
                    .log_vm_started(
                        vm.id,
                        None,
                        Some(serde_json::json!({ "reconciler": true })),
                    )
                    .await
                {
                    warn!("Failed to log reconciled start of VM {}: {}", vm.id, e);
                }
            }
            Err(e) => {
                warn!("Reconciled start of VM {} failed: {}", vm.id, e);
                self.store_autostart_attempt(&key, failures + 1, now).await;
            }
        }
    }

    async fn note_seen_running(&self, vm_id: u64, boot_time: Option<i64>) {
        let key = autostart_seen_running_key(vm_id);
        let stored = self.read_seen_running(&key).await;
        let stale = match (stored, boot_time) {
            (None, _) => true,
            (Some(seen), Some(boot)) => seen < boot,
            (Some(_), None) => false,
        };
        if stale {
            let now = Utc::now().timestamp() as u64;
            if let Err(e) = self.kv.store(&key, &now.to_le_bytes()).await {
                warn!("Failed to record VM {} running: {}", vm_id, e);
            }
        }
    }

    async fn read_seen_running(&self, key: &str) -> Option<i64> {
        match self.kv.get(key).await {
            Ok(Some(v)) if v.len() == 8 => {
                Some(u64::from_le_bytes(v.as_slice().try_into().unwrap_or_default()) as i64)
            }
            _ => None,
        }
    }

    async fn last_running_evidence(&self, vm_id: u64) -> i64 {
        let seen = self
            .read_seen_running(&autostart_seen_running_key(vm_id))
            .await
            .unwrap_or(0);
        let started = self
            .db
            .list_vm_history(vm_id)
            .await
            .map(|h| {
                h.iter()
                    .filter(|h| {
                        matches!(
                            h.action_type,
                            VmHistoryActionType::Created
                                | VmHistoryActionType::Started
                                | VmHistoryActionType::Restarted
                        )
                    })
                    .map(|h| h.timestamp.timestamp())
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        seen.max(started)
    }

    async fn reconcile_autostart(
        &self,
        vm: &Vm,
        client: &dyn VmHostClient,
        budget: &mut SweepBudget,
    ) {
        let cfg = &self.settings.provisioner_config.autostart;
        let key = autostart_sync_key(vm.id, vm.desired_running);
        let now = Utc::now().timestamp() as u64;
        if let Ok(Some(v)) = self.kv.get(&key).await
            && v.len() == 8
        {
            let last = u64::from_le_bytes(v.as_slice().try_into().unwrap_or_default());
            if now.saturating_sub(last) < cfg.sync_secs() {
                return;
            }
        }
        if budget.syncs >= cfg.syncs_per_sweep {
            return;
        }
        budget.syncs += 1;
        match client.set_autostart(vm, vm.desired_running).await {
            Ok(()) => {
                if let Err(e) = self.kv.store(&key, &now.to_le_bytes()).await {
                    warn!("Failed to record autostart sync of VM {}: {}", vm.id, e);
                }
            }
            Err(e) => warn!("Failed to sync autostart of VM {}: {}", vm.id, e),
        }
    }

    async fn read_autostart_attempt(&self, key: &str) -> (u32, u64) {
        match self.kv.get(key).await {
            Ok(Some(v)) if v.len() == 12 => (
                u32::from_le_bytes(v[..4].try_into().unwrap_or_default()),
                u64::from_le_bytes(v[4..].try_into().unwrap_or_default()),
            ),
            _ => (0, 0),
        }
    }

    async fn store_autostart_attempt(&self, key: &str, failures: u32, at: u64) {
        let mut buf = failures.to_le_bytes().to_vec();
        buf.extend_from_slice(&at.to_le_bytes());
        if let Err(e) = self.kv.store(key, &buf).await {
            warn!("Failed to record start attempt {}: {}", key, e);
        }
    }

    /// Check multiple VMs on a single host using bulk API
    async fn check_vms_on_host(&self, host_id: u64, vms: &[&Vm]) -> Result<()> {
        debug!("Checking {} VMs on host {}", vms.len(), host_id);
        let host = self.db.get_host(host_id).await?;
        let client = get_host_client(&self.db, &host, &self.settings.provisioner_config).await?;

        let states = client.get_all_vm_states().await?;
        let state_map: HashMap<u64, VmRunningState> = states.into_iter().collect();
        let migrating: std::collections::HashSet<u64> = self
            .db
            .list_open_vm_migrations()
            .await?
            .into_iter()
            .map(|m| m.vm_id)
            .collect();
        let boot_time = match client.boot_time().await {
            Ok(b) => b,
            Err(e) => {
                warn!("Failed to read the boot time of host {}: {}", host_id, e);
                None
            }
        };
        let mut budget = SweepBudget::default();

        // Every VM here lives on the same node, so the host key scans share one
        // session instead of paying a handshake per guest.
        let mut host_ssh = HostSshSession::default();

        for vm in vms {
            self.handle_vm_state(
                state_map
                    .get(&vm.id)
                    .map(|s| s.clone())
                    .context("VM not found in bulk response"),
                &vm,
            )
            .await?;
            if let Some(state) = state_map.get(&vm.id) {
                self.reconcile_desired_state(
                    vm,
                    &state.state,
                    client.as_ref(),
                    migrating.contains(&vm.id),
                    boot_time,
                    &mut budget,
                )
                .await;
            }
            // Self-heal any DNS records that failed to create during spawn.
            self.reconcile_vm_dns(vm).await;
            // This sweep is the only pass that visits every VM, so capture has
            // to hang off it; the single-VM check only runs on customer action.
            self.capture_vm_ssh_host_keys(vm, &host, &mut host_ssh)
                .await;
        }
        Ok(())
    }

    /// Spawn a VM and send notifications
    async fn spawn_vm_internal(&self, vm: &Vm) -> Result<()> {
        if !self.ip_orders.gate_vm(vm).await? {
            info!(
                "VM {} is waiting for an IP address, not spawning yet",
                vm.id
            );
            return Ok(());
        }
        let provisioner = self.subscription_handler.vm_provisioner();
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;
        if let Err(e) = self.db.delete_vm_ip_wait(vm.id).await {
            warn!("Failed to clear the IP wait of VM {}: {}", vm.id, e);
        }

        // Log VM created
        if let Err(e) = self
            .vm_history_logger
            .log_vm_started(vm.id, None, None)
            .await
        {
            warn!("Failed to log VM {} creation: {}", vm.id, e);
        }

        let vm_ips = self.db.list_vm_ip_assignments(vm.id).await?;
        let image = self.db.get_os_image(vm.image_id).await?;
        let user = self.db.get_user(vm.user_id).await?;
        let resources = FullVmInfo::vm_resources(vm.id, self.db.clone()).await?;

        let ip_lines = vm_ips
            .iter()
            .map(|i| {
                if let Some(fwd) = &i.dns_forward {
                    format!("IP: {} ({})", i.ip, fwd)
                } else {
                    format!("IP: {}", i.ip)
                }
            })
            .collect::<Vec<String>>()
            .join("\n");
        let user_msg = format!(
            "Your VM #{} has been created!\n\nOS: {}\nCPU: {} vCPU\nRAM: {} GB\nDisk: {} GB\n{}",
            vm.id,
            image,
            resources.cpu,
            resources.memory / crate::GB,
            resources.disk_size / crate::GB,
            ip_lines,
        );
        let admin_msg = format!(
            "VM #{} has been created.\n\nOS: {}\nCPU: {} vCPU\nRAM: {} GB\nDisk: {} GB\n{}",
            vm.id,
            image,
            resources.cpu,
            resources.memory / crate::GB,
            resources.disk_size / crate::GB,
            ip_lines,
        );
        self.queue_notification(vm.user_id, user_msg, Some(format!("[VM{}] Created", vm.id)))
            .await;
        self.queue_admin_notification(admin_msg, Some(format!("[VM{}] Created", vm.id)))
            .await;
        Ok(())
    }

    pub async fn send(&self, job: WorkJob) -> Result<()> {
        self.work_commander.send(job).await?;
        Ok(())
    }

    pub fn spawn_job_interval(&self, job: WorkJob, interval: Duration) -> JoinHandle<()> {
        let sender = self.work_commander.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = sender.send(job.clone()).await {
                    error!("failed to send check vm: {}", e);
                }
                tokio::time::sleep(interval).await;
            }
        })
    }

    pub fn spawn_handler_loop(&self) -> JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = this.handle().await {
                    error!("Worker handler failed: {}", e);
                }
                error!("Worker thread exited!")
            }
        })
    }

    pub async fn check_vms(&self) -> Result<()> {
        // Check if enough time has passed since last check to prevent rapid back-to-back calls
        let last_check = self.get_last_check_vms().await?;
        let time_since_last_check = Utc::now().signed_duration_since(last_check);

        if time_since_last_check.num_seconds() < Self::CHECK_VMS_SECONDS as i64 {
            debug!(
                "Skipping CheckVms job - only {}s since last check (rate limit: {}s)",
                time_since_last_check.num_seconds(),
                Self::CHECK_VMS_SECONDS
            );
            return Ok(());
        }

        // Runs before the deletion pass below so a deposit found to be replaced
        // stops blocking its VM on this same sweep. Gates itself internally.
        if let Err(e) = self.check_conflicted_deposits().await {
            error!("Failed to check for replaced deposits: {}", e);
        }

        // check VM status from db vm list
        let db_vms = self.db.list_vms().await?;
        let provisioner = self.subscription_handler.vm_provisioner();

        // Group VMs by host for bulk checking
        let mut vms_by_host: HashMap<u64, Vec<&Vm>> = HashMap::new();
        let mut vms_to_delete = Vec::new();

        for vm in &db_vms {
            if vm.deleted {
                continue;
            }

            // A VM is "new" (never paid) if its subscription has never been set up.
            let Some(sub) = self
                .db
                .get_subscription_by_line_item_id(vm.subscription_line_item_id)
                .await
                .ok()
            else {
                warn!("Skipping VM{}, no subscription found (corrupted?)", vm.id);
                continue;
            };

            let vm_old_enough_to_delete = Utc::now() - sub.created > TimeDelta::hours(1);
            if vm_old_enough_to_delete && !sub.is_setup {
                vms_to_delete.push(vm);
            } else if sub.is_setup {
                vms_by_host.entry(vm.host_id).or_default().push(vm);
            }
        }

        let grace = onchain_unpaid_purge_grace(self.db.as_ref()).await;
        // Process deletions first
        for vm in vms_to_delete {
            // Re-read the subscription to guard against a race condition where a
            // payment was confirmed between the initial list_vms() snapshot and now.
            // Only proceed with deletion if the subscription is still not set up.
            let current_sub = match self
                .db
                .get_subscription_by_line_item_id(vm.subscription_line_item_id)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    error!(
                        "Failed to re-read subscription for VM {} before deletion: {}",
                        vm.id, e
                    );
                    self.queue_admin_notification(
                        format!(
                            "Failed to re-read subscription for VM {} before deletion:\n{}",
                            vm.id, e
                        ),
                        Some(format!("VM {} Pre-Deletion Read Failed", vm.id)),
                    )
                    .await;
                    continue;
                }
            };
            if current_sub.is_setup {
                info!("VM {} was paid since last check, skipping deletion", vm.id);
                continue;
            }
            // Skip deletion if there are still pending (unexpired) payments
            // outstanding, or an on-chain deposit was detected in the mempool
            // but has not confirmed yet (issue #194).
            let now = Utc::now();
            if self
                .db
                .list_vm_subscription_payments(vm.id)
                .await
                .map(|ps| {
                    ps.iter()
                        .any(|p| payment_blocks_unpaid_deletion(p, now, grace))
                })
                .unwrap_or(false)
            {
                info!(
                    "VM {} has pending or detected unpaid payments, skipping deletion",
                    vm.id
                );
                continue;
            }
            info!("Deleting unpaid VM {}", vm.id);
            // Never-paid (new) VMs carry no customer data, so purge them entirely
            // rather than leaving a soft-deleted row and orphaned subscription.
            if let Err(e) = provisioner.delete_vm(vm.id, true).await {
                error!("Failed to delete unpaid VM {}: {}", vm.id, e);
                self.queue_admin_notification(
                    format!("Failed to delete unpaid VM {}:\n{}", vm.id, e),
                    Some(format!("VM {} Deletion Failed", vm.id)),
                )
                .await
            }
        }

        // Now check VMs grouped by host
        for (host_id, vms) in vms_by_host {
            if let Err(e) = self.check_vms_on_host(host_id, &vms).await {
                error!("Failed to check VMs on host {}: {}", host_id, e);
            }
        }

        // Runs after the sweep that produced the numbers, and gates itself to
        // an hourly cadence internally.
        if let Err(e) = self.check_transfer_quotas().await {
            error!("Failed to check transfer quotas: {}", e);
        }

        self.set_last_check_vms(Utc::now()).await?;
        Ok(())
    }

    /// Percentages of a VM's monthly transfer allowance that trigger a warning.
    ///
    /// 80 is early enough to act on with most of the month's usage still ahead;
    /// 100 is the one that matters. Descending so the highest crossed threshold
    /// is the one reported — a VM that jumps from 50% to 105% between passes
    /// should be told it is over, not that it is at 80%.
    const TRANSFER_WARN_THRESHOLDS: [u8; 2] = [100, 80];

    /// How often the allowance check runs.
    ///
    /// Not every VM sweep: the sweep is every 30 seconds, the figures move
    /// slowly, and the check costs an aggregate query per metered VM.
    const CHECK_TRANSFER_SECONDS: i64 = 3600;

    /// How often unconfirmed deposits are checked for replacement.
    ///
    /// Costs an explorer lookup per input of every unconfirmed deposit, and a
    /// replaced transaction stays replaced, so there is nothing to be gained
    /// from asking more often.
    const CHECK_DEPOSITS_SECONDS: i64 = 3600;

    /// Key marking a warning as already sent, scoped to the VM, the quota month
    /// and the threshold.
    ///
    /// Month-scoped so a new month starts clean without anything having to
    /// expire or be swept, and threshold-scoped so crossing 80% does not
    /// suppress the later 100% warning.
    fn transfer_warned_key(vm_id: u64, period_start: NaiveDate, threshold: u8) -> String {
        format!("vm-transfer-warned:{vm_id}:{period_start}:{threshold}")
    }

    /// Warn customers whose VMs are at or past their monthly transfer
    /// allowance, and throttle or restore their NIC as they cross it.
    async fn check_transfer_quotas(&self) -> Result<()> {
        let last_check = self.get_last_check_transfer().await?;
        if Utc::now().signed_duration_since(last_check).num_seconds() < Self::CHECK_TRANSFER_SECONDS
        {
            return Ok(());
        }

        let (period_start, period_end) = quota_period(Utc::now().date_naive());

        // Allowances live on templates, and there are far fewer templates than
        // VMs, so they are resolved once here rather than per VM.
        let mut standard_quota: HashMap<u64, Option<u32>> = HashMap::new();
        for t in self.db.list_vm_templates().await? {
            standard_quota.insert(t.id, t.transfer_gb);
        }

        for vm in self.db.list_vms().await? {
            if vm.deleted {
                continue;
            }
            // A custom template is 1:1 with its VM, so unlike the standard ones
            // it cannot be pre-loaded and is fetched only for VMs that have one.
            let quota_gb = match (vm.template_id, vm.custom_template_id) {
                (Some(t), _) => standard_quota.get(&t).copied().flatten(),
                (_, Some(t)) => match self.db.get_custom_vm_template(t).await {
                    Ok(t) => t.transfer_gb,
                    Err(e) => {
                        warn!("Failed to load custom template for VM {}: {}", vm.id, e);
                        continue;
                    }
                },
                _ => None,
            };
            let over = match quota_gb.filter(|g| *g > 0) {
                Some(quota_gb) => {
                    match self
                        .check_vm_transfer_quota(&vm, quota_gb, period_start, period_end)
                        .await
                    {
                        Ok(over) => over,
                        Err(e) => {
                            warn!("Failed to check transfer quota for VM {}: {}", vm.id, e);
                            continue;
                        }
                    }
                }
                None => false,
            };

            if let Err(e) = self
                .sync_transfer_throttle(&vm, quota_gb, over, period_start)
                .await
            {
                warn!("Failed to sync transfer throttle for VM {}: {}", vm.id, e);
            }
        }

        self.set_last_check_transfer(Utc::now()).await?;
        Ok(())
    }

    fn transfer_throttle_key(vm_id: u64) -> String {
        format!("vm-transfer-throttled:{vm_id}")
    }

    /// Make sure the VM's NIC matches whether it is over its allowance.
    ///
    /// The key records what was last *applied* to the host, and only
    /// [`Self::configure_vm`] writes it, once the host has accepted the config.
    /// While the two disagree a reconfigure is queued on every pass, so a
    /// reconfigure that fails (and is dead-lettered) is retried an hour later
    /// instead of the VM being left at full speed with the throttle believed
    /// to be in place.
    async fn sync_transfer_throttle(
        &self,
        vm: &Vm,
        quota_gb: Option<u32>,
        over: bool,
        period_start: NaiveDate,
    ) -> Result<()> {
        let key = Self::transfer_throttle_key(vm.id);
        let applied = match self.kv.get(&key).await? {
            Some(v) => v.first() == Some(&1),
            None => {
                let previous_period = period_start.pred_opt().unwrap_or(period_start);
                lnvps_api_common::vm_over_transfer_quota(&self.db, vm.id, quota_gb, previous_period)
                    .await?
            }
        };
        if applied != over {
            info!(
                "{} network for VM {} (transfer allowance {})",
                if over { "Throttling" } else { "Restoring" },
                vm.id,
                if over { "exceeded" } else { "reset" }
            );
            self.work_commander
                .send(WorkJob::ConfigureVm {
                    vm_id: vm.id,
                    admin_user_id: None,
                })
                .await?;
        }
        Ok(())
    }

    /// Record the transfer throttle state a successful reconfigure put on the
    /// host, so [`Self::sync_transfer_throttle`] stops re-queuing it.
    async fn record_applied_transfer_throttle(&self, info: &FullVmInfo) {
        if let Err(e) = self
            .kv
            .store(
                &Self::transfer_throttle_key(info.vm.id),
                &[info.transfer_throttled as u8],
            )
            .await
        {
            warn!(
                "VM {} was reconfigured but its transfer throttle state was not recorded: {}",
                info.vm.id, e
            );
        }
    }

    /// Warn about one VM if it has crossed a threshold it has not been warned
    /// about this month. Returns whether it is over its allowance.
    async fn check_vm_transfer_quota(
        &self,
        vm: &Vm,
        quota_gb: u32,
        period_start: NaiveDate,
        period_end: NaiveDate,
    ) -> Result<bool> {
        let (_, bytes_out) = self
            .db
            .get_vm_traffic_total(vm.id, period_start, period_end)
            .await?;
        let over = lnvps_api_common::transfer_quota_exceeded(bytes_out, quota_gb);

        let quota_bytes = quota_gb as u64 * 1_000_000_000;
        let used_pct = (bytes_out as f64 / quota_bytes as f64 * 100.0) as u64;

        let Some(threshold) = Self::TRANSFER_WARN_THRESHOLDS
            .into_iter()
            .find(|t| used_pct >= *t as u64)
        else {
            return Ok(over);
        };

        let key = Self::transfer_warned_key(vm.id, period_start, threshold);
        if self.kv.get(&key).await?.is_some() {
            return Ok(over);
        }

        let used_gb = bytes_out as f64 / 1_000_000_000.0;
        let resets = period_end.succ_opt().unwrap_or(period_end);
        let message = if threshold >= 100 {
            format!(
                "VM {} has used {:.1} GB of its {} GB monthly outbound transfer allowance ({}%).\n\n\
                 Its network is now limited to {} Mbit/s. Full speed returns when the allowance \
                 resets on {}.",
                vm.id,
                used_gb,
                quota_gb,
                used_pct,
                lnvps_api_common::TRANSFER_THROTTLE_MBPS,
                resets
            )
        } else {
            format!(
                "VM {} has used {:.1} GB of its {} GB monthly outbound transfer allowance ({}%).\n\n\
                 Once it reaches 100% its network is limited to {} Mbit/s until the allowance \
                 resets on {}.",
                vm.id,
                used_gb,
                quota_gb,
                used_pct,
                lnvps_api_common::TRANSFER_THROTTLE_MBPS,
                resets
            )
        };

        self.queue_notification(
            vm.user_id,
            message,
            Some(format!(
                "VM {} transfer allowance {}% used",
                vm.id, used_pct
            )),
        )
        .await;

        // Marked only after the notification is queued, so a failure to queue
        // is retried on the next pass rather than silently suppressed.
        self.kv.store(&key, &[1u8]).await?;
        Ok(over)
    }

    pub async fn get_last_check_transfer(&self) -> Result<DateTime<Utc>> {
        let Some(v) = self.kv.get("worker-last-check-transfer").await? else {
            return Ok(DateTime::UNIX_EPOCH);
        };
        let timestamp = if v.len() == 8 {
            u64::from_le_bytes(v.as_slice().try_into()?)
        } else {
            0
        };
        Ok(DateTime::from_timestamp(timestamp as _, 0).unwrap_or(DateTime::UNIX_EPOCH))
    }

    pub async fn set_last_check_transfer(&self, ts: DateTime<Utc>) -> Result<()> {
        let t = ts.timestamp() as u64;
        self.kv
            .store("worker-last-check-transfer", &t.to_le_bytes())
            .await?;
        Ok(())
    }

    pub async fn get_last_check_deposits(&self) -> Result<DateTime<Utc>> {
        let Some(v) = self.kv.get("worker-last-check-deposits").await? else {
            return Ok(DateTime::UNIX_EPOCH);
        };
        let timestamp = if v.len() == 8 {
            u64::from_le_bytes(v.as_slice().try_into()?)
        } else {
            0
        };
        Ok(DateTime::from_timestamp(timestamp as _, 0).unwrap_or(DateTime::UNIX_EPOCH))
    }

    pub async fn set_last_check_deposits(&self, ts: DateTime<Utc>) -> Result<()> {
        let t = ts.timestamp() as u64;
        self.kv
            .store("worker-last-check-deposits", &t.to_le_bytes())
            .await?;
        Ok(())
    }

    /// Forget the deposit outpoint on unpaid on-chain payments whose deposit
    /// transaction can no longer confirm.
    ///
    /// A detected deposit blocks deletion of the resource it was meant to pay
    /// for, because confirmation can land long after the quote expires
    /// (issue #194). When the customer's wallet replaces that transaction with
    /// one that does not pay us, nothing ever arrives for the watched address
    /// and the block would last forever. Clearing `external_id` puts the
    /// payment back to plain unpaid, and the ordinary never-paid sweep then
    /// deletes the VM or subscription as it would have all along.
    ///
    /// Only quotes that have already expired are examined: inside the quote
    /// window, a transaction the explorer has not heard of is far more likely
    /// to have just been broadcast than to be dead.
    ///
    /// Nothing is settled or refunded here: if the deposit somehow does confirm
    /// later, it is still matched by receive address and credited.
    async fn check_conflicted_deposits(&self) -> Result<()> {
        let Some(explorer) = self.chain_explorer.clone() else {
            return Ok(());
        };
        let last_check = self.get_last_check_deposits().await?;
        let now = Utc::now();
        if now.signed_duration_since(last_check).num_seconds() < Self::CHECK_DEPOSITS_SECONDS {
            return Ok(());
        }

        let payments = self
            .db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        for mut payment in payments
            .into_iter()
            .filter(|p| !p.is_closed() && p.external_id.is_some() && p.expires < now)
        {
            let Some(deposit) = payment.external_id.as_deref().and_then(OutPoint::parse) else {
                continue;
            };
            match deposit_dead(explorer.as_ref(), &deposit.txid).await {
                Ok(Some(reason)) => {
                    info!(
                        "Deposit {} for payment {} cannot confirm ({:?}), clearing it",
                        deposit,
                        hex::encode(&payment.id),
                        reason
                    );
                    payment.external_id = None;
                    if let Err(e) = self.db.update_subscription_payment(&payment).await {
                        error!(
                            "Failed to clear dead deposit on payment {}: {}",
                            hex::encode(&payment.id),
                            e
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => warn!("Failed to check deposit {}: {}", deposit, e),
            }
        }

        self.set_last_check_deposits(Utc::now()).await?;
        Ok(())
    }

    async fn send_notification(
        &self,
        user_id: u64,
        message: String,
        title: Option<String>,
    ) -> Result<()> {
        let user = self.db.get_user(user_id).await?;
        let notification = Notification::new(title, message);
        for channel in &self.notification_channels {
            if !channel.wants(&user) {
                continue;
            }
            if let Err(e) = channel.send(&user, &notification).await {
                match e {
                    OpError::Fatal(e) => warn!(
                        "Permanent {} notification error for user {}, skipping: {}",
                        channel.name(),
                        user_id,
                        e
                    ),
                    OpError::Transient(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    async fn send_email_verification(
        &self,
        user_id: u64,
        verify_url: &str,
    ) -> Result<(), OpError<anyhow::Error>> {
        let user = self
            .db
            .get_user(user_id)
            .await
            .map_err(|e| OpError::Transient(anyhow::Error::from(e)))?;
        if user.email.is_empty() {
            return Ok(()); // No email, nothing to do
        }
        let Some(smtp) = self.settings.smtp.as_ref() else {
            return Ok(());
        };
        let plain_text = format!(
            "Please verify your email address by clicking the link below:\n\n{}",
            verify_url
        );
        let html_message = format!(
            r#"Please verify your email address by clicking the link below:<br><br><a href="{}">Verify Email Address</a>"#,
            verify_url
        );
        send_email(
            smtp,
            user.email.as_str(),
            "Verify your email address",
            &plain_text,
            Some(&html_message),
        )
        .await
    }

    async fn send_abuse_notice(
        &self,
        user_id: u64,
        subject: &str,
        message: &str,
        action_id: Option<u64>,
    ) -> Result<(), OpError<anyhow::Error>> {
        let user = self
            .db
            .get_user(user_id)
            .await
            .map_err(|e| OpError::Transient(anyhow::Error::from(e)))?;
        let mut delivered = false;
        if !user.email.is_empty()
            && let Some(smtp) = self.settings.smtp.as_ref()
        {
            send_email(smtp, user.email.as_str(), subject, message, None).await?;
            delivered = true;
        }
        let notification = Notification::new(Some(subject.to_string()), message.to_string());
        for channel in &self.notification_channels {
            if channel.name() == "email" || !channel.wants(&user) {
                continue;
            }
            match channel.send(&user, &notification).await {
                Ok(()) => delivered = true,
                Err(OpError::Fatal(e)) => warn!(
                    "Permanent {} abuse notice error for user {}: {}",
                    channel.name(),
                    user_id,
                    e
                ),
                Err(OpError::Transient(e)) => return Err(OpError::Transient(e)),
            }
        }
        if delivered && let Some(id) = action_id {
            self.db
                .set_abuse_action_notified(id)
                .await
                .map_err(|e| OpError::Transient(anyhow::Error::from(e)))?;
        } else if !delivered {
            warn!(
                "Abuse notice for user {} had no way to be delivered",
                user_id
            );
        }
        Ok(())
    }

    async fn queue_notification(&self, user_id: u64, message: String, title: Option<String>) {
        self.queue_notification_at(user_id, message, title, Utc::now())
            .await;
    }

    async fn queue_notification_at(
        &self,
        user_id: u64,
        message: String,
        title: Option<String>,
        now: DateTime<Utc>,
    ) {
        if !self
            .notification_guard
            .admit(user_id, title.as_deref(), now)
        {
            return;
        }
        if let Err(e) = self
            .work_commander
            .send(WorkJob::SendNotification {
                user_id,
                message,
                title,
            })
            .await
        {
            error!("Failed to queue notification: {}", e);
        }
    }

    /// Send a bulk message to the customers selected by `target`.
    ///
    /// Returns a one-line summary used as the job result (visible on the
    /// `/jobs/feedback` stream).
    async fn process_bulk_message(
        &self,
        subject: String,
        message: String,
        admin_user_id: u64,
        target: Option<BulkMessageTarget>,
    ) -> Result<String> {
        let target = target.unwrap_or_default();
        info!("Processing bulk message: '{}' target={:?}", subject, target);

        let recipients = self.db.get_bulk_message_recipients(&target).await?;
        let total_recipients = recipients.len();

        if total_recipients == 0 {
            info!("No recipients matched for bulk message '{}'", subject);
            let summary = format!("Bulk message '{}' matched no recipients", subject.trim());
            self.queue_notification(
                admin_user_id,
                summary.clone(),
                Some("Bulk Message Complete".to_string()),
            )
            .await;
            return Ok(summary);
        }

        // Users with no usable contact method are reported rather than
        // silently skipped: they are exactly the people a maintenance notice
        // fails to reach, and the admin needs to know who they are.
        let (reachable, unreachable): (Vec<_>, Vec<_>) = recipients
            .into_iter()
            .partition(|u| !u.contact_methods().is_empty());
        let skipped_count = unreachable.len();

        info!(
            "Sending bulk message to {} of {} matched recipients ({} unreachable)",
            reachable.len(),
            total_recipients,
            skipped_count
        );

        let mut sent_count = 0;
        let mut failed_count = 0;

        for customer in reachable {
            // Personalize the message with customer name if available
            let personalized_message = if let Some(ref name) = customer.billing_name {
                format!("Dear {},\n\n{}", name.as_str(), message)
            } else {
                format!("Dear Customer,\n\n{}", message)
            };

            // send_notification fans out over every channel the user wants
            // (email, NIP-17, Telegram, WhatsApp)
            match self
                .send_notification(customer.id, personalized_message, Some(subject.clone()))
                .await
            {
                Ok(_) => {
                    sent_count += 1;
                    info!("Bulk message sent to user ID: {}", customer.id);
                }
                Err(e) => {
                    failed_count += 1;
                    warn!(
                        "Failed to send bulk message to user ID {}: {}",
                        customer.id, e
                    );
                }
            }
        }

        let summary = format!(
            "Bulk message '{}' completed. Sent: {}, Failed: {}, Unreachable: {}, Matched: {}",
            subject.trim(),
            sent_count,
            failed_count,
            skipped_count,
            total_recipients
        );
        info!("{}", summary);

        let mut admin_report = format!(
            "Bulk message '{}' completed.\nSent: {}\nFailed: {}\nUnreachable (no contact method): {}\nMatched recipients: {}",
            subject, sent_count, failed_count, skipped_count, total_recipients
        );
        if !unreachable.is_empty() {
            admin_report.push_str("\n\nUsers with no contact method (not messaged):\n");
            for user in &unreachable {
                admin_report.push_str(&format!("- user #{}\n", user.id));
            }
        }

        self.queue_notification(
            admin_user_id,
            admin_report,
            Some("Bulk Message Complete".to_string()),
        )
        .await;

        Ok(summary)
    }

    async fn queue_admin_notification(&self, message: String, title: Option<String>) {
        if let Err(e) = self
            .work_commander
            .send(WorkJob::SendAdminNotification { message, title })
            .await
        {
            warn!("Failed to send admin notification: {}", e);
        }
    }

    async fn after_cross_host_migration(
        &self,
        source_host_id: u64,
        outcome: &crate::provisioner::MigrationOutcome,
    ) {
        let vm = &outcome.vm;
        for host_id in [source_host_id, vm.host_id] {
            let Ok(host) = self.db.get_host(host_id).await else {
                continue;
            };
            let Some(node_id) = host.marketplace_node_id else {
                continue;
            };
            let pool = async {
                let node = self.db.get_marketplace_node(node_id).await?;
                let tunnel = self
                    .db
                    .get_tunnel(node.tunnel_id.context("node has no tunnel")?)
                    .await?;
                tunnel.pool_id.context("tunnel has no pool")
            }
            .await;
            match pool {
                Ok(pool_id) => {
                    if let Err(e) = self
                        .work_commander
                        .send(WorkJob::SyncTunnelPool { pool_id })
                        .await
                    {
                        warn!("Failed to queue tunnel route refresh for pool {pool_id}: {e}");
                    }
                }
                Err(e) => warn!("No tunnel routes to refresh for node {node_id}: {e:#}"),
            }
        }

        if !outcome.reassigned.is_empty() {
            let lines = outcome
                .reassigned
                .iter()
                .map(|r| {
                    format!(
                        "{} is now {}",
                        r.old_ip,
                        r.new_ip.as_deref().unwrap_or("removed")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            self.queue_notification(
                vm.user_id,
                format!(
                    "Your VM #{} has been moved to a new location and its IP addresses changed:\n\n{}\n\n\
                     Update any DNS records or firewall rules that point at the old addresses.",
                    vm.id, lines
                ),
                Some(format!("[VM{}] IP addresses changed", vm.id)),
            )
            .await;
        }

        let mut notes = Vec::new();
        if let Some(p) = &outcome.needs_attention {
            notes.push(format!("Needs attention: {p}"));
        }
        if outcome.source_retained {
            notes.push(format!(
                "The stopped copy on host {source_host_id} is kept and must be deleted by hand once the VM is confirmed healthy"
            ));
        }
        if let Ok(src) = self.db.get_host(source_host_id).await
            && src.marketplace_node_id.is_some()
        {
            notes.push(format!(
                "Host {source_host_id} is a marketplace node: its operator no longer earns a share of this VM"
            ));
        }
        if outcome.migration_id.is_some() && !notes.is_empty() {
            self.queue_admin_notification(
                format!(
                    "VM {} moved to host {}.\n\n{}",
                    vm.id,
                    vm.host_id,
                    notes.join("\n")
                ),
                Some(format!("VM {} Migration", vm.id)),
            )
            .await;
        }
    }

    async fn patch_host(&self, host: &mut VmHost) -> Result<()> {
        if host.kind == VmHostKind::Dummy {
            return Ok(());
        }
        let client = match get_host_client(&self.db, host, &self.settings.provisioner_config).await
        {
            Ok(h) => h,
            Err(e) => bail!("Failed to get host client: {} {}", host.name, e),
        };
        let info = client.get_info().await?;
        let needs_update = info.cpu != host.cpu || info.memory != host.memory;
        if needs_update {
            host.cpu = info.cpu;
            host.memory = info.memory;
            self.db.update_host(host).await?;
            info!(
                "Updated host {}: cpu={}, memory={}",
                host.name, host.cpu, host.memory
            );
        }

        self.reconcile_host_disks(host, &info.disks).await?;

        // A marketplace node reports its own hardware over the control API. It
        // has no SSH account to give LNVPS and no reason to — the detection is
        // the same code, running on the machine that knows the answer.
        if host.kind == VmHostKind::MarketplaceNode {
            if let Err(e) = self.read_node_inventory(host).await {
                warn!("Failed to read inventory from node {}: {:?}", host.name, e);
            }
        } else {
            // Run host-info utility to detect CPU/GPU features (only if binary exists)
            match get_host_info_path() {
                Some(p) if p.exists() => {
                    if let Err(e) = self.run_host_info(host).await {
                        warn!("Failed to run host-info on {}: {:?}", host.name, e);
                    }
                }
                _ => {
                    warn!(
                        "Host-info detection disabled: binary not found (expected at {:?})",
                        get_host_info_path()
                    );
                }
            }
        }

        self.patch_host_vms(host, client.as_ref()).await
    }

    /// Bring `vm_host_disk` in line with the pools the host reports.
    async fn reconcile_host_disks(
        &self,
        host: &VmHost,
        reported: &[lnvps_api_common::host::VmHostDiskInfo],
    ) -> Result<()> {
        let mut host_disks = self.db.list_host_disks(host.id).await?;
        for disk in reported {
            if let Some(hd) = host_disks.iter_mut().find(|d| d.name == disk.name) {
                if hd.size != disk.size {
                    hd.size = disk.size;
                    self.db.update_host_disk(hd).await?;
                    info!(
                        "Updated host disk {}: size={},type={},interface={}",
                        hd.name, hd.size, hd.kind, hd.interface
                    );
                }
            } else if host.kind == VmHostKind::MarketplaceNode {
                // A marketplace node's pools are the ones its own daemon
                // created, so every pool it exposes is ours to sell and there
                // is no admin to map them by hand — a node is enrolled by its
                // operator, and approval is the gate. On an LNVPS-owned host
                // the opposite holds: `local` and `backups` are pools nobody
                // means to sell, so those still only warn.
                //
                // Type and interface are not in what libvirt reports about a
                // pool, and the capacity is the filesystem's. Both are what an
                // admin edits afterwards; the row exists so the node can be
                // placed on at all.
                let mut new_disk = VmHostDisk {
                    id: 0,
                    host_id: host.id,
                    name: disk.name.clone(),
                    size: disk.size,
                    kind: DiskType::SSD,
                    interface: DiskInterface::PCIe,
                    enabled: true,
                };
                new_disk.id = self.db.create_host_disk(&new_disk).await?;
                info!(
                    "Imported host disk {} on {}: size={},type={},interface={}",
                    new_disk.name, host.name, new_disk.size, new_disk.kind, new_disk.interface
                );
                host_disks.push(new_disk);
            } else {
                warn!("Un-mapped host disk {}", disk.name);
            }
        }
        Ok(())
    }

    /// Re-apply config and firewall to every live VM on a host.
    async fn patch_host_vms(
        &self,
        host: &VmHost,
        client: &dyn lnvps_api_common::host::VmHostClient,
    ) -> Result<()> {
        let vms = self.db.list_vms_on_host(host.id).await?;
        for vm in &vms {
            // Sweep up orphaned/unused disks for every live VM. Repeated
            // reinstalls can leave Proxmox `unused[n]` disks attached which
            // accumulate over time; this only removes detached disks and never
            // touches the live primary disk.
            if !vm.deleted {
                if let Err(e) = client.delete_unused_disks(vm).await {
                    warn!("Failed to delete unused disks for VM {}: {}", vm.id, e);
                }
            }

            if !vm.deleted
                && self
                    .vm_expires(vm)
                    .await
                    .map(|e| e > Utc::now())
                    .unwrap_or(false)
            {
                info!("Patching VM {} on host {}", vm.id, host.name);
                match FullVmInfo::load(vm.id, self.db.clone()).await {
                    Ok(vm_config) => {
                        // Re-apply the VM config when what's on the host no
                        // longer matches the database (e.g. template upgrades
                        // or manual edits on the hypervisor).
                        match client.patch_config(&vm_config).await {
                            Ok(drift) if !drift.is_empty() => {
                                info!(
                                    "Re-configured VM {} on host {} (drift: {})",
                                    vm.id,
                                    host.name,
                                    drift.join(", ")
                                );
                            }
                            Ok(_) => {}
                            Err(e) => {
                                warn!("Failed to patch config for VM {}: {}", vm.id, e);
                            }
                        }
                        if let Err(e) = client.patch_firewall(&vm_config).await {
                            warn!("Failed to patch firewall for VM {}: {}", vm.id, e);
                        }
                    }
                    Err(e) => {
                        warn!("Failed to load VM config for VM {}: {}", vm.id, e);
                    }
                }
            }
        }

        Ok(())
    }

    /// Install and run lnvps-host-info on a host to detect CPU/GPU features
    async fn run_host_info(&self, host: &mut VmHost) -> Result<()> {
        // Check if SSH credentials are configured
        let ssh_key = match &host.ssh_key {
            Some(key) => key.as_str().to_string(),
            None => {
                warn!(
                    "No SSH key configured for host {}, skipping host-info",
                    host.name
                );
                return Ok(());
            }
        };
        let ssh_user = host.ssh_user.as_deref().unwrap_or("root");

        // Extract hostname/IP from the host.ip field (may be a URL like https://1.2.3.4:8006/)
        let ssh_host = lnvps_api_common::host::extract_host_from_url(&host.ip);

        // Connect to host via SSH
        let mut ssh = SshClient::new();
        ssh.connect_with_key((ssh_host.as_str(), 22), ssh_user, &ssh_key)
            .await
            .with_context(|| {
                format!(
                    "Failed to SSH connect to host {} ({}@{}:22)",
                    host.name, ssh_user, ssh_host
                )
            })?;

        // Detect the host's architecture via uname -m
        let (exit_code, arch_output) = ssh
            .execute("uname -m")
            .await
            .with_context(|| format!("Failed to detect architecture on host {}", host.name))?;

        if exit_code != 0 {
            bail!(
                "uname -m failed with exit code {} on {}",
                exit_code,
                host.name
            );
        }

        let remote_arch = match arch_output.trim() {
            "x86_64" | "amd64" => CpuArch::X86_64,
            "aarch64" | "arm64" => CpuArch::ARM64,
            other => {
                warn!(
                    "Unknown architecture '{}' on host {}, skipping host-info",
                    other, host.name
                );
                return Ok(());
            }
        };

        // Select the correct binary based on the detected architecture
        let binary_path = get_host_info_path_for_arch(remote_arch)
            .with_context(|| "Failed to get host-info binary path")?;

        // Check if the binary exists for this architecture
        if !binary_path.exists() {
            warn!(
                "Host-info binary for {:?} not found at {:?}, skipping host {}",
                remote_arch, binary_path, host.name
            );
            return Ok(());
        }

        // Read the local binary
        let binary_data = std::fs::read(&binary_path)
            .with_context(|| format!("Failed to read host-info binary from {:?}", binary_path))?;

        // Upload the binary
        ssh.scp_upload(&binary_data, Path::new(HOST_INFO_REMOTE_PATH), 0o755)
            .await
            .with_context(|| format!("Failed to upload host-info to {}", host.name))?;

        info!("Uploaded host-info to {}", host.name);

        // Execute the binary and capture output
        let (exit_code, output) = ssh
            .execute(HOST_INFO_REMOTE_PATH)
            .await
            .with_context(|| format!("Failed to execute host-info on {}", host.name))?;

        if exit_code != 0 {
            bail!(
                "host-info exited with code {} on {}: {}",
                exit_code,
                host.name,
                output
            );
        }

        // Parse the JSON output
        let host_info: HostInfoOutput = serde_json::from_str(&output)
            .with_context(|| format!("Failed to parse host-info output from {}", host.name))?;

        // Update host with detected features
        let cpu_mfg = match host_info.cpu_mfg.as_str() {
            "intel" => CpuMfg::Intel,
            "amd" => CpuMfg::Amd,
            "apple" => CpuMfg::Apple,
            _ => CpuMfg::Unknown,
        };

        let cpu_arch = match host_info.cpu_arch.as_str() {
            "x86_64" => CpuArch::X86_64,
            "arm64" => CpuArch::ARM64,
            _ => CpuArch::Unknown,
        };

        // Parse CPU features
        let cpu_features: Vec<CpuFeature> = host_info
            .cpu_features
            .iter()
            .filter_map(|f| f.parse().ok())
            .collect();

        self.store_cpu_info(host, cpu_mfg, cpu_arch, cpu_features)
            .await
    }

    /// Read a marketplace node's own hardware report, over the tunnel.
    async fn read_node_inventory(&self, host: &mut VmHost) -> Result<()> {
        let control = self
            .settings
            .node_control
            .as_ref()
            .context("No marketplace control key is configured, so nodes cannot be called")?;
        let node_id = host
            .marketplace_node_id
            .context("Host is a marketplace node with no node behind it")?;
        let node = self.db.get_marketplace_node(node_id).await?;
        let status = control.status(&node, host).await?;

        let cpu = status.inventory.cpu;
        let cpu_mfg = CpuMfg::from_str(&cpu.mfg).unwrap_or(CpuMfg::Unknown);
        let cpu_arch = CpuArch::from_str(&cpu.arch).unwrap_or(CpuArch::Unknown);
        let cpu_features: Vec<CpuFeature> =
            cpu.features.iter().filter_map(|f| f.parse().ok()).collect();

        self.store_cpu_info(host, cpu_mfg, cpu_arch, cpu_features)
            .await
    }

    /// Write detected CPU facts to the host, if they changed.
    async fn store_cpu_info(
        &self,
        host: &mut VmHost,
        cpu_mfg: CpuMfg,
        cpu_arch: CpuArch,
        cpu_features: Vec<CpuFeature>,
    ) -> Result<()> {
        let features_changed = host.cpu_mfg != cpu_mfg
            || host.cpu_arch != cpu_arch
            || host.cpu_features.0 != cpu_features;

        if features_changed {
            host.cpu_mfg = cpu_mfg;
            host.cpu_arch = cpu_arch;
            host.cpu_features = cpu_features.into();
            self.db.update_host(host).await?;
            info!(
                "Updated host {} CPU info: mfg={:?}, arch={:?}, features={:?}",
                host.name, host.cpu_mfg, host.cpu_arch, host.cpu_features
            );
        }

        Ok(())
    }

    /// Check if a domain has a DNS record pointing to the configured nostr hostname or resolves to the same IP
    async fn check_domain_dns(&self, domain: &str) -> Result<bool> {
        let Some(expected_hostname) = &self.settings.nostr_hostname else {
            warn!("No nostr hostname configured, skipping DNS record check");
            return Ok(false);
        };

        // Create a resolver using system configuration
        let resolver = TokioResolver::builder_tokio()?.build()?;

        // Resolve both domain and expected hostname to IP addresses
        // lookup_ip automatically follows DNS records to get final IPs
        debug!(
            "Checking IP resolution for {} vs {}",
            domain, expected_hostname
        );

        // Resolve our expected hostname to IP addresses
        let expected_ips = match resolver.lookup_ip(expected_hostname).await {
            Ok(ips) => {
                let ip_addrs: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
                debug!(
                    "Expected hostname {} resolves to IPs: {:?}",
                    expected_hostname, ip_addrs
                );
                ip_addrs
            }
            Err(e) => {
                debug!(
                    "Failed to resolve expected hostname {} to IP: {}",
                    expected_hostname, e
                );
                return Ok(false);
            }
        };

        // Resolve the domain to IP addresses (follows DNS records automatically)
        match resolver.lookup_ip(domain).await {
            Ok(domain_ips) => {
                let domain_ip_addrs: Vec<String> =
                    domain_ips.iter().map(|ip| ip.to_string()).collect();
                debug!("Domain {} resolves to IPs: {:?}", domain, domain_ip_addrs);

                // Check if any of the domain's IPs match any of our expected IPs
                for domain_ip in &domain_ip_addrs {
                    if expected_ips.contains(domain_ip) {
                        debug!(
                            "Domain {} IP check: {} matches expected hostname {} (matches: true)",
                            domain, domain_ip, expected_hostname
                        );
                        return Ok(true);
                    }
                }

                debug!(
                    "Domain {} IP check: no IP overlap with expected hostname {} (matches: false)",
                    domain, expected_hostname
                );
                Ok(false)
            }
            Err(e) => {
                debug!("DNS IP lookup error for {}: {}", domain, e);
                Ok(false)
            }
        }
    }

    /// Check if a domain can be activated via path-based activation
    /// by fetching the activation URL and verifying the response is valid NIP-05 JSON
    /// with an empty `names` map (indicating the hash was recognised by the server).
    async fn check_path_activation(&self, domain: &lnvps_db::NostrDomain) -> Result<bool> {
        let Some(activation_hash) = &domain.activation_hash else {
            debug!("Domain {} has no activation hash", domain.name);
            return Ok(false);
        };

        // Build the activation URL: http://<domain>/.well-known/nostr.json?name=<hash>
        let activation_url = format!(
            "http://{}/.well-known/nostr.json?name={}",
            domain.name, activation_hash
        );

        debug!(
            "Checking path activation for domain {} at {}",
            domain.name, activation_url
        );

        match self.http_client.get(&activation_url).send().await {
            Ok(response) => {
                if !response.status().is_success() {
                    debug!(
                        "Path activation check failed for domain {} - got status {}",
                        domain.name,
                        response.status()
                    );
                    return Ok(false);
                }
                // Verify the body is valid NIP-05 JSON with an empty `names` map.
                // The lnvps_nostr server returns `{"names":{},"relays":{}}` when
                // the activation hash matches, rather than a real handle lookup.
                match response.json::<serde_json::Value>().await {
                    Ok(body) => {
                        let names_empty = body
                            .get("names")
                            .and_then(|n| n.as_object())
                            .map(|m| m.is_empty())
                            .unwrap_or(false);
                        if names_empty {
                            debug!("Path activation check succeeded for domain {}", domain.name);
                            Ok(true)
                        } else {
                            debug!(
                                "Path activation check failed for domain {} - unexpected body",
                                domain.name
                            );
                            Ok(false)
                        }
                    }
                    Err(e) => {
                        debug!(
                            "Path activation check failed for domain {} - invalid JSON: {}",
                            domain.name, e
                        );
                        Ok(false)
                    }
                }
            }
            Err(e) => {
                debug!(
                    "Path activation check failed for domain {} - error: {}",
                    domain.name, e
                );
                Ok(false)
            }
        }
    }

    /// Check all nostr domains for DNS records - enable disabled domains with DNS records, disable active domains without DNS records
    async fn check_nostr_domains(&self) -> Result<()> {
        let Some(expected_hostname) = &self.settings.nostr_hostname else {
            info!("No nostr hostname configured, skipping nostr domain DNS record checks");
            return Ok(());
        };

        info!(
            "Checking all nostr domains for DNS records or A record IP matches pointing to {}",
            expected_hostname
        );

        // Get all domains in a single query
        let all_domains = self.db.list_all_domains().await?;
        info!("Found {} total nostr domains to check", all_domains.len());

        let mut domains_activated = Vec::new();
        let mut domains_deactivated = Vec::new();
        let mut domains_deleted = Vec::new();

        for domain in &all_domains {
            // Check both DNS and path-based activation
            let has_dns_record = match self.check_domain_dns(&domain.name).await {
                Ok(result) => result,
                Err(e) => {
                    error!("DNS check error for {}: {}", domain.name, e);
                    false
                }
            };

            let has_path_activation = match self.check_path_activation(domain).await {
                Ok(result) => result,
                Err(e) => {
                    error!("Path activation check error for {}: {}", domain.name, e);
                    false
                }
            };

            // If domain is disabled but has either DNS or path activation, enable it
            if !domain.enabled && (has_dns_record || has_path_activation) {
                if has_dns_record {
                    info!(
                        "Domain {} has DNS record pointing to {} - activating with HTTPS",
                        domain.name, expected_hostname
                    );

                    // Enable the domain with HTTPS support (DNS-based activation)
                    match self.db.enable_domain_with_https(domain.id).await {
                        Ok(()) => {
                            info!(
                                "Successfully enabled domain {} (ID: {}) with HTTPS",
                                domain.name, domain.id
                            );
                            domains_activated.push(&domain.name);

                            // Send notification to the domain owner
                            let notification_message = format!(
                                "Your nostr domain '{}' has been automatically activated with HTTPS! \n\n\
                                We detected that you've set up the required DNS record pointing to {}. \
                                Your domain is now active with SSL/TLS encryption and ready to use for nostr addresses.",
                                domain.name, expected_hostname
                            );

                            self.queue_notification(
                                domain.owner_id,
                                notification_message,
                                Some(format!("Nostr Domain '{}' Activated (HTTPS)", domain.name)),
                            )
                            .await;
                        }
                        Err(e) => {
                            error!(
                                "Failed to enable domain {} (ID: {}) with HTTPS: {}",
                                domain.name, domain.id, e
                            );

                            self.queue_admin_notification(
                                format!("Failed to enable domain '{}' (ID: {}) with HTTPS despite DNS record: {}",
                                        domain.name, domain.id, e),
                                Some(format!("Domain Activation Failed: {}", domain.name)),
                            ).await;
                        }
                    }
                } else {
                    // Path activation only (HTTP-only)
                    info!(
                        "Domain {} has path activation - activating as HTTP-only",
                        domain.name
                    );

                    match self.db.enable_domain_http_only(domain.id).await {
                        Ok(()) => {
                            info!(
                                "Successfully enabled domain {} (ID: {}) as HTTP-only",
                                domain.name, domain.id
                            );
                            domains_activated.push(&domain.name);

                            // Send notification to the domain owner
                            let notification_message = format!(
                                "Your nostr domain '{}' has been activated (HTTP-only)! \n\n\
                                We detected that the activation path is accessible. \
                                Your domain is now active for nostr addresses. \
                                To enable HTTPS, please set up a DNS record pointing to {}.",
                                domain.name, expected_hostname
                            );

                            self.queue_notification(
                                domain.owner_id,
                                notification_message,
                                Some(format!("Nostr Domain '{}' Activated (HTTP)", domain.name)),
                            )
                            .await;
                        }
                        Err(e) => {
                            error!(
                                "Failed to enable domain {} (ID: {}) as HTTP-only: {}",
                                domain.name, domain.id, e
                            );

                            self.queue_admin_notification(
                                format!("Failed to enable domain '{}' (ID: {}) as HTTP-only despite path activation: {}",
                                        domain.name, domain.id, e),
                                Some(format!("Domain Activation Failed: {}", domain.name)),
                            ).await;
                        }
                    }
                }
            }
            // If domain is active but has no DNS record and no path activation, deactivate it
            else if domain.enabled && !has_dns_record && !has_path_activation {
                info!(
                    "Domain {} no longer has DNS record or path activation - deactivating domain",
                    domain.name
                );

                // Disable the domain in the database
                match self.db.disable_domain(domain.id).await {
                    Ok(()) => {
                        info!(
                            "Successfully disabled domain {} (ID: {})",
                            domain.name, domain.id
                        );
                        domains_deactivated.push(&domain.name);

                        // Send notification to the domain owner
                        let notification_message = format!(
                            "Your nostr domain '{}' has been automatically deactivated. \n\n\
                            We detected that the required DNS record or path activation is no longer available. \
                            To reactivate your domain, please ensure your DNS record is correctly set up or path activation is available.",
                            domain.name
                        );

                        self.queue_notification(
                            domain.owner_id,
                            notification_message,
                            Some(format!("Nostr Domain '{}' Deactivated", domain.name)),
                        )
                        .await;
                    }
                    Err(e) => {
                        error!(
                            "Failed to disable domain {} (ID: {}): {}",
                            domain.name, domain.id, e
                        );

                        // Send admin notification about the failure
                        self.queue_admin_notification(
                            format!("Failed to disable domain '{}' (ID: {}) despite missing DNS/path: {}",
                                    domain.name, domain.id, e),
                            Some(format!("Domain Deactivation Failed: {}", domain.name)),
                        ).await;
                    }
                }
            }
            // If domain is HTTP-only but now has DNS, upgrade to HTTPS
            else if domain.enabled && domain.http_only && has_dns_record {
                info!(
                    "Domain {} is HTTP-only but now has DNS - upgrading to HTTPS",
                    domain.name
                );

                match self.db.enable_domain_with_https(domain.id).await {
                    Ok(()) => {
                        info!(
                            "Successfully upgraded domain {} (ID: {}) to HTTPS",
                            domain.name, domain.id
                        );

                        // Send notification to the domain owner
                        let notification_message = format!(
                            "Your nostr domain '{}' has been upgraded to HTTPS! \n\n\
                            We detected that you've set up the required DNS record pointing to {}. \
                            Your domain now has SSL/TLS encryption enabled.",
                            domain.name, expected_hostname
                        );

                        self.queue_notification(
                            domain.owner_id,
                            notification_message,
                            Some(format!("Nostr Domain '{}' Upgraded to HTTPS", domain.name)),
                        )
                        .await;
                    }
                    Err(e) => {
                        error!(
                            "Failed to upgrade domain {} (ID: {}) to HTTPS: {}",
                            domain.name, domain.id, e
                        );

                        self.queue_admin_notification(
                            format!(
                                "Failed to upgrade domain '{}' (ID: {}) to HTTPS: {}",
                                domain.name, domain.id, e
                            ),
                            Some(format!("Domain HTTPS Upgrade Failed: {}", domain.name)),
                        )
                        .await;
                    }
                }
            }
            // Domain status is correct - no change needed
            else if domain.enabled && (has_dns_record || has_path_activation) {
                debug!(
                    "Domain {} is correctly active (DNS: {}, Path: {}, HTTP-only: {})",
                    domain.name, has_dns_record, has_path_activation, domain.http_only
                );
            } else if !domain.enabled && !has_dns_record && !has_path_activation {
                debug!(
                    "Domain {} is correctly inactive without DNS or path activation",
                    domain.name
                );

                // Check if domain has been disabled for more than 1 week - if so, delete it
                let one_week_ago = Utc::now().sub(Days::new(7));
                if domain.last_status_change < one_week_ago {
                    info!(
                        "Domain {} has been disabled for more than 1 week (since {}) - deleting domain",
                        domain.name, domain.last_status_change
                    );

                    // Delete the domain
                    match self.db.delete_domain(domain.id).await {
                        Ok(()) => {
                            info!(
                                "Successfully deleted domain {} (ID: {})",
                                domain.name, domain.id
                            );
                            domains_deleted.push(&domain.name);

                            // Send notification to the domain owner
                            let notification_message = format!(
                                "Your nostr domain '{}' has been permanently deleted. \n\n\
                                The domain was disabled for more than 1 week without the required DNS record or path activation. \
                                If you wish to use this domain again, you will need to register it again.",
                                domain.name
                            );

                            self.queue_notification(
                                domain.owner_id,
                                notification_message,
                                Some(format!("Nostr Domain '{}' Deleted", domain.name)),
                            )
                            .await;
                        }
                        Err(e) => {
                            error!(
                                "Failed to delete domain {} (ID: {}): {}",
                                domain.name, domain.id, e
                            );

                            // Send admin notification about the failure
                            self.queue_admin_notification(
                                format!("Failed to delete old disabled domain '{}' (ID: {}) that was disabled since {}: {}",
                                        domain.name, domain.id, domain.last_status_change, e),
                                Some(format!("Domain Deletion Failed: {}", domain.name)),
                            ).await;
                        }
                    }
                }
            }
        }

        // Send single admin notification with summary of all changes
        if !domains_activated.is_empty()
            || !domains_deactivated.is_empty()
            || !domains_deleted.is_empty()
        {
            let mut message_parts = Vec::new();

            if !domains_activated.is_empty() {
                message_parts.push(format!(
                    "ACTIVATED {} domains with DNS record entries pointing to {}:\n{}",
                    domains_activated.len(),
                    expected_hostname,
                    domains_activated
                        .iter()
                        .map(|s| format!("  • {}", s))
                        .collect::<Vec<String>>()
                        .join("\n")
                ));
            }

            if !domains_deactivated.is_empty() {
                message_parts.push(format!(
                    "DEACTIVATED {} domains without DNS record entries pointing to {}:\n{}",
                    domains_deactivated.len(),
                    expected_hostname,
                    domains_deactivated
                        .iter()
                        .map(|s| format!("  • {}", s))
                        .collect::<Vec<String>>()
                        .join("\n")
                ));
            }

            if !domains_deleted.is_empty() {
                message_parts.push(format!(
                    "DELETED {} domains that were disabled for more than 1 week:\n{}",
                    domains_deleted.len(),
                    domains_deleted
                        .iter()
                        .map(|s| format!("  • {}", s))
                        .collect::<Vec<String>>()
                        .join("\n")
                ));
            }

            let message = format!(
                "Nostr Domain Status Changes:\n\n{}",
                message_parts.join("\n\n")
            );

            info!("{}", message.replace('\n', " | "));
            self.queue_admin_notification(message, Some("Nostr Domains Status Update".to_string()))
                .await;
        } else {
            info!(
                "No nostr domain changes required - all domains have correct DNS configuration and no old disabled domains to delete"
            );
        }

        Ok(())
    }

    async fn try_job(&self, job: &WorkJob) -> Result<Option<String>> {
        info!("Starting job: {}", job);
        match job {
            WorkJob::PatchHost { host_id } => {
                let mut host = self.db.get_host(*host_id).await?;
                info!("Patching host {}", host.name);
                self.patch_host(&mut host).await?;
            }
            WorkJob::PatchHosts => {
                let mut hosts = self.reconcile_hosts().await?;
                let total = hosts.len();
                let mut failed = 0usize;
                for host in &mut hosts {
                    info!("Patching host {}", host.name);
                    // Each host is an independent hypervisor, so one that is
                    // unreachable or misconfigured must not stop the sweep
                    // before the hosts after it in the list — which it did,
                    // silently, for as long as that host stayed broken. The
                    // per-host `PatchHost { host_id }` still reports its
                    // failure: that one is tied to a waiting admin request.
                    if let Err(e) = self.patch_host(host).await {
                        failed += 1;
                        warn!("Failed to patch host {}: {}", host.name, e);
                    }
                }
                if failed > 0 {
                    warn!("Patched hosts with {}/{} failures", failed, total);
                }
            }
            WorkJob::CheckVm { vm_id } => {
                let vm = self.db.get_vm(*vm_id).await?;
                self.check_vm(&vm).await?;
            }
            // Addressed to an operator, not to this worker: it is published to
            // a per-cluster stream (#254) and only reaches here if someone
            // sends it to the general queue by mistake. Nothing to do — the
            // operator's own poll is the backstop either way.
            WorkJob::ReconcileAppDeployment { deployment_id } => {
                warn!(
                    "Ignoring ReconcileAppDeployment({deployment_id}) on the worker queue: it \
                     belongs on the deployment's app-cluster stream"
                );
            }
            WorkJob::ApplySubscriptionPayment { payment_id } => {
                self.apply_subscription_payment(payment_id).await?;
            }
            WorkJob::RefreshSanctionsLists => {
                self.refresh_sanctions_lists().await?;
            }
            WorkJob::RescreenHeldDeposits => {
                let released = self.deposits.rescreen_unscreened_deposits().await?;
                if released > 0 {
                    info!(
                        "Released {} deposits held only for want of screening",
                        released
                    );
                }
            }
            WorkJob::ReleaseHeldDeposit { payment_ref } => {
                self.deposits.release_held_deposit(payment_ref).await?;
            }
            WorkJob::SpawnVm { vm_id } => {
                let vm = self.db.get_vm(*vm_id).await?;
                if vm.mac_address == "ff:ff:ff:ff:ff:ff" {
                    // VM has never been provisioned on the host — spawn it now.
                    self.spawn_vm_internal(&vm).await?;
                } else {
                    // VM already exists (a prior SpawnVm succeeded).
                    // Just sync its state into the cache.
                    self.check_vm(&vm).await?;
                }
            }
            WorkJob::SendNotification {
                user_id,
                message,
                title,
            } => {
                self.send_notification(*user_id, message.clone(), title.clone())
                    .await?;
            }
            WorkJob::SendAdminNotification { message, title } => {
                // Look up all admin users and queue individual notifications
                match self.db.list_admin_user_ids().await {
                    Ok(admin_ids) => {
                        if admin_ids.is_empty() {
                            warn!("No admin users found to send notification to");
                        } else {
                            info!("Sending admin notification to {} admin(s)", admin_ids.len());
                            for admin_id in admin_ids {
                                self.queue_notification(admin_id, message.clone(), title.clone())
                                    .await;
                            }
                        }
                    }
                    Err(e) => {
                        error!("Failed to list admin users: {}", e);
                    }
                }
            }
            WorkJob::BulkMessage {
                subject,
                message,
                admin_user_id,
                target,
            } => {
                let summary = self
                    .process_bulk_message(
                        subject.clone(),
                        message.clone(),
                        *admin_user_id,
                        target.clone(),
                    )
                    .await?;

                return Ok(Some(summary));
            }
            WorkJob::CheckVms => {
                self.check_vms().await?;
            }
            WorkJob::CheckSubscriptions => {
                self.check_subscriptions().await?;
            }
            WorkJob::PurgeExpiredRecords => {
                let removed = self
                    .db
                    .purge_swap_order_clients(CLIENT_RECORD_RETENTION_DAYS)
                    .await?;
                if removed > 0 {
                    info!("Purged {} expired swap order client records", removed);
                }
                let ips = self
                    .db
                    .purge_user_geo_ips(CLIENT_RECORD_RETENTION_DAYS)
                    .await?;
                if ips > 0 {
                    info!("Cleared {} expired user IP addresses", ips);
                }
                let audit_ips = self
                    .db
                    .truncate_audit_ips(lnvps_db::audit::IP_RETENTION_DAYS)
                    .await?;
                if audit_ips > 0 {
                    info!("Truncated {} audit log IP addresses", audit_ips);
                }
                let cases = self.db.purge_abuse_cases().await?;
                if cases > 0 {
                    info!("Purged {} expired abuse cases", cases);
                }
            }
            WorkJob::ProcessReferralPayouts => {
                self.referral_payouts.process_payouts().await?;
            }
            WorkJob::SyncRouterState => {
                self.sync_router_state().await?;
            }
            #[cfg(feature = "linux-ssh")]
            WorkJob::ProbeMarketplaceNode => {
                self.alert_quiet_marketplace_nodes(chrono::Utc::now())
                    .await?;
                self.probe_marketplace_node().await?;
            }
            #[cfg(not(feature = "linux-ssh"))]
            WorkJob::ProbeMarketplaceNode => {
                self.alert_quiet_marketplace_nodes(chrono::Utc::now())
                    .await?;
                // A build without SSH cannot log into a probe VM, and a probe
                // that only created and destroyed one would report a node
                // healthy on the strength of nothing.
                warn!("Marketplace probes need the linux-ssh feature; skipping");
            }
            WorkJob::ToggleBgpSession {
                router_id,
                session_id,
                enabled,
            } => {
                self.toggle_bgp_session(*router_id, session_id, *enabled)
                    .await?;
            }
            WorkJob::SetRouterDefaultRoute {
                router_id,
                next_hop,
            } => {
                self.set_router_default_route(*router_id, next_hop).await?;
            }
            WorkJob::ClearRouterDefaultRoute { router_id } => {
                self.clear_router_default_route(*router_id).await?;
            }
            WorkJob::ToggleTunnel {
                router_id,
                name,
                enabled,
            } => {
                self.tunnels()
                    .set_enabled(*router_id, name, *enabled)
                    .await?;
            }
            WorkJob::SyncTunnelPool { pool_id } => {
                self.tunnels().sync_pool(*pool_id).await?;
            }
            WorkJob::RemoveTunnelInterface {
                router_id,
                interface,
            } => {
                self.remove_tunnel_interface(*router_id, interface).await?;
            }
            WorkJob::ReconcileTunnelPeers { pool_id } => {
                self.tunnels().reconcile_peers(*pool_id).await?;
            }
            WorkJob::SyncNodeTunnel { tunnel_id } => {
                self.tunnels().sync_peer(*tunnel_id).await?;
            }
            WorkJob::DeleteVm {
                vm_id,
                reason,
                admin_user_id,
                purge,
                by_owner,
            } => {
                let vm = self.db.get_vm(*vm_id).await?;
                if vm.deleted {
                    return Ok(None);
                }

                // Read the paid-through time before deleting: deletion stops
                // billing, and an hourly VM's unused time is returned to its
                // owner's credit afterwards.
                let unused_refund_basis = if *by_owner {
                    match self
                        .db
                        .get_subscription_by_line_item_id(vm.subscription_line_item_id)
                        .await
                    {
                        Ok(s) => s.expires.map(|e| (e, Utc::now())),
                        Err(_) => None,
                    }
                } else {
                    None
                };

                // A VM that has never had its first (purchase) payment confirmed
                // carries no customer data, so purge it entirely. Super-admins
                // can also force a purge of any VM (including paid ones) via the
                // `purge` flag.
                let ever_paid = self
                    .db
                    .get_subscription_by_line_item_id(vm.subscription_line_item_id)
                    .await
                    .map(|s| s.is_setup)
                    .unwrap_or(false);
                let hard_delete = *purge || !ever_paid;

                // Delete the VM via provisioner
                let provisioner = self.subscription_handler.vm_provisioner();
                provisioner.delete_vm(*vm_id, hard_delete).await?;

                // A hard delete removes the VM row (and its history), so logging
                // a vm_history entry afterwards would fail the foreign key.
                // Only record deletion history for soft-deleted VMs.
                if !hard_delete {
                    // Log VM deletion
                    let (metadata, initiated_by) = if *by_owner {
                        (
                            Some(serde_json::json!({ "admin_action": false })),
                            Some(vm.user_id),
                        )
                    } else if let Some(admin_id) = admin_user_id {
                        (
                            Some(serde_json::json!({
                                "admin_user_id": admin_id,
                                "admin_action": true
                            })),
                            *admin_user_id,
                        )
                    } else {
                        (
                            Some(serde_json::json!({
                                "admin_action": true
                            })),
                            None,
                        )
                    };

                    self.vm_history_logger
                        .log_vm_deleted(*vm_id, initiated_by, reason.as_deref(), metadata)
                        .await?;
                }

                // The VM is gone and billing has stopped, so a refund that
                // fails is money to hand back by hand, not a reason to retry the
                // job: a redelivery would find the VM deleted and do nothing.
                let mut credit_returned = Vec::new();
                if let Some((expires, at)) = unused_refund_basis {
                    match self
                        .refunds
                        .refund_unused_to_credit(*vm_id, vm.user_id, expires, at)
                        .await
                    {
                        Ok(c) => credit_returned = c,
                        Err(e) => {
                            error!(
                                "VM {} was deleted by its owner but returning its unused time \
                                 to account credit failed: {}",
                                vm_id, e
                            );
                            self.queue_admin_notification(
                                format!(
                                    "VM {} was deleted by user {} but the unused time could not be \
                                     returned to their account credit: {}",
                                    vm_id, vm.user_id, e
                                ),
                                Some(format!("[VM{}] Credit refund failed", vm_id)),
                            )
                            .await;
                        }
                    }
                }

                if *by_owner {
                    let msg = if !credit_returned.is_empty() {
                        format!(
                            "Your VM #{} has been deleted and billing has stopped. The unused \
                             time ({}) was returned to your account credit.",
                            vm_id,
                            crate::refund::describe_credit(&credit_returned)
                        )
                    } else {
                        format!(
                            "Your VM #{} has been deleted and billing has stopped.",
                            vm_id
                        )
                    };
                    self.queue_notification(
                        vm.user_id,
                        msg,
                        Some(format!("[VM{}] Deleted", vm_id)),
                    )
                    .await;
                    return Ok(Some(format!("VM {} deleted by its owner", vm_id)));
                }

                // Send notifications
                let reason_text = reason.as_deref().unwrap_or("Admin requested deletion");
                let title = Some(format!("[VM{}] Deleted by Admin", vm_id));

                // Notify user
                self.queue_notification(
                    vm.user_id,
                    format!(
                        "Your VM #{} has been deleted by an administrator.\nReason: {}",
                        vm_id, reason_text
                    ),
                    title.clone(),
                )
                .await;

                // Notify admin
                self.queue_admin_notification(
                    format!(
                        "VM {} has been successfully deleted.\nUser ID: {}\nReason: {}",
                        vm_id, vm.user_id, reason_text
                    ),
                    title,
                )
                .await;

                return Ok(Some(format!("VM {} deleted successfully", vm_id)));
            }
            WorkJob::StartVm {
                vm_id,
                admin_user_id,
            } => {
                let vm = self.db.get_vm(*vm_id).await?;
                if vm.deleted {
                    bail!("Cannot start deleted VM {}", vm_id);
                }

                // Check if VM is expired via subscription
                if self
                    .vm_expires(&vm)
                    .await
                    .map(|e| e < Utc::now())
                    .unwrap_or(false)
                {
                    bail!("Cannot start expired VM {}", vm_id);
                }

                // Start the VM via provisioner
                let provisioner = self.subscription_handler.vm_provisioner();
                provisioner.start_vm(*vm_id).await?;

                // Log VM start
                let metadata = if let Some(admin_id) = admin_user_id {
                    Some(serde_json::json!({
                        "admin_user_id": admin_id,
                        "admin_action": true
                    }))
                } else {
                    Some(serde_json::json!({
                        "admin_action": true
                    }))
                };

                self.vm_history_logger
                    .log_vm_started(*vm_id, *admin_user_id, metadata)
                    .await?;

                let title = Some(format!("[VM{}] Started by Admin", vm_id));

                // Notify user
                self.queue_notification(
                    vm.user_id,
                    format!("Your VM #{} has been started by an administrator.", vm_id),
                    title.clone(),
                )
                .await;

                // Notify admin
                self.queue_admin_notification(
                    format!(
                        "VM {} has been successfully started.\nUser ID: {}",
                        vm_id, vm.user_id
                    ),
                    title,
                )
                .await;

                return Ok(Some(format!("VM {} started successfully", vm_id)));
            }
            WorkJob::StopVm {
                vm_id,
                admin_user_id,
            } => {
                let vm = self.db.get_vm(*vm_id).await?;
                if vm.deleted {
                    bail!("Cannot stop deleted VM {}", vm_id);
                }

                // Stop the VM via provisioner
                let provisioner = self.subscription_handler.vm_provisioner();
                provisioner.stop_vm(*vm_id).await?;

                // Log VM stop
                let metadata = if let Some(admin_id) = admin_user_id {
                    Some(serde_json::json!({
                        "admin_user_id": admin_id,
                        "admin_action": true
                    }))
                } else {
                    Some(serde_json::json!({
                        "admin_action": true
                    }))
                };

                self.vm_history_logger
                    .log_vm_stopped(*vm_id, *admin_user_id, metadata)
                    .await?;

                let title = Some(format!("[VM{}] Stopped by Admin", vm_id));

                // Notify user
                self.queue_notification(
                    vm.user_id,
                    format!("Your VM #{} has been stopped by an administrator.", vm_id),
                    title.clone(),
                )
                .await;

                // Notify admin
                self.queue_admin_notification(
                    format!(
                        "VM {} has been successfully stopped.\nUser ID: {}",
                        vm_id, vm.user_id
                    ),
                    title,
                )
                .await;

                return Ok(Some(format!("VM {} stopped successfully", vm_id)));
            }
            WorkJob::ProcessVmUpgrade { vm_id, config } => {
                self.process_vm_upgrade(*vm_id, config).await?;
            }
            WorkJob::ConfigureVm {
                vm_id,
                admin_user_id,
            } => {
                self.configure_vm(*vm_id, *admin_user_id).await?;
            }
            WorkJob::ReinstallVm {
                vm_id,
                user_id,
                old_image_id,
                new_image_id,
                reply_channel,
            } => {
                // Run the reinstall pipeline (stop → wipe → import → start) on the
                // provisioner and report the outcome on the reply channel so the
                // waiting API request can respond to the user. Running here (rather
                // than inline in the web request) serialises reinstall with spawn
                // and other host operations, preventing the reinstall-vs-spawn race.
                let result = self
                    .subscription_handler
                    .vm_provisioner()
                    .reinstall_vm(*vm_id)
                    .await;

                let feedback = match &result {
                    Ok(()) => {
                        // The guest generates fresh host keys on reinstall, so
                        // the stored ones now belong to an image that is gone;
                        // clearing them makes the next check re-capture. The
                        // scan-attempt stamp goes with them, or the customer
                        // would be shown no keys until the retry window passed
                        // — exactly when they are looking for the fingerprint.
                        if let Err(e) = self.db.set_vm_ssh_host_keys(*vm_id, None).await {
                            warn!(
                                "Failed to clear ssh host keys after reinstall of VM {}: {}",
                                vm_id, e
                            );
                        }
                        if let Err(e) = self
                            .kv
                            .store(&host_key_attempt_key(*vm_id), &0u64.to_le_bytes())
                            .await
                        {
                            warn!(
                                "Failed to reset ssh host key scan stamp for VM {}: {}",
                                vm_id, e
                            );
                        }
                        // Record history + refresh cached state only on success.
                        self.vm_history_logger
                            .log_vm_reinstalled(
                                *vm_id,
                                *user_id,
                                *old_image_id,
                                *new_image_id,
                                None,
                            )
                            .await
                            .ok();
                        if let Err(e) = self
                            .work_commander
                            .send(WorkJob::CheckVm { vm_id: *vm_id })
                            .await
                        {
                            warn!(
                                "Failed to queue CheckVm after reinstall of VM {}: {}",
                                vm_id, e
                            );
                        }
                        JobFeedback::create_job_completed_feedback(
                            reply_channel.clone(),
                            "ReinstallVm".to_string(),
                            None,
                        )
                    }
                    Err(e) => JobFeedback::create_job_failed_feedback(
                        reply_channel.clone(),
                        "ReinstallVm".to_string(),
                        e.to_string(),
                    ),
                };
                if let Err(e) = self.feedback.publish(feedback).await {
                    warn!(
                        "Failed to publish ReinstallVm reply for VM {}: {}",
                        vm_id, e
                    );
                }
                return Ok(Some(match &result {
                    Ok(()) => format!("VM {} reinstalled successfully", vm_id),
                    Err(e) => format!("VM {} reinstall failed: {}", vm_id, e),
                }));
            }
            WorkJob::VmSnapshot {
                vm_id,
                user_id,
                action,
                reply_channel,
            } => {
                let result = self
                    .subscription_handler
                    .vm_provisioner()
                    .run_snapshot_action(*vm_id, *user_id, action, &self.vm_history_logger)
                    .await;
                if !matches!(action, SnapshotAction::Delete { .. })
                    && let Err(e) = self
                        .work_commander
                        .send(WorkJob::CheckVm { vm_id: *vm_id })
                        .await
                {
                    warn!(
                        "Failed to queue CheckVm after snapshot of VM {}: {}",
                        vm_id, e
                    );
                }
                if let Err(e) = self
                    .feedback
                    .publish(JobFeedback::snapshot_reply(reply_channel.clone(), &result))
                    .await
                {
                    warn!("Failed to publish VmSnapshot reply for VM {}: {}", vm_id, e);
                }
                return Ok(Some(match &result {
                    Ok(()) => format!("VM {} snapshot {} done", vm_id, action.name()),
                    Err(e) => format!("VM {} snapshot {} failed: {}", vm_id, action.name(), e),
                }));
            }
            WorkJob::ApplyVmFirewall { vm_id } => {
                self.apply_vm_firewall(*vm_id).await?;
            }
            WorkJob::CheckNostrDomains => {
                self.check_nostr_domains().await?;
            }
            WorkJob::AssignVmIp {
                vm_id,
                ip_range_id,
                ip,
                admin_user_id,
            } => {
                self.assign_vm_ip(*vm_id, *ip_range_id, ip.clone(), *admin_user_id)
                    .await?;

                return Ok(Some(format!(
                    "IP assignment to VM {} completed successfully",
                    vm_id
                )));
            }
            WorkJob::UnassignVmIp {
                assignment_id,
                admin_user_id,
            } => {
                self.unassign_vm_ip(*assignment_id, *admin_user_id).await?;
                return Ok(Some(
                    "IP unassignment from VM completed successfully".to_string(),
                ));
            }
            WorkJob::UpdateVmIp {
                assignment_id,
                admin_user_id,
            } => {
                self.update_vm_ip(*assignment_id, *admin_user_id).await?;
                return Ok(Some("IP configuration updated successfully".to_string()));
            }
            WorkJob::ProcessVmRefund {
                vm_id,
                admin_user_id,
                refund_from_date,
                reason,
                payment_method,
                lightning_invoice,
                destination,
            } => {
                let vm = self.db.get_vm(*vm_id).await?;
                let outcome = if payment_method == "gateway" {
                    self.refunds
                        .process_gateway(
                            *vm_id,
                            *admin_user_id,
                            *refund_from_date,
                            reason.as_deref(),
                            destination.as_deref(),
                        )
                        .await?
                } else {
                    self.refunds
                        .process(
                            *vm_id,
                            *admin_user_id,
                            *refund_from_date,
                            reason.as_deref(),
                            payment_method,
                            lightning_invoice.as_deref(),
                        )
                        .await?
                };

                // A refunded VM is deleted — the customer has been paid for the
                // time it would have run. Queued rather than done here so the
                // one deletion path (provisioner, history, notifications) stays
                // the only one; the refund itself is already committed, so a
                // deletion that fails is a VM to clean up, not money to chase.
                if let Err(e) = self
                    .work_commander
                    .send(WorkJob::DeleteVm {
                        vm_id: *vm_id,
                        reason: Some(format!(
                            "Refunded {} {}",
                            outcome.booked_amount, outcome.currency
                        )),
                        admin_user_id: Some(*admin_user_id),
                        purge: false,
                        by_owner: false,
                    })
                    .await
                {
                    error!(
                        "VM {} was refunded but the deletion job could not be queued: {}",
                        vm_id, e
                    );
                }

                let credit_note = if !outcome.credit_returned.is_empty() {
                    format!(
                        " {} paid with account credit were returned to your balance.",
                        crate::refund::describe_credit(&outcome.credit_returned)
                    )
                } else {
                    String::new()
                };
                self.queue_notification(
                    vm.user_id,
                    format!(
                        "Your VM #{} has been refunded {} sats and will be deleted.{}",
                        vm_id,
                        outcome.amount_msat / 1000,
                        credit_note
                    ),
                    Some(format!("[VM{}] Refunded", vm_id)),
                )
                .await;

                return Ok(Some(format!(
                    "VM {} refunded {} msat (fee {} msat, preimage {}), booked {} {} across {} \
                     payment(s)",
                    vm_id,
                    outcome.amount_msat,
                    outcome.fee_msat,
                    outcome.preimage.as_deref().unwrap_or("none"),
                    outcome.booked_amount,
                    outcome.currency,
                    outcome.refund_rows
                )));
            }
            WorkJob::CreateVm {
                user_id,
                template_id,
                image_id,
                ssh_key_id,
                ref_code,
                admin_user_id,
                reason,
                host_id,
            } => {
                info!("Admin {} creating VM for user {}", admin_user_id, user_id);
                let provisioner = self.subscription_handler.vm_provisioner();
                let vm = provisioner
                    .provision_on_host(
                        *user_id,
                        *template_id,
                        *image_id,
                        *ssh_key_id,
                        ref_code.clone(),
                        *host_id,
                        None,
                    )
                    .await?;

                // Log VM creation with admin metadata
                let metadata = Some(serde_json::json!({
                    "admin_user_id": admin_user_id,
                    "admin_action": true,
                    "reason": reason
                }));

                if let Err(e) = self
                    .vm_history_logger
                    .log_vm_created(&vm, Some(*user_id), metadata)
                    .await
                {
                    error!("Failed to log VM {} creation: {}", vm.id, e);
                }

                info!(
                    "Admin {} successfully created VM {} for user {}",
                    admin_user_id, vm.id, user_id
                );

                return Ok(Some(format!(
                    "VM {} created successfully for user {}",
                    vm.id, user_id
                )));
            }
            WorkJob::CreateCustomVm {
                user_id,
                spec,
                image_id,
                ssh_key_id,
                ref_code,
                admin_user_id,
                reason,
            } => {
                info!(
                    "Admin {} creating custom VM for user {}",
                    admin_user_id, user_id
                );
                let template = spec.to_template()?;

                let provisioner = self.subscription_handler.vm_provisioner();
                let vm = provisioner
                    .provision_custom(
                        *user_id,
                        template,
                        *image_id,
                        *ssh_key_id,
                        ref_code.clone(),
                        None,
                    )
                    .await?;

                let metadata = Some(serde_json::json!({
                    "admin_user_id": admin_user_id,
                    "admin_action": true,
                    "reason": reason
                }));

                if let Err(e) = self
                    .vm_history_logger
                    .log_vm_created(&vm, Some(*user_id), metadata)
                    .await
                {
                    error!("Failed to log VM {} creation: {}", vm.id, e);
                }

                info!(
                    "Admin {} successfully created custom VM {} for user {}",
                    admin_user_id, vm.id, user_id
                );

                return Ok(Some(format!(
                    "Custom VM {} created successfully for user {}",
                    vm.id, user_id
                )));
            }
            WorkJob::ListUnmanagedVms {
                host_id,
                reply_channel,
            } => {
                // Discover VMs on the host that aren't tracked in the database
                // and reply with the JSON list on the requested temp channel.
                let result = self.list_unmanaged_vms(*host_id).await;
                let feedback = match &result {
                    Ok(list) => match serde_json::to_string(list) {
                        Ok(json) => JobFeedback::create_job_completed_feedback(
                            reply_channel.clone(),
                            "ListUnmanagedVms".to_string(),
                            Some(json),
                        ),
                        Err(e) => JobFeedback::create_job_failed_feedback(
                            reply_channel.clone(),
                            "ListUnmanagedVms".to_string(),
                            e.to_string(),
                        ),
                    },
                    Err(e) => JobFeedback::create_job_failed_feedback(
                        reply_channel.clone(),
                        "ListUnmanagedVms".to_string(),
                        e.to_string(),
                    ),
                };
                if let Err(e) = self.feedback.publish(feedback).await {
                    warn!("Failed to publish ListUnmanagedVms reply: {}", e);
                }
                return Ok(Some(match &result {
                    Ok(list) => format!("Found {} unmanaged VM(s) on host {}", list.len(), host_id),
                    Err(e) => format!("Discovery failed for host {}: {}", host_id, e),
                }));
            }
            WorkJob::ImportVm {
                host_id,
                host_vm_id,
                user_id,
                admin_user_id,
                reason,
            } => {
                info!(
                    "Admin {} importing host VM {} on host {} for user {}",
                    admin_user_id, host_vm_id, host_id, user_id
                );
                let provisioner = self.subscription_handler.vm_provisioner();
                let vm = provisioner
                    .import_vm(*host_id, *host_vm_id, *user_id)
                    .await?;

                let metadata = Some(serde_json::json!({
                    "admin_user_id": admin_user_id,
                    "admin_action": true,
                    "imported": true,
                    "host_vm_id": host_vm_id,
                    "reason": reason
                }));
                if let Err(e) = self
                    .vm_history_logger
                    .log_vm_created(&vm, Some(*user_id), metadata)
                    .await
                {
                    error!("Failed to log VM {} import: {}", vm.id, e);
                }

                return Ok(Some(format!(
                    "VM {} imported successfully for user {}",
                    vm.id, user_id
                )));
            }
            WorkJob::MigrateVm {
                vm_id,
                target_host_id,
                live,
                admin_user_id,
                reason,
                options,
            } => {
                info!(
                    "Migrating VM {} to host {} ({})",
                    vm_id,
                    target_host_id,
                    if *live { "online" } else { "offline" }
                );
                let provisioner = self.subscription_handler.vm_provisioner();
                let source_host_id = self.db.get_vm(*vm_id).await?.host_id;
                match provisioner
                    .migrate_vm_with(*vm_id, *target_host_id, *live, options, *admin_user_id)
                    .await
                {
                    Ok(outcome) => {
                        let vm = outcome.vm.clone();
                        // The destination enforces its own firewall/ipset state,
                        // so re-apply the ruleset rather than assuming it came
                        // across with the VM.
                        if let Err(e) = self
                            .work_commander
                            .send(WorkJob::ApplyVmFirewall { vm_id: vm.id })
                            .await
                        {
                            warn!("Failed to queue firewall re-apply for VM {}: {}", vm.id, e);
                        }
                        self.after_cross_host_migration(source_host_id, &outcome)
                            .await;
                        return Ok(Some(format!(
                            "VM {} migrated to host {}{}{}",
                            vm.id,
                            target_host_id,
                            outcome
                                .needs_attention
                                .as_ref()
                                .map(|p| format!(", needs attention: {p}"))
                                .unwrap_or_default(),
                            reason
                                .as_ref()
                                .map(|r| format!(" ({})", r))
                                .unwrap_or_default()
                        )));
                    }
                    Err(e) => {
                        error!("Failed to migrate VM {}: {}", vm_id, e);
                        self.queue_admin_notification(
                            format!(
                                "Failed to migrate VM {} to host {}:\n{}",
                                vm_id, target_host_id, e
                            ),
                            Some(format!("VM {} Migration Failed", vm_id)),
                        )
                        .await;
                        return Err(e);
                    }
                }
            }
            WorkJob::ReconcileVmHosts => {
                let provisioner = self.subscription_handler.vm_provisioner();
                let drifts = provisioner.reconcile_vm_hosts().await?;
                for drift in &drifts {
                    // Nobody asked this API for the move, so surface it: either
                    // an operator migrated by hand, or a VM moved on its own
                    // (HA fail-over) and capacity planning needs to know.
                    let (subject, body) = if drift.is_host_move() {
                        (
                            format!("VM {} Moved Host", drift.vm_id),
                            format!(
                                "VM {} was found on host {} but was recorded on host {}. \
                                 The database has been updated to match the host.",
                                drift.vm_id, drift.to_host_id, drift.from_host_id
                            ),
                        )
                    } else {
                        (
                            format!("VM {} Disk Moved", drift.vm_id),
                            format!(
                                "VM {} is still on host {}, but its disk was found on storage {}. \
                                 The database has been updated to match the host.",
                                drift.vm_id,
                                drift.to_host_id,
                                drift.storage.as_deref().unwrap_or("(unknown)")
                            ),
                        )
                    };
                    self.queue_admin_notification(body, Some(subject)).await;
                }
                if !drifts.is_empty() {
                    return Ok(Some(format!(
                        "Reconciled placement of {} VM(s)",
                        drifts.len()
                    )));
                }
            }
            WorkJob::SendEmailVerification {
                user_id,
                verify_url,
            } => {
                if let Err(e) = self.send_email_verification(*user_id, verify_url).await {
                    match e {
                        OpError::Fatal(e) => warn!(
                            "Permanent email error for user {}, skipping: {}",
                            user_id, e
                        ),
                        OpError::Transient(e) => return Err(e),
                    }
                }
            }
            WorkJob::SendAbuseNotice {
                user_id,
                subject,
                message,
                action_id,
            } => {
                if let Err(OpError::Transient(e)) = self
                    .send_abuse_notice(*user_id, subject, message, *action_id)
                    .await
                {
                    return Err(e);
                }
            }
            WorkJob::SendAbuseReporterEmail {
                to,
                subject,
                message,
            } => {
                let Some(smtp) = self.settings.smtp.as_ref() else {
                    return Ok(None);
                };
                match send_email(smtp, to, subject, message, None).await {
                    Ok(()) => {}
                    Err(OpError::Fatal(e)) => warn!("Abuse reporter email to {} failed: {}", to, e),
                    Err(OpError::Transient(e)) => return Err(e),
                }
            }
            WorkJob::DownloadOsImages { image_id } => {
                self.download_os_images(*image_id).await?;
            }
            WorkJob::RefreshOsImageChecksums => {
                self.refresh_os_image_checksums().await?;
            }
            WorkJob::ProcessIpOrder { order_id } => {
                self.ip_orders.process_order(*order_id).await?;
            }
            WorkJob::CheckIpOrders => {
                self.ip_orders.sweep().await?;
            }
            WorkJob::ReleaseIpRange {
                ip_range_id,
                admin_user_id,
            } => {
                self.ip_orders
                    .release_range(*ip_range_id, *admin_user_id)
                    .await?;
                return Ok(Some(format!("Released IP range {}", ip_range_id)));
            }
            WorkJob::PatchIpRangeDns {
                ip_range_id,
                admin_user_id: _,
            } => {
                let n = self.patch_ip_range_dns(*ip_range_id).await?;
                return Ok(Some(format!(
                    "Patched DNS for {} IP assignment(s) in range {}",
                    n, ip_range_id
                )));
            }
        }
        Ok(None)
    }

    /// Re-apply forward + reverse DNS records for every (non-deleted) IP assignment
    /// in a range, reconciling them to the range's current DNS server configuration.
    /// Per-assignment DNS failures are logged and skipped so one bad record can't
    /// abort the whole batch; only the DB save is treated as fatal.
    async fn patch_ip_range_dns(&self, ip_range_id: u64) -> Result<usize> {
        // Validate the range exists
        let _range = self.db.get_ip_range(ip_range_id).await?;
        let provisioner = self.subscription_handler.vm_provisioner();
        let network = &provisioner.network;

        let mut assignments = self.db.list_vm_ip_assignments_in_range(ip_range_id).await?;
        info!(
            "Patching DNS for {} IP assignment(s) in range {}",
            assignments.len(),
            ip_range_id
        );
        let mut count = 0usize;
        for a in &mut assignments {
            if let Err(e) = network.update_forward_ip_dns(a).await {
                warn!("[patch-dns] forward failed for {}: {}", a.ip, e);
            }
            if let Err(e) = network.update_reverse_ip_dns(a).await {
                warn!("[patch-dns] reverse failed for {}: {}", a.ip, e);
            }
            self.db.update_vm_ip_assignment(a).await?;
            count += 1;
        }
        Ok(count)
    }

    async fn download_os_images(&self, image_id: Option<u64>) -> Result<()> {
        let images = if let Some(id) = image_id {
            vec![self.db.get_os_image(id).await?]
        } else {
            self.db.list_os_image().await?
        };

        let mut images = images;
        self.refresh_checksums(&mut images).await;

        let hosts = self.reconcile_hosts().await?;
        let mut clients: Vec<(String, Arc<dyn VmHostClient>)> = Vec::new();
        for host in &hosts {
            match get_host_client(&self.db, host, &self.settings.provisioner_config).await {
                Ok(c) => clients.push((host.name.clone(), c)),
                Err(e) => warn!("Failed to get client for host {}: {}", host.name, e),
            }
        }

        download_images_on_hosts(clients, &images).await;
        Ok(())
    }

    async fn refresh_os_image_checksums(&self) -> Result<()> {
        let mut images = self.db.list_os_image().await?;
        self.refresh_checksums(&mut images).await;
        Ok(())
    }

    async fn refresh_checksums(&self, images: &mut [VmOsImage]) {
        for image in images {
            if image.sha2.is_none() || image.sha2_url.is_some() {
                self.resolve_and_persist_sha2(image).await;
            }
        }
    }

    /// Hosts that reconciliation sweeps must visit.
    ///
    /// Every host, including disabled ones and hosts in disabled regions:
    /// `enabled` means "place no new VMs here", not "this host is gone". A
    /// disabled host still runs the VMs it already has, so it still needs OS
    /// images (a reinstall or rebuild imports one from local storage) and still
    /// needs its cpu/memory/disk sizes re-read, or its capacity is frozen at
    /// whatever it was when someone disabled it. `PatchHost { host_id }` — what
    /// the admin force-sync calls — patches a disabled host quite happily, so
    /// skipping it in the sweep only made the two disagree.
    ///
    /// Placement and pricing use the filtered [`LNVpsDbBase::list_hosts`]
    /// instead; those must not offer a disabled host.
    async fn reconcile_hosts(&self) -> Result<Vec<VmHost>> {
        Ok(self.db.list_hosts_all().await?)
    }

    /// Resolve sha2/sha2_url for an image that is missing them, then persist
    /// the result to the database so future runs and host downloads can use it.
    async fn resolve_and_persist_sha2(&self, image: &mut VmOsImage) {
        let filename = match image.url_filename() {
            Ok(f) => f,
            Err(e) => {
                warn!("Could not determine filename for {}: {}", image.url, e);
                return;
            }
        };

        let resolved = if let Some(sha2_url) = image.sha2_url.clone() {
            match lnvps_api_common::shasum::fetch_checksum_for_file(&sha2_url, &filename).await {
                Ok(entry) => Some((entry.checksum, sha2_url)),
                Err(e) => {
                    warn!("Failed to fetch sha2 from {}: {}", sha2_url, e);
                    None
                }
            }
        } else {
            match lnvps_api_common::shasum::probe_checksum_from_image_url(&image.url, &filename)
                .await
            {
                Some((entry, sums_url)) => Some((entry.checksum, sums_url)),
                None => {
                    warn!("Could not find a SHASUMS file for {}", image.url);
                    None
                }
            }
        };

        if let Some((checksum, sums_url)) = resolved {
            if image.sha2.as_deref() == Some(checksum.as_str())
                && image.sha2_url.as_deref() == Some(sums_url.as_str())
            {
                return;
            }
            match &image.sha2 {
                Some(old) => info!(
                    "Published sha2 for {} moved from {} to {}",
                    image.url, old, checksum
                ),
                None => info!("Resolved sha2 for {}: {}", image.url, checksum),
            }
            image.sha2 = Some(checksum);
            image.sha2_url = Some(sums_url);
            if let Err(e) = self.db.update_os_image(image).await {
                warn!("Failed to persist sha2 for image {}: {}", image.id, e);
            }
        }
    }

    async fn process_vm_upgrade(&self, vm_id: u64, cfg: &UpgradeConfig) -> Result<()> {
        info!("Processing VM {} upgrade with new specs", vm_id);

        // Context struct for the pipeline
        struct UpgradeContext {
            vm_id: u64,
            cfg: UpgradeConfig,
            db: Arc<dyn LNVpsDb>,
            provisioner: VmProvisioner,
            settings: WorkerSettings,
            vm_history_logger: VmHistoryLogger,
        }

        let ctx = UpgradeContext {
            vm_id,
            cfg: cfg.clone(),
            db: self.db.clone(),
            provisioner: self.subscription_handler.vm_provisioner(),
            settings: self.settings.clone(),
            vm_history_logger: self.vm_history_logger.clone(),
        };

        Pipeline::new(ctx)
            .with_retry_policy(RetryPolicy::default())
            .step("update_template", |ctx| {
                Box::pin(async move {
                    let vm_before = ctx.db.get_vm(ctx.vm_id).await?;

                    if vm_before.custom_template_id.is_some() {
                        // VM already uses custom template - update the existing template
                        info!(
                            "VM {} already uses custom template, updating existing template",
                            ctx.vm_id
                        );

                        let custom_template_id = vm_before.custom_template_id.unwrap();
                        let old_template = ctx.db.get_custom_vm_template(custom_template_id).await?;
                        let mut new_template = old_template.clone();

                        // Update the template with new specifications
                        if let Some(new_cpu) = ctx.cfg.new_cpu {
                            new_template.cpu = new_cpu;
                        }
                        if let Some(new_memory) = ctx.cfg.new_memory {
                            new_template.memory = new_memory;
                        }
                        if let Some(new_disk) = ctx.cfg.new_disk {
                            new_template.disk_size = new_disk;
                        }
                        if ctx.cfg.changes_bandwidth() {
                            let pricing = ctx.db.get_custom_pricing(old_template.pricing_id).await?;
                            let (transfer_gb, network_mbps) = match upgrade_bandwidth(
                                &ctx.cfg,
                                &pricing,
                                old_template.transfer_gb,
                                old_template.network_mbps,
                            ) {
                                Ok(v) => v,
                                Err(e) => op_fatal!(e, anyhow::Error),
                            };
                            new_template.transfer_gb = transfer_gb;
                            new_template.network_mbps = network_mbps;
                        }

                        if old_template.cpu > new_template.cpu {
                            op_fatal!("Cannot downgrade CPU");
                        }
                        if old_template.memory > new_template.memory {
                            op_fatal!("Cannot downgrade memory");
                        }
                        if old_template.disk_size > new_template.disk_size {
                            op_fatal!("Cannot downgrade disk size");
                        }

                        // Skip if no changes needed
                        if old_template.cpu == new_template.cpu
                            && old_template.memory == new_template.memory
                            && old_template.disk_size == new_template.disk_size
                            && old_template.transfer_gb == new_template.transfer_gb
                            && old_template.network_mbps == new_template.network_mbps
                        {
                            info!(
                                "Custom template {} for VM {} already has the requested specs, skipping template update",
                                custom_template_id, ctx.vm_id
                            );
                            return Ok(());
                        }

                        // Update the custom template in the database
                        ctx.db.update_custom_vm_template(&new_template).await?;

                        // Update the subscription line item's renewal amount so that the
                        // displayed subscription cost reflects the upgraded specs.
                        ctx.provisioner
                            .update_line_item_cost_for_custom_vm(ctx.vm_id)
                            .await?;

                        // Log the upgrade in VM history
                        let upgrade_metadata = serde_json::json!({
                            "upgrade_type": "custom_template_update",
                            "old_specs": {
                                "cpu": old_template.cpu,
                                "memory": old_template.memory,
                                "disk_size": old_template.disk_size,
                                "transfer_gb": old_template.transfer_gb,
                                "network_mbps": old_template.network_mbps
                            },
                            "new_specs": {
                                "cpu": new_template.cpu,
                                "memory": new_template.memory,
                                "disk_size": new_template.disk_size,
                                "transfer_gb": new_template.transfer_gb,
                                "network_mbps": new_template.network_mbps
                            }
                        });

                        if let Err(e) = ctx
                            .vm_history_logger
                            .log_vm_configuration_changed(
                                ctx.vm_id,
                                None, // System-initiated upgrade
                                &vm_before,
                                &vm_before, // VM record doesn't change, only the template
                                Some(upgrade_metadata),
                            )
                            .await
                        {
                            warn!("Failed to log VM upgrade history for VM {}: {}", ctx.vm_id, e);
                        }

                        info!(
                            "Successfully updated custom template {} for VM {}",
                            custom_template_id, ctx.vm_id
                        );
                    } else {
                        // VM uses standard template - convert to custom template
                        info!(
                            "VM {} uses standard template, converting to custom template",
                            ctx.vm_id
                        );
                        ctx.provisioner
                            .convert_to_custom_template(ctx.vm_id, &ctx.cfg)
                            .await?;

                        // Get the VM after conversion to see the changes
                        let vm_after = ctx.db.get_vm(ctx.vm_id).await?;

                        // Log the conversion in VM history
                        let upgrade_metadata = serde_json::json!({
                            "upgrade_type": "standard_to_custom_conversion",
                            "changes": {
                                "cpu": ctx.cfg.new_cpu,
                                "memory": ctx.cfg.new_memory,
                                "disk": ctx.cfg.new_disk,
                                "transfer_gb": ctx.cfg.new_transfer_gb,
                                "network_mbps": ctx.cfg.new_network_mbps
                            },
                            "converted_from_template_id": vm_before.template_id,
                            "new_custom_template_id": vm_after.custom_template_id
                        });

                        if let Err(e) = ctx
                            .vm_history_logger
                            .log_vm_configuration_changed(
                                ctx.vm_id,
                                None, // System-initiated upgrade
                                &vm_before,
                                &vm_after,
                                Some(upgrade_metadata),
                            )
                            .await
                        {
                            warn!("Failed to log VM upgrade history for VM {}: {}", ctx.vm_id, e);
                        }

                        info!("Successfully converted VM {} to custom template", ctx.vm_id);
                    }
                    Ok(())
                })
            })
            .step("stop_vm", |ctx| {
                Box::pin(async move {
                    if !ctx.cfg.changes_compute() {
                        return Ok(());
                    }
                    let vm = ctx.db.get_vm(ctx.vm_id).await?;
                    let host = ctx.db.get_host(vm.host_id).await?;
                    let client = get_host_client(&ctx.db, &host, &ctx.settings.provisioner_config).await?;

                    info!("Stopping VM {} for upgrade", ctx.vm_id);
                    if let Err(e) = client.stop_vm(&vm).await {
                        // Ignore errors - VM might already be stopped
                        warn!("Failed to stop VM {} (may already be stopped): {}", ctx.vm_id, e);
                    }
                    Ok::<_, OpError<anyhow::Error>>(())
                })
            })
            .step("resize_disk", |ctx| {
                Box::pin(async move {
                    if ctx.cfg.new_disk.is_some() {
                        let full_info = FullVmInfo::load(ctx.vm_id, ctx.db.clone()).await?;
                        let host = ctx.db.get_host(full_info.host.id).await?;
                        let client = get_host_client(&ctx.db, &host, &ctx.settings.provisioner_config).await?;

                        let cleared = lnvps_api_common::host::clear_snapshots(client.as_ref(), &full_info.vm).await?;
                        if cleared > 0 {
                            info!("Deleted {} snapshots of VM {} before resizing its disk", cleared, ctx.vm_id);
                        }

                        info!("Resizing disk for VM {}", ctx.vm_id);
                        client.resize_disk(&full_info).await?;
                    }
                    Ok(())
                })
            })
            .step("configure_cpu_memory", |ctx| {
                Box::pin(async move {
                    if ctx.cfg.new_cpu.is_some()
                        || ctx.cfg.new_memory.is_some()
                        || ctx.cfg.changes_bandwidth()
                    {
                        let full_info = FullVmInfo::load(ctx.vm_id, ctx.db.clone()).await?;
                        let host = ctx.db.get_host(full_info.host.id).await?;
                        let client = get_host_client(&ctx.db, &host, &ctx.settings.provisioner_config).await?;

                        info!("Updating CPU/memory configuration for VM {}", ctx.vm_id);
                        client.configure_vm(&full_info).await?;
                    }
                    Ok(())
                })
            })
            .step("start_vm", |ctx| {
                Box::pin(async move {
                    if !ctx.cfg.changes_compute() {
                        return Ok(());
                    }
                    let vm = ctx.db.get_vm(ctx.vm_id).await?;
                    let host = ctx.db.get_host(vm.host_id).await?;
                    let client = get_host_client(&ctx.db, &host, &ctx.settings.provisioner_config).await?;

                    info!("Starting VM {} after upgrade", ctx.vm_id);
                    client.start_vm(&vm).await?;
                    Ok::<_, OpError<anyhow::Error>>(())
                })
            })
            .execute()
            .await?;

        let upgraded_vm = self.db.get_vm(vm_id).await?;
        let new_resources = FullVmInfo::vm_resources(vm_id, self.db.clone()).await;
        let specs_line = match new_resources {
            Ok(r) => format!(
                "\n\nNew specifications:\nCPU: {} vCPU\nRAM: {} GB\nDisk: {} GB",
                r.cpu,
                r.memory / crate::GB,
                r.disk_size / crate::GB
            ),
            Err(_) => String::new(),
        };
        self.queue_notification(
            upgraded_vm.user_id,
            format!(
                "Your VM #{} has been successfully upgraded. The new specifications are now active.{}",
                vm_id, specs_line
            ),
            Some(format!("[VM{}] Upgrade Complete", vm_id)),
        ).await;

        info!("Successfully completed upgrade for VM {}", vm_id);
        Ok(())
    }

    async fn configure_vm(&self, vm_id: u64, _admin_user_id: Option<u64>) -> Result<()> {
        info!(
            "Re-configuring VM {} using current database configuration",
            vm_id
        );

        let vm = self.db.get_vm(vm_id).await?;
        if vm.deleted {
            bail!("Cannot configure deleted VM {}", vm_id);
        }

        let full_info = FullVmInfo::load(vm_id, self.db.clone()).await?;
        let host = self.db.get_host(full_info.host.id).await?;
        let client = get_host_client(&self.db, &host, &self.settings.provisioner_config).await?;

        client.configure_vm(&full_info).await?;
        self.record_applied_transfer_throttle(&full_info).await;

        info!(
            "Successfully re-configured VM {} using current database settings",
            vm_id
        );
        Ok(())
    }

    /// Re-apply the firewall ruleset for a VM using current database configuration.
    async fn apply_vm_firewall(&self, vm_id: u64) -> Result<()> {
        info!("Re-applying firewall for VM {}", vm_id);

        let vm = self.db.get_vm(vm_id).await?;
        if vm.deleted {
            bail!("Cannot apply firewall to deleted VM {}", vm_id);
        }

        let full_info = FullVmInfo::load(vm_id, self.db.clone()).await?;
        let host = self.db.get_host(full_info.host.id).await?;
        let client = get_host_client(&self.db, &host, &self.settings.provisioner_config).await?;

        client.patch_firewall(&full_info).await?;

        info!("Successfully re-applied firewall for VM {}", vm_id);
        Ok(())
    }

    async fn assign_vm_ip(
        &self,
        vm_id: u64,
        ip_range_id: u64,
        ip: Option<String>,
        admin_user_id: Option<u64>,
    ) -> Result<()> {
        info!(
            "Assigning IP to VM {} from range {} using provisioner",
            vm_id, ip_range_id
        );

        // Validate VM exists and is not deleted
        let vm = self.db.get_vm(vm_id).await?;
        if vm.deleted {
            bail!("Cannot assign IP to a deleted VM");
        }

        // Determine the IP to assign
        let assigned_ip = if let Some(ip_str) = &ip {
            ip_str.trim().to_string()
        } else {
            // Auto-assign IP from the range
            let network_provisioner = NetworkProvisioner::new(self.db.clone());
            let available_ip = network_provisioner
                .pick_ip_from_range_id(ip_range_id)
                .await
                .context("Failed to auto-assign IP from range")?;
            available_ip.ip.ip().to_string()
        };

        // Create the assignment (similar to admin API but without saving yet)
        let mut assignment = VmIpAssignment {
            id: 0,
            vm_id,
            ip_range_id,
            ip: assigned_ip,
            deleted: false,
            arp_ref: None,
            dns_forward: None,
            dns_forward_ref: None,
            dns_reverse: None,
            dns_reverse_ref: None,
        };

        self.subscription_handler
            .vm_provisioner()
            .network
            .save_ip_assignment(&mut assignment)
            .await?;

        // Log the assignment
        let metadata = if let Some(admin_id) = admin_user_id {
            Some(serde_json::json!({
                "admin_user_id": admin_id,
                "admin_action": true,
                "ip_range_id": ip_range_id,
                "assigned_ip": assignment.ip
            }))
        } else {
            Some(serde_json::json!({
                "admin_action": true,
                "ip_range_id": ip_range_id,
                "assigned_ip": assignment.ip
            }))
        };

        if let Err(e) = self
            .vm_history_logger
            .log_vm_configuration_changed(vm_id, admin_user_id, &vm, &vm, metadata)
            .await
        {
            warn!("Failed to log IP assignment for VM {}: {}", vm_id, e);
        }

        // Send ConfigureVm job to update VM network configuration
        self.work_commander
            .send(WorkJob::ConfigureVm {
                vm_id,
                admin_user_id,
            })
            .await?;

        info!(
            "Successfully assigned IP {} to VM {} from range {}",
            assignment.ip, vm_id, ip_range_id
        );

        Ok(())
    }

    async fn unassign_vm_ip(&self, assignment_id: u64, admin_user_id: Option<u64>) -> Result<()> {
        info!(
            "Unassigning IP assignment {} using provisioner",
            assignment_id
        );

        // Get the assignment to verify it exists and get VM info
        let mut assignment = self.db.get_vm_ip_assignment(assignment_id).await?;
        let range = self.db.get_ip_range(assignment.ip_range_id).await?;

        self.subscription_handler
            .vm_provisioner()
            .network
            .delete_ip_assignment(&mut assignment, &range)
            .await?;

        // Log the unassignment
        let metadata = if let Some(admin_id) = admin_user_id {
            Some(serde_json::json!({
                "admin_user_id": admin_id,
                "admin_action": true,
                "unassigned_ip": assignment.ip,
                "ip_range_id": assignment.ip_range_id
            }))
        } else {
            Some(serde_json::json!({
                "admin_action": true,
                "unassigned_ip": assignment.ip,
                "ip_range_id": assignment.ip_range_id
            }))
        };

        let vm = self.db.get_vm(assignment.vm_id).await?;
        if let Err(e) = self
            .vm_history_logger
            .log_vm_configuration_changed(vm.id, admin_user_id, &vm, &vm, metadata)
            .await
        {
            warn!(
                "Failed to log IP unassignment for VM {}: {}",
                assignment.vm_id, e
            );
        }

        // Send ConfigureVm job to update VM network configuration.
        // Deleted VMs no longer exist on the host, so there is nothing to configure.
        if vm.deleted {
            info!(
                "Skipping ConfigureVm for deleted VM {} after unassigning IP {}",
                vm.id, assignment.ip
            );
        } else {
            self.work_commander
                .send(WorkJob::ConfigureVm {
                    vm_id: vm.id,
                    admin_user_id,
                })
                .await?;
        }

        info!(
            "Successfully unassigned IP {} (assignment {}) from VM {}",
            assignment.ip, assignment_id, assignment.vm_id
        );
        Ok(())
    }

    async fn update_vm_ip(&self, assignment_id: u64, admin_user_id: Option<u64>) -> Result<()> {
        info!("Updating IP assignment {} using provisioner", assignment_id);

        // Get the assignment to verify it exists and get VM info
        let mut assignment = self.db.get_vm_ip_assignment(assignment_id).await?;
        let range = self.db.get_ip_range(assignment.ip_range_id).await?;

        self.subscription_handler
            .vm_provisioner()
            .network
            .update_ip_assignment_policy(&mut assignment, &range)
            .await?;

        let vm = self.db.get_vm(assignment.vm_id).await?;
        if let Err(e) = self
            .vm_history_logger
            .log_vm_configuration_changed(vm.id, admin_user_id, &vm, &vm, None)
            .await
        {
            warn!(
                "Failed to log IP unassignment for VM {}: {}",
                assignment.vm_id, e
            );
        }

        // Send ConfigureVm job to update VM network configuration
        self.work_commander
            .send(WorkJob::ConfigureVm {
                vm_id: vm.id,
                admin_user_id,
            })
            .await?;

        info!(
            "Successfully unassigned IP {} (assignment {}) from VM {}",
            assignment.ip, assignment_id, assignment.vm_id
        );
        Ok(())
    }

    pub async fn handle(&self) -> Result<()> {
        loop {
            match self.work_commander.recv().await {
                Ok(jobs) => {
                    for msg in jobs {
                        self.handle_job(msg).await?;
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if !msg.contains("timed out") {
                        error!("Failed to listen on commander channel: {}", e);
                    }
                }
            }
        }
    }

    async fn handle_job(&self, msg: WorkJobMessage) -> Result<()> {
        let job = &msg.job;
        let stream_id = &msg.id;
        let job_type = job.to_string();

        self.feedback
            .publish(JobFeedback::create_job_started_feedback(
                stream_id.clone(),
                job_type.clone(),
            ))
            .await?;

        // Execute the job
        let job_result = self.try_job(job).await;

        // Handle feedback based on result
        match job_result {
            Ok(desc) => {
                let feedback = JobFeedback::create_job_completed_feedback(
                    stream_id.to_string(),
                    job_type.clone(),
                    desc,
                );
                if let Err(e) = self.feedback.publish(feedback).await {
                    warn!("Failed to publish UpdateVmIp job feedback: {}", e);
                }
                if let Err(e) = self.work_commander.ack(&msg.id).await {
                    error!("Failed to acknowledge job {}: {}", stream_id, e);
                }
            }
            Err(ref e) => {
                error!("Failed to process Redis stream job: {:?} {}", job, e);
                let failed_feedback = JobFeedback::create_job_failed_feedback(
                    stream_id.clone(),
                    job_type.clone(),
                    e.to_string(),
                );
                if let Err(feedback_err) = self.feedback.publish(failed_feedback).await {
                    warn!(
                        "Failed to publish job failed feedback for {}: {}",
                        stream_id, feedback_err
                    );
                }
                // if job can be skipped, just acknowledge job
                if msg.job.can_skip() {
                    if let Err(e) = self.work_commander.ack(&msg.id).await {
                        error!("Failed to acknowledge job {}: {}", stream_id, e);
                    }
                } else {
                    // Left unacked so it is retried with backoff; stash why, so
                    // that if it burns through its attempts the dead-lettered
                    // entry says what kept failing instead of just naming the
                    // job.
                    let reason = e.to_string();
                    if let Err(rec_err) = self.work_commander.record_failure(&msg.id, &reason).await
                    {
                        warn!(
                            "Failed to record failure reason for job {}: {}",
                            stream_id, rec_err
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// Download `images` on every host concurrently.
///
/// Hosts run in parallel (each host is an independent hypervisor with its own
/// network/storage), while images on a single host are downloaded sequentially
/// to avoid saturating that host's storage backend.  Failures are logged and
/// do not abort other hosts or images.
pub(crate) async fn download_images_on_hosts(
    clients: Vec<(String, Arc<dyn VmHostClient>)>,
    images: &[VmOsImage],
) {
    // One task per host rather than one shared `join_all` future, so a single
    // host's long download (wget/decompress/checksum over SSH) cannot delay the
    // others. Images on a single host are still processed sequentially to avoid
    // saturating that host's storage.
    let tasks: Vec<_> = clients
        .into_iter()
        .map(|(host_name, client)| {
            let images = images.to_vec();
            tokio::spawn(async move {
                for image in &images {
                    info!("Checking image {} on host {}", image.url, host_name);
                    if let Err(e) = client.download_os_image(image).await {
                        warn!(
                            "Failed to download image {} on host {}: {}",
                            image.url, host_name, e
                        );
                    }
                }
            })
        })
        .collect();
    for t in tasks {
        if let Err(e) = t.await {
            warn!("Image download task panicked: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mocks::{MockChainExplorer, MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use crate::subscription::SubscriptionHandler;
    use lnvps_api_common::{ChannelWorkCommander, ExchangeRateService, MockDb, MockExchangeRate};
    use lnvps_db::{
        LNVpsDbBase, LineItemType, Subscription, SubscriptionLineItem, SubscriptionPayment,
        UserSshKey, Vm,
    };

    mod download_parallel {
        use super::*;
        use crate::host::dummy_host::DummyVmHost;
        use async_trait::async_trait;
        use lnvps_api_common::retry::OpResult;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        /// Wraps DummyVmHost, tracking concurrency of download_os_image calls.
        struct ConcurrencyTrackingHost {
            inner: DummyVmHost,
            active: Arc<AtomicUsize>,
            max_active: Arc<AtomicUsize>,
            downloads: Arc<AtomicUsize>,
        }

        impl ConcurrencyTrackingHost {
            fn new(
                active: Arc<AtomicUsize>,
                max_active: Arc<AtomicUsize>,
                downloads: Arc<AtomicUsize>,
            ) -> Self {
                Self {
                    inner: DummyVmHost::new(),
                    active,
                    max_active,
                    downloads,
                }
            }
        }

        #[async_trait]
        impl VmHostClient for ConcurrencyTrackingHost {
            async fn get_info(&self) -> OpResult<crate::host::VmHostInfo> {
                self.inner.get_info().await
            }

            async fn download_os_image(&self, image: &VmOsImage) -> OpResult<()> {
                let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_active.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                self.active.fetch_sub(1, Ordering::SeqCst);
                self.downloads.fetch_add(1, Ordering::SeqCst);
                self.inner.download_os_image(image).await
            }

            async fn generate_mac(&self, vm: &Vm) -> OpResult<String> {
                self.inner.generate_mac(vm).await
            }

            async fn list_snapshots(
                &self,
                vm: &Vm,
            ) -> OpResult<Vec<lnvps_api_common::host::VmSnapshot>> {
                self.inner.list_snapshots(vm).await
            }

            async fn create_snapshot(
                &self,
                vm: &Vm,
                name: &str,
                description: Option<&str>,
            ) -> OpResult<()> {
                self.inner.create_snapshot(vm, name, description).await
            }

            async fn rollback_snapshot(&self, vm: &Vm, name: &str) -> OpResult<()> {
                self.inner.rollback_snapshot(vm, name).await
            }

            async fn delete_snapshot(&self, vm: &Vm, name: &str) -> OpResult<()> {
                self.inner.delete_snapshot(vm, name).await
            }

            async fn start_vm(&self, vm: &Vm) -> OpResult<()> {
                self.inner.start_vm(vm).await
            }

            async fn stop_vm(&self, vm: &Vm) -> OpResult<()> {
                self.inner.stop_vm(vm).await
            }

            async fn reset_vm(&self, vm: &Vm) -> OpResult<()> {
                self.inner.reset_vm(vm).await
            }

            async fn create_vm(&self, req: &crate::host::FullVmInfo) -> OpResult<()> {
                self.inner.create_vm(req).await
            }

            async fn delete_vm(&self, vm: &Vm) -> OpResult<()> {
                self.inner.delete_vm(vm).await
            }

            async fn unlink_primary_disk(&self, vm: &Vm) -> OpResult<()> {
                self.inner.unlink_primary_disk(vm).await
            }

            async fn import_template_disk(&self, cfg: &crate::host::FullVmInfo) -> OpResult<()> {
                self.inner.import_template_disk(cfg).await
            }

            async fn resize_disk(&self, cfg: &crate::host::FullVmInfo) -> OpResult<()> {
                self.inner.resize_disk(cfg).await
            }

            async fn get_vm_state(&self, vm: &Vm) -> OpResult<lnvps_api_common::VmRunningState> {
                self.inner.get_vm_state(vm).await
            }

            async fn get_all_vm_states(
                &self,
            ) -> OpResult<Vec<(u64, lnvps_api_common::VmRunningState)>> {
                self.inner.get_all_vm_states().await
            }

            async fn configure_vm(&self, cfg: &crate::host::FullVmInfo) -> OpResult<()> {
                self.inner.configure_vm(cfg).await
            }

            async fn patch_firewall(&self, cfg: &crate::host::FullVmInfo) -> OpResult<()> {
                self.inner.patch_firewall(cfg).await
            }

            async fn get_time_series_data(
                &self,
                vm: &Vm,
                series: crate::host::TimeSeries,
            ) -> OpResult<Vec<crate::host::TimeSeriesData>> {
                self.inner.get_time_series_data(vm, series).await
            }

            async fn connect_terminal(&self, vm: &Vm) -> OpResult<crate::host::TerminalStream> {
                self.inner.connect_terminal(vm).await
            }
        }

        /// Regression: image downloads must run in parallel across hosts
        /// (previously hosts were processed strictly sequentially).
        #[tokio::test]
        async fn test_download_images_parallel_across_hosts() {
            let active = Arc::new(AtomicUsize::new(0));
            let max_active = Arc::new(AtomicUsize::new(0));
            let downloads = Arc::new(AtomicUsize::new(0));

            let clients: Vec<(String, Arc<dyn VmHostClient>)> = (0..3)
                .map(|i| {
                    (
                        format!("host-{i}"),
                        Arc::new(ConcurrencyTrackingHost::new(
                            active.clone(),
                            max_active.clone(),
                            downloads.clone(),
                        )) as Arc<dyn VmHostClient>,
                    )
                })
                .collect();

            let img = |id: u64, url: &str| VmOsImage {
                id,
                distribution: lnvps_db::OsDistribution::Debian,
                flavour: "server".to_string(),
                version: "12".to_string(),
                enabled: true,
                release_date: Utc::now(),
                url: url.to_string(),
                cpu_arch: CpuArch::X86_64,
                default_username: None,
                sha2: None,
                sha2_url: None,
                encrypted: false,
            };
            let images = vec![
                img(1, "https://example.com/a.qcow2"),
                img(2, "https://example.com/b.qcow2"),
            ];

            download_images_on_hosts(clients, &images).await;

            // 3 hosts x 2 images
            assert_eq!(downloads.load(Ordering::SeqCst), 6);
            // Hosts overlap: at some point more than one download was active
            assert!(
                max_active.load(Ordering::SeqCst) >= 2,
                "downloads did not overlap across hosts (max_active = {})",
                max_active.load(Ordering::SeqCst)
            );
            // Images per host are sequential: never more than one per host,
            // so the max possible is the number of hosts
            assert!(max_active.load(Ordering::SeqCst) <= 3);
        }
    }

    /// Regression test: a probe is LNVPS's own VM on the operator's machine and
    /// must not be offered as an importable one. Its domain name parses to an
    /// id past any `AUTO_INCREMENT` column, so it reaches discovery looking
    /// exactly like an untracked customer VM.
    #[tokio::test]
    async fn test_list_unmanaged_vms_hides_probes() -> Result<()> {
        use crate::host::dummy_host::DummyVmHost;
        use lnvps_api_common::HostVmSpec;

        fn spec(id: u64, name: &str) -> HostVmSpec {
            HostVmSpec {
                host_vm_id: id as i64,
                mapped_vm_id: Some(id),
                name: Some(name.to_string()),
                cpu: 1,
                memory: 1_000_000_000,
                disk_size: 10_000_000_000,
                disk_storage: None,
                mac_address: None,
                running: false,
            }
        }

        let db = Arc::new(MockDb::default());
        db.create_host(&VmHost {
            kind: VmHostKind::Dummy,
            region_id: 1,
            name: "dummy-host".to_string(),
            ip: "http://localhost".to_string(),
            enabled: true,
            ..Default::default()
        })
        .await?;

        let probe = crate::provisioner::probe_vm_id(1);
        DummyVmHost::set_host_vms(vec![spec(probe, "probe"), spec(101, "VM101")]).await;

        let worker = setup_worker(db.clone()).await?;
        let listed: Vec<u64> = worker
            .list_unmanaged_vms(1)
            .await?
            .iter()
            .filter_map(|s| s.mapped_vm_id)
            .collect();

        assert!(!listed.contains(&probe), "a probe must not be importable");
        assert!(
            listed.contains(&101),
            "a real untracked VM must still be listed"
        );

        DummyVmHost::clear_host_vms().await;
        Ok(())
    }

    async fn setup_worker(db: Arc<MockDb>) -> Result<Worker> {
        setup_worker_with_delete_after(db, 0).await
    }

    #[tokio::test]
    async fn test_vm_snapshot_job_runs_and_reports() -> Result<()> {
        let _snapshots =
            lnvps_api_common::host::dummy_host::DummyVmHost::exclusive_snapshots().await;
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        let worker = setup_worker(db.clone()).await?;
        lnvps_api_common::host::dummy_host::DummyVmHost::clear_all_snapshots().await;
        db.set_vm_addon(vm_id, lnvps_db::VmAddonKind::Snapshot, 3, 0, "Snapshots")
            .await?;

        let job = |action| WorkJob::VmSnapshot {
            vm_id,
            user_id: None,
            action,
            reply_channel: "test".to_string(),
        };
        let done = worker
            .try_job(&job(SnapshotAction::Create {
                name: "first".to_string(),
                description: None,
            }))
            .await?;
        assert!(done.unwrap().contains("done"));
        assert_eq!(
            worker
                .subscription_handler
                .vm_provisioner()
                .list_snapshots(vm_id)
                .await?
                .len(),
            1
        );

        let failed = worker
            .try_job(&job(SnapshotAction::Restore {
                name: "missing".to_string(),
            }))
            .await?;
        assert!(failed.unwrap().contains("failed"));

        worker
            .try_job(&job(SnapshotAction::Delete {
                name: "first".to_string(),
            }))
            .await?;
        assert!(
            worker
                .subscription_handler
                .vm_provisioner()
                .list_snapshots(vm_id)
                .await?
                .is_empty()
        );
        Ok(())
    }

    /// Regression test: one broken host must not abort the `PatchHosts` sweep.
    ///
    /// The loop used `?`, so the first host whose client could not be built (a
    /// bad address, a hypervisor that is down) ended the job and every host
    /// after it in the list went unpatched — for as long as that host stayed
    /// broken, which is indefinitely.
    #[tokio::test]
    async fn test_patch_hosts_continues_past_a_failing_host() -> Result<()> {
        let db = Arc::new(MockDb::default());
        // A Proxmox host whose address cannot be parsed: `get_host_client`
        // fails, which is what used to abort the sweep.
        db.create_host(&VmHost {
            kind: VmHostKind::Proxmox,
            region_id: 1,
            name: "broken-host".to_string(),
            ip: "not a url".to_string(),
            enabled: true,
            ..Default::default()
        })
        .await?;
        db.create_host(&VmHost {
            kind: VmHostKind::Dummy,
            region_id: 1,
            name: "dummy-host".to_string(),
            enabled: true,
            ..Default::default()
        })
        .await?;

        let worker = setup_worker(db.clone()).await?;
        worker
            .try_job(&WorkJob::PatchHosts)
            .await
            .expect("a single unpatchable host must not fail the whole sweep");
        Ok(())
    }

    #[tokio::test]
    async fn purge_expired_records_job_drops_only_expired_rows() -> Result<()> {
        let db = Arc::new(MockDb::default());
        {
            let mut rows = db.swap_order_clients.lock().await;
            for (id, order, age) in [(1u64, "OLD", 400i64), (2, "NEW", 30)] {
                rows.push(lnvps_db::SwapOrderClient {
                    id,
                    order_id: order.to_string(),
                    created: Utc::now() - TimeDelta::days(age),
                    ..Default::default()
                });
            }
        }
        let worker = setup_worker(db.clone()).await?;
        worker.try_job(&WorkJob::PurgeExpiredRecords).await?;
        let rows = db.swap_order_clients.lock().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].order_id, "NEW");
        Ok(())
    }

    #[tokio::test]
    async fn purge_job_clears_old_user_ips_and_keeps_the_country() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let old = db.upsert_user(&[4u8; 32]).await?;
        let fresh = db.upsert_user(&[5u8; 32]).await?;
        for (id, age) in [(old, 400i64), (fresh, 10)] {
            let mut u = db.get_user(id).await?;
            u.geo_ip = Some("203.0.113.5".to_string());
            u.geo_country_code = Some("IRL".to_string());
            u.geo_updated = Some(Utc::now() - TimeDelta::days(age));
            db.update_user(&u).await?;
        }
        let worker = setup_worker(db.clone()).await?;
        worker.try_job(&WorkJob::PurgeExpiredRecords).await?;
        let old = db.get_user(old).await?;
        assert!(old.geo_ip.is_none());
        assert_eq!(old.geo_country_code.as_deref(), Some("IRL"));
        assert!(db.get_user(fresh).await?.geo_ip.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn purge_job_truncates_old_audit_ips_and_keeps_the_chain_valid() -> Result<()> {
        let db = Arc::new(MockDb::default());
        {
            let mut log = db.audit_log.lock().await;
            for (i, (ip, age)) in [("203.0.113.77", 120i64), ("198.51.100.9", 5)]
                .into_iter()
                .enumerate()
            {
                let prev = log
                    .last()
                    .map(|e| e.hash.clone())
                    .unwrap_or_else(|| lnvps_db::audit::GENESIS_HASH.to_string());
                let mut entry = lnvps_db::NewAuditEntry::new("user", Some(1), "auth.login");
                entry.ip = Some(ip.to_string());
                log.push(lnvps_db::AuditEntry::seal(
                    i as u64 + 1,
                    (Utc::now() - TimeDelta::days(age)).timestamp(),
                    &prev,
                    entry,
                ));
            }
        }
        let worker = setup_worker(db.clone()).await?;
        worker.try_job(&WorkJob::PurgeExpiredRecords).await?;
        let rows = db.audit_range(0, 10).await?;
        assert_eq!(rows[0].ip.as_deref(), Some("203.0.113.0"));
        assert_eq!(rows[1].ip.as_deref(), Some("198.51.100.9"));
        assert!(lnvps_db::audit::verify_chain(&rows, None).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn purge_job_also_drops_abuse_cases_a_year_after_closing() -> Result<()> {
        let db = Arc::new(MockDb::default());
        {
            let mut rows = db.abuse_cases.lock().await;
            for (id, closed_days) in [(1u64, 400i64), (2, 10)] {
                rows.push(lnvps_db::AbuseCase {
                    id,
                    created: Utc::now() - TimeDelta::days(closed_days + 1),
                    closed_at: Some(Utc::now() - TimeDelta::days(closed_days)),
                    ..Default::default()
                });
            }
        }
        let worker = setup_worker(db.clone()).await?;
        worker.try_job(&WorkJob::PurgeExpiredRecords).await?;
        let rows = db.abuse_cases.lock().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 2);
        Ok(())
    }

    #[tokio::test]
    async fn an_abuse_notice_with_no_way_to_reach_the_customer_does_not_fail_the_job() -> Result<()>
    {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[3u8; 32]).await?;
        let case = db
            .insert_abuse_case(&lnvps_db::AbuseCase::default())
            .await?;
        let action_id = db
            .insert_abuse_action(&lnvps_db::AbuseAction {
                case_id: case,
                ..Default::default()
            })
            .await?;
        let worker = setup_worker(db.clone()).await?;
        worker
            .try_job(&WorkJob::SendAbuseNotice {
                user_id,
                subject: "s".to_string(),
                message: "m".to_string(),
                action_id: Some(action_id),
            })
            .await?;
        assert!(db.get_abuse_action(action_id).await?.notified_at.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn an_abuse_reporter_email_without_smtp_is_a_no_op() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let worker = setup_worker(db).await?;
        worker
            .try_job(&WorkJob::SendAbuseReporterEmail {
                to: "r@example.com".to_string(),
                subject: "s".to_string(),
                message: "m".to_string(),
            })
            .await?;
        Ok(())
    }

    /// A marketplace node's pools are created by its own daemon, and nobody at
    /// LNVPS maps them by hand. Until they were imported, an approved node had
    /// no `vm_host_disk` row at all, so no VM could be placed on it and the
    /// only sign was a warning per patch.
    #[tokio::test]
    async fn a_marketplace_pool_is_imported_as_a_host_disk() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let host_id = db
            .create_host(&VmHost {
                kind: VmHostKind::MarketplaceNode,
                region_id: 1,
                name: "node-7".to_string(),
                enabled: true,
                ..Default::default()
            })
            .await?;
        let host = db.get_host(host_id).await?;
        let worker = setup_worker(db.clone()).await?;

        let reported = vec![lnvps_api_common::host::VmHostDiskInfo {
            name: "default".to_string(),
            size: 1024,
            used: 0,
        }];
        worker.reconcile_host_disks(&host, &reported).await?;

        let disks = db.list_host_disks(host_id).await?;
        assert_eq!(disks.len(), 1, "the node's pool must become a disk");
        assert_eq!(disks[0].name, "default");
        assert_eq!(disks[0].size, 1024);
        assert!(
            disks[0].enabled,
            "approval is the gate, not a second switch"
        );

        // The capacity is re-read like cpu and memory are, and importing is
        // idempotent: a second sweep must not add the pool again.
        worker
            .reconcile_host_disks(
                &host,
                &[lnvps_api_common::host::VmHostDiskInfo {
                    name: "default".to_string(),
                    size: 2048,
                    used: 0,
                }],
            )
            .await?;
        let disks = db.list_host_disks(host_id).await?;
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].size, 2048);
        Ok(())
    }

    /// An LNVPS-owned host's pools are not all for guests: `local` and
    /// `backups` on a Proxmox host are Proxmox's own. Importing them would put
    /// the operator's backup space up for sale.
    #[tokio::test]
    async fn a_proxmox_pool_is_not_imported() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let host_id = db
            .create_host(&VmHost {
                kind: VmHostKind::Proxmox,
                region_id: 1,
                name: "pve".to_string(),
                enabled: true,
                ..Default::default()
            })
            .await?;
        let host = db.get_host(host_id).await?;
        let worker = setup_worker(db.clone()).await?;

        worker
            .reconcile_host_disks(
                &host,
                &[lnvps_api_common::host::VmHostDiskInfo {
                    name: "backups".to_string(),
                    size: 1024,
                    used: 0,
                }],
            )
            .await?;

        assert!(
            db.list_host_disks(host_id).await?.is_empty(),
            "an unmapped pool on an LNVPS host stays unmapped"
        );
        Ok(())
    }

    /// Regression test: reconciliation sweeps must visit disabled hosts too.
    ///
    /// Both the OS image download and `PatchHosts` listed hosts with
    /// `list_hosts()`, which hides disabled hosts and hosts in disabled regions.
    /// A disabled host therefore never received new images (a reinstall of a VM
    /// still living there then failed on a missing local image) and never had
    /// its cpu/memory/disk sizes re-read. `enabled` gates placement, not
    /// existence.
    #[tokio::test]
    async fn test_reconcile_hosts_include_disabled_hosts() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let enabled_id = db
            .create_host(&VmHost {
                kind: VmHostKind::Proxmox,
                region_id: 1,
                name: "enabled-host".to_string(),
                enabled: true,
                ..Default::default()
            })
            .await?;
        let disabled_id = db
            .create_host(&VmHost {
                kind: VmHostKind::Proxmox,
                region_id: 1,
                name: "disabled-host".to_string(),
                enabled: false,
                ..Default::default()
            })
            .await?;

        // Precondition: the placement listing is what used to be used here.
        assert!(
            db.list_hosts().await?.iter().all(|h| h.id != disabled_id),
            "precondition: list_hosts() hides disabled hosts"
        );

        let worker = setup_worker(db.clone()).await?;
        let targets = worker.reconcile_hosts().await?;

        assert!(
            targets.iter().any(|h| h.id == disabled_id),
            "a disabled host must still be reconciled"
        );
        assert!(
            targets.iter().any(|h| h.id == enabled_id),
            "an enabled host must still be reconciled"
        );
        Ok(())
    }

    /// A node whose probe cannot even be attempted must not have its host
    /// enabled.
    ///
    /// This is the gate the whole marketplace rests on: an enabled host is one
    /// LNVPS will place paying customers on, and the only thing that should
    /// open it is a VM having actually run there. A gate that opened on a
    /// failure — or on nothing at all — would put customers on hardware nobody
    /// has tested.
    async fn a_marketplace_host(db: &Arc<dyn LNVpsDb>) -> Result<(u64, u64)> {
        let user_id = db.upsert_user(&[5u8; 32]).await?;
        let operator_id = db
            .insert_marketplace_operator(&lnvps_db::MarketplaceOperator {
                user_id,
                enabled: true,
                ..Default::default()
            })
            .await?;
        let node_id = db
            .insert_marketplace_node(&lnvps_db::MarketplaceNode {
                operator_id,
                name: "node".to_string(),
                status: lnvps_db::MarketplaceNodeStatus::Approved,
                ..Default::default()
            })
            .await?;
        let host_id = db
            .create_host(&VmHost {
                kind: lnvps_db::VmHostKind::MarketplaceNode,
                region_id: 1,
                name: "node".to_string(),
                enabled: false,
                marketplace_node_id: Some(node_id),
                ..Default::default()
            })
            .await?;
        Ok((node_id, host_id))
    }

    #[tokio::test]
    async fn a_pinned_checksum_follows_the_published_one() -> Result<()> {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let fresh = "d3".repeat(64);
        Mock::given(path("/SHA512SUMS"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("{fresh}  debian-13-genericcloud-amd64.raw\n")),
            )
            .mount(&server)
            .await;

        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let image = lnvps_db::VmOsImage {
            id: 6,
            distribution: lnvps_db::OsDistribution::Debian,
            flavour: "server".to_string(),
            version: "13".to_string(),
            enabled: true,
            release_date: chrono::Utc::now(),
            url: format!("{}/debian-13-genericcloud-amd64.raw", server.uri()),
            cpu_arch: lnvps_db::CpuArch::X86_64,
            default_username: Some("debian".to_string()),
            sha2: Some("cb".repeat(64)),
            sha2_url: Some(format!("{}/SHA512SUMS", server.uri())),
            encrypted: false,
        };
        mock.os_images.lock().await.insert(6, image.clone());
        let worker = setup_worker(mock.clone()).await?;

        worker.download_os_images(Some(6)).await?;
        assert_eq!(db.get_os_image(6).await?.sha2, Some(fresh.clone()));

        worker.refresh_os_image_checksums().await?;
        assert_eq!(db.get_os_image(6).await?.sha2, Some(fresh.clone()));

        let mut stale = db.get_os_image(6).await?;
        stale.sha2 = Some("cb".repeat(64));
        mock.os_images.lock().await.insert(6, stale);
        worker.refresh_os_image_checksums().await?;
        assert_eq!(db.get_os_image(6).await?.sha2, Some(fresh));
        Ok(())
    }

    #[tokio::test]
    async fn a_node_failing_probes_in_a_row_is_cordoned() -> Result<()> {
        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let (node_id, host_id) = a_marketplace_host(&db).await?;
        let mut host = db.get_host(host_id).await?;
        host.enabled = true;
        db.update_host(&host).await?;
        let worker = setup_worker(mock.clone()).await?;
        let failed = || lnvps_db::MarketplaceNodeHealth {
            node_id,
            failure: Some("no".to_string()),
            ..Default::default()
        };

        db.insert_marketplace_node_health(&lnvps_db::MarketplaceNodeHealth {
            node_id,
            passed: true,
            ..Default::default()
        })
        .await?;
        for _ in 1..PROBE_FAILURES_TO_CORDON {
            db.insert_marketplace_node_health(&failed()).await?;
            assert!(!worker.cordon_if_failing(node_id).await?);
            assert!(db.get_host(host_id).await?.enabled);
        }

        db.insert_marketplace_node_health(&failed()).await?;
        assert!(worker.cordon_if_failing(node_id).await?);
        assert!(!db.get_host(host_id).await?.enabled);
        assert!(!worker.cordon_if_failing(node_id).await?, "cordoned twice");
        Ok(())
    }

    #[tokio::test]
    async fn a_node_gone_quiet_is_reported_once() -> Result<()> {
        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let (node_id, _) = a_marketplace_host(&db).await?;
        let worker = setup_worker(mock.clone()).await?;
        let seen = chrono::Utc::now();
        db.touch_marketplace_node(node_id, seen).await?;

        for (after, expect) in [
            (chrono::Duration::minutes(2), false),
            (NODE_QUIET_AFTER + chrono::Duration::minutes(1), true),
            (NODE_QUIET_AFTER + chrono::Duration::minutes(7), false),
        ] {
            let alerted = worker.alert_quiet_marketplace_nodes(seen + after).await?;
            assert_eq!(alerted.contains(&node_id), expect, "quiet for {after}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_underlay_is_not_judged_without_a_control_key() -> Result<()> {
        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let (node_id, _) = a_marketplace_host(&db).await?;
        let worker = setup_worker(mock.clone()).await?;
        let node = db.get_marketplace_node(node_id).await?;

        assert_eq!(worker.underlay_failure(&node).await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn a_first_passing_probe_enables_the_host() -> Result<()> {
        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let (node_id, host_id) = a_marketplace_host(&db).await?;
        let worker = setup_worker(mock.clone()).await?;

        assert!(!worker.has_passed_a_probe(node_id).await?);
        worker
            .admit_after_probe(node_id, false, &crate::provisioner::ProbeResult::default())
            .await?;

        assert!(db.get_host(host_id).await?.enabled);
        Ok(())
    }

    #[tokio::test]
    async fn a_later_passing_probe_leaves_a_disabled_host_alone() -> Result<()> {
        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let (node_id, host_id) = a_marketplace_host(&db).await?;
        db.insert_marketplace_node_health(&lnvps_db::MarketplaceNodeHealth {
            node_id,
            failure: Some("no".to_string()),
            ..Default::default()
        })
        .await?;
        db.insert_marketplace_node_health(&lnvps_db::MarketplaceNodeHealth {
            node_id,
            passed: true,
            ..Default::default()
        })
        .await?;
        let worker = setup_worker(mock.clone()).await?;

        let proven = worker.has_passed_a_probe(node_id).await?;
        worker
            .admit_after_probe(node_id, proven, &crate::provisioner::ProbeResult::default())
            .await?;

        assert!(proven);
        assert!(
            !db.get_host(host_id).await?.enabled,
            "a host an admin disabled was re-enabled by a routine probe"
        );
        Ok(())
    }

    #[cfg(feature = "linux-ssh")]
    #[tokio::test]
    async fn a_host_is_not_enabled_without_a_passing_probe() -> Result<()> {
        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let user_id = db.upsert_user(&[4u8; 32]).await?;
        let operator_id = db
            .insert_marketplace_operator(&lnvps_db::MarketplaceOperator {
                user_id,
                enabled: true,
                ..Default::default()
            })
            .await?;
        let node_id = db
            .insert_marketplace_node(&lnvps_db::MarketplaceNode {
                operator_id,
                name: "unproven".to_string(),
                status: lnvps_db::MarketplaceNodeStatus::Approved,
                ..Default::default()
            })
            .await?;
        let host_id = db
            .create_host(&VmHost {
                kind: lnvps_db::VmHostKind::MarketplaceNode,
                region_id: 1,
                name: "unproven".to_string(),
                enabled: false,
                marketplace_node_id: Some(node_id),
                ..Default::default()
            })
            .await?;

        let worker = setup_worker(mock.clone()).await?;
        // No tunnel, so the probe cannot even be specified. The sweep records
        // the failure and carries on rather than returning an error: this runs
        // from `handle_job`, and an error there stops every other job in the
        // batch.
        worker.probe_marketplace_node().await?;

        assert!(
            !db.get_host(host_id).await?.enabled,
            "a host was opened to customers without a VM ever running on it"
        );

        // Written down, so the node has a cooldown and an admin can see why it
        // never came into service.
        let (health, _) = db.list_marketplace_node_health(node_id, 10, 0).await?;
        assert_eq!(health.len(), 1, "an unprobeable node recorded nothing");
        assert!(!health[0].passed);
        assert!(
            health[0]
                .failure
                .as_deref()
                .unwrap_or_default()
                .contains("could not be specified"),
            "{:?}",
            health[0].failure
        );
        Ok(())
    }

    /// A node that cannot be probed must not monopolise every sweep.
    ///
    /// One node is probed per run, never-probed first. A node whose probe
    /// failed before it could be specified used to record nothing, so it stayed
    /// "never probed" forever: it was selected again five minutes later, and
    /// again, and no other node in the fleet was ever reached. A broken node
    /// silently disabled the health gate for every other operator's hardware.
    #[cfg(feature = "linux-ssh")]
    #[tokio::test]
    async fn an_unprobeable_node_does_not_starve_the_fleet() -> Result<()> {
        let mock = Arc::new(MockDb::empty());
        let db: Arc<dyn LNVpsDb> = mock.clone();
        let user_id = db.upsert_user(&[5u8; 32]).await?;
        let operator_id = db
            .insert_marketplace_operator(&lnvps_db::MarketplaceOperator {
                user_id,
                enabled: true,
                ..Default::default()
            })
            .await?;

        // Two nodes, neither probeable (no tunnel), so selection is decided
        // purely by what the previous sweep recorded.
        let mut node_ids = Vec::new();
        for name in ["first", "second"] {
            let node_id = db
                .insert_marketplace_node(&lnvps_db::MarketplaceNode {
                    operator_id,
                    name: name.to_string(),
                    status: lnvps_db::MarketplaceNodeStatus::Approved,
                    ..Default::default()
                })
                .await?;
            db.create_host(&VmHost {
                kind: lnvps_db::VmHostKind::MarketplaceNode,
                region_id: 1,
                name: name.to_string(),
                enabled: false,
                marketplace_node_id: Some(node_id),
                ..Default::default()
            })
            .await?;
            node_ids.push(node_id);
        }

        let worker = setup_worker(mock.clone()).await?;
        worker.probe_marketplace_node().await?;
        worker.probe_marketplace_node().await?;

        // The second sweep moved on: the first node is now inside its cooldown.
        for node_id in node_ids {
            let (health, _) = db.list_marketplace_node_health(node_id, 10, 0).await?;
            assert_eq!(
                health.len(),
                1,
                "node {node_id} was probed the wrong number of times"
            );
        }
        Ok(())
    }

    async fn setup_worker_with_delete_after(db: Arc<MockDb>, delete_after: u16) -> Result<Worker> {
        let mut settings = mock_settings();
        settings.delete_after = delete_after;
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        // Renewals priced in EUR against a BTC credit balance need a rate.
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let work_commander = Arc::new(ChannelWorkCommander::new());
        let cache = VmStateCache::new();
        let sub_handler = SubscriptionHandler::new(
            settings.clone(),
            db.clone(),
            node.clone(),
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            lnvps_api_common::VatClient::new(),
            work_commander.clone(),
            cache.clone(),
        )?;
        Worker::new(
            db,
            work_commander,
            sub_handler,
            node,
            None,
            &settings,
            cache,
            None,
        )
        .await
    }

    /// Create a VM linked to a subscription with the given created timestamp and is_setup state.
    /// Returns (vm_id, subscription_id).
    async fn add_vm_with_subscription(
        db: &Arc<MockDb>,
        sub_created: DateTime<Utc>,
        is_setup: bool,
    ) -> Result<(u64, u64)> {
        let pubkey: [u8; 32] = rand::random();
        let user_id = db.upsert_user(&pubkey).await?;
        let ssh_key_id = db
            .insert_user_ssh_key(&UserSshKey {
                id: 0,
                name: "test".to_string(),
                user_id,
                created: Utc::now(),
                key_data: "ssh-rsa AAA==".into(),
            })
            .await?;

        let (subscription_id, line_item_ids) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "test sub".to_string(),
                    description: None,
                    created: sub_created,
                    expires: if is_setup {
                        Some(sub_created.add(TimeDelta::days(30)))
                    } else {
                        None
                    },
                    is_active: is_setup,
                    is_setup,
                    currency: "BTC".to_string(),
                    interval_amount: 1,
                    interval_type: lnvps_db::IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::Vps,
                    name: "test item".to_string(),
                    description: None,
                    amount: 1000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await?;

        let vm = Vm {
            id: 0,
            host_id: 1,
            user_id,
            image_id: 1,
            template_id: Some(1),
            custom_template_id: None,
            ssh_key_id: Some(ssh_key_id),
            subscription_line_item_id: line_item_ids[0],
            disk_id: 1,
            mac_address: "ff:ff:ff:ff:ff:ff".to_string(),
            deleted: false,
            ..Default::default()
        };
        let vm_id = db.insert_vm(&vm).await?;
        Ok((vm_id, subscription_id))
    }

    fn make_subscription_payment(
        subscription_id: u64,
        user_id: u64,
        created: DateTime<Utc>,
        expires: DateTime<Utc>,
        id: u8,
    ) -> SubscriptionPayment {
        SubscriptionPayment {
            id: vec![id; 32],
            subscription_id,
            user_id,
            created,
            expires,
            amount: 1000,
            currency: "BTC".to_string(),
            payment_method: lnvps_db::PaymentMethod::Lightning,
            payment_type: lnvps_db::SubscriptionPaymentType::Renewal,
            external_data: lnvps_db::EncryptedString::from("test"),
            external_id: None,
            is_paid: false,
            rate: 1.0,
            time_value: Some(2592000),
            metadata: None,
            tax: 0,
            processing_fee: 0,
            paid_at: None,
            tax_rate: None,
            tax_country_code: None,
            tax_treatment: None,
            tax_evidence: None,
            tax_breakdown: None,
            refunded_payment_id: None,
            status: Default::default(),
            renewal_source: None,
        }
    }

    /// Set the monthly transfer allowance on the mock's standard template.
    async fn set_template_transfer_gb(db: &Arc<MockDb>, gb: Option<u32>) {
        db.templates
            .lock()
            .await
            .get_mut(&1)
            .expect("mock template")
            .transfer_gb = gb;
    }

    /// Book outbound traffic for a VM in the current quota period.
    async fn book_traffic(db: &Arc<MockDb>, vm_id: u64, bytes_out: u64) {
        db.add_vm_traffic(vm_id, Utc::now().date_naive(), 0, bytes_out)
            .await
            .expect("book traffic");
    }

    fn warned_key(vm_id: u64, threshold: u8) -> String {
        let (period_start, _) = quota_period(Utc::now().date_naive());
        Worker::transfer_warned_key(vm_id, period_start, threshold)
    }

    /// A VM comfortably inside its allowance must not be told anything.
    #[tokio::test]
    async fn test_transfer_quota_below_threshold_is_silent() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, Some(100)).await;
        // 50 GB of a 100 GB allowance.
        book_traffic(&db, vm_id, 50_000_000_000).await;

        let worker = setup_worker(db.clone()).await?;
        worker.check_transfer_quotas().await?;

        assert!(worker.kv.get(&warned_key(vm_id, 80)).await?.is_none());
        assert!(worker.kv.get(&warned_key(vm_id, 100)).await?.is_none());
        Ok(())
    }

    /// Crossing 80% warns once, and only once for that month — the check runs
    /// repeatedly and must not mail the customer on every pass.
    #[tokio::test]
    async fn test_transfer_quota_warns_once_per_threshold() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, Some(100)).await;
        book_traffic(&db, vm_id, 85_000_000_000).await;

        let worker = setup_worker(db.clone()).await?;
        worker.check_transfer_quotas().await?;
        assert!(
            worker.kv.get(&warned_key(vm_id, 80)).await?.is_some(),
            "crossing 80% must warn"
        );

        // A second pass has nothing new to say. The hourly gate is cleared so
        // this exercises the per-threshold suppression, not the cadence.
        worker.set_last_check_transfer(DateTime::UNIX_EPOCH).await?;
        worker.check_transfer_quotas().await?;
        assert!(
            worker.kv.get(&warned_key(vm_id, 100)).await?.is_none(),
            "still under 100%, so the 100% warning must not fire"
        );
        Ok(())
    }

    /// A VM that jumps straight past its allowance must be told it is over, not
    /// that it is at 80%.
    #[tokio::test]
    async fn test_transfer_quota_reports_highest_threshold_crossed() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, Some(100)).await;
        book_traffic(&db, vm_id, 150_000_000_000).await;

        let worker = setup_worker(db.clone()).await?;
        worker.check_transfer_quotas().await?;

        assert!(
            worker.kv.get(&warned_key(vm_id, 100)).await?.is_some(),
            "over the allowance must report the 100% threshold"
        );
        assert!(
            worker.kv.get(&warned_key(vm_id, 80)).await?.is_none(),
            "the lower threshold must not also fire"
        );
        Ok(())
    }

    /// An unmetered plan has no allowance to be near, however much it sends.
    #[tokio::test]
    async fn test_transfer_quota_ignores_unmetered_plans() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, None).await;
        book_traffic(&db, vm_id, 900_000_000_000).await;

        let worker = setup_worker(db.clone()).await?;
        worker.check_transfer_quotas().await?;

        assert!(worker.kv.get(&warned_key(vm_id, 100)).await?.is_none());
        assert!(worker.kv.get(&warned_key(vm_id, 80)).await?.is_none());
        Ok(())
    }

    async fn queued_configure_vm(worker: &Worker, vm_id: u64) -> bool {
        let mut found = false;
        while let Ok(Ok(jobs)) =
            tokio::time::timeout(Duration::from_millis(50), worker.work_commander.recv()).await
        {
            found |= jobs
                .iter()
                .any(|j| matches!(j.job, WorkJob::ConfigureVm { vm_id: v, .. } if v == vm_id));
        }
        found
    }

    #[tokio::test]
    async fn test_transfer_quota_exceeded_throttles_once() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, Some(100)).await;
        let worker = setup_worker(db.clone()).await?;

        worker.check_transfer_quotas().await?;
        assert!(!queued_configure_vm(&worker, vm_id).await);
        assert!(
            !FullVmInfo::load(vm_id, db.clone())
                .await?
                .transfer_throttled
        );

        book_traffic(&db, vm_id, 100_000_000_000).await;
        worker.set_last_check_transfer(DateTime::UNIX_EPOCH).await?;
        worker.check_transfer_quotas().await?;
        assert!(queued_configure_vm(&worker, vm_id).await);
        let info = FullVmInfo::load(vm_id, db.clone()).await?;
        assert!(info.transfer_throttled);
        assert_eq!(
            info.limits().network_mbps,
            Some(lnvps_api_common::TRANSFER_THROTTLE_MBPS)
        );
        worker.configure_vm(vm_id, None).await?;

        worker.set_last_check_transfer(DateTime::UNIX_EPOCH).await?;
        worker.check_transfer_quotas().await?;
        assert!(
            !queued_configure_vm(&worker, vm_id).await,
            "an already throttled VM is not reconfigured every pass"
        );
        Ok(())
    }

    /// A reconfigure that fails must not be taken as applied. The throttle is
    /// queued again on the next pass until a reconfigure succeeds, instead of
    /// the VM staying at full speed with the throttle believed to be in place.
    #[tokio::test]
    async fn test_failed_throttle_reconfigure_is_retried() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, Some(100)).await;
        let worker = setup_worker(db.clone()).await?;
        book_traffic(&db, vm_id, 150_000_000_000).await;

        let broken = db
            .create_host(&VmHost {
                kind: VmHostKind::Proxmox,
                region_id: 1,
                name: "broken-host".to_string(),
                ip: "not a url".to_string(),
                enabled: true,
                ..Default::default()
            })
            .await?;
        let real_host = db.get_vm(vm_id).await?.host_id;
        db.vms.lock().await.get_mut(&vm_id).unwrap().host_id = broken;

        worker.check_transfer_quotas().await?;
        assert!(queued_configure_vm(&worker, vm_id).await);
        assert!(worker.configure_vm(vm_id, None).await.is_err());
        assert_ne!(
            worker.kv.get(&Worker::transfer_throttle_key(vm_id)).await?,
            Some(vec![1]),
            "a failed reconfigure is not recorded as throttled"
        );

        worker.set_last_check_transfer(DateTime::UNIX_EPOCH).await?;
        worker.check_transfer_quotas().await?;
        assert!(
            queued_configure_vm(&worker, vm_id).await,
            "the throttle is queued again after the failure"
        );

        db.vms.lock().await.get_mut(&vm_id).unwrap().host_id = real_host;
        worker.configure_vm(vm_id, None).await?;
        assert_eq!(
            worker.kv.get(&Worker::transfer_throttle_key(vm_id)).await?,
            Some(vec![1])
        );
        worker.set_last_check_transfer(DateTime::UNIX_EPOCH).await?;
        worker.check_transfer_quotas().await?;
        assert!(
            !queued_configure_vm(&worker, vm_id).await,
            "once applied, it is not re-queued"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_transfer_throttle_lifts_when_the_period_resets() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, Some(100)).await;
        let (period_start, _) = quota_period(Utc::now().date_naive());
        db.add_vm_traffic(vm_id, period_start.pred_opt().unwrap(), 0, 200_000_000_000)
            .await?;
        let worker = setup_worker(db.clone()).await?;

        worker.check_transfer_quotas().await?;
        assert!(
            queued_configure_vm(&worker, vm_id).await,
            "a VM over last month's allowance is restored even with no stored state"
        );
        worker.configure_vm(vm_id, None).await?;
        assert_eq!(
            worker.kv.get(&Worker::transfer_throttle_key(vm_id)).await?,
            Some(vec![0]),
            "the reconfigure records what it applied"
        );

        worker
            .kv
            .store(&Worker::transfer_throttle_key(vm_id), &[1])
            .await?;
        set_template_transfer_gb(&db, None).await;
        worker.set_last_check_transfer(DateTime::UNIX_EPOCH).await?;
        worker.check_transfer_quotas().await?;
        assert!(
            queued_configure_vm(&worker, vm_id).await,
            "removing the allowance lifts the throttle"
        );
        Ok(())
    }

    /// The check is hourly, not once per 30-second VM sweep: the figures move
    /// slowly and it costs a query per metered VM.
    #[tokio::test]
    async fn test_transfer_quota_check_is_rate_limited() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        set_template_transfer_gb(&db, Some(100)).await;

        let worker = setup_worker(db.clone()).await?;
        // First pass has nothing to report but stamps the check time.
        worker.check_transfer_quotas().await?;

        book_traffic(&db, vm_id, 150_000_000_000).await;
        worker.check_transfer_quotas().await?;
        assert!(
            worker.kv.get(&warned_key(vm_id, 100)).await?.is_none(),
            "a second pass within the hour must be skipped entirely"
        );

        worker.set_last_check_transfer(DateTime::UNIX_EPOCH).await?;
        worker.check_transfer_quotas().await?;
        assert!(
            worker.kv.get(&warned_key(vm_id, 100)).await?.is_some(),
            "once the cadence allows it, the warning fires"
        );
        Ok(())
    }

    /// Every state read funnels through `handle_vm_state`, so that is where
    /// traffic accounting has to happen — otherwise the periodic sweep, which
    /// is the only pass that visits every VM, would record nothing.
    ///
    /// The first read can only establish a baseline; the second is the one that
    /// has a difference to attribute.
    #[tokio::test]
    async fn test_handle_vm_state_records_traffic() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        let worker = setup_worker(db.clone()).await?;
        let vm = db.get_vm(vm_id).await?;

        let reading = |net_in: u64, net_out: u64| VmRunningState {
            state: VmRunningStates::Running,
            net_in,
            net_out,
            ..Default::default()
        };

        worker
            .handle_vm_state(Ok(reading(1_000, 4_000)), &vm)
            .await?;
        let today = Utc::now().date_naive();
        assert_eq!(
            db.get_vm_traffic_total(vm_id, today, today).await?,
            (0, 0),
            "a single reading has no difference to attribute"
        );

        worker
            .handle_vm_state(Ok(reading(1_250, 9_000)), &vm)
            .await?;
        assert_eq!(
            db.get_vm_traffic_total(vm_id, today, today).await?,
            (250, 5_000),
            "the sweep must fold the counter difference into today's row"
        );
        Ok(())
    }

    /// The periodic fleet sweep — not just the per-VM check dispatched on
    /// customer action — has to attempt host key capture, otherwise a VM nobody
    /// touches never gets any keys.
    #[tokio::test]
    async fn test_check_vms_on_host_attempts_host_key_capture() -> Result<()> {
        let db = Arc::new(MockDb::default());
        // A host with no SSH key is skipped outright, so the scan path needs one.
        db.hosts
            .lock()
            .await
            .get_mut(&1)
            .expect("mock host")
            .ssh_key = Some(lnvps_db::EncryptedString::from("not-a-usable-key"));
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        db.insert_vm_ip_assignment(&VmIpAssignment {
            vm_id,
            ip_range_id: 1,
            ip: "10.0.0.5".to_string(),
            ..Default::default()
        })
        .await?;

        let worker = setup_worker(db.clone()).await?;
        // Capture only runs for a VM the cache believes is up.
        worker
            .vm_state_cache
            .set_state(
                vm_id,
                VmRunningState {
                    state: VmRunningStates::Running,
                    ..Default::default()
                },
            )
            .await?;

        let vm = db.get_vm(vm_id).await?;
        worker.check_vms_on_host(vm.host_id, &[&vm]).await?;

        // The scan itself needs a real SSH session to the host; the recorded
        // attempt is what proves the sweep reached capture.
        assert!(
            worker.kv.get(&host_key_attempt_key(vm_id)).await?.is_some(),
            "periodic sweep did not attempt host key capture"
        );
        Ok(())
    }

    async fn reconcile_setup(
        desired: bool,
    ) -> Result<(Arc<MockDb>, Worker, u64, lnvps_api_common::host::dummy_host::DummyVmHost)> {
        use lnvps_api_common::host::dummy_host::DummyVmHost;
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        db.set_vm_desired_running(vm_id, desired).await?;
        let worker = setup_worker(db.clone()).await?;
        let host = DummyVmHost::new().with_host_id(1);
        let info = FullVmInfo::load(vm_id, db.clone()).await?;
        host.create_vm(&info).await?;
        insert_history_at(&db, vm_id, VmHistoryActionType::Started, 3600).await?;
        *host.boot_time.lock().await = Some(Utc::now().timestamp() - 60);
        Ok((db, worker, vm_id, host))
    }

    async fn insert_history_at(
        db: &Arc<MockDb>,
        vm_id: u64,
        action_type: VmHistoryActionType,
        seconds_ago: i64,
    ) -> Result<()> {
        db.insert_vm_history(&lnvps_db::VmHistory {
            id: 0,
            vm_id,
            action_type,
            timestamp: Utc::now() - TimeDelta::seconds(seconds_ago),
            initiated_by_user: None,
            previous_state: None,
            new_state: None,
            metadata: None,
            description: None,
        })
        .await?;
        Ok(())
    }

    async fn reconcile_with_state(
        worker: &Worker,
        db: &Arc<MockDb>,
        vm_id: u64,
        host: &lnvps_api_common::host::dummy_host::DummyVmHost,
        state: VmRunningStates,
        started_on_host: &mut SweepBudget,
    ) -> Result<()> {
        let boot_time = host.boot_time().await?;
        let vm = db.get_vm(vm_id).await?;
        worker
            .reconcile_desired_state(&vm, &state, host, false, boot_time, started_on_host)
            .await;
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_does_not_restart_a_guest_shutdown_on_an_up_host() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        *host.boot_time.lock().await = Some(Utc::now().timestamp() - 86_400);
        let mut started = SweepBudget::default();
        reconcile_with_state(&worker, &db, vm_id, &host, VmRunningStates::Running, &mut started)
            .await?;
        for _ in 0..10 {
            let mut started = SweepBudget::default();
            reconcile_with_state(
                &worker,
                &db,
                vm_id,
                &host,
                VmRunningStates::Stopped,
                &mut started,
            )
            .await?;
        }
        assert!(host.start_calls.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_restarts_once_after_a_host_reboot() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        *host.boot_time.lock().await = Some(Utc::now().timestamp() - 86_400);
        let mut started = SweepBudget::default();
        reconcile_with_state(&worker, &db, vm_id, &host, VmRunningStates::Running, &mut started)
            .await?;
        worker
            .kv
            .store(
                &autostart_seen_running_key(vm_id),
                &((Utc::now().timestamp() - 600) as u64).to_le_bytes(),
            )
            .await?;
        *host.boot_time.lock().await = Some(Utc::now().timestamp() - 300);
        for _ in 0..3 {
            let mut started = SweepBudget::default();
            reconcile_with_state(
                &worker,
                &db,
                vm_id,
                &host,
                VmRunningStates::Stopped,
                &mut started,
            )
            .await?;
        }
        assert_eq!(*host.start_calls.lock().await, vec![vm_id]);
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_first_sweep_starts_when_host_booted_after_last_start() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        *host.boot_time.lock().await = Some(Utc::now().timestamp() - 600);
        let mut started = SweepBudget::default();
        reconcile_with_state(&worker, &db, vm_id, &host, VmRunningStates::Stopped, &mut started)
            .await?;
        assert_eq!(*host.start_calls.lock().await, vec![vm_id]);
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_first_sweep_leaves_vm_stopped_when_host_booted_before_last_start()
    -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        *host.boot_time.lock().await = Some(Utc::now().timestamp() - 86_400);
        insert_history_at(&db, vm_id, VmHistoryActionType::Restarted, 600).await?;
        let mut started = SweepBudget::default();
        reconcile_with_state(&worker, &db, vm_id, &host, VmRunningStates::Stopped, &mut started)
            .await?;
        assert!(host.start_calls.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_never_starts_when_the_host_boot_time_is_unknown() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        *host.boot_time.lock().await = None;
        let mut started = SweepBudget::default();
        reconcile_with_state(&worker, &db, vm_id, &host, VmRunningStates::Stopped, &mut started)
            .await?;
        assert!(host.start_calls.lock().await.is_empty());
        Ok(())
    }

    async fn reconcile(
        worker: &Worker,
        db: &Arc<MockDb>,
        vm_id: u64,
        host: &lnvps_api_common::host::dummy_host::DummyVmHost,
        migrating: bool,
        started_on_host: &mut SweepBudget,
    ) -> Result<()> {
        let boot_time = host.boot_time().await?;
        let vm = db.get_vm(vm_id).await?;
        worker
            .reconcile_desired_state(
                &vm,
                &VmRunningStates::Stopped,
                host,
                migrating,
                boot_time,
                started_on_host,
            )
            .await;
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_starts_desired_running_vm_once() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        let mut started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        assert_eq!(*host.start_calls.lock().await, vec![vm_id]);
        let history = db.list_vm_history(vm_id).await?;
        assert!(
            history
                .iter()
                .any(|h| matches!(h.action_type, VmHistoryActionType::Started))
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_leaves_vm_stopped_on_purpose() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(false).await?;
        let mut started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        assert!(host.start_calls.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_never_starts_disabled_deleted_expired_or_migrating() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        let mut started = SweepBudget::default();

        reconcile(&worker, &db, vm_id, &host, true, &mut started).await?;

        let mut vm = db.get_vm(vm_id).await?;
        vm.disabled = true;
        db.update_vm(&vm).await?;
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        vm.disabled = false;
        db.update_vm(&vm).await?;

        let mut sub = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await?;
        let expires = sub.expires;
        sub.expires = Some(Utc::now() - TimeDelta::days(1));
        db.update_subscription(&sub).await?;
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        sub.expires = expires;
        db.update_subscription(&sub).await?;

        db.vms.lock().await.get_mut(&vm_id).unwrap().deleted = true;
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;

        assert!(host.start_calls.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_never_restarts_a_migration_source() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        db.insert_vm_migration(&lnvps_db::VmMigration {
            vm_id,
            source_host_id: 1,
            target_host_id: 2,
            state: lnvps_db::VmMigrationState::InProgress,
            ..Default::default()
        })
        .await?;
        let open: std::collections::HashSet<u64> = db
            .list_open_vm_migrations()
            .await?
            .into_iter()
            .map(|m| m.vm_id)
            .collect();
        assert!(open.contains(&vm_id));
        let mut started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, open.contains(&vm_id), &mut started).await?;
        assert!(host.start_calls.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_staggers_starts_on_one_host() -> Result<()> {
        let (db, worker, first, host) = reconcile_setup(true).await?;
        let (second, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        db.set_vm_desired_running(second, true).await?;
        host.create_vm(&FullVmInfo::load(second, db.clone()).await?)
            .await?;

        let mut started = SweepBudget::default();
        reconcile(&worker, &db, first, &host, false, &mut started).await?;
        reconcile(&worker, &db, second, &host, false, &mut started).await?;
        assert_eq!(*host.start_calls.lock().await, vec![first]);

        let mut next_pass = SweepBudget::default();
        reconcile(&worker, &db, second, &host, false, &mut next_pass).await?;
        assert_eq!(*host.start_calls.lock().await, vec![first, second]);
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_backs_off_after_failed_starts() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        host.fail_starts
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..5 {
            let mut started = SweepBudget::default();
            reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        }
        assert_eq!(host.start_calls.lock().await.len(), 1);

        let cfg = worker.settings.provisioner_config.autostart.clone();
        let key = autostart_attempt_key(vm_id);
        let now = Utc::now().timestamp() as u64;
        worker
            .store_autostart_attempt(&key, 2, now - cfg.retry_secs(2) + 60)
            .await;
        let mut started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        assert_eq!(host.start_calls.lock().await.len(), 1);

        worker
            .store_autostart_attempt(&key, 2, now - cfg.retry_secs(2) - 60)
            .await;
        let mut started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        assert_eq!(host.start_calls.lock().await.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_autostart_flag_follows_desired_state() -> Result<()> {
        let (db, worker, vm_id, host) = reconcile_setup(true).await?;
        let mut started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        assert_eq!(host.autostart.lock().await.get(&vm_id), Some(&true));

        db.set_vm_desired_running(vm_id, false).await?;
        let mut started = SweepBudget::default();
        reconcile(&worker, &db, vm_id, &host, false, &mut started).await?;
        assert_eq!(host.autostart.lock().await.get(&vm_id), Some(&false));
        Ok(())
    }

    #[tokio::test]
    async fn test_stop_and_start_record_desired_state() -> Result<()> {
        let (db, _worker, vm_id, host) = reconcile_setup(true).await?;
        let dyn_db: Arc<dyn LNVpsDb> = db.clone();
        let vm = db.get_vm(vm_id).await?;
        lnvps_api_common::host::record_desired_running(&dyn_db, &host, &vm, false).await?;
        assert!(!db.get_vm(vm_id).await?.desired_running);
        assert_eq!(host.autostart.lock().await.get(&vm_id), Some(&false));
        lnvps_api_common::host::record_desired_running(&dyn_db, &host, &vm, true).await?;
        assert!(db.get_vm(vm_id).await?.desired_running);
        Ok(())
    }

    #[tokio::test]
    async fn test_expiry_stops_the_vm_and_renewal_starts_it_again() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, sub_id) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        db.set_vm_desired_running(vm_id, true).await?;
        let worker = setup_worker(db.clone()).await?;
        let provisioner = worker.subscription_handler.vm_provisioner();
        let line_item = db
            .list_subscription_line_items(sub_id)
            .await?
            .into_iter()
            .next()
            .unwrap();
        let sub = db.get_subscription(sub_id).await?;

        let handler = worker
            .subscription_handler
            .make_line_item_handler(&line_item)
            .await?;
        handler.on_expired(&sub, &line_item).await?;
        assert!(
            !db.get_vm(vm_id).await?.desired_running,
            "expiry stops the VM on purpose, so the reconciler must not undo it"
        );

        let mut payment = make_subscription_payment(
            sub_id,
            sub.user_id,
            Utc::now(),
            Utc::now() + TimeDelta::hours(1),
            9,
        );
        payment.is_paid = true;
        let handler = worker
            .subscription_handler
            .make_line_item_handler(&line_item)
            .await?;
        handler.on_payment(&payment).await?;
        let _ = provisioner;
        assert!(
            db.get_vm(vm_id).await?.desired_running,
            "a paid renewal of an expired VM must start it again"
        );
        Ok(())
    }

    async fn host_key_retry_stamp_after_pass(
        age_of_vm: Option<TimeDelta>,
        action: VmHistoryActionType,
    ) -> Result<(u64, u64)> {
        let db = Arc::new(MockDb::default());
        db.hosts
            .lock()
            .await
            .get_mut(&1)
            .expect("mock host")
            .ssh_key = Some(lnvps_db::EncryptedString::from("not-a-usable-key"));
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        db.insert_vm_ip_assignment(&VmIpAssignment {
            vm_id,
            ip_range_id: 1,
            ip: "10.0.0.5".to_string(),
            ..Default::default()
        })
        .await?;
        if let Some(age) = age_of_vm {
            db.insert_vm_history(&lnvps_db::VmHistory {
                id: 0,
                vm_id,
                action_type: action,
                timestamp: Utc::now() - age,
                initiated_by_user: None,
                previous_state: None,
                new_state: None,
                metadata: None,
                description: None,
            })
            .await?;
        }
        let worker = setup_worker(db.clone()).await?;
        worker
            .vm_state_cache
            .set_state(
                vm_id,
                VmRunningState {
                    state: VmRunningStates::Running,
                    ..Default::default()
                },
            )
            .await?;
        let earlier = (Utc::now().timestamp() - 60) as u64;
        worker
            .kv
            .store(&host_key_attempt_key(vm_id), &earlier.to_le_bytes())
            .await?;

        let vm = db.get_vm(vm_id).await?;
        let host = db.get_host(vm.host_id).await?;
        worker
            .capture_vm_ssh_host_keys(&vm, &host, &mut HostSshSession::default())
            .await;

        let stamp = worker.kv.get(&host_key_attempt_key(vm_id)).await?.unwrap();
        Ok((earlier, u64::from_le_bytes(stamp.as_slice().try_into()?)))
    }

    #[tokio::test]
    async fn test_new_vm_without_host_keys_is_rescanned_every_pass() -> Result<()> {
        for action in [
            VmHistoryActionType::Created,
            VmHistoryActionType::Reinstalled,
        ] {
            let (earlier, stamp) =
                host_key_retry_stamp_after_pass(Some(TimeDelta::minutes(2)), action).await?;
            assert!(
                stamp > earlier,
                "a VM that booted minutes ago must be rescanned despite a scan a minute ago"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_old_vm_without_host_keys_backs_off_hourly() -> Result<()> {
        for age in [None, Some(TimeDelta::hours(2))] {
            let (earlier, stamp) =
                host_key_retry_stamp_after_pass(age, VmHistoryActionType::Created).await?;
            assert_eq!(
                stamp, earlier,
                "an old VM must wait out the hourly back-off"
            );
        }
        Ok(())
    }

    /// Regression: unassigning an IP from a deleted VM must not queue a `ConfigureVm` job.
    ///
    /// A deleted VM no longer exists on the host, so reconfiguring it always
    /// fails; the job just churns in the queue.
    #[tokio::test]
    async fn test_unassign_vm_ip_skips_configure_for_deleted_vm() -> Result<()> {
        for deleted in [true, false] {
            let db = Arc::new(MockDb::default());
            let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
            if deleted {
                db.delete_vm(vm_id).await?;
            }
            let assignment_id = db
                .insert_vm_ip_assignment(&VmIpAssignment {
                    vm_id,
                    ip_range_id: 1,
                    ip: "10.0.0.5".to_string(),
                    ..Default::default()
                })
                .await?;

            let worker = setup_worker(db.clone()).await?;
            worker.unassign_vm_ip(assignment_id, None).await?;

            let queued =
                tokio::time::timeout(Duration::from_millis(100), worker.work_commander.recv())
                    .await;
            if deleted {
                assert!(
                    queued.is_err(),
                    "deleted VM must not get a ConfigureVm job after unassigning its IP"
                );
            } else {
                let jobs = queued.expect("live VM should get a job")?;
                assert!(
                    jobs.iter()
                        .any(|j| matches!(j.job, WorkJob::ConfigureVm { .. })),
                    "live VM should get a ConfigureVm job"
                );
            }
        }
        Ok(())
    }

    /// An unpaid VM (subscription not set up) older than 1 hour must be deleted by check_vms.
    #[tokio::test]
    async fn test_check_vms_deletes_unpaid_vm_after_one_hour() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let old = Utc::now().sub(TimeDelta::hours(2));
        let (vm_id, _) = add_vm_with_subscription(&db, old, false).await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        // Never-paid VMs are purged entirely, not just soft-deleted.
        let vms = db.vms.lock().await;
        assert!(
            !vms.contains_key(&vm_id),
            "Unpaid VM older than 1 hour should be purged"
        );
        Ok(())
    }

    /// Regression: an admin-extended VM whose subscription is older than 1 hour must NOT be
    /// deleted. `admin_extend_vm` marks the subscription `is_setup = true`; the worker's cleanup
    /// keys off `is_setup`, so without that flag the VM would be wrongly deleted as unpaid.
    #[tokio::test]
    async fn test_check_vms_skips_admin_extended_vm() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let old = Utc::now().sub(TimeDelta::hours(2));
        // Simulate an admin extension: subscription is old but marked set up/active with a
        // future expiry (what admin_extend_vm now does).
        let (vm_id, subscription_id) = add_vm_with_subscription(&db, old, false).await?;
        {
            let mut subs = db.subscriptions.lock().await;
            let sub = subs.get_mut(&subscription_id).expect("subscription exists");
            sub.is_setup = true;
            sub.is_active = true;
            sub.expires = Some(Utc::now().add(TimeDelta::days(30)));
        }

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        let vms = db.vms.lock().await;
        let deleted = vms.get(&vm_id).map(|v| v.deleted).unwrap_or(true);
        assert!(
            !deleted,
            "Admin-extended (is_setup) VM should not be deleted even when older than 1 hour"
        );
        Ok(())
    }

    /// An unpaid VM whose subscription was created less than 1 hour ago must NOT be deleted.
    #[tokio::test]
    async fn test_check_vms_skips_unpaid_vm_within_one_hour() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let recent = Utc::now().sub(TimeDelta::minutes(30));
        let (vm_id, _) = add_vm_with_subscription(&db, recent, false).await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        // VM should still be present and not deleted
        let vms = db.vms.lock().await;
        let deleted = vms.get(&vm_id).map(|v| v.deleted).unwrap_or(true);
        assert!(
            !deleted,
            "Unpaid VM younger than 1 hour should not be deleted"
        );
        Ok(())
    }

    /// An unpaid VM (older than 1 hour) with a non-expired pending payment must NOT be deleted.
    #[tokio::test]
    async fn test_check_vms_skips_unpaid_vm_with_pending_payment() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let old = Utc::now().sub(TimeDelta::hours(2));
        let (vm_id, subscription_id) = add_vm_with_subscription(&db, old, false).await?;
        let user_id = db.get_vm(vm_id).await?.user_id;

        // Add a pending (unpaid, not-yet-expired) payment for this subscription.
        db.insert_subscription_payment(&make_subscription_payment(
            subscription_id,
            user_id,
            Utc::now(),
            Utc::now().add(TimeDelta::minutes(10)),
            1,
        ))
        .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        // VM must NOT be deleted because there is a pending payment.
        let vms = db.vms.lock().await;
        let deleted = vms.get(&vm_id).map(|v| v.deleted).unwrap_or(true);
        assert!(
            !deleted,
            "Unpaid VM with a non-expired pending payment should not be deleted"
        );
        Ok(())
    }

    /// An unpaid VM (older than 1 hour) whose only payment is already expired must still be deleted.
    #[tokio::test]
    async fn test_check_vms_deletes_unpaid_vm_with_only_expired_payment() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let old = Utc::now().sub(TimeDelta::hours(2));
        let (vm_id, subscription_id) = add_vm_with_subscription(&db, old, false).await?;
        let user_id = db.get_vm(vm_id).await?.user_id;

        // Add a payment whose invoice has already expired.
        db.insert_subscription_payment(&make_subscription_payment(
            subscription_id,
            user_id,
            old,
            old.add(TimeDelta::minutes(10)),
            2,
        ))
        .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        // VM should be purged because the only payment is expired.
        let vms = db.vms.lock().await;
        assert!(
            !vms.contains_key(&vm_id),
            "Unpaid VM with only an expired payment should still be purged"
        );
        Ok(())
    }

    /// Regression (#194): an unpaid VM (older than 1 hour) whose on-chain payment quote has
    /// expired must NOT be purged when a deposit was already detected in the mempool
    /// (`external_id` holds the deposit outpoint) — confirmation may simply be slow.
    #[tokio::test]
    async fn test_check_vms_skips_unpaid_vm_with_detected_onchain_deposit() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let old = Utc::now().sub(TimeDelta::hours(2));
        let (vm_id, subscription_id) = add_vm_with_subscription(&db, old, false).await?;
        let user_id = db.get_vm(vm_id).await?.user_id;

        // Expired on-chain payment whose deposit was seen in the mempool (external_id set).
        let mut payment = make_subscription_payment(
            subscription_id,
            user_id,
            old,
            old.add(TimeDelta::hours(1)),
            3,
        );
        payment.payment_method = lnvps_db::PaymentMethod::OnChain;
        payment.external_id = Some("aabbccdd:0".to_string());
        db.insert_subscription_payment(&payment).await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        let vms = db.vms.lock().await;
        let deleted = vms.get(&vm_id).map(|v| v.deleted).unwrap_or(true);
        assert!(
            !deleted,
            "Unpaid VM with a detected (unconfirmed) on-chain deposit must not be purged"
        );
        Ok(())
    }

    /// Build an unpaid VM whose on-chain deposit was detected in the mempool and
    /// whose deposit transaction spends `input`.
    async fn add_vm_with_detected_deposit(db: &Arc<MockDb>, txid: &str) -> Result<u64> {
        let old = Utc::now().sub(TimeDelta::hours(26));
        let (vm_id, subscription_id) = add_vm_with_subscription(db, old, false).await?;
        let user_id = db.get_vm(vm_id).await?.user_id;

        let mut payment = make_subscription_payment(
            subscription_id,
            user_id,
            old,
            old.add(TimeDelta::hours(1)),
            9,
        );
        payment.payment_method = PaymentMethod::OnChain;
        payment.external_id = Some(format!("{txid}:0"));
        db.insert_subscription_payment(&payment).await?;
        Ok(vm_id)
    }

    /// A deposit whose coins were spent by another confirmed transaction is
    /// dead: its outpoint is dropped and the VM it was paying for is purged by
    /// the same sweep.
    #[tokio::test]
    async fn test_check_vms_purges_vm_whose_deposit_was_replaced() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let vm_id = add_vm_with_detected_deposit(&db, "deadtx").await?;

        let explorer = Arc::new(MockChainExplorer::default());
        explorer.set_inputs("deadtx", &["parent:12"]).await;
        explorer
            .set_outspend("parent:12", Some("replacement"), true)
            .await;
        let mut worker = setup_worker(db.clone()).await?;
        worker.chain_explorer = Some(explorer);
        worker.check_vms().await?;

        let payment = db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        assert!(
            payment.iter().all(|p| p.external_id.is_none()),
            "a replaced deposit must not keep its outpoint"
        );
        assert!(
            !db.vms.lock().await.contains_key(&vm_id),
            "VM whose deposit was replaced should be purged"
        );
        Ok(())
    }

    /// A deposit transaction the network has forgotten was replaced by one that
    /// does not pay us: it can never confirm, so it must stop holding the VM.
    #[tokio::test]
    async fn test_check_vms_purges_vm_whose_deposit_was_evicted() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let vm_id = add_vm_with_detected_deposit(&db, "evictedtx").await?;

        let mut worker = setup_worker(db.clone()).await?;
        worker.chain_explorer = Some(Arc::new(MockChainExplorer::default()));
        worker.check_vms().await?;

        let payments = db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        assert!(payments.iter().all(|p| p.external_id.is_none()));
        assert!(!db.vms.lock().await.contains_key(&vm_id));
        Ok(())
    }

    /// An unexpired quote is left alone: an explorer that has not seen the
    /// transaction yet is the normal state right after a broadcast.
    #[tokio::test]
    async fn test_check_conflicted_deposits_skips_unexpired_quote() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let old = Utc::now().sub(TimeDelta::hours(2));
        let (vm_id, subscription_id) = add_vm_with_subscription(&db, old, false).await?;
        let user_id = db.get_vm(vm_id).await?.user_id;
        let mut payment = make_subscription_payment(
            subscription_id,
            user_id,
            Utc::now(),
            Utc::now().add(TimeDelta::minutes(30)),
            8,
        );
        payment.payment_method = PaymentMethod::OnChain;
        payment.external_id = Some("freshtx:0".to_string());
        db.insert_subscription_payment(&payment).await?;

        let mut worker = setup_worker(db.clone()).await?;
        worker.chain_explorer = Some(Arc::new(MockChainExplorer::default()));
        worker.check_conflicted_deposits().await?;

        let payments = db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        assert!(payments.iter().all(|p| p.external_id.is_some()));
        Ok(())
    }

    /// A deposit still sitting unspent in the mempool keeps its outpoint, and
    /// keeps holding the VM.
    #[tokio::test]
    async fn test_check_vms_keeps_vm_whose_deposit_is_live() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let vm_id = add_vm_with_detected_deposit(&db, "livetx").await?;

        let explorer = Arc::new(MockChainExplorer::default());
        explorer.set_inputs("livetx", &["parent:0"]).await;
        explorer
            .set_outspend("parent:0", Some("livetx"), false)
            .await;
        let mut worker = setup_worker(db.clone()).await?;
        worker.chain_explorer = Some(explorer);
        worker.check_vms().await?;

        let payments = db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        assert!(payments.iter().all(|p| p.external_id.is_some()));
        assert!(db.vms.lock().await.contains_key(&vm_id));
        Ok(())
    }

    /// An explorer that cannot answer must leave the deposit alone: clearing on
    /// no information would purge a VM whose payment is still on its way.
    #[tokio::test]
    async fn test_check_conflicted_deposits_keeps_deposit_when_explorer_fails() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let vm_id = add_vm_with_detected_deposit(&db, "unknowntx").await?;

        let explorer = Arc::new(MockChainExplorer::default());
        *explorer.fail.lock().await = true;
        let mut worker = setup_worker(db.clone()).await?;
        worker.chain_explorer = Some(explorer);
        worker.check_conflicted_deposits().await?;

        let payments = db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        assert!(payments.iter().all(|p| p.external_id.is_some()));
        assert!(db.vms.lock().await.contains_key(&vm_id));
        Ok(())
    }

    /// Without a configured explorer the sweep is a no-op, and its timestamp is
    /// never advanced.
    #[tokio::test]
    async fn test_check_conflicted_deposits_without_explorer_is_noop() -> Result<()> {
        let db = Arc::new(MockDb::default());
        add_vm_with_detected_deposit(&db, "deadtx").await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_conflicted_deposits().await?;

        let payments = db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        assert!(payments.iter().all(|p| p.external_id.is_some()));
        assert_eq!(
            worker.get_last_check_deposits().await?,
            DateTime::UNIX_EPOCH
        );
        Ok(())
    }

    /// The sweep is hourly: a second call inside the window does no work.
    #[tokio::test]
    async fn test_check_conflicted_deposits_is_rate_limited() -> Result<()> {
        let db = Arc::new(MockDb::default());
        add_vm_with_detected_deposit(&db, "deadtx").await?;

        let mut worker = setup_worker(db.clone()).await?;
        worker.chain_explorer = Some(Arc::new(MockChainExplorer::default()));
        worker.set_last_check_deposits(Utc::now()).await?;
        worker.check_conflicted_deposits().await?;

        let payments = db
            .list_subscription_payments_by_method(PaymentMethod::OnChain)
            .await?;
        assert!(
            payments.iter().all(|p| p.external_id.is_some()),
            "rate-limited sweep must not have run"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_deposit_dead_requires_a_confirmed_conflict() -> Result<()> {
        let explorer = MockChainExplorer::default();
        explorer.set_inputs("tx", &["parent:1"]).await;

        // Unspent.
        assert_eq!(deposit_dead(&explorer, "tx").await?, None);

        // Spent by the deposit transaction itself.
        explorer.set_outspend("parent:1", Some("tx"), true).await;
        assert_eq!(deposit_dead(&explorer, "tx").await?, None);

        // Conflicting spend, but unconfirmed: it could itself be replaced.
        explorer
            .set_outspend("parent:1", Some("other"), false)
            .await;
        assert_eq!(deposit_dead(&explorer, "tx").await?, None);

        // Conflicting spend, confirmed.
        explorer.set_outspend("parent:1", Some("other"), true).await;
        assert_eq!(
            deposit_dead(&explorer, "tx").await?,
            Some(DepositDead::Replaced("other".to_string()))
        );

        // Not known to the explorer at all.
        assert_eq!(
            deposit_dead(&explorer, "never-seen").await?,
            Some(DepositDead::Evicted)
        );

        *explorer.fail.lock().await = true;
        assert!(deposit_dead(&explorer, "tx").await.is_err());
        Ok(())
    }

    async fn add_unpaid_vm_with_onchain_quote(
        db: &Arc<MockDb>,
        quote_expired: TimeDelta,
    ) -> Result<(u64, SubscriptionPayment)> {
        let expires = Utc::now().sub(quote_expired);
        let created = expires.sub(TimeDelta::hours(1));
        let (vm_id, subscription_id) = add_vm_with_subscription(db, created, false).await?;
        let user_id = db.get_vm(vm_id).await?.user_id;
        let mut payment = make_subscription_payment(subscription_id, user_id, created, expires, 4);
        payment.payment_method = lnvps_db::PaymentMethod::OnChain;
        payment.external_data = "bcrt1qpurged".into();
        db.insert_subscription_payment(&payment).await?;
        Ok((vm_id, payment))
    }

    #[tokio::test]
    async fn test_check_vms_deletes_unpaid_vm_with_onchain_quote_past_grace() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, payment) = add_unpaid_vm_with_onchain_quote(&db, TimeDelta::hours(25)).await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        assert!(!db.vms.lock().await.contains_key(&vm_id));
        let owner = db
            .get_onchain_address_owner("bcrt1qpurged")
            .await?
            .expect("the purge keeps who the address belongs to");
        assert_eq!(owner.user_id, payment.user_id);
        assert_eq!(owner.vm_id, Some(vm_id));
        assert_eq!(owner.subscription_id, Some(payment.subscription_id));
        assert_eq!(owner.payment_id, Some(payment.id.clone()));
        assert_eq!(owner.expires, Some(payment.expires));
        assert_eq!(owner.amount, Some(1000));
        assert_eq!(owner.status, lnvps_db::OnchainAddressOwnerStatus::Open);
        Ok(())
    }

    #[tokio::test]
    async fn test_check_vms_keeps_unpaid_vm_with_onchain_quote_within_grace() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_unpaid_vm_with_onchain_quote(&db, TimeDelta::minutes(10)).await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        assert!(db.vms.lock().await.contains_key(&vm_id));
        assert!(
            db.get_onchain_address_owner("bcrt1qpurged")
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_check_vms_onchain_grace_comes_from_the_onchain_config() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_unpaid_vm_with_onchain_quote(&db, TimeDelta::hours(25)).await?;
        db.insert_payment_method_config(&lnvps_db::PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::OnChain,
            "OC".to_string(),
            true,
            lnvps_db::ProviderConfig::OnChain(lnvps_db::OnChainProviderConfig {
                url: "https://x:10009".to_string(),
                cert_path: "c".into(),
                macaroon_path: "m".into(),
                address_type: lnvps_db::OnChainAddressType::WitnessPubkeyHash,
                account: None,
                min_confirmations: 1,
                unpaid_purge_grace_hours: 48,
            }),
        ))
        .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_vms().await?;

        assert!(db.vms.lock().await.contains_key(&vm_id));
        Ok(())
    }

    #[test]
    fn test_payment_blocks_unpaid_deletion() {
        let now = Utc::now();
        let none = TimeDelta::zero();
        let grace = TimeDelta::hours(24);
        let base = make_subscription_payment(
            1,
            1,
            now.sub(TimeDelta::hours(2)),
            now.sub(TimeDelta::hours(1)),
            5,
        );

        assert!(!payment_blocks_unpaid_deletion(&base, now, grace));

        let mut p = base.clone();
        p.expires = now.add(TimeDelta::minutes(10));
        assert!(payment_blocks_unpaid_deletion(&p, now, none));

        let mut p = base.clone();
        p.payment_method = lnvps_db::PaymentMethod::OnChain;
        p.external_id = Some("txid:0".to_string());
        assert!(payment_blocks_unpaid_deletion(&p, now, none));

        let mut p = base.clone();
        p.payment_method = lnvps_db::PaymentMethod::OnChain;
        assert!(!payment_blocks_unpaid_deletion(&p, now, none));
        assert!(payment_blocks_unpaid_deletion(&p, now, grace));
        assert!(!payment_blocks_unpaid_deletion(
            &p,
            now.add(TimeDelta::hours(24)),
            grace
        ));

        let mut p = base.clone();
        p.payment_method = lnvps_db::PaymentMethod::FixedFloat;
        assert!(payment_blocks_unpaid_deletion(&p, now, grace));

        let mut p = base.clone();
        p.external_id = Some("abc".to_string());
        assert!(!payment_blocks_unpaid_deletion(&p, now, grace));

        let mut p = base.clone();
        p.payment_method = lnvps_db::PaymentMethod::OnChain;
        p.external_id = Some("txid:0".to_string());
        p.is_paid = true;
        assert!(!payment_blocks_unpaid_deletion(&p, now, grace));
    }

    /// Drain all currently-queued work jobs without blocking, returning the count of
    /// `SendNotification` jobs whose title contains `needle`.
    async fn count_notifications(worker: &Worker, needle: &str) -> usize {
        let mut count = 0;
        loop {
            match tokio::time::timeout(
                std::time::Duration::from_millis(50),
                worker.work_commander.recv(),
            )
            .await
            {
                Ok(Ok(jobs)) => {
                    for j in jobs {
                        if let WorkJob::SendNotification { title: Some(t), .. } = &j.job {
                            if t.contains(needle) {
                                count += 1;
                            }
                        }
                    }
                }
                _ => break, // timed out (channel drained) or error
            }
        }
        count
    }

    /// Regression: an expired subscription within its grace period must only fire the
    /// "Expired" notification (and `on_expired`) ONCE, on the check where expiry is first
    /// detected — not on every CheckSubscriptions cycle. Previously the expired branch had
    /// no edge-trigger guard and re-ran every ~30s, re-stopping the VM and spamming
    /// notifications in an endless loop.
    #[tokio::test]
    async fn reassigned_addresses_are_told_to_the_owner_and_admins() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now();
        let (vm_id, _) = add_vm_with_subscription(&db, created, true).await?;
        let worker = setup_worker_with_delete_after(db.clone(), 30).await?;
        let vm = db.get_vm(vm_id).await?;
        let outcome = crate::provisioner::MigrationOutcome {
            vm: vm.clone(),
            migration_id: Some(1),
            method: lnvps_api_common::MigrationMethod::CopyAndAdopt,
            reassigned: vec![crate::provisioner::ReassignedIp {
                old_ip: "10.0.0.5".to_string(),
                new_ip: Some("10.9.0.5".to_string()),
            }],
            source_retained: true,
            needs_attention: None,
        };
        worker
            .after_cross_host_migration(vm.host_id, &outcome)
            .await;

        let mut user_msgs = Vec::new();
        let mut admin_msgs = Vec::new();
        while let Ok(Ok(jobs)) = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            worker.work_commander.recv(),
        )
        .await
        {
            for j in jobs {
                match j.job {
                    WorkJob::SendNotification {
                        user_id, message, ..
                    } => user_msgs.push((user_id, message)),
                    WorkJob::SendAdminNotification { message, .. } => admin_msgs.push(message),
                    _ => {}
                }
            }
        }
        assert_eq!(user_msgs.len(), 1);
        assert_eq!(user_msgs[0].0, vm.user_id);
        assert!(user_msgs[0].1.contains("10.0.0.5 is now 10.9.0.5"));
        assert!(admin_msgs.iter().any(|m| m.contains("deleted by hand")));
        Ok(())
    }

    #[tokio::test]
    async fn test_expired_subscription_notifies_once_within_grace_period() -> Result<()> {
        let db = Arc::new(MockDb::default());
        // Subscription created 40 days ago, so its 30-day expiry is ~10 days in the past
        // but well within a 30-day grace period.
        let created = Utc::now().sub(TimeDelta::days(40));
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, created, true).await?;
        let sub = db.get_subscription(subscription_id).await?;
        assert!(sub.expires.unwrap() < Utc::now(), "sub must be expired");

        let worker = setup_worker_with_delete_after(db.clone(), 30).await?;

        // First check: last_check is just before "now", so expiry (10 days ago) is NOT in
        // (last_check, now]. To exercise the first-detection edge we use a last_check from
        // before the expiry, then a later last_check for the subsequent cycle.
        let before_expiry = sub.expires.unwrap().sub(TimeDelta::days(1));
        worker
            .handle_subscription_state(&sub, before_expiry)
            .await?;
        let first = count_notifications(&worker, "Expired").await;
        assert!(
            first >= 1,
            "expired notification must fire when expiry is first detected (got {first})"
        );

        // Second check on a later cycle: last_check is now after the expiry, so the guard
        // (expires >= last_check) must suppress the repeat.
        let after_expiry = sub.expires.unwrap().add(TimeDelta::minutes(1));
        worker.handle_subscription_state(&sub, after_expiry).await?;
        let second = count_notifications(&worker, "Expired").await;
        assert_eq!(
            second, 0,
            "expired notification must NOT repeat on subsequent cycles within grace"
        );
        Ok(())
    }

    #[tokio::test]
    async fn expired_subscription_of_deleted_vm_is_never_notified() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now().sub(TimeDelta::days(40));
        let (vm_id, subscription_id) = add_vm_with_subscription(&db, created, true).await?;
        db.delete_vm(vm_id).await?;
        let sub = db.get_subscription(subscription_id).await?;
        let worker = setup_worker_with_delete_after(db.clone(), 30).await?;

        let after_expiry = sub.expires.unwrap().add(TimeDelta::minutes(1));
        for _ in 0..10 {
            worker.handle_subscription_state(&sub, after_expiry).await?;
        }
        assert_eq!(count_notifications(&worker, "Expired").await, 0);
        let history = db.list_vm_history(vm_id).await?;
        let expired = history
            .iter()
            .filter(|h| matches!(h.action_type, VmHistoryActionType::Expired))
            .count();
        assert!(expired <= 1);
        Ok(())
    }

    #[tokio::test]
    async fn an_admin_deleting_the_only_vm_deactivates_its_subscription() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now().sub(TimeDelta::days(5));
        let (vm_id, sub_id) = add_vm_with_subscription(&db, created, true).await?;
        let vm = db.get_vm(vm_id).await?;
        let admin_id = db.upsert_user(&rand::random::<[u8; 32]>()).await?;
        let worker = setup_worker(db.clone()).await?;

        worker
            .try_job(&WorkJob::DeleteVm {
                vm_id,
                reason: Some("abuse".to_string()),
                admin_user_id: Some(admin_id),
                purge: false,
                by_owner: false,
            })
            .await?;

        let sub = db.get_subscription(sub_id).await?;
        assert!(!sub.is_active && !sub.auto_renewal_enabled);
        let item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        assert!(item.deactivated_at.is_some());
        let history = db.list_vm_history_paginated(vm_id, 20, 0).await?;
        let deleted = history
            .iter()
            .find(|h| matches!(h.action_type, lnvps_db::VmHistoryActionType::Deleted))
            .expect("a deleted entry");
        assert_eq!(deleted.initiated_by_user, Some(admin_id));
        Ok(())
    }

    #[tokio::test]
    async fn an_owner_deleting_the_only_vm_deactivates_its_line_item() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now().sub(TimeDelta::days(5));
        let (vm_id, sub_id) = add_vm_with_subscription(&db, created, true).await?;
        let vm = db.get_vm(vm_id).await?;
        let worker = setup_worker(db.clone()).await?;

        worker
            .try_job(&WorkJob::DeleteVm {
                vm_id,
                reason: None,
                admin_user_id: None,
                purge: false,
                by_owner: true,
            })
            .await?;

        assert!(!db.get_subscription(sub_id).await?.is_active);
        let item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        assert!(item.deactivated_at.is_some());
        let history = db.list_vm_history_paginated(vm_id, 20, 0).await?;
        assert!(
            history
                .iter()
                .any(|h| matches!(h.action_type, lnvps_db::VmHistoryActionType::Deleted))
        );
        Ok(())
    }

    #[test]
    fn notification_guard_drops_repeated_expired_notice_inside_window() {
        let guard = NotificationGuard::new(Worker::CHECK_VMS_SECONDS * 2, 100);
        let t0 = Utc::now();
        let title = Some("[VM1] Expired");
        assert!(guard.admit(1, title, t0));
        assert!(!guard.admit(1, title, t0 + TimeDelta::seconds(30)));
        assert!(guard.admit(2, title, t0 + TimeDelta::seconds(30)));
        assert!(guard.admit(1, title, t0 + TimeDelta::seconds(61)));
        assert_eq!(guard.take_dropped(), 1);
        assert_eq!(guard.take_dropped(), 0);
    }

    #[test]
    fn notification_guard_caps_notifications_per_user() {
        let guard = NotificationGuard::new(3600, 3);
        let t0 = Utc::now();
        for i in 0..3 {
            assert!(guard.admit(1, Some(&format!("[VM{i}] Expires in 1 day")), t0));
        }
        assert!(!guard.admit(1, Some("[VM9] Expires in 1 day"), t0));
        assert!(guard.admit(2, Some("[VM9] Expires in 1 day"), t0));
        assert!(guard.admit(
            1,
            Some("[VM9] Expires in 1 day"),
            t0 + TimeDelta::seconds(3601)
        ));
    }

    #[tokio::test]
    async fn forty_distinct_payment_notifications_are_all_queued() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let worker = setup_worker(db).await?;
        let t0 = Utc::now();
        for i in 0..40 {
            worker
                .queue_notification_at(
                    7,
                    "paid".to_string(),
                    Some(format!("[VM{i}] Payment received")),
                    t0,
                )
                .await;
        }
        assert_eq!(count_notifications(&worker, "Payment received").await, 40);
        Ok(())
    }

    #[tokio::test]
    async fn forty_identical_expired_titles_queue_one() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let worker = setup_worker(db).await?;
        let t0 = Utc::now();
        for i in 0..40 {
            worker
                .queue_notification_at(
                    7,
                    "gone".to_string(),
                    Some("[VM3] Expired".to_string()),
                    t0 + TimeDelta::seconds(i),
                )
                .await;
        }
        assert_eq!(count_notifications(&worker, "Expired").await, 1);
        Ok(())
    }

    #[test]
    fn test_expiry_lead_window_capped_by_interval() {
        let mut sub = Subscription {
            id: 0,
            user_id: 0,
            company_id: 1,
            name: "s".to_string(),
            description: None,
            created: Utc::now(),
            expires: None,
            is_active: true,
            is_setup: true,
            currency: "EUR".to_string(),
            interval_amount: 1,
            interval_type: IntervalType::Month,
            setup_fee: 0,
            auto_renewal_enabled: true,
            external_id: None,
        };

        // Monthly billing: the fixed 1-day lead is well under half a month, so
        // the window is unchanged at 1 day.
        assert_eq!(expiry_lead_window(&sub), TimeDelta::days(1));
        assert_eq!(subscription_interval(&sub), TimeDelta::days(30));

        // Daily billing: the lead is capped at half the interval (12h), so a
        // freshly-renewed VM (expiry = now + 1 day) is not immediately "expiring
        // soon" again — the double-charge bug (VM 1828).
        sub.interval_type = IntervalType::Day;
        assert_eq!(subscription_interval(&sub), TimeDelta::days(1));
        assert_eq!(expiry_lead_window(&sub), TimeDelta::hours(12));

        // A 2-day interval caps at 1 day (== the max), not more.
        sub.interval_amount = 2;
        assert_eq!(expiry_lead_window(&sub), TimeDelta::days(1));

        // Hourly billing: the lead is half the interval (30 minutes), so a
        // just-renewed hourly subscription is not immediately "expiring soon".
        sub.interval_type = IntervalType::Hour;
        sub.interval_amount = 1;
        assert_eq!(subscription_interval(&sub), TimeDelta::hours(1));
        assert_eq!(expiry_lead_window(&sub), TimeDelta::minutes(30));
        sub.interval_amount = 6;
        assert_eq!(subscription_interval(&sub), TimeDelta::hours(6));
        assert_eq!(expiry_lead_window(&sub), TimeDelta::hours(3));

        // Yearly billing stays at the 1-day max.
        sub.interval_amount = 1;
        sub.interval_type = IntervalType::Year;
        assert_eq!(expiry_lead_window(&sub), TimeDelta::days(1));
    }

    /// Build a bare monthly subscription for the milestone unit tests.
    fn make_test_sub() -> Subscription {
        Subscription {
            id: 0,
            user_id: 0,
            company_id: 1,
            name: "s".to_string(),
            description: None,
            created: Utc::now(),
            expires: None,
            is_active: true,
            is_setup: true,
            currency: "EUR".to_string(),
            interval_amount: 1,
            interval_type: IntervalType::Month,
            setup_fee: 0,
            auto_renewal_enabled: false,
            external_id: None,
        }
    }

    #[test]
    fn test_reminder_milestones_scale_with_interval() {
        let mut sub = make_test_sub();
        // Monthly: full 7/3/1 day schedule, nearest-to-expiry first.
        assert_eq!(
            reminder_milestones(&sub),
            vec![TimeDelta::days(1), TimeDelta::days(3), TimeDelta::days(7)]
        );

        // Weekly: 7 days out is more than half the interval, so it is dropped.
        sub.interval_type = IntervalType::Day;
        sub.interval_amount = 7;
        assert_eq!(
            reminder_milestones(&sub),
            vec![TimeDelta::days(1), TimeDelta::days(3)]
        );

        // Daily: only the (capped) lead window survives.
        sub.interval_amount = 1;
        assert_eq!(reminder_milestones(&sub), vec![TimeDelta::hours(12)]);

        // A 4-day interval keeps a single 1-day reminder (the lead window),
        // never duplicated.
        sub.interval_amount = 4;
        assert_eq!(reminder_milestones(&sub), vec![TimeDelta::days(1)]);
    }

    #[test]
    fn test_due_reminder_fires_once_per_milestone() {
        let now = Utc::now();
        let mut sub = make_test_sub();
        sub.expires = Some(now.add(TimeDelta::days(7)));

        // The 7-day milestone falls in (last_check, now].
        assert_eq!(
            due_reminder(&sub, now, now.sub(TimeDelta::minutes(1))),
            Some(TimeDelta::days(7))
        );
        // Already past on the previous tick: no repeat.
        assert_eq!(
            due_reminder(&sub, now, now.add(TimeDelta::minutes(1))),
            None
        );
        // Nothing crossed yet.
        sub.expires = Some(now.add(TimeDelta::days(9)));
        assert_eq!(due_reminder(&sub, now, now.sub(TimeDelta::days(1))), None);

        // Worker downtime: 7-day and 3-day milestones both crossed since the
        // last check, but only the nearest-to-expiry one is sent.
        sub.expires = Some(now.add(TimeDelta::days(2)));
        assert_eq!(
            due_reminder(&sub, now, now.sub(TimeDelta::days(10))),
            Some(TimeDelta::days(3))
        );

        // Already expired: handled by the expired/grace branches instead.
        sub.expires = Some(now.sub(TimeDelta::hours(1)));
        assert_eq!(due_reminder(&sub, now, now.sub(TimeDelta::days(10))), None);

        // No expiry at all.
        sub.expires = None;
        assert_eq!(due_reminder(&sub, now, now.sub(TimeDelta::days(10))), None);
    }

    #[test]
    fn test_post_expiry_reminder_due() {
        let now = Utc::now();
        let expires = now.sub(TimeDelta::days(3));

        // Day 3 boundary crossed since the last check.
        assert_eq!(
            post_expiry_reminder_due(expires, now, now.sub(TimeDelta::hours(2))),
            Some(3)
        );
        // Same day already notified: the day-3 boundary is behind `last_check`.
        assert_eq!(
            post_expiry_reminder_due(
                now.sub(TimeDelta::days(3)).sub(TimeDelta::hours(2)),
                now,
                now.sub(TimeDelta::minutes(1))
            ),
            None
        );
        // Less than a day since expiry: the one-shot "Expired" notice covers it.
        assert_eq!(
            post_expiry_reminder_due(now.sub(TimeDelta::hours(5)), now, DateTime::UNIX_EPOCH),
            None
        );
    }

    #[test]
    fn test_deletion_countdown_helpers() {
        let now = Utc::now();
        let expires = now.sub(TimeDelta::days(10));
        assert_eq!(days_until_deletion(expires, TimeDelta::days(14), now), 4);
        // Never negative, even past the deletion date.
        assert_eq!(days_until_deletion(expires, TimeDelta::days(2), now), 0);

        let warning = deletion_warning(expires, TimeDelta::days(14));
        assert!(warning.contains(&format_timestamp(expires.add(TimeDelta::days(14)))));
        assert!(warning.contains("permanently deleted"));

        assert_eq!(format_days(1), "1 day");
        assert_eq!(format_days(0), "0 days");
        assert_eq!(format_days(4), "4 days");
        assert_eq!(
            format_timestamp(DateTime::from_timestamp(1_700_000_000, 0).unwrap()),
            "2023-11-14 22:13 UTC"
        );
    }

    /// A monthly subscription must be warned a week out, not only the day
    /// before, and the warning must not repeat on the next tick.
    #[tokio::test]
    async fn test_seven_day_expiry_reminder() -> Result<()> {
        let db = Arc::new(MockDb::default());
        // Created 23 days ago on a 30-day interval => expires in ~7 days.
        let created = Utc::now().sub(TimeDelta::days(23));
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, created, true).await?;
        let sub = db.get_subscription(subscription_id).await?;
        let worker = setup_worker_with_delete_after(db.clone(), 30).await?;

        let last_check = Utc::now().sub(TimeDelta::minutes(1));
        worker.handle_subscription_state(&sub, last_check).await?;
        assert_eq!(
            count_notifications(&worker, "Expires in 7 days").await,
            1,
            "a 7-day expiry reminder must be sent"
        );

        // Next tick: the milestone is behind `last_check` now, so it is silent.
        worker.handle_subscription_state(&sub, Utc::now()).await?;
        assert_eq!(
            count_notifications(&worker, "Expires in").await,
            0,
            "expiry reminders must not repeat within the same milestone"
        );
        Ok(())
    }

    /// An hourly VM whose owner deletes it stops billing and gets the unused
    /// part of what credit paid for back as credit.
    #[tokio::test]
    async fn an_owner_deleting_an_hourly_vm_returns_unused_time_as_credit() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now().sub(TimeDelta::hours(4));
        let (vm_id, sub_id) = add_vm_with_subscription(&db, created, true).await?;
        let vm = db.get_vm(vm_id).await?;
        // 4 of the 8 paid hours are left.
        {
            let mut subs = db.subscriptions.lock().await;
            let sub = subs.get_mut(&sub_id).unwrap();
            sub.interval_type = IntervalType::Hour;
            sub.auto_renewal_enabled = true;
            sub.expires = Some(Utc::now().add(TimeDelta::hours(4)));
        }
        let mut payment = make_subscription_payment(
            sub_id,
            vm.user_id,
            created,
            Utc::now().add(TimeDelta::hours(4)),
            9,
        );
        payment.is_paid = true;
        payment.amount = 8_000;
        payment.time_value = Some(8 * 3600);
        db.insert_subscription_payment(&payment).await?;
        db.account_credit_debits
            .lock()
            .await
            .push(lnvps_db::AccountCreditDebit {
                user_id: vm.user_id,
                subscription_payment_id: Some(payment.id.clone()),
                amount: 8_000,
                currency: "BTC".to_string(),
                payment_amount: 8_000,
                settled: true,
                ..Default::default()
            });
        let worker = setup_worker(db.clone()).await?;

        let out = worker
            .try_job(&WorkJob::DeleteVm {
                vm_id,
                reason: Some("Deleted by its owner".to_string()),
                admin_user_id: None,
                purge: false,
                by_owner: true,
            })
            .await?;
        assert!(out.unwrap().contains("by its owner"));

        assert!(db.get_vm(vm_id).await?.deleted);
        let sub = db.get_subscription(sub_id).await?;
        assert!(!sub.is_active && !sub.auto_renewal_enabled, "billing stops");
        let balance = db.get_account_credit(vm.user_id, "BTC").await?.balance;
        assert!(
            (3_990..=4_000).contains(&balance),
            "about half of 8000 returned, got {balance}"
        );
        assert!(count_notifications(&worker, "Deleted").await >= 1);
        // The history credits the owner, not an administrator.
        let history = db.list_vm_history_paginated(vm_id, 20, 0).await?;
        let deleted = history
            .iter()
            .find(|h| matches!(h.action_type, lnvps_db::VmHistoryActionType::Deleted))
            .expect("a deleted entry");
        assert_eq!(deleted.initiated_by_user, Some(vm.user_id));
        Ok(())
    }

    /// An owner deleting a monthly VM gets the unused part of the month back
    /// as credit too: 25 of 30 days left on 1000 msat of credit.
    #[tokio::test]
    async fn an_owner_deleting_a_monthly_vm_returns_unused_time_as_credit() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now().sub(TimeDelta::days(5));
        let (vm_id, sub_id) = add_vm_with_subscription(&db, created, true).await?;
        let vm = db.get_vm(vm_id).await?;
        let mut payment = make_subscription_payment(
            sub_id,
            vm.user_id,
            created,
            created.add(TimeDelta::days(30)),
            9,
        );
        payment.is_paid = true;
        db.insert_subscription_payment(&payment).await?;
        db.account_credit_debits
            .lock()
            .await
            .push(lnvps_db::AccountCreditDebit {
                user_id: vm.user_id,
                subscription_payment_id: Some(payment.id.clone()),
                amount: 1_000,
                currency: "BTC".to_string(),
                payment_amount: 1_000,
                settled: true,
                ..Default::default()
            });
        let worker = setup_worker(db.clone()).await?;

        worker
            .try_job(&WorkJob::DeleteVm {
                vm_id,
                reason: None,
                admin_user_id: None,
                purge: false,
                by_owner: true,
            })
            .await?;
        assert!(db.get_vm(vm_id).await?.deleted);
        let balance = db.get_account_credit(vm.user_id, "BTC").await?.balance;
        assert!(
            (820..=834).contains(&balance),
            "about 25/30 of 1000, got {balance}"
        );
        Ok(())
    }

    /// An hourly subscription gets a 24 hour grace period, not the 1-14 day
    /// age-tiered window, so a lapsed credit balance does not hold resources
    /// for days. The same expiry under a monthly interval is still in grace.
    #[tokio::test]
    async fn test_hourly_subscription_is_cancelled_after_24h_grace() -> Result<()> {
        let db = Arc::new(MockDb::default());
        // Created 31 days + 6 hours ago: expired 6 hours ago... shift so the
        // expiry is 30 hours in the past.
        let created = Utc::now().sub(TimeDelta::days(31)).sub(TimeDelta::hours(6));
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, created, true).await?;
        let monthly = db.get_subscription(subscription_id).await?;
        let expires = monthly.expires.unwrap();
        assert!(expires < Utc::now().sub(TimeDelta::hours(29)));
        let worker = setup_worker_with_delete_after(db.clone(), 30).await?;

        let mut hourly = monthly.clone();
        hourly.interval_type = IntervalType::Hour;
        assert_eq!(worker.grace_period(&hourly), TimeDelta::hours(24));
        worker
            .handle_subscription_state(&hourly, expires.sub(TimeDelta::minutes(1)))
            .await?;
        assert!(
            count_notifications(&worker, "Cancelled").await >= 1,
            "an hourly subscription 30h past expiry is beyond its 24h grace"
        );

        // The same expiry on a monthly plan is still inside its grace window.
        let (_v2, sub2) = add_vm_with_subscription(&db, created, true).await?;
        let monthly2 = db.get_subscription(sub2).await?;
        worker
            .handle_subscription_state(&monthly2, expires.sub(TimeDelta::minutes(1)))
            .await?;
        assert_eq!(count_notifications(&worker, "Cancelled").await, 0);
        Ok(())
    }

    /// Once expired, the user gets a daily reminder counting down to deletion
    /// for the whole grace period.
    #[tokio::test]
    async fn test_daily_deletion_countdown_within_grace() -> Result<()> {
        let db = Arc::new(MockDb::default());
        // Created 40 days ago => expired ~10 days ago, 14-day grace period.
        let created = Utc::now().sub(TimeDelta::days(40));
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, created, true).await?;
        let sub = db.get_subscription(subscription_id).await?;
        let worker = setup_worker_with_delete_after(db.clone(), 30).await?;

        // First tick fires the one-shot "Expired" handling.
        let expires = sub.expires.unwrap();
        worker
            .handle_subscription_state(&sub, expires.sub(TimeDelta::days(1)))
            .await?;
        count_notifications(&worker, "").await;

        // Later tick within the grace period: a countdown reminder.
        worker
            .handle_subscription_state(&sub, expires.add(TimeDelta::minutes(1)))
            .await?;
        assert_eq!(
            count_notifications(&worker, "Deletion in 4 days").await,
            1,
            "an expired subscription must get a daily deletion countdown"
        );

        // Same day, already notified: silent.
        worker.handle_subscription_state(&sub, Utc::now()).await?;
        assert_eq!(
            count_notifications(&worker, "Deletion in").await,
            0,
            "the countdown must fire at most once per day"
        );
        Ok(())
    }

    #[test]
    fn test_format_lead_window() {
        assert_eq!(format_lead_window(TimeDelta::days(1)), "1 day");
        assert_eq!(format_lead_window(TimeDelta::days(2)), "2 days");
        assert_eq!(format_lead_window(TimeDelta::hours(12)), "12 hours");
        assert_eq!(format_lead_window(TimeDelta::hours(1)), "1 hour");
        // Sub-hour windows clamp to a minimum of one hour.
        assert_eq!(format_lead_window(TimeDelta::minutes(30)), "1 hour");
    }

    /// Regression for the VM 1828 double charge: a subscription billed on a
    /// 1-day interval that was just renewed (expiry = now + 1 day) must NOT be
    /// treated as "expiring soon", so auto-renewal does not fire seconds after
    /// the customer paid.
    #[tokio::test]
    async fn test_freshly_renewed_daily_sub_not_expiring_soon() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now();
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, created, true).await?;
        {
            let mut subs = db.subscriptions.lock().await;
            let s = subs.get_mut(&subscription_id).unwrap();
            s.interval_type = IntervalType::Day;
            s.interval_amount = 1;
            s.auto_renewal_enabled = true;
            // Just renewed: new expiry is one full interval out.
            s.expires = Some(Utc::now().add(TimeDelta::days(1)));
        }
        let sub = db.get_subscription(subscription_id).await?;

        let worker = setup_worker(db.clone()).await?;
        // last_check just before now (a normal worker cadence).
        worker
            .handle_subscription_state(&sub, Utc::now().sub(TimeDelta::minutes(1)))
            .await?;

        let notes = count_notifications(&worker, "Expires in").await
            + count_notifications(&worker, "Auto-Renewed").await;
        assert_eq!(
            notes, 0,
            "a freshly-renewed 1-day sub must not be 'expiring soon' (double-charge bug)"
        );
        Ok(())
    }

    /// An hourly subscription renewed from credit is renewed silently: a notice
    /// every hour would be 24 a day.
    #[tokio::test]
    async fn test_hourly_credit_renewal_sends_no_notice() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        let sub = {
            let mut subs = db.subscriptions.lock().await;
            let s = subs.get_mut(&subscription_id).unwrap();
            s.interval_type = IntervalType::Hour;
            s.auto_renewal_enabled = true;
            // Inside the 30 minute lead window.
            s.expires = Some(Utc::now().add(TimeDelta::minutes(20)));
            s.clone()
        };
        db.adjust_account_credit(sub.user_id, "BTC", 10_000_000_000, "topup", None)
            .await?;
        db.set_account_credit_auto_apply(sub.user_id, true).await?;

        let worker = setup_worker(db.clone()).await?;
        worker
            .handle_subscription_state(&sub, Utc::now().sub(TimeDelta::minutes(15)))
            .await?;

        let renewed = db.get_subscription(subscription_id).await?;
        assert!(
            renewed.expires.unwrap() > sub.expires.unwrap(),
            "the hour was renewed from credit"
        );
        assert_eq!(count_notifications(&worker, "").await, 0, "and silently");
        Ok(())
    }

    /// A credit balance too small to renew is not a renewal method: the user
    /// still gets the early "expires in" reminders.
    #[tokio::test]
    async fn test_leftover_credit_does_not_suppress_expiry_reminders() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        let sub = {
            let mut subs = db.subscriptions.lock().await;
            let s = subs.get_mut(&subscription_id).unwrap();
            s.auto_renewal_enabled = true;
            s.expires = Some(
                Utc::now()
                    .add(TimeDelta::days(7))
                    .sub(TimeDelta::minutes(1)),
            );
            s.clone()
        };
        db.adjust_account_credit(sub.user_id, "BTC", 1_000, "topup", None)
            .await?;
        db.set_account_credit_auto_apply(sub.user_id, true).await?;

        let worker = setup_worker(db.clone()).await?;
        worker
            .handle_subscription_state(&sub, Utc::now().sub(TimeDelta::minutes(5)))
            .await?;

        assert_eq!(count_notifications(&worker, "Expires in 7 days").await, 1);
        Ok(())
    }

    /// A 1-day-interval subscription genuinely near expiry (within the capped
    /// 12h lead window) still fires the expiring-soon handling.
    #[tokio::test]
    async fn test_daily_sub_within_lead_window_is_expiring_soon() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let created = Utc::now().sub(TimeDelta::days(1));
        let (_vm_id, subscription_id) = add_vm_with_subscription(&db, created, true).await?;
        {
            let mut subs = db.subscriptions.lock().await;
            let s = subs.get_mut(&subscription_id).unwrap();
            s.interval_type = IntervalType::Day;
            s.interval_amount = 1;
            s.auto_renewal_enabled = false; // exercise the plain warning path
            // 6h from expiry: inside the 12h capped lead window.
            s.expires = Some(Utc::now().add(TimeDelta::hours(6)));
        }
        let sub = db.get_subscription(subscription_id).await?;

        let worker = setup_worker(db.clone()).await?;
        worker
            .handle_subscription_state(&sub, Utc::now().sub(TimeDelta::days(1)))
            .await?;

        let notes = count_notifications(&worker, "Expires in").await;
        assert!(
            notes >= 1,
            "a daily sub within the 12h lead window must warn/auto-renew (got {notes})"
        );
        Ok(())
    }

    /// A route server that configures itself is not polled.
    ///
    /// Asserted on the predicate rather than by driving the sampler: that loop
    /// logs and swallows its errors, so it returns `Ok` whether a router was
    /// skipped or dialled and failed. A test around it passes either way, which
    /// is worse than no test.
    #[test]
    fn only_routers_lnvps_dials_are_polled() {
        use lnvps_db::{Router, RouterKind};

        let router = |kind, enabled| Router {
            id: 1,
            name: "r".to_string(),
            enabled,
            kind,
            url: String::new(),
            token: "".into(),
        };

        // An lvd route server refuses to be dialled by design, so polling it
        // reports a fault that does not exist.
        assert!(!super::is_pollable(&router(RouterKind::Lvd, true)));
        // Every other kind is asked, when it is enabled.
        assert!(super::is_pollable(&router(RouterKind::Mikrotik, true)));
        assert!(super::is_pollable(&router(RouterKind::LinuxSsh, true)));
        assert!(super::is_pollable(&router(
            RouterKind::OvhAdditionalIp,
            true
        )));
        // Disabled still means disabled.
        assert!(!super::is_pollable(&router(RouterKind::Mikrotik, false)));
        assert!(!super::is_pollable(&router(RouterKind::Lvd, false)));
    }

    #[tokio::test]
    async fn test_sync_router_state() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::{
            BgpPeerDirection, BgpSession, GreConfig, ObservedInterface, Router as _, TunnelConfig,
        };
        use lnvps_db::{Router, RouterKind};

        let db = Arc::new(MockDb::empty());
        {
            let mut routers = db.router.lock().await;
            routers.insert(
                1,
                Router {
                    id: 1,
                    name: "r1".to_string(),
                    enabled: true,
                    kind: RouterKind::MockRouter,
                    url: "mock://".to_string(),
                    token: "".into(),
                },
            );
        }

        // Seed the shared mock-router state with a tunnel and a BGP session
        let mr = MockRouter::new();
        mr.clear().await;
        mr.tunnel()
            .unwrap()
            .add_tunnel(&ObservedInterface {
                id: None,
                name: "gre1".to_string(),
                local_addr: None,
                remote_addr: None,
                enabled: true,
                config: TunnelConfig::Gre(GreConfig { key: None }),
            })
            .await
            .unwrap();
        mr.add_session(BgpSession {
            id: "s1".to_string(),
            name: "peer1".to_string(),
            peer_ip: Some("192.0.2.1".to_string()),
            peer_asn: Some(64512),
            local_asn: Some(64500),
            state: "Established".to_string(),
            prefixes_received: Some(5),
            prefixes_sent: Some(1),
            enabled: true,
            direction: BgpPeerDirection::Upstream,
        })
        .await;

        let worker = setup_worker(db.clone()).await?;
        worker.sync_router_state().await?;

        let tunnels = db.list_router_tunnels(1).await?;
        assert_eq!(tunnels.len(), 1);
        assert_eq!(tunnels[0].name, "gre1");

        let traffic = db
            .list_router_tunnel_traffic(
                1,
                "gre1",
                Utc::now() - TimeDelta::hours(1),
                Utc::now() + TimeDelta::hours(1),
            )
            .await?;
        assert_eq!(traffic.len(), 1);

        let sessions = db.list_router_bgp_sessions(1).await?;
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].peer_asn, Some(64512));

        // Clean up shared state for other tests
        mr.clear().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_toggle_bgp_session() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::{BgpPeerDirection, BgpSession};
        use lnvps_db::{Router, RouterKind};

        let db = Arc::new(MockDb::empty());
        {
            let mut routers = db.router.lock().await;
            routers.insert(
                1,
                Router {
                    id: 1,
                    name: "r1".to_string(),
                    enabled: true,
                    kind: RouterKind::MockRouter,
                    url: "mock://".to_string(),
                    token: "".into(),
                },
            );
        }
        let mr = MockRouter::new();
        mr.clear().await;
        mr.add_session(BgpSession {
            id: "s1".to_string(),
            name: "peer1".to_string(),
            peer_ip: Some("192.0.2.1".to_string()),
            peer_asn: Some(64512),
            local_asn: Some(64500),
            state: "Established".to_string(),
            prefixes_received: None,
            prefixes_sent: None,
            enabled: true,
            direction: BgpPeerDirection::Upstream,
        })
        .await;

        let worker = setup_worker(db.clone()).await?;
        worker.toggle_bgp_session(1, "s1", false).await?;

        // The cached session should reflect the disabled state after refresh
        let sessions = db.list_router_bgp_sessions(1).await?;
        assert_eq!(sessions.len(), 1);
        assert!(!sessions[0].enabled);

        mr.clear().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_set_and_clear_default_route() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::Router as _;
        use lnvps_db::{Router, RouterKind};

        let db = Arc::new(MockDb::empty());
        {
            let mut routers = db.router.lock().await;
            routers.insert(
                1,
                Router {
                    id: 1,
                    name: "r1".to_string(),
                    enabled: true,
                    kind: RouterKind::MockRouter,
                    url: "mock://".to_string(),
                    token: "".into(),
                },
            );
        }
        let mr = MockRouter::new();
        mr.clear().await;

        let worker = setup_worker(db.clone()).await?;

        // Set a new default route; the backend reflects it and the cache is synced.
        worker.set_router_default_route(1, "198.51.100.1").await?;
        let route = mr.bgp().unwrap().default_routes().await.unwrap();
        assert_eq!(
            route.first().and_then(|r| r.next_hop.as_deref()),
            Some("198.51.100.1")
        );
        let cached = db.list_router_bgp_routes(1).await?;
        assert!(cached.iter().any(|r| r.is_default));

        // Clear the default route; the backend no longer reports one.
        worker.clear_router_default_route(1).await?;
        assert!(mr.bgp().unwrap().default_routes().await.unwrap().is_empty());

        // Restore the mock's shared default route for other tests.
        mr.bgp()
            .unwrap()
            .set_default_route("192.0.2.1")
            .await
            .unwrap();
        mr.clear().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_toggle_tunnel() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::{GreConfig, ObservedInterface, Router as _, TunnelConfig};
        use lnvps_db::{Router, RouterKind};

        let db = Arc::new(MockDb::empty());
        {
            let mut routers = db.router.lock().await;
            routers.insert(
                1,
                Router {
                    id: 1,
                    name: "r1".to_string(),
                    enabled: true,
                    kind: RouterKind::MockRouter,
                    url: "mock://".to_string(),
                    token: "".into(),
                },
            );
        }
        let mr = MockRouter::new();
        mr.clear().await;
        mr.tunnel()
            .unwrap()
            .add_tunnel(&ObservedInterface {
                id: None,
                name: "gre1".to_string(),
                local_addr: None,
                remote_addr: None,
                enabled: true,
                config: TunnelConfig::Gre(GreConfig { key: None }),
            })
            .await
            .unwrap();

        let worker = setup_worker(db.clone()).await?;
        worker.tunnels().set_enabled(1, "gre1", false).await?;

        // The cached tunnel should reflect the disabled state after refresh.
        let tunnels = db.list_router_tunnels(1).await?;
        assert_eq!(tunnels.len(), 1);
        assert!(!tunnels[0].enabled);

        mr.clear().await;
        Ok(())
    }

    /// A route server with a mock router and one pool on it.
    async fn setup_pool(db: &Arc<MockDb>, port: u16) -> Result<u64> {
        use lnvps_api_common::generate_wireguard_keypair;
        use lnvps_db::{Router, RouterKind, TunnelPool};

        {
            let mut routers = db.router.lock().await;
            routers.entry(1).or_insert(Router {
                id: 1,
                name: "rs1".to_string(),
                enabled: true,
                kind: RouterKind::MockRouter,
                url: "mock://".to_string(),
                token: "".into(),
            });
        }
        {
            let mut regions = db.regions.lock().await;
            regions.entry(1).or_insert(lnvps_db::Region {
                id: 1,
                name: "Mock".to_string(),
                enabled: true,
                company_id: 1,
                country_code: Some("IE".to_string()),
            });
        }
        let keys = generate_wireguard_keypair()?;
        Ok(db
            .insert_tunnel_pool(&TunnelPool {
                router_id: 1,
                region_id: 1,
                name: "pool".to_string(),
                listen_addr: "192.0.2.1".to_string(),
                listen_port: port,
                private_key: keys.private_key.into(),
                public_key: keys.public_key,
                cidr4: Some("10.66.0.0/24".to_string()),
                mtu: 1420,
                enabled: true,
                ..Default::default()
            })
            .await?)
    }

    /// An approved node with a backing host, holding a tunnel from `pool_id`
    /// and one guest address.
    async fn setup_node_tunnel(db: &Arc<MockDb>, pool_id: u64) -> Result<lnvps_db::Tunnel> {
        use lnvps_db::{
            MarketplaceNode, MarketplaceNodeStatus, MarketplaceOperator, VmHost, VmHostKind,
        };

        let dbt: Arc<dyn LNVpsDb> = db.clone();
        let user_id = dbt.upsert_user(&[7u8; 32]).await?;
        let operator_id = dbt
            .insert_marketplace_operator(&MarketplaceOperator {
                user_id,
                enabled: true,
                ..Default::default()
            })
            .await?;
        let node_id = dbt
            .insert_marketplace_node(&MarketplaceNode {
                operator_id,
                name: "rack 1".to_string(),
                status: MarketplaceNodeStatus::Approved,
                ..Default::default()
            })
            .await?;
        let host_id = dbt
            .create_host(&VmHost {
                kind: VmHostKind::MarketplaceNode,
                region_id: 1,
                name: "node-host".to_string(),
                ip: String::new(),
                enabled: false,
                marketplace_node_id: Some(node_id),
                ..Default::default()
            })
            .await?;

        let vm_id = {
            let mut vms = db.vms.lock().await;
            let id = vms.keys().max().copied().unwrap_or(0) + 1;
            vms.insert(
                id,
                lnvps_db::Vm {
                    id,
                    host_id,
                    ..Default::default()
                },
            );
            id
        };
        dbt.insert_vm_ip_assignment(&lnvps_db::VmIpAssignment {
            vm_id,
            ip: "203.0.113.5".to_string(),
            ..Default::default()
        })
        .await?;

        let node = dbt.get_marketplace_node(node_id).await?;
        let allocation = crate::provisioner::MarketplaceTunnels::new(dbt.clone())
            .allocate(&node, &[0x11u8; 32])
            .await?;
        assert_eq!(allocation.tunnel.pool_id, Some(pool_id));
        Ok(allocation.tunnel)
    }

    /// Configuring the interface is only half the job: the peers allocated from
    /// the pool have to be on it, with an address on each link and a route for
    /// each guest, or the node has a tunnel that carries nothing.
    #[tokio::test]
    async fn test_sync_tunnel_pool_realises_its_peers() -> Result<()> {
        use crate::mocks::MockRouter;

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        let tunnel = setup_node_tunnel(&db, pool_id).await?;
        let mr = MockRouter::new();
        mr.clear().await;

        let worker = setup_worker(db.clone()).await?;
        worker.tunnels().sync_pool(pool_id).await?;

        let interface = format!("wgln{pool_id}");
        let peers = mr.peers(&interface).await;
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers[0].public_key,
            lnvps_api_common::wireguard_key_to_base64(&[0x11u8; 32])
        );
        // The node's own address plus exactly the guest address assigned to it:
        // this list is the anti-spoof boundary, not just a routing hint.
        assert_eq!(
            peers[0].allowed_ips,
            vec![
                "10.66.0.2/32".to_string(),
                "10.66.0.254/32".to_string(),
                "203.0.113.5/32".to_string()
            ]
        );
        // One address for the pool, carrying the block's prefix: every node in
        // it is on-link, so the route server does not carry an address per
        // node on a single interface.
        assert_eq!(
            mr.interface_addresses(&interface).await,
            vec!["10.66.0.1/24".to_string()]
        );
        // AllowedIPs picks which peer a packet belongs to; it does not put the
        // packet on the tunnel. Without these routes the guest's return traffic
        // is dropped as unroutable — and without the pool's own block, so is
        // everything addressed to the nodes themselves, because an address on a
        // point-to-point interface does not route the rest of its prefix.
        assert_eq!(
            mr.interface_routes(&interface).await,
            vec![
                "10.66.0.0/24".to_string(),
                "10.66.0.254/32".to_string(),
                "203.0.113.5/32".to_string()
            ]
        );
        assert_eq!(tunnel.pool_id, Some(pool_id));

        mr.clear().await;
        Ok(())
    }

    /// A peer that has vanished from a route server is drift to put back and
    /// report, not an allocation to forget: forgetting it would hand the node's
    /// addresses to somebody else while the node still uses them.
    #[tokio::test]
    async fn test_reconcile_tunnel_peers_repairs_and_reports_drift() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::{Router as _, WireguardPeer};

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        setup_node_tunnel(&db, pool_id).await?;
        let mr = MockRouter::new();
        mr.clear().await;
        let worker = setup_worker(db.clone()).await?;
        worker.tunnels().sync_pool(pool_id).await?;
        let interface = format!("wgln{pool_id}");

        // Nothing changed: a working peer must not be rewritten on every poll,
        // and `wg` reports allowed IPs in its own order.
        let drift = worker.tunnels().reconcile_peers(pool_id).await?;
        assert!(drift.is_empty(), "{drift}");

        // The route server lost the peer (a reboot without persistence).
        let tr = mr.tunnel().unwrap();
        let key = lnvps_api_common::wireguard_key_to_base64(&[0x11u8; 32]);
        tr.remove_tunnel_peer(&interface, &key).await.unwrap();
        let drift = worker.tunnels().reconcile_peers(pool_id).await?;
        assert_eq!(drift.missing, vec![key.clone()]);
        assert_eq!(mr.peers(&interface).await.len(), 1, "not put back");

        // A peer whose allowed IPs no longer match its allocation is carrying
        // the wrong anti-spoof list, which is a security boundary, not cosmetic.
        tr.set_tunnel_peer(
            &interface,
            &WireguardPeer {
                public_key: key.clone(),
                allowed_ips: vec!["0.0.0.0/0".to_string()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let drift = worker.tunnels().reconcile_peers(pool_id).await?;
        assert_eq!(drift.changed, vec![key.clone()]);
        assert_eq!(
            mr.peers(&interface).await[0].allowed_ips,
            vec![
                "10.66.0.2/32".to_string(),
                "10.66.0.254/32".to_string(),
                "203.0.113.5/32".to_string()
            ]
        );

        // LNVPS owns `wgln*` outright, so a key no allocation accounts for is
        // either a revoked node or somebody else's. Both are removed.
        tr.set_tunnel_peer(
            &interface,
            &WireguardPeer {
                public_key: "c3RyYXk=".to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let drift = worker.tunnels().reconcile_peers(pool_id).await?;
        assert_eq!(drift.unclaimed, vec!["c3RyYXk=".to_string()]);
        assert_eq!(mr.peers(&interface).await.len(), 1);

        mr.clear().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_carries_the_pool_mtu_to_the_route_server() -> Result<()> {
        use crate::mocks::MockRouter;

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        setup_node_tunnel(&db, pool_id).await?;
        let mr = MockRouter::new();
        mr.clear().await;
        let worker = setup_worker(db.clone()).await?;
        worker.tunnels().sync_pool(pool_id).await?;
        let interface = format!("wgln{pool_id}");
        assert_eq!(mr.interface_mtu(&interface).await, Some(1420));

        let mut pool = db.get_tunnel_pool(pool_id).await?;
        pool.mtu = 1280;
        db.update_tunnel_pool(&pool).await?;
        worker.tunnels().reconcile_peers(pool_id).await?;
        assert_eq!(mr.interface_mtu(&interface).await, Some(1280));

        mr.clear().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_reconcile_isolates_every_node_block_on_the_router() -> Result<()> {
        use crate::mocks::MockRouter;
        use lnvps_db::TunnelPool;

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        setup_node_tunnel(&db, pool_id).await?;
        let pool = |router_id: u64, port: u16, cidr4: &str, cidr6: Option<&str>, enabled| {
            let keys = lnvps_api_common::generate_wireguard_keypair().unwrap();
            TunnelPool {
                router_id,
                region_id: 1,
                name: format!("pool{port}"),
                listen_addr: "192.0.2.1".to_string(),
                listen_port: port,
                private_key: keys.private_key.into(),
                public_key: keys.public_key,
                cidr4: Some(cidr4.to_string()),
                cidr6: cidr6.map(str::to_string),
                mtu: 1420,
                enabled,
                ..Default::default()
            }
        };
        db.insert_tunnel_pool(&pool(1, 51821, "10.67.0.0/24", Some("fd67::/64"), false))
            .await?;
        let vpn_pool = db
            .insert_tunnel_pool(&pool(1, 51822, "10.68.0.0/24", None, true))
            .await?;
        db.vpn_service_pools.lock().await.insert(vpn_pool, 1);
        db.vpn_services.lock().await.insert(
            1,
            lnvps_db::VpnService {
                id: 1,
                ..Default::default()
            },
        );
        db.router.lock().await.insert(
            2,
            lnvps_db::Router {
                id: 2,
                name: "rs2".to_string(),
                enabled: true,
                kind: lnvps_db::RouterKind::MockRouter,
                url: "mock://".to_string(),
                token: "".into(),
            },
        );
        db.insert_tunnel_pool(&pool(2, 51823, "10.69.0.0/24", None, true))
            .await?;

        let mr = MockRouter::new();
        mr.clear().await;
        let worker = setup_worker(db.clone()).await?;
        worker.tunnels().sync_pool(pool_id).await?;

        assert_eq!(
            mr.isolated_blocks().await,
            Some(vec![
                "10.66.0.0/24".to_string(),
                "10.67.0.0/24".to_string(),
                "fd67::/64".to_string(),
            ])
        );

        mr.clear().await;
        Ok(())
    }

    /// Peers are configured *on* an interface. Creating it here would duplicate
    /// the pool sync and hide the fact that it never ran.
    #[tokio::test]
    async fn test_reconcile_tunnel_peers_needs_the_interface() -> Result<()> {
        use crate::mocks::MockRouter;

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        let mr = MockRouter::new();
        mr.clear().await;
        let worker = setup_worker(db.clone()).await?;

        let err = worker
            .tunnels()
            .reconcile_peers(pool_id)
            .await
            .expect_err("peers were reconciled onto an interface that is not there");
        assert!(format!("{err}").contains("SyncTunnelPool"), "{err}");

        mr.clear().await;
        Ok(())
    }

    /// One node getting an address must not wait behind a reconcile of every
    /// other node on the same route server — and a tunnel that stops being
    /// realisable takes its peer off the interface.
    #[tokio::test]
    async fn test_sync_node_tunnel_pushes_and_withdraws_one_peer() -> Result<()> {
        use crate::mocks::MockRouter;

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        let tunnel = setup_node_tunnel(&db, pool_id).await?;
        let mr = MockRouter::new();
        mr.clear().await;
        use crate::router::Router as _;
        let worker = setup_worker(db.clone()).await?;
        // The interface exists but has no peers, which is exactly the state
        // right after a node asks for its tunnel.
        worker.tunnels().sync_pool(pool_id).await?;
        let interface = format!("wgln{pool_id}");
        let tr = mr.tunnel().unwrap();
        let key = lnvps_api_common::wireguard_key_to_base64(&[0x11u8; 32]);
        tr.remove_tunnel_peer(&interface, &key).await.unwrap();

        worker.tunnels().sync_peer(tunnel.id).await?;
        assert_eq!(mr.peers(&interface).await.len(), 1);

        // Disabling the allocation is a statement in the other direction: the
        // peer comes off rather than being left behind carrying traffic.
        let dbt: Arc<dyn LNVpsDb> = db.clone();
        dbt.update_tunnel(&lnvps_db::Tunnel {
            enabled: false,
            ..tunnel.clone()
        })
        .await?;
        worker.tunnels().sync_peer(tunnel.id).await?;
        assert!(mr.peers(&interface).await.is_empty());

        mr.clear().await;
        Ok(())
    }

    /// A tunnel allocated outside a pool has no interface to be configured on,
    /// and inventing one would write a peer onto somebody else's tunnel.
    #[tokio::test]
    async fn test_sync_node_tunnel_without_a_pool_is_refused() -> Result<()> {
        let db = Arc::new(MockDb::empty());
        let dbt: Arc<dyn LNVpsDb> = db.clone();
        let user_id = dbt.upsert_user(&[3u8; 32]).await?;
        let tunnel_id = dbt
            .insert_tunnel(&lnvps_db::Tunnel {
                user_id,
                name: "hand-made".to_string(),
                enabled: true,
                ..Default::default()
            })
            .await?;

        let worker = setup_worker(db.clone()).await?;
        let err = worker
            .tunnels()
            .sync_peer(tunnel_id)
            .await
            .expect_err("a pool-less tunnel was pushed to an interface");
        assert!(
            format!("{err}").contains("not allocated from a pool"),
            "{err}"
        );
        Ok(())
    }

    /// A pool is not a description of an interface somebody configured by hand:
    /// syncing it creates the interface, with LNVPS's own key and port.
    #[tokio::test]
    async fn test_sync_tunnel_pool_creates_the_interface() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::{Router as _, TunnelConfig};

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        let mr = MockRouter::new();
        mr.clear().await;

        let worker = setup_worker(db.clone()).await?;
        worker.tunnels().sync_pool(pool_id).await?;

        let tunnels = mr.tunnel().unwrap().list_tunnels().await.unwrap();
        assert_eq!(tunnels.len(), 1);
        // Named from the pool id under a fixed prefix, so a managed interface
        // cannot collide with one the route server already carries.
        assert_eq!(tunnels[0].name, format!("wgln{pool_id}"));
        assert_eq!(tunnels[0].local_addr.as_deref(), Some("192.0.2.1"));
        let pool = db.get_tunnel_pool(pool_id).await?;
        match &tunnels[0].config {
            TunnelConfig::Wireguard(c) => {
                assert_eq!(c.listen_port, Some(51820));
                assert_eq!(
                    c.public_key.as_deref(),
                    Some(lnvps_api_common::wireguard_key_to_base64(&pool.public_key).as_str()),
                    "the interface came up with a key nodes were not given"
                );
            }
            other => panic!("expected a WireGuard interface, got {other:?}"),
        }

        // The observed-state cache knows about it, so the admin API stops
        // reporting the interface as missing.
        assert_eq!(db.list_router_tunnels(1).await?.len(), 1);

        // Syncing again is a no-op rather than a recreate: re-applying drops
        // every peer with the interface, so a working node must not be cut by
        // a routine sync.
        worker.tunnels().sync_pool(pool_id).await?;
        let after = mr.tunnel().unwrap().list_tunnels().await.unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, tunnels[0].id);

        mr.clear().await;
        Ok(())
    }

    /// A stored pair that disagrees with itself would be pushed to the router
    /// and handed to every node, and none of them could hand shake. Better to
    /// refuse than to configure an interface nobody can reach.
    #[tokio::test]
    async fn test_sync_tunnel_pool_refuses_a_mismatched_keypair() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::Router as _;

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        let mut pool = db.get_tunnel_pool(pool_id).await?;
        pool.public_key = vec![0xaa; 32];
        db.update_tunnel_pool(&pool).await?;

        let mr = MockRouter::new();
        mr.clear().await;
        let worker = setup_worker(db.clone()).await?;

        assert!(worker.tunnels().sync_pool(pool_id).await.is_err());
        assert!(
            mr.tunnel()
                .unwrap()
                .list_tunnels()
                .await
                .unwrap()
                .is_empty(),
            "an interface was configured from a keypair that does not match"
        );

        mr.clear().await;
        Ok(())
    }

    /// Deleting a pool has to take the interface with it, or a route server is
    /// left carrying a configured tunnel that no record mentions.
    #[tokio::test]
    async fn test_remove_tunnel_interface() -> Result<()> {
        use crate::mocks::MockRouter;
        use crate::router::Router as _;

        let db = Arc::new(MockDb::empty());
        let pool_id = setup_pool(&db, 51820).await?;
        let mr = MockRouter::new();
        mr.clear().await;

        let worker = setup_worker(db.clone()).await?;
        worker.tunnels().sync_pool(pool_id).await?;
        assert_eq!(mr.tunnel().unwrap().list_tunnels().await.unwrap().len(), 1);

        let interface = db.get_tunnel_pool(pool_id).await?.interface();
        worker.remove_tunnel_interface(1, &interface).await?;
        assert!(
            mr.tunnel()
                .unwrap()
                .list_tunnels()
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            db.list_router_tunnels(1).await?.is_empty(),
            "the cache still reports an interface that is gone"
        );

        // Removing it again is the desired state, not a failure to retry
        // forever — the job runs after the row is already deleted.
        worker.remove_tunnel_interface(1, &interface).await?;

        mr.clear().await;
        Ok(())
    }

    /// Bulk messaging must obey the target and must *report* the owners it
    /// could not reach — the failure mode of the manual workaround this
    /// replaced (issue #387) was that Nostr-only owners were silently missed.
    #[tokio::test]
    async fn test_bulk_message_targets_host_and_reports_unreachable() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let reachable = db.upsert_user(&[1u8; 32]).await?;
        let unreachable = db.upsert_user(&[2u8; 32]).await?;
        let other_host_owner = db.upsert_user(&[3u8; 32]).await?;
        {
            let mut users = db.users.lock().await;
            let u = users.get_mut(&reachable).unwrap();
            u.contact_nip17 = true;
            u.billing_name = Some("Nostr Owner".into());
            users.get_mut(&other_host_owner).unwrap().contact_nip17 = true;
        }
        {
            let mut hosts = db.hosts.lock().await;
            let mut second = hosts.get(&1).unwrap().clone();
            second.id = 2;
            second.name = "mock-host-2".to_string();
            hosts.insert(2, second);
        }
        {
            let mut vms = db.vms.lock().await;
            for (id, host_id, user_id) in [
                (1u64, 1u64, reachable),
                (2, 1, unreachable),
                (3, 2, other_host_owner),
            ] {
                vms.insert(
                    id,
                    Vm {
                        id,
                        host_id,
                        user_id,
                        ..Default::default()
                    },
                );
            }
        }

        let worker = setup_worker(db.clone()).await?;
        let summary = worker
            .process_bulk_message(
                "Storage maintenance".to_string(),
                "Your VM will reboot".to_string(),
                reachable,
                Some(BulkMessageTarget {
                    host_ids: Some(vec![1]),
                    ..Default::default()
                }),
            )
            .await?;

        // Only host 1's two owners are matched; one of them is unreachable.
        assert!(
            summary.contains("Sent: 1")
                && summary.contains("Unreachable: 1")
                && summary.contains("Matched: 2"),
            "unexpected summary: {summary}"
        );
        assert!(
            !summary.contains("Failed: 1"),
            "unexpected summary: {summary}"
        );
        Ok(())
    }

    struct CapturingChannel {
        sent: Arc<tokio::sync::Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl NotificationChannel for CapturingChannel {
        fn name(&self) -> &'static str {
            "capture"
        }

        fn wants(&self, user: &lnvps_db::User) -> bool {
            user.contact_nip17
        }

        async fn send(
            &self,
            _user: &lnvps_db::User,
            notification: &Notification,
        ) -> Result<(), lnvps_api_common::retry::OpError<anyhow::Error>> {
            self.sent.lock().await.push(notification.message.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_bulk_message_greets_customer_by_billing_name() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let owner = db.upsert_user(&[4u8; 32]).await?;
        {
            let mut users = db.users.lock().await;
            let u = users.get_mut(&owner).unwrap();
            u.contact_nip17 = true;
            u.billing_name = Some("Alice Example".into());
        }
        {
            let mut vms = db.vms.lock().await;
            vms.insert(
                1,
                Vm {
                    id: 1,
                    host_id: 1,
                    user_id: owner,
                    ..Default::default()
                },
            );
        }

        let mut worker = setup_worker(db.clone()).await?;
        let sent = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        worker.notification_channels = vec![Arc::new(CapturingChannel { sent: sent.clone() })];

        let summary = worker
            .process_bulk_message(
                "Maintenance".to_string(),
                "Your VM will reboot".to_string(),
                owner,
                Some(BulkMessageTarget {
                    host_ids: Some(vec![1]),
                    ..Default::default()
                }),
            )
            .await?;
        assert!(summary.contains("Sent: 1"), "unexpected summary: {summary}");
        let messages = sent.lock().await;
        assert_eq!(messages.len(), 1, "expected one message: {summary}");
        assert!(
            messages[0].starts_with("Dear Alice Example,"),
            "greeting leaked encrypted placeholder: {}",
            messages[0]
        );
        assert!(
            !messages[0].contains("[ENCRYPTED]"),
            "placeholder in message: {}",
            messages[0]
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_bulk_message_with_no_recipients() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let admin = db.upsert_user(&[9u8; 32]).await?;
        let worker = setup_worker(db.clone()).await?;

        let summary = worker
            .process_bulk_message("Nobody home".to_string(), "text".to_string(), admin, None)
            .await?;
        assert!(summary.contains("matched no recipients"), "{summary}");
        Ok(())
    }

    // ----- never-paid subscription sweep -----

    /// A never-paid subscription of the given type, created `age` ago, with a
    /// single line item. Returns `(subscription_id, line_item_id)`.
    async fn add_never_paid_subscription(
        db: &Arc<MockDb>,
        user_id: u64,
        kind: LineItemType,
        age: TimeDelta,
    ) -> Result<(u64, u64)> {
        let (sub_id, line_items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "abandoned".to_string(),
                    description: None,
                    created: Utc::now() - age,
                    expires: None,
                    is_active: false,
                    is_setup: false,
                    currency: "EUR".to_string(),
                    interval_amount: 1,
                    interval_type: lnvps_db::IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: true,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: kind,
                    name: "abandoned".to_string(),
                    description: None,
                    amount: 500,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await?;
        Ok((sub_id, line_items[0]))
    }

    /// An order nobody paid for is removed once it is past the TTL. Nothing
    /// else ever revisits it: `list_lifecycle_subscriptions` is
    /// active-with-an-expiry, and an abandoned checkout is neither.
    #[tokio::test]
    async fn test_never_paid_subscription_is_purged() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[1u8; 32]).await?;
        let (sub_id, _) =
            add_never_paid_subscription(&db, user_id, LineItemType::DnsHosting, TimeDelta::days(2))
                .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_never_paid_subscriptions().await?;

        assert!(
            db.get_subscription(sub_id).await.is_err(),
            "a never-paid subscription past the TTL must be purged"
        );
        Ok(())
    }

    /// The TTL is what stops the sweep racing a customer who is still at the
    /// checkout page.
    #[tokio::test]
    async fn test_never_paid_subscription_within_ttl_is_kept() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[2u8; 32]).await?;
        let (sub_id, _) = add_never_paid_subscription(
            &db,
            user_id,
            LineItemType::DnsHosting,
            TimeDelta::minutes(5),
        )
        .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_never_paid_subscriptions().await?;

        assert!(db.get_subscription(sub_id).await.is_ok());
        Ok(())
    }

    /// An unexpired invoice, or an on-chain deposit seen but not confirmed,
    /// means the money may still be on its way. Purging then would take the
    /// order out from under a customer who has already paid for it (#194).
    #[tokio::test]
    async fn test_never_paid_subscription_with_pending_payment_is_kept() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[3u8; 32]).await?;
        let (sub_id, _) =
            add_never_paid_subscription(&db, user_id, LineItemType::DnsHosting, TimeDelta::days(2))
                .await?;
        db.insert_subscription_payment(&make_subscription_payment(
            sub_id,
            user_id,
            Utc::now(),
            Utc::now() + TimeDelta::minutes(30),
            1,
        ))
        .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_never_paid_subscriptions().await?;

        assert!(
            db.get_subscription(sub_id).await.is_ok(),
            "a subscription with an unexpired invoice must survive the sweep"
        );
        Ok(())
    }

    /// A VM's subscription belongs to `check_vms`, which purges never-paid VMs
    /// on its own clock and has a hypervisor to talk to. Deleting the
    /// subscription here would orphan the VM row.
    #[tokio::test]
    async fn test_never_paid_vm_subscription_is_left_to_check_vms() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, sub_id) =
            add_vm_with_subscription(&db, Utc::now() - TimeDelta::days(2), false).await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_never_paid_subscriptions().await?;

        assert!(db.get_subscription(sub_id).await.is_ok());
        assert!(db.get_vm(vm_id).await.is_ok());
        Ok(())
    }

    /// A never-paid VPN plan goes with its subscription, devices and all.
    ///
    /// Those devices were never configured on a route server (the peer set is
    /// joined through `is_setup`), so nothing is being cut off. Leaving the
    /// plan behind is what pins the customer: `create_vpn_plan` returns an
    /// existing plan whenever its state is not `Expired`, and `Unpaid` is not
    /// `Expired`, so they could never get one at current pricing.
    #[tokio::test]
    async fn test_never_paid_vpn_plan_is_purged_with_its_devices() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let dyn_db: Arc<dyn LNVpsDb> = db.clone();
        let user_id = db.upsert_user(&[4u8; 32]).await?;
        let (sub_id, line_item_id) =
            add_never_paid_subscription(&db, user_id, LineItemType::Vpn, TimeDelta::days(2))
                .await?;
        let service_id = db
            .insert_vpn_service(&lnvps_db::VpnService {
                name: "eu".to_string(),
                company_id: 1,
                amount: 500,
                currency: "EUR".to_string(),
                interval_amount: 1,
                interval_type: lnvps_db::IntervalType::Month,
                setup_amount: 0,
                default_device_limit: 5,
                enabled: true,
                ..Default::default()
            })
            .await?;
        let plan_id = db
            .insert_vpn_subscription(&lnvps_db::VpnSubscription {
                id: 0,
                vpn_service_id: service_id,
                user_id,
                subscription_line_item_id: line_item_id,
                created: Utc::now() - TimeDelta::days(2),
            })
            .await?;
        // A device is a peer on every interface terminating the service, so
        // the service needs one before there is anywhere to connect.
        let router_id = {
            let mut routers = db.router.lock().await;
            let id = routers.keys().max().copied().unwrap_or(0) + 1;
            routers.insert(
                id,
                lnvps_db::Router {
                    id,
                    name: "rs".to_string(),
                    enabled: true,
                    kind: lnvps_db::RouterKind::MockRouter,
                    url: "mock://rs".to_string(),
                    token: "t".into(),
                },
            );
            id
        };
        let pool_id = db
            .insert_tunnel_pool(&lnvps_db::TunnelPool {
                router_id,
                region_id: 1,
                name: "vpn".to_string(),
                listen_addr: "rs.example".to_string(),
                listen_port: 51820,
                private_key: lnvps_api_common::generate_wireguard_keypair()?
                    .private_key
                    .into(),
                public_key: vec![0x33; 32],
                cidr4: Some("10.64.0.0/24".to_string()),
                mtu: 1420,
                enabled: true,
                ..Default::default()
            })
            .await?;
        db.link_vpn_service_pool(service_id, pool_id).await?;

        let plan = db.get_vpn_subscription(plan_id).await?;
        let device =
            crate::provisioner::register_vpn_device(&dyn_db, &plan, "phone", &[7u8; 32]).await?;
        let tunnels = db.list_vpn_device_tunnels(device.id).await?;
        assert_eq!(tunnels.len(), 1, "precondition: the device is a peer");

        let worker = setup_worker(db.clone()).await?;
        worker.check_never_paid_subscriptions().await?;

        assert!(db.get_subscription(sub_id).await.is_err());
        assert!(
            db.get_vpn_subscription_for_user(user_id).await?.is_none(),
            "the plan must go, or the customer stays pinned to it"
        );
        assert!(
            db.list_vpn_devices(plan_id).await?.is_empty(),
            "a device is only reachable through its plan; leaving it strands a tunnel"
        );
        assert!(db.get_tunnel(tunnels[0].id).await.is_err());
        Ok(())
    }

    /// The listing fee is the order, not the node. An operator who never paid
    /// one keeps their registration; only the billing link goes, so they can
    /// start a fee again at current pricing.
    #[tokio::test]
    async fn test_never_paid_marketplace_fee_keeps_the_node() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[5u8; 32]).await?;
        let (sub_id, line_item_id) = add_never_paid_subscription(
            &db,
            user_id,
            LineItemType::MarketplaceNodeFee,
            TimeDelta::days(2),
        )
        .await?;
        let operator_id = db
            .insert_marketplace_operator(&lnvps_db::MarketplaceOperator {
                user_id,
                enabled: true,
                ..Default::default()
            })
            .await?;
        let node_id = db
            .insert_marketplace_node(&lnvps_db::MarketplaceNode {
                operator_id,
                name: "rack 1".to_string(),
                subscription_line_item_id: Some(line_item_id),
                ..Default::default()
            })
            .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_never_paid_subscriptions().await?;

        assert!(db.get_subscription(sub_id).await.is_err());
        let node = db.get_marketplace_node(node_id).await?;
        assert_eq!(
            node.subscription_line_item_id, None,
            "the node survives an unpaid listing fee, unlinked"
        );
        Ok(())
    }

    /// A never-paid deployment has no Kubernetes objects at all — the
    /// operator's gate gives `BillingState::Unpaid` nothing — so the row and
    /// its billing go together.
    #[tokio::test]
    async fn test_never_paid_app_deployment_is_purged() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[6u8; 32]).await?;
        let (sub_id, line_item_id) =
            add_never_paid_subscription(&db, user_id, LineItemType::App, TimeDelta::days(2))
                .await?;
        let deployment_id = db
            .insert_app_deployment(&lnvps_db::AppDeployment {
                id: 0,
                user_id,
                app_id: 1,
                cluster_id: 1,
                resource_multiplier: 1,
                subscription_line_item_id: line_item_id,
                name: "blog".to_string(),
                namespace: "app-1".to_string(),
                hostname: None,
                custom_domain: None,
                custom_domain_verified: false,
                public_port: None,
                config: None,
                desired_state: lnvps_db::AppDeploymentDesiredState::Running,
                status: lnvps_db::AppDeploymentStatus::Pending,
                status_message: None,
                usage_cpu_milli: None,
                usage_memory_bytes: None,
                usage_storage_bytes: None,
                usage_collected: None,
                created: Utc::now() - TimeDelta::days(2),
                deleted: false,
            })
            .await?;

        let worker = setup_worker(db.clone()).await?;
        worker.check_never_paid_subscriptions().await?;

        assert!(db.get_app_deployment(deployment_id).await.is_err());
        assert!(db.get_subscription(sub_id).await.is_err());
        Ok(())
    }

    /// A payment settling between the listing snapshot and the purge must win.
    #[tokio::test]
    async fn test_never_paid_sweep_rereads_before_purging() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[7u8; 32]).await?;
        let (sub_id, _) =
            add_never_paid_subscription(&db, user_id, LineItemType::DnsHosting, TimeDelta::days(2))
                .await?;
        let stale = db.get_subscription(sub_id).await?;

        let mut paid = stale.clone();
        paid.is_setup = true;
        paid.is_active = true;
        db.update_subscription(&paid).await?;

        let worker = setup_worker(db.clone()).await?;
        worker
            .purge_never_paid_subscription(&stale, Utc::now())
            .await?;

        assert!(
            db.get_subscription(sub_id).await.is_ok(),
            "a subscription paid since the snapshot must not be purged"
        );
        Ok(())
    }

    async fn add_bandwidth_plan(db: &Arc<MockDb>) {
        db.custom_pricing.lock().await.insert(
            1,
            lnvps_db::VmCustomPricing {
                id: 1,
                enabled: true,
                region_id: 1,
                currency: "EUR".to_string(),
                cpu_cost: 100,
                min_cpu: 1,
                max_cpu: 16,
                max_memory: u64::MAX,
                max_ip4: 4,
                max_ip6: 4,
                transfer_gb: Some(1000),
                min_transfer_gb: 500,
                max_transfer_gb: 10_000,
                transfer_cost_per_tb: 100,
                network_mbps: Some(1000),
                min_network_mbps: 100,
                max_network_mbps: 10_000,
                network_cost_per_gbps: 200,
                ..Default::default()
            },
        );
        db.custom_pricing_disk.lock().await.insert(
            1,
            lnvps_db::VmCustomPricingDisk {
                id: 1,
                pricing_id: 1,
                kind: lnvps_db::DiskType::SSD,
                interface: lnvps_db::DiskInterface::PCIe,
                cost: 1,
                min_disk_size: 0,
                max_disk_size: u64::MAX,
            },
        );
    }

    #[tokio::test]
    async fn test_bandwidth_upgrade_updates_custom_template() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        add_bandwidth_plan(&db).await;
        let template_id = db
            .insert_custom_vm_template(&lnvps_db::VmCustomTemplate {
                cpu: 2,
                memory: crate::GB,
                disk_size: 10 * crate::GB,
                disk_type: lnvps_db::DiskType::SSD,
                disk_interface: lnvps_db::DiskInterface::PCIe,
                pricing_id: 1,
                transfer_gb: Some(1000),
                network_mbps: Some(1000),
                ..Default::default()
            })
            .await?;
        let mut vm = db.get_vm(vm_id).await?;
        vm.template_id = None;
        vm.custom_template_id = Some(template_id);
        db.update_vm(&vm).await?;

        let worker = setup_worker(db.clone()).await?;
        worker
            .process_vm_upgrade(
                vm_id,
                &UpgradeConfig {
                    new_transfer_gb: Some(4000),
                    new_network_mbps: Some(2000),
                    ..Default::default()
                },
            )
            .await?;

        let template = db.get_custom_vm_template(template_id).await?;
        assert_eq!(template.transfer_gb, Some(4000));
        assert_eq!(template.network_mbps, Some(2000));
        assert_eq!(template.cpu, 2, "compute is untouched");
        let line_item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        assert_eq!(line_item.amount, 200 + 10 + 400 + 400);

        let refused = worker
            .process_vm_upgrade(
                vm_id,
                &UpgradeConfig {
                    new_transfer_gb: Some(2000),
                    ..Default::default()
                },
            )
            .await;
        assert!(refused.is_err(), "bandwidth cannot shrink");
        Ok(())
    }

    #[tokio::test]
    async fn test_bandwidth_upgrade_converts_standard_template() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (vm_id, _) = add_vm_with_subscription(&db, Utc::now(), true).await?;
        add_bandwidth_plan(&db).await;
        {
            let mut templates = db.templates.lock().await;
            let t = templates.get_mut(&1).expect("mock template");
            t.disk_type = lnvps_db::DiskType::SSD;
            t.disk_interface = lnvps_db::DiskInterface::PCIe;
            t.transfer_gb = Some(500);
            t.network_mbps = None;
        }

        let worker = setup_worker(db.clone()).await?;
        worker
            .process_vm_upgrade(
                vm_id,
                &UpgradeConfig {
                    new_transfer_gb: Some(3000),
                    ..Default::default()
                },
            )
            .await?;

        let vm = db.get_vm(vm_id).await?;
        let template = db
            .get_custom_vm_template(vm.custom_template_id.expect("converted"))
            .await?;
        assert_eq!(template.transfer_gb, Some(3000));
        assert_eq!(template.network_mbps, None, "an uncapped VM stays uncapped");
        Ok(())
    }

    mod ingress_vip_ipfilter {
        use super::*;
        use lnvps_api_common::host::config::FirewallConfig;
        use std::collections::BTreeSet;
        use std::sync::Mutex as StdMutex;
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        const VIP4: &str = "185.18.221.135";
        const VIP6: &str = "2a13:2c0::4dbc:733d:4d68:2e08";

        type IpSets = Arc<StdMutex<HashMap<(String, String), BTreeSet<String>>>>;

        struct FakeProxmox {
            sets: IpSets,
        }

        fn ok(data: serde_json::Value) -> ResponseTemplate {
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": data }))
        }

        impl Respond for FakeProxmox {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let path = req.url.path().to_string();
                let parts: Vec<String> = path
                    .trim_start_matches("/api2/json/")
                    .split('/')
                    .map(|p| urlencoding::decode(p).unwrap().into_owned())
                    .collect();
                let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
                let method = req.method.as_str();
                match (method, parts.as_slice()) {
                    ("GET", ["nodes"]) => ok(serde_json::json!([
                        {"node": "k8s-1", "status": "online", "maxcpu": 4, "maxmem": 1u64 << 34},
                        {"node": "k8s-2", "status": "online", "maxcpu": 4, "maxmem": 1u64 << 34},
                        {"node": "k8s-3", "status": "online", "maxcpu": 4, "maxmem": 1u64 << 34}
                    ])),
                    ("GET", ["nodes", _, "storage"]) => ok(serde_json::json!([])),
                    ("GET", ["nodes", _, "qemu", vmid, "config"]) => ok(serde_json::json!({
                        "digest": "d",
                        "scsi0": format!("mock-disk:vm-{vmid}-disk-0,size=100G"),
                    })),
                    ("POST", ["nodes", node, "qemu", _, "config"]) => ok(serde_json::json!(
                        format!("UPID:{node}:0:0:0:qmconfig::root@pam:")
                    )),
                    ("PUT", ["nodes", _, "qemu", _, "firewall", "options"]) => {
                        ok(serde_json::json!(null))
                    }
                    ("GET", ["nodes", _, "qemu", _, "firewall", "rules"]) => {
                        ok(serde_json::json!([]))
                    }
                    ("GET", ["nodes", node, "qemu", vmid, "firewall", "ipset", _]) => {
                        let sets = self.sets.lock().unwrap();
                        match sets.get(&(node.to_string(), vmid.to_string())) {
                            Some(set) => ok(serde_json::Value::Array(
                                set.iter()
                                    .map(|cidr| serde_json::json!({ "cidr": cidr }))
                                    .collect(),
                            )),
                            None => ResponseTemplate::new(404),
                        }
                    }
                    ("POST", ["nodes", node, "qemu", vmid, "firewall", "ipset"]) => {
                        self.sets
                            .lock()
                            .unwrap()
                            .entry((node.to_string(), vmid.to_string()))
                            .or_default();
                        ok(serde_json::json!(null))
                    }
                    ("POST", ["nodes", node, "qemu", vmid, "firewall", "ipset", _]) => {
                        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                        self.sets
                            .lock()
                            .unwrap()
                            .entry((node.to_string(), vmid.to_string()))
                            .or_default()
                            .insert(body["cidr"].as_str().unwrap().to_string());
                        ok(serde_json::json!(null))
                    }
                    ("DELETE", ["nodes", node, "qemu", vmid, "firewall", "ipset", _, cidr]) => {
                        if let Some(set) = self
                            .sets
                            .lock()
                            .unwrap()
                            .get_mut(&(node.to_string(), vmid.to_string()))
                        {
                            set.remove(*cidr);
                        }
                        ok(serde_json::json!(null))
                    }
                    _ => ResponseTemplate::new(501).set_body_string(format!("{method} {path}")),
                }
            }
        }

        async fn proxmox_host(db: &Arc<MockDb>, server: &MockServer, name: &str) -> Result<u64> {
            let host_id = db
                .create_host(&VmHost {
                    kind: VmHostKind::Proxmox,
                    region_id: 1,
                    name: name.to_string(),
                    ip: server.uri(),
                    enabled: true,
                    ..Default::default()
                })
                .await?;
            db.host_disks.lock().await.insert(
                host_id,
                lnvps_db::VmHostDisk {
                    id: host_id,
                    host_id,
                    name: "mock-disk".to_string(),
                    enabled: true,
                    ..Default::default()
                },
            );
            Ok(host_id)
        }

        async fn k8s_vm(db: &Arc<MockDb>, host_id: u64, own_ip: &str) -> Result<u64> {
            let (vm_id, _) = add_vm_with_subscription(db, Utc::now(), true).await?;
            {
                let mut vms = db.vms.lock().await;
                let vm = vms.get_mut(&vm_id).unwrap();
                vm.host_id = host_id;
                vm.disk_id = host_id;
            }
            db.insert_vm_ip_assignment(&lnvps_db::VmIpAssignment {
                vm_id,
                ip_range_id: 1,
                ip: own_ip.to_string(),
                ..Default::default()
            })
            .await?;
            Ok(vm_id)
        }

        async fn assign(db: &Arc<MockDb>, vm_id: u64, ip: &str, range: u64) -> Result<()> {
            db.insert_vm_ip_assignment(&lnvps_db::VmIpAssignment {
                vm_id,
                ip_range_id: range,
                ip: ip.to_string(),
                ..Default::default()
            })
            .await?;
            Ok(())
        }

        async fn extra(db: &Arc<MockDb>, vm_id: u64, ip: &str) -> Result<()> {
            db.insert_vm_extra_allowed_ip(&lnvps_db::VmExtraAllowedIp {
                vm_id,
                ip: ip.to_string(),
                comment: "k8s ingress VIP".to_string(),
                ..Default::default()
            })
            .await?;
            Ok(())
        }

        #[tokio::test]
        async fn patch_hosts_keeps_the_ingress_vips_on_every_k8s_node() -> Result<()> {
            let server = MockServer::start().await;
            let sets: IpSets = Default::default();
            Mock::given(wiremock::matchers::any())
                .respond_with(FakeProxmox { sets: sets.clone() })
                .mount(&server)
                .await;

            let db = Arc::new(MockDb::default());
            let k8s1_host = proxmox_host(&db, &server, "k8s-1").await?;
            let k8s2_host = proxmox_host(&db, &server, "k8s-2").await?;
            let k8s3_host = proxmox_host(&db, &server, "k8s-3").await?;
            let k8s1 = k8s_vm(&db, k8s1_host, VIP4).await?;
            let k8s2 = k8s_vm(&db, k8s2_host, "10.0.0.12").await?;
            let k8s3 = k8s_vm(&db, k8s3_host, "10.0.0.13").await?;
            assign(&db, k8s1, VIP6, 2).await?;
            for vm in [k8s2, k8s3] {
                extra(&db, vm, VIP4).await?;
                extra(&db, vm, VIP6).await?;
            }

            {
                let mut s = sets.lock().unwrap();
                for (node, vm, own) in [("k8s-2", k8s2, "10.0.0.12"), ("k8s-3", k8s3, "10.0.0.13")]
                {
                    s.insert(
                        (node.to_string(), (vm + 100).to_string()),
                        [own, VIP4, VIP6, "10.9.9.9"]
                            .into_iter()
                            .map(String::from)
                            .collect(),
                    );
                }
            }

            let mut settings = mock_settings();
            settings
                .provisioner
                .proxmox
                .as_mut()
                .unwrap()
                .qemu
                .firewall_config = Some(FirewallConfig {
                dhcp: None,
                enable: Some(true),
                ip_filter: Some(true),
                mac_filter: Some(true),
                ndp: None,
                policy_in: None,
                policy_out: None,
            });
            let mut worker = setup_worker(db.clone()).await?;
            worker.settings = (&settings).into();

            for _ in 0..2 {
                worker.try_job(&WorkJob::PatchHosts).await?;
            }

            let s = sets.lock().unwrap();
            for (node, vm, own) in [
                ("k8s-1", k8s1, VIP4),
                ("k8s-2", k8s2, "10.0.0.12"),
                ("k8s-3", k8s3, "10.0.0.13"),
            ] {
                let got = s
                    .get(&(node.to_string(), (vm + 100).to_string()))
                    .unwrap_or_else(|| panic!("{node} has no ipfilter set"));
                let want: BTreeSet<String> =
                    [own, VIP4, VIP6].into_iter().map(String::from).collect();
                assert_eq!(got, &want, "{node}");
            }
            Ok(())
        }
    }
}
