//! On-chain Bitcoin payment watcher.
//!
//! Subscribes to chain events from the [`OnChainProvider`] (the LND wallet)
//! and settles [`SubscriptionPayment`]s when deposits confirm.
//!
//! # Correlation
//!
//! LND cannot label on-chain outputs, so deposits are correlated back to
//! payments by **receive address**: each on-chain payment stores its derived
//! address encrypted in `external_data`, and the watcher matches updates
//! against those in memory.
//!
//! # Delivery / de-duplication
//!
//! The provider stream is at-least-once and replayable; exactly-once
//! accounting is achieved by storing the deposit's **outpoint**
//! (`{txid}:{vout}`) in `external_id` (unique index) and skipping any update
//! whose outpoint is already settled. The txid alone is not enough: one
//! transaction can pay several watched addresses at once — each output is a
//! distinct deposit that must settle its own payment.
//!
//! # Pricing (issue #109)
//!
//! On-chain funds can arrive at any time and for any amount; deposits are
//! never rejected. The quote on the pending payment is **discarded** when the
//! deposit is discovered: pricing (`time_value`, `tax`, `processing_fee`,
//! `rate`) is re-generated from the received amount at the rates current at
//! discovery, exactly like an LNURL top-up (`PricingEngine::get_cost_by_amount`).
//!
//! - The re-generation happens at `Detected` (0-conf, first sight of the tx),
//!   so time-to-confirm never matters to the customer. `Confirmed` then just
//!   settles. If the `Detected` event was never seen (e.g. the tx confirmed
//!   while the watcher was down), pricing is generated at confirmation
//!   instead — the moment we discover it.
//! - A deposit to an address whose payment already settled (address reuse)
//!   automatically inserts a **new** renewal payment, priced the same way.
//! - Subscriptions without a VM are priced from their line-item amounts and
//!   billing interval (`PricingEngine::get_subscription_cost_by_amount`), so
//!   every payment is re-generated uniformly from current line-item pricing.

use crate::chain::ChainExplorer;
use crate::subscription::SubscriptionHandler;
use crate::swap::SwapData;
use anyhow::{Result, bail};
use chrono::Utc;
use futures::StreamExt;
use lnvps_api_common::sanctions::{
    DepositDecision, DepositScreen, ListSanctionsProvider, Screener,
};
use lnvps_api_common::{CostResult, ScrupleData, WorkJob, round_msat_to_sat};
use lnvps_db::{
    AccountCreditTopup, AccountType, LNVpsDb, OnchainAddressOwner, PaymentMethod,
    SubscriptionPayment, SubscriptionPaymentType,
};
use log::{debug, error, info, warn};
use payments_rs::currency::CurrencyAmount;
use payments_rs::onchain::{ChainPaymentUpdate, OnChainProvider};
use std::sync::Arc;

pub struct OnChainPaymentHandler {
    provider: Option<Arc<dyn OnChainProvider>>,
    db: Arc<dyn LNVpsDb>,
    sub_handler: SubscriptionHandler,
    screening: Option<DepositScreening>,
    /// Deposits to deleted VMs already reported to admins (in-memory only:
    /// these deposits are ignored database-wise and handled out of band, this
    /// set just stops stream replays from re-notifying within one process).
    reported_deposits: tokio::sync::Mutex<std::collections::HashSet<String>>,
}

#[derive(Clone)]
pub struct DepositScreening {
    pub screener: Screener,
    pub explorer: Option<Arc<dyn ChainExplorer>>,
}

impl DepositScreening {
    pub fn new(
        config: &lnvps_api_common::sanctions::SanctionsConfig,
        explorer: &crate::settings::ChainExplorerConfig,
        db: Arc<dyn LNVpsDb>,
        work: Arc<dyn lnvps_api_common::WorkCommander>,
    ) -> Option<Self> {
        if !config.enabled {
            return None;
        }
        let explorer = crate::chain::build_chain_explorer(explorer);
        if explorer.is_none() {
            warn!(
                "Sanctions screening is on but no chain explorer is configured: on-chain deposits will be held until an admin reviews them"
            );
        }
        Some(Self {
            screener: Screener::new(db.clone(), Arc::new(ListSanctionsProvider::new(db)))
                .with_notifier(work),
            explorer,
        })
    }

    pub async fn source_addresses(&self, txid: &str) -> Option<Vec<String>> {
        let explorer = self.explorer.as_ref()?;
        match explorer.tx_input_addresses(txid).await {
            Ok(a) => a,
            Err(e) => {
                warn!("Cannot read source addresses of {}: {}", txid, e);
                None
            }
        }
    }
}

/// Unique key for one deposit: the standard outpoint notation `{txid}:{vout}`.
///
/// One transaction can pay multiple watched addresses (one output each), so
/// the txid alone does not identify a deposit.
fn deposit_key(txid: &str, vout: u32) -> String {
    format!("{}:{}", txid, vout)
}

fn receive_address(payment: &SubscriptionPayment) -> Option<String> {
    match payment.payment_method {
        PaymentMethod::OnChain => Some(payment.external_data.as_str().to_string()),
        PaymentMethod::FixedFloat => SwapData::parse(payment.external_data.as_str())
            .ok()
            .map(|d| d.receive_address),
        PaymentMethod::Scruple => ScrupleData::parse(payment.external_data.as_str())
            .ok()
            .map(|d| d.address),
        _ => None,
    }
}

fn topup_receive_address(topup: &AccountCreditTopup) -> Option<String> {
    match topup.payment_method {
        PaymentMethod::OnChain => Some(topup.external_data.clone()),
        PaymentMethod::FixedFloat => SwapData::parse(&topup.external_data)
            .ok()
            .map(|d| d.receive_address),
        PaymentMethod::Scruple => ScrupleData::parse(&topup.external_data)
            .ok()
            .map(|d| d.address),
        _ => None,
    }
}

const DEPOSIT_METHODS: [PaymentMethod; 3] = [
    PaymentMethod::OnChain,
    PaymentMethod::FixedFloat,
    PaymentMethod::Scruple,
];

/// Whether the customer keeps the receive address and may pay it again. A swap
/// address is the exchange's and is used once.
fn address_is_reusable(method: PaymentMethod) -> bool {
    matches!(method, PaymentMethod::OnChain | PaymentMethod::Scruple)
}

fn method_label(method: PaymentMethod) -> &'static str {
    match method {
        PaymentMethod::Scruple => "Scruple",
        _ => "on-chain",
    }
}

fn method_title(method: PaymentMethod) -> &'static str {
    match method {
        PaymentMethod::Scruple => "Scruple",
        _ => "On-chain",
    }
}

/// An order for something with one price. Any other payment buys time, as much
/// as the amount received is worth.
fn has_fixed_price(payment: &SubscriptionPayment) -> bool {
    matches!(
        payment.payment_type,
        SubscriptionPaymentType::Upgrade | SubscriptionPaymentType::AddonChange
    )
}

fn invoiced_msat(payment: &SubscriptionPayment, credit_msat: u64) -> u64 {
    let fee = match payment.payment_method {
        PaymentMethod::OnChain => 0,
        _ => payment.processing_fee,
    };
    round_msat_to_sat((payment.amount + payment.tax + fee).saturating_sub(credit_msat))
}

impl OnChainPaymentHandler {
    pub fn new(
        provider: Arc<dyn OnChainProvider>,
        db: Arc<dyn LNVpsDb>,
        sub_handler: SubscriptionHandler,
    ) -> Self {
        Self {
            provider: Some(provider),
            db,
            sub_handler,
            screening: None,
            reported_deposits: Default::default(),
        }
    }

    pub fn for_settlement(db: Arc<dyn LNVpsDb>, sub_handler: SubscriptionHandler) -> Self {
        Self {
            provider: None,
            db,
            sub_handler,
            screening: None,
            reported_deposits: Default::default(),
        }
    }

    pub fn with_screening(mut self, screening: Option<DepositScreening>) -> Self {
        self.screening = screening;
        self
    }

    async fn screen(
        &self,
        method: PaymentMethod,
        key: &str,
        address: &str,
        amount_msat: u64,
        user_id: Option<u64>,
        payment_id: Option<&[u8]>,
    ) -> Result<bool> {
        let Some(s) = &self.screening else {
            return Ok(true);
        };
        if method != PaymentMethod::OnChain {
            s.screener
                .record_delegated(key, payment_id, user_id, method)
                .await?;
            return Ok(true);
        }
        let txid = key.rsplit_once(':').map(|(t, _)| t).unwrap_or(key);
        let sources = match self.db.get_payment_screening(key).await? {
            Some(_) => None,
            None => s.source_addresses(txid).await,
        };
        let decision = s
            .screener
            .screen_deposit(
                &DepositScreen {
                    payment_ref: key.to_string(),
                    payment_id: payment_id.map(<[u8]>::to_vec),
                    user_id,
                    method: PaymentMethod::OnChain,
                    address: address.to_string(),
                    amount_msat,
                },
                sources,
            )
            .await?;
        if decision == DepositDecision::Hold {
            info!("Deposit {} held by sanctions screening, not credited", key);
        }
        Ok(decision == DepositDecision::Credit)
    }

    /// Find the payment a deposit belongs to: the most recent on-chain payment
    /// whose stored receive address matches.
    /// Spend the credit held on `payment` and return what it covered, in msat.
    async fn claim_credit_msat(&self, payment: &SubscriptionPayment) -> Result<u64> {
        let settled = self.db.settle_account_credit_debits(&payment.id).await?;
        if !settled.is_empty() {
            return Ok(settled.iter().map(|d| d.payment_amount).sum());
        }
        Ok(self
            .db
            .list_account_credit_debits_by_payment(&payment.id)
            .await?
            .iter()
            .filter(|d| d.settled)
            .map(|d| d.payment_amount)
            .sum())
    }

    async fn topup_for_address(&self, address: &str) -> Result<Option<AccountCreditTopup>> {
        let mut topups = Vec::new();
        for method in DEPOSIT_METHODS {
            topups.extend(self.db.list_account_credit_topups_by_method(method).await?);
        }
        Ok(topups
            .into_iter()
            .filter(|t| !lnvps_api_common::is_gateway_payment(t.external_id.as_deref()))
            .filter(|t| topup_receive_address(t).as_deref() == Some(address))
            .max_by_key(|t| t.created))
    }

    async fn handle_topup_detected(
        &self,
        address: &str,
        key: &str,
        amount_msat: u64,
    ) -> Result<bool> {
        if self
            .db
            .get_account_credit_topup_by_ext_id(key)
            .await?
            .is_some()
        {
            return Ok(true);
        }
        let Some(topup) = self.topup_for_address(address).await? else {
            return Ok(false);
        };
        if !topup.is_paid && topup.external_id.is_none() {
            self.db
                .set_account_credit_topup_deposit(topup.id, key, amount_msat)
                .await?;
        }
        Ok(true)
    }

    async fn handle_topup_deposit(
        &self,
        address: &str,
        key: &str,
        amount_msat: u64,
    ) -> Result<bool> {
        let topup = match self.db.get_account_credit_topup_by_ext_id(key).await? {
            Some(t) => t,
            None => {
                let Some(found) = self.topup_for_address(address).await? else {
                    return Ok(false);
                };
                if found.is_paid {
                    if !address_is_reusable(found.payment_method) {
                        debug!("Deposit {} to settled swap address, ignoring", key);
                        return Ok(true);
                    }
                    if !self
                        .screen(
                            found.payment_method,
                            key,
                            address,
                            amount_msat,
                            Some(found.user_id),
                            None,
                        )
                        .await?
                    {
                        return Ok(true);
                    }
                    let id = self
                        .db
                        .insert_account_credit_topup(&AccountCreditTopup {
                            invoice_hash: rand::random::<[u8; 32]>().to_vec(),
                            external_id: Some(key.to_string()),
                            amount: amount_msat,
                            ..found
                        })
                        .await?;
                    self.settle_topup(id).await?;
                    return Ok(true);
                }
                found
            }
        };
        if topup.is_paid {
            debug!("Skipping already processed deposit {}", key);
            return Ok(true);
        }
        if !self
            .screen(
                topup.payment_method,
                key,
                address,
                amount_msat,
                Some(topup.user_id),
                None,
            )
            .await?
        {
            return Ok(true);
        }
        self.db
            .set_account_credit_topup_deposit(topup.id, key, amount_msat)
            .await?;
        self.settle_topup(topup.id).await?;
        Ok(true)
    }

    /// Credit the balance for a top-up and tell the user about it.
    ///
    /// Only the call that actually settles the top-up notifies, so replayed
    /// stream events never produce a second notification.
    async fn settle_topup(&self, id: u64) -> Result<()> {
        match self.sub_handler.settle_credit_topup(id).await? {
            Some(t) => {
                info!(
                    "Credit top-up {} settled on chain: +{} msat to user {}",
                    t.id, t.amount, t.user_id
                );
                self.notify_credited(&t).await;
            }
            None => info!("Credit top-up {} already settled", id),
        }
        Ok(())
    }

    /// Queue a notification telling the user an on-chain deposit was credited.
    async fn notify_credited(&self, topup: &AccountCreditTopup) {
        let currency = topup.credit_currency.as_deref().unwrap_or(&topup.currency);
        let value = topup.credit_amount.unwrap_or(topup.amount);
        let amount = match currency.parse::<payments_rs::currency::Currency>() {
            _ if currency == "BTC" => {
                format!("{} sats", value / 1000)
            }
            Ok(c) => payments_rs::currency::CurrencyAmount::from_u64(c, value).to_string(),
            Err(_) => format!("{value} {currency}"),
        };
        if let Err(e) = self
            .sub_handler
            .work_commander()
            .send(WorkJob::SendNotification {
                user_id: topup.user_id,
                title: Some(format!(
                    "{} deposit received",
                    method_title(topup.payment_method)
                )),
                message: format!(
                    "Your {} deposit of {} has been confirmed and credited to your account balance.",
                    method_label(topup.payment_method),
                    amount
                ),
            })
            .await
        {
            warn!(
                "Failed to queue deposit notification for top-up {}: {}",
                topup.id, e
            );
        }
    }

    /// Credit a deposit that has no live payment to settle (the VM it was
    /// meant for was deleted) to the owner's account balance.
    ///
    /// Recorded as a settled top-up keyed by the deposit outpoint, so replays
    /// of the stream are skipped by the same check as ordinary top-ups. The
    /// receive address is deliberately not stored: it must not make later
    /// deposits to the same address look like a top-up address.
    pub(crate) async fn credit_unclaimed_deposit(
        &self,
        user_id: u64,
        method: PaymentMethod,
        key: &str,
        amount_msat: u64,
    ) -> Result<()> {
        let id = match self.db.get_account_credit_topup_by_ext_id(key).await? {
            Some(t) => t.id,
            None => {
                self.db
                    .insert_account_credit_topup(&AccountCreditTopup {
                        user_id,
                        amount: amount_msat,
                        currency: "BTC".to_string(),
                        payment_method: method,
                        invoice_hash: rand::random::<[u8; 32]>().to_vec(),
                        external_data: String::new(),
                        external_id: Some(key.to_string()),
                        ..Default::default()
                    })
                    .await?
            }
        };
        self.settle_topup(id).await
    }

    async fn held_credit_msat(&self, payment: &SubscriptionPayment) -> Result<u64> {
        Ok(self
            .db
            .list_account_credit_debits_by_payment(&payment.id)
            .await?
            .iter()
            .map(|d| d.payment_amount)
            .sum())
    }

    /// Complete an order that has one price, whatever the coins are worth in
    /// time. Less than the price is credited to the balance and leaves the
    /// order open; anything above it is credited too. A swap is never short:
    /// the exchange only pays out a complete order, at a floating rate.
    async fn settle_fixed_price(
        &self,
        mut payment: SubscriptionPayment,
        key: String,
        amount_msat: u64,
    ) -> Result<()> {
        let method = payment.payment_method;
        let due = invoiced_msat(&payment, self.held_credit_msat(&payment).await?);
        if amount_msat < due && method != PaymentMethod::FixedFloat {
            warn!(
                "Deposit {} of {} msat is less than the {} msat due on payment {}, crediting it instead",
                key,
                amount_msat,
                due,
                hex::encode(&payment.id)
            );
            if payment.external_id.as_ref() == Some(&key) {
                payment.external_id = None;
                self.db.update_subscription_payment(&payment).await?;
            }
            return self
                .credit_unclaimed_deposit(payment.user_id, method, &key, amount_msat)
                .await;
        }
        if amount_msat > due {
            self.credit_unclaimed_deposit(
                payment.user_id,
                method,
                &format!("{key}:excess"),
                amount_msat - due,
            )
            .await?;
        }
        self.claim_credit_msat(&payment).await?;
        info!(
            "Settling fixed price payment {} with {} msat from {}",
            hex::encode(&payment.id),
            amount_msat,
            key
        );
        payment.external_id = Some(key);
        self.db.update_subscription_payment(&payment).await?;
        self.sub_handler.complete_payment(&payment).await?;
        Ok(())
    }

    /// Forget a deposit that left the chain before it was settled, so its order
    /// is open again and can be cleaned up.
    pub(crate) async fn handle_reverted(&self, txid: &str, vout: u32) -> Result<()> {
        let key = deposit_key(txid, vout);
        if let Ok(mut payment) = self.db.get_subscription_payment_by_ext_id(&key).await
            && !payment.is_paid
        {
            payment.external_id = None;
            self.db.update_subscription_payment(&payment).await?;
        }
        Ok(())
    }

    async fn owner_reachable(&self, user_id: u64) -> bool {
        self.db
            .get_user(user_id)
            .await
            .map(|u| !u.email.is_empty() || u.account_type == AccountType::Nostr)
            .unwrap_or(false)
    }

    async fn queue(&self, job: WorkJob) {
        if let Err(e) = self.sub_handler.work_commander().send(job).await {
            warn!("Failed to queue late deposit notification: {}", e);
        }
    }

    async fn handle_late_detected(
        &self,
        owner: &OnchainAddressOwner,
        txid: &str,
        key: &str,
        amount_msat: u64,
    ) -> Result<()> {
        if !self
            .db
            .mark_onchain_address_owner_notified(owner.id, key)
            .await?
        {
            return Ok(());
        }
        info!(
            "Late deposit {} of {} msat seen for removed order of user {}",
            key, amount_msat, owner.user_id
        );
        if self.owner_reachable(owner.user_id).await {
            self.queue(WorkJob::SendNotification {
                user_id: owner.user_id,
                title: Some(format!(
                    "We have seen your {} payment",
                    method_label(owner.payment_method)
                )),
                message: format!(
                    "We can see your {} payment of {} sats (transaction {}). \
                     The order it was for has expired and been removed, so once the payment \
                     confirms we will add it to your account credit. You do not need to do anything.",
                    method_label(owner.payment_method),
                    amount_msat / 1000,
                    txid
                ),
            })
            .await;
        } else {
            self.queue(WorkJob::SendAdminNotification {
                title: Some(format!(
                    "Late {} payment seen, owner unreachable",
                    method_label(owner.payment_method)
                )),
                message: format!(
                    "An unconfirmed deposit of {} sats (outpoint {}) arrived at {}, which belonged \
                     to a removed order of user {}. The user has no email and no nostr key, so they \
                     could not be told. It will be credited to their account once it confirms.",
                    amount_msat / 1000,
                    key,
                    owner.address.as_str(),
                    owner.user_id
                ),
            })
            .await;
        }
        Ok(())
    }

    async fn handle_late_deposit(
        &self,
        owner: &OnchainAddressOwner,
        txid: &str,
        key: &str,
        amount_msat: u64,
    ) -> Result<()> {
        let label = method_label(owner.payment_method);
        let note = format!("{key}: late {label} payment after the order was removed");
        if owner.credited_outpoint.as_deref() == Some(key) {
            debug!("Late deposit {} already credited", key);
            return Ok(());
        }
        if !self
            .screen(
                owner.payment_method,
                key,
                owner.address.as_str(),
                amount_msat,
                Some(owner.user_id),
                owner.payment_id.as_deref(),
            )
            .await?
        {
            return Ok(());
        }
        let Some(balance) = self
            .db
            .credit_onchain_address_owner(owner.id, key, amount_msat, &note)
            .await?
        else {
            debug!("Late deposit {} already credited", key);
            return Ok(());
        };
        warn!(
            "Late deposit {} of {} msat credited to user {} (order removed)",
            key, amount_msat, owner.user_id
        );
        let sats = amount_msat / 1000;
        let quoted = owner
            .amount
            .filter(|_| owner.currency.as_deref() == Some("BTC"))
            .map(|q| q / 1000);
        let mismatch = match quoted {
            Some(q) if sats < q => {
                format!(" This is less than the {q} sats quoted for the order.")
            }
            Some(q) if sats > q => {
                format!(" This is more than the {q} sats quoted for the order.")
            }
            _ => String::new(),
        };
        let reachable = self.owner_reachable(owner.user_id).await;
        if reachable {
            self.queue(WorkJob::SendNotification {
                user_id: owner.user_id,
                title: Some(format!(
                    "Your {label} payment was added to your account credit"
                )),
                message: format!(
                    "Your {label} payment of {sats} sats (transaction {txid}) has confirmed. \
                     The order it was for had expired and been removed, so we have added the full \
                     amount received to your account credit.{mismatch} Your credit balance is now \
                     {} sats. To use it, order a VM from the dashboard and pay with your account credit.",
                    balance / 1000
                ),
            })
            .await;
        }
        let vm = owner
            .vm_id
            .map(|id| format!("[VM{id}] "))
            .unwrap_or_default();
        self.queue(WorkJob::SendAdminNotification {
            title: Some(format!("{vm}Late {label} payment credited")),
            message: format!(
                "A deposit of {sats} sats (outpoint {key}) arrived at {}, which belonged to a \
                 removed order (user {}, VM {}, subscription {}). It has been credited to the \
                 user's account balance.{}",
                owner.address.as_str(),
                owner.user_id,
                owner
                    .vm_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".into()),
                owner
                    .subscription_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".into()),
                if reachable {
                    ""
                } else {
                    " The user has no email and no nostr key, so they could not be told."
                }
            ),
        })
        .await;
        Ok(())
    }

    async fn payment_for_address(&self, address: &str) -> Result<Option<SubscriptionPayment>> {
        let mut payments = Vec::new();
        for method in DEPOSIT_METHODS {
            payments.extend(self.db.list_subscription_payments_by_method(method).await?);
        }
        Ok(payments
            .into_iter()
            .filter(|p| !lnvps_api_common::is_gateway_payment(p.external_id.as_deref()))
            .filter(|p| receive_address(p).as_deref() == Some(address))
            .max_by_key(|p| p.created))
    }

    /// Re-generate a payment's pricing from the gross msats received, at the
    /// rates current right now. The original quote is discarded.
    ///
    /// Both VM-backed and non-VM subscriptions price through the pricing engine
    /// exactly like an LNURL top-up: VMs via [`PricingEngine::get_cost_by_amount`],
    /// other subscriptions via [`PricingEngine::get_subscription_cost_by_amount`]
    /// (from their line-item amounts and billing interval).
    ///
    /// [`PricingEngine::get_cost_by_amount`]: lnvps_api_common::PricingEngine::get_cost_by_amount
    /// [`PricingEngine::get_subscription_cost_by_amount`]: lnvps_api_common::PricingEngine::get_subscription_cost_by_amount
    async fn regenerate(&self, payment: &mut SubscriptionPayment, gross_msat: u64) -> Result<()> {
        let engine = self.sub_handler.pricing_engine();

        // The received on-chain amount is always the **gross** deposit
        // (net + tax + processing fee). The pricing engine takes the gross paid
        // amount directly and backs out the net (removing tax + fee); the
        // returned components sum to exactly what arrived.
        //
        // VM-backed subscriptions price from the VM's template/custom pricing;
        // everything else prices from the subscription's line items.
        let gross = CurrencyAmount::millisats(gross_msat);
        let cost = match self
            .db
            .get_vm_by_subscription(payment.subscription_id)
            .await
        {
            Ok(vm) => {
                engine
                    .get_cost_by_amount(vm.id, gross, payment.payment_method)
                    .await?
            }
            Err(_) => {
                engine
                    .get_subscription_cost_by_amount(
                        payment.subscription_id,
                        gross,
                        payment.payment_method,
                    )
                    .await?
            }
        };
        let p = match cost {
            CostResult::New(p) => p,
            CostResult::Existing(_) => bail!("Unexpected existing cost result"),
        };
        payment.time_value = Some(p.time_value);
        payment.rate = p.rate.rate;
        // Components sum to exactly what arrived (fee is the remainder).
        payment.amount = p.amount;
        payment.tax = p.tax;
        payment.processing_fee = p.processing_fee;
        Ok(())
    }

    /// Handle a deposit **first seen** in the mempool (0-conf `Detected`).
    ///
    /// Re-generates the pending payment's pricing from the received amount at
    /// the current rate and tags it with the deposit key (`external_id`), so
    /// settlement at `Confirmed` needs no further pricing — time to confirm
    /// does not matter to the customer.
    pub(crate) async fn handle_detected(
        &self,
        address: &str,
        txid: &str,
        vout: u32,
        amount_msat: u64,
    ) -> Result<()> {
        let key = deposit_key(txid, vout);
        if self
            .handle_topup_detected(address, &key, amount_msat)
            .await?
        {
            return Ok(());
        }
        // Already priced or settled (replayed event)
        if self
            .db
            .get_subscription_payment_by_ext_id(&key)
            .await
            .is_ok()
        {
            return Ok(());
        }
        let Some(mut payment) = self.payment_for_address(address).await? else {
            if let Some(owner) = self.db.get_onchain_address_owner(address).await? {
                self.handle_late_detected(&owner, txid, &key, amount_msat)
                    .await?;
            }
            return Ok(());
        };
        // Address-reuse deposits are handled at confirmation; only a pending
        // payment is re-priced here.
        if payment.is_paid {
            return Ok(());
        }
        // Deposits to deleted VMs are ignored; Confirmed sends the admin alert.
        if let Ok(vm) = self
            .db
            .get_vm_by_subscription(payment.subscription_id)
            .await
            && vm.deleted
        {
            return Ok(());
        }
        if has_fixed_price(&payment) {
            payment.external_id = Some(key);
            self.db.update_subscription_payment(&payment).await?;
            return Ok(());
        }
        let credit_msat = self.held_credit_msat(&payment).await?;
        self.regenerate(&mut payment, amount_msat + credit_msat)
            .await?;
        info!(
            "Deposit {} detected: priced payment {} at rate {} for {} msat ({}s)",
            key,
            hex::encode(&payment.id),
            payment.rate,
            amount_msat,
            payment.time_value.unwrap_or(0)
        );
        payment.external_id = Some(key);
        self.db.update_subscription_payment(&payment).await?;
        Ok(())
    }

    /// Notify the admins about a deposit that arrived for a deleted VM.
    ///
    /// The deposit is credited to the owner's account balance by the caller
    /// (see [`Self::credit_unclaimed_deposit`]); this only informs the admins
    /// so they can follow up if the sender contacts support.
    async fn notify_deleted_vm_deposit(
        &self,
        payment: SubscriptionPayment,
        vm_id: u64,
        address: &str,
        key: &str,
        amount_msat: u64,
    ) -> Result<()> {
        if !self.reported_deposits.lock().await.insert(key.to_string()) {
            debug!("Deposit {} for deleted VM {} already reported", key, vm_id);
            return Ok(());
        }
        warn!(
            "Deposit {} of {} msat arrived for deleted VM {} (payment {}), notifying admins",
            key,
            amount_msat,
            vm_id,
            hex::encode(&payment.id)
        );
        if let Err(e) = self
            .sub_handler
            .work_commander()
            .send(WorkJob::SendAdminNotification {
                title: Some(format!(
                    "[VM{}] {} deposit to deleted VM",
                    vm_id,
                    method_title(payment.payment_method)
                )),
                message: format!(
                    "A deposit of {} sats (outpoint {}) arrived for deleted VM #{} (user {}).\n\
                     Receive address: {}\n\
                     The deposit has been credited to the user's account balance.",
                    amount_msat / 1000,
                    key,
                    vm_id,
                    payment.user_id,
                    address
                ),
            })
            .await
        {
            warn!("Failed to queue admin notification for deposit {}: {}", key, e);
        }
        Ok(())
    }

    /// Handle a confirmed deposit of `amount_msat` to `address` in tx `txid`.
    pub(crate) async fn handle_deposit(
        &self,
        address: &str,
        txid: &str,
        vout: u32,
        amount_msat: u64,
    ) -> Result<()> {
        // De-dupe: the stream is at-least-once, a settled (txid, address)
        // deposit was already handled. An *unpaid* match is the pending
        // payment priced at Detected.
        let key = deposit_key(txid, vout);
        if self
            .handle_topup_deposit(address, &key, amount_msat)
            .await?
        {
            return Ok(());
        }
        let priced = match self.db.get_subscription_payment_by_ext_id(&key).await {
            Ok(p) if p.is_paid => {
                debug!("Skipping already processed deposit {}", key);
                return Ok(());
            }
            Ok(p) => Some(p),
            Err(_) => None,
        };

        let already_priced = priced.is_some();
        let mut payment = match priced {
            Some(p) => p,
            None => match self.payment_for_address(address).await? {
                Some(p) => p,
                None => {
                    if let Some(owner) = self.db.get_onchain_address_owner(address).await? {
                        return self
                            .handle_late_deposit(&owner, txid, &key, amount_msat)
                            .await;
                    }
                    debug!("Deposit {} to unknown address {}, ignoring", key, address);
                    return Ok(());
                }
            },
        };

        if payment.is_paid && !address_is_reusable(payment.payment_method) {
            debug!(
                "Deposit {} to settled swap address of payment {}, ignoring",
                key,
                hex::encode(&payment.id)
            );
            return Ok(());
        }
        if !self
            .screen(
                payment.payment_method,
                &key,
                address,
                amount_msat,
                Some(payment.user_id),
                (!payment.is_paid).then_some(payment.id.as_slice()),
            )
            .await?
        {
            return Ok(());
        }

        // A deposit for a deleted VM is ignored database-wise: just alert the
        // admins — the sender is expected to contact support so it can be
        // resolved out of band.
        if let Ok(vm) = self
            .db
            .get_vm_by_subscription(payment.subscription_id)
            .await
            && vm.deleted
        {
            // Credit the owner so the funds are not stranded, then alert the
            // admins. The credit is keyed by the outpoint, so a replay is
            // skipped before reaching here.
            self.credit_unclaimed_deposit(
                payment.user_id,
                payment.payment_method,
                &key,
                amount_msat,
            )
            .await?;
            return self
                .notify_deleted_vm_deposit(payment, vm.id, address, &key, amount_msat)
                .await;
        }

        if !payment.is_paid && has_fixed_price(&payment) {
            self.settle_fixed_price(payment, key, amount_msat).await?;
        } else if !payment.is_paid {
            // Price now unless Detected already did (and for the same gross
            // amount — a replaced tx could change the output value).
            let gross = amount_msat + self.claim_credit_msat(&payment).await?;
            let priced_gross = payment.amount + payment.tax + payment.processing_fee;
            if !already_priced || priced_gross != gross {
                self.regenerate(&mut payment, gross).await?;
            }
            info!(
                "Settling on-chain payment {}: {} msat at rate {} ({}s)",
                hex::encode(&payment.id),
                amount_msat,
                payment.rate,
                payment.time_value.unwrap_or(0)
            );
            payment.external_id = Some(key);
            self.db.update_subscription_payment(&payment).await?;
            self.sub_handler.complete_payment(&payment).await?;
        } else if !address_is_reusable(payment.payment_method) {
            debug!(
                "Deposit {} to settled swap address of payment {}, ignoring",
                key,
                hex::encode(&payment.id)
            );
        } else {
            // Address reuse after settlement: insert a new renewal payment,
            // priced from the received amount (issue #109).
            info!(
                "New deposit {} of {} msat to settled address of payment {}, creating renewal",
                txid,
                amount_msat,
                hex::encode(&payment.id)
            );
            let new_id: [u8; 32] = rand::random();
            let mut renewal = SubscriptionPayment {
                // The customer sent coins to a reused address — their action,
                // not the worker's.
                renewal_source: Some(lnvps_db::RenewalSource::Manual),
                id: new_id.to_vec(),
                subscription_id: payment.subscription_id,
                user_id: payment.user_id,
                created: Utc::now(),
                expires: Utc::now(),
                // Seed pricing from the settled payment; regenerate below
                // overwrites it (and uses it as the quote reference for the
                // no-VM fallback).
                amount: payment.amount,
                currency: payment.currency.clone(),
                payment_method: payment.payment_method,
                payment_type: SubscriptionPaymentType::Renewal,
                external_data: payment.external_data.clone(),
                external_id: Some(key),
                is_paid: false,
                rate: payment.rate,
                time_value: payment.time_value,
                metadata: None,
                tax: payment.tax,
                processing_fee: payment.processing_fee,
                paid_at: None,
                tax_rate: payment.tax_rate,
                tax_country_code: payment.tax_country_code.clone(),
                tax_treatment: payment.tax_treatment.clone(),
                tax_evidence: payment.tax_evidence.clone(),
                tax_breakdown: payment.tax_breakdown.clone(),
                refunded_payment_id: None,
                status: Default::default(),
            };
            self.regenerate(&mut renewal, amount_msat).await?;
            self.db.insert_subscription_payment(&renewal).await?;
            self.sub_handler.complete_payment(&renewal).await?;
        }
        Ok(())
    }

    pub async fn release_held_deposit(&self, payment_ref: &str) -> Result<bool> {
        let Some(row) = self.db.get_payment_screening(payment_ref).await? else {
            bail!("no screening recorded for {payment_ref}");
        };
        if !row.held {
            return Ok(false);
        }
        if lnvps_api_common::sanctions::payment_blocked(self.db.as_ref(), payment_ref).await? {
            bail!("deposit {payment_ref} still has open or confirmed sanctions matches");
        }
        let released = self.db.release_payment_screening(payment_ref).await?;
        let Some((txid, vout)) = payment_ref
            .rsplit_once(':')
            .and_then(|(t, v)| v.parse::<u32>().ok().map(|v| (t, v)))
        else {
            bail!("{payment_ref} is not an outpoint");
        };
        let address = row
            .address
            .as_ref()
            .map(|a| a.as_str().to_string())
            .unwrap_or_default();
        self.handle_deposit(&address, txid, vout, row.amount_msat.unwrap_or_default())
            .await?;
        if released {
            info!("Released held deposit {} for crediting", payment_ref);
        }
        Ok(released)
    }

    pub async fn rescreen_unscreened_deposits(&self) -> Result<u64> {
        let Some(s) = &self.screening else {
            return Ok(0);
        };
        let (rows, _) = self
            .db
            .list_payment_screenings(
                &lnvps_db::PaymentScreeningFilter {
                    held: Some(true),
                    ..Default::default()
                },
                500,
                0,
            )
            .await?;
        let mut released = 0;
        for row in rows
            .into_iter()
            .filter(|r| r.mode == lnvps_db::ScreeningMode::Unscreened)
        {
            let txid = row
                .payment_ref
                .rsplit_once(':')
                .map(|(t, _)| t.to_string())
                .unwrap_or_default();
            let Some(sources) = s.source_addresses(&txid).await else {
                continue;
            };
            if s.screener.rescreen_deposit(&row, sources).await? == DepositDecision::Credit
                && self.release_held_deposit(&row.payment_ref).await?
            {
                released += 1;
            }
        }
        Ok(released)
    }

    pub async fn listen(&mut self) -> Result<()> {
        info!("Listening for on-chain deposits");
        let Some(provider) = self.provider.clone() else {
            bail!("no on-chain provider");
        };
        // Subscribe from the start; the deposit-key de-dupe above makes
        // replaying history harmless (at-least-once -> exactly-once).
        let mut stream = provider.subscribe_payments(None).await?;
        while let Some(update) = stream.next().await {
            match update {
                ChainPaymentUpdate::Confirmed {
                    address,
                    txid,
                    vout,
                    amount_msat,
                    ..
                } => {
                    if let Err(e) = self
                        .handle_deposit(&address, &txid, vout, amount_msat)
                        .await
                    {
                        error!("onchain deposit error for {}: {}", txid, e);
                    }
                }
                ChainPaymentUpdate::Detected {
                    address,
                    txid,
                    vout,
                    amount_msat,
                    confirmations,
                    ..
                } => {
                    debug!(
                        "Detected deposit {}:{} of {} msat to {} ({} confs)",
                        txid, vout, amount_msat, address, confirmations
                    );
                    // Price the payment at first sight of the tx
                    if let Err(e) = self
                        .handle_detected(&address, &txid, vout, amount_msat)
                        .await
                    {
                        error!("onchain detect error for {}: {}", txid, e);
                    }
                }
                ChainPaymentUpdate::Reverted { txid, vout, .. } => {
                    if let Err(e) = self.handle_reverted(&txid, vout).await {
                        error!("onchain revert error for {}: {}", txid, e);
                    }
                }
                ChainPaymentUpdate::Error(e) => bail!("onchain stream error: {}", e),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mocks::{MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use anyhow::Result;
    use lnvps_api_common::{
        ChannelWorkCommander, ExchangeRateService, MockDb, MockExchangeRate, NewPaymentInfo,
        Ticker, VmStateCache,
    };
    use lnvps_db::{
        IntervalType, LNVpsDbBase, LineItemType, Subscription, SubscriptionLineItem, Vm,
    };
    use std::time::Duration;

    const ADDRESS: &str = "bcrt1qtestaddr0";
    const AMOUNT: u64 = 1_000_000;
    const TAX: u64 = 100_000;
    const EXPECTED: u64 = AMOUNT + TAX;
    const TIME_VALUE: u64 = 86_400;
    const RATE: f32 = 100_000.0;

    /// Build DB + handler with a subscription and one unpaid on-chain payment
    /// for [`ADDRESS`]. `with_vm` links a VM (template 1 / cost plan 1 from
    /// MockDb) so pricing regenerates through the engine; without it the
    /// watcher uses the quote-scaling fallback.
    async fn setup_with(
        with_vm: bool,
        quoted_rate: f32,
        current_rate: f32,
    ) -> Result<(
        Arc<MockDb>,
        Arc<MockOnChainProvider>,
        OnChainPaymentHandler,
        SubscriptionPayment,
        Arc<MockExchangeRate>,
    )> {
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let provider = Arc::new(MockOnChainProvider::default());
        let rates = Arc::new(MockExchangeRate::default());
        rates.set_rate(Ticker::btc_rate("EUR")?, current_rate).await;

        let pubkey: [u8; 32] = [1u8; 32];
        let user_id = db.upsert_user(&pubkey).await?;
        let ssh_key_id = db
            .insert_user_ssh_key(&lnvps_db::UserSshKey {
                id: 0,
                name: "test".to_string(),
                user_id,
                created: Utc::now(),
                key_data: "ssh-rsa AAA==".into(),
            })
            .await?;

        let (sub_id, line_item_ids) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "test".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
                    is_active: false,
                    is_setup: false,
                    currency: "EUR".to_string(),
                    interval_amount: 1,
                    interval_type: IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::Vps,
                    name: "vm renewal".to_string(),
                    description: None,
                    amount: 1000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await?;

        if with_vm {
            db.insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id,
                image_id: 1,
                template_id: Some(1),
                custom_template_id: None,
                subscription_line_item_id: line_item_ids[0],
                ssh_key_id: Some(ssh_key_id),
                disk_id: 1,
                mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
                deleted: false,
                ..Default::default()
            })
            .await?;
        }

        let payment = SubscriptionPayment {
            id: vec![42u8; 32],
            subscription_id: sub_id,
            user_id,
            created: Utc::now(),
            expires: Utc::now() + chrono::Duration::hours(1),
            amount: AMOUNT,
            currency: "BTC".to_string(),
            payment_method: PaymentMethod::OnChain,
            payment_type: SubscriptionPaymentType::Renewal,
            external_data: ADDRESS.into(),
            external_id: None,
            is_paid: false,
            rate: quoted_rate,
            time_value: Some(TIME_VALUE),
            metadata: None,
            tax: TAX,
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
        };
        db.insert_subscription_payment(&payment).await?;

        let sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            provider.clone(),
            None,
            rates.clone(),
            lnvps_api_common::VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )?;
        let handler = OnChainPaymentHandler::new(provider.clone(), db.clone(), sub);

        Ok((db, provider, handler, payment, rates))
    }

    /// VM-backed setup at [`RATE`].
    async fn setup() -> Result<(
        Arc<MockDb>,
        Arc<MockOnChainProvider>,
        OnChainPaymentHandler,
        SubscriptionPayment,
    )> {
        let (db, provider, handler, payment, _rates) = setup_with(true, RATE, RATE).await?;
        Ok((db, provider, handler, payment))
    }

    async fn get_payment(db: &MockDb, id: &[u8]) -> SubscriptionPayment {
        db.subscription_payments
            .lock()
            .await
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .expect("payment")
    }

    /// What the pricing engine would generate for `gross` msats right now.
    async fn engine_price(
        handler: &OnChainPaymentHandler,
        sub_id: u64,
        gross: u64,
    ) -> Result<NewPaymentInfo> {
        let vm = handler.db.get_vm_by_subscription(sub_id).await?;
        match handler
            .sub_handler
            .pricing_engine()
            .get_cost_by_amount(
                vm.id,
                CurrencyAmount::millisats(gross),
                PaymentMethod::OnChain,
            )
            .await?
        {
            CostResult::New(p) => Ok(p),
            CostResult::Existing(_) => bail!("unexpected existing"),
        }
    }

    /// Price a net amount through the subscription (non-VM) pricing path, for
    /// asserting the watcher's re-generated pricing.
    async fn engine_price_sub(
        handler: &OnChainPaymentHandler,
        sub_id: u64,
        net: u64,
    ) -> Result<NewPaymentInfo> {
        match handler
            .sub_handler
            .pricing_engine()
            .get_subscription_cost_by_amount(
                sub_id,
                CurrencyAmount::millisats(net),
                PaymentMethod::OnChain,
            )
            .await?
        {
            CostResult::New(p) => Ok(p),
            CostResult::Existing(_) => bail!("unexpected existing"),
        }
    }

    /// The engine's time_value depends on Utc::now(); allow a small drift
    /// between the expectation call and the watcher's own call.
    fn assert_close(a: u64, b: u64) {
        assert!(
            a.abs_diff(b) <= 5,
            "expected {} ≈ {} (diff {})",
            a,
            b,
            a.abs_diff(b)
        );
    }

    #[test]
    fn test_deposit_key() {
        // standard outpoint notation; txid alone is not the key
        assert_eq!(deposit_key("tx1", 0), "tx1:0");
        assert_ne!(deposit_key("tx1", 0), deposit_key("tx1", 1));
    }

    /// A confirmed deposit settles the pending payment with pricing
    /// re-generated by the engine (quote discarded).
    #[tokio::test]
    async fn test_deposit_settles_with_engine_pricing() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let expect = engine_price(&handler, payment.subscription_id, EXPECTED).await?;

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.external_id, Some(deposit_key("tx1", 0)));
        assert_eq!(p.rate, expect.rate.rate);
        assert_close(p.time_value.unwrap(), expect.time_value);
        // components sum to exactly what arrived
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED);
        Ok(())
    }

    async fn hold_credit(db: &MockDb, payment: &SubscriptionPayment, msat: u64) {
        db.adjust_account_credit(payment.user_id, "BTC", msat as i64, "topup", None)
            .await
            .unwrap();
        let id = db
            .reserve_account_credit(&lnvps_db::AccountCreditDebit {
                user_id: payment.user_id,
                amount: msat,
                currency: "BTC".to_string(),
                payment_amount: msat,
                expires: payment.expires,
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        db.attach_account_credit_debit(id, &payment.id, payment.expires)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_credit_covered_deposit_prices_the_whole_bill() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        hold_credit(&db, &payment, 400_000).await;
        let expect = engine_price(&handler, payment.subscription_id, EXPECTED).await?;

        handler
            .handle_detected(ADDRESS, "tx1", 0, EXPECTED - 400_000)
            .await?;
        handler
            .handle_deposit(ADDRESS, "tx1", 0, EXPECTED - 400_000)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED);
        assert_close(p.time_value.unwrap(), expect.time_value);
        let debit = db
            .get_account_credit_debit_by_payment(&payment.id)
            .await?
            .unwrap();
        assert!(debit.settled);
        assert_eq!(
            db.get_account_credit(payment.user_id, "BTC").await?.balance,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_late_deposit_gets_only_the_credit_left() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        hold_credit(&db, &payment, 400_000).await;
        db.attach_account_credit_debit(
            db.get_account_credit_debit_by_payment(&payment.id)
                .await?
                .unwrap()
                .id,
            &payment.id,
            Utc::now() - chrono::Duration::seconds(1),
        )
        .await?;
        db.reserve_account_credit(&lnvps_db::AccountCreditDebit {
            user_id: payment.user_id,
            amount: 300_000,
            currency: "BTC".to_string(),
            payment_amount: 300_000,
            expires: Utc::now() + chrono::Duration::hours(1),
            ..Default::default()
        })
        .await?
        .unwrap();

        handler
            .handle_deposit(ADDRESS, "tx1", 0, EXPECTED - 400_000)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED - 300_000);
        assert_eq!(
            db.get_account_credit(payment.user_id, "BTC").await?.balance,
            300_000
        );
        Ok(())
    }

    /// Half the deposit buys half the time (engine pricing is linear).
    #[tokio::test]
    async fn test_partial_deposit_buys_less_time() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let expect_full = engine_price(&handler, payment.subscription_id, EXPECTED).await?;

        handler
            .handle_deposit(ADDRESS, "tx1", 0, EXPECTED / 2)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_close(p.time_value.unwrap(), expect_full.time_value / 2);
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED / 2);
        Ok(())
    }

    async fn make_fixedfloat(db: &MockDb, payment: &SubscriptionPayment) -> Result<()> {
        let mut p = payment.clone();
        p.payment_method = PaymentMethod::FixedFloat;
        p.external_data = SwapData {
            coin: "XMR".to_string(),
            order_id: "ABC".to_string(),
            order_token: "tok".to_string(),
            deposit_address: "4Axmr".to_string(),
            deposit_amount: "1.5".to_string(),
            receive_address: ADDRESS.to_string(),
        }
        .to_json()?
        .into();
        db.update_subscription_payment(&p).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_fixedfloat_swap_deposit_settles() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        make_fixedfloat(&db, &payment).await?;
        let expect = engine_price(&handler, payment.subscription_id, EXPECTED).await?;

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.payment_method, PaymentMethod::FixedFloat);
        assert_eq!(p.external_id.as_deref(), Some("tx1:0"));
        assert_close(p.time_value.unwrap(), expect.time_value);
        assert_eq!(db.subscription_payments.lock().await.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_fixedfloat_swap_short_deposit_buys_less_time() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        make_fixedfloat(&db, &payment).await?;
        let expect_full = engine_price(&handler, payment.subscription_id, EXPECTED).await?;

        handler
            .handle_deposit(ADDRESS, "tx1", 0, EXPECTED / 2)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_close(p.time_value.unwrap(), expect_full.time_value / 2);
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED / 2);
        Ok(())
    }

    #[tokio::test]
    async fn test_fixedfloat_swap_detected_locks_pricing() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        make_fixedfloat(&db, &payment).await?;

        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(!p.is_paid);
        assert_eq!(p.external_id.as_deref(), Some("tx1:0"));
        Ok(())
    }

    #[tokio::test]
    async fn test_fixedfloat_swap_second_deposit_to_settled_address_ignored() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        make_fixedfloat(&db, &payment).await?;

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        handler.handle_deposit(ADDRESS, "tx2", 0, EXPECTED).await?;

        assert_eq!(db.subscription_payments.lock().await.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_receive_address() -> Result<()> {
        let (_db, _provider, _handler, mut p) = setup().await?;
        assert_eq!(receive_address(&p).as_deref(), Some(ADDRESS));
        p.payment_method = PaymentMethod::Lightning;
        assert_eq!(receive_address(&p), None);
        p.payment_method = PaymentMethod::FixedFloat;
        assert_eq!(receive_address(&p), None);
        Ok(())
    }

    /// A replayed deposit must not settle or create anything.
    #[tokio::test]
    async fn test_duplicate_deposit_skipped() -> Result<()> {
        let (db, _provider, handler, _payment) = setup().await?;
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        assert_eq!(db.subscription_payments.lock().await.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_unknown_address_ignored() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        handler
            .handle_detected("bcrt1qunknown", "tx1", 0, EXPECTED)
            .await?;
        handler
            .handle_deposit("bcrt1qunknown", "tx1", 0, EXPECTED)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(!p.is_paid);
        assert_eq!(db.subscription_payments.lock().await.len(), 1);
        assert!(db.account_credit_events.lock().await.is_empty());
        assert!(next_jobs(&handler).await.is_empty());
        Ok(())
    }

    async fn next_jobs(handler: &OnChainPaymentHandler) -> Vec<WorkJob> {
        let mut jobs = Vec::new();
        while let Ok(Ok(batch)) = tokio::time::timeout(
            Duration::from_millis(50),
            handler.sub_handler.work_commander().recv(),
        )
        .await
        {
            jobs.extend(batch.into_iter().map(|m| m.job));
        }
        jobs
    }

    async fn purge_order(db: &MockDb, payment: &SubscriptionPayment) -> Result<u64> {
        let vm = db.get_vm_by_subscription(payment.subscription_id).await?;
        db.hard_delete_vm(vm.id).await?;
        assert!(db.subscription_payments.lock().await.is_empty());
        Ok(vm.id)
    }

    fn user_notice(job: &WorkJob) -> Option<(u64, String)> {
        match job {
            WorkJob::SendNotification {
                user_id, message, ..
            } => Some((*user_id, message.clone())),
            _ => None,
        }
    }

    fn admin_notice(job: &WorkJob) -> Option<String> {
        match job {
            WorkJob::SendAdminNotification { title, message } => {
                Some(format!("{}\n{}", title.as_deref().unwrap_or(""), message))
            }
            _ => None,
        }
    }

    #[tokio::test]
    async fn test_late_deposit_to_purged_order_credits_owner_once() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let vm_id = purge_order(&db, &payment).await?;

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        assert_eq!(
            db.get_account_credit(payment.user_id, "BTC").await?.balance,
            EXPECTED
        );
        let events = db.account_credit_events.lock().await.clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "topup");
        let note = events[0].note.clone().unwrap();
        assert!(note.contains("tx1:0"), "{note}");
        assert!(
            note.contains("late on-chain payment after the order was removed"),
            "{note}"
        );
        let owner = db.get_onchain_address_owner(ADDRESS).await?.unwrap();
        assert_eq!(owner.status, lnvps_db::OnchainAddressOwnerStatus::Credited);
        assert_eq!(owner.credited_outpoint.as_deref(), Some("tx1:0"));

        let jobs = next_jobs(&handler).await;
        assert_eq!(jobs.len(), 2, "{jobs:?}");
        let (user_id, message) = user_notice(&jobs[0]).expect("owner notice first");
        assert_eq!(user_id, payment.user_id);
        assert!(message.contains("1100 sats"), "{message}");
        assert!(message.contains("tx1"), "{message}");
        assert!(message.contains("account credit"), "{message}");
        assert!(message.contains("balance is now 1100 sats"), "{message}");
        assert!(
            message.contains("order a VM from the dashboard"),
            "{message}"
        );
        assert!(!message.contains('\u{2014}') && !message.contains('\u{2013}'));
        let admin = admin_notice(&jobs[1]).expect("admin notice");
        assert!(admin.contains("tx1:0"), "{admin}");
        assert!(admin.contains(ADDRESS), "{admin}");
        assert!(admin.contains(&format!("VM{vm_id}")), "{admin}");

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        assert_eq!(
            db.get_account_credit(payment.user_id, "BTC").await?.balance,
            EXPECTED,
            "a replay credits nothing more"
        );
        assert!(next_jobs(&handler).await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_late_deposit_detected_tells_owner_once_and_credits_nothing() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        purge_order(&db, &payment).await?;

        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;
        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;
        handler.handle_detected(ADDRESS, "tx2", 0, EXPECTED).await?;

        assert_eq!(
            db.get_account_credit(payment.user_id, "BTC").await?.balance,
            0
        );
        assert!(db.account_credit_events.lock().await.is_empty());
        let jobs = next_jobs(&handler).await;
        assert_eq!(jobs.len(), 1, "{jobs:?}");
        let (user_id, message) = user_notice(&jobs[0]).unwrap();
        assert_eq!(user_id, payment.user_id);
        assert!(message.contains("1100 sats"), "{message}");
        assert!(message.contains("tx1"), "{message}");
        assert!(message.contains("once the payment confirms"), "{message}");

        handler.handle_deposit(ADDRESS, "tx2", 0, EXPECTED).await?;
        let jobs = next_jobs(&handler).await;
        assert_eq!(jobs.len(), 2, "{jobs:?}");
        assert!(user_notice(&jobs[0]).unwrap().1.contains("balance is now"));

        handler.handle_detected(ADDRESS, "tx2", 0, EXPECTED).await?;
        assert!(next_jobs(&handler).await.is_empty());

        handler.handle_detected(ADDRESS, "tx3", 0, EXPECTED).await?;
        let jobs = next_jobs(&handler).await;
        assert_eq!(jobs.len(), 1, "a new deposit after a credit is announced");
        Ok(())
    }

    #[tokio::test]
    async fn test_late_deposit_states_an_under_or_over_payment() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        purge_order(&db, &payment).await?;

        handler.handle_deposit(ADDRESS, "tx1", 0, 600_000).await?;
        let jobs = next_jobs(&handler).await;
        let message = user_notice(&jobs[0]).unwrap().1;
        assert!(message.contains("600 sats"), "{message}");
        assert!(message.contains("less than the 1100 sats"), "{message}");

        handler.handle_deposit(ADDRESS, "tx2", 0, 2_000_000).await?;
        let jobs = next_jobs(&handler).await;
        let message = user_notice(&jobs[0]).unwrap().1;
        assert!(message.contains("more than the 1100 sats"), "{message}");
        assert!(message.contains("balance is now 2600 sats"), "{message}");

        handler.handle_deposit(ADDRESS, "tx3", 0, EXPECTED).await?;
        let jobs = next_jobs(&handler).await;
        let message = user_notice(&jobs[0]).unwrap().1;
        assert!(!message.contains("than the"), "{message}");
        assert_eq!(
            db.get_account_credit(payment.user_id, "BTC").await?.balance,
            600_000 + 2_000_000 + EXPECTED
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_late_deposit_owner_without_contact_goes_to_admin() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        purge_order(&db, &payment).await?;
        db.users
            .lock()
            .await
            .get_mut(&payment.user_id)
            .unwrap()
            .account_type = lnvps_db::AccountType::OAuth;

        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;
        let jobs = next_jobs(&handler).await;
        assert_eq!(jobs.len(), 1, "{jobs:?}");
        let admin = admin_notice(&jobs[0]).expect("admin told instead of the owner");
        assert!(admin.contains("tx1:0"), "{admin}");
        assert!(admin.contains("no email"), "{admin}");

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        let jobs = next_jobs(&handler).await;
        assert_eq!(jobs.len(), 1, "{jobs:?}");
        let admin = admin_notice(&jobs[0]).expect("admin told instead of the owner");
        assert!(admin.contains("no email"), "{admin}");
        assert_eq!(
            db.get_account_credit(payment.user_id, "BTC").await?.balance,
            EXPECTED
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_deposit_to_live_order_does_not_use_the_owner_table() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        assert!(get_payment(&db, &payment.id).await.is_paid);
        assert!(db.account_credit_topups.lock().await.is_empty());
        assert!(db.onchain_address_owners.lock().await.is_empty());
        Ok(())
    }

    /// A deposit to an already-settled address inserts a new renewal payment
    /// priced from the received amount.
    #[tokio::test]
    async fn test_address_reuse_inserts_renewal() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        let expect = engine_price(&handler, payment.subscription_id, EXPECTED / 2).await?;
        handler
            .handle_deposit(ADDRESS, "tx2", 0, EXPECTED / 2)
            .await?;

        let payments = db.subscription_payments.lock().await.clone();
        assert_eq!(payments.len(), 2);
        let renewal = payments
            .iter()
            .find(|p| p.external_id == Some(deposit_key("tx2", 0)))
            .expect("renewal payment");
        assert!(renewal.is_paid);
        assert_ne!(renewal.id, payment.id);
        assert_eq!(renewal.payment_type, SubscriptionPaymentType::Renewal);
        assert_eq!(renewal.payment_method, PaymentMethod::OnChain);
        assert_eq!(renewal.subscription_id, payment.subscription_id);
        assert_eq!(renewal.external_data.as_str(), ADDRESS);
        assert_close(renewal.time_value.unwrap(), expect.time_value);
        assert_eq!(
            renewal.amount + renewal.tax + renewal.processing_fee,
            EXPECTED / 2
        );
        Ok(())
    }

    /// Pricing is generated when the tx is first seen (`Detected`): later
    /// rate moves before confirmation do not change the credited time.
    #[tokio::test]
    async fn test_detected_locks_pricing() -> Result<()> {
        let (db, _provider, handler, payment, rates) = setup_with(true, RATE, RATE).await?;
        let expect = engine_price(&handler, payment.subscription_id, EXPECTED).await?;

        // Tx first seen: payment re-priced in place and tagged
        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;
        let p = get_payment(&db, &payment.id).await;
        assert!(!p.is_paid);
        assert_eq!(p.external_id, Some(deposit_key("tx1", 0)));
        assert_eq!(p.rate, expect.rate.rate);
        assert_close(p.time_value.unwrap(), expect.time_value);
        let locked_time = p.time_value.unwrap();

        // Rate halves before the tx confirms -> the locked pricing stays
        rates.set_rate(Ticker::btc_rate("EUR")?, RATE / 2.0).await;
        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?; // replay, no-op
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.rate, expect.rate.rate);
        assert_eq!(p.time_value, Some(locked_time));
        Ok(())
    }

    /// One transaction paying two watched addresses settles both payments:
    /// deposits are keyed by (txid, address), not txid alone.
    #[tokio::test]
    async fn test_same_txid_two_addresses() -> Result<()> {
        const ADDRESS2: &str = "bcrt1qtestaddr1";
        let (db, _provider, handler, payment) = setup().await?;
        // Second pending payment for another address
        let mut payment2 = payment.clone();
        payment2.id = vec![43u8; 32];
        payment2.external_data = ADDRESS2.into();
        db.insert_subscription_payment(&payment2).await?;

        // Both outputs of the same tx
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        handler.handle_deposit(ADDRESS2, "tx1", 1, EXPECTED).await?;

        let p1 = get_payment(&db, &payment.id).await;
        let p2 = get_payment(&db, &payment2.id).await;
        assert!(p1.is_paid);
        assert!(p2.is_paid);
        assert_eq!(p1.external_id, Some(deposit_key("tx1", 0)));
        assert_eq!(p2.external_id, Some(deposit_key("tx1", 1)));
        assert_ne!(p1.external_id, p2.external_id);
        Ok(())
    }

    /// Subscriptions without a VM fall back to scaling the original quote by
    /// value at the current rate.
    #[tokio::test]
    async fn test_no_vm_prices_from_line_items() -> Result<()> {
        // No VM: the quote is discarded and pricing is re-generated from the
        // subscription's line-item amounts + billing interval, not from a
        // quote-scaling fallback.
        let (db, _provider, handler, payment, _rates) = setup_with(false, RATE, RATE).await?;
        // tax_rate is None -> net == gross.
        let expect = engine_price_sub(&handler, payment.subscription_id, EXPECTED).await?;

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.rate, expect.rate.rate);
        assert_close(p.time_value.unwrap(), expect.time_value);
        // Components always sum to exactly what arrived.
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED);
        Ok(())
    }

    /// listen() drains scripted updates: Detected prices, Confirmed settles.
    #[tokio::test]
    async fn test_listen_processes_updates() -> Result<()> {
        let (db, provider, mut handler, payment) = setup().await?;
        provider.updates.lock().await.extend([
            ChainPaymentUpdate::Detected {
                address: ADDRESS.to_string(),
                txid: "tx1".to_string(),
                vout: 0,
                amount_msat: EXPECTED,
                confirmations: 0,
                label: None,
            },
            ChainPaymentUpdate::Confirmed {
                address: ADDRESS.to_string(),
                txid: "tx1".to_string(),
                vout: 0,
                amount_msat: EXPECTED,
                confirmations: 1,
                label: None,
            },
        ]);
        handler.listen().await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.external_id, Some(deposit_key("tx1", 0)));
        Ok(())
    }

    /// A deposit for a deleted VM is ignored database-wise; the admins are
    /// notified (once per deposit within a process) — the sender is expected
    /// to contact support so it can be resolved out of band.
    #[tokio::test]
    async fn test_deleted_vm_deposit_notifies_admin() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        // Delete the VM
        for vm in db.vms.lock().await.values_mut() {
            vm.deleted = true;
        }

        // Detected: silently ignored (no pricing/tagging), no notification
        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;
        let p = get_payment(&db, &payment.id).await;
        assert_eq!(p.external_id, None);

        // Confirmed: the payment is untouched, the owner is credited and told,
        // and the admins are alerted
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        let p = get_payment(&db, &payment.id).await;
        assert!(!p.is_paid, "payment must be untouched");
        assert_eq!(
            db.get_account_credit(payment.user_id, "EUR").await?.balance,
            110
        );
        assert_eq!(p.external_id, None);
        assert_eq!(p.metadata, None);
        assert_eq!(p.time_value, payment.time_value);
        assert_eq!(p.rate, payment.rate);

        let user_job = handler.sub_handler.work_commander().recv().await?;
        let admin_job = handler.sub_handler.work_commander().recv().await?;
        assert_eq!(user_job.len(), 1);
        assert_eq!(admin_job.len(), 1);
        match &user_job[0].job {
            WorkJob::SendNotification {
                user_id, message, ..
            } => {
                assert_eq!(*user_id, payment.user_id);
                assert!(message.contains("credited"));
            }
            other => panic!("expected SendNotification, got {:?}", other),
        }
        match &admin_job[0].job {
            WorkJob::SendAdminNotification { title, message } => {
                assert!(title.as_deref().unwrap_or("").contains("deleted VM"));
                assert!(message.contains("tx1:0"));
                assert!(message.contains(ADDRESS));
            }
            other => panic!("expected SendAdminNotification, got {:?}", other),
        }

        // Replayed Confirmed: no second notification
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        let no_job = tokio::time::timeout(
            Duration::from_millis(50),
            handler.sub_handler.work_commander().recv(),
        )
        .await;
        assert!(no_job.is_err(), "replay must not re-notify");
        assert_eq!(
            db.get_account_credit(payment.user_id, "EUR").await?.balance,
            110,
            "replay must not credit twice"
        );

        // A second distinct deposit to the same address notifies again
        handler.handle_deposit(ADDRESS, "tx2", 0, EXPECTED).await?;
        let jobs = handler.sub_handler.work_commander().recv().await?;
        assert_eq!(jobs.len(), 1);
        let jobs = handler.sub_handler.work_commander().recv().await?;
        assert_eq!(jobs.len(), 1);
        assert_eq!(
            db.get_account_credit(payment.user_id, "EUR").await?.balance,
            220
        );
        Ok(())
    }

    /// A stream error bubbles up so the outer loop reconnects.
    #[tokio::test]
    async fn test_listen_stream_error_bails() -> Result<()> {
        let (_db, provider, mut handler, _payment) = setup().await?;
        provider
            .updates
            .lock()
            .await
            .push(ChainPaymentUpdate::Error("rpc down".to_string()));
        assert!(handler.listen().await.is_err());
        Ok(())
    }

    /// An over-payment buys proportionally more time (engine pricing is linear).
    #[tokio::test]
    async fn test_overpayment_buys_more_time() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let expect_full = engine_price(&handler, payment.subscription_id, EXPECTED).await?;

        handler
            .handle_deposit(ADDRESS, "tx1", 0, EXPECTED * 2)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_close(p.time_value.unwrap(), expect_full.time_value * 2);
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED * 2);
        Ok(())
    }

    /// RBF before confirmation: a fee-bumped replacement is a *new* txid to the
    /// same address. Because deposits are correlated by address, the pending
    /// payment is re-pointed to the replacement's outpoint and re-priced from
    /// the replacement's amount; the confirmation of the replacement then
    /// settles it. Exactly one payment exists throughout.
    #[tokio::test]
    async fn test_rbf_replacement_repoints_and_reprices() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;

        // Original tx seen (0-conf).
        handler.handle_detected(ADDRESS, "txA", 0, EXPECTED).await?;
        let p = get_payment(&db, &payment.id).await;
        assert_eq!(p.external_id, Some(deposit_key("txA", 0)));
        assert!(!p.is_paid);

        // Fee-bumped replacement (new txid) to the SAME address, different
        // output value -> re-point + re-price, still unpaid.
        let expect = engine_price(&handler, payment.subscription_id, EXPECTED * 2).await?;
        handler
            .handle_detected(ADDRESS, "txB", 0, EXPECTED * 2)
            .await?;
        let p = get_payment(&db, &payment.id).await;
        assert!(!p.is_paid);
        assert_eq!(
            p.external_id,
            Some(deposit_key("txB", 0)),
            "stale outpoint abandoned for the replacement"
        );
        assert_close(p.time_value.unwrap(), expect.time_value);

        // Only the replacement confirms (A and B conflict on the same inputs).
        handler
            .handle_deposit(ADDRESS, "txB", 0, EXPECTED * 2)
            .await?;
        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.external_id, Some(deposit_key("txB", 0)));
        assert_close(p.time_value.unwrap(), expect.time_value);
        assert_eq!(
            db.subscription_payments.lock().await.len(),
            1,
            "RBF must not create extra payments"
        );
        Ok(())
    }

    /// Reorg/RBF where the watcher never saw the replacement's `Detected` (it
    /// was down): a `Confirmed` for a txid different from the one recorded at
    /// detection still settles the pending payment (address-keyed), abandoning
    /// the stale outpoint. No renewal is spawned.
    #[tokio::test]
    async fn test_confirm_different_txid_than_detected_settles() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;

        // Detected on txA, then a different tx (txB) is what actually confirms.
        handler.handle_detected(ADDRESS, "txA", 0, EXPECTED).await?;
        handler.handle_deposit(ADDRESS, "txB", 0, EXPECTED).await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(
            p.external_id,
            Some(deposit_key("txB", 0)),
            "settled outpoint is the tx that actually confirmed"
        );
        assert_eq!(
            db.subscription_payments.lock().await.len(),
            1,
            "must settle in place, not spawn a renewal"
        );
        Ok(())
    }

    /// Defensive re-price: if a deposit is priced at `Detected` and the same
    /// outpoint later `Confirms` with a *different* gross amount, pricing is
    /// regenerated from the confirmed amount (the `Detected` quote is not
    /// trusted blindly).
    #[tokio::test]
    async fn test_confirm_amount_mismatch_reprices() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;

        handler.handle_detected(ADDRESS, "tx1", 0, EXPECTED).await?;
        let expect_half = engine_price(&handler, payment.subscription_id, EXPECTED / 2).await?;

        // Same outpoint confirms with half the amount -> re-price to the
        // amount that actually arrived.
        handler
            .handle_deposit(ADDRESS, "tx1", 0, EXPECTED / 2)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_close(p.time_value.unwrap(), expect_half.time_value);
        assert_eq!(p.amount + p.tax + p.processing_fee, EXPECTED / 2);
        Ok(())
    }

    /// A `Detected` deposit to an already-settled address is ignored: address
    /// reuse only creates a renewal at `Confirmed`, never at first sight.
    #[tokio::test]
    async fn test_detected_to_settled_address_ignored() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        assert_eq!(db.subscription_payments.lock().await.len(), 1);

        // A new deposit to the same (settled) address is first seen -> no-op.
        handler.handle_detected(ADDRESS, "tx2", 0, EXPECTED).await?;
        assert_eq!(
            db.subscription_payments.lock().await.len(),
            1,
            "Detected must not create a renewal for a settled address"
        );
        // The original settled payment is untouched.
        let p = get_payment(&db, &payment.id).await;
        assert!(p.is_paid);
        assert_eq!(p.external_id, Some(deposit_key("tx1", 0)));
        Ok(())
    }

    /// Replaying the same `Confirmed` after settlement must not extend the
    /// subscription again or create a duplicate payment (outpoint de-dupe).
    #[tokio::test]
    async fn test_replayed_confirm_is_idempotent() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        let first = get_payment(&db, &payment.id).await;

        handler.handle_deposit(ADDRESS, "tx1", 0, EXPECTED).await?;
        let again = get_payment(&db, &payment.id).await;

        assert_eq!(db.subscription_payments.lock().await.len(), 1);
        assert_eq!(first.time_value, again.time_value);
        assert_eq!(first.external_id, again.external_id);
        Ok(())
    }

    async fn load_fixture_lists(db: &MockDb) -> Result<()> {
        use lnvps_api_common::sanctions::{encode_entries, fixtures};
        for list in [fixtures::ofac()?, fixtures::eu()?] {
            db.insert_sanctions_list(&lnvps_db::SanctionsList {
                source: list.source.clone(),
                version: "fixture".into(),
                sha256: "00".into(),
                entry_count: list.entries.len() as u32,
                entries: encode_entries(&list.entries)?,
                fetched: Utc::now(),
                checked: Utc::now(),
                ..Default::default()
            })
            .await?;
        }
        Ok(())
    }

    async fn screened(
        db: &Arc<MockDb>,
        handler: OnChainPaymentHandler,
        sources: &[(&str, &[&str])],
    ) -> Result<OnChainPaymentHandler> {
        load_fixture_lists(db).await?;
        let explorer = crate::mocks::MockChainExplorer::default();
        for (txid, addrs) in sources {
            explorer.input_addresses.lock().await.insert(
                txid.to_string(),
                addrs.iter().map(|a| a.to_string()).collect(),
            );
        }
        let screener = Screener::new(db.clone(), Arc::new(ListSanctionsProvider::new(db.clone())));
        Ok(handler.with_screening(Some(DepositScreening {
            screener,
            explorer: Some(Arc::new(explorer)),
        })))
    }

    async fn clear_payment_matches(db: &MockDb, payment_ref: &str) -> Result<()> {
        let (rows, _) = db
            .list_sanctions_matches(
                &lnvps_db::SanctionsMatchFilter {
                    payment_ref: Some(payment_ref.into()),
                    ..Default::default()
                },
                100,
                0,
            )
            .await?;
        assert!(!rows.is_empty());
        for m in rows {
            db.resolve_sanctions_match(
                m.id,
                lnvps_db::SanctionsMatchStatus::Cleared,
                1,
                "fixture: false positive",
            )
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_listed_source_address_is_held_not_credited_or_refunded() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let handler = screened(
            &db,
            handler,
            &[(
                "txbad",
                &[lnvps_api_common::sanctions::fixtures::OFAC_LISTED_ADDRESS],
            )],
        )
        .await?;

        handler
            .handle_deposit(ADDRESS, "txbad", 0, EXPECTED)
            .await?;
        handler
            .handle_deposit(ADDRESS, "txbad", 0, EXPECTED)
            .await?;

        let p = get_payment(&db, &payment.id).await;
        assert!(!p.is_paid);
        assert!(db.account_credit_topups.lock().await.is_empty());
        let key = deposit_key("txbad", 0);
        let row = db.get_payment_screening(&key).await?.unwrap();
        assert!(row.is_held());
        assert_eq!(row.payment_id.as_deref(), Some(payment.id.as_slice()));
        assert_eq!(row.amount_msat, Some(EXPECTED));
        let (matches, _) = db
            .list_sanctions_matches(
                &lnvps_db::SanctionsMatchFilter {
                    payment_ref: Some(key),
                    ..Default::default()
                },
                10,
                0,
            )
            .await?;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].status, lnvps_db::SanctionsMatchStatus::Held);
        assert_eq!(matches[0].list_source, "ofac_sdn");
        assert_eq!(matches[0].list_version, "fixture");
        Ok(())
    }

    #[tokio::test]
    async fn an_unlisted_source_address_is_credited() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let handler = screened(
            &db,
            handler,
            &[(
                "txok",
                &[lnvps_api_common::sanctions::fixtures::UNLISTED_ADDRESS],
            )],
        )
        .await?;

        handler.handle_deposit(ADDRESS, "txok", 0, EXPECTED).await?;

        assert!(get_payment(&db, &payment.id).await.is_paid);
        let row = db
            .get_payment_screening(&deposit_key("txok", 0))
            .await?
            .unwrap();
        assert_eq!(row.mode, lnvps_db::ScreeningMode::Screened);
        assert!(!row.held);
        assert!(db.sanctions_matches.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_deposit_whose_sources_are_unknown_is_held_until_screened() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let handler = screened(&db, handler, &[]).await?;

        handler
            .handle_deposit(ADDRESS, "txunk", 0, EXPECTED)
            .await?;
        assert!(!get_payment(&db, &payment.id).await.is_paid);
        assert_eq!(handler.rescreen_unscreened_deposits().await?, 0);

        if let Some(s) = &handler.screening {
            let explorer = crate::mocks::MockChainExplorer::default();
            explorer.input_addresses.lock().await.insert(
                "txunk".into(),
                vec![lnvps_api_common::sanctions::fixtures::UNLISTED_ADDRESS.into()],
            );
            let handler =
                OnChainPaymentHandler::for_settlement(db.clone(), handler.sub_handler.clone())
                    .with_screening(Some(DepositScreening {
                        screener: s.screener.clone(),
                        explorer: Some(Arc::new(explorer)),
                    }));
            assert_eq!(handler.rescreen_unscreened_deposits().await?, 1);
        }
        assert!(get_payment(&db, &payment.id).await.is_paid);
        Ok(())
    }

    #[tokio::test]
    async fn clearing_a_hold_releases_the_payment_exactly_once() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let handler = screened(
            &db,
            handler,
            &[(
                "txbad",
                &[lnvps_api_common::sanctions::fixtures::OFAC_LISTED_ADDRESS],
            )],
        )
        .await?;
        let key = deposit_key("txbad", 0);
        handler
            .handle_deposit(ADDRESS, "txbad", 0, EXPECTED)
            .await?;
        assert!(handler.release_held_deposit(&key).await.is_err());
        assert!(!get_payment(&db, &payment.id).await.is_paid);

        clear_payment_matches(&db, &key).await?;
        let sub_before = db.get_subscription(payment.subscription_id).await?;
        assert!(handler.release_held_deposit(&key).await?);
        let paid = get_payment(&db, &payment.id).await;
        assert!(paid.is_paid);
        assert_eq!(paid.external_id, Some(key.clone()));
        let sub_after = db.get_subscription(payment.subscription_id).await?;
        assert_ne!(sub_before.expires, sub_after.expires);

        assert!(!handler.release_held_deposit(&key).await?);
        handler
            .handle_deposit(ADDRESS, "txbad", 0, EXPECTED)
            .await?;
        assert_eq!(
            db.get_subscription(payment.subscription_id).await?.expires,
            sub_after.expires
        );
        assert_eq!(db.subscription_payments.lock().await.len(), 1);
        assert!(db.account_credit_topups.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_held_topup_deposit_is_credited_once_after_clearing() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let handler = screened(
            &db,
            handler,
            &[(
                "txtop",
                &[lnvps_api_common::sanctions::fixtures::EU_LISTED_ADDRESS],
            )],
        )
        .await?;
        add_topup(
            &db,
            payment.user_id,
            PaymentMethod::OnChain,
            TOPUP_ADDRESS.to_string(),
        )
        .await?;
        let key = deposit_key("txtop", 0);

        handler
            .handle_deposit(TOPUP_ADDRESS, "txtop", 0, 50_000_000)
            .await?;
        assert!(
            db.account_credit_topups
                .lock()
                .await
                .iter()
                .all(|t| !t.is_paid)
        );

        clear_payment_matches(&db, &key).await?;
        assert!(handler.release_held_deposit(&key).await?);
        assert!(!handler.release_held_deposit(&key).await?);
        handler
            .handle_deposit(TOPUP_ADDRESS, "txtop", 0, 50_000_000)
            .await?;
        let topups = db.account_credit_topups.lock().await;
        assert_eq!(topups.iter().filter(|t| t.is_paid).count(), 1);
        Ok(())
    }

    async fn fixed_price_payment(
        db: &MockDb,
        payment: &SubscriptionPayment,
        payment_type: SubscriptionPaymentType,
    ) -> Result<()> {
        let mut rows = db.subscription_payments.lock().await;
        let p = rows.iter_mut().find(|p| p.id == payment.id).unwrap();
        p.payment_type = payment_type;
        p.time_value = Some(0);
        p.metadata = Some(serde_json::json!({ "new_cpu": 8 }));
        Ok(())
    }

    #[tokio::test]
    async fn an_underpaid_fixed_price_order_is_credited_not_completed() -> Result<()> {
        for payment_type in [
            SubscriptionPaymentType::Upgrade,
            SubscriptionPaymentType::AddonChange,
        ] {
            let (db, _provider, handler, payment) = setup().await?;
            fixed_price_payment(&db, &payment, payment_type).await?;
            handler
                .handle_detected(ADDRESS, "tx1", 0, EXPECTED / 2)
                .await?;
            handler
                .handle_deposit(ADDRESS, "tx1", 0, EXPECTED / 2)
                .await?;
            handler
                .handle_deposit(ADDRESS, "tx1", 0, EXPECTED / 2)
                .await?;
            let p = get_payment(&db, &payment.id).await;
            assert!(!p.is_paid, "{payment_type:?}");
            assert_eq!(p.time_value, Some(0));
            let topups = db.account_credit_topups.lock().await;
            assert_eq!(topups.len(), 1);
            assert_eq!(topups[0].amount, EXPECTED / 2);
            assert!(topups[0].is_paid);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_paid_fixed_price_order_adds_no_time_and_credits_the_rest() -> Result<()> {
        for extra in [0, 300_000] {
            let (db, _provider, handler, payment) = setup().await?;
            fixed_price_payment(&db, &payment, SubscriptionPaymentType::Upgrade).await?;
            handler
                .handle_detected(ADDRESS, "tx1", 0, EXPECTED + extra)
                .await?;
            for _ in 0..2 {
                handler
                    .handle_deposit(ADDRESS, "tx1", 0, EXPECTED + extra)
                    .await?;
            }
            let p = get_payment(&db, &payment.id).await;
            assert!(p.is_paid);
            assert_eq!(p.time_value, Some(0));
            assert_eq!((p.amount, p.tax), (AMOUNT, TAX));
            let topups = db.account_credit_topups.lock().await;
            let credited: u64 = topups.iter().map(|t| t.amount).sum();
            assert_eq!(credited, extra);
            assert!(topups.iter().all(|t| t.is_paid));
        }
        Ok(())
    }

    const TOPUP_ADDRESS: &str = "bcrt1qtopup0";

    async fn add_topup(
        db: &MockDb,
        user_id: u64,
        method: PaymentMethod,
        data: String,
    ) -> Result<u64> {
        db.insert_account_credit_topup(&AccountCreditTopup {
            user_id,
            amount: 50_000,
            currency: "BTC".to_string(),
            payment_method: method,
            invoice_hash: vec![5u8; 32],
            external_data: data,
            ..Default::default()
        })
        .await
        .map_err(Into::into)
    }

    #[tokio::test]
    async fn test_onchain_topup_credits_balance_once() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        add_topup(
            &db,
            payment.user_id,
            PaymentMethod::OnChain,
            TOPUP_ADDRESS.into(),
        )
        .await?;

        handler
            .handle_detected(TOPUP_ADDRESS, "tx9", 0, 70_000)
            .await?;
        assert_eq!(
            db.get_account_credit(payment.user_id, "EUR").await?.balance,
            0
        );
        handler
            .handle_deposit(TOPUP_ADDRESS, "tx9", 0, 70_000)
            .await?;
        handler
            .handle_deposit(TOPUP_ADDRESS, "tx9", 0, 70_000)
            .await?;

        assert_eq!(
            db.get_account_credit(payment.user_id, "EUR").await?.balance,
            7
        );
        assert!(!get_payment(&db, &payment.id).await.is_paid);

        // Exactly one notification to the user, despite the replayed deposit
        let jobs = handler.sub_handler.work_commander().recv().await?;
        assert_eq!(jobs.len(), 1);
        match &jobs[0].job {
            WorkJob::SendNotification {
                user_id, message, ..
            } => {
                assert_eq!(*user_id, payment.user_id);
                assert!(message.contains("EUR 0.07"));
            }
            other => panic!("expected SendNotification, got {:?}", other),
        }
        let no_job = tokio::time::timeout(
            Duration::from_millis(50),
            handler.sub_handler.work_commander().recv(),
        )
        .await;
        assert!(no_job.is_err(), "replay must not re-notify the user");
        Ok(())
    }

    #[tokio::test]
    async fn test_onchain_topup_address_reuse_credits_again() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        add_topup(
            &db,
            payment.user_id,
            PaymentMethod::OnChain,
            TOPUP_ADDRESS.into(),
        )
        .await?;

        handler
            .handle_deposit(TOPUP_ADDRESS, "tx1", 0, 40_000)
            .await?;
        handler
            .handle_deposit(TOPUP_ADDRESS, "tx2", 1, 60_000)
            .await?;

        assert_eq!(
            db.get_account_credit(payment.user_id, "EUR").await?.balance,
            10
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_fixedfloat_topup_credits_balance() -> Result<()> {
        let (db, _provider, handler, payment) = setup().await?;
        let swap = SwapData {
            coin: "XMR".to_string(),
            order_id: "ABC".to_string(),
            order_token: "tok".to_string(),
            deposit_address: "4Axmr".to_string(),
            deposit_amount: "1.5".to_string(),
            receive_address: TOPUP_ADDRESS.to_string(),
        };
        add_topup(
            &db,
            payment.user_id,
            PaymentMethod::FixedFloat,
            swap.to_json()?,
        )
        .await?;

        handler
            .handle_deposit(TOPUP_ADDRESS, "tx3", 0, 48_000)
            .await?;
        handler
            .handle_deposit(TOPUP_ADDRESS, "tx4", 0, 9_000)
            .await?;

        assert_eq!(
            db.get_account_credit(payment.user_id, "EUR").await?.balance,
            5
        );
        Ok(())
    }
}
