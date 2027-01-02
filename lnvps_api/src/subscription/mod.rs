//! Generic subscription line-item lifecycle management.
//!
//! Every product type (VM, IP range, ASN sponsoring, DNS hosting, …) implements
//! [`SubscriptionLineItemHandler`].  Both the payment pipeline and the lifecycle
//! worker call into this single trait, so adding a new product means implementing
//! the trait once in one place.
//!
//! # Usage
//!
//! Build a handler for a specific line item with [`line_item_handler`].
//! The payment pipeline calls [`SubscriptionLineItemHandler::on_payment`].
//! The lifecycle worker calls [`SubscriptionLineItemHandler::on_expiring_soon`],
//! [`SubscriptionLineItemHandler::on_expired`], and
//! [`SubscriptionLineItemHandler::on_grace_period_exceeded`].

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use chrono::{Datelike, Utc};
use lnvps_api_common::{
    CostResult, ExchangeRateService, NewPaymentInfo, PricingEngine, UpgradeConfig, VatClient,
    WorkCommander, round_msat_to_sat,
};
use lnvps_api_common::{
    GatewayCryptoRequest, GatewayInvoice, GatewayInvoiceRequest, OffSessionRenewals, PaymentGateway,
};
use lnvps_db::{
    LNVpsDb, LineItemType, OptionalRow, PaymentMethod, RenewalSource, SettleOptions, Settlement,
    Subscription, SubscriptionLineItem, SubscriptionPayment, SubscriptionPaymentType, User,
    UserPaymentMethod, VmAddonKind,
};
use log::{debug, info, warn};
use payments_rs::currency::{Currency, CurrencyAmount};
use payments_rs::fiat::FiatPaymentService;
use payments_rs::lightning::LightningNode;
use payments_rs::onchain::{NewAddressRequest, OnChainProvider};
use std::ops::Add;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::swap::{SwapOrder, SwapOrderRequest, SwapProvider};
pub use crypto::{CoinOrder, OnChainAddress};
use crypto::{CryptoContext, ONCHAIN_EXPIRE_SECS, SWAP_EXPIRE_SECS};
pub(crate) use gateway_card::CARD_EXPIRE_SECS;

use saved_charge::{ChargeKind, PendingCharge};

mod app;
mod crypto;
mod gateway_card;
#[cfg(test)]
mod gateway_contract_tests;
#[cfg(test)]
mod gateway_crypto_tests;
#[cfg(test)]
mod gateway_row_tests;
mod ip_range;
mod marketplace_node_fee;
mod saved_charge;
mod vm;
mod vm_addon;
mod vpn;

use crate::provisioner::{IpRangeProvisioner, VmProvisioner};
use crate::settings::Settings;
pub use app::AppLineItemHandler;
pub use ip_range::IpRangeLineItemHandler;
use lnvps_api_common::VmStateCache;
pub use vm::VmLineItemHandler;
pub use vpn::{VpnLineItemHandler, create_vpn_plan};

// =========================================================================
// Trait
// =========================================================================

/// Manages the full lifecycle of a single subscription line item.
#[async_trait]
pub trait SubscriptionLineItemHandler: Send + Sync {
    /// Called after `subscription_payment_paid()` has marked the payment as
    /// paid in the DB and extended `subscription.expires`.
    async fn on_payment(&self, payment: &SubscriptionPayment) -> Result<()>;

    /// Called when `subscription.expires` has passed.
    async fn on_expired(&self, sub: &Subscription, line_item: &SubscriptionLineItem) -> Result<()>;

    /// Called when `subscription.expires + delete_after` has passed.
    async fn on_grace_period_exceeded(
        &self,
        sub: &Subscription,
        line_item: &SubscriptionLineItem,
    ) -> Result<()>;
}

// =========================================================================
// Factory
// =========================================================================

pub struct CompletePaymentResult {
    /// Other VM upgrade payments which have been expired
    pub expired_competing_upgrades: Vec<SubscriptionPayment>,
}

/// How a renewal/purchase payment is collected.
#[derive(Debug, Clone)]
pub enum RenewMode {
    /// Customer is present and completes the payment interactively (Lightning
    /// invoice or Revolut checkout). For card checkouts, `save_card` also
    /// tokenizes the entered card as a reusable payment method for future use
    /// (independent of auto-renewal).
    Interactive { save_card: bool },
    /// Collect with an already-saved payment method on the spot, with no customer
    /// interaction: a saved Revolut card is charged (merchant-initiated), a saved
    /// NWC (Lightning) wallet pays the invoice. `method_id` selects a specific
    /// saved method; `None` uses the user's default for the chosen provider.
    Saved { method_id: Option<u64> },
    /// Pay with a cryptocurrency swapped to Bitcoin; `coin` is the exchange's
    /// code for what the customer sends (e.g. `XMR`).
    FixedFloat { coin: Currency },
}

impl Default for RenewMode {
    fn default() -> Self {
        RenewMode::Interactive { save_card: false }
    }
}

/// Whether `coin` may be paid on a FixedFloat payment method config. An empty
/// `supported_currencies` accepts every coin the swap provider supports.
pub(crate) fn fixedfloat_coin_accepted(
    config: &lnvps_db::PaymentMethodConfig,
    coin: Currency,
) -> bool {
    if !lnvps_api_common::is_swap_coin(coin) {
        return false;
    }
    if config.supported_currencies.is_empty() {
        return true;
    }
    config
        .supported_currencies
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&coin.to_string()))
}

/// A priced renewal order: exactly what the renewal would charge, with nothing
/// created. Produced by [`SubscriptionHandler::quote_renewal`] and consumed
/// internally by the renewal path itself, so the two can never disagree.
#[derive(Debug, Clone)]
pub struct RenewalQuote {
    /// Net amount, after any discount, in [`Self::currency`]'s minor units.
    pub amount: u64,
    /// Tax on [`Self::amount`].
    pub tax: u64,
    /// Payment-provider fee, charged on net + tax.
    pub processing_fee: u64,
    /// Currency of every amount here — determined by the payment method.
    pub currency: Currency,
    /// Seconds this order would add to the subscription expiry.
    pub time_value: u64,
    /// Exchange rate used for the conversion, if any.
    pub rate: f32,
    /// Whether this would be the subscription's first payment or a renewal.
    pub payment_type: SubscriptionPaymentType,
    /// Per-line tax breakdown backing [`Self::tax`]. Empty when the quote came
    /// from an existing pending payment (whose breakdown is already stored).
    pub tax_lines: Vec<lnvps_api_common::TaxLine>,
    /// The discount applied, when a code was supplied.
    pub discount: Option<lnvps_api_common::AppliedDiscount>,
    /// Account credit applied to this order. [`Self::amount`] and
    /// [`Self::tax`] are the full bill, [`Self::processing_fee`] is charged on
    /// what credit leaves to collect.
    pub credit: Option<AppliedCredit>,
}

/// Account credit applied to an order: `amount` of the bill's net + tax, in
/// the payment currency, backed by `base_amount` of the balance.
#[derive(Debug, Clone, PartialEq)]
pub struct AppliedCredit {
    /// The user whose balance covers this.
    pub user_id: u64,
    /// Minor units of `currency` covered by the balance, as shown on the quote.
    pub amount: u64,
    /// Payment currency of [`Self::amount`].
    pub currency: Currency,
    /// The same value in the balance's base currency: what the ledger deducts.
    /// May differ from `amount` when the payment currency is not the base
    /// currency, because the conversion floors in both directions.
    pub base_amount: u64,
    /// The balance's currency.
    pub base_currency: Currency,
    /// Further balances spent on the same bill after the first, each in its own currency.
    pub extra: Vec<CreditPart>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreditPart {
    pub amount: u64,
    pub base_amount: u64,
    pub base_currency: Currency,
}

impl AppliedCredit {
    fn parts(&self) -> Vec<CreditPart> {
        let mut parts = vec![CreditPart {
            amount: self.amount - self.extra.iter().map(|p| p.amount).sum::<u64>(),
            base_amount: self.base_amount,
            base_currency: self.base_currency,
        }];
        parts.extend(self.extra.iter().cloned());
        parts
    }
}

/// The `external_data` of a payment fully funded by account credit.
pub(crate) const CREDIT_FUNDED_MARKER: &str = "credit";

impl AppliedCredit {
    fn reduce_to(&mut self, amount: u64) {
        let total = self.amount;
        let scale = |v: u64| {
            if total == 0 {
                v
            } else {
                (v as u128 * amount as u128 / total as u128) as u64
            }
        };
        self.base_amount = scale(self.base_amount);
        for p in &mut self.extra {
            p.base_amount = scale(p.base_amount);
            p.amount = scale(p.amount);
        }
        self.amount = amount;
    }
}

fn credit_amount(credit: Option<&AppliedCredit>) -> u64 {
    credit.map(|c| c.amount).unwrap_or(0)
}

fn credit_covers(credit: Option<&AppliedCredit>, net: u64, tax: u64) -> bool {
    credit.is_some_and(|c| c.amount >= net + tax)
}

/// Hourly subscriptions are paid from account credit only.
///
/// An hourly plan renews every hour, so collecting it through a Lightning
/// invoice or a card charge would mean a payment per hour. The order must be
/// fully covered by the customer's credit, which also needs them to have opted
/// in to spending it (`auto_apply`). Every other interval is unaffected.
fn ensure_credit_funded_if_hourly(
    subscription: &Subscription,
    credit: Option<&AppliedCredit>,
    net: u64,
    tax: u64,
) -> Result<()> {
    if subscription.interval_type != lnvps_db::IntervalType::Hour || credit_covers(credit, net, tax)
    {
        return Ok(());
    }
    bail!(
        "Hourly billing is paid from account credit. Top up your credit and turn on \
         'apply credit automatically' so your balance covers the next hour."
    )
}

fn scale_fee(fee: u64, collected: u64, billable: u64) -> u64 {
    if billable == 0 {
        return 0;
    }
    (fee as u128 * collected as u128 / billable as u128) as u64
}

fn credit_hold_expiry() -> chrono::DateTime<Utc> {
    Utc::now() + chrono::Duration::hours(1)
}

/// Outcome of pricing a renewal order.
enum PricedRenewal {
    /// An identical unpaid payment already exists; the renewal path hands it
    /// straight back rather than minting a second invoice.
    Existing(Box<SubscriptionPayment>),
    /// A freshly priced order, not yet turned into a payment.
    Priced {
        quote: RenewalQuote,
        subscription: Subscription,
        user: User,
    },
}

/// Poll interval while waiting for an off-session (saved-method) payment to settle.
const SAVED_PAYMENT_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Default maximum time to wait for an off-session payment to settle before
/// returning it as still-pending.
const SAVED_PAYMENT_SETTLE_TIMEOUT: Duration = Duration::from_secs(10);

struct LightningInvoiceSpec {
    subscription_id: u64,
    user_id: u64,
    payment_type: SubscriptionPaymentType,
    amount_msat: u64,
    tax_msat: u64,
    description: String,
    expires_in_secs: u32,
}

#[derive(Clone)]
pub struct SubscriptionHandler {
    db: Arc<dyn LNVpsDb>,
    tx: Arc<dyn WorkCommander>,

    node: Arc<dyn LightningNode>,
    gateways: lnvps_api_common::GatewayDirectory,
    onchain: Arc<dyn OnChainProvider>,
    revolut: Option<Arc<dyn FiatPaymentService>>,
    swap: Option<Arc<dyn SwapProvider>>,
    scruple: lnvps_api_common::ScrupleProviders,

    pe: PricingEngine,
    vm_provisioner: VmProvisioner,
    ip_range_provisioner: IpRangeProvisioner,
    vm_state_cache: VmStateCache,
    /// How long [`Self::collect_saved_payment`] polls for settlement.
    saved_payment_settle_timeout: Duration,
    /// Global default cap (days) on how far in advance a subscription may be
    /// prepaid/renewed. Used when a company's own `max_prepay_days` is 0.
    max_prepay_days: u16,
    public_url: String,
}

impl SubscriptionHandler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        settings: Settings,
        db: Arc<dyn LNVpsDb>,
        node: Arc<dyn LightningNode>,
        onchain: Arc<dyn OnChainProvider>,
        revolut: Option<Arc<dyn FiatPaymentService>>,
        rates: Arc<dyn ExchangeRateService>,
        vat: VatClient,
        tx: Arc<dyn WorkCommander>,
        vm_state_cache: VmStateCache,
    ) -> Result<Self> {
        let max_prepay_days = settings.max_prepay_days;
        let public_url = settings.public_url.clone();
        Ok(Self {
            revolut,
            swap: None,
            scruple: lnvps_api_common::ScrupleProviders::new(db.clone()),
            gateways: lnvps_api_common::GatewayDirectory::new(
                db.clone(),
                Arc::new(crate::payments::gateway::InProcessGateway::new(
                    node.clone(),
                )),
            ),
            pe: PricingEngine::new(db.clone(), rates, vat),
            vm_provisioner: VmProvisioner::new(settings, db.clone()),
            ip_range_provisioner: IpRangeProvisioner::new(db.clone(), tx.clone()),
            db,
            tx,
            node,
            onchain,
            vm_state_cache,
            saved_payment_settle_timeout: SAVED_PAYMENT_SETTLE_TIMEOUT,
            max_prepay_days,
            public_url,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_swap(mut self, swap: Option<Arc<dyn SwapProvider>>) -> Self {
        self.swap = swap;
        self
    }

    pub fn work_commander(&self) -> Arc<dyn WorkCommander> {
        self.tx.clone()
    }

    pub fn vm_provisioner(&self) -> VmProvisioner {
        self.vm_provisioner.clone()
    }

    pub fn pricing_engine(&self) -> PricingEngine {
        self.pe.clone()
    }

    pub fn db(&self) -> Arc<dyn LNVpsDb> {
        self.db.clone()
    }

    pub fn node(&self) -> Arc<dyn LightningNode> {
        self.node.clone()
    }

    /// Derive a fresh on-chain receive address for a new payment.
    ///
    /// Returns the address string to store in `external_data`.
    async fn new_onchain_address(
        &self,
        amount_msat: u64,
        memo: String,
        label: String,
        ctx: &CryptoContext,
    ) -> Result<OnChainAddress> {
        if let Some(gateway) = self
            .gateways
            .gateway_for(ctx.company_id, PaymentMethod::OnChain)
            .await?
        {
            let created = gateway
                .create_onchain_address(ctx.request(amount_msat, memo, ONCHAIN_EXPIRE_SECS, None))
                .await?;
            return Ok(OnChainAddress {
                address: created.address,
                external_id: Some(created.external_id),
            });
        }
        let resp = self
            .onchain
            .new_address(NewAddressRequest {
                amount: CurrencyAmount::millisats(amount_msat),
                memo: Some(memo),
                label: Some(label),
            })
            .await?;
        Ok(OnChainAddress {
            address: resp.address,
            external_id: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn new_fixedfloat_swap(
        &self,
        company_id: u64,
        mode: &RenewMode,
        currency: Currency,
        amount_msat: u64,
        memo: String,
        label: String,
        ctx: &CryptoContext,
    ) -> Result<SwapOrder> {
        ensure!(
            currency == Currency::BTC,
            "Cannot create FixedFloat payments for non-BTC currency"
        );
        let RenewMode::FixedFloat { coin } = mode else {
            bail!("A coin is required for fixedfloat payments");
        };
        let config = self
            .db
            .get_payment_method_config_for_company(company_id, PaymentMethod::FixedFloat)
            .await
            .context("FixedFloat payments are not configured")?;
        ensure!(config.enabled, "FixedFloat payments are not enabled");
        ensure!(
            fixedfloat_coin_accepted(&config, *coin),
            "{} is not accepted for FixedFloat payments",
            coin
        );
        if let Some(gateway) = self
            .gateways
            .gateway_for(company_id, PaymentMethod::FixedFloat)
            .await?
        {
            let created = gateway
                .create_swap(ctx.request(
                    amount_msat,
                    memo,
                    SWAP_EXPIRE_SECS,
                    Some(coin.to_string()),
                ))
                .await?;
            return Ok(SwapOrder {
                data: created.data,
                expires: created.expires,
                external_id: Some(created.external_id),
            });
        }
        let swap = match &self.swap {
            Some(swap) => swap.clone(),
            None => crate::swap::provider_for_config(&config)?,
        };
        let receive_address = self
            .new_onchain_address(amount_msat, memo, label, ctx)
            .await?
            .address;
        swap.create_order(SwapOrderRequest {
            coin: coin.to_string(),
            receive_sats: amount_msat / 1000,
            receive_address,
        })
        .await
    }

    pub fn scruple(&self) -> &lnvps_api_common::ScrupleProviders {
        &self.scruple
    }

    async fn new_scruple_order(
        &self,
        company_id: u64,
        user_id: u64,
        reference: [u8; 32],
        currency: Currency,
        amount_msat: u64,
    ) -> Result<CoinOrder> {
        ensure!(
            currency == Currency::BTC,
            "Cannot create Scruple payments for non-BTC currency"
        );
        let order = self
            .scruple
            .new_order(company_id, user_id, &reference, amount_msat)
            .await?;
        info!(
            "Scruple order {} for user {}: {} XSL at {} msat each",
            hex::encode(reference),
            user_id,
            order.data.amount(),
            order.data.price_msat
        );
        if order.pool_needs_attention() {
            warn!(
                "Company {company_id} has {} Scruple addresses left to hand out",
                order.addresses_left
            );
            if let Err(e) = self
                .tx
                .send(lnvps_api_common::WorkJob::SendAdminNotification {
                    title: Some("Scruple addresses are running out".to_string()),
                    message: format!(
                        "Company {company_id} can hand out {} more Scruple addresses until one of \
                         the ones already given out is paid. The method stops being offered at 0.",
                        order.addresses_left
                    ),
                })
                .await
            {
                warn!("Failed to queue Scruple address warning: {e}");
            }
        }
        Ok(CoinOrder {
            external_data: order.data.to_json()?,
            expires: order.expires,
            external_id: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn new_coin_order(
        &self,
        method: PaymentMethod,
        company_id: u64,
        user_id: u64,
        reference: [u8; 32],
        mode: &RenewMode,
        currency: Currency,
        amount_msat: u64,
        memo: String,
        ctx: &CryptoContext,
    ) -> Result<CoinOrder> {
        if method == PaymentMethod::Scruple {
            return self
                .new_scruple_order(company_id, user_id, reference, currency, amount_msat)
                .await;
        }
        let order = self
            .new_fixedfloat_swap(
                company_id,
                mode,
                currency,
                amount_msat,
                memo,
                hex::encode(reference),
                ctx,
            )
            .await?;
        Ok(CoinOrder {
            external_data: order.data.to_json()?,
            expires: order.expires,
            external_id: order.external_id,
        })
    }

    pub async fn new_credit_topup_scruple(
        &self,
        user_id: u64,
        reference: [u8; 32],
        amount_msat: u64,
    ) -> Result<CoinOrder> {
        for c in self.db.list_payment_method_configs().await? {
            if c.payment_method == PaymentMethod::Scruple
                && lnvps_api_common::scruple_available(self.db.as_ref(), &c).await
            {
                return self
                    .new_scruple_order(c.company_id, user_id, reference, Currency::BTC, amount_msat)
                    .await;
            }
        }
        bail!("Scruple payments are not available")
    }

    pub async fn topup_currency(&self, user_id: u64) -> Currency {
        let from_subscription = async {
            let mut subs = self.db.list_subscriptions_by_user(user_id).await.ok()?;
            subs.sort_by_key(|s| std::cmp::Reverse(s.created));
            let company = self.db.get_company(subs.first()?.company_id).await.ok()?;
            Currency::from_str(&company.base_currency).ok()
        };
        if let Some(c) = from_subscription.await {
            return c;
        }
        self.db
            .list_companies()
            .await
            .ok()
            .and_then(|cs| {
                cs.into_iter()
                    .find_map(|c| Currency::from_str(&c.base_currency).ok())
            })
            .unwrap_or(Currency::BTC)
    }

    pub async fn credit_to_msat(
        &self,
        user_id: u64,
        credit_amount: u64,
    ) -> Result<(Currency, u64)> {
        let currency = self.topup_currency(user_id).await;
        let msat = self
            .pe
            .convert_currency(
                CurrencyAmount::from_u64(currency, credit_amount),
                Currency::BTC,
            )
            .await?;
        Ok((currency, msat.value()))
    }

    pub async fn settle_credit_topup(
        &self,
        id: u64,
    ) -> Result<Option<lnvps_db::AccountCreditTopup>> {
        let Some(topup) = self.db.get_account_credit_topup(id).await? else {
            return Ok(None);
        };
        if topup.is_paid {
            return Ok(None);
        }
        let paid = Currency::from_str(&topup.currency)
            .map_err(|_| anyhow::anyhow!("invalid top-up currency {}", topup.currency))?;
        let wanted = self.topup_currency(topup.user_id).await;
        let (target, credited) = match self
            .pe
            .convert_currency(CurrencyAmount::from_u64(paid, topup.amount), wanted)
            .await
        {
            Ok(v) => (wanted, v.value()),
            Err(e) => {
                warn!("Top-up {id} cannot be converted to {wanted}, crediting {paid} instead: {e}");
                (paid, topup.amount)
            }
        };
        Ok(self
            .db
            .settle_account_credit_topup(id, &target.to_string(), credited)
            .await?)
    }

    pub async fn new_credit_topup_address(
        &self,
        user_id: u64,
        reference: [u8; 32],
        amount_msat: u64,
    ) -> Result<OnChainAddress> {
        let company_id = self
            .db
            .list_payment_method_configs()
            .await?
            .iter()
            .find(|c| c.enabled && c.payment_method == PaymentMethod::OnChain)
            .map(|c| c.company_id)
            .context("On-chain payments are not enabled")?;
        self.new_onchain_address(
            amount_msat,
            "LNVPS credit top-up".to_string(),
            hex::encode(reference),
            &CryptoContext::topup(company_id, user_id, reference),
        )
        .await
    }

    pub async fn new_credit_topup_swap(
        &self,
        user_id: u64,
        reference: [u8; 32],
        coin: Currency,
        amount_msat: u64,
    ) -> Result<SwapOrder> {
        let company_id = self
            .db
            .list_payment_method_configs()
            .await?
            .iter()
            .find(|c| {
                c.enabled
                    && c.payment_method == PaymentMethod::FixedFloat
                    && fixedfloat_coin_accepted(c, coin)
            })
            .map(|c| c.company_id)
            .context("FixedFloat payments are not enabled for this coin")?;
        self.new_fixedfloat_swap(
            company_id,
            &RenewMode::FixedFloat { coin },
            Currency::BTC,
            amount_msat,
            "LNVPS credit top-up".to_string(),
            hex::encode(reference),
            &CryptoContext::topup(company_id, user_id, reference),
        )
        .await
    }

    pub fn gateways(&self) -> &lnvps_api_common::GatewayDirectory {
        &self.gateways
    }

    pub async fn lightning_gateway(&self) -> Result<Arc<dyn PaymentGateway>> {
        self.gateways.lightning_any_company().await
    }

    pub async fn lightning_gateway_for(&self, company_id: u64) -> Result<Arc<dyn PaymentGateway>> {
        self.gateways.lightning_for(company_id).await
    }

    pub async fn card_gateway(&self) -> Result<Option<Arc<dyn PaymentGateway>>> {
        self.gateways.any_gateway().await
    }

    pub async fn card_gateway_for(
        &self,
        company_id: u64,
        method: PaymentMethod,
    ) -> Result<Option<Arc<dyn PaymentGateway>>> {
        self.gateways.gateway_for(company_id, method).await
    }

    pub fn with_card_gateway(mut self, gateway: Arc<dyn PaymentGateway>) -> Self {
        self.gateways = self.gateways.with_card(gateway);
        self
    }

    pub fn with_off_session_renewals(mut self, mode: OffSessionRenewals) -> Self {
        self.gateways = self.gateways.with_off_session(mode);
        self
    }

    pub fn with_lightning_gateway(mut self, gateway: Arc<dyn PaymentGateway>) -> Self {
        self.gateways = self.gateways.with_lightning(gateway);
        self
    }

    pub fn with_onchain_gateway(mut self, gateway: Arc<dyn PaymentGateway>) -> Self {
        self.gateways = self.gateways.with_onchain(gateway);
        self
    }

    pub fn with_swap_gateway(mut self, gateway: Arc<dyn PaymentGateway>) -> Self {
        self.gateways = self.gateways.with_swap(gateway);
        self
    }

    pub fn with_gateway_factory(mut self, factory: lnvps_api_common::GatewayFactory) -> Self {
        self.gateways = self.gateways.with_factory(factory);
        self
    }

    pub async fn payment_gateway_for(
        &self,
        payment: &SubscriptionPayment,
    ) -> Result<Option<Arc<dyn PaymentGateway>>> {
        let company_id = self
            .db
            .get_subscription(payment.subscription_id)
            .await
            .map(|s| s.company_id);
        match company_id {
            Ok(c) => self.gateways.in_flight(c).await,
            Err(_) => Ok(self
                .gateways
                .for_method_any_company(payment.payment_method)
                .await?),
        }
    }

    async fn new_lightning_invoice(
        &self,
        company_id: u64,
        spec: LightningInvoiceSpec,
    ) -> Result<GatewayInvoice> {
        let payment_id: [u8; 32] = rand::random();
        self.gateways
            .lightning_for(company_id)
            .await?
            .create_lightning_invoice(GatewayInvoiceRequest {
                payment_id: payment_id.to_vec(),
                amount_msat: spec.amount_msat,
                tax_msat: spec.tax_msat,
                description: spec.description,
                expires_in_secs: spec.expires_in_secs,
                customer_ref: spec.user_id.to_string(),
                metadata: serde_json::json!({
                    "subscription_id": spec.subscription_id,
                    "payment_type": format!("{:?}", spec.payment_type),
                }),
            })
            .await
    }

    #[cfg(test)]
    pub(crate) fn set_revolut_for_test(&mut self, r: Arc<dyn FiatPaymentService>) {
        self.revolut = Some(r);
    }

    #[cfg(test)]
    pub(crate) fn set_settle_timeout_for_test(&mut self, d: Duration) {
        self.saved_payment_settle_timeout = d;
    }

    /// Set (or clear) the origin ASN on an IP-range allocation, reconciling its
    /// IRR route object + RPKI ROA. Backs the user-facing PATCH endpoint.
    pub async fn configure_ip_range_origin_asn(
        &self,
        ip_sub_id: u64,
        origin_asn: Option<u32>,
    ) -> Result<()> {
        self.ip_range_provisioner
            .configure_origin_asn(ip_sub_id, origin_asn)
            .await
    }

    pub async fn make_line_item_handler(
        &self,
        li: &SubscriptionLineItem,
    ) -> Result<Box<dyn SubscriptionLineItemHandler>> {
        match li.subscription_type {
            LineItemType::Vps => {
                let vm = self.db.get_vm_by_line_item(li.id).await?;
                Ok(Box::new(
                    VmLineItemHandler::new(
                        vm.id,
                        self.db.clone(),
                        self.tx.clone(),
                        self.vm_provisioner.clone(),
                        self.vm_state_cache.clone(),
                    )
                    .await?,
                ))
            }
            LineItemType::IpRange => Ok(Box::new(IpRangeLineItemHandler::new(
                self.ip_range_provisioner.clone(),
                li.id,
            ))),
            LineItemType::MarketplaceNodeFee => Ok(Box::new(
                marketplace_node_fee::MarketplaceNodeFeeLineItemHandler::new(li.id),
            )),
            LineItemType::App => Ok(Box::new(AppLineItemHandler::new(
                self.db.clone(),
                li.id,
                self.tx.clone(),
            ))),
            LineItemType::Vpn => Ok(Box::new(VpnLineItemHandler::new(
                self.db.clone(),
                li.id,
                self.tx.clone(),
            ))),
            // Exhaustive on purpose (no catch-all): adding a new LineItemType
            // must fail to compile until a handler is wired here, rather than
            // silently falling through. These variants have no ordering flow yet,
            // so reaching this is a wiring bug — fail loud instead of a swallowed
            // Err (the callers only `warn!` on Err, which is how a missing App
            // handler previously went unnoticed).
            LineItemType::VmAddon => Ok(Box::new(vm_addon::VmAddonLineItemHandler)),
            t @ (LineItemType::AsnSponsoring | LineItemType::DnsHosting) => {
                panic!("no subscription line item handler implemented for {t:?}")
            }
        }
    }

    pub async fn complete_payment(
        &self,
        payment: &SubscriptionPayment,
    ) -> Result<CompletePaymentResult> {
        self.complete_received_payment(payment, None).await
    }

    pub async fn complete_received_payment(
        &self,
        payment: &SubscriptionPayment,
        received: Option<u64>,
    ) -> Result<CompletePaymentResult> {
        let max_prepay_days = match self
            .db
            .get_subscription(payment.subscription_id)
            .await
            .optional_row()?
        {
            Some(s) => Some(self.max_prepay_days_for(s.company_id).await?),
            None => None,
        };
        let settlement = self
            .db
            .settle_subscription_payment(
                payment,
                SettleOptions {
                    max_prepay_days,
                    received,
                },
            )
            .await?;
        lnvps_api_common::sanctions::record_delegated_payment(self.db.as_ref(), payment, None)
            .await;
        if let Settlement::Credited(amount) = settlement {
            self.notify_credited_order(payment, amount).await;
            return Ok(CompletePaymentResult {
                expired_competing_upgrades: Vec::new(),
            });
        }
        let applied = self.apply_settled_payment(&payment.id).await;
        if applied.is_err() && settlement == Settlement::Applied {
            self.tx
                .send(lnvps_api_common::WorkJob::ApplySubscriptionPayment {
                    payment_id: hex::encode(&payment.id),
                })
                .await?;
        }
        applied
    }

    async fn apply_settled_payment(&self, id: &Vec<u8>) -> Result<CompletePaymentResult> {
        let settled = self.db.get_subscription_payment(id).await?;
        if !settled.is_paid {
            return Ok(CompletePaymentResult {
                expired_competing_upgrades: Vec::new(),
            });
        }
        self.apply_payment(&settled).await
    }

    async fn notify_credited_order(&self, payment: &SubscriptionPayment, amount: u64) {
        if amount == 0 {
            return;
        }
        let value = match Currency::from_str(&payment.currency) {
            Ok(c) => CurrencyAmount::from_u64(c, amount).to_string(),
            Err(_) => format!("{amount} {}", payment.currency),
        };
        if let Err(e) = self
            .tx
            .send(lnvps_api_common::WorkJob::SendNotification {
                user_id: payment.user_id,
                title: Some("Payment added to your account credit".to_string()),
                message: format!(
                    "We received your payment of {value}, but the order it was for could no longer be applied. The full amount was added to your account credit."
                ),
            })
            .await
        {
            warn!(
                "Failed to queue credit notification for payment {}: {}",
                hex::encode(&payment.id),
                e
            );
        }
    }

    async fn max_prepay_days_for(&self, company_id: u64) -> Result<u16> {
        let company = self.db.get_company(company_id).await?;
        Ok(if company.max_prepay_days > 0 {
            company.max_prepay_days
        } else {
            self.max_prepay_days
        })
    }

    /// Everything that must happen once a payment is paid, separated from the
    /// act of marking it paid: settlement paths that mark the payment paid
    /// themselves (the admin override, which runs in a crate without the
    /// provisioner stack) reach this through `WorkJob::ApplySubscriptionPayment`
    /// so no path can settle a payment without running the line item handlers.
    pub async fn apply_payment(
        &self,
        payment: &SubscriptionPayment,
    ) -> Result<CompletePaymentResult> {
        // Settle any discount on this payment first: this is the point at which
        // a discount is really redeemed, so limits are consumed by money that
        // arrived rather than by invoices that were merely created. It lives
        // here rather than in `complete_payment` so every settlement path —
        // Lightning, Revolut, Stripe, on-chain, and the admin override, which
        // marks the payment paid itself and reaches this through
        // `WorkJob::ApplySubscriptionPayment` — records it exactly once (the
        // call is idempotent, so a replayed webhook counts nothing twice).
        //
        // A failure here must not un-pay a payment the customer has made, so it
        // is logged rather than propagated.
        match self.db.settle_discount_redemption(&payment.id).await {
            Ok(Some(r)) => info!(
                "Discount {} redeemed on payment {} ({} {})",
                r.discount_id,
                hex::encode(&payment.id),
                r.amount_off,
                r.currency
            ),
            Ok(None) => {}
            Err(e) => warn!(
                "Failed to settle discount for payment {}: {}",
                hex::encode(&payment.id),
                e
            ),
        }

        let line_items = self
            .db
            .list_subscription_line_items(payment.subscription_id)
            .await?
            .into_iter()
            // A deactivated item's resource is gone: it is not billed,
            // renewed or handed lifecycle events.
            .filter(|li| li.is_active())
            .collect::<Vec<_>>();
        for li in &line_items {
            match self.make_line_item_handler(li).await {
                Ok(handler) => {
                    if let Err(e) = handler.on_payment(payment).await {
                        warn!(
                            "on_payment failed for line item {} (sub {}): {}",
                            li.id, payment.subscription_id, e
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        "Failed to build handler for line item {} (sub {}): {}",
                        li.id, payment.subscription_id, e
                    );
                }
            }
        }

        if payment.payment_type == SubscriptionPaymentType::AddonChange
            && let Err(e) = self.apply_paid_vm_addon(payment).await
        {
            warn!(
                "Failed to apply add-on payment {}: {}",
                hex::encode(&payment.id),
                e
            );
        }

        info!(
            "Payment {} for subscription {} complete",
            hex::encode(&payment.id),
            payment.subscription_id
        );

        if payment.payment_type == SubscriptionPaymentType::Upgrade {
            // Cancel other pending Lightning upgrade invoices for this subscription.
            // If we can't find the VM the payment is still committed as paid — log a
            // warning and return an empty result rather than propagating an error that
            // would mislead callers into thinking the payment was not completed.
            let vm = match self
                .db
                .get_vm_by_subscription(payment.subscription_id)
                .await
            {
                Ok(vm) => vm,
                Err(e) => {
                    warn!(
                        "Payment {} marked paid but get_vm_by_subscription failed (sub {}): {}",
                        hex::encode(&payment.id),
                        payment.subscription_id,
                        e
                    );
                    return Ok(CompletePaymentResult {
                        expired_competing_upgrades: Vec::new(),
                    });
                }
            };
            let other_upgrades = self
                .db
                .list_pending_vm_subscription_payments(vm.id)
                .await?
                .into_iter()
                .filter(|p| {
                    p.payment_type == SubscriptionPaymentType::Upgrade && p.id != payment.id
                })
                .collect::<Vec<_>>();

            let mut expired_upgrades = Vec::new();
            for ugp in other_upgrades.into_iter() {
                let mut expired = ugp;
                expired.expires = Utc::now();
                if let Err(e) = self.db.update_subscription_payment(&expired).await {
                    warn!(
                        "Failed to update invoice {}: {}",
                        hex::encode(&expired.id),
                        e
                    );
                }
                expired_upgrades.push(expired);
            }
            Ok(CompletePaymentResult {
                expired_competing_upgrades: expired_upgrades,
            })
        } else {
            Ok(CompletePaymentResult {
                expired_competing_upgrades: Vec::new(),
            })
        }
    }

    /// Create a Revolut order for a fiat payment, returning `(external_id, raw_data)`.
    ///
    /// When the subscription has automatic renewal enabled and the user does not
    /// yet have a saved payment method, the order is created as a "subscription"
    /// checkout (`create_subscription`) so Revolut saves the customer's payment
    /// method for future off-session (merchant-initiated) charges. The saved
    /// method is captured on webhook completion (see
    /// `payments::revolut::RevolutPaymentHandler::capture_saved_payment_method`).
    /// Select a saved Revolut payment method to charge directly. When
    /// `method_id` is provided the specific method is used (still validated as
    /// enabled and non-expired); otherwise the default enabled, non-expired
    /// method is chosen, else the first enabled non-expired one.
    async fn revolut_payment_method(
        &self,
        user_id: u64,
        method_id: Option<u64>,
    ) -> Result<UserPaymentMethod> {
        let now = Utc::now();
        let (year, month) = (now.year() as u16, now.month() as u16);
        let methods = self
            .db
            .list_user_payment_methods(user_id, Some("revolut"))
            .await?;
        let mut usable = methods
            .into_iter()
            .filter(|m| m.enabled && !m.is_expired(year, month));
        if let Some(id) = method_id {
            usable
                .find(|m| m.id == id)
                .ok_or_else(|| anyhow::anyhow!("Saved Revolut payment method not usable"))
        } else {
            // list_user_payment_methods already orders default-first.
            usable
                .next()
                .ok_or_else(|| anyhow::anyhow!("No usable saved Revolut payment method"))
        }
    }

    async fn create_revolut_order(
        &self,
        rev: &Arc<dyn FiatPaymentService>,
        _subscription: &Subscription,
        user: &User,
        payment_type: SubscriptionPaymentType,
        desc: &str,
        amount: CurrencyAmount,
        save_card: bool,
    ) -> Result<(String, String)> {
        // Save the card when the user explicitly opted in (save_card), this
        // isn't an upgrade, and the user has no usable saved Revolut method yet.
        let has_saved_method = self
            .db
            .list_user_payment_methods(user.id, Some("revolut"))
            .await
            .map(|m| m.iter().any(|pm| pm.enabled))
            .unwrap_or(false);
        let should_save =
            save_card && !has_saved_method && payment_type != SubscriptionPaymentType::Upgrade;
        if should_save {
            let email: String = user.email.clone().into();
            let customer_email = if email.is_empty() { None } else { Some(email) };
            let info = rev
                .create_subscription(desc, amount, customer_email, None)
                .await?;
            Ok((info.external_id, info.raw_data))
        } else {
            let info = rev.create_order(desc, amount, None).await?;
            Ok((info.external_id, info.raw_data))
        }
    }

    /// Create a renewal/purchase payment for a subscription.
    ///
    /// The customer completes the payment interactively (Lightning invoice or
    /// Revolut checkout).
    pub async fn renew_subscription(
        &self,
        subscription_id: u64,
        method: PaymentMethod,
        intervals: u32,
    ) -> Result<SubscriptionPayment> {
        self.renew_subscription_inner(
            subscription_id,
            method,
            intervals,
            RenewMode::default(),
            None,
            RenewalSource::Manual,
        )
        .await
    }

    /// Create a renewal/purchase payment for a subscription with an explicit
    /// [`RenewMode`] (interactive card save-card opt-in, or a direct charge
    /// against a saved card).
    pub async fn renew_subscription_with_mode(
        &self,
        subscription_id: u64,
        method: PaymentMethod,
        intervals: u32,
        mode: RenewMode,
    ) -> Result<SubscriptionPayment> {
        self.renew_subscription_inner(
            subscription_id,
            method,
            intervals,
            mode,
            None,
            RenewalSource::Manual,
        )
        .await
    }

    /// Create a renewal/purchase payment, optionally applying a discount code.
    ///
    /// An unusable code fails the request rather than silently billing full
    /// price: the customer typed something and is owed an answer.
    pub async fn renew_subscription_with_discount(
        &self,
        subscription_id: u64,
        method: PaymentMethod,
        intervals: u32,
        mode: RenewMode,
        discount_code: Option<String>,
    ) -> Result<SubscriptionPayment> {
        self.renew_subscription_inner(
            subscription_id,
            method,
            intervals,
            mode,
            discount_code,
            RenewalSource::Manual,
        )
        .await
    }

    /// Price a renewal **without creating anything**.
    ///
    /// Runs exactly the pricing path [`Self::renew_subscription_with_discount`]
    /// runs — same interval, prepay-horizon, host-sunset, discount-code and
    /// minimum-amount rules — but stops before any invoice, order or payment row
    /// exists. Discount usage limits are untouched: they are consumed at
    /// settlement, so the same code can be quoted repeatedly.
    pub async fn quote_renewal(
        &self,
        subscription_id: u64,
        method: PaymentMethod,
        intervals: u32,
        discount_code: Option<String>,
    ) -> Result<RenewalQuote> {
        match self
            .price_renewal(subscription_id, method, intervals, discount_code)
            .await?
        {
            // A pending invoice would be handed straight back by the renew
            // endpoint, so the quote must report that invoice's numbers rather
            // than a fresh price the customer would never be charged.
            PricedRenewal::Existing(payment) => {
                let discount = match self
                    .db
                    .get_discount_redemption_by_payment(&payment.id)
                    .await
                    .ok()
                    .flatten()
                {
                    Some(r) => {
                        let code = self
                            .db
                            .get_discount(r.discount_id)
                            .await
                            .ok()
                            .and_then(|d| d.code);
                        Some(lnvps_api_common::AppliedDiscount {
                            discount_id: r.discount_id,
                            code,
                            amount_off: r.amount_off,
                            currency: Currency::from_str(&r.currency).unwrap_or(
                                Currency::from_str(&payment.currency).unwrap_or(Currency::EUR),
                            ),
                        })
                    }
                    None => None,
                };
                Ok(RenewalQuote {
                    amount: payment.amount,
                    tax: payment.tax,
                    processing_fee: payment.processing_fee,
                    currency: Currency::from_str(&payment.currency)
                        .map_err(|_| anyhow::anyhow!("Invalid currency"))?,
                    time_value: payment.time_value.unwrap_or(0),
                    rate: payment.rate,
                    payment_type: payment.payment_type,
                    tax_lines: vec![],
                    discount,
                    credit: self.credit_for_payment(&payment).await?,
                })
            }
            PricedRenewal::Priced { quote, .. } => Ok(quote),
        }
    }

    async fn credit_for_payment(
        &self,
        payment: &SubscriptionPayment,
    ) -> Result<Option<AppliedCredit>> {
        let debits = self
            .db
            .list_account_credit_debits_by_payment(&payment.id)
            .await?;
        let Some(first) = debits.first() else {
            return Ok(None);
        };
        let part = |d: &lnvps_db::AccountCreditDebit| -> Result<CreditPart> {
            Ok(CreditPart {
                amount: d.payment_amount,
                base_amount: d.amount,
                base_currency: Currency::from_str(&d.currency)
                    .map_err(|_| anyhow::anyhow!("Invalid credit currency"))?,
            })
        };
        let first_part = part(first)?;
        let extra = debits[1..].iter().map(part).collect::<Result<Vec<_>>>()?;
        Ok(Some(AppliedCredit {
            user_id: first.user_id,
            amount: debits.iter().map(|d| d.payment_amount).sum(),
            currency: Currency::from_str(&payment.currency)
                .map_err(|_| anyhow::anyhow!("Invalid payment currency"))?,
            base_amount: first_part.base_amount,
            base_currency: first_part.base_currency,
            extra,
        }))
    }

    /// Create a renewal/purchase payment for a subscription.
    ///
    /// For [`RenewMode::Saved`] the saved payment method is collected on the spot
    /// (Revolut card charged, or NWC wallet pays the Lightning invoice) without
    /// customer interaction, then briefly polled for settlement.
    async fn renew_subscription_inner(
        &self,
        subscription_id: u64,
        method: PaymentMethod,
        intervals: u32,
        mode: RenewMode,
        discount_code: Option<String>,
        source: RenewalSource,
    ) -> Result<SubscriptionPayment> {
        let (quote, subscription, user) = match self
            .price_renewal(subscription_id, method, intervals, discount_code)
            .await?
        {
            PricedRenewal::Existing(p) => return Ok(*p),
            PricedRenewal::Priced {
                quote,
                subscription,
                user,
            } => (quote, subscription, user),
        };

        let RenewalQuote {
            amount: converted_amount,
            tax,
            processing_fee,
            currency: converted_currency,
            time_value,
            rate,
            payment_type,
            tax_lines,
            discount,
            credit,
        } = quote;

        let tax_summary = lnvps_api_common::summarize_tax_lines(&tax_lines);
        let tax_breakdown = serde_json::to_value(&tax_lines).ok();
        // The country signals are the same for every line (one customer).
        let tax_evidence = Some(
            self.pe
                .determine_tax(subscription.user_id, 0, subscription.company_id)
                .await?
                .evidence_json(),
        );

        let reservation = self.reserve_credit(credit.as_ref()).await?;
        let mut pending: Option<PendingCharge> = None;
        let built = self
            .build_payment(
                subscription_id,
                &subscription,
                &user,
                method,
                &mode,
                payment_type,
                converted_amount,
                converted_currency,
                tax,
                processing_fee,
                rate,
                time_value,
                &tax_summary,
                tax_evidence,
                tax_breakdown,
                source,
                credit.as_ref(),
                &mut pending,
            )
            .await;
        let mut subscription_payment = self
            .persist_and_charge(built, pending.take(), reservation)
            .await?;

        // Record the discount against the payment, unsettled. It consumes no
        // limit until the payment is actually paid, so an invoice the customer
        // abandons does not burn a campaign's stock.
        if let Some(applied) = &discount {
            self.db
                .insert_discount_redemption(&lnvps_db::DiscountRedemption {
                    discount_id: applied.discount_id,
                    user_id: subscription.user_id,
                    subscription_payment_id: subscription_payment.id.clone(),
                    amount_off: applied.amount_off,
                    currency: applied.currency.to_string(),
                    ..Default::default()
                })
                .await?;
        }

        self.settle_if_credit_funded(&mut subscription_payment)
            .await?;

        // For saved-method payments, charge on the spot and wait for settlement.
        self.collect_saved_payment(subscription_payment, &mode)
            .await
    }

    /// Compute the price of a renewal order: everything the renew path does up
    /// to (but not including) creating the invoice/order and the payment row.
    ///
    /// Shared by [`Self::renew_subscription_inner`] and [`Self::quote_renewal`]
    /// so a quote can never drift from what the customer is actually charged.
    async fn price_renewal(
        &self,
        subscription_id: u64,
        method: PaymentMethod,
        intervals: u32,
        discount_code: Option<String>,
    ) -> Result<PricedRenewal> {
        let intervals = intervals.max(1);

        // Get subscription and line items
        let subscription = self.db.get_subscription(subscription_id).await?;
        let line_items = self
            .db
            .list_subscription_line_items(subscription_id)
            .await?
            .into_iter()
            // A deactivated item's resource is gone: it is not billed,
            // renewed or handed lifecycle events.
            .filter(|li| li.is_active())
            .collect::<Vec<_>>();
        ensure!(
            !line_items.is_empty(),
            "Subscription has no active line items"
        );

        // Get user for tax calculation
        let user = self.db.get_user(subscription.user_id).await?;

        // Calculate total cost for the renewal.
        //
        // VmRenewal line items use get_vm_cost_for_intervals, which already
        // performs the currency conversion (EUR→BTC etc.) internally and
        // returns amounts in the payment method's currency together with the
        // correct time_value.  We must NOT pass those already-converted amounts
        // through get_amount_and_rate again — that would cause double conversion.
        //
        // Non-VM line items store their price in the subscription's base currency
        // and are accumulated separately for a single conversion pass at the end.

        let mut setup_fee: u64 = 0;

        // Accumulate NewPaymentInfo from all VM line items
        let mut vm_payment_infos: Vec<NewPaymentInfo> = Vec::new();
        // Accumulate non-VM amounts (in subscription currency) for conversion
        let mut non_vm_interval_cost: u64 = 0;

        for item in &line_items {
            if item.subscription_type == LineItemType::Vps {
                let vm = self.db.get_vm_by_line_item(item.id).await?;
                // Block renewals on a host that is being sunset once the VM's
                // current expiry has reached the sunset date. Users can renew
                // right up to the deadline, then must migrate to another host.
                let host = self.db.get_host(vm.host_id).await?;
                if let Some(sunset_date) = host.sunset_date {
                    let current_expiry = subscription.expires.unwrap_or_else(Utc::now);
                    ensure!(
                        current_expiry < sunset_date,
                        "Host {} is being decommissioned (sunset {}). This VM cannot be renewed further - please migrate your data to another VM before then.",
                        host.name,
                        sunset_date.format("%Y-%m-%d")
                    );
                }
                // A discounted order is always priced fresh: handing back an
                // invoice created before the code was entered would charge the
                // customer list price while telling them the code worked.
                let cost = if discount_code.is_some() {
                    self.pe
                        .get_vm_cost_for_intervals_fresh(vm.id, method, intervals)
                        .await?
                } else {
                    self.pe
                        .get_vm_cost_for_intervals(vm.id, method, intervals)
                        .await?
                };
                match cost {
                    CostResult::New(p) => vm_payment_infos.push(p),
                    CostResult::Existing(p) => {
                        // An identical unpaid payment already exists — return it directly
                        return Ok(PricedRenewal::Existing(Box::new(p)));
                    }
                }
            } else {
                non_vm_interval_cost += item.amount * intervals as u64;
            }
            setup_fee += item.setup_amount;
        }

        // is_setup is set to true once the first (purchase) payment is confirmed.
        let payment_type = if subscription.is_setup {
            SubscriptionPaymentType::Renewal
        } else {
            SubscriptionPaymentType::Purchase
        };

        // Parse subscription currency (needed for non-VM item conversion)
        let subscription_currency = Currency::from_str(&subscription.currency)
            .map_err(|_| anyhow::anyhow!("Invalid currency"))?;

        // Setup fees are charged once, on the first (purchase) invoice. They are
        // denominated in the subscription currency and must be converted to the
        // payment currency together with any non-VM line item cost. Include them
        // even when there are no non-VM items (e.g. a VPS-only subscription),
        // otherwise VPS setup fees are silently dropped.
        let setup_fee_due = if subscription.is_setup { 0 } else { setup_fee };
        let non_vm_base = non_vm_interval_cost + setup_fee_due;

        // Convert non-VM amounts (+ setup fee) to the payment method currency
        #[allow(clippy::type_complexity)]
        let (
            non_vm_converted_amount,
            non_vm_rate,
            non_vm_tax,
            non_vm_processing_fee,
            non_vm_tax_line,
            non_vm_currency,
        ): (
            u64,
            f32,
            u64,
            u64,
            Option<lnvps_api_common::TaxLine>,
            Option<Currency>,
        ) = if non_vm_base > 0 {
            let base = non_vm_base;
            let list_price = CurrencyAmount::from_u64(subscription_currency, base);
            let converted = self.pe.get_amount_and_rate(list_price, method).await?;
            let det = self
                .pe
                .determine_tax(user.id, converted.amount.value(), subscription.company_id)
                .await?;
            // Processing fee applies to the gross amount (net + tax).
            let processing_fee = self
                .pe
                .calculate_processing_fee(
                    subscription.company_id,
                    method,
                    converted.amount.currency(),
                    converted.amount.value() + det.amount,
                )
                .await;
            let line = det.to_line(converted.amount.value());
            (
                converted.amount.value(),
                converted.rate.rate,
                det.amount,
                processing_fee,
                Some(line),
                Some(converted.amount.currency()),
            )
        } else {
            (0u64, 0f32, 0u64, 0u64, None, None)
        };

        // Aggregate all line item amounts.  All VM infos are already in the
        // payment method's currency so they can be summed directly.
        let vm_amount: u64 = vm_payment_infos.iter().map(|p| p.amount).sum();
        // time_value: sum of all VM intervals (non-VM items don't extend expiry)
        let time_value: u64 = vm_payment_infos.iter().map(|p| p.time_value).sum();

        // Enforce the maximum prepay window: a renewal must not push the
        // subscription expiry beyond `now + max_prepay_days`. This bounds both a
        // single oversized `intervals` request and repeated back-to-back
        // renewals (once expiry is ~max_prepay_days out, further renewals are
        // rejected until real time passes). The per-company value overrides the
        // global default; `0` inherits the global default.
        if time_value > 0 {
            let max_prepay_days = self.max_prepay_days_for(subscription.company_id).await?;
            ensure!(
                !lnvps_db::exceeds_prepay_limit(
                    Some(time_value),
                    subscription.expires,
                    Utc::now(),
                    Some(max_prepay_days)
                ),
                "Cannot renew more than {} days in advance. Please renew for a shorter period.",
                max_prepay_days
            );
        }
        // Use the rate from the first VM item if available, else from non-VM conversion
        let rate = vm_payment_infos
            .first()
            .map(|p| p.rate.rate)
            .unwrap_or(non_vm_rate);
        // Tax and processing fee are already computed per-item by get_vm_cost_for_intervals;
        // add non-VM taxes on top.
        let tax: u64 = vm_payment_infos.iter().map(|p| p.tax).sum::<u64>() + non_vm_tax;
        let processing_fee: u64 = vm_payment_infos
            .iter()
            .map(|p| p.processing_fee)
            .sum::<u64>()
            + non_vm_processing_fee;

        let total_amount = vm_amount + non_vm_converted_amount;

        // Per-line tax breakdown for the payment. Each VM line carries its own
        // computed line (against its own company), plus the non-VM line if
        // present. Stored as an array so per-line values are preserved when they
        // differ across lines.
        let mut tax_lines: Vec<lnvps_api_common::TaxLine> = vm_payment_infos
            .iter()
            .map(|p| p.tax_details.to_line(p.amount))
            .collect();
        if let Some(line) = non_vm_tax_line {
            tax_lines.push(line);
        }
        // Payment method currency. VM items are already converted to the method
        // currency; for subscriptions with no VM items (e.g. managed apps) the
        // non-VM block converted the amount to the method currency too, so use
        // that. Only fall back to the raw subscription currency when nothing was
        // converted (defensive; shouldn't happen for a billable subscription).
        let payment_currency = vm_payment_infos
            .first()
            .map(|p| p.currency)
            .or(non_vm_currency)
            .unwrap_or(subscription_currency);

        // Discount step. The discount applies to the *order*, not to a line
        // item: it has to see the whole bill (every line plus setup fees) to
        // judge a minimum spend and to be capped at what is actually owed.
        //
        // It is subtracted before tax and the processing fee are finalised, so
        // the customer is never taxed — or charged a provider fee — on money
        // they do not pay.
        let discount = self
            .quote_discount(
                discount_code,
                &subscription,
                &line_items,
                intervals,
                total_amount,
                payment_currency,
                payment_type,
            )
            .await?;
        let (total_amount, tax, processing_fee, tax_lines) = match &discount {
            Some(applied) => {
                let discounted =
                    lnvps_api_common::discount_tax_lines(&tax_lines, applied.amount_off);
                let net: u64 = discounted.iter().map(|l| l.net).sum();
                let tax_after: u64 = discounted.iter().map(|l| l.tax).sum();
                // The provider's fee is charged on what is actually collected.
                // Scaled rather than recomputed so a discounted order keeps the
                // same fee shape as an undiscounted one (the per-line flat base
                // is summed per line above; re-deriving it once here would
                // quietly change the fee for multi-line orders as well).
                let gross_before = total_amount + tax;
                let fee = if gross_before == 0 {
                    0
                } else {
                    ((processing_fee as u128 * (net + tax_after) as u128) / gross_before as u128)
                        as u64
                };
                (net, tax_after, fee, discounted)
            }
            None => (total_amount, tax, processing_fee, tax_lines),
        };

        // Wrap the aggregated values so the invoice/order creation below can use them
        let converted_amount = total_amount;
        let converted_currency = payment_currency;

        let (processing_fee, credit) = self
            .price_credit(
                subscription.user_id,
                subscription.company_id,
                method,
                converted_amount,
                tax,
                processing_fee,
                converted_currency,
            )
            .await?;

        ensure_credit_funded_if_hourly(&subscription, credit.as_ref(), converted_amount, tax)?;

        // Reject payments below the method's configured minimum (gross = net + tax
        // + processing fee). Prevents uneconomic small charges (e.g. Revolut's
        // flat 20c base fee dominating a tiny payment). Enforced here rather than
        // at invoice creation so a quote refuses an uneconomic order at the same
        // point the renewal would.
        let due = converted_amount + tax + processing_fee - credit_amount(credit.as_ref());
        if due > 0 {
            self.pe
                .enforce_min_amount(
                    subscription.company_id,
                    method,
                    CurrencyAmount::from_u64(converted_currency, due),
                )
                .await?;
        }

        Ok(PricedRenewal::Priced {
            quote: RenewalQuote {
                amount: converted_amount,
                tax,
                processing_fee,
                currency: converted_currency,
                time_value,
                rate,
                payment_type,
                tax_lines,
                discount,
                credit,
            },
            subscription,
            user,
        })
    }

    /// Create the provider-side object (Lightning invoice, Revolut order,
    /// on-chain address) and the unsaved [`SubscriptionPayment`] describing it.
    #[allow(clippy::too_many_arguments)]
    async fn build_payment(
        &self,
        subscription_id: u64,
        subscription: &Subscription,
        user: &User,
        method: PaymentMethod,
        mode: &RenewMode,
        payment_type: SubscriptionPaymentType,
        converted_amount: u64,
        converted_currency: Currency,
        tax: u64,
        processing_fee: u64,
        rate: f32,
        time_value: u64,
        tax_summary: &lnvps_api_common::TaxSummary,
        tax_evidence: Option<serde_json::Value>,
        tax_breakdown: Option<serde_json::Value>,
        source: RenewalSource,
        credit: Option<&AppliedCredit>,
        pending: &mut Option<PendingCharge>,
    ) -> Result<SubscriptionPayment> {
        if credit_covers(credit, converted_amount, tax) {
            info!("Credit fully funds subscription {subscription_id} payment: no invoice");
            let new_id: [u8; 32] = rand::random();
            return Ok(SubscriptionPayment {
                renewal_source: Some(source),
                id: new_id.to_vec(),
                subscription_id,
                user_id: subscription.user_id,
                created: Utc::now(),
                expires: Utc::now().add(Duration::from_secs(600)),
                amount: converted_amount,
                currency: converted_currency.to_string(),
                payment_method: method,
                payment_type,
                external_data: CREDIT_FUNDED_MARKER.into(),
                external_id: None,
                is_paid: false,
                rate,
                time_value: if time_value > 0 {
                    Some(time_value)
                } else {
                    None
                },
                metadata: None,
                tax,
                processing_fee,
                paid_at: None,
                tax_rate: tax_summary.rate,
                tax_country_code: tax_summary.country_code.clone(),
                tax_treatment: tax_summary.treatment.clone(),
                tax_evidence,
                tax_breakdown,
                refunded_payment_id: None,
                status: Default::default(),
            });
        }
        let credit_covered = credit_amount(credit);
        if self
            .wants_gateway_saved(subscription.company_id, method, mode)
            .await
            && let Some(saved) = self
                .gateway_saved_method(
                    subscription.company_id,
                    user.id,
                    method,
                    match mode {
                        RenewMode::Saved { method_id } => *method_id,
                        _ => None,
                    },
                )
                .await?
        {
            ensure!(
                converted_currency != Currency::BTC,
                "Cannot charge a card in BTC"
            );
            let description = format!("Subscription {payment_type:?}: {}", subscription.name);
            ensure!(
                payment_type != SubscriptionPaymentType::Refund,
                "Cannot create an invoice for a refund"
            );
            let payment_id: [u8; 32] = rand::random();
            *pending = Some(PendingCharge {
                kind: ChargeKind::Gateway(saved),
                company_id: subscription.company_id,
                method,
                subscription_id,
                user_id: subscription.user_id,
                payment_type,
                amount: converted_amount + tax + processing_fee - credit_covered,
                tax,
                currency: converted_currency.to_string(),
                description,
            });
            return Ok(SubscriptionPayment {
                renewal_source: Some(source),
                id: payment_id.to_vec(),
                subscription_id,
                user_id: subscription.user_id,
                created: Utc::now(),
                expires: Utc::now().add(Duration::from_secs(CARD_EXPIRE_SECS.into())),
                amount: converted_amount,
                currency: converted_currency.to_string(),
                payment_method: method,
                payment_type,
                external_data: gateway_card::GATEWAY_CARD_EXTERNAL_DATA.into(),
                external_id: None,
                is_paid: false,
                rate,
                time_value: if time_value > 0 {
                    Some(time_value)
                } else {
                    None
                },
                metadata: None,
                tax,
                processing_fee,
                paid_at: None,
                tax_rate: tax_summary.rate,
                tax_country_code: tax_summary.country_code.clone(),
                tax_treatment: tax_summary.treatment.clone(),
                tax_evidence,
                tax_breakdown,
                refunded_payment_id: None,
                status: Default::default(),
            });
        }
        if matches!(method, PaymentMethod::Revolut | PaymentMethod::Stripe)
            && let Some(order) = self
                .gateway_card_order(
                    subscription.company_id,
                    method,
                    mode,
                    user,
                    subscription_id,
                    payment_type,
                    converted_amount + tax + processing_fee - credit_covered,
                    tax,
                    &converted_currency.to_string(),
                    format!("Subscription {payment_type:?}: {}", subscription.name),
                )
                .await?
        {
            return Ok(SubscriptionPayment {
                renewal_source: Some(source),
                id: order.payment_id,
                subscription_id,
                user_id: subscription.user_id,
                created: Utc::now(),
                expires: Utc::now().add(Duration::from_secs(CARD_EXPIRE_SECS as u64)),
                amount: converted_amount,
                currency: converted_currency.to_string(),
                payment_method: method,
                payment_type,
                external_data: order.external_data.into(),
                external_id: Some(order.external_id),
                is_paid: false,
                rate,
                time_value: if time_value > 0 {
                    Some(time_value)
                } else {
                    None
                },
                metadata: None,
                tax,
                processing_fee,
                paid_at: None,
                tax_rate: tax_summary.rate,
                tax_country_code: tax_summary.country_code.clone(),
                tax_treatment: tax_summary.treatment.clone(),
                tax_evidence,
                tax_breakdown,
                refunded_payment_id: None,
                status: Default::default(),
            });
        }
        Ok(match method {
            PaymentMethod::Gateway => bail!("Gateway is not a payment method"),
            PaymentMethod::Lightning => {
                ensure!(
                    converted_currency == Currency::BTC,
                    "Lightning payment must be in BTC"
                );
                const INVOICE_EXPIRE: u64 = 600;
                let invoice_amount = round_msat_to_sat(converted_amount + tax - credit_covered);
                let desc = match payment_type {
                    SubscriptionPaymentType::Purchase => {
                        format!("Subscription purchase: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Renewal => {
                        format!("Subscription renewal: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Upgrade => {
                        format!("Subscription upgrade: {}", subscription.name)
                    }
                    SubscriptionPaymentType::AddonChange => {
                        format!("Subscription add-ons: {}", subscription.name)
                    }
                    // Refunds are recorded, never invoiced: nothing here creates
                    // one, and an invoice for money we owe the customer would be
                    // nonsense. Kept explicit so a future path that does reach
                    // here is a compile error rather than a mislabelled invoice.
                    SubscriptionPaymentType::Refund => {
                        bail!("Cannot create an invoice for a refund")
                    }
                };

                info!(
                    "Creating invoice for subscription {} for {} sats ({} sats from credit)",
                    subscription_id,
                    invoice_amount / 1000,
                    credit_covered / 1000
                );

                let invoice = self
                    .new_lightning_invoice(
                        subscription.company_id,
                        LightningInvoiceSpec {
                            subscription_id,
                            user_id: subscription.user_id,
                            payment_type,
                            amount_msat: invoice_amount,
                            tax_msat: tax,
                            description: desc,
                            expires_in_secs: INVOICE_EXPIRE as u32,
                        },
                    )
                    .await?;

                SubscriptionPayment {
                    renewal_source: Some(source),
                    id: invoice.payment_id,
                    subscription_id,
                    user_id: subscription.user_id,
                    created: Utc::now(),
                    expires: Utc::now().add(Duration::from_secs(INVOICE_EXPIRE)),
                    amount: converted_amount,
                    currency: converted_currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: invoice.bolt11.into(),
                    external_id: invoice.external_id,
                    is_paid: false,
                    rate,
                    time_value: if time_value > 0 {
                        Some(time_value)
                    } else {
                        None
                    },
                    metadata: None,
                    tax,
                    processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::Revolut => {
                let rev = if let Some(r) = &self.revolut {
                    r
                } else {
                    bail!("Revolut not configured")
                };
                ensure!(
                    converted_currency != Currency::BTC,
                    "Cannot create Revolut orders for BTC currency"
                );

                let desc = match payment_type {
                    SubscriptionPaymentType::Purchase => {
                        format!("Subscription purchase: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Renewal => {
                        format!("Subscription renewal: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Upgrade => {
                        format!("Subscription upgrade: {}", subscription.name)
                    }
                    SubscriptionPaymentType::AddonChange => {
                        format!("Subscription add-ons: {}", subscription.name)
                    }
                    // Refunds are recorded, never invoiced: nothing here creates
                    // one, and an invoice for money we owe the customer would be
                    // nonsense. Kept explicit so a future path that does reach
                    // here is a compile error rather than a mislabelled invoice.
                    SubscriptionPaymentType::Refund => {
                        bail!("Cannot create an invoice for a refund")
                    }
                };

                let external_amount = converted_amount + tax + processing_fee - credit_covered;
                let order_amount = CurrencyAmount::from_u64(converted_currency, external_amount);
                let (external_id, raw_data) = match &mode {
                    RenewMode::Saved { method_id } => {
                        let method = self.revolut_payment_method(user.id, *method_id).await?;
                        let customer_id: String = method
                            .external_customer_id
                            .clone()
                            .ok_or_else(|| anyhow::anyhow!("Revolut method missing customer id"))?
                            .into();
                        let payment_method_id: String = method.external_id.clone().into();
                        *pending = Some(PendingCharge {
                            kind: ChargeKind::Revolut {
                                customer_id,
                                payment_method_id,
                                order_amount,
                            },
                            company_id: subscription.company_id,
                            method: PaymentMethod::Revolut,
                            subscription_id,
                            user_id: subscription.user_id,
                            payment_type,
                            amount: external_amount,
                            tax,
                            currency: converted_currency.to_string(),
                            description: desc.clone(),
                        });
                        (None, gateway_card::GATEWAY_CARD_EXTERNAL_DATA.to_string())
                    }
                    RenewMode::FixedFloat { .. } => {
                        bail!("A coin cannot be used with this payment method")
                    }
                    RenewMode::Interactive { save_card } => {
                        let (id, raw) = self
                            .create_revolut_order(
                                rev,
                                &subscription,
                                &user,
                                payment_type,
                                &desc,
                                order_amount,
                                *save_card,
                            )
                            .await?;
                        (Some(id), raw)
                    }
                };

                let new_id: [u8; 32] = rand::random();
                SubscriptionPayment {
                    renewal_source: Some(source),
                    id: new_id.to_vec(),
                    subscription_id,
                    user_id: subscription.user_id,
                    created: Utc::now(),
                    expires: Utc::now().add(Duration::from_secs(CARD_EXPIRE_SECS.into())),
                    amount: converted_amount,
                    currency: converted_currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: raw_data.into(),
                    external_id,
                    is_paid: false,
                    rate,
                    time_value: if time_value > 0 {
                        Some(time_value)
                    } else {
                        None
                    },
                    metadata: None,
                    tax,
                    processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::OnChain => {
                ensure!(
                    converted_currency == Currency::BTC,
                    "On-chain payment must be in BTC"
                );
                // On-chain payments need time for the tx to be broadcast and
                // confirmed; hold the quoted rate for longer than Lightning.
                const ONCHAIN_EXPIRE: u64 = 3600;
                let invoice_amount = round_msat_to_sat(converted_amount + tax - credit_covered);
                let desc = match payment_type {
                    SubscriptionPaymentType::Purchase => {
                        format!("Subscription purchase: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Renewal => {
                        format!("Subscription renewal: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Upgrade => {
                        format!("Subscription upgrade: {}", subscription.name)
                    }
                    SubscriptionPaymentType::AddonChange => {
                        format!("Subscription add-ons: {}", subscription.name)
                    }
                    // Refunds are recorded, never invoiced: nothing here creates
                    // one, and an invoice for money we owe the customer would be
                    // nonsense. Kept explicit so a future path that does reach
                    // here is a compile error rather than a mislabelled invoice.
                    SubscriptionPaymentType::Refund => {
                        bail!("Cannot create an invoice for a refund")
                    }
                };

                let new_id: [u8; 32] = rand::random();
                let address = self
                    .new_onchain_address(
                        invoice_amount,
                        desc,
                        hex::encode(new_id),
                        &CryptoContext::payment(
                            subscription.company_id,
                            new_id,
                            subscription.user_id,
                            subscription_id,
                            payment_type,
                            tax,
                        ),
                    )
                    .await?;

                SubscriptionPayment {
                    renewal_source: Some(source),
                    id: new_id.to_vec(),
                    subscription_id,
                    user_id: subscription.user_id,
                    created: Utc::now(),
                    expires: Utc::now().add(Duration::from_secs(ONCHAIN_EXPIRE)),
                    amount: converted_amount,
                    currency: converted_currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: address.address.into(),
                    external_id: address.external_id,
                    is_paid: false,
                    rate,
                    time_value: if time_value > 0 {
                        Some(time_value)
                    } else {
                        None
                    },
                    metadata: None,
                    tax,
                    processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::FixedFloat | PaymentMethod::Scruple => {
                let desc = match payment_type {
                    SubscriptionPaymentType::Purchase => {
                        format!("Subscription purchase: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Renewal => {
                        format!("Subscription renewal: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Upgrade => {
                        format!("Subscription upgrade: {}", subscription.name)
                    }
                    SubscriptionPaymentType::AddonChange => {
                        format!("Subscription add-ons: {}", subscription.name)
                    }
                    SubscriptionPaymentType::Refund => {
                        bail!("Cannot create an invoice for a refund")
                    }
                };
                let receive_amount =
                    round_msat_to_sat(converted_amount + tax + processing_fee - credit_covered);
                let new_id: [u8; 32] = rand::random();
                let order = self
                    .new_coin_order(
                        method,
                        subscription.company_id,
                        subscription.user_id,
                        new_id,
                        mode,
                        converted_currency,
                        receive_amount,
                        desc,
                        &CryptoContext::payment(
                            subscription.company_id,
                            new_id,
                            subscription.user_id,
                            subscription_id,
                            payment_type,
                            tax,
                        ),
                    )
                    .await?;

                SubscriptionPayment {
                    renewal_source: Some(source),
                    id: new_id.to_vec(),
                    subscription_id,
                    user_id: subscription.user_id,
                    created: Utc::now(),
                    expires: order.expires,
                    amount: converted_amount,
                    currency: converted_currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: order.external_data.into(),
                    external_id: order.external_id,
                    is_paid: false,
                    rate,
                    time_value: if time_value > 0 {
                        Some(time_value)
                    } else {
                        None
                    },
                    metadata: None,
                    tax,
                    processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::Paypal => bail!("PayPal not implemented"),
            PaymentMethod::Stripe => bail!("Stripe not implemented"),
        })
    }

    /// The credit to apply to a bill of `gross` in `currency`: the user's
    /// unreserved balance, converted and clamped. `None` unless opted in.
    async fn quote_credit(
        &self,
        user_id: u64,
        gross: u64,
        currency: Currency,
    ) -> Result<Option<AppliedCredit>> {
        let credits = self.db.list_account_credits(user_id).await?;
        if !credits.iter().any(|c| c.auto_apply) || gross == 0 {
            return Ok(None);
        }
        let mut spendable = Vec::new();
        for c in credits {
            let reserved = self
                .db
                .get_account_credit_reserved(user_id, &c.currency)
                .await?;
            let available = c.balance.saturating_sub(reserved);
            if available > 0 {
                spendable.push((c.currency, available));
            }
        }
        spendable.sort_by_key(|(c, _)| *c != currency.to_string());
        let mut parts: Vec<CreditPart> = Vec::new();
        let mut left = gross;
        for (balance_currency, available) in spendable {
            if left == 0 {
                break;
            }
            let base_currency = Currency::from_str(&balance_currency)
                .map_err(|_| anyhow::anyhow!("Invalid credit currency"))?;
            let converted = if base_currency == currency {
                available
            } else {
                self.pe
                    .convert_currency(CurrencyAmount::from_u64(base_currency, available), currency)
                    .await?
                    .value()
            };
            let applied = converted.min(left);
            if applied == 0 {
                continue;
            }
            let base_amount = if base_currency == currency {
                applied
            } else {
                ((applied as u128 * available as u128) / converted as u128) as u64
            }
            .min(available);
            left -= applied;
            parts.push(CreditPart {
                amount: applied,
                base_amount,
                base_currency,
            });
        }
        if parts.is_empty() {
            return Ok(None);
        }
        let first = parts.remove(0);
        Ok(Some(AppliedCredit {
            user_id,
            amount: first.amount + parts.iter().map(|p| p.amount).sum::<u64>(),
            currency,
            base_amount: first.base_amount,
            base_currency: first.base_currency,
            extra: parts,
        }))
    }

    /// Apply the user's credit to a bill of `net + tax`, returning the
    /// processing fee on what is still collected and the credit. When the
    /// remainder would fall below the method's minimum, less credit is used so
    /// the remainder meets it.
    #[allow(clippy::too_many_arguments)]
    async fn price_credit(
        &self,
        user_id: u64,
        company_id: u64,
        method: PaymentMethod,
        net: u64,
        tax: u64,
        fee: u64,
        currency: Currency,
    ) -> Result<(u64, Option<AppliedCredit>)> {
        let billable = net + tax;
        let Some(mut credit) = self.quote_credit(user_id, billable, currency).await? else {
            return Ok((fee, None));
        };
        let due = |covered: u64| {
            let collected = billable - covered;
            collected + scale_fee(fee, collected, billable)
        };
        let min = self.pe.min_amount_in(company_id, method, currency).await?;
        let remainder = due(credit.amount);
        if remainder > 0 && remainder < min {
            let shortfall = min - remainder;
            if shortfall >= credit.amount {
                return Ok((fee, None));
            }
            credit.reduce_to(credit.amount - shortfall);
        }
        Ok((
            scale_fee(fee, billable - credit.amount, billable),
            Some(credit),
        ))
    }

    /// Price the credit for an upgrade quote of `vm_id`, as
    /// [`Self::create_vm_upgrade_payment`] will.
    pub async fn quote_vm_upgrade_credit(
        &self,
        vm_id: u64,
        method: PaymentMethod,
        net: u64,
        tax: u64,
        fee: u64,
        currency: Currency,
    ) -> Result<(u64, Option<AppliedCredit>)> {
        let vm = self.db.get_vm(vm_id).await?;
        let line_item = self
            .db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let subscription = self.db.get_subscription(line_item.subscription_id).await?;
        self.price_credit(
            vm.user_id,
            subscription.company_id,
            method,
            net,
            tax,
            fee,
            currency,
        )
        .await
    }

    async fn reserve_credit(&self, credit: Option<&AppliedCredit>) -> Result<Vec<u64>> {
        let Some(c) = credit else {
            return Ok(Vec::new());
        };
        let mut held = Vec::new();
        for part in c.parts() {
            let reserved = self
                .db
                .reserve_account_credit(&lnvps_db::AccountCreditDebit {
                    user_id: c.user_id,
                    amount: part.base_amount,
                    currency: part.base_currency.to_string(),
                    payment_amount: part.amount,
                    expires: credit_hold_expiry(),
                    ..Default::default()
                })
                .await?;
            match reserved {
                Some(id) => held.push(id),
                None => {
                    self.release_credit(held).await;
                    return Err(anyhow::anyhow!(
                        "Account credit balance changed, please try again"
                    ));
                }
            }
        }
        Ok(held)
    }

    pub(crate) async fn release_credit(&self, reservations: Vec<u64>) {
        for id in reservations {
            if let Err(e) = self.db.release_account_credit_debit(id).await {
                warn!("Failed to release account credit reservation {id}: {e}");
            }
        }
    }

    pub(crate) async fn attach_credit(
        &self,
        reservations: &[u64],
        payment: &SubscriptionPayment,
    ) -> Result<()> {
        for id in reservations {
            self.db
                .attach_account_credit_debit(*id, &payment.id, payment.expires)
                .await?;
        }
        Ok(())
    }

    /// Spend the credit on a payment with no external invoice and run the
    /// settlement funnel.
    async fn settle_if_credit_funded(&self, payment: &mut SubscriptionPayment) -> Result<()> {
        if payment.external_data.as_str() != CREDIT_FUNDED_MARKER {
            return Ok(());
        }
        let held = self
            .db
            .list_account_credit_debits_by_payment(&payment.id)
            .await?;
        ensure!(!held.is_empty(), "Credit-funded payment has no credit held");
        self.complete_payment(payment).await?;
        *payment = self.db.get_subscription_payment(&payment.id).await?;
        ensure!(
            payment.is_paid,
            "Account credit no longer covers payment {}",
            hex::encode(&payment.id)
        );
        Ok(())
    }

    /// Resolve a discount code for an order, in the payment currency.
    ///
    /// Returns `Ok(None)` when no code was supplied. An unusable code is an
    /// error: the customer typed it, so silently charging full price would be
    /// worse than telling them it did not work.
    #[allow(clippy::too_many_arguments)]
    async fn quote_discount(
        &self,
        code: Option<String>,
        subscription: &Subscription,
        line_items: &[SubscriptionLineItem],
        intervals: u32,
        net_amount: u64,
        currency: Currency,
        payment_type: SubscriptionPaymentType,
    ) -> Result<Option<lnvps_api_common::AppliedDiscount>> {
        if code.is_none() {
            return Ok(None);
        }
        // Resolve every line with the properties of the product it bills for,
        // so a rule can target a plan, a machine size, a region or a product
        // type without the engine having to guess which single one of them the
        // order "is".
        let items = lnvps_api_common::OrderLineItem::resolve_all(&self.db, line_items).await;

        self.pe
            .quote_discount(&lnvps_api_common::DiscountOrder {
                code,
                user_id: subscription.user_id,
                company_id: subscription.company_id,
                amount: net_amount,
                currency,
                base_currency: Currency::from_str(&subscription.currency)
                    .map_err(|_| anyhow::anyhow!("Invalid subscription currency"))?,
                intervals: intervals as u64,
                interval_type: subscription.interval_type,
                // A purchase is the subscription's first payment; renewals and
                // upgrades are not new orders.
                is_new: payment_type == SubscriptionPaymentType::Purchase,
                items,
            })
            .await
    }

    async fn price_to_payment(
        &self,
        vm_id: u64,
        method: PaymentMethod,
        price: CostResult,
    ) -> Result<SubscriptionPayment> {
        self.price_to_payment_with_type(
            vm_id,
            method,
            price,
            SubscriptionPaymentType::Renewal,
            None,
            RenewMode::Interactive { save_card: false },
            false,
        )
        .await
    }

    async fn price_to_payment_with_type(
        &self,
        vm_id: u64,
        method: PaymentMethod,
        price: CostResult,
        payment_type: SubscriptionPaymentType,
        metadata: Option<serde_json::Value>,
        mode: RenewMode,
        apply_credit: bool,
    ) -> Result<SubscriptionPayment> {
        let (subscription_id, user_id, desc) = match &price {
            CostResult::Existing(_) => (0, 0, String::new()),
            CostResult::New(p) => {
                let vm = self.db.get_vm(vm_id).await?;
                let line_item = self
                    .db
                    .get_subscription_line_item(vm.subscription_line_item_id)
                    .await?;
                let desc = match payment_type {
                    SubscriptionPaymentType::Renewal => {
                        format!("VM renewal {vm_id} to {}", p.new_expiry)
                    }
                    SubscriptionPaymentType::Upgrade => format!("VM upgrade {vm_id}"),
                    SubscriptionPaymentType::AddonChange => format!("VM add-ons {vm_id}"),
                    SubscriptionPaymentType::Purchase => format!("VM purchase {vm_id}"),
                    // A refund is recorded against an existing payment, never
                    // priced and invoiced like a sale.
                    SubscriptionPaymentType::Refund => {
                        bail!("Cannot create a payment request for a refund")
                    }
                };
                (line_item.subscription_id, vm.user_id, desc)
            }
        };
        self.price_to_payment_for_subscription(
            subscription_id,
            user_id,
            desc,
            method,
            price,
            payment_type,
            metadata,
            mode,
            apply_credit,
        )
        .await
    }

    /// Turn a priced [`CostResult`] into a [`SubscriptionPayment`] against an
    /// arbitrary subscription.
    ///
    /// The product-agnostic core of [`Self::price_to_payment_with_type`]: it
    /// needs only the subscription, the paying user and a description, so it
    /// serves VMs, managed apps and anything else billed as a subscription.
    #[allow(clippy::too_many_arguments)]
    async fn price_to_payment_for_subscription(
        &self,
        subscription_id: u64,
        user_id: u64,
        desc: String,
        method: PaymentMethod,
        price: CostResult,
        payment_type: SubscriptionPaymentType,
        metadata: Option<serde_json::Value>,
        mode: RenewMode,
        apply_credit: bool,
    ) -> Result<SubscriptionPayment> {
        let mut p = match price {
            CostResult::Existing(p) => return Ok(p),
            CostResult::New(p) => p,
        };
        let subscription = self.db.get_subscription(subscription_id).await?;
        let credit = if apply_credit {
            let (fee, credit) = self
                .price_credit(
                    user_id,
                    subscription.company_id,
                    method,
                    p.amount,
                    p.tax,
                    p.processing_fee,
                    p.currency,
                )
                .await?;
            p.processing_fee = fee;
            credit
        } else {
            None
        };
        ensure_credit_funded_if_hourly(&subscription, credit.as_ref(), p.amount, p.tax)?;
        let reservation = self.reserve_credit(credit.as_ref()).await?;
        let mut pending: Option<PendingCharge> = None;
        let built = self
            .build_priced_payment(
                subscription_id,
                user_id,
                desc,
                method,
                &p,
                payment_type,
                metadata,
                &mode,
                credit.as_ref(),
                &mut pending,
            )
            .await;
        let mut payment = self
            .persist_and_charge(built, pending.take(), reservation)
            .await?;
        self.settle_if_credit_funded(&mut payment).await?;

        // For saved-method payments, charge on the spot and wait for
        // settlement before returning.
        self.collect_saved_payment(payment, &mode).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_priced_payment(
        &self,
        subscription_id: u64,
        user_id: u64,
        desc: String,
        method: PaymentMethod,
        p: &NewPaymentInfo,
        payment_type: SubscriptionPaymentType,
        metadata: Option<serde_json::Value>,
        mode: &RenewMode,
        credit: Option<&AppliedCredit>,
        pending: &mut Option<PendingCharge>,
    ) -> Result<SubscriptionPayment> {
        // Record the tax values on the payment. Single line item, so the
        // breakdown has exactly one entry.
        let tax_lines = vec![p.tax_details.to_line(p.amount)];
        let tax_summary = lnvps_api_common::summarize_tax_lines(&tax_lines);
        let tax_breakdown = serde_json::to_value(&tax_lines).ok();
        let tax_evidence = Some(p.tax_details.evidence_json());
        if credit_covers(credit, p.amount, p.tax) {
            info!("Credit fully funds subscription {subscription_id} payment: no invoice");
            let new_id: [u8; 32] = rand::random();
            return Ok(SubscriptionPayment {
                // Every caller here is a customer action (renew, upgrade, purchase);
                // worker-initiated renewals go through renew_subscription_inner.
                renewal_source: Some(RenewalSource::Manual),
                id: new_id.to_vec(),
                subscription_id,
                user_id,
                created: Utc::now(),
                expires: Utc::now().add(Duration::from_secs(600)),
                amount: p.amount,
                currency: p.currency.to_string(),
                payment_method: method,
                payment_type,
                external_data: CREDIT_FUNDED_MARKER.into(),
                external_id: None,
                is_paid: false,
                rate: p.rate.rate,
                time_value: Some(p.time_value),
                metadata,
                tax: p.tax,
                processing_fee: p.processing_fee,
                paid_at: None,
                tax_rate: tax_summary.rate,
                tax_country_code: tax_summary.country_code.clone(),
                tax_treatment: tax_summary.treatment.clone(),
                tax_evidence,
                tax_breakdown,
                refunded_payment_id: None,
                status: Default::default(),
            });
        }
        let credit_covered = credit_amount(credit);
        let priced_company_id = self.db.get_subscription(subscription_id).await?.company_id;
        if matches!(method, PaymentMethod::Revolut | PaymentMethod::Stripe) {
            let user = self.db.get_user(user_id).await?;
            if let Some(order) = self
                .gateway_card_order(
                    priced_company_id,
                    method,
                    mode,
                    &user,
                    subscription_id,
                    payment_type,
                    p.amount + p.tax + p.processing_fee - credit_covered,
                    p.tax,
                    &p.currency.to_string(),
                    desc.clone(),
                )
                .await?
            {
                return Ok(SubscriptionPayment {
                    renewal_source: Some(RenewalSource::Manual),
                    id: order.payment_id,
                    subscription_id,
                    user_id,
                    created: Utc::now(),
                    expires: Utc::now().add(Duration::from_secs(CARD_EXPIRE_SECS as u64)),
                    amount: p.amount,
                    currency: p.currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: order.external_data.into(),
                    external_id: Some(order.external_id),
                    is_paid: false,
                    rate: p.rate.rate,
                    time_value: Some(p.time_value),
                    metadata,
                    tax: p.tax,
                    processing_fee: p.processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence,
                    tax_breakdown,
                    refunded_payment_id: None,
                    status: Default::default(),
                });
            }
        }
        Ok(match method {
            PaymentMethod::Gateway => bail!("Gateway is not a payment method"),
            PaymentMethod::Lightning => {
                ensure!(
                    p.currency == Currency::BTC,
                    "Cannot create invoices for non-BTC currency"
                );
                const INVOICE_EXPIRE: u64 = 600;
                let total_amount = round_msat_to_sat(p.amount + p.tax - credit_covered);
                info!(
                    "Creating invoice for subscription {subscription_id} for {} sats ({} sats from credit)",
                    total_amount / 1000,
                    credit_covered / 1000
                );
                let invoice = self
                    .new_lightning_invoice(
                        priced_company_id,
                        LightningInvoiceSpec {
                            subscription_id,
                            user_id,
                            payment_type,
                            amount_msat: total_amount,
                            tax_msat: p.tax,
                            description: desc,
                            expires_in_secs: INVOICE_EXPIRE as u32,
                        },
                    )
                    .await?;
                SubscriptionPayment {
                    // Every caller here is a customer action (renew, upgrade, purchase);
                    // worker-initiated renewals go through renew_subscription_inner.
                    renewal_source: Some(RenewalSource::Manual),
                    id: invoice.payment_id,
                    subscription_id,
                    user_id,
                    created: Utc::now(),
                    expires: Utc::now().add(Duration::from_secs(INVOICE_EXPIRE)),
                    amount: p.amount,
                    currency: p.currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: invoice.bolt11.into(),
                    external_id: invoice.external_id,
                    is_paid: false,
                    rate: p.rate.rate,
                    time_value: Some(p.time_value),
                    metadata,
                    tax: p.tax,
                    processing_fee: p.processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::Revolut => {
                let rev = if let Some(r) = &self.revolut {
                    r
                } else {
                    bail!("Revolut not configured")
                };
                ensure!(
                    p.currency != Currency::BTC,
                    "Cannot create revolut orders for BTC currency"
                );
                let subscription = self.db.get_subscription(subscription_id).await?;
                let user = self.db.get_user(user_id).await?;
                let external_amount = p.amount + p.tax + p.processing_fee - credit_covered;
                let order_amount = CurrencyAmount::from_u64(p.currency, external_amount);
                let (external_id, raw_data) = match &mode {
                    RenewMode::Saved { method_id } => {
                        // Merchant-initiated off-session charge against a
                        // saved Revolut card (e.g. for an upgrade paid with
                        // a saved method) — no customer interaction.
                        let method = self.revolut_payment_method(user.id, *method_id).await?;
                        let customer_id: String = method
                            .external_customer_id
                            .clone()
                            .ok_or_else(|| anyhow::anyhow!("Revolut method missing customer id"))?
                            .into();
                        let payment_method_id: String = method.external_id.clone().into();
                        *pending = Some(PendingCharge {
                            kind: ChargeKind::Revolut {
                                customer_id,
                                payment_method_id,
                                order_amount,
                            },
                            company_id: priced_company_id,
                            method: PaymentMethod::Revolut,
                            subscription_id,
                            user_id,
                            payment_type,
                            amount: external_amount,
                            tax: p.tax,
                            currency: p.currency.to_string(),
                            description: desc.clone(),
                        });
                        (None, gateway_card::GATEWAY_CARD_EXTERNAL_DATA.to_string())
                    }
                    RenewMode::FixedFloat { .. } => {
                        bail!("A coin cannot be used with this payment method")
                    }
                    RenewMode::Interactive { save_card } => {
                        let (id, raw) = self
                            .create_revolut_order(
                                rev,
                                &subscription,
                                &user,
                                payment_type,
                                &desc,
                                order_amount,
                                *save_card,
                            )
                            .await?;
                        (Some(id), raw)
                    }
                };
                let new_id: [u8; 32] = rand::random();
                SubscriptionPayment {
                    // Every caller here is a customer action (renew, upgrade, purchase);
                    // worker-initiated renewals go through renew_subscription_inner.
                    renewal_source: Some(RenewalSource::Manual),
                    id: new_id.to_vec(),
                    subscription_id,
                    user_id,
                    created: Utc::now(),
                    expires: Utc::now().add(Duration::from_secs(CARD_EXPIRE_SECS.into())),
                    amount: p.amount,
                    currency: p.currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: raw_data.into(),
                    external_id,
                    is_paid: false,
                    rate: p.rate.rate,
                    time_value: Some(p.time_value),
                    metadata,
                    tax: p.tax,
                    processing_fee: p.processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::OnChain => {
                ensure!(
                    p.currency == Currency::BTC,
                    "Cannot create on-chain payments for non-BTC currency"
                );
                const ONCHAIN_EXPIRE: u64 = 3600;
                let total_amount = round_msat_to_sat(p.amount + p.tax - credit_covered);
                info!(
                    "Creating on-chain address for subscription {subscription_id} for {} sats ({} sats from credit)",
                    total_amount / 1000,
                    credit_covered / 1000
                );
                let new_id: [u8; 32] = rand::random();
                let address = self
                    .new_onchain_address(
                        total_amount,
                        desc,
                        hex::encode(new_id),
                        &CryptoContext::payment(
                            priced_company_id,
                            new_id,
                            user_id,
                            subscription_id,
                            payment_type,
                            p.tax,
                        ),
                    )
                    .await?;
                SubscriptionPayment {
                    // Every caller here is a customer action (renew, upgrade, purchase);
                    // worker-initiated renewals go through renew_subscription_inner.
                    renewal_source: Some(RenewalSource::Manual),
                    id: new_id.to_vec(),
                    subscription_id,
                    user_id,
                    created: Utc::now(),
                    expires: Utc::now().add(Duration::from_secs(ONCHAIN_EXPIRE)),
                    amount: p.amount,
                    currency: p.currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: address.address.into(),
                    external_id: address.external_id,
                    is_paid: false,
                    rate: p.rate.rate,
                    time_value: Some(p.time_value),
                    metadata,
                    tax: p.tax,
                    processing_fee: p.processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::FixedFloat | PaymentMethod::Scruple => {
                let receive_amount =
                    round_msat_to_sat(p.amount + p.tax + p.processing_fee - credit_covered);
                let new_id: [u8; 32] = rand::random();
                let company_id = self.db.get_subscription(subscription_id).await?.company_id;
                let order = self
                    .new_coin_order(
                        method,
                        company_id,
                        user_id,
                        new_id,
                        mode,
                        p.currency,
                        receive_amount,
                        desc,
                        &CryptoContext::payment(
                            company_id,
                            new_id,
                            user_id,
                            subscription_id,
                            payment_type,
                            p.tax,
                        ),
                    )
                    .await?;
                SubscriptionPayment {
                    renewal_source: Some(RenewalSource::Manual),
                    id: new_id.to_vec(),
                    subscription_id,
                    user_id,
                    created: Utc::now(),
                    expires: order.expires,
                    amount: p.amount,
                    currency: p.currency.to_string(),
                    payment_method: method,
                    payment_type,
                    external_data: order.external_data.into(),
                    external_id: order.external_id,
                    is_paid: false,
                    rate: p.rate.rate,
                    time_value: Some(p.time_value),
                    metadata,
                    tax: p.tax,
                    processing_fee: p.processing_fee,
                    paid_at: None,
                    tax_rate: tax_summary.rate,
                    tax_country_code: tax_summary.country_code.clone(),
                    tax_treatment: tax_summary.treatment.clone(),
                    tax_evidence: tax_evidence.clone(),
                    tax_breakdown: tax_breakdown.clone(),
                    refunded_payment_id: None,
                    status: Default::default(),
                }
            }
            PaymentMethod::Paypal => bail!("PayPal not implemented"),
            PaymentMethod::Stripe => {
                bail!("Stripe payment creation not yet implemented")
            }
        })
    }

    /// The user's default usable (enabled, non-expired) saved payment method,
    /// across all providers. Methods are ordered default-first.
    pub async fn default_payment_method(&self, user_id: u64) -> Result<UserPaymentMethod> {
        let now = Utc::now();
        let (year, month) = (now.year() as u16, now.month() as u16);
        self.db
            .list_user_payment_methods(user_id, None)
            .await?
            .into_iter()
            .find(|pm| pm.enabled && !pm.is_expired(year, month))
            .ok_or_else(|| anyhow::anyhow!("No usable saved payment method"))
    }

    /// The user's first enabled NWC payment method.
    async fn nwc_payment_method(&self, user_id: u64) -> Result<UserPaymentMethod> {
        self.db
            .list_user_payment_methods(user_id, Some("nwc"))
            .await?
            .into_iter()
            .find(|pm| pm.enabled)
            .ok_or_else(|| anyhow::anyhow!("No NWC payment method configured"))
    }

    async fn has_spendable_credit(&self, user_id: u64) -> Result<bool> {
        let credits = self.db.list_account_credits(user_id).await?;
        Ok(credits.iter().any(|c| c.auto_apply && c.balance > 0))
    }

    pub async fn credit_covers_renewal(&self, sub_id: u64) -> Result<bool> {
        let sub = self.db.get_subscription(sub_id).await?;
        if !self.has_spendable_credit(sub.user_id).await? {
            return Ok(false);
        }
        let quote = self
            .quote_renewal(sub_id, PaymentMethod::Lightning, 1, None)
            .await?;
        Ok(credit_covers(
            quote.credit.as_ref(),
            quote.amount,
            quote.tax,
        ))
    }

    /// Attempt automatic renewal using the user's default saved payment method,
    /// dispatching by provider (NWC Lightning wallet or Revolut card).
    pub async fn auto_renew(&self, sub_id: u64) -> Result<SubscriptionPayment> {
        let sub = self.db.get_subscription(sub_id).await?;

        if self.credit_covers_renewal(sub_id).await? {
            let payment = self
                .renew_subscription_inner(
                    sub_id,
                    PaymentMethod::Lightning,
                    1,
                    RenewMode::default(),
                    None,
                    RenewalSource::Auto,
                )
                .await?;
            info!("Subscription {sub_id} renewed on account credit");
            return Ok(payment);
        }

        let method = match self.default_payment_method(sub.user_id).await {
            Ok(m) => m,
            Err(_) if self.has_spendable_credit(sub.user_id).await? => {
                bail!(
                    "Account credit does not cover the renewal and no saved payment method is set"
                )
            }
            Err(e) => return Err(e),
        };
        match method.provider.as_str() {
            "nwc" => {
                #[cfg(feature = "nostr-nwc")]
                {
                    self.auto_renew_via_nwc(sub_id).await
                }
                #[cfg(not(feature = "nostr-nwc"))]
                {
                    bail!("NWC auto-renewal is not supported by this build")
                }
            }
            "revolut"
                if self
                    .holds_gateway_method(sub.company_id, PaymentMethod::Revolut, &method)
                    .await =>
            {
                self.auto_renew_via_gateway_card(sub_id, PaymentMethod::Revolut)
                    .await
            }
            "stripe"
                if self
                    .holds_gateway_method(sub.company_id, PaymentMethod::Stripe, &method)
                    .await =>
            {
                self.auto_renew_via_gateway_card(sub_id, PaymentMethod::Stripe)
                    .await
            }
            "revolut" => self.auto_renew_via_revolut(sub_id).await,
            other => bail!("No auto-renewal handler for provider {other}"),
        }
    }

    /// Pay an already-created Lightning payment off-session using the user's saved
    /// Nostr Wallet Connect wallet.
    ///
    /// This is payment-type agnostic: the `payment` may be a purchase, renewal or
    /// upgrade — it just settles the Lightning invoice held in `external_data`.
    #[cfg(feature = "nostr-nwc")]
    pub async fn pay_via_nwc(&self, payment: &SubscriptionPayment) -> Result<()> {
        use nostr_sdk::prelude::*;

        ensure!(
            payment.payment_method == PaymentMethod::Lightning,
            "NWC can only pay Lightning payments"
        );
        let nwc_method = self.nwc_payment_method(payment.user_id).await?;
        let nwc_string: String = nwc_method.external_id.clone().into();
        let invoice: String = payment.external_data.clone().into();

        let nwc_uri = NostrWalletConnectUri::from_str(&nwc_string)
            .context("Invalid NWC connection string")?;
        let client = nwc::NostrWalletConnect::new(nwc_uri);
        client.pay_invoice(PayInvoiceRequest::new(invoice)).await?;
        Ok(())
    }

    /// Collect an off-session (saved-method) payment on the spot, then briefly
    /// poll for completion.
    ///
    /// [`RenewMode::Interactive`] payments are paid externally by the customer, so
    /// the payment is returned unchanged (pending). For [`RenewMode::Saved`] the
    /// charge is submitted immediately — Lightning via the saved NWC wallet;
    /// Revolut saved-card charges were already issued during order creation — then
    /// the payment is polled for up to `saved_payment_settle_timeout` while the
    /// asynchronous settlement (LN invoice listener / Revolut webhook) marks it
    /// paid. A still-pending payment is returned as-is; an immediate charge
    /// failure propagates as an error, leaving the payment unpaid.
    async fn collect_saved_payment(
        &self,
        payment: SubscriptionPayment,
        mode: &RenewMode,
    ) -> Result<SubscriptionPayment> {
        if !matches!(mode, RenewMode::Saved { .. }) || payment.is_paid {
            return Ok(payment);
        }

        // Submit the on-the-spot charge for providers that settle after creation.
        if payment.payment_method == PaymentMethod::Lightning {
            #[cfg(feature = "nostr-nwc")]
            {
                self.pay_via_nwc(&payment).await?;
            }
            #[cfg(not(feature = "nostr-nwc"))]
            {
                bail!("NWC payments are not supported by this build");
            }
        }

        // Poll for settlement, which arrives asynchronously (invoice listener /
        // webhook). Return the latest row whether paid or still pending.
        let deadline = Instant::now() + self.saved_payment_settle_timeout;
        loop {
            let latest = self.db.get_subscription_payment(&payment.id).await?;
            if latest.is_paid || Instant::now() >= deadline {
                return Ok(latest);
            }
            tokio::time::sleep(SAVED_PAYMENT_POLL_INTERVAL).await;
        }
    }

    #[cfg(feature = "nostr-nwc")]
    /// Attempt automatic renewal via the user's saved Nostr Wallet Connect method
    pub async fn auto_renew_via_nwc(&self, sub_id: u64) -> Result<SubscriptionPayment> {
        debug!("Attempting automatic renewal for sub {} via NWC", sub_id);
        // Not `renew_subscription_with_mode`: RenewMode::Saved is also what a
        // customer pressing "renew with my saved wallet" uses, so the mode does
        // not identify the initiator — only this call site does.
        self.renew_subscription_inner(
            sub_id,
            PaymentMethod::Lightning,
            1,
            RenewMode::Saved { method_id: None },
            None,
            RenewalSource::Auto,
        )
        .await
    }

    /// Attempt automatic renewal by charging the user's saved Revolut payment
    /// method off-session (merchant-initiated).
    ///
    /// The charge is submitted immediately; the resulting Revolut order is
    /// completed asynchronously via the `OrderCompleted` webhook (same path as
    /// interactive Revolut payments), which extends the subscription expiry.
    pub async fn auto_renew_via_revolut(&self, sub_id: u64) -> Result<SubscriptionPayment> {
        debug!(
            "Attempting automatic renewal for sub {} via Revolut saved card",
            sub_id
        );
        let payment = self
            .renew_subscription_inner(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
                None,
                RenewalSource::Auto,
            )
            .await?;
        info!(
            "Submitted Revolut off-session auto-renewal charge for sub {}",
            sub_id
        );
        Ok(payment)
    }

    /// Renew a VM using a specific amount
    pub async fn renew_amount(
        &self,
        vm_id: u64,
        amount: CurrencyAmount,
        method: PaymentMethod,
    ) -> Result<SubscriptionPayment> {
        let price = self.pe.get_cost_by_amount(vm_id, amount, method).await?;
        self.price_to_payment(vm_id, method, price).await
    }

    /// Create a VM upgrade payment.
    ///
    /// `mode` controls collection: [`RenewMode::Interactive`] returns an invoice /
    /// checkout for the customer to pay, while [`RenewMode::Saved`] collects a
    /// saved method off-session (merchant-initiated Revolut charge, or NWC wallet
    /// paying the Lightning invoice).
    pub async fn create_vm_upgrade_payment(
        &self,
        vm_id: u64,
        cfg: &UpgradeConfig,
        method: PaymentMethod,
        mode: RenewMode,
    ) -> Result<SubscriptionPayment> {
        let cost_difference = self
            .pe
            .calculate_vm_upgrade_cost(vm_id, cfg, method)
            .await?;

        // create a payment entry for upgrade. Tax + processing fee are computed by
        // the pricing engine as part of the quote (VAT on the net upgrade amount,
        // fee grossed up on net + tax).
        let payment = NewPaymentInfo {
            amount: cost_difference.upgrade.amount.value(),
            currency: cost_difference.upgrade.amount.currency(),
            rate: cost_difference.upgrade.rate,
            time_value: 0, //upgrades dont add time
            new_expiry: Default::default(),
            tax: cost_difference.tax.amount,
            tax_details: cost_difference.tax,
            processing_fee: cost_difference.processing_fee,
        };
        let metadata = serde_json::to_value(cfg)?;

        self.price_to_payment_with_type(
            vm_id,
            method,
            CostResult::New(payment),
            SubscriptionPaymentType::Upgrade,
            Some(metadata),
            mode,
            true,
        )
        .await
    }

    /// Create a payment for resizing a managed app deployment to
    /// `new_multiplier` times the catalog app's base size.
    ///
    /// The prorated cost is quoted by
    /// [`PricingEngine::calculate_app_upgrade_cost`]. The requested multiplier
    /// is recorded in the payment metadata as [`AppUpgradeConfig`]; the resize
    /// is applied by [`AppLineItemHandler::on_payment`] once the payment
    /// settles, so an unpaid upgrade never changes the deployment.
    pub async fn create_app_upgrade_payment(
        &self,
        deployment_id: u64,
        new_multiplier: u32,
        method: PaymentMethod,
        mode: RenewMode,
    ) -> Result<SubscriptionPayment> {
        let quote = self
            .pe
            .calculate_app_upgrade_cost(deployment_id, new_multiplier, method)
            .await?;

        let dep = self.db.get_app_deployment(deployment_id).await?;
        let line_item = self
            .db
            .get_subscription_line_item(dep.subscription_line_item_id)
            .await?;

        let payment = NewPaymentInfo {
            amount: quote.upgrade.amount.value(),
            currency: quote.upgrade.amount.currency(),
            rate: quote.upgrade.rate,
            time_value: 0, // upgrades buy capacity, not time
            new_expiry: Default::default(),
            tax: quote.tax.amount,
            tax_details: quote.tax,
            processing_fee: quote.processing_fee,
        };
        let metadata = serde_json::to_value(AppUpgradeConfig { new_multiplier })?;

        self.price_to_payment_for_subscription(
            line_item.subscription_id,
            dep.user_id,
            format!("App upgrade {deployment_id} to {new_multiplier}x"),
            method,
            CostResult::New(payment),
            SubscriptionPaymentType::Upgrade,
            Some(metadata),
            mode,
            true,
        )
        .await
    }

    pub async fn change_vm_addon(
        &self,
        vm_id: u64,
        kind: VmAddonKind,
        quantity: u32,
        method: PaymentMethod,
        mode: RenewMode,
    ) -> Result<VmAddonChange> {
        let quote = self
            .pe
            .calculate_vm_addon_cost(vm_id, kind, quantity, method)
            .await?;
        if quote.quantity == quote.current {
            return Ok(VmAddonChange::Applied);
        }
        if quote.quantity < quote.current || quote.is_free() {
            self.apply_vm_addon(vm_id, kind, quantity).await?;
            return Ok(VmAddonChange::Applied);
        }
        let vm = self.db.get_vm(vm_id).await?;
        let line_item = self
            .db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let payment = NewPaymentInfo {
            amount: quote.charge.amount.value(),
            currency: quote.charge.amount.currency(),
            rate: quote.charge.rate,
            time_value: 0,
            new_expiry: Default::default(),
            tax: quote.tax.amount,
            tax_details: quote.tax,
            processing_fee: quote.processing_fee,
        };
        let metadata = serde_json::to_value(VmAddonConfig { kind, quantity })?;
        let payment = self
            .price_to_payment_for_subscription(
                line_item.subscription_id,
                vm.user_id,
                format!("VM{vm_id} {kind} add-on x{quantity}"),
                method,
                CostResult::New(payment),
                SubscriptionPaymentType::AddonChange,
                Some(metadata),
                mode,
                true,
            )
            .await?;
        Ok(VmAddonChange::Payment(Box::new(payment)))
    }

    pub async fn apply_vm_addon(&self, vm_id: u64, kind: VmAddonKind, quantity: u32) -> Result<()> {
        let price = self.pe.vm_addon_price(vm_id, kind).await?;
        let vm = self.db.get_vm(vm_id).await?;
        let subscription = self
            .db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await?;
        let amount = self
            .pe
            .vm_addon_interval_amount(&price, quantity, &subscription)
            .await?;
        self.db
            .set_vm_addon(
                vm_id,
                kind,
                quantity,
                amount,
                &format!("VM{vm_id} - {quantity}x {kind}"),
            )
            .await?;
        for mut pending in self.db.list_pending_vm_subscription_payments(vm_id).await? {
            if pending.payment_type == SubscriptionPaymentType::Renewal {
                pending.expires = Utc::now();
                self.db.update_subscription_payment(&pending).await?;
            }
        }
        if kind == VmAddonKind::Snapshot {
            let deleted = self
                .vm_provisioner
                .trim_snapshots(vm_id, quantity as usize)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if !deleted.is_empty() {
                info!(
                    "Deleted snapshots {} of VM {vm_id} over its {quantity} slots",
                    deleted.join(", ")
                );
            }
        }
        Ok(())
    }

    async fn apply_paid_vm_addon(&self, payment: &SubscriptionPayment) -> Result<()> {
        let config: VmAddonConfig = serde_json::from_value(
            payment
                .metadata
                .clone()
                .ok_or_else(|| anyhow::anyhow!("Add-on payment has no metadata"))?,
        )?;
        let vm = self
            .db
            .get_vm_by_subscription(payment.subscription_id)
            .await?;
        self.apply_vm_addon(vm.id, config.kind, config.quantity)
            .await
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct VmAddonConfig {
    pub kind: VmAddonKind,
    pub quantity: u32,
}

pub enum VmAddonChange {
    Applied,
    Payment(Box<SubscriptionPayment>),
}

/// Upgrade bookkeeping recorded on a managed-app upgrade payment.
///
/// Serialized into `subscription_payment.metadata`, and read back by
/// [`AppLineItemHandler::on_payment`] to apply the resize once the payment is
/// confirmed. The app equivalent of [`UpgradeConfig`] for VMs.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct AppUpgradeConfig {
    /// Requested size, as a multiple of the catalog app's base footprint.
    pub new_multiplier: u32,
}

#[cfg(all(test, feature = "revolut"))]
mod revolut_autorenew_tests {
    use super::*;
    use crate::mocks::{MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use config::{Config, File};
    use lnvps_api_common::{ChannelWorkCommander, MockDb, MockExchangeRate, VmStateCache};
    use lnvps_db::{
        IntervalType, LNVpsDbBase, Subscription, SubscriptionLineItem, UserPaymentMethod,
    };
    use payments_rs::fiat::RevolutConfig;
    use serde::Deserialize;
    use std::path::PathBuf;

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct HarnessConfig {
        revolut: RevolutConfig,
    }

    /// Load the sandbox Revolut config from config.local.yaml (repo root).
    fn load_revolut() -> Option<RevolutConfig> {
        // Test runs from the crate dir (lnvps_api/), config.local.yaml is at the
        // workspace root.
        for p in ["../config.local.yaml", "config.local.yaml"] {
            if PathBuf::from(p).exists() {
                let cfg: HarnessConfig = Config::builder()
                    .add_source(File::from(PathBuf::from(p)))
                    .build()
                    .ok()?
                    .try_deserialize()
                    .ok()?;
                return Some(cfg.revolut);
            }
        }
        None
    }

    /// End-to-end auto-renew against the Revolut sandbox. Requires:
    ///   - config.local.yaml with a `revolut:` sandbox section
    ///   - a previously-saved sandbox customer + payment method (env below)
    /// Run with:
    ///   REVOLUT_TEST_CUSTOMER=<id> REVOLUT_TEST_PM=<id> \
    ///     cargo test -p lnvps_api --features revolut -- --ignored autorenew
    #[tokio::test]
    #[ignore = "hits the Revolut sandbox; needs config.local.yaml + saved method env"]
    async fn auto_renew_via_revolut_charges_saved_card() -> Result<()> {
        let Some(revolut) = load_revolut() else {
            eprintln!("skipping: no config.local.yaml revolut section");
            return Ok(());
        };
        let customer_id = std::env::var("REVOLUT_TEST_CUSTOMER")
            .expect("set REVOLUT_TEST_CUSTOMER to a saved sandbox customer id");
        let payment_method_id = std::env::var("REVOLUT_TEST_PM")
            .expect("set REVOLUT_TEST_PM to a saved sandbox payment method id");

        let settings = mock_settings();
        let revolut_service: Arc<dyn FiatPaymentService> =
            Arc::new(payments_rs::fiat::RevolutApi::new(revolut)?);

        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());

        // Seed user + saved Revolut method + auto-renew subscription (EUR).
        let user_id = db.upsert_user(&[7u8; 32]).await?;
        db.insert_user_payment_method(&UserPaymentMethod {
            id: 0,
            user_id,
            created: Utc::now(),
            provider: "revolut".to_string(),
            name: None,
            external_customer_id: Some(customer_id.into()),
            external_id: payment_method_id.into(),
            gateway_method_id: None,
            card_brand: Some("VISA".to_string()),
            card_last_four: Some("5709".to_string()),
            exp_month: Some(12),
            exp_year: Some(2029),
            is_default: true,
            enabled: true,
        })
        .await?;

        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "autorenew-test".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
                    is_active: true,
                    is_setup: true, // already purchased -> Renewal
                    currency: "EUR".to_string(),
                    interval_amount: 1,
                    interval_type: IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: true,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::IpRange,
                    name: "hosting".to_string(),
                    description: None,
                    amount: 999, // €9.99
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await?;

        let sub = SubscriptionHandler::new(
            settings,
            db.clone(),
            node.clone(),
            Arc::new(MockOnChainProvider::default()),
            Some(revolut_service),
            Arc::new(MockExchangeRate::default()),
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )?;

        let payment = sub.auto_renew_via_revolut(sub_id).await?;

        assert_eq!(payment.payment_method, PaymentMethod::Revolut);
        assert_eq!(payment.currency, "EUR");
        assert_eq!(payment.amount, 999);
        let ext_id = payment.external_id.expect("revolut order id");
        eprintln!("off-session charge order id = {ext_id}");

        // The payment row should be persisted and unpaid (completed via webhook).
        let stored = db.list_subscription_payments(sub_id).await?;
        assert!(stored.iter().any(|p| p.id == payment.id));
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod revolut_offline_tests {
    use super::*;
    use crate::mocks::{MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use lnvps_api_common::{ChannelWorkCommander, MockDb, MockExchangeRate, VmStateCache};
    use lnvps_db::{
        IntervalType, LNVpsDbBase, Subscription, SubscriptionLineItem, UserPaymentMethod,
    };
    use payments_rs::currency::CurrencyAmount;
    use payments_rs::fiat::{FiatPaymentInfo, LineItem, SubscriptionPaymentInfo};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    /// A FiatPaymentService mock that records calls for assertions.
    #[derive(Default)]
    pub(crate) struct MockFiat {
        charged: Mutex<Vec<(String, String, u64)>>,
        created_subscription: Mutex<bool>,
        created_order: Mutex<bool>,
        pub(crate) crash_after_charge: Mutex<bool>,
        pub(crate) fail_charge: Mutex<bool>,
    }

    impl FiatPaymentService for MockFiat {
        fn create_order(
            &self,
            _d: &str,
            _amount: CurrencyAmount,
            _li: Option<Vec<LineItem>>,
        ) -> Pin<Box<dyn Future<Output = Result<FiatPaymentInfo>> + Send>> {
            *self.created_order.lock().unwrap() = true;
            Box::pin(async {
                Ok(FiatPaymentInfo {
                    external_id: "order_mock".to_string(),
                    raw_data: "{}".to_string(),
                })
            })
        }
        fn cancel_order(&self, _id: &str) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
            Box::pin(async { Ok(()) })
        }
        fn create_subscription(
            &self,
            _d: &str,
            _a: CurrencyAmount,
            _e: Option<String>,
            _li: Option<Vec<LineItem>>,
        ) -> Pin<Box<dyn Future<Output = Result<SubscriptionPaymentInfo>> + Send>> {
            *self.created_subscription.lock().unwrap() = true;
            Box::pin(async {
                Ok(SubscriptionPaymentInfo {
                    external_id: "sub_mock".to_string(),
                    customer_id: Some("cust_mock".to_string()),
                    payment_method_id: None,
                    checkout_url: Some("https://checkout".to_string()),
                    raw_data: "{}".to_string(),
                })
            })
        }
        fn charge_subscription(
            &self,
            customer_id: &str,
            payment_method_id: &str,
            amount: CurrencyAmount,
            _d: &str,
        ) -> Pin<Box<dyn Future<Output = Result<FiatPaymentInfo>> + Send>> {
            self.charged.lock().unwrap().push((
                customer_id.to_string(),
                payment_method_id.to_string(),
                amount.value(),
            ));
            let crash = *self.crash_after_charge.lock().unwrap();
            let fail = *self.fail_charge.lock().unwrap();
            Box::pin(async move {
                if fail {
                    anyhow::bail!("POST /api/orders: 422 Unprocessable Entity: card declined");
                }
                if crash {
                    anyhow::bail!("connection lost");
                }
                Ok(FiatPaymentInfo {
                    external_id: "charge_mock".to_string(),
                    raw_data: "{}".to_string(),
                })
            })
        }
    }

    fn mk_method(
        user_id: u64,
        cust: &str,
        pm: &str,
        default: bool,
        enabled: bool,
        exp: (u16, u16),
    ) -> UserPaymentMethod {
        UserPaymentMethod {
            id: 0,
            user_id,
            created: Utc::now(),
            provider: "revolut".to_string(),
            name: None,
            external_customer_id: Some(cust.to_string().into()),
            external_id: pm.to_string().into(),
            gateway_method_id: None,
            card_brand: Some("VISA".to_string()),
            card_last_four: Some("5709".to_string()),
            exp_month: Some(exp.1),
            exp_year: Some(exp.0),
            is_default: default,
            enabled,
        }
    }

    async fn setup(auto_renew: bool) -> (Arc<MockDb>, SubscriptionHandler, u64, u64) {
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let user_id = db.upsert_user(&[9u8; 32]).await.unwrap();
        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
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
                    auto_renewal_enabled: auto_renew,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::IpRange,
                    name: "hosting".to_string(),
                    description: None,
                    amount: 999,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();
        let rates = Arc::new(MockExchangeRate::default());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let mut sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();
        // Don't block the test suite polling for settlement that never arrives
        // from the mocks.
        sub.set_settle_timeout_for_test(Duration::ZERO);
        (db, sub, user_id, sub_id)
    }

    fn gateway_method(user_id: u64, gateway_id: Option<u64>, provider: &str) -> UserPaymentMethod {
        UserPaymentMethod {
            provider: provider.to_string(),
            gateway_method_id: gateway_id,
            ..mk_method(user_id, "cus_gw", "pm_gw", true, true, (2999, 12))
        }
    }

    async fn gateway_setup(
        provider: &str,
        gateway_id: Option<u64>,
    ) -> (
        Arc<MockDb>,
        SubscriptionHandler,
        Arc<lnvps_api_common::FakeGateway>,
        u64,
        u64,
    ) {
        let (db, sub, user_id, sub_id) = setup(true).await;
        let fake = Arc::new(lnvps_api_common::FakeGateway::default());
        let sub = sub.with_card_gateway(fake.clone());
        db.insert_user_payment_method(&gateway_method(user_id, gateway_id, provider))
            .await
            .unwrap();
        (db, sub, fake, user_id, sub_id)
    }

    #[tokio::test]
    async fn saved_gateway_method_charges_through_the_gateway_not_in_process() {
        for (provider, method) in [
            ("revolut", PaymentMethod::Revolut),
            ("stripe", PaymentMethod::Stripe),
        ] {
            let (db, sub, fake, user_id, sub_id) = gateway_setup(provider, Some(77)).await;
            let payment = sub
                .renew_subscription_with_mode(
                    sub_id,
                    method,
                    1,
                    RenewMode::Saved { method_id: None },
                )
                .await
                .unwrap();
            let charges = fake.charges.lock().unwrap();
            assert_eq!(charges.len(), 1);
            assert_eq!(charges[0].gateway_method_id, 77);
            assert_eq!(charges[0].payment_id, payment.id);
            assert_eq!(charges[0].customer_ref, user_id.to_string());
            assert_eq!(charges[0].currency, "EUR");
            assert_eq!(charges[0].amount, payment.amount + payment.tax);
            assert!(lnvps_api_common::is_gateway_payment(
                payment.external_id.as_deref()
            ));
            assert_eq!(payment.payment_method, method);
            let stored = db.get_subscription_payment(&payment.id).await.unwrap();
            assert!(!stored.is_paid);
        }
    }

    #[tokio::test]
    async fn saved_gateway_charge_settles_once_on_a_duplicate_webhook() {
        use crate::payments::gateway::{GatewayEventOutcome, handle_gateway_event};
        let (db, sub, _fake, _user, sub_id) = gateway_setup("stripe", Some(77)).await;
        let payment = sub
            .renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Stripe,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .unwrap();
        let db_dyn: Arc<dyn lnvps_db::LNVpsDb> = db.clone();
        let event = lnvps_api_common::GatewayEvent {
            event_id: "e1".into(),
            kind: "payment.paid".into(),
            reference: hex::encode(&payment.id),
            status: "paid".into(),
            ..Default::default()
        };
        assert_eq!(
            handle_gateway_event(&db_dyn, &sub, &event).await.unwrap(),
            GatewayEventOutcome::Settled
        );
        let expires = db.get_subscription(sub_id).await.unwrap().expires;
        assert!(expires.is_some());
        assert_eq!(
            handle_gateway_event(&db_dyn, &sub, &event).await.unwrap(),
            GatewayEventOutcome::AlreadySettled
        );
        assert_eq!(db.get_subscription(sub_id).await.unwrap().expires, expires);
    }

    #[tokio::test]
    async fn declined_saved_gateway_charge_leaves_no_payment_row() {
        let (db, sub, fake, _user, sub_id) = gateway_setup("revolut", Some(77)).await;
        *fake.fail_charges.lock().unwrap() = true;
        let before = db.list_subscription_payments(sub_id).await.unwrap().len();
        assert!(
            sub.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .is_err()
        );
        assert_eq!(
            db.list_subscription_payments(sub_id).await.unwrap().len(),
            before
        );
    }

    #[tokio::test]
    async fn crash_after_gateway_charge_is_replayed_with_the_same_key_not_charged_twice() {
        let (db, sub, fake, _user, sub_id) = gateway_setup("revolut", Some(77)).await;
        *fake.crash_after_charge.lock().unwrap() = true;
        assert!(
            sub.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .is_err()
        );
        let rows = db.list_subscription_payments(sub_id).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].is_collecting());
        assert_eq!(fake.charges.lock().unwrap()[0].payment_id, rows[0].id);

        *fake.crash_after_charge.lock().unwrap() = false;
        let payment = sub
            .renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .unwrap();
        let rows = db.list_subscription_payments(sub_id).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(payment.id, rows[0].id);
        assert!(!rows[0].is_collecting());
        assert!(rows[0].external_id.is_some());
        let charges = fake.charges.lock().unwrap();
        assert!(charges.iter().all(|c| c.payment_id == rows[0].id));
    }

    #[tokio::test]
    async fn an_interrupted_card_charge_keeps_its_credit_held() {
        for gateway_id in [Some(77), None] {
            let (db, mut sub, fake, user_id, sub_id) = gateway_setup("revolut", gateway_id).await;
            let fiat = Arc::new(MockFiat::default());
            sub.set_revolut_for_test(fiat.clone());
            db.adjust_account_credit(user_id, "EUR", 100, "topup", None)
                .await
                .unwrap();
            db.set_account_credit_auto_apply(user_id, true)
                .await
                .unwrap();
            *fake.crash_after_charge.lock().unwrap() = true;
            *fiat.crash_after_charge.lock().unwrap() = true;
            let renew = || {
                sub.renew_subscription_with_mode(
                    sub_id,
                    PaymentMethod::Revolut,
                    1,
                    RenewMode::Saved { method_id: None },
                )
            };
            assert!(renew().await.is_err());

            let row = db
                .list_subscription_payments(sub_id)
                .await
                .unwrap()
                .remove(0);
            let bill = row.amount + row.tax;
            sub.complete_payment(&row).await.unwrap();
            let spent: u64 = db
                .list_account_credit_debits_by_payment(&row.id)
                .await
                .unwrap()
                .iter()
                .filter(|d| d.settled)
                .map(|d| d.payment_amount)
                .sum();
            assert_eq!(spent, 100, "{gateway_id:?}");
            let settled = db.get_subscription_payment(&row.id).await.unwrap();
            assert!(settled.is_paid);
            assert_eq!(settled.amount + settled.tax, bill);
        }
    }

    #[tokio::test]
    async fn a_failed_read_after_a_card_charge_keeps_its_credit_held() {
        use std::sync::atomic::Ordering;
        let (db, mut sub, _fake, user_id, sub_id) = gateway_setup("revolut", None).await;
        let fiat = Arc::new(MockFiat::default());
        *fiat.crash_after_charge.lock().unwrap() = true;
        sub.set_revolut_for_test(fiat);
        db.adjust_account_credit(user_id, "EUR", 100, "topup", None)
            .await
            .unwrap();
        db.set_account_credit_auto_apply(user_id, true)
            .await
            .unwrap();
        db.fail_payment_reads.store(true, Ordering::SeqCst);
        assert!(
            sub.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .is_err()
        );
        assert_eq!(
            db.get_account_credit_reserved(user_id, "EUR")
                .await
                .unwrap(),
            100
        );
    }

    #[tokio::test]
    async fn a_declined_card_charge_frees_its_credit() {
        let (db, mut sub, _fake, user_id, sub_id) = gateway_setup("revolut", None).await;
        let fiat = Arc::new(MockFiat::default());
        *fiat.fail_charge.lock().unwrap() = true;
        sub.set_revolut_for_test(fiat);
        db.adjust_account_credit(user_id, "EUR", 100, "topup", None)
            .await
            .unwrap();
        db.set_account_credit_auto_apply(user_id, true)
            .await
            .unwrap();
        assert!(
            sub.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .is_err()
        );
        assert_eq!(
            db.get_account_credit_reserved(user_id, "EUR")
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn crash_after_direct_revolut_charge_blocks_a_second_charge() {
        let (db, mut sub, _fake, _user, sub_id) = gateway_setup("revolut", None).await;
        let fiat = Arc::new(MockFiat::default());
        *fiat.crash_after_charge.lock().unwrap() = true;
        sub.set_revolut_for_test(fiat.clone());
        assert!(
            sub.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .is_err()
        );
        assert_eq!(fiat.charged.lock().unwrap().len(), 1);
        *fiat.crash_after_charge.lock().unwrap() = false;
        assert!(
            sub.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .is_err()
        );
        assert_eq!(fiat.charged.lock().unwrap().len(), 1);
        assert_eq!(
            db.list_subscription_payments(sub_id).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn declined_direct_revolut_charge_leaves_no_row_and_can_retry() {
        let (db, mut sub, _fake, _user, sub_id) = gateway_setup("revolut", None).await;
        let fiat = Arc::new(MockFiat::default());
        *fiat.fail_charge.lock().unwrap() = true;
        sub.set_revolut_for_test(fiat.clone());
        async fn renew(s: &SubscriptionHandler, sub_id: u64) -> Result<SubscriptionPayment> {
            s.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
        }
        assert!(renew(&sub, sub_id).await.is_err());
        assert!(
            db.list_subscription_payments(sub_id)
                .await
                .unwrap()
                .is_empty()
        );
        *fiat.fail_charge.lock().unwrap() = false;
        assert!(renew(&sub, sub_id).await.is_ok());
        assert_eq!(fiat.charged.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn crash_after_direct_revolut_upgrade_charge_blocks_a_second_charge() {
        let (db, mut sub, _fake, _user, sub_id) = gateway_setup("revolut", None).await;
        let fiat = Arc::new(MockFiat::default());
        sub.set_revolut_for_test(fiat.clone());
        let user_id = db.get_subscription(sub_id).await.unwrap().user_id;
        let tax_details = sub
            .pricing_engine()
            .determine_tax(user_id, 500, 1)
            .await
            .unwrap();
        let p = NewPaymentInfo {
            amount: 500,
            currency: Currency::EUR,
            rate: lnvps_api_common::TickerRate {
                ticker: lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                rate: 100_000.0,
            },
            time_value: 0,
            new_expiry: Default::default(),
            tax: 0,
            tax_details,
            processing_fee: 0,
        };
        async fn run(
            s: &SubscriptionHandler,
            sub_id: u64,
            user_id: u64,
            p: &NewPaymentInfo,
        ) -> Result<SubscriptionPayment> {
            s.price_to_payment_for_subscription(
                sub_id,
                user_id,
                "upgrade".to_string(),
                PaymentMethod::Revolut,
                CostResult::New(p.clone()),
                SubscriptionPaymentType::Upgrade,
                None,
                RenewMode::Saved { method_id: None },
                false,
            )
            .await
        }
        *fiat.crash_after_charge.lock().unwrap() = true;
        assert!(run(&sub, sub_id, user_id, &p).await.is_err());
        *fiat.crash_after_charge.lock().unwrap() = false;
        assert!(run(&sub, sub_id, user_id, &p).await.is_err());
        assert_eq!(fiat.charged.lock().unwrap().len(), 1);
        assert_eq!(
            db.list_subscription_payments(sub_id).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn stale_collecting_row_is_listed_and_does_not_block_a_new_charge() {
        use lnvps_db::PaymentStatus;
        let (db, mut sub, _fake, _user, sub_id) = gateway_setup("revolut", None).await;
        let fiat = Arc::new(MockFiat::default());
        *fiat.crash_after_charge.lock().unwrap() = true;
        sub.set_revolut_for_test(fiat.clone());
        let renew = |s: &SubscriptionHandler| {
            let s = s.clone();
            async move {
                s.renew_subscription_with_mode(
                    sub_id,
                    PaymentMethod::Revolut,
                    1,
                    RenewMode::Saved { method_id: None },
                )
                .await
            }
        };
        assert!(renew(&sub).await.is_err());
        {
            let mut rows = db.subscription_payments.lock().await;
            rows[0].created = Utc::now() - chrono::Duration::hours(48);
            assert_eq!(rows[0].status, PaymentStatus::Collecting);
        }
        let all = db.list_subscription_payments(sub_id).await.unwrap();
        let stale = saved_charge::stale_collecting(&all, Utc::now() - chrono::Duration::hours(24));
        assert_eq!(stale.len(), 1);
        *fiat.crash_after_charge.lock().unwrap() = false;
        assert!(renew(&sub).await.is_ok());
        assert_eq!(fiat.charged.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn legacy_saved_method_without_gateway_id_still_charges_in_process() {
        let (db, mut sub, fake, _user, sub_id) = gateway_setup("revolut", None).await;
        let fiat = Arc::new(MockFiat::default());
        sub.set_revolut_for_test(fiat.clone());
        sub.renew_subscription_with_mode(
            sub_id,
            PaymentMethod::Revolut,
            1,
            RenewMode::Saved { method_id: None },
        )
        .await
        .unwrap();
        assert!(fake.charges.lock().unwrap().is_empty());
        assert_eq!(fiat.charged.lock().unwrap().len(), 1);
        let _ = db;
    }

    #[tokio::test]
    async fn saved_gateway_method_of_another_user_is_never_charged() {
        let (db, sub, fake, user_id, sub_id) = gateway_setup("stripe", Some(77)).await;
        let other = db.upsert_user(&[33u8; 32]).await.unwrap();
        let theirs = db
            .insert_user_payment_method(&gateway_method(other, Some(88), "stripe"))
            .await
            .unwrap();
        let _ = user_id;
        let r = sub
            .renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Stripe,
                1,
                RenewMode::Saved {
                    method_id: Some(theirs),
                },
            )
            .await;
        assert!(r.is_err());
        assert!(fake.charges.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn expired_or_disabled_saved_gateway_methods_are_not_charged() {
        let (db, sub, fake, user_id, sub_id) = gateway_setup("stripe", Some(77)).await;
        let mut m = db
            .list_user_payment_methods(user_id, Some("stripe"))
            .await
            .unwrap()
            .remove(0);
        m.enabled = false;
        db.update_user_payment_method(&m).await.unwrap();
        assert!(
            sub.renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Stripe,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await
            .is_err()
        );
        assert!(fake.charges.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn off_session_gateway_renewal_is_off_by_default_and_charges_nothing() {
        let (db, sub, fake, _user, sub_id) = gateway_setup("stripe", Some(77)).await;
        let before = db.list_subscription_payments(sub_id).await.unwrap().len();
        assert!(sub.auto_renew(sub_id).await.is_err());
        assert!(fake.charges.lock().unwrap().is_empty());
        assert_eq!(
            db.list_subscription_payments(sub_id).await.unwrap().len(),
            before
        );
    }

    #[tokio::test]
    async fn off_session_gateway_renewal_dry_run_charges_nothing() {
        use lnvps_api_common::OffSessionRenewals;
        let (db, sub, fake, _user, sub_id) = gateway_setup("stripe", Some(77)).await;
        let sub = sub.with_off_session_renewals(OffSessionRenewals::DryRun);
        let before = db.list_subscription_payments(sub_id).await.unwrap().len();
        let err = sub.auto_renew(sub_id).await.unwrap_err();
        assert!(err.to_string().contains("dry-run"));
        assert!(fake.charges.lock().unwrap().is_empty());
        assert_eq!(
            db.list_subscription_payments(sub_id).await.unwrap().len(),
            before
        );
    }

    #[tokio::test]
    async fn off_session_gateway_renewal_live_charges_once_and_settles_once() {
        use crate::payments::gateway::{GatewayEventOutcome, handle_gateway_event};
        use lnvps_api_common::OffSessionRenewals;
        let (db, sub, fake, _user, sub_id) = gateway_setup("revolut", Some(77)).await;
        let sub = sub.with_off_session_renewals(OffSessionRenewals::Live);
        let payment = sub.auto_renew(sub_id).await.unwrap();
        assert_eq!(fake.charges.lock().unwrap().len(), 1);
        assert_eq!(payment.renewal_source, Some(lnvps_db::RenewalSource::Auto));
        let db_dyn: Arc<dyn lnvps_db::LNVpsDb> = db.clone();
        let event = lnvps_api_common::GatewayEvent {
            event_id: "e9".into(),
            kind: "payment.paid".into(),
            reference: hex::encode(&payment.id),
            status: "paid".into(),
            ..Default::default()
        };
        assert_eq!(
            handle_gateway_event(&db_dyn, &sub, &event).await.unwrap(),
            GatewayEventOutcome::Settled
        );
        assert_eq!(
            handle_gateway_event(&db_dyn, &sub, &event).await.unwrap(),
            GatewayEventOutcome::AlreadySettled
        );
        assert_eq!(fake.charges.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn off_session_gateway_renewal_live_declined_card_errors_without_a_row() {
        use lnvps_api_common::OffSessionRenewals;
        let (db, sub, fake, _user, sub_id) = gateway_setup("stripe", Some(77)).await;
        let sub = sub.with_off_session_renewals(OffSessionRenewals::Live);
        *fake.fail_charges.lock().unwrap() = true;
        let before = db.list_subscription_payments(sub_id).await.unwrap().len();
        assert!(sub.auto_renew(sub_id).await.is_err());
        assert_eq!(
            db.list_subscription_payments(sub_id).await.unwrap().len(),
            before
        );
    }

    /// A renewal freezes the VAT determination (rate/country/treatment/evidence
    /// + per-line breakdown) onto the persisted subscription_payment.
    #[tokio::test]
    async fn renew_persists_vat_snapshot() {
        use std::collections::HashMap;
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let user_id = db.upsert_user(&[21u8; 32]).await.unwrap();

        // Seller (company 1) in IRL, customer in DEU -> EU B2C, OSS at 19%.
        {
            let mut c = db.companies.lock().await;
            c.get_mut(&1).unwrap().country_code = Some("IRL".to_string());
        }
        {
            let mut u = db.users.lock().await;
            u.get_mut(&user_id).unwrap().country_code = Some("DEU".to_string());
        }

        // BTC-denominated subscription so a Lightning renewal needs no FX.
        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "s".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
                    is_active: true,
                    is_setup: true,
                    currency: "BTC".to_string(),
                    interval_amount: 1,
                    interval_type: IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::IpRange,
                    name: "hosting".to_string(),
                    description: None,
                    amount: 100_000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();

        let sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            Arc::new(MockOnChainProvider::default()),
            None,
            Arc::new(MockExchangeRate::default()),
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();
        // Seed the handler's shared VAT client with the German standard rate.
        sub.pricing_engine()
            .vat_client()
            .set_rates(HashMap::from([(isocountry::CountryCode::DEU, 19.0)]));

        let payment = sub
            .renew_subscription(sub_id, PaymentMethod::Lightning, 1)
            .await
            .unwrap();

        assert!(payment.tax > 0, "VAT should be charged");
        assert_eq!(payment.tax_rate, Some(19.0));
        assert_eq!(payment.tax_country_code.as_deref(), Some("DEU"));
        assert_eq!(payment.tax_treatment.as_deref(), Some("oss_b2c"));
        // Breakdown + evidence are frozen on the payment.
        let breakdown = payment.tax_breakdown.expect("breakdown present");
        assert!(breakdown.is_array());
        let ev = payment.tax_evidence.expect("evidence present");
        assert_eq!(ev["declared_country"], "DEU");
    }

    /// A subscription with only non-VM line items (e.g. a managed app) priced in
    /// fiat must still produce a Lightning invoice: the non-VM cost is converted
    /// to BTC, so the payment currency is BTC. Regression for "Lightning payment
    /// must be in BTC" when ordering/renewing an app (no VM item to carry the
    /// converted currency).
    #[tokio::test]
    async fn renew_app_only_subscription_via_lightning_converts_to_btc() {
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let user_id = db.upsert_user(&[42u8; 32]).await.unwrap();

        // 1 EUR/mo managed app, no VM items.
        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "relay".to_string(),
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
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::App,
                    name: "relay".to_string(),
                    description: None,
                    amount: 100, // 1.00 EUR
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();

        let rates = Arc::new(MockExchangeRate::default());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;

        let sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();

        let payment = sub
            .renew_subscription(sub_id, PaymentMethod::Lightning, 1)
            .await
            .expect("app-only lightning invoice should generate");

        assert_eq!(payment.payment_method, PaymentMethod::Lightning);
        // Amount is now in sats (msat), converted from EUR — not left as EUR cents.
        assert!(payment.amount > 0, "invoice amount should be set");
    }

    /// An on-chain renewal derives a fresh receive address from the provider and
    /// stores it in `external_data`; the txid (`external_id`) stays empty until
    /// the chain watcher sees the deposit.
    #[tokio::test]
    async fn renew_subscription_onchain_derives_address() {
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let onchain = Arc::new(MockOnChainProvider::default());
        let user_id = db.upsert_user(&[22u8; 32]).await.unwrap();

        // BTC-denominated subscription so an on-chain renewal needs no FX.
        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "s".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
                    is_active: true,
                    is_setup: true,
                    currency: "BTC".to_string(),
                    interval_amount: 1,
                    interval_type: IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::IpRange,
                    name: "hosting".to_string(),
                    description: None,
                    amount: 100_000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();

        let sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            onchain.clone(),
            None,
            Arc::new(MockExchangeRate::default()),
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();

        let payment = sub
            .renew_subscription(sub_id, PaymentMethod::OnChain, 1)
            .await
            .unwrap();

        assert_eq!(payment.payment_method, PaymentMethod::OnChain);
        assert!(!payment.is_paid);
        assert_eq!(payment.external_id, None, "txid unknown until deposit");
        // The stored external_data is the address derived from the provider
        let addresses = onchain.addresses.lock().await;
        assert_eq!(addresses.len(), 1);
        assert_eq!(payment.external_data.as_str(), addresses[0]);
    }

    async fn fixedfloat_setup(
        currency: &str,
        with_swap: bool,
        coins: &[&str],
        enabled: bool,
    ) -> (
        SubscriptionHandler,
        Arc<MockOnChainProvider>,
        Arc<crate::mocks::MockSwapProvider>,
        u64,
    ) {
        use lnvps_db::{FixedFloatProviderConfig, PaymentMethodConfig, ProviderConfig};
        let db = Arc::new(MockDb::default());
        let onchain = Arc::new(MockOnChainProvider::default());
        let swap = Arc::new(crate::mocks::MockSwapProvider::default());
        let user_id = db.upsert_user(&[23u8; 32]).await.unwrap();
        let mut config = PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::FixedFloat,
            "FixedFloat".to_string(),
            enabled,
            ProviderConfig::FixedFloat(FixedFloatProviderConfig {
                api_key: "k".to_string(),
                api_secret: "s".to_string(),
                url: Some("http://127.0.0.1:1".to_string()),
                refcode: None,
                afftax: None,
            }),
        );
        config.supported_currencies =
            lnvps_db::CommaSeparated::new(coins.iter().map(|c| c.to_string()).collect());
        db.insert_payment_method_config(&config).await.unwrap();
        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "s".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
                    is_active: true,
                    is_setup: true,
                    currency: currency.to_string(),
                    interval_amount: 1,
                    interval_type: IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::IpRange,
                    name: "hosting".to_string(),
                    description: None,
                    amount: 100_000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();
        let rates = Arc::new(MockExchangeRate::default());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let handler = SubscriptionHandler::new(
            mock_settings(),
            db,
            Arc::new(MockNode::default()),
            onchain.clone(),
            None,
            rates,
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap()
        .with_swap(if with_swap {
            Some(swap.clone() as Arc<dyn SwapProvider>)
        } else {
            None
        });
        (handler, onchain, swap, sub_id)
    }

    async fn renew_with_coin(
        sub: &SubscriptionHandler,
        sub_id: u64,
        coin: Currency,
    ) -> Result<SubscriptionPayment> {
        sub.renew_subscription_with_mode(
            sub_id,
            PaymentMethod::FixedFloat,
            1,
            RenewMode::FixedFloat { coin },
        )
        .await
    }

    #[tokio::test]
    async fn renew_subscription_fixedfloat_creates_swap_to_onchain_address() {
        let (sub, onchain, swap, sub_id) = fixedfloat_setup("BTC", true, &[], true).await;

        let payment = renew_with_coin(&sub, sub_id, Currency::XMR).await.unwrap();

        assert_eq!(payment.payment_method, PaymentMethod::FixedFloat);
        assert!(!payment.is_paid);
        assert_eq!(payment.external_id, None);
        let data = crate::swap::SwapData::parse(payment.external_data.as_str()).unwrap();
        let addresses = onchain.addresses.lock().await;
        assert_eq!(addresses.len(), 1);
        assert_eq!(data.coin, "XMR");
        assert_eq!(data.receive_address, addresses[0]);
        assert_eq!(data.deposit_address, "4mockxmr00000000");
        let requests = swap.requests.lock().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].coin, "XMR");
        assert_eq!(requests[0].receive_address, addresses[0]);
        assert_eq!(
            requests[0].receive_sats * 1000,
            payment.amount + payment.tax + payment.processing_fee
        );
    }

    #[tokio::test]
    async fn renew_subscription_fixedfloat_orders_the_requested_coin() {
        let (sub, _onchain, swap, sub_id) =
            fixedfloat_setup("BTC", true, &["XMR", "LTC"], true).await;

        renew_with_coin(&sub, sub_id, Currency::LTC).await.unwrap();

        assert_eq!(swap.requests.lock().await[0].coin, "LTC");
    }

    #[tokio::test]
    async fn renew_subscription_fixedfloat_builds_the_provider_from_the_config() {
        let (sub, _onchain, swap, sub_id) = fixedfloat_setup("BTC", false, &[], true).await;

        let err = renew_with_coin(&sub, sub_id, Currency::XMR)
            .await
            .unwrap_err();

        assert!(!err.to_string().contains("not configured"), "{err}");
        assert!(swap.requests.lock().await.is_empty());
    }

    #[tokio::test]
    async fn renew_subscription_fixedfloat_rejects_a_coin_the_config_does_not_list() {
        let (sub, onchain, swap, sub_id) = fixedfloat_setup("BTC", true, &["XMR"], true).await;

        let err = renew_with_coin(&sub, sub_id, Currency::ETH)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("ETH is not accepted"), "{err}");
        assert!(onchain.addresses.lock().await.is_empty());
        assert!(swap.requests.lock().await.is_empty());
    }

    #[tokio::test]
    async fn renew_subscription_fixedfloat_rejects_a_disabled_config() {
        let (sub, onchain, _swap, sub_id) = fixedfloat_setup("BTC", true, &[], false).await;

        assert!(renew_with_coin(&sub, sub_id, Currency::XMR).await.is_err());
        assert!(onchain.addresses.lock().await.is_empty());
    }

    #[tokio::test]
    async fn renew_subscription_fixedfloat_requires_a_coin() {
        let (sub, onchain, _swap, sub_id) = fixedfloat_setup("BTC", true, &[], true).await;

        let err = sub
            .renew_subscription(sub_id, PaymentMethod::FixedFloat, 1)
            .await
            .unwrap_err();

        assert!(err.to_string().contains("coin is required"), "{err}");
        assert!(onchain.addresses.lock().await.is_empty());
    }

    #[tokio::test]
    async fn renew_subscription_fixedfloat_for_fiat_subscription_is_btc() {
        let (sub, _onchain, swap, sub_id) = fixedfloat_setup("EUR", true, &[], true).await;

        let payment = renew_with_coin(&sub, sub_id, Currency::XMR).await.unwrap();

        assert_eq!(payment.currency, "BTC");
        assert_eq!(swap.requests.lock().await.len(), 1);
    }

    #[test]
    fn fixedfloat_coin_accepted_follows_the_config_list() {
        use lnvps_db::{FixedFloatProviderConfig, PaymentMethodConfig, ProviderConfig};
        let mut config = PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::FixedFloat,
            "FixedFloat".to_string(),
            true,
            ProviderConfig::FixedFloat(FixedFloatProviderConfig {
                api_key: String::new(),
                api_secret: String::new(),
                url: None,
                refcode: None,
                afftax: None,
            }),
        );
        for coin in [
            Currency::XMR,
            Currency::LTC,
            Currency::ETH,
            Currency::USDTTRC,
        ] {
            assert!(
                fixedfloat_coin_accepted(&config, coin),
                "empty list accepts {coin}"
            );
        }
        assert!(!fixedfloat_coin_accepted(&config, Currency::BTC));
        assert!(!fixedfloat_coin_accepted(&config, Currency::EUR));

        config.supported_currencies =
            lnvps_db::CommaSeparated::new(vec!["xmr".to_string(), "USDTTRC".to_string()]);
        assert!(fixedfloat_coin_accepted(&config, Currency::XMR));
        assert!(fixedfloat_coin_accepted(&config, Currency::USDTTRC));
        assert!(!fixedfloat_coin_accepted(&config, Currency::LTC));
        assert!(!fixedfloat_coin_accepted(&config, Currency::BTC));
    }

    #[tokio::test]
    async fn test_default_revolut_payment_method_selection() {
        let (db, sub, user_id, _sub_id) = setup(true).await;

        // No methods -> error
        assert!(sub.revolut_payment_method(user_id, None).await.is_err());

        // Default enabled non-expired method is chosen
        let d = db
            .insert_user_payment_method(&mk_method(user_id, "cA", "pA", true, true, (2999, 12)))
            .await
            .unwrap();
        let got = sub.revolut_payment_method(user_id, None).await.unwrap();
        assert_eq!(got.id, d);

        // Expire the default; add a non-default enabled non-expired one -> that is chosen
        let mut expired = db.get_user_payment_method(d).await.unwrap();
        expired.exp_year = Some(2000);
        db.update_user_payment_method(&expired).await.unwrap();
        let good = db
            .insert_user_payment_method(&mk_method(user_id, "cB", "pB", false, true, (2999, 12)))
            .await
            .unwrap();
        assert_eq!(
            sub.revolut_payment_method(user_id, None).await.unwrap().id,
            good
        );

        // Disable all remaining -> error
        let mut g = db.get_user_payment_method(good).await.unwrap();
        g.enabled = false;
        db.update_user_payment_method(&g).await.unwrap();
        assert!(sub.revolut_payment_method(user_id, None).await.is_err());
    }

    #[tokio::test]
    async fn test_auto_renew_via_revolut_offline() {
        let (db, mut sub, user_id, sub_id) = setup(true).await;
        db.insert_user_payment_method(&mk_method(user_id, "cust1", "pm1", true, true, (2999, 12)))
            .await
            .unwrap();
        let fiat = Arc::new(MockFiat::default());
        sub.set_revolut_for_test(fiat.clone());

        let payment = sub.auto_renew_via_revolut(sub_id).await.unwrap();
        assert_eq!(payment.payment_method, PaymentMethod::Revolut);
        assert_eq!(payment.currency, "EUR");
        assert_eq!(payment.amount, 999);

        let charged = fiat.charged.lock().unwrap();
        assert_eq!(charged.len(), 1);
        assert_eq!(charged[0].0, "cust1");
        assert_eq!(charged[0].1, "pm1");

        // Payment row persisted
        assert!(
            db.list_subscription_payments(sub_id)
                .await
                .unwrap()
                .iter()
                .any(|p| p.id == payment.id)
        );
    }

    #[tokio::test]
    async fn test_auto_renew_via_revolut_no_method_errors() {
        let (_db, mut sub, _user_id, sub_id) = setup(true).await;
        sub.set_revolut_for_test(Arc::new(MockFiat::default()));
        assert!(sub.auto_renew_via_revolut(sub_id).await.is_err());
    }

    #[tokio::test]
    async fn test_auto_renew_dispatches_by_provider() {
        // Default method is a revolut card -> auto_renew dispatches to Revolut.
        let (db, mut sub, user_id, sub_id) = setup(true).await;
        db.insert_user_payment_method(&mk_method(user_id, "cust1", "pm1", true, true, (2999, 12)))
            .await
            .unwrap();
        let fiat = Arc::new(MockFiat::default());
        sub.set_revolut_for_test(fiat.clone());

        let payment = sub.auto_renew(sub_id).await.unwrap();
        assert_eq!(payment.payment_method, PaymentMethod::Revolut);
        assert_eq!(fiat.charged.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_default_payment_method_prefers_default_flag() {
        // NWC is the default even though a revolut method also exists.
        let (db, sub, user_id, _sub_id) = setup(true).await;
        let nwc = UserPaymentMethod {
            id: 0,
            user_id,
            created: Utc::now(),
            provider: "nwc".to_string(),
            name: None,
            external_customer_id: None,
            external_id: "nostr+walletconnect://x".to_string().into(),
            gateway_method_id: None,
            card_brand: None,
            card_last_four: None,
            exp_month: None,
            exp_year: None,
            is_default: true,
            enabled: true,
        };
        db.insert_user_payment_method(&nwc).await.unwrap();
        db.insert_user_payment_method(&mk_method(user_id, "c", "p", false, true, (2999, 12)))
            .await
            .unwrap();

        let got = sub.default_payment_method(user_id).await.unwrap();
        assert_eq!(got.provider, "nwc");
    }

    #[tokio::test]
    async fn test_create_revolut_order_saves_when_save_card_and_no_method() {
        // save_card opt-in, no saved method -> create_subscription (savable checkout)
        let (_db, mut sub, _user_id, sub_id) = setup(true).await;
        let fiat = Arc::new(MockFiat::default());
        sub.set_revolut_for_test(fiat.clone());

        sub.renew_subscription_with_mode(
            sub_id,
            PaymentMethod::Revolut,
            1,
            RenewMode::Interactive { save_card: true },
        )
        .await
        .unwrap();
        assert!(*fiat.created_subscription.lock().unwrap());
        assert!(!*fiat.created_order.lock().unwrap());
    }

    #[tokio::test]
    async fn test_create_revolut_order_plain_without_save_card() {
        // save_card not requested -> plain create_order even with no saved method
        let (_db, mut sub, _user_id, sub_id) = setup(true).await;
        let fiat = Arc::new(MockFiat::default());
        sub.set_revolut_for_test(fiat.clone());

        sub.renew_subscription(sub_id, PaymentMethod::Revolut, 1)
            .await
            .unwrap();
        assert!(*fiat.created_order.lock().unwrap());
        assert!(!*fiat.created_subscription.lock().unwrap());
    }

    #[tokio::test]
    async fn test_create_revolut_order_plain_when_method_exists() {
        // save_card opt-in but a saved method already exists -> plain create_order (no re-save)
        let (db, mut sub, user_id, sub_id) = setup(true).await;
        db.insert_user_payment_method(&mk_method(user_id, "cust1", "pm1", true, true, (2999, 12)))
            .await
            .unwrap();
        let fiat = Arc::new(MockFiat::default());
        sub.set_revolut_for_test(fiat.clone());

        sub.renew_subscription_with_mode(
            sub_id,
            PaymentMethod::Revolut,
            1,
            RenewMode::Interactive { save_card: true },
        )
        .await
        .unwrap();
        assert!(*fiat.created_order.lock().unwrap());
        assert!(!*fiat.created_subscription.lock().unwrap());
    }

    /// Build a minimal pending Revolut payment row for collect_saved_payment tests.
    fn mk_pending_payment(sub_id: u64, user_id: u64, id: u8) -> SubscriptionPayment {
        SubscriptionPayment {
            id: vec![id; 16],
            subscription_id: sub_id,
            user_id,
            created: Utc::now(),
            expires: Utc::now() + chrono::Duration::hours(1),
            amount: 999,
            currency: "EUR".to_string(),
            payment_method: PaymentMethod::Revolut,
            payment_type: SubscriptionPaymentType::Renewal,
            external_data: "{}".to_string().into(),
            external_id: Some("order_mock".to_string()),
            is_paid: false,
            rate: 1.0,
            time_value: None,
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

    /// Interactive payments are collected externally, so collect_saved_payment is
    /// a no-op: it returns the payment unchanged without even touching the DB.
    #[tokio::test]
    async fn collect_saved_payment_noop_for_interactive() {
        let (_db, sub, user_id, sub_id) = setup(true).await;
        // Not inserted into the DB — a poll would fail, proving no poll happens.
        let payment = mk_pending_payment(sub_id, user_id, 7);
        let got = sub
            .collect_saved_payment(
                payment.clone(),
                &RenewMode::Interactive { save_card: false },
            )
            .await
            .unwrap();
        assert_eq!(got.id, payment.id);
        assert!(!got.is_paid);
    }

    /// A saved-method payment that has already settled is returned as paid on the
    /// first poll (no waiting).
    #[tokio::test]
    async fn collect_saved_payment_returns_paid_when_settled() {
        let (db, mut sub, user_id, sub_id) = setup(true).await;
        sub.set_settle_timeout_for_test(Duration::from_secs(30));
        let mut payment = mk_pending_payment(sub_id, user_id, 8);
        payment.is_paid = true; // already settled (webhook arrived)
        db.insert_subscription_payment(&payment).await.unwrap();
        let got = sub
            .collect_saved_payment(payment.clone(), &RenewMode::Saved { method_id: None })
            .await
            .unwrap();
        assert!(got.is_paid);
    }

    /// A saved-method payment that hasn't settled within the timeout is returned
    /// as still-pending (not an error).
    #[tokio::test]
    async fn collect_saved_payment_returns_pending_on_timeout() {
        let (db, mut sub, user_id, sub_id) = setup(true).await;
        sub.set_settle_timeout_for_test(Duration::ZERO);
        let payment = mk_pending_payment(sub_id, user_id, 9);
        db.insert_subscription_payment(&payment).await.unwrap();
        let got = sub
            .collect_saved_payment(payment.clone(), &RenewMode::Saved { method_id: None })
            .await
            .unwrap();
        assert!(!got.is_paid);
    }
}

#[cfg(test)]
mod addon_tests {
    use super::*;
    use crate::mocks::{MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use lnvps_api_common::{ChannelWorkCommander, MockDb, MockExchangeRate, VmStateCache};
    use lnvps_db::{IntervalType, LNVpsDbBase, Vm, VmAddonPrice};

    const MONTH: i64 = 30 * 24 * 3600;

    async fn setup(
        expires_in: i64,
        currency: &str,
        interval_type: IntervalType,
    ) -> (Arc<MockDb>, SubscriptionHandler, u64, u64) {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[6u8; 32]).await.unwrap();
        let (sub_id, ids) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "s".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: Some(Utc::now() + chrono::Duration::seconds(expires_in)),
                    is_active: true,
                    is_setup: true,
                    currency: currency.to_string(),
                    interval_amount: 1,
                    interval_type,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::Vps,
                    name: "vm".to_string(),
                    description: None,
                    amount: 1000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();
        let vm_id = db
            .insert_vm(&Vm {
                host_id: 1,
                user_id,
                image_id: 1,
                template_id: Some(1),
                subscription_line_item_id: ids[0],
                disk_id: 1,
                mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        db.insert_vm_addon_price(&VmAddonPrice {
            id: 0,
            region_id: 1,
            kind: VmAddonKind::Snapshot,
            currency: "EUR".to_string(),
            monthly_amount: 100,
            max_quantity: 5,
            enabled: true,
            created: Utc::now(),
        })
        .await
        .unwrap();
        let rates = Arc::new(MockExchangeRate::default());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            Arc::new(MockNode::default()),
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();
        (db, sub, vm_id, sub_id)
    }

    async fn change(sub: &SubscriptionHandler, vm_id: u64, quantity: u32) -> Result<VmAddonChange> {
        sub.change_vm_addon(
            vm_id,
            VmAddonKind::Snapshot,
            quantity,
            PaymentMethod::Lightning,
            RenewMode::default(),
        )
        .await
    }

    async fn addon_line(db: &MockDb, sub_id: u64) -> Option<SubscriptionLineItem> {
        db.list_subscription_line_items(sub_id)
            .await
            .unwrap()
            .into_iter()
            .find(|li| li.subscription_type == LineItemType::VmAddon)
    }

    #[tokio::test]
    async fn buying_slots_charges_the_rest_of_the_period_and_applies_on_payment() {
        let (db, sub, vm_id, sub_id) = setup(MONTH / 2, "EUR", IntervalType::Month).await;

        let quote = sub
            .pricing_engine()
            .calculate_vm_addon_cost(vm_id, VmAddonKind::Snapshot, 2, PaymentMethod::Lightning)
            .await
            .unwrap();
        assert_eq!(
            quote.interval_amount,
            CurrencyAmount::from_u64(Currency::EUR, 200)
        );
        assert_eq!(quote.charge.amount.currency(), Currency::BTC);
        assert_eq!(quote.charge.amount.value(), 1_000_000);

        let VmAddonChange::Payment(payment) = change(&sub, vm_id, 2).await.unwrap() else {
            panic!("an increase needs paying for");
        };
        assert_eq!(payment.payment_type, SubscriptionPaymentType::AddonChange);
        assert_eq!(payment.time_value, Some(0));
        assert!(
            addon_line(&db, sub_id).await.is_none(),
            "nothing until paid"
        );
        assert_eq!(sub.vm_provisioner().snapshot_slots(vm_id).await.unwrap(), 0);

        let expires = db.get_subscription(sub_id).await.unwrap().expires;
        sub.complete_payment(&payment).await.unwrap();
        assert_eq!(sub.vm_provisioner().snapshot_slots(vm_id).await.unwrap(), 2);
        let line = addon_line(&db, sub_id).await.unwrap();
        assert_eq!(line.amount, 200);
        assert!(line.is_active());
        assert_eq!(
            line.parent_line_item_id,
            Some(db.get_vm(vm_id).await.unwrap().subscription_line_item_id)
        );
        assert_eq!(db.get_subscription(sub_id).await.unwrap().expires, expires);
    }

    #[tokio::test]
    async fn removing_slots_is_free_immediate_and_trims_snapshots() {
        let (db, sub, vm_id, sub_id) = setup(MONTH, "EUR", IntervalType::Month).await;
        sub.apply_vm_addon(vm_id, VmAddonKind::Snapshot, 3)
            .await
            .unwrap();
        assert_eq!(addon_line(&db, sub_id).await.unwrap().amount, 300);

        assert!(matches!(
            change(&sub, vm_id, 1).await.unwrap(),
            VmAddonChange::Applied
        ));
        assert_eq!(addon_line(&db, sub_id).await.unwrap().amount, 100);
        assert_eq!(sub.vm_provisioner().snapshot_slots(vm_id).await.unwrap(), 1);
        assert!(db.subscription_payments.lock().await.is_empty());

        assert!(matches!(
            change(&sub, vm_id, 0).await.unwrap(),
            VmAddonChange::Applied
        ));
        assert!(!addon_line(&db, sub_id).await.unwrap().is_active());
    }

    #[tokio::test]
    async fn slots_are_limited_and_need_a_price() {
        let (db, sub, vm_id, _) = setup(MONTH, "EUR", IntervalType::Month).await;
        assert!(change(&sub, vm_id, 6).await.is_err());
        db.vm_addon_prices
            .lock()
            .await
            .values_mut()
            .for_each(|p| p.enabled = false);
        let err = change(&sub, vm_id, 1).await.err().unwrap().to_string();
        assert!(err.contains("not sold"), "{err}");
    }

    #[tokio::test]
    async fn renewal_includes_the_addon_line() {
        let (db, sub, vm_id, sub_id) = setup(MONTH, "EUR", IntervalType::Month).await;
        let plain = sub
            .quote_renewal(sub_id, PaymentMethod::Lightning, 1, None)
            .await
            .unwrap();
        let before = plain.amount;
        sub.apply_vm_addon(vm_id, VmAddonKind::Snapshot, 2)
            .await
            .unwrap();
        let after = sub
            .quote_renewal(sub_id, PaymentMethod::Lightning, 1, None)
            .await
            .unwrap()
            .amount;
        assert_eq!(after - before, 2_000_000);
        assert!(addon_line(&db, sub_id).await.is_some());

        let by_amount = sub
            .pricing_engine()
            .get_cost_by_amount(
                vm_id,
                CurrencyAmount::millisats(after),
                PaymentMethod::Lightning,
            )
            .await
            .unwrap();
        let CostResult::New(p) = by_amount else {
            panic!("a fresh price")
        };
        assert_eq!(p.time_value, plain.time_value);
    }

    #[tokio::test]
    async fn an_hourly_milli_euro_vm_pays_a_fraction_of_a_cent_an_hour() {
        let (db, sub, vm_id, sub_id) = setup(3600, "MEUR", IntervalType::Hour).await;
        sub.apply_vm_addon(vm_id, VmAddonKind::Snapshot, 1)
            .await
            .unwrap();
        assert_eq!(addon_line(&db, sub_id).await.unwrap().amount, 139);
    }
}

#[cfg(test)]
mod sunset_tests {
    use super::*;
    use crate::mocks::{MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use lnvps_api_common::{ChannelWorkCommander, MockDb, MockExchangeRate, VmStateCache};
    use lnvps_db::{
        IntervalType, LNVpsDbBase, LineItemType, PaymentMethod, Subscription, SubscriptionLineItem,
        Vm,
    };

    /// Build a VPS subscription + VM on host 1, then mark host 1 as sunset in the
    /// past so the VM's (empty) expiry has already reached the sunset date.
    async fn setup_vps_sub() -> (Arc<MockDb>, SubscriptionHandler, u64) {
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let user_id = db.upsert_user(&[5u8; 32]).await.unwrap();
        let (sub_id, line_item_ids) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "s".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
                    is_active: true,
                    is_setup: true,
                    currency: "BTC".to_string(),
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
            .await
            .unwrap();
        db.insert_vm(&Vm {
            id: 0,
            host_id: 1,
            user_id,
            image_id: 1,
            template_id: Some(1),
            custom_template_id: None,
            subscription_line_item_id: line_item_ids[0],
            ssh_key_id: None,
            disk_id: 1,
            mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
            deleted: false,
            ..Default::default()
        })
        .await
        .unwrap();
        // VM template pricing is EUR-denominated; a Lightning renewal needs a
        // BTC/EUR rate to convert.
        let rates = Arc::new(MockExchangeRate::default());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();
        (db, sub, sub_id)
    }

    /// Renewing a VM whose host is being sunset (and whose expiry has already
    /// reached the sunset date) is rejected.
    #[tokio::test]
    async fn renewal_blocked_when_host_sunset_reached() {
        let (db, sub, sub_id) = setup_vps_sub().await;
        // Sunset host 1 in the past; subscription expiry is None -> treated as now,
        // which is >= the sunset date, so renewals must be blocked.
        {
            let mut hosts = db.hosts.lock().await;
            hosts.get_mut(&1).unwrap().sunset_date = Some(Utc::now() - chrono::Duration::days(1));
        }
        let err = sub
            .renew_subscription(sub_id, PaymentMethod::Lightning, 1)
            .await
            .expect_err("renewal on a reached-sunset host must fail");
        assert!(
            err.to_string().contains("sunset"),
            "unexpected error: {err}"
        );
    }

    /// A host that is not sunsetting renews normally (no sunset error surfaces).
    #[tokio::test]
    async fn renewal_allowed_when_host_not_sunset() {
        let (db, sub, sub_id) = setup_vps_sub().await;
        // No sunset date set -> the sunset guard must not fire. The renewal may
        // still succeed or fail for pricing reasons, but never with a sunset error.
        let res = sub
            .renew_subscription(sub_id, PaymentMethod::Lightning, 1)
            .await;
        if let Err(e) = res {
            assert!(
                !e.to_string().contains("sunset"),
                "unexpected sunset error: {e}"
            );
        }
    }

    /// A renewal that would push expiry beyond the company's prepay window is
    /// rejected — this bounds repeated back-to-back renewals, not just a single
    /// oversized `intervals` request.
    #[tokio::test]
    async fn prepay_capped_by_company_setting() {
        let (db, sub, sub_id) = setup_vps_sub().await;
        // Tighten this company's window so even a single month renewal (~30 days)
        // exceeds it.
        db.companies
            .lock()
            .await
            .get_mut(&1)
            .unwrap()
            .max_prepay_days = 5;
        let err = sub
            .renew_subscription(sub_id, PaymentMethod::Lightning, 1)
            .await
            .expect_err("renewal beyond the prepay window must be rejected");
        assert!(
            err.to_string().contains("days in advance"),
            "unexpected error: {err}"
        );
    }

    /// A renewal that fits within the company's prepay window is not rejected by
    /// the prepay guard.
    #[tokio::test]
    async fn prepay_allowed_within_window() {
        let (db, sub, sub_id) = setup_vps_sub().await;
        // Generous window so a single month renewal fits comfortably.
        db.companies
            .lock()
            .await
            .get_mut(&1)
            .unwrap()
            .max_prepay_days = 3650;
        let res = sub
            .renew_subscription(sub_id, PaymentMethod::Lightning, 1)
            .await;
        if let Err(e) = res {
            assert!(
                !e.to_string().contains("days in advance"),
                "unexpected prepay error: {e}"
            );
        }
    }
}

#[cfg(test)]
mod discount_tests {
    use super::*;
    use crate::mocks::{MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use lnvps_api_common::{ChannelWorkCommander, MockDb, MockExchangeRate, VmStateCache};
    use lnvps_db::{Discount, IntervalType, LNVpsDbBase, LineItemType};

    /// A 10.00 EUR/month subscription, paid in EUR (Revolut) so the amounts in
    /// these tests are cents and not exchange-rate dependent.
    pub(super) async fn setup() -> (Arc<MockDb>, SubscriptionHandler, u64, u64) {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[3u8; 32]).await.unwrap();
        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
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
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::IpRange,
                    name: "hosting".to_string(),
                    description: None,
                    amount: 1_000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();

        let rates = Arc::new(MockExchangeRate::default());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let mut sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            Arc::new(MockNode::default()),
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();
        sub.set_revolut_for_test(Arc::new(super::revolut_offline_tests::MockFiat::default()));
        sub.set_settle_timeout_for_test(Duration::ZERO);
        (db, sub, user_id, sub_id)
    }

    pub(super) async fn add_discount(db: &MockDb, code: &str, rule: &str) -> u64 {
        db.insert_discount(&Discount {
            company_id: 1,
            code: Some(code.to_string()),
            name: code.to_string(),
            rule: rule.to_string(),
            active: true,
            ..Default::default()
        })
        .await
        .unwrap()
    }

    async fn renew(
        sub: &SubscriptionHandler,
        sub_id: u64,
        code: Option<&str>,
    ) -> Result<SubscriptionPayment> {
        sub.renew_subscription_with_discount(
            sub_id,
            PaymentMethod::Revolut,
            1,
            RenewMode::Interactive { save_card: false },
            code.map(|c| c.to_string()),
        )
        .await
    }

    #[tokio::test]
    async fn an_order_without_a_code_is_unchanged() {
        let (db, sub, _user, sub_id) = setup().await;
        add_discount(&db, "SAVE10", "{'percent': 10}").await;

        let payment = renew(&sub, sub_id, None).await.unwrap();
        assert_eq!(payment.amount, 1_000);
        assert!(
            db.get_discount_redemption_by_payment(&payment.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_code_reduces_the_invoice_and_records_it_unsettled() {
        let (db, sub, user_id, sub_id) = setup().await;
        let discount_id = add_discount(&db, "SAVE10", "{'percent': 10}").await;

        let payment = renew(&sub, sub_id, Some("SAVE10")).await.unwrap();
        assert_eq!(payment.amount, 900, "10% off 10.00 EUR");

        let recorded = db
            .get_discount_redemption_by_payment(&payment.id)
            .await
            .unwrap()
            .expect("redemption recorded");
        assert_eq!(recorded.discount_id, discount_id);
        assert_eq!(recorded.amount_off, 100);
        assert_eq!(recorded.currency, "EUR");
        assert_eq!(recorded.user_id, user_id);

        // Not yet redeemed: the invoice has not been paid.
        assert!(!recorded.settled);
        assert_eq!(db.get_discount(discount_id).await.unwrap().used_count, 0);
    }

    /// The customer typed something; charging them full price without saying so
    /// would be worse than refusing.
    #[tokio::test]
    async fn an_unusable_code_fails_the_order() {
        let (db, sub, _user, sub_id) = setup().await;
        add_discount(&db, "SAVE10", "{'percent': 10}").await;

        // Typed, so the API boundary answers 400 rather than logging a routine
        // client mistake as a 500 internal error (issue #385).
        let err = renew(&sub, sub_id, Some("NOPE")).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<lnvps_api_common::DiscountError>(),
            Some(&lnvps_api_common::DiscountError::NotUsable)
        );
        // A rule that declines this order is equally an error, not a silent
        // full-price invoice.
        add_discount(
            &db,
            "BIGSPEND",
            "order.amount >= 100000 ? {'percent': 10} : {}",
        )
        .await;
        let err = renew(&sub, sub_id, Some("BIGSPEND")).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<lnvps_api_common::DiscountError>(),
            Some(&lnvps_api_common::DiscountError::NotUsable)
        );
    }

    /// Tax follows the discount: a customer is never taxed on money they do not
    /// pay.
    #[tokio::test]
    async fn tax_is_charged_on_the_discounted_amount() {
        let (db, sub, user_id, sub_id) = setup().await;
        // An Irish customer of an Irish company: 23% VAT.
        let mut user = db.get_user(user_id).await.unwrap();
        user.country_code = Some("IRL".to_string());
        db.update_user(&user).await.unwrap();
        {
            let mut companies = db.companies.lock().await;
            if let Some(c) = companies.get_mut(&1) {
                c.country_code = Some("IRL".to_string());
                c.tax_id = None;
            }
        }
        sub.pe
            .vat_client()
            .set_rates(std::collections::HashMap::from([(
                isocountry::CountryCode::IRL,
                23.0,
            )]));

        let full = renew(&sub, sub_id, None).await.unwrap();
        assert_eq!((full.amount, full.tax), (1_000, 230));

        add_discount(&db, "SAVE10", "{'percent': 10}").await;
        let discounted = renew(&sub, sub_id, Some("SAVE10")).await.unwrap();
        assert_eq!(discounted.amount, 900);
        assert_eq!(discounted.tax, 207, "23% of 9.00, not of 10.00");
    }

    /// Settlement is where a discount is really redeemed, and it happens once
    /// however many times the settlement path is replayed.
    #[tokio::test]
    async fn settlement_redeems_once() {
        let (db, sub, user_id, sub_id) = setup().await;
        let discount_id = add_discount(&db, "SAVE10", "{'percent': 10}").await;
        let payment = renew(&sub, sub_id, Some("SAVE10")).await.unwrap();

        sub.apply_payment(&payment).await.unwrap();
        let after = db.get_discount(discount_id).await.unwrap();
        assert_eq!(after.used_count, 1);
        assert_eq!(
            db.count_discount_redemptions(discount_id, user_id)
                .await
                .unwrap(),
            1
        );

        // Replayed webhook / listener resuming from its cursor.
        sub.apply_payment(&payment).await.unwrap();
        assert_eq!(db.get_discount(discount_id).await.unwrap().used_count, 1);
    }

    /// A rule sees the order's real line items, so it can target the product
    /// being bought rather than a single scalar the engine chose for it.
    #[tokio::test]
    async fn a_rule_can_target_the_order_line_items() {
        let (db, sub, _user, sub_id) = setup().await;
        // The subscription in `setup` bills one IP-range line named "hosting".
        add_discount(
            &db,
            "IPONLY",
            "order.items.exists(i, i.type == 'ip_range') ? {'percent': 10} : {}",
        )
        .await;
        add_discount(
            &db,
            "VMONLY",
            "order.items.exists(i, i.type == 'vm') ? {'percent': 10} : {}",
        )
        .await;
        add_discount(
            &db,
            "BYNAME",
            "order.items.exists(i, i.name == 'hosting') ? {'percent': 10} : {}",
        )
        .await;

        assert_eq!(
            renew(&sub, sub_id, Some("IPONLY")).await.unwrap().amount,
            900
        );
        assert_eq!(
            renew(&sub, sub_id, Some("BYNAME")).await.unwrap().amount,
            900
        );
        // ...and an offer for a product this order does not contain does not
        // apply, rather than matching on a coarse product label.
        assert!(renew(&sub, sub_id, Some("VMONLY")).await.is_err());
    }

    /// An unpaid invoice must not be handed back when a code is entered: the
    /// customer would be told the code worked and then charged list price.
    #[tokio::test]
    async fn a_code_is_not_answered_with_an_existing_full_price_invoice() {
        let (db, sub, _user, sub_id) = setup().await;
        add_discount(&db, "SAVE10", "{'percent': 10}").await;

        // An invoice already exists at list price...
        let full = renew(&sub, sub_id, None).await.unwrap();
        assert_eq!(full.amount, 1_000);

        // ...and entering a code produces a new, cheaper one rather than
        // returning it.
        let discounted = renew(&sub, sub_id, Some("SAVE10")).await.unwrap();
        assert_ne!(discounted.id, full.id);
        assert_eq!(discounted.amount, 900);
    }

    /// A per-user limit is only consumed by payments that settle, so an
    /// abandoned invoice does not lock the customer out of the offer.
    #[tokio::test]
    async fn an_unpaid_invoice_does_not_consume_the_per_user_limit() {
        let (db, sub, _user, sub_id) = setup().await;
        let discount_id = db
            .insert_discount(&Discount {
                company_id: 1,
                code: Some("ONCE".to_string()),
                name: "Once".to_string(),
                rule: "{'percent': 10}".to_string(),
                per_user_limit: Some(1),
                active: true,
                ..Default::default()
            })
            .await
            .unwrap();

        // First invoice, abandoned.
        renew(&sub, sub_id, Some("ONCE")).await.unwrap();
        // Second invoice still gets the discount.
        let paid = renew(&sub, sub_id, Some("ONCE")).await.unwrap();
        assert_eq!(paid.amount, 900);

        sub.apply_payment(&paid).await.unwrap();
        assert_eq!(db.get_discount(discount_id).await.unwrap().used_count, 1);

        // Now the limit really is used up.
        assert!(renew(&sub, sub_id, Some("ONCE")).await.is_err());
    }
}

/// A quote must be the renewal's own price, arrived at without creating
/// anything. Both halves matter: a quote that drifts misleads the customer, and
/// a quote with side effects turns typing a code into minting invoices.
#[cfg(test)]
mod quote_tests {
    use super::discount_tests::{add_discount, setup};
    use super::*;
    use lnvps_api_common::MockDb;
    use lnvps_db::{Discount, LNVpsDbBase};

    async fn quote(
        sub: &SubscriptionHandler,
        sub_id: u64,
        code: Option<&str>,
    ) -> Result<RenewalQuote> {
        sub.quote_renewal(
            sub_id,
            PaymentMethod::Revolut,
            1,
            code.map(|c| c.to_string()),
        )
        .await
    }

    #[tokio::test]
    async fn a_quote_matches_the_renewal_and_creates_nothing() {
        let (db, sub, _user, sub_id) = setup().await;

        let quoted = quote(&sub, sub_id, None).await.unwrap();

        // Nothing was created: no payment row, and no Revolut order.
        let (payments, total) = db
            .list_subscription_payments_paginated(sub_id, 50, 0)
            .await
            .unwrap();
        assert!(payments.is_empty());
        assert_eq!(total, 0);

        // ...and the numbers are the ones the customer would actually be charged.
        let payment = sub
            .renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Interactive { save_card: false },
            )
            .await
            .unwrap();
        assert_eq!(quoted.amount, payment.amount);
        assert_eq!(quoted.tax, payment.tax);
        assert_eq!(quoted.processing_fee, payment.processing_fee);
        assert_eq!(quoted.currency.to_string(), payment.currency);
        assert_eq!(quoted.time_value, payment.time_value.unwrap_or(0));
    }

    #[tokio::test]
    async fn a_quoted_code_shows_the_saving_without_recording_a_redemption() {
        let (db, sub, _user, sub_id) = setup().await;
        let discount_id = add_discount(&db, "SAVE10", "{'percent': 10}").await;

        let quoted = quote(&sub, sub_id, Some("SAVE10")).await.unwrap();
        assert_eq!(quoted.amount, 900, "10% off 10.00 EUR");
        let applied = quoted.discount.expect("discount line");
        assert_eq!(applied.amount_off, 100);
        assert_eq!(applied.code.as_deref(), Some("SAVE10"));
        assert_eq!(applied.discount_id, discount_id);

        assert_eq!(db.get_discount(discount_id).await.unwrap().used_count, 0);
        assert!(
            db.list_subscription_payments_paginated(sub_id, 50, 0)
                .await
                .unwrap()
                .0
                .is_empty()
        );
    }

    /// The point of quoting is to answer the customer *before* they commit, so a
    /// code the renewal would reject must be rejected here too.
    #[tokio::test]
    async fn an_unusable_code_fails_the_quote() {
        let (db, sub, _user, sub_id) = setup().await;
        add_discount(&db, "SAVE10", "{'percent': 10}").await;

        let err = quote(&sub, sub_id, Some("NOPE")).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<lnvps_api_common::DiscountError>(),
            Some(&lnvps_api_common::DiscountError::NotUsable)
        );
        add_discount(
            &db,
            "BIGSPEND",
            "order.amount >= 100000 ? {'percent': 10} : {}",
        )
        .await;
        let err = quote(&sub, sub_id, Some("BIGSPEND")).await.unwrap_err();
        assert_eq!(
            err.downcast_ref::<lnvps_api_common::DiscountError>(),
            Some(&lnvps_api_common::DiscountError::NotUsable)
        );
    }

    /// Limits are consumed at settlement, so the same one-per-customer code has
    /// to stay quotable however many times the checkout re-prices it.
    #[tokio::test]
    async fn quoting_never_consumes_a_usage_limit() {
        let (db, sub, _user, sub_id) = setup().await;
        let discount_id = db
            .insert_discount(&Discount {
                company_id: 1,
                code: Some("ONCE".to_string()),
                name: "Once".to_string(),
                rule: "{'percent': 10}".to_string(),
                per_user_limit: Some(1),
                usage_limit: Some(1),
                active: true,
                ..Default::default()
            })
            .await
            .unwrap();

        for _ in 0..5 {
            assert_eq!(quote(&sub, sub_id, Some("ONCE")).await.unwrap().amount, 900);
        }
        assert_eq!(db.get_discount(discount_id).await.unwrap().used_count, 0);
    }

    /// An unpaid invoice is what the renewal would hand back, so that invoice's
    /// numbers — not a fresh price — are what the customer must be quoted.
    #[tokio::test]
    async fn a_quote_reports_the_pending_invoice_the_renewal_would_return() {
        let (_db, sub, _user, sub_id) = setup().await;

        let payment = sub
            .renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Interactive { save_card: false },
            )
            .await
            .unwrap();

        let quoted = quote(&sub, sub_id, None).await.unwrap();
        assert_eq!(quoted.amount, payment.amount);
        assert_eq!(quoted.tax, payment.tax);
        assert_eq!(quoted.processing_fee, payment.processing_fee);
    }
}

#[cfg(test)]
mod credit_tests {
    use super::*;
    use crate::mocks::{MockNode, MockOnChainProvider};
    use crate::settings::mock_settings;
    use lnvps_api_common::{ChannelWorkCommander, MockDb, MockExchangeRate, VmStateCache};
    use lnvps_db::{IntervalType, LNVpsDbBase, LineItemType, Subscription, SubscriptionLineItem};

    /// An IpRange subscription (10.00 EUR/month) so the credit maths are cents
    /// against a known conversion rate: 1 BTC = 100,000 EUR, so 1,000,000 sats
    /// = 10.00 EUR.
    async fn setup() -> (Arc<MockDb>, SubscriptionHandler, u64, u64) {
        let db = Arc::new(MockDb::default());
        let user_id = db.upsert_user(&[7u8; 32]).await.unwrap();
        let (sub_id, _items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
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
                },
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::IpRange,
                    name: "hosting".to_string(),
                    description: None,
                    amount: 1_000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();

        let rates = Arc::new(MockExchangeRate::default());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let mut sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            Arc::new(MockNode::default()),
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )
        .unwrap();
        sub.set_revolut_for_test(Arc::new(super::revolut_offline_tests::MockFiat::default()));
        sub.set_settle_timeout_for_test(Duration::ZERO);
        (db, sub, user_id, sub_id)
    }

    async fn give_credit(db: &MockDb, user_id: u64, balance: u64, auto_apply: bool) {
        if balance > 0 {
            db.adjust_account_credit(user_id, "BTC", balance as i64, "topup", None)
                .await
                .unwrap();
        }
        db.set_account_credit_auto_apply(user_id, auto_apply)
            .await
            .unwrap();
    }

    async fn revolut_config(db: &MockDb, fee_base: u64, min_amount: u64) {
        use lnvps_db::{PaymentMethodConfig, ProviderConfig, RevolutProviderConfig};
        let mut config = PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::Revolut,
            "Revolut".to_string(),
            true,
            ProviderConfig::Revolut(RevolutProviderConfig {
                url: "https://api.revolut.com".to_string(),
                token: "test-token".to_string(),
                api_version: "2024-09-01".to_string(),
                public_key: "pk_test".to_string(),
                webhook_secret: None,
            }),
        );
        config.id = 1;
        config.processing_fee_rate = Some(0.0);
        config.processing_fee_base = Some(fee_base);
        config.processing_fee_currency = Some("EUR".to_string());
        config.min_amount = Some(min_amount);
        config.min_amount_currency = Some("EUR".to_string());
        db.payment_method_configs.lock().await.insert(1, config);
    }

    async fn quote(sub: &SubscriptionHandler, sub_id: u64) -> Result<RenewalQuote> {
        sub.quote_renewal(sub_id, PaymentMethod::Revolut, 1, None)
            .await
    }

    async fn renew(sub: &SubscriptionHandler, sub_id: u64) -> Result<SubscriptionPayment> {
        sub.renew_subscription_with_mode(
            sub_id,
            PaymentMethod::Revolut,
            1,
            RenewMode::Interactive { save_card: false },
        )
        .await
    }

    async fn ledger_sum(db: &MockDb, user_id: u64) -> i64 {
        let (events, _) = db
            .list_account_credit_events(user_id, 100, 0)
            .await
            .unwrap();
        events.iter().map(|e| e.amount).sum()
    }

    #[tokio::test]
    async fn credit_is_not_applied_without_opt_in_or_balance() {
        let (db, sub, user_id, _sub_id) = setup().await;
        assert!(
            sub.quote_credit(user_id, 10_000, Currency::EUR)
                .await
                .unwrap()
                .is_none()
        );

        give_credit(&db, user_id, 0, true).await;
        assert!(
            sub.quote_credit(user_id, 10_000, Currency::EUR)
                .await
                .unwrap()
                .is_none()
        );

        give_credit(&db, user_id, 10_000_000, false).await;
        assert!(
            sub.quote_credit(user_id, 10_000, Currency::EUR)
                .await
                .unwrap()
                .is_none()
        );

        give_credit(&db, user_id, 0, true).await;
        assert!(
            sub.quote_credit(user_id, 0, Currency::EUR)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn credit_converts_and_clamps_to_the_bill() {
        let (db, sub, user_id, _sub_id) = setup().await;
        give_credit(&db, user_id, 5_000_000, true).await;

        let applied = sub
            .quote_credit(user_id, 10_000, Currency::EUR)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(applied.amount, 500);
        assert_eq!(applied.base_amount, 5_000_000);
        assert_eq!(applied.currency, Currency::EUR);

        let applied = sub
            .quote_credit(user_id, 300, Currency::EUR)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(applied.amount, 300);
        assert_eq!(applied.base_amount, 3_000_000);
    }

    #[tokio::test]
    async fn a_quote_reports_credit_and_leaves_the_bill_intact() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 5_000_000, true).await;

        let quoted = quote(&sub, sub_id).await.unwrap();
        assert_eq!(quoted.amount, 1_000);
        assert_eq!(quoted.credit.expect("credit on the quote").amount, 500);
        assert!(db.subscription_payments.lock().await.is_empty());
        assert!(db.account_credit_debits.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_topup_is_credited_in_the_company_base_currency() {
        let (db, sub, user_id, _) = setup().await;
        let id = db
            .insert_account_credit_topup(&lnvps_db::AccountCreditTopup {
                user_id,
                amount: 100_000_000,
                currency: "BTC".to_string(),
                invoice_hash: vec![9u8; 32],
                ..Default::default()
            })
            .await
            .unwrap();

        let settled = sub.settle_credit_topup(id).await.unwrap().unwrap();
        assert_eq!(settled.credit_currency.as_deref(), Some("EUR"));
        let credited = settled.credit_amount.unwrap();
        assert!(credited > 0);
        assert_eq!(
            db.get_account_credit(user_id, "EUR").await.unwrap().balance,
            credited
        );
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            0
        );
        assert!(sub.settle_credit_topup(id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_balance_in_the_bill_currency_is_spent_before_another_one() {
        let (db, sub, user_id, _) = setup().await;
        give_credit(&db, user_id, 500_000_000, true).await;
        db.adjust_account_credit(user_id, "EUR", 4_000, "refund", None)
            .await
            .unwrap();

        let credit = sub
            .quote_credit(user_id, 10_000, Currency::EUR)
            .await
            .unwrap()
            .expect("credit applies");
        assert_eq!(
            (credit.base_currency, credit.base_amount),
            (Currency::EUR, 4_000)
        );
        assert_eq!(credit.amount, 10_000);
        assert_eq!(credit.extra.len(), 1);
        assert_eq!(credit.extra[0].base_currency, Currency::BTC);
        assert_eq!(credit.extra[0].amount, 6_000);
    }

    #[tokio::test]
    async fn a_bill_is_covered_by_a_eur_balance_and_a_btc_balance_together() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 2_000_000, true).await;
        db.adjust_account_credit(user_id, "EUR", 300, "refund", None)
            .await
            .unwrap();

        let quoted = quote(&sub, sub_id).await.unwrap();
        let credit = quoted.credit.expect("credit on the quote");
        assert_eq!(credit.amount, 500);

        let payment = renew(&sub, sub_id).await.unwrap();
        assert_eq!(payment.amount, 1_000);
        let held = db
            .list_account_credit_debits_by_payment(&payment.id)
            .await
            .unwrap();
        let mut held: Vec<_> = held
            .iter()
            .map(|d| (d.currency.clone(), d.amount, d.payment_amount))
            .collect();
        held.sort();
        assert_eq!(
            held,
            vec![
                ("BTC".to_string(), 2_000_000, 200),
                ("EUR".to_string(), 300, 300)
            ]
        );
        assert_eq!(
            db.get_account_credit(user_id, "EUR").await.unwrap().balance,
            300
        );

        sub.complete_payment(&payment).await.unwrap();
        assert_eq!(
            db.get_account_credit(user_id, "EUR").await.unwrap().balance,
            0
        );
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            0
        );
    }

    #[tokio::test]
    async fn a_balance_in_another_currency_is_converted_when_none_matches() {
        let (db, sub, user_id, _) = setup().await;
        give_credit(&db, user_id, 500_000_000, true).await;

        let credit = sub
            .quote_credit(user_id, 10_000, Currency::EUR)
            .await
            .unwrap()
            .expect("credit applies");
        assert_eq!(credit.base_currency, Currency::BTC);
    }

    #[tokio::test]
    async fn a_partly_credit_funded_renewal_holds_the_credit() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 5_000_000, true).await;

        let payment = renew(&sub, sub_id).await.unwrap();
        assert_eq!(payment.amount, 1_000);
        let debit = db
            .get_account_credit_debit_by_payment(&payment.id)
            .await
            .unwrap()
            .expect("credit held");
        assert_eq!(debit.amount, 5_000_000);
        assert_eq!(debit.payment_amount, 500);
        assert_eq!(debit.expires, payment.expires);
        assert!(!debit.settled);
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            5_000_000
        );
        assert_eq!(
            db.get_account_credit_reserved(user_id, "BTC")
                .await
                .unwrap(),
            5_000_000
        );

        let credit = sub.credit_for_payment(&payment).await.unwrap().unwrap();
        assert_eq!((credit.amount, credit.currency), (500, Currency::EUR));
        assert_eq!(credit.base_amount, 5_000_000);

        sub.complete_payment(&payment).await.unwrap();
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            0
        );
    }

    #[tokio::test]
    async fn a_payment_short_of_credit_and_buying_no_measured_time_becomes_credit() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 5_000_000, true).await;
        let payment = renew(&sub, sub_id).await.unwrap();
        let held = db
            .get_account_credit_debit_by_payment(&payment.id)
            .await
            .unwrap()
            .unwrap();
        db.attach_account_credit_debit(
            held.id,
            &payment.id,
            Utc::now() - chrono::Duration::seconds(1),
        )
        .await
        .unwrap();
        db.reserve_account_credit(&lnvps_db::AccountCreditDebit {
            user_id,
            amount: 3_000_000,
            currency: "BTC".to_string(),
            payment_amount: 300,
            expires: Utc::now() + chrono::Duration::hours(1),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

        sub.complete_payment(&payment).await.unwrap();
        let row = db.get_subscription_payment(&payment.id).await.unwrap();
        assert!(!row.is_paid && row.is_closed());
        assert!(
            db.get_account_credit_debit_by_payment(&payment.id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            db.get_account_credit(user_id, "EUR").await.unwrap().balance,
            500
        );
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            5_000_000
        );
    }

    #[tokio::test]
    async fn a_settled_payment_that_cannot_be_read_back_is_reported_and_applied_later() {
        use lnvps_api_common::WorkJob;
        use std::sync::atomic::Ordering;
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 0, false).await;
        let payment = renew(&sub, sub_id).await.unwrap();

        db.fail_payment_reads.store(true, Ordering::SeqCst);
        assert!(sub.complete_payment(&payment).await.is_err());
        db.fail_payment_reads.store(false, Ordering::SeqCst);

        assert!(
            db.get_subscription_payment(&payment.id)
                .await
                .unwrap()
                .is_paid
        );
        let jobs = tokio::time::timeout(Duration::from_millis(50), sub.work_commander().recv())
            .await
            .expect("queued")
            .unwrap();
        assert!(matches!(
            &jobs[0].job,
            WorkJob::ApplySubscriptionPayment { payment_id } if *payment_id == hex::encode(&payment.id)
        ));
    }

    #[tokio::test]
    async fn held_credit_is_not_offered_to_a_second_order() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 5_000_000, true).await;

        renew(&sub, sub_id).await.unwrap();
        assert!(quote(&sub, sub_id).await.unwrap().credit.is_none());
        let second = renew(&sub, sub_id).await.unwrap();
        assert!(
            db.get_account_credit_debit_by_payment(&second.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_failed_order_releases_its_credit() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 5_000_000, true).await;

        let res = sub
            .renew_subscription_with_mode(
                sub_id,
                PaymentMethod::Revolut,
                1,
                RenewMode::Saved { method_id: None },
            )
            .await;
        assert!(res.is_err(), "no saved card to charge");
        assert_eq!(
            db.get_account_credit_reserved(user_id, "BTC")
                .await
                .unwrap(),
            0
        );
        assert!(db.account_credit_debits.lock().await.is_empty());
    }

    async fn make_hourly(db: &MockDb, sub_id: u64) {
        db.subscriptions
            .lock()
            .await
            .get_mut(&sub_id)
            .unwrap()
            .interval_type = lnvps_db::IntervalType::Hour;
    }

    /// An hourly subscription is credit-only: with no credit, or credit the
    /// customer has not opted to spend, no invoice or card charge is created.
    #[tokio::test]
    async fn an_hourly_order_without_credit_is_refused() {
        let (db, sub, user_id, sub_id) = setup().await;
        make_hourly(&db, sub_id).await;

        let err = renew(&sub, sub_id).await.unwrap_err().to_string();
        assert!(err.contains("paid from account credit"), "{err}");
        assert!(quote(&sub, sub_id).await.is_err(), "quotes refuse too");
        assert!(db.subscription_payments.lock().await.is_empty());

        // A balance that is not opted in is still no use.
        give_credit(&db, user_id, 500_000_000, false).await;
        assert!(renew(&sub, sub_id).await.is_err());
        assert!(db.subscription_payments.lock().await.is_empty());
    }

    #[tokio::test]
    async fn an_hourly_milli_euro_order_charges_a_fraction_of_a_cent() {
        let (db, sub, user_id, sub_id) = setup().await;
        make_hourly(&db, sub_id).await;
        db.subscriptions
            .lock()
            .await
            .get_mut(&sub_id)
            .unwrap()
            .currency = "MEUR".to_string();
        for li in db.subscription_line_items.lock().await.values_mut() {
            li.amount = 137;
        }
        give_credit(&db, user_id, 500_000_000, true).await;

        let payment = sub
            .renew_subscription_with_mode(sub_id, PaymentMethod::Lightning, 1, RenewMode::default())
            .await
            .unwrap();
        assert!(payment.is_paid);
        assert_eq!(payment.currency, "BTC");
        assert_eq!(payment.amount, 2_000);
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            500_000_000 - 2_000
        );
    }

    /// Credit that covers only part of the hour is refused rather than topped
    /// up with an invoice, and nothing stays held.
    #[tokio::test]
    async fn an_hourly_order_partly_covered_is_refused() {
        let (db, sub, user_id, sub_id) = setup().await;
        make_hourly(&db, sub_id).await;
        give_credit(&db, user_id, 1_000, true).await;

        assert!(renew(&sub, sub_id).await.is_err());
        assert!(db.subscription_payments.lock().await.is_empty());
        assert_eq!(
            db.get_account_credit_reserved(user_id, "BTC")
                .await
                .unwrap(),
            0
        );
        assert!(db.account_credit_debits.lock().await.is_empty());
    }

    /// With enough opted-in credit an hourly order settles with no invoice.
    #[tokio::test]
    async fn an_hourly_order_covered_by_credit_settles() {
        let (db, sub, user_id, sub_id) = setup().await;
        make_hourly(&db, sub_id).await;
        give_credit(&db, user_id, 500_000_000, true).await;

        let payment = renew(&sub, sub_id).await.unwrap();
        assert!(payment.is_paid);
        assert_eq!(payment.external_data.as_str(), CREDIT_FUNDED_MARKER);
        assert!(db.get_account_credit(user_id, "BTC").await.unwrap().balance < 500_000_000);
    }

    /// Other intervals are untouched: the same unfunded order is still created.
    #[tokio::test]
    async fn a_monthly_order_without_credit_is_still_invoiced() {
        let (_db, sub, _user_id, sub_id) = setup().await;
        let payment = renew(&sub, sub_id).await.unwrap();
        assert!(!payment.is_paid);
    }

    #[tokio::test]
    async fn a_fully_credit_funded_renewal_settles_immediately() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 20_000_000, true).await;
        let before = Utc::now();

        let payment = renew(&sub, sub_id).await.unwrap();
        assert!(payment.is_paid);
        assert_eq!(payment.external_data.as_str(), CREDIT_FUNDED_MARKER);
        let debit = db
            .get_account_credit_debit_by_payment(&payment.id)
            .await
            .unwrap()
            .unwrap();
        assert!(debit.settled);
        assert_eq!(debit.amount, 10_000_000);
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            10_000_000
        );

        let added = db.get_subscription(sub_id).await.unwrap().expires.unwrap() - before;
        assert!((29..=31).contains(&added.num_days()));
    }

    #[tokio::test]
    async fn the_fee_is_charged_only_on_what_is_collected() {
        let (db, sub, user_id, sub_id) = setup().await;
        revolut_config(&db, 20, 0).await;
        give_credit(&db, user_id, 5_000_000, true).await;
        let quoted = quote(&sub, sub_id).await.unwrap();
        assert_eq!(quoted.processing_fee, 10, "half the bill is collected");

        let (db, sub, user_id, sub_id) = setup().await;
        revolut_config(&db, 20, 0).await;
        give_credit(&db, user_id, 20_000_000, true).await;
        assert_eq!(quote(&sub, sub_id).await.unwrap().processing_fee, 0);
        let payment = renew(&sub, sub_id).await.unwrap();
        assert!(payment.is_paid, "nothing left to collect");
        assert_eq!(payment.processing_fee, 0);
    }

    #[tokio::test]
    async fn a_remainder_below_the_minimum_uses_less_credit() {
        let (db, sub, user_id, sub_id) = setup().await;
        revolut_config(&db, 0, 300).await;
        give_credit(&db, user_id, 9_000_000, true).await;

        let quoted = quote(&sub, sub_id).await.unwrap();
        let credit = quoted.credit.unwrap();
        assert_eq!(credit.amount, 700);
        assert_eq!(credit.base_amount, 7_000_000);

        let (db, sub, user_id, sub_id) = setup().await;
        revolut_config(&db, 0, 300).await;
        give_credit(&db, user_id, 2_000_000, true).await;
        assert_eq!(
            quote(&sub, sub_id).await.unwrap().credit.unwrap().amount,
            200
        );
    }

    async fn upgradable_vm(db: &MockDb, user_id: u64) -> u64 {
        use lnvps_db::{DiskInterface, DiskType, VmCustomPricing, VmCustomPricingDisk};
        db.custom_pricing.lock().await.insert(
            1,
            VmCustomPricing {
                id: 1,
                name: "custom".to_string(),
                enabled: true,
                created: Utc::now(),
                expires: None,
                region_id: 1,
                currency: "EUR".to_string(),
                cpu_cost: 200,
                memory_cost: 100,
                min_cpu: 1,
                max_cpu: 16,
                min_memory: lnvps_api_common::GB,
                max_memory: 64 * lnvps_api_common::GB,
                min_ip4: 1,
                max_ip4: 4,
                min_ip6: 1,
                max_ip6: 4,
                ..Default::default()
            },
        );
        db.custom_pricing_disk.lock().await.insert(
            1,
            VmCustomPricingDisk {
                id: 1,
                pricing_id: 1,
                kind: DiskType::SSD,
                interface: DiskInterface::PCIe,
                cost: 50,
                min_disk_size: 5 * lnvps_api_common::GB,
                max_disk_size: lnvps_api_common::TB,
            },
        );
        let (_sub_id, items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "vm".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: Some(Utc::now() + chrono::Duration::days(15)),
                    is_active: true,
                    is_setup: true,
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
                    name: "vm".to_string(),
                    description: None,
                    amount: 1000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();
        db.insert_vm(&lnvps_db::Vm {
            host_id: 1,
            user_id,
            image_id: 1,
            template_id: Some(1),
            subscription_line_item_id: items[0],
            disk_id: 1,
            mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
            ..Default::default()
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn an_upgrade_is_quoted_and_paid_with_credit() {
        let (db, sub, user_id, _sub_id) = setup().await;
        let vm_id = upgradable_vm(&db, user_id).await;
        give_credit(&db, user_id, 100_000_000_000, true).await;
        let cfg = lnvps_api_common::UpgradeConfig {
            new_cpu: Some(4),
            ..Default::default()
        };
        let cost = sub
            .pricing_engine()
            .calculate_vm_upgrade_cost(vm_id, &cfg, PaymentMethod::Lightning)
            .await
            .unwrap();
        let net = cost.upgrade.amount.value();
        let (fee, credit) = sub
            .quote_vm_upgrade_credit(
                vm_id,
                PaymentMethod::Lightning,
                net,
                cost.tax.amount,
                cost.processing_fee,
                Currency::BTC,
            )
            .await
            .unwrap();
        assert_eq!(fee, 0);
        assert_eq!(credit.unwrap().amount, net + cost.tax.amount);

        let payment = sub
            .create_vm_upgrade_payment(vm_id, &cfg, PaymentMethod::Lightning, RenewMode::default())
            .await
            .unwrap();
        assert!(payment.is_paid);
        assert_eq!(payment.external_data.as_str(), CREDIT_FUNDED_MARKER);
        assert_eq!(payment.payment_type, SubscriptionPaymentType::Upgrade);
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            100_000_000_000 - (payment.amount + payment.tax)
        );
    }

    #[tokio::test]
    async fn an_upgrade_partly_paid_with_credit_invoices_the_rest() {
        let (db, sub, user_id, _sub_id) = setup().await;
        let vm_id = upgradable_vm(&db, user_id).await;
        give_credit(&db, user_id, 1_000, true).await;
        let cfg = lnvps_api_common::UpgradeConfig {
            new_cpu: Some(4),
            ..Default::default()
        };
        let payment = sub
            .create_vm_upgrade_payment(vm_id, &cfg, PaymentMethod::Lightning, RenewMode::default())
            .await
            .unwrap();
        assert!(!payment.is_paid);
        let debit = db
            .get_account_credit_debit_by_payment(&payment.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(debit.amount, 1_000);
        assert_eq!(
            db.get_account_credit_reserved(user_id, "BTC")
                .await
                .unwrap(),
            1_000
        );
    }

    #[tokio::test]
    async fn ledger_and_balance_stay_consistent() {
        let (db, sub, user_id, sub_id) = setup().await;
        let topup_id = db
            .insert_account_credit_topup(&lnvps_db::AccountCreditTopup {
                user_id,
                amount: 10_000_000,
                currency: "BTC".to_string(),
                invoice_hash: vec![1u8; 32],
                ..Default::default()
            })
            .await
            .unwrap();
        db.settle_account_credit_topup(topup_id, "BTC", 10_000_000)
            .await
            .unwrap();
        give_credit(&db, user_id, 0, true).await;

        let first = renew(&sub, sub_id).await.unwrap();
        assert!(first.is_paid);
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            0
        );

        let second = renew(&sub, sub_id).await.unwrap();
        assert!(!second.is_paid);

        let (events, total) = db.list_account_credit_events(user_id, 10, 0).await.unwrap();
        assert_eq!(total, 2);
        assert_eq!(events[0].kind, "spend");
        assert_eq!(events[0].amount, -10_000_000);
        assert_eq!(ledger_sum(&db, user_id).await, 0);
    }

    /// Auto-renewal uses the credit balance when opted in: fully covered means
    /// the payment settles immediately with no saved payment method at all.
    #[tokio::test]
    async fn auto_renew_fully_covered_by_credit() {
        let (db, sub, user_id, sub_id) = setup().await;
        // 15.00 EUR of credit against a 10.00 EUR bill.
        give_credit(&db, user_id, 15_000_000, true).await;
        // Enable auto-renewal, and make the subscription "expiring soon" by
        // dating its expiry inside the lead window.
        let mut s = db.get_subscription(sub_id).await.unwrap();
        s.auto_renewal_enabled = true;
        s.expires = Some(Utc::now() + chrono::Duration::hours(1));
        db.update_subscription(&s).await.unwrap();

        let payment = sub.auto_renew(sub_id).await.unwrap();
        assert!(payment.is_paid, "fully credit-funded settles immediately");
        assert_eq!(payment.external_data.as_str(), CREDIT_FUNDED_MARKER);
        assert_eq!(
            db.get_account_credit(user_id, "BTC").await.unwrap().balance,
            15_000_000 - 10_000_000,
            "the bill is spent from the balance"
        );
    }

    /// A user with credit opted in but no saved payment method can still
    /// auto-renew: the worker counts credit as a method.
    #[tokio::test]
    async fn auto_renew_credit_counts_when_no_saved_method() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 15_000_000, true).await;
        let mut s = db.get_subscription(sub_id).await.unwrap();
        s.auto_renewal_enabled = true;
        s.expires = Some(Utc::now() + chrono::Duration::hours(1));
        db.update_subscription(&s).await.unwrap();

        // No saved payment method exists at all.
        assert!(
            db.list_user_payment_methods(user_id, None)
                .await
                .unwrap()
                .is_empty()
        );

        // The worker's gate would pass with credit alone; the handler itself
        // must also succeed.
        assert!(sub.auto_renew(sub_id).await.is_ok());
    }

    fn revolut_card(user_id: u64) -> lnvps_db::UserPaymentMethod {
        lnvps_db::UserPaymentMethod {
            id: 0,
            user_id,
            created: Utc::now(),
            provider: "revolut".to_string(),
            name: None,
            external_customer_id: Some("cust1".to_string().into()),
            external_id: "pm1".to_string().into(),
            gateway_method_id: None,
            card_brand: Some("VISA".to_string()),
            card_last_four: Some("5709".to_string()),
            exp_month: Some(12),
            exp_year: Some(2999),
            is_default: true,
            enabled: true,
        }
    }

    async fn auto_renewing_sub(db: &MockDb, sub_id: u64) {
        let mut s = db.get_subscription(sub_id).await.unwrap();
        s.auto_renewal_enabled = true;
        s.expires = Some(Utc::now() + chrono::Duration::hours(1));
        db.update_subscription(&s).await.unwrap();
    }

    /// Opted in but with nothing to spend, a card-only user still renews on the card.
    #[tokio::test]
    async fn auto_renew_opted_in_with_zero_balance_charges_the_card() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 0, true).await;
        db.insert_user_payment_method(&revolut_card(user_id))
            .await
            .unwrap();
        auto_renewing_sub(&db, sub_id).await;

        let payment = sub.auto_renew(sub_id).await.unwrap();
        assert_eq!(payment.payment_method, PaymentMethod::Revolut);
        assert!(
            db.get_account_credit_debit_by_payment(&payment.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Partial credit with a saved card: the card is charged the remainder.
    #[tokio::test]
    async fn auto_renew_partial_credit_charges_the_remainder_to_the_card() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 4_000_000, true).await;
        db.insert_user_payment_method(&revolut_card(user_id))
            .await
            .unwrap();
        auto_renewing_sub(&db, sub_id).await;

        let payment = sub.auto_renew(sub_id).await.unwrap();
        assert_eq!(payment.payment_method, PaymentMethod::Revolut);
        let debit = db
            .get_account_credit_debit_by_payment(&payment.id)
            .await
            .unwrap()
            .expect("credit applied");
        assert_eq!(debit.amount, 4_000_000);
    }

    /// Partial credit and no saved method cannot complete: it errors without
    /// leaving an unpaid invoice behind.
    #[tokio::test]
    async fn auto_renew_partial_credit_without_a_method_errors() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 4_000_000, true).await;
        auto_renewing_sub(&db, sub_id).await;
        let err = sub.auto_renew(sub_id).await.unwrap_err();
        assert!(err.to_string().contains("does not cover"), "{err}");
        assert!(
            db.list_subscription_payments(sub_id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// Credit covering the whole bill settles on credit even with a card saved:
    /// the card is not charged the processing fee.
    #[tokio::test]
    async fn auto_renew_full_credit_does_not_touch_the_card() {
        let (db, sub, user_id, sub_id) = setup().await;
        give_credit(&db, user_id, 15_000_000, true).await;
        db.insert_user_payment_method(&revolut_card(user_id))
            .await
            .unwrap();
        auto_renewing_sub(&db, sub_id).await;

        let payment = sub.auto_renew(sub_id).await.unwrap();
        assert!(payment.is_paid);
        assert_eq!(payment.payment_method, PaymentMethod::Lightning);
        assert_eq!(payment.external_data.as_str(), CREDIT_FUNDED_MARKER);
    }

    /// Auto-renewal is unchanged for a user without credit: no saved method
    /// means the usual error, not a credit-funnel surprise.
    #[tokio::test]
    async fn auto_renew_without_credit_falls_back_to_saved_method() {
        let (_db, sub, _user_id, sub_id) = setup().await;
        let err = sub.auto_renew(sub_id).await.unwrap_err();
        assert!(
            err.to_string().contains("No usable saved payment method"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn credit_covers_renewal_only_when_it_pays_the_whole_bill() {
        let (db, sub, user_id, sub_id) = setup().await;
        assert!(!sub.credit_covers_renewal(sub_id).await.unwrap());

        give_credit(&db, user_id, 4_000_000, true).await;
        assert!(!sub.credit_covers_renewal(sub_id).await.unwrap());

        give_credit(&db, user_id, 6_000_000, false).await;
        assert!(!sub.credit_covers_renewal(sub_id).await.unwrap());

        db.set_account_credit_auto_apply(user_id, true)
            .await
            .unwrap();
        assert!(sub.credit_covers_renewal(sub_id).await.unwrap());
    }
}
