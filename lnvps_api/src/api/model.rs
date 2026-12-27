// Re-export common API models
pub use lnvps_api_common::*;

use crate::exchange::{ExchangeRateService, alt_prices};
use anyhow::Result;
use chrono::{DateTime, NaiveDate, Utc};
use humantime::format_duration;
use lnvps_api_common::{ApiDiskInterface, ApiDiskType};
use lnvps_db::{CpuArch, CpuMfg, PaymentMethod, VmCustomTemplate};

use payments_rs::currency::{Currency, CurrencyAmount};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use uuid::{Uuid, Variant, Version};

/// The envelope shares the order identity field across both create routes.
#[derive(Deserialize)]
pub struct VmOrderRequest<T> {
    #[serde(default, deserialize_with = "deserialize_order_id")]
    pub order_id: Option<Uuid>,
    #[serde(flatten)]
    pub order: T,
}

fn deserialize_order_id<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Uuid>, D::Error> {
    let raw = String::deserialize(de)?;
    let invalid = || serde::de::Error::custom("order_id must be a canonical lowercase UUIDv4");
    let uuid = Uuid::parse_str(&raw).map_err(|_| invalid())?;
    if uuid.get_version() != Some(Version::Random)
        || uuid.get_variant() != Variant::RFC4122
        || uuid.hyphenated().to_string() != raw
    {
        return Err(invalid());
    }
    Ok(Some(uuid))
}

/// A versioned digest distinguishes the two routes and their typed fields.
/// Default-valued fields must be omitted to keep existing request digests stable.
#[derive(Serialize)]
pub enum VmOrderPayload {
    Standard(CreateVmRequest),
    Custom(ApiCustomVmOrder),
}

impl VmOrderPayload {
    pub fn digest(&self) -> Result<[u8; 32]> {
        let body = match self {
            Self::Standard(_) => serde_json::to_vec(self)?,
            Self::Custom(order) => {
                let mut order = order.clone();
                // Use the same CPU selector interpretation as placement. A
                // feature list describes a set of requirements on the host.
                let spec = VmCustomTemplate::from(order.spec.clone());
                order.spec.cpu_mfg =
                    (spec.cpu_mfg != CpuMfg::Unknown).then(|| spec.cpu_mfg.to_string());
                order.spec.cpu_arch =
                    (spec.cpu_arch != CpuArch::Unknown).then(|| spec.cpu_arch.to_string());
                order.spec.cpu_feature =
                    spec.cpu_features.iter().map(ToString::to_string).collect();
                order.spec.cpu_feature.sort_unstable();
                order.spec.cpu_feature.dedup();
                serde_json::to_vec(&Self::Custom(order))?
            }
        };
        let mut digest = Sha256::new();
        digest.update(b"vm-order-request:v1\0");
        digest.update(body);
        Ok(digest.finalize().into())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ApiCustomVmOrder {
    #[serde(flatten)]
    pub spec: ApiCustomVmRequest,
    pub image_id: u64,
    pub ssh_key_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data: Option<String>,
}

#[derive(Serialize)]
pub struct ApiTemplatesResponse {
    pub templates: Vec<ApiVmTemplate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_template: Option<Vec<ApiCustomTemplateParams>>,
    /// Both VM create routes honour account-scoped order IDs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub honours_order_id: Option<bool>,
}

impl ApiTemplatesResponse {
    pub async fn expand_pricing(&mut self, rates: &Arc<dyn ExchangeRateService>) -> Result<()> {
        let rates = rates.list_rates().await?;

        for template in &mut self.templates {
            let list_price = CurrencyAmount::from_u64(
                template.cost_plan.currency.into(),
                template.cost_plan.amount,
            );
            for alt_price in alt_prices(&rates, list_price) {
                template.cost_plan.other_price.push(ApiPrice {
                    currency: alt_price.currency().into(),
                    amount: alt_price.value(),
                });
            }
        }
        Ok(())
    }
}

/// Price for a custom VM order.
#[derive(Serialize)]
pub struct ApiCustomVmPrice {
    pub currency: ApiCurrency,
    pub amount: u64,
    /// **Deprecated (#230)** — the same price converted to the other supported
    /// currencies. Use `GET /api/v1/exchange-rate` instead. Still populated for
    /// backward compatibility; will be removed in a future release.
    pub other_price: Vec<ApiPrice>,
    /// Billing period the amount buys, same shape as a standard template's cost
    /// plan. Follows the custom pricing model's interval (monthly by default).
    pub interval_amount: u64,
    pub interval_type: ApiIntervalType,
}

impl ApiCustomVmPrice {
    /// Build from what one billing interval of a custom pricing model costs,
    /// expanding conversions to the other supported currencies.
    ///
    /// `price` is kept in its fine `1/scale` unit. A fiat price per hour is a
    /// fraction of a cent, which a whole fiat amount can't state, so a price
    /// that doesn't come out in whole minor units is quoted in BTC millisats
    /// (as hourly VMs are paid from credit) instead of being rounded up to the
    /// next cent.
    pub async fn from_price(
        price: &PricingData,
        rates: &Arc<dyn ExchangeRateService>,
    ) -> Result<Self> {
        let rate_list = rates.list_rates().await?;
        let raw = price.total_raw();
        let amount = if price.scale <= 1 {
            CurrencyAmount::from_u64(price.currency, raw)
        } else if raw % price.scale == 0 {
            CurrencyAmount::from_u64(price.currency, raw / price.scale)
        } else {
            // Convert the raw price directly; fall back to rounded-up fiat if
            // there is no BTC rate to convert with.
            rate_list
                .iter()
                .filter(|r| r.can_convert(price.currency) && r.can_convert(Currency::BTC))
                .find_map(|r| {
                    r.convert_scaled(CurrencyAmount::from_u64(price.currency, raw), price.scale)
                        .ok()
                })
                .unwrap_or_else(|| CurrencyAmount::from_u64(price.currency, price.total()))
        };
        let other_price = alt_prices(&rate_list, amount)
            .into_iter()
            .map(|p| ApiPrice {
                currency: p.currency().into(),
                amount: p.value(),
            })
            .collect();
        Ok(Self {
            currency: amount.currency().into(),
            amount: amount.value(),
            other_price,
            interval_amount: price.interval_amount,
            interval_type: price.interval_type.into(),
        })
    }
}

/// Server exchange rates for cross-currency reconciliation (issue #230).
///
/// Exposes the rates the pricing engine already maintains (BTC spot + fiat FX)
/// so clients can convert any amount between supported currencies — e.g. gate a
/// payment method's `min_amount` (quoted in its own currency) against an order
/// priced in a different currency, or render conversions where `other_price`
/// isn't provided.
#[derive(Serialize)]
pub struct ApiExchangeRates {
    /// Server time the rates were read (ISO 8601). Rates refresh on the cache
    /// TTL (~5 min); use this to show/refresh staleness client-side.
    pub updated: DateTime<Utc>,
    /// The base currency the `rates` map is quoted from.
    pub base: ApiCurrency,
    /// `1` unit of `base` equals `rates[X]` units of currency `X`, in standard
    /// units (decimal EUR/USD/… or BTC). Excludes `base` itself. Conversion
    /// between any two currencies A and B is `rates[B] / rates[A]`.
    pub rates: HashMap<String, f64>,
}

impl ApiExchangeRates {
    /// Smallest units per standard unit, matching the pricing engine /
    /// payments-rs (BTC = 1e11 milli-sats, all fiat = 100 cents).
    fn scale(c: Currency) -> f64 {
        match c {
            Currency::BTC => 1.0e11,
            _ => 100.0,
        }
    }

    /// Build the rate table for `base` from the exchange service, reusing the
    /// same `alt_prices` routing (direct + BTC cross-hop) that powers
    /// `other_price`, so client-side gating agrees with server-side acceptance.
    pub async fn build(base: Currency, rates: &Arc<dyn ExchangeRateService>) -> Result<Self> {
        let rate_list = rates.list_rates().await?;
        // Convert a large base amount (1,000,000 standard units) rather than a
        // single unit, so the derived per-unit rate isn't degraded by
        // smallest-unit rounding of a tiny value.
        const UNITS: f64 = 1_000_000.0;
        let src = CurrencyAmount::from_u64(base, (UNITS * Self::scale(base)) as u64);
        let mut map = HashMap::new();
        for alt in alt_prices(&rate_list, src) {
            let standard = alt.value() as f64 / Self::scale(alt.currency());
            map.insert(alt.currency().to_string(), standard / UNITS);
        }
        Ok(Self {
            updated: Utc::now(),
            base: base.into(),
            rates: map,
        })
    }
}

// Models that are only used in lnvps_api (moved from common)

#[derive(Serialize, Deserialize)]
pub struct VMPatchRequest {
    /// SSH key assigned to vm
    pub ssh_key_id: Option<u64>,
    /// Reverse DNS PTR domain
    pub reverse_dns: Option<String>,
    /// Enable automatic renewal via NWC for this VM
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_renewal_enabled: Option<bool>,
}

#[derive(Serialize, Deserialize)]
pub struct AccountPatchRequest {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub email: Option<Option<String>>,
    /// Whether the email address has been verified (read-only, ignored on PATCH)
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// Account authentication type: `nostr` (native Nostr key) or `oauth`
    /// (external login; `pubkey` is a synthetic id, not a usable Nostr key).
    /// Read-only, ignored on PATCH. Use it to hide Nostr-only UI (npub display,
    /// NIP-17 DM settings) for OAuth accounts.
    #[serde(skip_deserializing)]
    pub account_type: String,
    pub contact_nip17: bool,
    pub contact_email: bool,
    #[serde(default)]
    pub contact_telegram: bool,
    /// Whether a Telegram chat is linked (read-only, ignored on PATCH)
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub telegram_linked: Option<bool>,
    #[serde(default)]
    pub contact_whatsapp: bool,
    /// The verified WhatsApp number, if any (read-only, ignored on PATCH)
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub whatsapp_number: Option<String>,
    /// Whether the WhatsApp number is verified (read-only, ignored on PATCH)
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub whatsapp_verified: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub country_code: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub name: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub address_1: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub address_2: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub state: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub city: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub postcode: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub tax_id: Option<Option<String>>,
    /// Tax (VAT) rate that will be applied to this user's payments, per seller
    /// company (read-only, ignored on PATCH)
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub tax: Option<Vec<AccountTaxInfo>>,
}

/// Result of a successful account PATCH.
///
/// Carries any non-fatal warnings raised while saving — currently VIES
/// name/address mismatches, which do not block the save.
#[derive(Serialize, Deserialize, Default)]
pub struct AccountPatchResult {
    /// Non-fatal warnings for the client to surface to the user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// The tax (VAT) that will be charged to a user for a given seller company,
/// determined from the user's current billing information (VAT number,
/// declared country, IP-derived country).
#[derive(Serialize, Deserialize)]
pub struct AccountTaxInfo {
    /// Seller company id
    pub company_id: u64,
    /// Seller company name
    pub company_name: String,
    /// VAT rate applied, as a percentage (e.g. 23.0 for 23%)
    pub rate: f32,
    /// Place-of-supply country (ISO 3166-1 alpha-3), if determined
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    /// How the sale is treated: `domestic`, `oss_b2c`, `reverse_charge`,
    /// `out_of_scope` or `undetermined_default`
    pub treatment: String,
}

impl AccountTaxInfo {
    /// Build the API view of a tax determination for one seller company.
    pub fn from_determination(
        company: &lnvps_db::Company,
        d: &lnvps_api_common::TaxDetermination,
    ) -> Self {
        Self {
            company_id: company.id,
            company_name: company.name.clone(),
            rate: d.rate,
            country_code: d.country_code.clone(),
            treatment: d.treatment_str(),
        }
    }
}

/// A saved payment method for automatic renewals. Never exposes the underlying
/// provider tokens / NWC connection string.
#[derive(Serialize, Deserialize)]
pub struct PaymentMethodResponse {
    pub id: u64,
    /// Payment processor: `nwc` or `revolut`
    pub provider: String,
    /// Optional user-defined label
    pub name: Option<String>,
    pub created: DateTime<Utc>,
    pub card_brand: Option<String>,
    pub card_last_four: Option<String>,
    pub exp_month: Option<u16>,
    pub exp_year: Option<u16>,
    pub is_default: bool,
    pub enabled: bool,
}

impl From<lnvps_db::UserPaymentMethod> for PaymentMethodResponse {
    fn from(m: lnvps_db::UserPaymentMethod) -> Self {
        PaymentMethodResponse {
            id: m.id,
            provider: m.provider,
            name: m.name,
            created: m.created,
            card_brand: m.card_brand,
            card_last_four: m.card_last_four,
            exp_month: m.exp_month,
            exp_year: m.exp_year,
            is_default: m.is_default,
            enabled: m.enabled,
        }
    }
}

/// Add a Nostr Wallet Connect connection as a saved payment method.
#[derive(Deserialize)]
pub struct AddNwcPaymentMethodRequest {
    pub nwc_connection_string: String,
    /// Optional user-defined label
    pub name: Option<String>,
}

/// Update a saved payment method (label / set default / enable-disable).
#[derive(Deserialize)]
pub struct PatchPaymentMethodRequest {
    pub is_default: Option<bool>,
    pub enabled: Option<bool>,
    /// Set/clear the user-defined label. Use `Some(Some(..))` to set, `Some(None)` to clear.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub name: Option<Option<String>>,
}

impl From<lnvps_db::User> for AccountPatchRequest {
    fn from(user: lnvps_db::User) -> Self {
        let has_email = !user.email.is_empty();
        let email_str: String = user.email.into();
        AccountPatchRequest {
            email: if has_email {
                Some(Some(email_str))
            } else {
                None
            },
            email_verified: has_email.then_some(user.email_verified),
            account_type: user.account_type.to_string(),
            contact_nip17: user.contact_nip17,
            contact_email: user.contact_email,
            contact_telegram: user.contact_telegram,
            telegram_linked: Some(user.telegram_chat_id.is_some()),
            contact_whatsapp: user.contact_whatsapp,
            whatsapp_number: user.whatsapp_number.clone(),
            whatsapp_verified: Some(user.whatsapp_verified),
            country_code: Some(user.country_code),
            name: Some(user.billing_name.map(|v| v.as_str().to_string())),
            address_1: Some(user.billing_address_1.map(|v| v.as_str().to_string())),
            address_2: Some(user.billing_address_2.map(|v| v.as_str().to_string())),
            state: Some(user.billing_state.map(|v| v.as_str().to_string())),
            city: Some(user.billing_city.map(|v| v.as_str().to_string())),
            postcode: Some(user.billing_postcode.map(|v| v.as_str().to_string())),
            tax_id: Some(user.billing_tax_id.map(|v| v.as_str().to_string())),
            tax: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct CreateVmRequest {
    pub template_id: u64,
    pub image_id: u64,
    pub ssh_key_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct CreateSshKey {
    pub name: String,
    pub key_data: String,
}

#[derive(Serialize, Deserialize)]
pub struct ApiVmPayment {
    pub id: String,
    pub vm_id: u64,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub amount: u64,
    pub tax: u64,
    pub processing_fee: u64,
    pub currency: String,
    pub is_paid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paid_at: Option<DateTime<Utc>>,
    pub data: ApiPaymentData,
    pub time: u64,
    pub is_upgrade: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_params: Option<String>,
    /// Money returned to the customer rather than collected from them (issue
    /// #193). `amount`/`tax` are the magnitude refunded, so a client totalling
    /// what this VM cost must subtract these rows. `data` is empty: a refund has
    /// no invoice to pay.
    pub is_refund: bool,
    /// The discount applied to this payment, when a code was used. `amount`
    /// (and `tax`) are already net of it — this is the line to *show*, not a
    /// further reduction to apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discount: Option<ApiDiscount>,
    /// Account credit applied to this payment, when the balance covered part of
    /// it. A payment method, not a price change: `amount` is the full (discounted)
    /// bill; `credit.amount` is the part the balance covered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit: Option<ApiCredit>,
}

/// A priced renewal order, computed without creating a payment.
///
/// Mirrors [`ApiVmPayment`] field-for-field (minus the invoice) so a client can
/// render the quote and the resulting payment with one code path.
#[derive(Serialize, Deserialize)]
pub struct ApiRenewalQuote {
    /// Net amount, already reduced by any discount, in the smallest unit of
    /// `currency` (cents for fiat, millisats for BTC).
    pub amount: u64,
    /// Tax on `amount`.
    pub tax: u64,
    /// Payment-provider fee, charged on `amount + tax`.
    pub processing_fee: u64,
    /// Currency of every amount here, determined by the payment method.
    pub currency: String,
    /// Seconds this order would add to the subscription expiry.
    pub time: u64,
    /// The discount that would be applied, when a code was supplied. `amount`
    /// and `tax` are already net of it — this is the line to *show*, not a
    /// further reduction to apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discount: Option<ApiDiscount>,
    /// Account credit that would be applied, when the user opted in and has a
    /// positive balance. A payment method, not a price change: `amount`, `tax`
    /// and `processing_fee` are the full bill; `credit.amount` is the part
    /// covered by the balance, so the external invoice is for the remainder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit: Option<ApiCredit>,
}

impl From<crate::subscription::RenewalQuote> for ApiRenewalQuote {
    fn from(q: crate::subscription::RenewalQuote) -> Self {
        Self {
            amount: q.amount,
            tax: q.tax,
            processing_fee: q.processing_fee,
            currency: q.currency.to_string(),
            time: q.time_value,
            discount: q.discount.map(|d| ApiDiscount {
                code: d.code,
                amount_off: d.amount_off,
            }),
            credit: q.credit.map(|c| ApiCredit {
                amount: c.amount,
                currency: c.currency.to_string(),
            }),
        }
    }
}

/// Account credit covering part of a bill, in the bill's currency.
#[derive(Serialize, Deserialize)]
pub struct ApiCredit {
    pub amount: u64,
    pub currency: String,
}

/// A discount applied to a payment.
#[derive(Serialize, Deserialize)]
pub struct ApiDiscount {
    /// The code the customer entered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Amount taken off, in the payment's currency and smallest unit (cents for
    /// fiat, millisats for BTC).
    pub amount_off: u64,
}

impl From<lnvps_db::DiscountRedemption> for ApiDiscount {
    fn from(r: lnvps_db::DiscountRedemption) -> Self {
        Self {
            code: None,
            amount_off: r.amount_off,
        }
    }
}

#[derive(Serialize)]
pub struct ApiInvoiceItem {
    /// Raw amount in smallest currency unit (cents for fiat, millisats for BTC)
    pub amount: u64,
    /// Raw tax amount in smallest currency unit (cents for fiat, millisats for BTC)
    pub tax: u64,
    /// Raw processing fee amount in smallest currency unit (cents for fiat, millisats for BTC)
    pub processing_fee: u64,
    /// Raw currency string
    pub currency: String,
    /// Raw duration in seconds
    pub time: u64,
    /// Human-readable amount string (e.g. "EUR 8.55" or "BTC 0.00001320")
    pub formatted_amount: String,
    /// Human-readable tax string (e.g. "EUR 1.97" or "BTC 0.00000304")
    pub formatted_tax: String,
    /// Human-readable processing fee string (e.g. "EUR 0.30" or "BTC 0.00000050")
    pub formatted_processing_fee: String,
    /// True when a non-zero processing fee applies (drives conditional display)
    pub has_processing_fee: bool,
    /// Human-readable duration string (e.g. "1month" or "30days")
    pub formatted_duration: String,
}

impl ApiInvoiceItem {
    /// Creates a formatted invoice item from raw payment data
    pub fn from_payment_data(
        amount: u64,
        tax: u64,
        processing_fee: u64,
        currency: &str,
        time_seconds: u64,
    ) -> Result<Self, anyhow::Error> {
        let cur: payments_rs::currency::Currency = currency
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid currency: {}", currency))?;
        let formatted_amount =
            payments_rs::currency::CurrencyAmount::from_u64(cur, amount).to_string();
        let formatted_tax = payments_rs::currency::CurrencyAmount::from_u64(cur, tax).to_string();
        let formatted_processing_fee =
            payments_rs::currency::CurrencyAmount::from_u64(cur, processing_fee).to_string();
        let duration = Duration::from_secs(time_seconds);
        let formatted_duration = format_duration(duration).to_string();
        Ok(Self {
            amount,
            tax,
            processing_fee,
            currency: currency.to_string(),
            time: time_seconds,
            formatted_amount,
            formatted_tax,
            formatted_processing_fee,
            has_processing_fee: processing_fee > 0,
            formatted_duration,
        })
    }

    /// Creates a formatted invoice item from a SubscriptionPayment
    pub fn from_subscription_payment(
        payment: &lnvps_db::SubscriptionPayment,
    ) -> Result<Self, anyhow::Error> {
        Self::from_payment_data(
            payment.amount,
            payment.tax,
            payment.processing_fee,
            &payment.currency,
            payment.time_value.unwrap_or(0),
        )
    }
}

impl ApiVmPayment {
    /// Convert a `SubscriptionPayment` to an `ApiVmPayment`.
    /// The `vm_id` must be provided because `SubscriptionPayment` only knows the subscription.
    pub fn from_subscription_payment(
        value: lnvps_db::SubscriptionPayment,
        vm_id: u64,
    ) -> anyhow::Result<Self> {
        let upgrade_params = value
            .metadata
            .as_ref()
            .map(|m| serde_json::to_string(m).unwrap_or_default());
        let is_upgrade = value.payment_type == lnvps_db::SubscriptionPaymentType::Upgrade;
        let is_refund = value.payment_type.is_refund();
        // A refund carries no payment instrument — `external_data` is empty, so
        // the provider-specific parsing below would fail and take the whole
        // payment list down with it (this converter is collected with `?`).
        let data = if is_refund {
            ApiPaymentData::Lightning(String::new())
        } else if value.external_data.as_str() == crate::subscription::CREDIT_FUNDED_MARKER {
            ApiPaymentData::Credit
        } else {
            match &value.payment_method {
                PaymentMethod::Lightning => ApiPaymentData::Lightning(value.external_data.into()),
                PaymentMethod::OnChain => ApiPaymentData::OnChain {
                    address: value.external_data.into(),
                    outpoint: lnvps_api_common::deposit_outpoint(
                        &value.external_id,
                        value.metadata.as_ref(),
                    ),
                },
                PaymentMethod::FixedFloat => {
                    let data = crate::swap::SwapData::parse(value.external_data.as_str()).map_err(
                        |e| anyhow::anyhow!("Failed to parse FixedFloat payment data: {}", e),
                    )?;
                    ApiPaymentData::FixedFloat {
                        coin: data.coin,
                        address: data.deposit_address,
                        amount: data.deposit_amount,
                        outpoint: lnvps_api_common::deposit_outpoint(
                            &value.external_id,
                            value.metadata.as_ref(),
                        ),
                    }
                }
                PaymentMethod::Revolut => {
                    #[derive(Deserialize)]
                    struct RevolutData {
                        pub token: String,
                    }
                    let data: RevolutData = serde_json::from_str(value.external_data.as_str())
                        .map_err(|e| {
                            anyhow::anyhow!("Failed to parse Revolut payment data: {}", e)
                        })?;
                    ApiPaymentData::Revolut { token: data.token }
                }
                PaymentMethod::Paypal => anyhow::bail!("PayPal payments are not supported"),
                PaymentMethod::Gateway => anyhow::bail!("Gateway is not a payment method"),
                PaymentMethod::Stripe => {
                    #[derive(Deserialize)]
                    struct StripeData {
                        pub session_id: String,
                    }
                    let data: StripeData = serde_json::from_str(value.external_data.as_str())
                        .map_err(|e| {
                            anyhow::anyhow!("Failed to parse Stripe payment data: {}", e)
                        })?;
                    ApiPaymentData::Stripe {
                        session_id: data.session_id,
                    }
                }
            }
        };
        Ok(Self {
            id: hex::encode(&value.id),
            vm_id,
            created: value.created,
            expires: value.expires,
            amount: value.amount,
            tax: value.tax,
            processing_fee: value.processing_fee,
            currency: value.currency,
            is_paid: value.is_paid,
            paid_at: value.paid_at,
            time: value.time_value.unwrap_or(0),
            is_upgrade,
            upgrade_params,
            data,
            is_refund,
            // Filled by handlers that have the database to look it up.
            discount: None,
            credit: None,
        })
    }
}

#[derive(Serialize, Deserialize)]
pub struct ApiPaymentInfo {
    pub name: ApiPaymentMethod,

    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, String>,

    pub currencies: Vec<ApiCurrency>,

    /// Processing fee percentage rate (e.g., 1.0 for 1%)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processing_fee_rate: Option<f32>,

    /// Processing fee base amount in smallest currency units (cents for fiat, millisats for BTC)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processing_fee_base: Option<u64>,

    /// Currency for the processing fee base
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processing_fee_currency: Option<String>,

    /// Minimum processable amount in smallest units of `min_amount_currency`
    /// (cents for fiat, millisats for BTC). Payments below this are rejected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_amount: Option<u64>,

    /// Currency for `min_amount`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_amount_currency: Option<String>,
}

/// Payment data related to the payment method
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiPaymentData {
    /// Just an LN invoice
    Lightning(String),
    /// Revolut order data
    Revolut {
        /// Order token
        token: String,
    },
    /// Stripe checkout session
    Stripe {
        /// Stripe checkout session ID
        session_id: String,
    },
    /// On-chain bitcoin payment
    OnChain {
        /// Bitcoin receive address
        address: String,
        /// Outpoint (`"{txid}:{vout}"`) of the detected deposit. Set as soon as a
        /// deposit is first seen in the mempool (0-conf), before it confirms, so
        /// clients can show "payment received, waiting for confirmation". `None`
        /// while no deposit has been seen yet (still waiting for payment). Once
        /// `is_paid` is true the deposit has confirmed.
        #[serde(skip_serializing_if = "Option::is_none")]
        outpoint: Option<String>,
    },
    /// A cryptocurrency paid through a swap that settles to our Bitcoin wallet
    FixedFloat {
        /// Coin to send, e.g. `XMR`
        coin: String,
        /// Deposit address for `coin`
        address: String,
        /// Amount of `coin` to send, as a decimal string
        amount: String,
        /// Outpoint (`"{txid}:{vout}"`) of the Bitcoin the swap delivered, set
        /// once it is seen in the mempool. `None` until the swap pays out.
        #[serde(skip_serializing_if = "Option::is_none")]
        outpoint: Option<String>,
    },
    /// Paid in full from account credit; nothing to pay externally.
    Credit,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiPaymentMethod {
    #[default]
    Lightning,
    Revolut,
    Paypal,
    Stripe,
    NWC,
    LNURL,
    OnChain,
    FixedFloat,
    /// Paid in full from account credit. Only appears on payment records.
    Credit,
}

impl ApiPaymentMethod {
    pub fn for_payment(method: PaymentMethod, external_data: &str) -> Self {
        if external_data == crate::subscription::CREDIT_FUNDED_MARKER {
            ApiPaymentMethod::Credit
        } else {
            ApiPaymentMethod::from(method)
        }
    }
}

impl From<PaymentMethod> for ApiPaymentMethod {
    fn from(value: PaymentMethod) -> Self {
        match value {
            PaymentMethod::Lightning => ApiPaymentMethod::Lightning,
            PaymentMethod::Revolut => ApiPaymentMethod::Revolut,
            PaymentMethod::Paypal => ApiPaymentMethod::Paypal,
            PaymentMethod::Stripe => ApiPaymentMethod::Stripe,
            PaymentMethod::OnChain => ApiPaymentMethod::OnChain,
            PaymentMethod::FixedFloat => ApiPaymentMethod::FixedFloat,
            PaymentMethod::Gateway => ApiPaymentMethod::default(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct ApiCompany {
    pub id: u64,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postcode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tax_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

impl From<lnvps_db::Company> for ApiCompany {
    fn from(value: lnvps_db::Company) -> Self {
        Self {
            email: value.email,
            country_code: value.country_code,
            name: value.name,
            id: value.id,
            address_1: value.address_1,
            address_2: value.address_2,
            state: value.state,
            city: value.city,
            postcode: value.postcode,
            tax_id: value.tax_id,
            phone: value.phone,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiVmHistoryInitiator {
    /// Action initiated by the VM owner
    Owner,
    /// Action initiated by the system
    System,
    /// Action initiated by another user
    Other,
}

#[derive(Serialize)]
pub struct ApiVmSnapshot {
    pub name: String,
    pub description: Option<String>,
    pub created: Option<DateTime<Utc>>,
}

impl From<lnvps_api_common::host::VmSnapshot> for ApiVmSnapshot {
    fn from(value: lnvps_api_common::host::VmSnapshot) -> Self {
        Self {
            name: value.name,
            description: value.description,
            created: value.created,
        }
    }
}

#[derive(Deserialize)]
pub struct CreateVmSnapshotRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Serialize)]
pub struct ApiVmHistory {
    /// Unique history entry ID
    pub id: u64,
    /// VM ID this history entry belongs to
    pub vm_id: u64,
    /// Type of action that was performed
    pub action_type: String,
    /// When this action occurred
    pub timestamp: DateTime<Utc>,
    /// Who initiated this action
    pub initiated_by: ApiVmHistoryInitiator,
    /// Previous VM state/configuration if applicable (JSON)
    pub previous_state: Option<String>,
    /// New VM state/configuration if applicable (JSON)
    pub new_state: Option<String>,
    /// Additional metadata about the action (JSON)
    pub metadata: Option<String>,
    /// Human-readable description of the action
    pub description: Option<String>,
}

impl ApiVmHistory {
    pub fn from_with_owner(value: lnvps_db::VmHistory, vm_owner_id: u64) -> Self {
        let initiated_by = match value.initiated_by_user {
            None => ApiVmHistoryInitiator::System,
            Some(user_id) if user_id == vm_owner_id => ApiVmHistoryInitiator::Owner,
            Some(_) => ApiVmHistoryInitiator::Other,
        };

        Self {
            id: value.id,
            vm_id: value.vm_id,
            action_type: value.action_type.to_string(),
            timestamp: value.timestamp,
            initiated_by,
            previous_state: value
                .previous_state
                .map(|v| String::from_utf8_lossy(&v).to_string()),
            new_state: value
                .new_state
                .map(|v| String::from_utf8_lossy(&v).to_string()),
            metadata: value
                .metadata
                .map(|v| String::from_utf8_lossy(&v).to_string()),
            description: value.description,
        }
    }
}

// Simplified versions without complex dependencies
#[derive(Clone, Serialize, Deserialize)]
pub struct ApiCustomVmRequest {
    pub pricing_id: u64,
    pub cpu: u16,
    pub memory: u64,
    pub disk: u64,
    pub disk_type: ApiDiskType,
    pub disk_interface: ApiDiskInterface,
    /// CPU manufacturer as string (e.g. "intel", "amd", "apple")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_mfg: Option<String>,
    /// CPU architecture as string (e.g. "x86_64", "arm64")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_arch: Option<String>,
    /// CPU features as strings (e.g. "AVX2", "AES", "VMX")
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpu_feature: Vec<String>,
    /// IPv4 addresses to assign; defaults to 1, the count every order implied
    /// before this was selectable.
    #[serde(
        default = "default_ip_count",
        skip_serializing_if = "is_default_ip_count"
    )]
    pub ip4_count: u16,
    /// IPv6 addresses to assign; defaults to 1.
    #[serde(
        default = "default_ip_count",
        skip_serializing_if = "is_default_ip_count"
    )]
    pub ip6_count: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_gb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_mbps: Option<u32>,
}

fn default_ip_count() -> u16 {
    1
}

fn is_default_ip_count(count: &u16) -> bool {
    *count == default_ip_count()
}

impl From<ApiCustomVmRequest> for VmCustomTemplate {
    fn from(value: ApiCustomVmRequest) -> Self {
        // Parse CPU features from strings
        let cpu_features: Vec<lnvps_db::CpuFeature> = value
            .cpu_feature
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();

        VmCustomTemplate {
            id: 0,
            cpu: value.cpu,
            memory: value.memory,
            disk_size: value.disk,
            disk_type: value.disk_type.into(),
            disk_interface: value.disk_interface.into(),
            pricing_id: value.pricing_id,
            ip4_count: value.ip4_count,
            ip6_count: value.ip6_count,
            cpu_mfg: value
                .cpu_mfg
                .and_then(|s| s.parse().ok())
                .unwrap_or_default(),
            cpu_arch: value
                .cpu_arch
                .and_then(|s| s.parse().ok())
                .unwrap_or_default(),
            cpu_features: cpu_features.into(),
            transfer_gb: value.transfer_gb,
            network_mbps: value.network_mbps,
            ..Default::default()
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct ApiVmUpgradeRequest {
    pub cpu: Option<u16>,
    pub memory: Option<u64>,
    pub disk: Option<u64>,
    #[serde(default)]
    pub transfer_gb: Option<u32>,
    #[serde(default)]
    pub network_mbps: Option<u32>,
}

impl From<ApiVmUpgradeRequest> for UpgradeConfig {
    fn from(req: ApiVmUpgradeRequest) -> Self {
        Self {
            new_cpu: req.cpu,
            new_memory: req.memory,
            new_disk: req.disk,
            new_transfer_gb: req.transfer_gb,
            new_network_mbps: req.network_mbps,
        }
    }
}

#[derive(Serialize)]
pub struct ApiVmUpgradeQuote {
    /// Net prorated upgrade cost (before tax).
    pub cost_difference: ApiPrice,
    pub new_renewal_cost: ApiPrice,
    pub discount: ApiPrice,
    /// VAT charged on the upgrade cost.
    pub tax: ApiPrice,
    /// Payment processing fee added on top (zero for Lightning).
    pub processing_fee: ApiPrice,
    /// Account credit that would cover part of the upgrade.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit: Option<ApiCredit>,
}

// ============================================================================
// Firewall Models (#36)
// ============================================================================

/// Direction a firewall rule applies to
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiFirewallDirection {
    Inbound,
    Outbound,
}

impl From<lnvps_db::VmFirewallDirection> for ApiFirewallDirection {
    fn from(v: lnvps_db::VmFirewallDirection) -> Self {
        match v {
            lnvps_db::VmFirewallDirection::Inbound => ApiFirewallDirection::Inbound,
            lnvps_db::VmFirewallDirection::Outbound => ApiFirewallDirection::Outbound,
        }
    }
}

impl From<ApiFirewallDirection> for lnvps_db::VmFirewallDirection {
    fn from(v: ApiFirewallDirection) -> Self {
        match v {
            ApiFirewallDirection::Inbound => lnvps_db::VmFirewallDirection::Inbound,
            ApiFirewallDirection::Outbound => lnvps_db::VmFirewallDirection::Outbound,
        }
    }
}

/// Protocol a firewall rule matches
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiFirewallProtocol {
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl From<lnvps_db::VmFirewallProtocol> for ApiFirewallProtocol {
    fn from(v: lnvps_db::VmFirewallProtocol) -> Self {
        match v {
            lnvps_db::VmFirewallProtocol::Any => ApiFirewallProtocol::Any,
            lnvps_db::VmFirewallProtocol::Tcp => ApiFirewallProtocol::Tcp,
            lnvps_db::VmFirewallProtocol::Udp => ApiFirewallProtocol::Udp,
            lnvps_db::VmFirewallProtocol::Icmp => ApiFirewallProtocol::Icmp,
        }
    }
}

impl From<ApiFirewallProtocol> for lnvps_db::VmFirewallProtocol {
    fn from(v: ApiFirewallProtocol) -> Self {
        match v {
            ApiFirewallProtocol::Any => lnvps_db::VmFirewallProtocol::Any,
            ApiFirewallProtocol::Tcp => lnvps_db::VmFirewallProtocol::Tcp,
            ApiFirewallProtocol::Udp => lnvps_db::VmFirewallProtocol::Udp,
            ApiFirewallProtocol::Icmp => lnvps_db::VmFirewallProtocol::Icmp,
        }
    }
}

/// Action taken when a firewall rule matches
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiFirewallAction {
    Drop,
    Accept,
    Reject,
}

impl From<lnvps_db::VmFirewallRuleAction> for ApiFirewallAction {
    fn from(v: lnvps_db::VmFirewallRuleAction) -> Self {
        match v {
            lnvps_db::VmFirewallRuleAction::Drop => ApiFirewallAction::Drop,
            lnvps_db::VmFirewallRuleAction::Accept => ApiFirewallAction::Accept,
            lnvps_db::VmFirewallRuleAction::Reject => ApiFirewallAction::Reject,
        }
    }
}

impl From<ApiFirewallAction> for lnvps_db::VmFirewallRuleAction {
    fn from(v: ApiFirewallAction) -> Self {
        match v {
            ApiFirewallAction::Drop => lnvps_db::VmFirewallRuleAction::Drop,
            ApiFirewallAction::Accept => lnvps_db::VmFirewallRuleAction::Accept,
            ApiFirewallAction::Reject => lnvps_db::VmFirewallRuleAction::Reject,
        }
    }
}

/// Default policy applied to a traffic direction when no rule matches
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiFirewallPolicy {
    Accept,
    Drop,
    Reject,
}

impl From<lnvps_db::VmFirewallPolicy> for ApiFirewallPolicy {
    fn from(v: lnvps_db::VmFirewallPolicy) -> Self {
        match v {
            lnvps_db::VmFirewallPolicy::Accept => ApiFirewallPolicy::Accept,
            lnvps_db::VmFirewallPolicy::Drop => ApiFirewallPolicy::Drop,
            lnvps_db::VmFirewallPolicy::Reject => ApiFirewallPolicy::Reject,
        }
    }
}

impl From<ApiFirewallPolicy> for lnvps_db::VmFirewallPolicy {
    fn from(v: ApiFirewallPolicy) -> Self {
        match v {
            ApiFirewallPolicy::Accept => lnvps_db::VmFirewallPolicy::Accept,
            ApiFirewallPolicy::Drop => lnvps_db::VmFirewallPolicy::Drop,
            ApiFirewallPolicy::Reject => lnvps_db::VmFirewallPolicy::Reject,
        }
    }
}

/// Per-VM default firewall policy (None = inherit host default / accept)
#[derive(Serialize, Deserialize)]
pub struct ApiVmFirewallPolicy {
    /// Inbound default policy (None = inherit host default / accept)
    pub policy_in: Option<ApiFirewallPolicy>,
    /// Outbound default policy (None = inherit host default / accept)
    pub policy_out: Option<ApiFirewallPolicy>,
}

/// Request body to update the per-VM default firewall policy.
///
/// Each field is a nullable-option: omit to leave unchanged, `null` to reset to
/// the host default (accept), or a value to set explicitly.
#[derive(Serialize, Deserialize)]
pub struct PatchVmFirewallPolicy {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub policy_in: Option<Option<ApiFirewallPolicy>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub policy_out: Option<Option<ApiFirewallPolicy>>,
}

/// A user-configurable per-VM firewall rule
#[derive(Serialize, Deserialize)]
pub struct ApiVmFirewallRule {
    pub id: u64,
    /// Evaluation order; lower priority is evaluated first
    pub priority: u16,
    pub direction: ApiFirewallDirection,
    pub protocol: ApiFirewallProtocol,
    pub action: ApiFirewallAction,
    /// Optional source CIDR (None = any)
    pub src_cidr: Option<String>,
    /// Optional inclusive destination port range start (None = any)
    pub dst_port_start: Option<u32>,
    /// Optional inclusive destination port range end (None = single port / any)
    pub dst_port_end: Option<u32>,
    pub enabled: bool,
}

impl From<lnvps_db::VmFirewallRule> for ApiVmFirewallRule {
    fn from(r: lnvps_db::VmFirewallRule) -> Self {
        ApiVmFirewallRule {
            id: r.id,
            priority: r.priority,
            direction: r.direction.into(),
            protocol: r.protocol.into(),
            action: r.action.into(),
            src_cidr: r.src_cidr,
            dst_port_start: r.dst_port_start,
            dst_port_end: r.dst_port_end,
            enabled: r.enabled,
        }
    }
}

/// Request body to create a firewall rule
#[derive(Serialize, Deserialize)]
pub struct CreateVmFirewallRule {
    #[serde(default)]
    pub priority: u16,
    pub direction: ApiFirewallDirection,
    pub protocol: ApiFirewallProtocol,
    pub action: ApiFirewallAction,
    pub src_cidr: Option<String>,
    pub dst_port_start: Option<u32>,
    pub dst_port_end: Option<u32>,
    /// Whether the rule is active (defaults to true)
    pub enabled: Option<bool>,
}

/// Request body to update a firewall rule (all fields optional)
#[derive(Serialize, Deserialize)]
pub struct PatchVmFirewallRule {
    pub priority: Option<u16>,
    pub direction: Option<ApiFirewallDirection>,
    pub protocol: Option<ApiFirewallProtocol>,
    pub action: Option<ApiFirewallAction>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub src_cidr: Option<Option<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub dst_port_start: Option<Option<u32>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    pub dst_port_end: Option<Option<u32>>,
    pub enabled: Option<bool>,
}

/// Validate a source CIDR string, returning a normalised error message on failure.
pub fn validate_firewall_cidr(cidr: &str) -> Result<(), String> {
    use std::str::FromStr;
    ipnetwork::IpNetwork::from_str(cidr)
        .map(|_| ())
        .map_err(|_| format!("Invalid src_cidr: {}", cidr))
}

/// Validate a destination port range. Returns the normalised (start, end) where
/// end defaults to start when only a single port is supplied.
pub fn validate_firewall_ports(
    start: Option<u32>,
    end: Option<u32>,
) -> Result<(Option<u32>, Option<u32>), String> {
    let check = |p: u32| -> Result<(), String> {
        if p == 0 || p > 65535 {
            Err(format!("Port out of range (1-65535): {}", p))
        } else {
            Ok(())
        }
    };
    match (start, end) {
        (None, None) => Ok((None, None)),
        (Some(s), None) => {
            check(s)?;
            Ok((Some(s), None))
        }
        (None, Some(_)) => Err("dst_port_end set without dst_port_start".to_string()),
        (Some(s), Some(e)) => {
            check(s)?;
            check(e)?;
            if s > e {
                return Err("dst_port_start must be <= dst_port_end".to_string());
            }
            Ok((Some(s), Some(e)))
        }
    }
}

// ============================================================================
// Subscription Models
// ============================================================================

#[derive(Serialize)]
pub struct ApiSubscription {
    pub id: u64,
    pub name: String,
    pub description: Option<String>,
    pub created: DateTime<Utc>,
    pub expires: Option<DateTime<Utc>>,
    pub is_active: bool,
    pub auto_renewal_enabled: bool,
    /// Seller company that bills this subscription. Match against
    /// `account.tax[].company_id` to gross-up its line-item prices with the
    /// correct VAT rate (applies to every line item — they share this company).
    pub company_id: u64,
    pub interval_amount: u64,
    pub interval_type: ApiIntervalType,
    pub line_items: Vec<ApiSubscriptionLineItem>,
}

impl ApiSubscription {
    pub async fn from_subscription(
        db: &dyn lnvps_db::LNVpsDbBase,
        subscription: lnvps_db::Subscription,
    ) -> anyhow::Result<Self> {
        let raw_line_items = db.list_subscription_line_items(subscription.id).await?;
        let mut line_items = Vec::with_capacity(raw_line_items.len());
        for item in raw_line_items {
            line_items.push(
                ApiSubscriptionLineItem::from_line_item(db, item, &subscription.currency).await,
            );
        }

        Ok(Self {
            id: subscription.id,
            name: subscription.name,
            description: subscription.description,
            created: subscription.created,
            expires: subscription.expires,
            is_active: subscription.is_active,
            auto_renewal_enabled: subscription.auto_renewal_enabled,
            company_id: subscription.company_id,
            interval_amount: subscription.interval_amount,
            interval_type: subscription.interval_type.into(),
            line_items,
        })
    }
}

#[derive(Serialize)]
pub struct ApiSubscriptionLineItem {
    pub id: u64,
    pub subscription_id: u64,
    pub name: String,
    pub description: Option<String>,
    pub price: ApiPrice,
    pub setup_fee: ApiPrice,
    /// Raw upgrade configuration stored on the line item (e.g. `new_cpu` /
    /// `new_memory` / `new_disk`). This is NOT a resource link — see `resource`.
    pub configuration: Option<serde_json::Value>,
    /// Typed reference to the resource this line item bills for, resolved from
    /// the line item's subscription type (`null` when there is no linked resource).
    pub resource: Option<ApiSubscriptionLineItemResource>,
    /// When this line item stopped billing on its own (its resource was
    /// deleted while the subscription bills other products). `null` while
    /// active.
    pub deactivated_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl ApiSubscriptionLineItem {
    pub async fn from_line_item<D: lnvps_db::LNVpsDbBase + ?Sized>(
        db: &D,
        line_item: lnvps_db::SubscriptionLineItem,
        currency: &str,
    ) -> Self {
        let api_currency: ApiCurrency =
            currency.parse::<Currency>().unwrap_or(Currency::USD).into();

        let price = CurrencyAmount::from_u64(api_currency.into(), line_item.amount);
        let setup_fee = CurrencyAmount::from_u64(api_currency.into(), line_item.setup_amount);

        let resource = ApiSubscriptionLineItemResource::resolve(db, &line_item).await;

        Self {
            id: line_item.id,
            subscription_id: line_item.subscription_id,
            name: line_item.name,
            description: line_item.description,
            price: price.into(),
            setup_fee: setup_fee.into(),
            configuration: line_item.configuration,
            resource,
            deactivated_at: line_item.deactivated_at,
        }
    }
}

#[derive(Serialize)]
pub struct ApiSubscriptionPayment {
    pub id: String, // Hex encoded
    pub subscription_id: u64,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub amount: ApiPrice,
    pub payment_method: ApiPaymentMethod,
    pub payment_type: ApiSubscriptionPaymentType,
    pub is_paid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paid_at: Option<DateTime<Utc>>,
    pub tax: ApiPrice,
    pub processing_fee: ApiPrice,
    /// Payment-method-specific data needed to complete the payment
    /// (e.g. the Lightning invoice for `payment_method == "lightning"`).
    pub data: ApiPaymentData,
    /// The discount applied to this payment, when a code was used. `amount`
    /// (and `tax`) are already net of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discount: Option<ApiDiscount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit: Option<ApiCredit>,
}

#[derive(Serialize, Deserialize)]
pub enum ApiSubscriptionPaymentType {
    Purchase,
    Renewal,
    Upgrade,
    /// Money returned to the customer. `amount`/`tax` are the magnitude
    /// refunded, so a client totalling what a customer paid must subtract it.
    Refund,
    AddonChange,
}

impl From<lnvps_db::SubscriptionPaymentType> for ApiSubscriptionPaymentType {
    fn from(payment_type: lnvps_db::SubscriptionPaymentType) -> Self {
        match payment_type {
            lnvps_db::SubscriptionPaymentType::Purchase => ApiSubscriptionPaymentType::Purchase,
            lnvps_db::SubscriptionPaymentType::Renewal => ApiSubscriptionPaymentType::Renewal,
            lnvps_db::SubscriptionPaymentType::Upgrade => ApiSubscriptionPaymentType::Upgrade,
            lnvps_db::SubscriptionPaymentType::Refund => ApiSubscriptionPaymentType::Refund,
            lnvps_db::SubscriptionPaymentType::AddonChange => {
                ApiSubscriptionPaymentType::AddonChange
            }
        }
    }
}

impl From<lnvps_db::SubscriptionPayment> for ApiSubscriptionPayment {
    fn from(payment: lnvps_db::SubscriptionPayment) -> Self {
        let currency: ApiCurrency = payment
            .currency
            .parse::<Currency>()
            .unwrap_or(Currency::USD)
            .into();

        let amount = CurrencyAmount::from_u64(currency.into(), payment.amount);
        let tax = CurrencyAmount::from_u64(currency.into(), payment.tax);
        let processing_fee = CurrencyAmount::from_u64(currency.into(), payment.processing_fee);

        // Surface the payment-method data (e.g. the Lightning invoice) so callers
        // can actually pay. Non-lightning external data is best-effort parsed.
        let data = match &payment.payment_method {
            _ if payment.external_data.as_str() == crate::subscription::CREDIT_FUNDED_MARKER => {
                ApiPaymentData::Credit
            }
            PaymentMethod::Lightning => {
                ApiPaymentData::Lightning(payment.external_data.clone().into())
            }
            PaymentMethod::OnChain => ApiPaymentData::OnChain {
                address: payment.external_data.clone().into(),
                outpoint: lnvps_api_common::deposit_outpoint(
                    &payment.external_id,
                    payment.metadata.as_ref(),
                ),
            },
            PaymentMethod::FixedFloat => {
                crate::swap::SwapData::parse(payment.external_data.as_str())
                    .map(|d| ApiPaymentData::FixedFloat {
                        coin: d.coin,
                        address: d.deposit_address,
                        amount: d.deposit_amount,
                        outpoint: lnvps_api_common::deposit_outpoint(
                            &payment.external_id,
                            payment.metadata.as_ref(),
                        ),
                    })
                    .unwrap_or_else(|_| ApiPaymentData::Lightning(String::new()))
            }
            PaymentMethod::Revolut => {
                #[derive(Deserialize)]
                struct RevolutData {
                    pub token: String,
                }
                let token = serde_json::from_str::<RevolutData>(payment.external_data.as_str())
                    .map(|d| d.token)
                    .unwrap_or_default();
                ApiPaymentData::Revolut { token }
            }
            PaymentMethod::Stripe => {
                #[derive(Deserialize)]
                struct StripeData {
                    pub session_id: String,
                }
                let session_id = serde_json::from_str::<StripeData>(payment.external_data.as_str())
                    .map(|d| d.session_id)
                    .unwrap_or_default();
                ApiPaymentData::Stripe { session_id }
            }
            PaymentMethod::Paypal | PaymentMethod::Gateway => {
                ApiPaymentData::Lightning(String::new())
            }
        };

        Self {
            id: hex::encode(&payment.id),
            subscription_id: payment.subscription_id,
            created: payment.created,
            expires: payment.expires,
            amount: amount.into(),
            payment_method: ApiPaymentMethod::for_payment(
                payment.payment_method,
                payment.external_data.as_str(),
            ),
            payment_type: ApiSubscriptionPaymentType::from(payment.payment_type),
            is_paid: payment.is_paid,
            paid_at: payment.paid_at,
            tax: tax.into(),
            processing_fee: processing_fee.into(),
            data,
            // Filled by handlers that have the database to look it up.
            discount: None,
            credit: None,
        }
    }
}

// IP Space Models
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiIpVersion {
    #[serde(rename = "ipv4")]
    IPv4,
    #[serde(rename = "ipv6")]
    IPv6,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiInternetRegistry {
    ARIN,
    RIPE,
    APNIC,
    LACNIC,
    AFRINIC,
}

impl From<lnvps_db::InternetRegistry> for ApiInternetRegistry {
    fn from(registry: lnvps_db::InternetRegistry) -> Self {
        match registry {
            lnvps_db::InternetRegistry::ARIN => ApiInternetRegistry::ARIN,
            lnvps_db::InternetRegistry::RIPE => ApiInternetRegistry::RIPE,
            lnvps_db::InternetRegistry::APNIC => ApiInternetRegistry::APNIC,
            lnvps_db::InternetRegistry::LACNIC => ApiInternetRegistry::LACNIC,
            lnvps_db::InternetRegistry::AFRINIC => ApiInternetRegistry::AFRINIC,
        }
    }
}

#[derive(Serialize)]
pub struct ApiAvailableIpSpace {
    pub id: u64,
    pub min_prefix_size: u16,
    pub max_prefix_size: u16,
    pub registry: ApiInternetRegistry,
    pub ip_version: ApiIpVersion,
    pub pricing: Vec<ApiIpSpacePricing>,
}

impl ApiAvailableIpSpace {
    pub async fn from_ip_space_with_pricing(
        db: &dyn lnvps_db::LNVpsDbBase,
        space: lnvps_db::AvailableIpSpace,
    ) -> Result<Self> {
        let pricing_list = db.list_ip_space_pricing_by_space(space.id).await?;
        let pricing = pricing_list
            .into_iter()
            .map(ApiIpSpacePricing::from)
            .collect();

        // Determine IP version from CIDR
        let network: ipnetwork::IpNetwork = space
            .cidr
            .parse()
            .map_err(|_| anyhow::anyhow!("Failed to parse CIDR"))?;
        let ip_version = if network.is_ipv6() {
            ApiIpVersion::IPv6
        } else {
            ApiIpVersion::IPv4
        };

        Ok(Self {
            id: space.id,
            min_prefix_size: space.min_prefix_size,
            max_prefix_size: space.max_prefix_size,
            registry: ApiInternetRegistry::from(space.registry),
            ip_version,
            pricing,
        })
    }

    /// Expand pricing to include alternative currencies
    pub async fn expand_pricing(&mut self, rates: &Arc<dyn ExchangeRateService>) -> Result<()> {
        let rates = rates.list_rates().await?;

        for pricing in &mut self.pricing {
            let price_amount =
                CurrencyAmount::from_u64(pricing.price.currency.into(), pricing.price.amount);
            let setup_fee_amount = CurrencyAmount::from_u64(
                pricing.setup_fee.currency.into(),
                pricing.setup_fee.amount,
            );

            for alt_price in alt_prices(&rates, price_amount) {
                pricing.other_price.push(ApiPrice {
                    currency: alt_price.currency().into(),
                    amount: alt_price.value(),
                });
            }

            for alt_setup_fee in alt_prices(&rates, setup_fee_amount) {
                pricing.other_setup_fee.push(ApiPrice {
                    currency: alt_setup_fee.currency().into(),
                    amount: alt_setup_fee.value(),
                });
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct ApiIpSpacePricing {
    pub id: u64,
    pub prefix_size: u16,
    pub price: ApiPrice,
    pub setup_fee: ApiPrice,
    /// **Deprecated (#230)** — `price` converted to the other supported
    /// currencies. Use `GET /api/v1/exchange-rate` instead. Still populated for
    /// backward compatibility; will be removed in a future release.
    pub other_price: Vec<ApiPrice>,
    /// **Deprecated (#230)** — `setup_fee` converted to the other supported
    /// currencies. Use `GET /api/v1/exchange-rate` instead. Still populated for
    /// backward compatibility; will be removed in a future release.
    pub other_setup_fee: Vec<ApiPrice>,
}

impl From<lnvps_db::IpSpacePricing> for ApiIpSpacePricing {
    fn from(pricing: lnvps_db::IpSpacePricing) -> Self {
        let currency = pricing.currency.parse().unwrap();
        Self {
            id: pricing.id,
            prefix_size: pricing.prefix_size,
            price: CurrencyAmount::from_u64(currency, pricing.price_per_month).into(),
            setup_fee: CurrencyAmount::from_u64(currency, pricing.setup_fee).into(),
            other_price: vec![],     // Filled externally
            other_setup_fee: vec![], // Filled externally
        }
    }
}

#[derive(Serialize)]
pub struct ApiIpRangeSubscription {
    pub id: u64,
    pub cidr: String,
    /// Origin AS number the prefix is authorised for; `None` until the customer
    /// configures it.
    pub origin_asn: Option<u32>,
    pub is_active: bool,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub parent_cidr: String, // The IP space this was allocated from
}

impl ApiIpRangeSubscription {
    pub async fn from_subscription_with_space(
        db: &dyn lnvps_db::LNVpsDbBase,
        sub: lnvps_db::IpRangeSubscription,
    ) -> anyhow::Result<Self> {
        let space = db.get_available_ip_space(sub.available_ip_space_id).await?;

        Ok(Self {
            id: sub.id,
            cidr: sub.cidr,
            origin_asn: sub.origin_asn,
            is_active: sub.is_active,
            started_at: sub.started_at,
            ended_at: sub.ended_at,
            parent_cidr: space.cidr,
        })
    }
}

// ============================================================================
// Subscription Creation Models
// ============================================================================

#[derive(Deserialize)]
pub struct ApiCreateSubscriptionRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub currency: Option<String>, // USD, BTC, EUR, etc.
    pub auto_renewal_enabled: Option<bool>,
    pub line_items: Vec<ApiCreateSubscriptionLineItemRequest>,
}

/// User-facing subscription update. Only fields present are modified.
#[derive(Deserialize)]
pub struct ApiUpdateSubscriptionRequest {
    /// Toggle automatic renewal of the subscription.
    pub auto_renewal_enabled: Option<bool>,
}

/// User-facing IP-range allocation update. Only fields present are modified.
#[derive(Deserialize)]
pub struct ApiUpdateIpRangeRequest {
    /// The origin AS number to authorise the prefix for. Tri-state: omit the
    /// field to leave it unchanged, send `null` to clear it (withdrawing the
    /// route object / ROA), or send a number to set/re-home it.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub origin_asn: Option<Option<u32>>,
}

/// Deserialize a present-but-possibly-null field into `Some(inner)` while a
/// missing field stays `None`, giving a three-way distinction (absent / null /
/// value).
fn deserialize_double_option<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum ApiCreateSubscriptionLineItemRequest {
    #[serde(rename = "ip_range")]
    IpRange { ip_space_pricing_id: u64 },

    #[serde(rename = "asn_sponsoring")]
    AsnSponsoring {
        asn: u32,
        // Add pricing/plan details here
    },

    #[serde(rename = "dns_hosting")]
    DnsHosting {
        domain: String,
        // Add pricing/plan details here
    },
}

/// One UTC day's network transfer for a VM, in bytes.
#[derive(Serialize)]
pub struct ApiVmTrafficDay {
    /// UTC date, `YYYY-MM-DD`
    pub day: NaiveDate,
    /// Bytes received by the VM. Not counted against the quota.
    pub bytes_in: u64,
    /// Bytes sent by the VM. This is what counts against `transfer_gb`.
    pub bytes_out: u64,
}

/// A VM's network transfer, day by day, plus its use of the monthly quota.
#[derive(Serialize)]
pub struct ApiVmTraffic {
    /// Current calendar month's usage and allowance — the identical object
    /// carried by `traffic` on the VM detail response, and always describing
    /// the current month whatever range was requested. A client that only
    /// wants a usage bar does not need this endpoint at all.
    pub summary: ApiVmTrafficSummary,
    /// Daily rows over the requested range, oldest first. Days with no recorded
    /// traffic are omitted rather than returned as zero.
    pub days: Vec<ApiVmTrafficDay>,
}

/// Date range for a traffic query. Both bounds are inclusive UTC dates
/// (`YYYY-MM-DD`) and both default to the current calendar month.
#[derive(Deserialize)]
pub struct VmTrafficQuery {
    pub start: Option<NaiveDate>,
    pub end: Option<NaiveDate>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn vm_order_id_must_be_a_canonical_uuid_v4_when_supplied() {
        let request = json!({"template_id": 12, "image_id": 34, "ssh_key_id": 56});
        let parse = serde_json::from_value::<VmOrderRequest<CreateVmRequest>>;
        assert_eq!(parse(request.clone()).unwrap().order_id, None);

        let mut supplied = request;
        let canonical = "de305d54-75b4-431b-adb2-eb6b9e546014";
        supplied["order_id"] = json!(canonical);
        assert_eq!(
            parse(supplied.clone())
                .unwrap()
                .order_id
                .unwrap()
                .to_string(),
            canonical
        );

        for invalid in [
            json!("DE305D54-75B4-431B-ADB2-EB6B9E546014"),
            json!("de305d5475b4431badb2eb6b9e546014"),
            json!("de305d54-75b4-131b-adb2-eb6b9e546014"),
            serde_json::Value::Null,
        ] {
            supplied["order_id"] = invalid.clone();
            assert!(parse(supplied.clone()).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn standard_vm_order_digest_is_stable() {
        let digest = |script: Option<&str>| {
            let request = CreateVmRequest {
                template_id: 12,
                image_id: 34,
                ssh_key_id: 56,
                ref_code: None,
                user_data: script.map(String::from),
            };
            hex::encode(VmOrderPayload::Standard(request).digest().unwrap())
        };
        let expected = "800142362a6ec9f344e38e2b97223029180011984aeac9bd3dc72d6866a98d71";
        assert_eq!(digest(None), expected);
        assert_ne!(digest(Some("#!/bin/sh\necho one")), expected);
        assert_ne!(
            digest(Some("#!/bin/sh\necho one")),
            digest(Some("#!/bin/sh\necho two"))
        );
    }

    #[test]
    fn custom_vm_order_digest_is_stable() {
        let mut request = json!({
            "pricing_id": 12, "cpu": 2, "memory": 2147483648_u64, "disk": 10737418240_u64,
            "disk_type": "ssd", "disk_interface": "sata", "image_id": 34, "ssh_key_id": 56
        });
        let digest = |body| {
            let order: ApiCustomVmOrder = serde_json::from_value(body).unwrap();
            hex::encode(VmOrderPayload::Custom(order).digest().unwrap())
        };
        let expected = "0369c0a1cf013516892e9dff2745cd374b46399f70151488f6b37951b504ec67";
        assert_eq!(digest(request.clone()), expected);
        request["ip4_count"] = json!(1);
        request["ip6_count"] = json!(1);
        request["ref_code"] = serde_json::Value::Null;
        request["cpu_feature"] = json!([]);
        request["user_data"] = serde_json::Value::Null;
        assert_eq!(digest(request.clone()), expected);
        request["user_data"] = json!("#!/bin/sh\necho one");
        assert_ne!(digest(request.clone()), expected);
        request["user_data"] = serde_json::Value::Null;
        request["ip4_count"] = json!(2);
        assert_ne!(digest(request), expected);
    }

    #[test]
    fn order_user_data_is_optional_and_preserved() {
        let mut standard = serde_json::json!({"template_id": 1, "image_id": 1, "ssh_key_id": 1});
        let mut custom = serde_json::json!({
            "pricing_id": 1, "cpu": 2, "memory": 2147483648_u64, "disk": 21474836480_u64,
            "disk_type": "ssd", "disk_interface": "pcie", "image_id": 1, "ssh_key_id": 1
        });
        assert!(
            serde_json::from_value::<CreateVmRequest>(standard.clone())
                .unwrap()
                .user_data
                .is_none()
        );
        assert!(
            serde_json::from_value::<ApiCustomVmOrder>(custom.clone())
                .unwrap()
                .user_data
                .is_none()
        );
        for value in [&mut standard, &mut custom] {
            value["user_data"] = "#!/bin/sh\necho order".into();
        }
        assert_eq!(
            serde_json::from_value::<CreateVmRequest>(standard)
                .unwrap()
                .user_data
                .as_deref(),
            Some("#!/bin/sh\necho order")
        );
        assert_eq!(
            serde_json::from_value::<ApiCustomVmOrder>(custom)
                .unwrap()
                .user_data
                .as_deref(),
            Some("#!/bin/sh\necho order")
        );
    }

    async fn subscription_json(amount: u64, interval: lnvps_db::IntervalType) -> serde_json::Value {
        use lnvps_db::LNVpsDbBase;
        let db = lnvps_api_common::MockDb::default();
        let mut sub = db.get_subscription(1).await.unwrap();
        sub.interval_amount = amount;
        sub.interval_type = interval;
        let api = ApiSubscription::from_subscription(&db, sub).await.unwrap();
        serde_json::to_value(&api).unwrap()
    }

    #[tokio::test]
    async fn yearly_subscription_exposes_its_interval() {
        let json = subscription_json(1, lnvps_db::IntervalType::Year).await;
        assert_eq!(json["interval_type"], "year");
        assert_eq!(json["interval_amount"], 1);
    }

    #[tokio::test]
    async fn three_month_subscription_exposes_its_interval() {
        let json = subscription_json(3, lnvps_db::IntervalType::Month).await;
        assert_eq!(json["interval_type"], "month");
        assert_eq!(json["interval_amount"], 3);
    }

    #[test]
    fn snapshot_request_description_is_optional() {
        let req: CreateVmSnapshotRequest = serde_json::from_str(r#"{"name":"one"}"#).unwrap();
        assert_eq!(req.name, "one");
        assert_eq!(req.description, None);
    }

    #[test]
    fn snapshot_converts_to_its_api_form() {
        let api: ApiVmSnapshot = lnvps_api_common::host::VmSnapshot {
            name: "one".into(),
            description: Some("d".into()),
            created: None,
        }
        .into();
        let json = serde_json::to_value(&api).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"name": "one", "description": "d", "created": null})
        );
    }

    /// Omitted counts mean the single-IPv4/single-IPv6 offer that predates them
    /// being selectable, so an older client keeps ordering exactly what it did.
    #[test]
    fn custom_vm_request_ip_counts_default_to_one() {
        let req: ApiCustomVmRequest = serde_json::from_str(
            r#"{"pricing_id": 1, "cpu": 2, "memory": 2147483648, "disk": 21474836480,
                "disk_type": "ssd", "disk_interface": "pcie"}"#,
        )
        .unwrap();
        assert_eq!(1, req.ip4_count);
        assert_eq!(1, req.ip6_count);

        let t: lnvps_db::VmCustomTemplate = req.into();
        assert_eq!(1, t.ip4_count);
        assert_eq!(1, t.ip6_count);
    }

    /// Requested counts reach the stored spec, including an IPv6-only order.
    #[test]
    fn custom_vm_request_carries_ip_counts() {
        let req: ApiCustomVmRequest = serde_json::from_str(
            r#"{"pricing_id": 1, "cpu": 2, "memory": 2147483648, "disk": 21474836480,
                "disk_type": "ssd", "disk_interface": "pcie", "ip4_count": 0, "ip6_count": 3}"#,
        )
        .unwrap();
        let t: lnvps_db::VmCustomTemplate = req.into();
        assert_eq!(0, t.ip4_count);
        assert_eq!(3, t.ip6_count);
    }

    #[test]
    fn custom_vm_request_carries_bandwidth() {
        let req: ApiCustomVmRequest = serde_json::from_str(
            r#"{"pricing_id": 1, "cpu": 2, "memory": 2147483648, "disk": 21474836480,
                "disk_type": "ssd", "disk_interface": "pcie",
                "transfer_gb": 4000, "network_mbps": 2500}"#,
        )
        .unwrap();
        let t: lnvps_db::VmCustomTemplate = req.into();
        assert_eq!(Some(4000), t.transfer_gb);
        assert_eq!(Some(2500), t.network_mbps);
    }

    #[test]
    fn upgrade_request_maps_to_config() {
        let req: ApiVmUpgradeRequest =
            serde_json::from_str(r#"{"cpu": 4, "transfer_gb": 3000, "network_mbps": 200}"#)
                .unwrap();
        let cfg: UpgradeConfig = req.into();
        assert_eq!(cfg.new_cpu, Some(4));
        assert_eq!(cfg.new_memory, None);
        assert_eq!(cfg.new_transfer_gb, Some(3000));
        assert_eq!(cfg.new_network_mbps, Some(200));
    }
    use super::*;

    /// Exchange-rate feed (#230): a BTC base quotes fiat directly, a fiat base
    /// reconciles cross pairs via BTC, and the base currency is excluded.
    #[tokio::test]
    async fn exchange_rates_build() {
        use lnvps_api_common::{ExchangeRateService, MockExchangeRate, Ticker};

        let svc = MockExchangeRate::default();
        svc.set_rate(Ticker::btc_rate("EUR").unwrap(), 100_000.0)
            .await;
        svc.set_rate(Ticker::btc_rate("USD").unwrap(), 110_000.0)
            .await;
        let svc: Arc<dyn ExchangeRateService> = Arc::new(svc);

        // Base BTC: 1 BTC = 100000 EUR / 110000 USD.
        let btc = ApiExchangeRates::build(Currency::BTC, &svc).await.unwrap();
        assert!((btc.rates["EUR"] - 100_000.0).abs() < 1.0);
        assert!((btc.rates["USD"] - 110_000.0).abs() < 1.0);
        assert!(!btc.rates.contains_key("BTC"), "base is excluded");

        // Base EUR: 1 EUR = 1/100000 BTC, and 1.1 USD via the BTC cross-hop.
        let eur = ApiExchangeRates::build(Currency::EUR, &svc).await.unwrap();
        assert!((eur.rates["BTC"] - (1.0 / 100_000.0)).abs() < 1e-9);
        assert!((eur.rates["USD"] - 1.1).abs() < 1e-3);
        assert!(!eur.rates.contains_key("EUR"));
    }

    #[test]
    fn a_credit_funded_payment_has_credit_data() {
        let payment = lnvps_db::SubscriptionPayment {
            id: vec![1u8; 32],
            subscription_id: 1,
            user_id: 1,
            created: Utc::now(),
            expires: Utc::now(),
            amount: 1000,
            currency: "EUR".to_string(),
            payment_method: PaymentMethod::Revolut,
            payment_type: lnvps_db::SubscriptionPaymentType::Renewal,
            external_data: crate::subscription::CREDIT_FUNDED_MARKER.to_string().into(),
            external_id: None,
            is_paid: true,
            rate: 1.0,
            time_value: Some(2_592_000),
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
        };
        let vm = ApiVmPayment::from_subscription_payment(payment.clone(), 1).unwrap();
        assert!(matches!(vm.data, ApiPaymentData::Credit));
        assert_eq!(serde_json::to_value(&vm).unwrap()["data"], "credit");
        let sub = ApiSubscriptionPayment::from(payment);
        assert!(matches!(sub.data, ApiPaymentData::Credit));
        assert_eq!(
            serde_json::to_value(&sub).unwrap()["payment_method"],
            "credit"
        );
    }

    fn fixedfloat_payment(external_data: &str) -> lnvps_db::SubscriptionPayment {
        lnvps_db::SubscriptionPayment {
            id: vec![2u8; 16],
            subscription_id: 1,
            user_id: 1,
            created: Utc::now(),
            expires: Utc::now(),
            amount: 1000,
            currency: "BTC".to_string(),
            payment_method: PaymentMethod::FixedFloat,
            payment_type: lnvps_db::SubscriptionPaymentType::Renewal,
            external_data: external_data.to_string().into(),
            external_id: None,
            is_paid: false,
            rate: 1.0,
            time_value: Some(2_592_000),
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

    #[test]
    fn test_fixedfloat_payment_exposes_coin_address_and_amount() {
        let data = crate::swap::SwapData {
            coin: "LTC".to_string(),
            order_id: "ABC".to_string(),
            order_token: "secret-token".to_string(),
            deposit_address: "ltc1qdeposit".to_string(),
            deposit_amount: "0.42".to_string(),
            receive_address: "bc1qours".to_string(),
        }
        .to_json()
        .unwrap();
        let mut payment = fixedfloat_payment(&data);

        let waiting = ApiVmPayment::from_subscription_payment(payment.clone(), 1).unwrap();
        match &waiting.data {
            ApiPaymentData::FixedFloat {
                coin,
                address,
                amount,
                outpoint,
            } => {
                assert_eq!(coin, "LTC");
                assert_eq!(address, "ltc1qdeposit");
                assert_eq!(amount, "0.42");
                assert!(outpoint.is_none());
            }
            _ => panic!("expected FixedFloat data"),
        }
        let json = serde_json::to_value(&waiting).unwrap();
        assert_eq!(json["data"]["fixedfloat"]["coin"], "LTC");
        assert!(json["data"]["fixedfloat"].get("outpoint").is_none());
        let text = json.to_string();
        assert!(!text.contains("secret-token"), "order token must not leak");
        assert!(
            !text.contains("bc1qours"),
            "our receive address must not leak"
        );

        payment.external_id = Some("txid:1".to_string());
        let detected = ApiVmPayment::from_subscription_payment(payment, 1).unwrap();
        match detected.data {
            ApiPaymentData::FixedFloat { outpoint, .. } => {
                assert_eq!(outpoint.as_deref(), Some("txid:1"))
            }
            _ => panic!("expected FixedFloat data"),
        }
    }

    #[test]
    fn test_subscription_fixedfloat_payment_exposes_coin() {
        let data = crate::swap::SwapData {
            coin: "USDTTRC".to_string(),
            order_id: "ABC".to_string(),
            order_token: "secret-token".to_string(),
            deposit_address: "Tdeposit".to_string(),
            deposit_amount: "55.1".to_string(),
            receive_address: "bc1qours".to_string(),
        }
        .to_json()
        .unwrap();
        let sub = ApiSubscriptionPayment::from(fixedfloat_payment(&data));
        match sub.data {
            ApiPaymentData::FixedFloat {
                coin,
                address,
                amount,
                ..
            } => {
                assert_eq!(
                    (coin.as_str(), address.as_str(), amount.as_str()),
                    ("USDTTRC", "Tdeposit", "55.1")
                );
            }
            _ => panic!("expected FixedFloat data"),
        }
    }

    #[test]
    fn test_fixedfloat_method_wire_name() {
        assert_eq!(
            serde_json::to_string(&ApiPaymentMethod::FixedFloat).unwrap(),
            "\"fixedfloat\""
        );
        assert_eq!(
            ApiPaymentMethod::from(PaymentMethod::FixedFloat),
            ApiPaymentMethod::FixedFloat
        );
        assert_eq!(
            serde_json::from_str::<ApiPaymentMethod>("\"fixedfloat\"").unwrap(),
            ApiPaymentMethod::FixedFloat
        );
    }

    #[test]
    fn test_fixedfloat_payment_with_bad_data_is_an_error() {
        let payment = fixedfloat_payment("not json");
        assert!(ApiVmPayment::from_subscription_payment(payment, 1).is_err());
    }

    /// On-chain payment data exposes the deposit outpoint (`{txid}:{vout}`) once
    /// a deposit is seen (external_id set), before confirmation, and omits it
    /// while no deposit has arrived.
    #[test]
    fn test_onchain_payment_exposes_outpoint_at_detect_time() {
        let base = lnvps_db::SubscriptionPayment {
            id: vec![1u8; 16],
            subscription_id: 1,
            user_id: 1,
            created: Utc::now(),
            expires: Utc::now(),
            amount: 1000,
            currency: "BTC".to_string(),
            payment_method: PaymentMethod::OnChain,
            payment_type: lnvps_db::SubscriptionPaymentType::Renewal,
            external_data: "bc1qexampleaddr".to_string().into(),
            external_id: None,
            is_paid: false,
            rate: 1.0,
            time_value: Some(2_592_000),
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
        };

        // No deposit seen yet -> waiting for payment, no outpoint.
        let waiting = ApiVmPayment::from_subscription_payment(base.clone(), 1).unwrap();
        match &waiting.data {
            ApiPaymentData::OnChain { outpoint, address } => {
                assert_eq!(address, "bc1qexampleaddr");
                assert!(outpoint.is_none());
            }
            _ => panic!("expected onchain data"),
        }
        assert!(!waiting.is_paid);
        // outpoint omitted from JSON while None.
        let json = serde_json::to_value(&waiting).unwrap();
        assert!(json["data"]["onchain"].get("outpoint").is_none());

        // Deposit detected (0-conf): external_id set, still unpaid -> full
        // `{txid}:{vout}` outpoint present.
        let detected = lnvps_db::SubscriptionPayment {
            external_id: Some("abc123def:0".to_string()),
            ..base
        };
        let recv = ApiVmPayment::from_subscription_payment(detected, 1).unwrap();
        match recv.data {
            ApiPaymentData::OnChain { outpoint, .. } => {
                assert_eq!(outpoint.as_deref(), Some("abc123def:0"));
            }
            _ => panic!("expected onchain data"),
        }
        assert!(!recv.is_paid, "still waiting for confirmation");
    }

    #[test]
    fn test_account_response_exposes_account_type() {
        let mut user = lnvps_db::User {
            account_type: lnvps_db::AccountType::Nostr,
            ..Default::default()
        };
        let resp: AccountPatchRequest = user.clone().into();
        assert_eq!(resp.account_type, "nostr");

        user.account_type = lnvps_db::AccountType::OAuth;
        let resp: AccountPatchRequest = user.into();
        assert_eq!(resp.account_type, "oauth");

        // Serialized field is present for the frontend.
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["account_type"], "oauth");
    }

    #[test]
    fn test_from_payment_data_fiat() {
        // EUR: amounts are in cents, time in seconds (30 days)
        let item = ApiInvoiceItem::from_payment_data(855, 197, 10, "EUR", 30 * 24 * 3600)
            .expect("should succeed");

        assert_eq!(item.amount, 855);
        assert_eq!(item.tax, 197);
        assert_eq!(item.processing_fee, 10);
        assert_eq!(item.currency, "EUR");
        assert_eq!(item.time, 30 * 24 * 3600);
        // CurrencyAmount::to_string for fiat: "{CURRENCY} {value/100:.2}"
        assert_eq!(item.formatted_amount, "EUR 8.55");
        assert_eq!(item.formatted_tax, "EUR 1.97");
        assert_eq!(item.formatted_processing_fee, "EUR 0.10");
        assert!(item.has_processing_fee);
        // humantime produces something like "30days" or "720h" for 30*24*3600 seconds
        assert!(!item.formatted_duration.is_empty());
    }

    #[test]
    fn test_from_payment_data_btc() {
        // BTC: amounts in millisats
        let millisats = 1_320_000u64; // 1320 sats = 0.00001320 BTC
        let item = ApiInvoiceItem::from_payment_data(millisats, 0, 0, "BTC", 2_592_000)
            .expect("should succeed");

        assert_eq!(item.amount, millisats);
        assert_eq!(item.tax, 0);
        assert_eq!(item.formatted_amount, "BTC 0.00001320");
        assert_eq!(item.formatted_tax, "BTC 0.00000000");
        assert_eq!(item.formatted_processing_fee, "BTC 0.00000000");
        assert!(!item.has_processing_fee);
        assert!(!item.formatted_duration.is_empty());
    }

    #[test]
    fn test_from_payment_data_invalid_currency() {
        let result = ApiInvoiceItem::from_payment_data(100, 0, 0, "NOTACURRENCY", 3600);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_firewall_cidr() {
        assert!(validate_firewall_cidr("1.2.3.0/24").is_ok());
        assert!(validate_firewall_cidr("2001:db8::/32").is_ok());
        assert!(validate_firewall_cidr("10.0.0.1").is_ok());
        assert!(validate_firewall_cidr("not-a-cidr").is_err());
        assert!(validate_firewall_cidr("1.2.3.4/99").is_err());
    }

    #[test]
    fn test_validate_firewall_ports() {
        assert_eq!(validate_firewall_ports(None, None), Ok((None, None)));
        assert_eq!(
            validate_firewall_ports(Some(80), None),
            Ok((Some(80), None))
        );
        assert_eq!(
            validate_firewall_ports(Some(80), Some(443)),
            Ok((Some(80), Some(443)))
        );
        // end without start
        assert!(validate_firewall_ports(None, Some(80)).is_err());
        // start > end
        assert!(validate_firewall_ports(Some(443), Some(80)).is_err());
        // out of range
        assert!(validate_firewall_ports(Some(0), None).is_err());
        assert!(validate_firewall_ports(Some(70000), None).is_err());
        assert!(validate_firewall_ports(Some(1), Some(70000)).is_err());
    }

    #[test]
    fn test_firewall_enum_roundtrip() {
        use lnvps_db::{VmFirewallDirection, VmFirewallProtocol, VmFirewallRuleAction};

        for d in [VmFirewallDirection::Inbound, VmFirewallDirection::Outbound] {
            let api: ApiFirewallDirection = d.into();
            let back: VmFirewallDirection = api.into();
            assert_eq!(d, back);
        }
        for p in [
            VmFirewallProtocol::Any,
            VmFirewallProtocol::Tcp,
            VmFirewallProtocol::Udp,
            VmFirewallProtocol::Icmp,
        ] {
            let api: ApiFirewallProtocol = p.into();
            let back: VmFirewallProtocol = api.into();
            assert_eq!(p, back);
        }
        for a in [
            VmFirewallRuleAction::Drop,
            VmFirewallRuleAction::Accept,
            VmFirewallRuleAction::Reject,
        ] {
            let api: ApiFirewallAction = a.into();
            let back: VmFirewallRuleAction = api.into();
            assert_eq!(a, back);
        }
    }

    #[test]
    fn test_firewall_policy_enum_roundtrip() {
        use lnvps_db::VmFirewallPolicy;

        for p in [
            VmFirewallPolicy::Accept,
            VmFirewallPolicy::Drop,
            VmFirewallPolicy::Reject,
        ] {
            let api: ApiFirewallPolicy = p.into();
            let back: VmFirewallPolicy = api.into();
            assert_eq!(p, back);
        }
    }

    #[test]
    fn test_api_firewall_rule_from_db() {
        let rule = lnvps_db::VmFirewallRule {
            id: 7,
            vm_id: 3,
            priority: 5,
            direction: lnvps_db::VmFirewallDirection::Inbound,
            protocol: lnvps_db::VmFirewallProtocol::Tcp,
            action: lnvps_db::VmFirewallRuleAction::Accept,
            src_cidr: Some("1.2.3.0/24".to_string()),
            dst_port_start: Some(22),
            dst_port_end: None,
            enabled: true,
            created: Utc::now(),
            updated: Utc::now(),
        };
        let api = ApiVmFirewallRule::from(rule);
        assert_eq!(api.id, 7);
        assert_eq!(api.priority, 5);
        assert_eq!(api.direction, ApiFirewallDirection::Inbound);
        assert_eq!(api.protocol, ApiFirewallProtocol::Tcp);
        assert_eq!(api.action, ApiFirewallAction::Accept);
        assert_eq!(api.src_cidr.as_deref(), Some("1.2.3.0/24"));
        assert_eq!(api.dst_port_start, Some(22));
        assert!(api.enabled);
    }
}
