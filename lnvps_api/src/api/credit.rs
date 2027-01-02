//! Customer-facing account credit: the balance a user tops up and spends
//! against purchases, renewals and upgrades. See `work/account-credit.md` and
//! issue #145.
//!
//! A top-up is a plain Lightning invoice the customer pays. It is not a
//! `subscription_payment`: it belongs to no subscription and extends nothing,
//! so it lives in its own table and is settled by the same Lightning listener
//! that settles subscription payments. When the invoice settles the user's
//! `account_credit.balance` increases and a `topup` ledger event is written.

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use lnvps_api_common::{
    ApiData, ApiError, ApiPaginatedData, ApiPaginatedResult, ApiResult, GatewayInvoiceRequest,
    Nip98Auth, PageQuery, round_msat_to_sat,
};
use lnvps_db::{AccountCredit, AccountCreditEvent, AccountCreditTopup, LNVpsDb, PaymentMethod};
use std::sync::Arc;

use crate::api::model::ApiPaymentData;
use crate::api::{RouterState, parse_fixedfloat_coin};
use crate::swap::SwapData;

pub fn router() -> Router<RouterState> {
    Router::new()
        .route(
            "/api/v1/account/credit",
            get(v1_get_credit).patch(v1_patch_credit),
        )
        .route("/api/v1/account/credit/topup", post(v1_topup_credit))
        .route(
            "/api/v1/account/credit/topup/{payment_hash}",
            get(v1_get_topup),
        )
        .route("/api/v1/account/credit/events", get(v1_list_credit_events))
}

#[derive(Serialize)]
pub struct ApiCreditBalance {
    /// Minor units of `currency` (msat for BTC).
    pub balance: u64,
    pub currency: String,
}

/// The customer's account credit balances and opt-in flag.
#[derive(Serialize)]
pub struct ApiAccountCredit {
    /// The balance in the company's base currency, the one top-ups add to.
    pub balance: u64,
    /// Currency of `balance`: the company's base currency.
    pub currency: String,
    /// Whether the balances are auto-applied against quotes.
    pub auto_apply: bool,
    /// Every balance the customer holds, one per currency. Refunds come back in
    /// the currency the payment was charged in.
    pub balances: Vec<ApiCreditBalance>,
}

impl ApiAccountCredit {
    fn new(rows: Vec<AccountCredit>, primary: &str) -> Self {
        let balance = rows
            .iter()
            .find(|c| c.currency == primary)
            .map(|c| c.balance)
            .unwrap_or(0);
        Self {
            balance,
            currency: primary.to_string(),
            auto_apply: rows.iter().any(|c| c.auto_apply),
            balances: rows
                .into_iter()
                .filter(|c| c.balance > 0 || c.currency == primary)
                .map(|c| ApiCreditBalance {
                    balance: c.balance,
                    currency: c.currency,
                })
                .collect(),
        }
    }
}

async fn api_credit(this: &RouterState, user_id: u64) -> anyhow::Result<ApiAccountCredit> {
    let primary = this.sub_handler.topup_currency(user_id).await.to_string();
    Ok(ApiAccountCredit::new(
        this.db.list_account_credits(user_id).await?,
        &primary,
    ))
}

/// One row of the account credit ledger, as shown to the customer.
#[derive(Serialize)]
pub struct ApiAccountCreditEvent {
    pub kind: String,
    /// Signed change to the balance.
    pub amount: i64,
    pub currency: String,
    /// The `subscription_payment` this event is about, for `spend` and
    /// `refund` rows. `null` for `topup` and `admin` rows.
    pub subscription_payment_id: Option<String>,
    pub note: Option<String>,
    pub created: chrono::DateTime<chrono::Utc>,
}

impl From<AccountCreditEvent> for ApiAccountCreditEvent {
    fn from(e: AccountCreditEvent) -> Self {
        Self {
            kind: e.kind,
            amount: e.amount,
            currency: e.currency,
            subscription_payment_id: e.subscription_payment_id.as_ref().map(hex::encode),
            note: e.note,
            created: e.created,
        }
    }
}

/// The top-up response: what the customer pays to increase their balance.
#[derive(Serialize)]
pub struct ApiCreditTopup {
    /// BOLT11 payment request to pay. Only set for Lightning top-ups.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr: Option<String>,
    /// The top-up's reference, for later status lookups.
    pub payment_hash: String,
    /// `lightning`, `onchain`, `fixedfloat` or `scruple`.
    pub method: String,
    /// What to pay: an invoice, a receive address or a swap deposit.
    pub data: ApiPaymentData,
    /// Msat requested, or received once a deposit is seen.
    pub amount: u64,
    pub currency: String,
    pub is_paid: bool,
    /// ISO-8601 time the quote expires.
    pub expires: chrono::DateTime<chrono::Utc>,
}

impl ApiCreditTopup {
    pub(crate) async fn recorded(
        db: &Arc<dyn LNVpsDb>,
        t: &AccountCreditTopup,
    ) -> anyhow::Result<Self> {
        let window = match t.payment_method {
            PaymentMethod::Lightning => LIGHTNING_TOPUP_EXPIRE,
            _ => ONCHAIN_TOPUP_EXPIRE,
        };
        let quoted = match t.payment_method {
            PaymentMethod::Scruple => {
                let data = lnvps_api_common::ScrupleData::parse(&t.external_data)?;
                db.get_scruple_address(&data.address)
                    .await?
                    .and_then(|a| a.quote_expires)
            }
            _ => None,
        };
        let expires = quoted.unwrap_or(t.created + chrono::Duration::seconds(window));
        Ok(Self::from_topup(t, expires))
    }

    fn from_topup(t: &AccountCreditTopup, expires: chrono::DateTime<chrono::Utc>) -> Self {
        let (method, data, pr) = match t.payment_method {
            PaymentMethod::OnChain => (
                "onchain",
                ApiPaymentData::OnChain {
                    address: t.external_data.clone(),
                    outpoint: lnvps_api_common::deposit_outpoint(&t.external_id, None),
                },
                None,
            ),
            PaymentMethod::FixedFloat => (
                "fixedfloat",
                SwapData::parse(&t.external_data)
                    .map(|d| ApiPaymentData::FixedFloat {
                        coin: d.coin,
                        address: d.deposit_address,
                        amount: d.deposit_amount,
                        outpoint: lnvps_api_common::deposit_outpoint(&t.external_id, None),
                    })
                    .unwrap_or(ApiPaymentData::Lightning(String::new())),
                None,
            ),
            PaymentMethod::Scruple => (
                "scruple",
                ApiPaymentData::scruple(&t.external_data, t.external_id.clone())
                    .unwrap_or(ApiPaymentData::Lightning(String::new())),
                None,
            ),
            _ => (
                "lightning",
                ApiPaymentData::Lightning(t.external_data.clone()),
                Some(t.external_data.clone()),
            ),
        };
        Self {
            pr,
            payment_hash: hex::encode(&t.invoice_hash),
            method: method.to_string(),
            data,
            amount: t.amount,
            currency: t.currency.clone(),
            is_paid: t.is_paid,
            expires,
        }
    }
}

#[derive(Deserialize)]
struct TopupRequest {
    /// Msat to top up, rounded up to a whole sat.
    amount: u64,
    /// `lightning` (default), `onchain`, `fixedfloat` or `scruple`.
    method: Option<String>,
    /// For `fixedfloat`: the coin to pay with, e.g. `XMR`.
    coin: Option<String>,
}

#[derive(Deserialize)]
struct PatchCreditRequest {
    auto_apply: bool,
}

const LIGHTNING_TOPUP_EXPIRE: i64 = 600;
const ONCHAIN_TOPUP_EXPIRE: i64 = 3600;

/// Top up the account credit balance by Lightning, on-chain or a FixedFloat swap.
async fn v1_topup_credit(
    auth: Nip98Auth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Json(req): Json<TopupRequest>,
) -> ApiResult<ApiCreditTopup> {
    const MIN_TOPUP_MSAT: u64 = 1_000;
    if req.amount < MIN_TOPUP_MSAT {
        return ApiData::err(&format!(
            "Top-up amount must be at least {MIN_TOPUP_MSAT} msat"
        ));
    }
    let amount = round_msat_to_sat(req.amount);

    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;

    let currency = "BTC".to_string();

    let method = req.method.as_deref().unwrap_or("lightning");
    let mut topup = AccountCreditTopup {
        user_id: uid,
        amount,
        currency,
        ..Default::default()
    };
    let expire;
    match method {
        "lightning" => {
            expire = LIGHTNING_TOPUP_EXPIRE;
            let company_id = this
                .db
                .list_payment_method_configs()
                .await?
                .iter()
                .find(|c| c.enabled && c.payment_method == PaymentMethod::Lightning)
                .map(|c| c.company_id)
                .unwrap_or(1);
            let invoice = this
                .sub_handler
                .lightning_gateway_for(company_id)
                .await
                .map_err(ApiError::internal)?
                .create_lightning_invoice(GatewayInvoiceRequest {
                    payment_id: rand::random::<[u8; 32]>().to_vec(),
                    amount_msat: amount,
                    tax_msat: 0,
                    description: "LNVPS credit top-up".to_string(),
                    expires_in_secs: LIGHTNING_TOPUP_EXPIRE as u32,
                    customer_ref: uid.to_string(),
                    metadata: serde_json::json!({ "payment_type": "credit_topup" }),
                })
                .await
                .map_err(|e| ApiError::new(format!("Failed to create invoice: {e}")))?;
            topup.payment_method = PaymentMethod::Lightning;
            topup.invoice_hash = invoice.payment_id.clone();
            topup.external_data = invoice.bolt11.clone();
            topup.external_id = invoice.external_id.clone();
        }
        "onchain" => {
            expire = ONCHAIN_TOPUP_EXPIRE;
            let reference: [u8; 32] = rand::random();
            topup.payment_method = PaymentMethod::OnChain;
            topup.invoice_hash = reference.to_vec();
            let created = this
                .sub_handler
                .new_credit_topup_address(uid, reference, amount)
                .await
                .map_err(|e| ApiError::new(e.to_string()))?;
            topup.external_data = created.address;
            topup.external_id = created.external_id;
        }
        "fixedfloat" => {
            let coin = parse_fixedfloat_coin(req.coin.as_deref())?;
            let reference: [u8; 32] = rand::random();
            let order = this
                .sub_handler
                .new_credit_topup_swap(uid, reference, coin, amount)
                .await
                .map_err(|e| ApiError::new(e.to_string()))?;
            expire = (order.expires - chrono::Utc::now()).num_seconds().max(0);
            topup.external_id = order.external_id.clone();
            topup.payment_method = PaymentMethod::FixedFloat;
            topup.invoice_hash = reference.to_vec();
            topup.external_data = order
                .data
                .to_json()
                .map_err(|e| ApiError::new(e.to_string()))?;
        }
        "scruple" => {
            let reference: [u8; 32] = rand::random();
            let order = this
                .sub_handler
                .new_credit_topup_scruple(uid, reference, amount)
                .await
                .map_err(|e| ApiError::new(e.to_string()))?;
            expire = (order.expires - chrono::Utc::now()).num_seconds().max(0);
            topup.payment_method = PaymentMethod::Scruple;
            topup.invoice_hash = reference.to_vec();
            topup.external_data = order.external_data;
        }
        other => return ApiData::err(&format!("Unsupported top-up method: {other}")),
    }
    topup.id = this.db.insert_account_credit_topup(&topup).await?;
    crate::api::record_swap_client(
        &this,
        uid,
        topup.payment_method,
        &topup.invoice_hash,
        &topup.external_data,
        &client,
    )
    .await;

    ApiData::ok(ApiCreditTopup::from_topup(
        &topup,
        chrono::Utc::now() + chrono::Duration::seconds(expire),
    ))
}

/// Status of one of the customer's top-ups, for polling.
/// Create a Lightning credit top-up of `amount_msat` (rounded up to whole
/// sats, as invoices are) for `user_id` and return its BOLT11 invoice.
///
/// Used where a payment is better landed as credit than as a renewal: an
/// hourly VM's LNURL, whose subscription is renewed from credit every hour.
pub(crate) async fn new_lightning_topup(
    this: &RouterState,
    user_id: u64,
    amount_msat: u64,
    memo: String,
) -> anyhow::Result<String> {
    anyhow::ensure!(amount_msat > 0, "Top-up amount must be positive");
    let amount = round_msat_to_sat(amount_msat);
    let company_id = this
        .db
        .list_payment_method_configs()
        .await?
        .iter()
        .find(|c| c.enabled && c.payment_method == PaymentMethod::Lightning)
        .map(|c| c.company_id)
        .unwrap_or(1);
    let invoice = this
        .sub_handler
        .lightning_gateway_for(company_id)
        .await?
        .create_lightning_invoice(GatewayInvoiceRequest {
            payment_id: rand::random::<[u8; 32]>().to_vec(),
            amount_msat: amount,
            tax_msat: 0,
            description: memo,
            expires_in_secs: LIGHTNING_TOPUP_EXPIRE as u32,
            customer_ref: user_id.to_string(),
            metadata: serde_json::json!({ "payment_type": "credit_topup" }),
        })
        .await?;
    let topup = AccountCreditTopup {
        user_id,
        amount,
        currency: "BTC".to_string(),
        payment_method: PaymentMethod::Lightning,
        invoice_hash: invoice.payment_id,
        external_data: invoice.bolt11,
        external_id: invoice.external_id,
        ..Default::default()
    };
    this.db.insert_account_credit_topup(&topup).await?;
    Ok(topup.external_data)
}

async fn v1_get_topup(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(payment_hash): Path<String>,
) -> ApiResult<ApiCreditTopup> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let Ok(hash) = hex::decode(&payment_hash) else {
        return ApiData::err("Invalid payment hash");
    };
    let Some(topup) = this
        .db
        .get_account_credit_topup_by_hash(&hash)
        .await?
        .filter(|t| t.user_id == uid)
    else {
        return ApiData::err("Top-up not found");
    };
    ApiData::ok(ApiCreditTopup::recorded(&this.db, &topup).await?)
}

/// The customer's current balance and opt-in flag.
async fn v1_get_credit(
    auth: Nip98Auth,
    State(this): State<RouterState>,
) -> ApiResult<ApiAccountCredit> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    ApiData::ok(api_credit(&this, uid).await?)
}

/// Toggle auto-apply for the customer's balance.
async fn v1_patch_credit(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Json(req): Json<PatchCreditRequest>,
) -> ApiResult<ApiAccountCredit> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    this.db
        .set_account_credit_auto_apply(uid, req.auto_apply)
        .await?;
    ApiData::ok(api_credit(&this, uid).await?)
}

/// The customer's account credit ledger, newest first, paginated.
async fn v1_list_credit_events(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Query(q): Query<PageQuery>,
) -> ApiPaginatedResult<ApiAccountCreditEvent> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let limit = q.limit.unwrap_or(50).min(100);
    let offset = q.offset.unwrap_or(0);

    let (events, total) = this
        .db
        .list_account_credit_events(uid, limit, offset)
        .await
        .map_err(|e| lnvps_api_common::ApiError::new(e.to_string()))?;
    let out: Vec<ApiAccountCreditEvent> = events
        .into_iter()
        .map(ApiAccountCreditEvent::from)
        .collect();
    ApiPaginatedData::ok(out, total, limit, offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lnvps_api_common::MockDb;
    use lnvps_db::LNVpsDbBase;
    use std::sync::Arc;

    /// The API view of a fresh user's credit is the zero-balance row.
    #[tokio::test]
    async fn api_view_of_unknown_user_is_zero() {
        let db = Arc::new(MockDb::default());
        let uid = db.upsert_user(&[1u8; 32]).await.unwrap();
        let api = ApiAccountCredit::new(db.list_account_credits(uid).await.unwrap(), "BTC");
        assert_eq!(api.balance, 0);
        assert_eq!(api.currency, "BTC");
        assert!(!api.auto_apply);
    }

    /// Toggling auto-apply is reflected in the API view.
    #[tokio::test]
    async fn api_view_reflects_auto_apply() {
        let db = Arc::new(MockDb::default());
        let uid = db.upsert_user(&[2u8; 32]).await.unwrap();
        db.set_account_credit_auto_apply(uid, true).await.unwrap();
        let api = ApiAccountCredit::new(db.list_account_credits(uid).await.unwrap(), "BTC");
        assert!(api.auto_apply);
    }

    /// A ledger row's payment hash is hex-encoded in the API view, and a topup
    /// (no payment) shows `null`.
    #[tokio::test]
    async fn api_event_encodes_payment_hash() {
        let spend = AccountCreditEvent {
            kind: "spend".to_string(),
            amount: 500,
            subscription_payment_id: Some(vec![7u8; 32]),
            ..Default::default()
        };
        let api = ApiAccountCreditEvent::from(spend);
        assert_eq!(
            api.subscription_payment_id.as_deref(),
            Some(hex::encode(vec![7u8; 32]).as_str())
        );

        let topup = AccountCreditEvent {
            kind: "topup".to_string(),
            ..Default::default()
        };
        assert!(
            ApiAccountCreditEvent::from(topup)
                .subscription_payment_id
                .is_none()
        );
    }

    /// The pagination parameters clamp to [1..=100] for the ledger.
    #[test]
    fn credit_event_page_clamps() {
        let q = PageQuery {
            limit: Some(1000),
            offset: None,
        };
        let limit = q.limit.unwrap_or(50).min(100);
        let offset = q.offset.unwrap_or(0);
        assert_eq!(limit, 100);
        assert_eq!(offset, 0);
    }
}
