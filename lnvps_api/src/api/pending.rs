use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;

use lnvps_api_common::{
    ApiData, ApiResult, Nip98Auth, deposit_outpoint, is_gateway_payment, scruple_config,
};
use lnvps_db::{
    AccountCreditTopup, OnchainAddressOwner, PaymentMethod, ScrupleDeposit, SubscriptionPayment,
    SubscriptionPaymentType,
};
use log::warn;
use payments_rs::onchain::ScrupleAddress;

use crate::api::credit::ApiCreditTopup;
use crate::api::model::{ApiPaymentData, ApiPaymentMethod, ApiSubscriptionPayment};
use crate::api::{RouterState, credit_line};
use crate::payments::onchain::invoiced_msat;

pub fn router() -> Router<RouterState> {
    Router::new().route(
        "/api/v1/account/payments/pending",
        get(v1_list_pending_payments),
    )
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApiPendingPaymentType {
    Topup,
    Purchase,
    Renewal,
    Upgrade,
    AddonChange,
    Deposit,
}

#[derive(Serialize)]
pub struct ApiPendingDeposit {
    pub outpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_msat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grains: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmations: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_confirmations: Option<u32>,
}

#[derive(Serialize)]
pub struct ApiPendingPayment {
    #[serde(rename = "type")]
    pub kind: ApiPendingPaymentType,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<u64>,
    pub method: ApiPaymentMethod,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<ApiPaymentData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<u64>,
    pub currency: String,
    pub created: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<DateTime<Utc>>,
    pub deposits: Vec<ApiPendingDeposit>,
}

async fn v1_list_pending_payments(
    auth: Nip98Auth,
    State(this): State<RouterState>,
) -> ApiResult<Vec<ApiPendingPayment>> {
    let uid = this.db.upsert_user(&auth.pubkey()).await?;
    ApiData::ok(pending_payments(&this, uid).await?)
}

fn paid_on_chain(method: PaymentMethod) -> bool {
    matches!(
        method,
        PaymentMethod::OnChain | PaymentMethod::FixedFloat | PaymentMethod::Scruple
    )
}

pub(crate) async fn pending_payments(
    this: &RouterState,
    user_id: u64,
) -> anyhow::Result<Vec<ApiPendingPayment>> {
    let now = Utc::now();
    let mut scruple = scruple_deposits(this, user_id).await?;
    let payments = this.db.list_subscription_payments_by_user(user_id).await?;
    let mut out = Vec::new();

    for topup in this.db.list_unpaid_account_credit_topups(user_id).await? {
        let deposits = match scruple.remove(&topup.invoice_hash) {
            Some(d) => d,
            None => btc_topup_deposit(this, &topup).await.into_iter().collect(),
        };
        let entry = topup_entry(this, &topup, deposits).await?;
        if !entry.deposits.is_empty() || entry.expires.is_some_and(|e| e > now) {
            out.push(entry);
        }
    }

    for payment in &payments {
        if payment.is_closed()
            || !paid_on_chain(payment.payment_method)
            || payment.payment_type == SubscriptionPaymentType::Refund
            || payment.external_data.as_str() == crate::subscription::CREDIT_FUNDED_MARKER
        {
            continue;
        }
        let recorded = scruple.remove(&payment.id);
        let seen = deposit_outpoint(&payment.external_id, payment.metadata.as_ref());
        if let Some(outpoint) = &seen
            && recorded.is_none()
            && this
                .db
                .get_account_credit_topup_by_ext_id(outpoint)
                .await?
                .is_some_and(|t| t.is_paid)
        {
            continue;
        }
        let has_record = recorded.is_some()
            || (payment.payment_method != PaymentMethod::Scruple && seen.is_some());
        if !has_record && payment.expires <= now {
            continue;
        }
        let credit = credit_line(&this.db, payment).await.map_or(0, |c| c.amount);
        let due = invoiced_msat(payment, credit);
        let (total, deposits) = match recorded {
            Some(d) => (d.iter().filter_map(|d| d.amount_msat).sum(), d),
            None => match seen.filter(|_| payment.payment_method != PaymentMethod::Scruple) {
                Some(outpoint) => {
                    let deposit = btc_order_deposit(this, payment, outpoint, credit).await?;
                    (deposit.amount_msat.unwrap_or(due), vec![deposit])
                }
                None => (due, Vec::new()),
            },
        };
        out.push(payment_entry(payment, total, deposits));
    }

    for (reference, deposits) in scruple {
        let received = deposits.iter().filter_map(|d| d.amount_msat).sum();
        let outpoint = deposits.first().map(|d| d.outpoint.clone());
        let mut entry = if let Some(topup) = this
            .db
            .get_account_credit_topup_by_hash(&reference)
            .await?
            .filter(|t| t.user_id == user_id)
        {
            topup_entry(this, &topup, deposits).await?
        } else if let Some(payment) = payments.iter().find(|p| p.id == reference) {
            let mut entry = payment_entry(payment, received, deposits);
            entry.kind = ApiPendingPaymentType::Renewal;
            entry.data = Some(ApiPaymentData::scruple(
                payment.external_data.as_str(),
                outpoint,
            )?);
            entry.currency = "BTC".to_string();
            entry
        } else {
            out.extend(unmatched_entry(this, &reference, deposits).await?);
            continue;
        };
        entry.expires = None;
        out.push(entry);
    }

    for owner in this.db.list_pending_onchain_address_owners(user_id).await? {
        let Some(outpoint) = owner.notified_outpoint.clone() else {
            continue;
        };
        let listed = out
            .iter()
            .any(|p| p.deposits.iter().any(|d| d.outpoint == outpoint));
        if listed || owner.payment_method == PaymentMethod::Scruple {
            continue;
        }
        out.push(removed_order_entry(this, owner, outpoint).await);
    }

    out.sort_by_key(|p| std::cmp::Reverse(p.created));
    Ok(out)
}

async fn topup_entry(
    this: &RouterState,
    topup: &AccountCreditTopup,
    deposits: Vec<ApiPendingDeposit>,
) -> anyhow::Result<ApiPendingPayment> {
    let api = ApiCreditTopup::recorded(&this.db, topup).await?;
    let received: Option<u64> = deposits.iter().map(|d| d.amount_msat).sum();
    let data = match (topup.payment_method, deposits.first()) {
        (PaymentMethod::Scruple, Some(d)) => {
            ApiPaymentData::scruple(&topup.external_data, Some(d.outpoint.clone()))?
        }
        _ => api.data,
    };
    Ok(ApiPendingPayment {
        kind: ApiPendingPaymentType::Topup,
        id: api.payment_hash,
        subscription_id: None,
        method: topup.payment_method.into(),
        data: Some(data),
        amount: received
            .filter(|_| !deposits.is_empty())
            .or(Some(api.amount)),
        currency: api.currency,
        created: topup.created,
        expires: Some(api.expires),
        deposits,
    })
}

fn payment_entry(
    payment: &SubscriptionPayment,
    total: u64,
    deposits: Vec<ApiPendingDeposit>,
) -> ApiPendingPayment {
    let api = ApiSubscriptionPayment::from(payment.clone());
    ApiPendingPayment {
        kind: match payment.payment_type {
            SubscriptionPaymentType::Purchase => ApiPendingPaymentType::Purchase,
            SubscriptionPaymentType::Upgrade => ApiPendingPaymentType::Upgrade,
            SubscriptionPaymentType::AddonChange => ApiPendingPaymentType::AddonChange,
            SubscriptionPaymentType::Renewal | SubscriptionPaymentType::Refund => {
                ApiPendingPaymentType::Renewal
            }
        },
        id: api.id,
        subscription_id: Some(payment.subscription_id),
        method: api.payment_method,
        data: Some(api.data),
        amount: Some(total),
        currency: payment.currency.clone(),
        created: payment.created,
        expires: Some(payment.expires),
        deposits,
    }
}

async fn unmatched_entry(
    this: &RouterState,
    reference: &[u8],
    deposits: Vec<ApiPendingDeposit>,
) -> anyhow::Result<Option<ApiPendingPayment>> {
    let Some(first) = deposits.first() else {
        return Ok(None);
    };
    let Some((txid, vout)) = split_outpoint(&first.outpoint) else {
        return Ok(None);
    };
    let Some(record) = this.db.get_scruple_deposit(txid, vout).await? else {
        return Ok(None);
    };
    Ok(Some(ApiPendingPayment {
        kind: ApiPendingPaymentType::Deposit,
        id: hex::encode(reference),
        subscription_id: None,
        method: ApiPaymentMethod::Scruple,
        data: None,
        amount: Some(deposits.iter().filter_map(|d| d.amount_msat).sum()),
        currency: "BTC".to_string(),
        created: record.created,
        expires: None,
        deposits,
    }))
}

async fn removed_order_entry(
    this: &RouterState,
    owner: OnchainAddressOwner,
    outpoint: String,
) -> ApiPendingPayment {
    ApiPendingPayment {
        kind: ApiPendingPaymentType::Deposit,
        id: owner
            .payment_id
            .map(hex::encode)
            .unwrap_or_else(|| outpoint.clone()),
        subscription_id: owner.subscription_id,
        method: owner.payment_method.into(),
        data: None,
        amount: None,
        currency: "BTC".to_string(),
        created: owner.created,
        expires: None,
        deposits: vec![ApiPendingDeposit {
            outpoint,
            amount_msat: None,
            grains: None,
            confirmations: None,
            required_confirmations: btc_required_confirmations(this, None).await,
        }],
    }
}

fn split_outpoint(outpoint: &str) -> Option<(&str, u32)> {
    let (txid, vout) = outpoint.rsplit_once(':')?;
    Some((txid, vout.parse().ok()?))
}

async fn btc_required_confirmations(this: &RouterState, company_id: Option<u64>) -> Option<u32> {
    let configs = this.db.list_payment_method_configs().await.ok()?;
    configs
        .iter()
        .filter(|c| c.payment_method == PaymentMethod::OnChain)
        .filter(|c| company_id.map_or(c.enabled, |id| c.company_id == id))
        .find_map(|c| Some(c.get_provider_config()?.as_onchain()?.min_confirmations))
}

async fn btc_topup_deposit(
    this: &RouterState,
    topup: &AccountCreditTopup,
) -> Option<ApiPendingDeposit> {
    if !paid_on_chain(topup.payment_method) || topup.payment_method == PaymentMethod::Scruple {
        return None;
    }
    let outpoint = deposit_outpoint(&topup.external_id, None)?;
    Some(ApiPendingDeposit {
        outpoint,
        amount_msat: Some(topup.amount),
        grains: None,
        confirmations: None,
        required_confirmations: btc_required_confirmations(this, None).await,
    })
}

async fn btc_order_deposit(
    this: &RouterState,
    payment: &SubscriptionPayment,
    outpoint: String,
    credit: u64,
) -> anyhow::Result<ApiPendingDeposit> {
    let gateway = is_gateway_payment(payment.external_id.as_deref());
    let repriced = matches!(
        payment.payment_type,
        SubscriptionPaymentType::Purchase | SubscriptionPaymentType::Renewal
    );
    let required_confirmations = if gateway {
        None
    } else {
        let company = this
            .db
            .get_subscription(payment.subscription_id)
            .await?
            .company_id;
        btc_required_confirmations(this, Some(company)).await
    };
    let received = (payment.amount + payment.tax + payment.processing_fee).saturating_sub(credit);
    Ok(ApiPendingDeposit {
        outpoint,
        amount_msat: (!gateway && repriced).then_some(received),
        grains: None,
        confirmations: None,
        required_confirmations,
    })
}

async fn scruple_deposits(
    this: &RouterState,
    user_id: u64,
) -> anyhow::Result<HashMap<Vec<u8>, Vec<ApiPendingDeposit>>> {
    let mut by_address: HashMap<String, Vec<ScrupleDeposit>> = HashMap::new();
    for d in this.db.list_detected_scruple_deposits(user_id).await? {
        by_address.entry(d.address.clone()).or_default().push(d);
    }
    let mut out: HashMap<Vec<u8>, Vec<ApiPendingDeposit>> = HashMap::new();
    for (address, records) in by_address {
        let mut live = match scruple_confirmations(this, &address).await {
            Ok(live) => live,
            Err(e) => {
                warn!("Cannot read Scruple confirmations of {address}: {e:#}");
                HashMap::new()
            }
        };
        for d in records {
            let outpoint = d.outpoint();
            let (confirmations, required_confirmations) = live
                .remove(&outpoint)
                .map_or((None, None), |(c, r)| (Some(c), Some(r)));
            let required_confirmations = match required_confirmations {
                Some(r) => Some(r),
                None => scruple_required_confirmations(this, &address).await?,
            };
            out.entry(d.reference.unwrap_or_default())
                .or_default()
                .push(ApiPendingDeposit {
                    outpoint,
                    amount_msat: Some(d.value_msat),
                    grains: Some(d.grains),
                    confirmations,
                    required_confirmations,
                });
        }
    }
    Ok(out)
}

async fn scruple_company(
    this: &RouterState,
    address: &str,
) -> anyhow::Result<Option<(u64, lnvps_db::ScrupleProviderConfig)>> {
    let Some(row) = this.db.get_scruple_address(address).await? else {
        return Ok(None);
    };
    let config = this
        .db
        .list_payment_method_configs()
        .await?
        .iter()
        .filter(|c| c.company_id == row.company_id)
        .find_map(scruple_config);
    Ok(config.map(|c| (row.company_id, c)))
}

async fn scruple_required_confirmations(
    this: &RouterState,
    address: &str,
) -> anyhow::Result<Option<u32>> {
    Ok(scruple_company(this, address)
        .await?
        .map(|(_, c)| c.min_confirmations))
}

async fn scruple_confirmations(
    this: &RouterState,
    address: &str,
) -> anyhow::Result<HashMap<String, (u32, u32)>> {
    let Some((company_id, config)) = scruple_company(this, address).await? else {
        return Ok(HashMap::new());
    };
    let provider = this.sub_handler.scruple().provider(company_id, &config)?;
    let parsed: ScrupleAddress = address.parse()?;
    let limit = Duration::from_secs(config.timeout_secs.into());
    tokio::time::timeout(limit, async {
        let found = provider.deposits(&parsed).await?;
        let maturity = if found.iter().any(|d| d.is_coinbase) {
            provider.status().await?.coinbase_maturity
        } else {
            0
        };
        Ok(found
            .into_iter()
            .map(|d| {
                let required = if d.is_coinbase {
                    config.min_confirmations.max(maturity)
                } else {
                    config.min_confirmations
                };
                (
                    format!("{}:{}", d.txid, d.vout),
                    (d.confirmations, required),
                )
            })
            .collect())
    })
    .await?
}

#[cfg(test)]
mod tests;
