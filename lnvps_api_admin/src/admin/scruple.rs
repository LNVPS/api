use crate::admin::RouterState;
use crate::admin::auth::AdminAuth;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use lnvps_api_common::{
    ApiData, ApiError, ApiPaginatedData, ApiPaginatedResult, ApiResult, format_grains,
    scruple_available, scruple_config, scruple_provider,
};
use lnvps_db::{
    AdminAction, AdminResource, PaymentMethodConfig, ScrupleAddress, ScrupleDeposit,
    ScrupleDepositStatus, ScrupleProviderConfig,
};
use payments_rs::onchain::{ScrupleAddress as ParsedAddress, ScrupleNetwork};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MANUAL_REFUND_NOTICE: &str = "Scruple refunds are manual: the server only watches addresses and holds no key. \
     Send the XSL from the offline wallet, then record the refund on the payment.";

pub fn router() -> Router<RouterState> {
    Router::new()
        .route(
            "/api/admin/v1/payment_methods/{id}/scruple/status",
            get(admin_scruple_status),
        )
        .route(
            "/api/admin/v1/payment_methods/{id}/scruple/addresses",
            get(admin_list_scruple_addresses),
        )
        .route(
            "/api/admin/v1/payment_methods/{id}/scruple/addresses/import",
            post(admin_import_scruple_addresses),
        )
        .route(
            "/api/admin/v1/payment_methods/{id}/scruple/deposits",
            get(admin_list_scruple_deposits),
        )
}

#[derive(Serialize, Debug)]
pub struct AdminScrupleServer {
    pub version: String,
    pub network: String,
    pub height: u64,
    pub node_height: u64,
    pub synced: bool,
}

#[derive(Serialize, Debug)]
pub struct AdminScrupleStatus {
    /// Whether customers are offered the method: enabled, priced and stocked.
    pub available: bool,
    pub enabled: bool,
    /// Price of 1 XSL in msat. Not set means the method is off.
    pub price_msat: Option<u64>,
    pub free_addresses: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<AdminScrupleServer>,
    /// Why the server could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub refunds: String,
}

#[derive(Serialize)]
pub struct AdminScrupleAddress {
    pub address: String,
    pub created: DateTime<Utc>,
    pub assigned: Option<DateTime<Utc>>,
    pub user_id: Option<u64>,
    /// Payment id or top-up reference, hex encoded.
    pub reference: Option<String>,
    pub price_msat: Option<u64>,
    pub quoted_grains: Option<u64>,
    pub quote_expires: Option<DateTime<Utc>>,
}

impl From<ScrupleAddress> for AdminScrupleAddress {
    fn from(a: ScrupleAddress) -> Self {
        Self {
            address: a.address,
            created: a.created,
            assigned: a.assigned,
            user_id: a.user_id,
            reference: a.reference.map(hex::encode),
            price_msat: a.price_msat,
            quoted_grains: a.quoted_grains,
            quote_expires: a.quote_expires,
        }
    }
}

#[derive(Serialize)]
pub struct AdminScrupleDeposit {
    pub outpoint: String,
    pub address: String,
    pub user_id: Option<u64>,
    pub reference: Option<String>,
    pub grains: u64,
    /// The same amount in XSL, as a decimal string.
    pub amount: String,
    /// What it was credited as, in msat.
    pub value_msat: u64,
    pub status: ScrupleDepositStatus,
    pub created: DateTime<Utc>,
    /// Kept when a settled deposit is later reverted.
    pub settled: Option<DateTime<Utc>>,
}

impl From<ScrupleDeposit> for AdminScrupleDeposit {
    fn from(d: ScrupleDeposit) -> Self {
        Self {
            outpoint: d.outpoint(),
            address: d.address,
            user_id: d.user_id,
            reference: d.reference.map(hex::encode),
            amount: format_grains(d.grains),
            grains: d.grains,
            value_msat: d.value_msat,
            status: d.status,
            created: d.created,
            settled: d.settled,
        }
    }
}

#[derive(Deserialize)]
pub struct ImportAddressesRequest {
    /// Bech32m addresses printed by the offline wallet
    /// (`scruple wallet list --network <network>`).
    pub addresses: Vec<String>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct ImportAddressesResult {
    pub imported: u64,
    pub already_known: u64,
    /// Left out because they have been paid before.
    pub used_on_chain: Vec<String>,
}

#[derive(Deserialize)]
struct AddressQuery {
    limit: Option<u64>,
    offset: Option<u64>,
    assigned: Option<bool>,
}

#[derive(Deserialize)]
struct DepositQuery {
    limit: Option<u64>,
    offset: Option<u64>,
    status: Option<ScrupleDepositStatus>,
}

async fn load(
    this: &RouterState,
    id: u64,
) -> Result<(PaymentMethodConfig, ScrupleProviderConfig), ApiError> {
    let row = this.db.get_payment_method_config(id).await?;
    let config = scruple_config(&row)
        .ok_or_else(|| ApiError::bad_request("This payment method is not Scruple"))?;
    Ok((row, config))
}

pub fn parse_addresses(
    addresses: &[String],
    network: ScrupleNetwork,
) -> anyhow::Result<Vec<ParsedAddress>> {
    let mut seen = HashSet::new();
    let mut ret = Vec::new();
    for raw in addresses.iter().map(|a| a.trim()).filter(|a| !a.is_empty()) {
        let a: ParsedAddress = raw.parse()?;
        anyhow::ensure!(
            a.network() == network,
            "{raw} is a {} address, this payment method is on {network}",
            a.network()
        );
        if seen.insert(a.clone()) {
            ret.push(a);
        }
    }
    anyhow::ensure!(!ret.is_empty(), "No addresses given");
    Ok(ret)
}

async fn admin_scruple_status(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<AdminScrupleStatus> {
    auth.require_permission(AdminResource::PaymentMethodConfig, AdminAction::View)?;
    let (row, config) = load(&this, id).await?;
    let provider = scruple_provider(this.db.clone(), row.company_id, &config)?;
    let (server, error) = match provider.status().await {
        Ok(s) => (
            Some(AdminScrupleServer {
                version: s.server_version,
                network: s.network,
                height: s.height,
                node_height: s.node_height,
                synced: s.synced,
            }),
            None,
        ),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    ApiData::ok(AdminScrupleStatus {
        available: scruple_available(this.db.as_ref(), &row).await,
        enabled: row.enabled,
        price_msat: config.price_msat,
        free_addresses: this.db.count_free_scruple_addresses(row.company_id).await?,
        server,
        error,
        refunds: MANUAL_REFUND_NOTICE.to_string(),
    })
}

async fn admin_import_scruple_addresses(
    auth: AdminAuth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<ImportAddressesRequest>,
) -> ApiResult<ImportAddressesResult> {
    auth.require_permission(AdminResource::PaymentMethodConfig, AdminAction::Update)?;
    let (row, config) = load(&this, id).await?;
    let addresses = parse_addresses(&req.addresses, config.network.parse()?)?;
    let used = scruple_provider(this.db.clone(), row.company_id, &config)?
        .used_addresses(&addresses)
        .await?;
    let unused: Vec<String> = addresses
        .iter()
        .map(|a| a.to_string())
        .filter(|a| !used.contains(a))
        .collect();
    let imported = this
        .db
        .insert_scruple_addresses(row.company_id, &unused)
        .await?;
    super::payment_methods::audit_payment_method(
        &this,
        &auth,
        &client,
        "admin.payment_method.scruple_import",
        id,
        None,
        Some(format!("{imported} addresses")),
    )
    .await?;
    ApiData::ok(ImportAddressesResult {
        imported,
        already_known: unused.len() as u64 - imported,
        used_on_chain: used,
    })
}

async fn admin_list_scruple_addresses(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<AddressQuery>,
) -> ApiPaginatedResult<AdminScrupleAddress> {
    auth.require_permission(AdminResource::PaymentMethodConfig, AdminAction::View)?;
    let (row, _) = load(&this, id).await?;
    let limit = q.limit.unwrap_or(50).min(100);
    let offset = q.offset.unwrap_or(0);
    let (rows, total) = this
        .db
        .list_scruple_addresses(row.company_id, q.assigned, limit, offset)
        .await?;
    ApiPaginatedData::ok(
        rows.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    )
}

async fn admin_list_scruple_deposits(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<DepositQuery>,
) -> ApiPaginatedResult<AdminScrupleDeposit> {
    auth.require_permission(AdminResource::PaymentMethodConfig, AdminAction::View)?;
    let (row, _) = load(&this, id).await?;
    let limit = q.limit.unwrap_or(50).min(100);
    let offset = q.offset.unwrap_or(0);
    let (rows, total) = this
        .db
        .list_scruple_deposits(row.company_id, q.status, limit, offset)
        .await?;
    ApiPaginatedData::ok(
        rows.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TESTNET: &str = "txsl1pcm9v2xan9ge4pra3c3gh5tvy9qf6776rns37vzvdkr9prxt47j2qau67fm";

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn addresses_are_trimmed_and_deduplicated() {
        let padded = format!("  {TESTNET} ");
        let got = parse_addresses(&list(&[&padded, "", TESTNET]), ScrupleNetwork::Testnet).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].to_string(), TESTNET);
    }

    #[test]
    fn typos_other_networks_and_empty_lists_are_refused() {
        let typo = TESTNET.replace("pcm9", "pcm8");
        for bad in [list(&[&typo]), list(&["", " "]), vec![]] {
            assert!(parse_addresses(&bad, ScrupleNetwork::Testnet).is_err());
        }
        let e = parse_addresses(&list(&[TESTNET]), ScrupleNetwork::Mainnet).unwrap_err();
        assert!(e.to_string().contains("testnet"), "{e}");
    }

    #[test]
    fn rows_are_shown_in_hex_and_decimals() {
        let d = AdminScrupleDeposit::from(ScrupleDeposit {
            txid: "ab".into(),
            vout: 3,
            grains: 150_000_000,
            reference: Some(vec![0xff; 2]),
            ..Default::default()
        });
        assert_eq!(d.outpoint, "ab:3");
        assert_eq!(d.amount, "1.50000000");
        assert_eq!(d.reference.as_deref(), Some("ffff"));
        let a = AdminScrupleAddress::from(ScrupleAddress {
            address: TESTNET.into(),
            reference: Some(vec![1]),
            ..Default::default()
        });
        assert_eq!(a.reference.as_deref(), Some("01"));
    }
}
