use crate::admin::RouterState;
use crate::admin::auth::AdminAuth;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use lnvps_api_common::{
    ApiData, ApiError, ApiPaginatedData, ApiPaginatedResult, ApiResult, ScrupleRestore,
    format_grains, restore_scruple_wallet, scruple_addresses_left, scruple_available,
    scruple_config, scruple_provider,
};
use lnvps_db::{
    AdminAction, AdminResource, PaymentMethodConfig, ScrupleAddress, ScrupleDeposit,
    ScrupleDepositStatus, ScrupleProviderConfig,
};
use serde::{Deserialize, Serialize};

pub const MANUAL_REFUND_NOTICE: &str = "Scruple refunds are manual: the server never sends XSL. \
     Send it from a Scruple wallet recovered with the recovery phrase, then record the refund on the payment.";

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
            "/api/admin/v1/payment_methods/{id}/scruple/seed/backup",
            post(admin_backup_scruple_seed),
        )
        .route(
            "/api/admin/v1/payment_methods/{id}/scruple/seed/restore",
            post(admin_restore_scruple_seed),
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
    pub available: bool,
    pub enabled: bool,
    pub price_msat: Option<u64>,
    pub has_seed: bool,
    pub addresses_left: Option<u32>,
    pub next_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<AdminScrupleServer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub refunds: String,
}

#[derive(Serialize)]
pub struct AdminScrupleAddress {
    pub derivation_index: u32,
    pub address: String,
    pub created: DateTime<Utc>,
    pub user_id: Option<u64>,
    pub reference: String,
    pub price_msat: Option<u64>,
    pub quoted_grains: Option<u64>,
    pub quote_expires: Option<DateTime<Utc>>,
}

impl From<ScrupleAddress> for AdminScrupleAddress {
    fn from(a: ScrupleAddress) -> Self {
        Self {
            derivation_index: a.derivation_index,
            address: a.address,
            created: a.created,
            user_id: a.user_id,
            reference: hex::encode(a.reference),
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
    pub amount: String,
    pub value_msat: u64,
    pub status: ScrupleDepositStatus,
    pub created: DateTime<Utc>,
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

#[derive(Serialize)]
pub struct ScrupleSeedBackup {
    pub mnemonic: String,
    pub next_index: u32,
}

#[derive(Deserialize)]
pub struct RestoreSeedRequest {
    pub mnemonic: String,
}

#[derive(Deserialize)]
struct AddressQuery {
    limit: Option<u64>,
    offset: Option<u64>,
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

async fn require_seed_access(auth: &AdminAuth, this: &RouterState) -> Result<(), ApiError> {
    auth.require_permission(AdminResource::PaymentMethodConfig, AdminAction::Update)?;
    if !auth.is_super_admin(&this.db).await? {
        return Err(ApiError::forbidden(
            "Only a super admin can handle the Scruple recovery phrase",
        ));
    }
    auth.require_step_up()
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
    let wallet = this.db.get_scruple_wallet(row.company_id).await?;
    ApiData::ok(AdminScrupleStatus {
        available: scruple_available(this.db.as_ref(), &row).await,
        enabled: row.enabled,
        price_msat: config.price_msat,
        has_seed: wallet.is_some(),
        addresses_left: scruple_addresses_left(this.db.as_ref(), row.company_id).await?,
        next_index: wallet.map(|w| w.next_index),
        server,
        error,
        refunds: MANUAL_REFUND_NOTICE.to_string(),
    })
}

async fn admin_backup_scruple_seed(
    auth: AdminAuth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<ScrupleSeedBackup> {
    require_seed_access(&auth, &this).await?;
    let (row, _) = load(&this, id).await?;
    let wallet = this
        .db
        .get_scruple_wallet(row.company_id)
        .await?
        .ok_or_else(|| ApiError::not_found("No Scruple seed has been generated yet"))?;
    super::payment_methods::audit_payment_method(
        &this,
        &auth,
        &client,
        "admin.payment_method.scruple_seed_backup",
        id,
        None,
        None,
    )
    .await?;
    ApiData::ok(ScrupleSeedBackup {
        mnemonic: wallet.seed.as_str().to_string(),
        next_index: wallet.next_index,
    })
}

async fn admin_restore_scruple_seed(
    auth: AdminAuth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<RestoreSeedRequest>,
) -> ApiResult<ScrupleRestore> {
    require_seed_access(&auth, &this).await?;
    let (row, config) = load(&this, id).await?;
    let restored = tokio::spawn(async move {
        let started = std::time::Instant::now();
        log::info!(
            "Restoring the Scruple seed of company {}, scanning the chain",
            row.company_id
        );
        let restored =
            restore_scruple_wallet(this.db.clone(), row.company_id, &config, &req.mnemonic).await?;
        log::info!(
            "Scruple seed of company {} restored in {:?}, next index {}",
            row.company_id,
            started.elapsed(),
            restored.next_index
        );
        super::payment_methods::audit_payment_method(
            &this,
            &auth,
            &client,
            "admin.payment_method.scruple_seed_restore",
            id,
            None,
            Some(format!("next index {}", restored.next_index)),
        )
        .await?;
        Ok::<_, ApiError>(restored)
    })
    .await
    .map_err(|e| ApiError::internal(format!("The restore stopped: {e}")))??;
    ApiData::ok(restored)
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
        .list_scruple_addresses(row.company_id, limit, offset)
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
            reference: vec![1],
            ..Default::default()
        });
        assert_eq!(a.reference, "01");
    }
}
