use crate::admin::RouterState;
use crate::admin::auth::AdminAuth;
use crate::admin::discounts::payment_discounts;
use crate::admin::model::{
    AdminCreateCustomVmRequest, AdminCreateVmRequest, AdminPaymentRefundsInfo,
    AdminRefundAmountInfo, AdminVmBatch, AdminVmHistoryInfo, AdminVmInfo, AdminVmPaymentInfo,
    AdminVmTrafficDay, AdminVmTrafficInfo, AdminVmTrafficQuery, JobResponse,
};
use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Days, Utc};
use lightning_invoice::Bolt11Invoice;
use lnvps_api_common::{
    ApiData, ApiError, ApiPaginatedData, ApiPaginatedResult, ApiResult, ApiVmTrafficSummary,
    IpPolicy, MigrationOptions, MigrationPlan, PageQuery, PricingEngine, RefundEvidence,
    UpgradeConfig, VatClient, VmHistoryLogger, VmRunningState, VmStateCache, WorkJob,
    build_refund_row, gross_charged, load_migration_plan, quota_period, refundable_remaining,
    refunded_gross, resolve_traffic_range,
};
use lnvps_db::{AdminAction, AdminResource, SubscriptionPaymentType};
use log::{error, info};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub fn router() -> Router<RouterState> {
    Router::new()
        .route(
            "/api/admin/v1/vms",
            get(admin_list_vms).post(admin_create_vm),
        )
        .route("/api/admin/v1/vms/custom", post(admin_create_custom_vm))
        .route("/api/admin/v1/vms/status", post(admin_bulk_vm_status))
        .route("/api/admin/v1/vms/extend-all", post(admin_extend_all_vms))
        .route(
            "/api/admin/v1/vms/{id}",
            get(admin_get_vm)
                .patch(admin_patch_vm)
                .delete(admin_delete_vm),
        )
        .route("/api/admin/v1/vms/{id}/transfer", post(admin_transfer_vm))
        .route("/api/admin/v1/vms/{id}/migrate", post(admin_migrate_vm))
        .route("/api/admin/v1/vms/{id}/start", post(admin_start_vm))
        .route("/api/admin/v1/vms/{id}/stop", post(admin_stop_vm))
        .route("/api/admin/v1/vms/{id}/extend", put(admin_extend_vm))
        .route("/api/admin/v1/vms/{id}/history", get(admin_list_vm_history))
        .route("/api/admin/v1/vms/{id}/traffic", get(admin_get_vm_traffic))
        .route(
            "/api/admin/v1/vms/{id}/history/{history_id}",
            get(admin_get_vm_history),
        )
        .route(
            "/api/admin/v1/vms/{id}/payments",
            get(admin_list_vm_payments),
        )
        .route(
            "/api/admin/v1/vms/{id}/payments/{payment_id}",
            get(admin_get_vm_payment),
        )
        .route(
            "/api/admin/v1/vms/{id}/refund",
            get(admin_calculate_vm_refund).post(admin_process_vm_refund),
        )
        .route(
            "/api/admin/v1/vms/{id}/payments/{payment_id}/complete",
            post(admin_complete_vm_payment),
        )
        .route(
            "/api/admin/v1/vms/{id}/payments/{payment_id}/refund",
            get(admin_list_payment_refunds).post(admin_record_payment_refund),
        )
}

async fn get_vm_state(vm_state_cache: &VmStateCache, vm_id: u64) -> Option<VmRunningState> {
    #[cfg(feature = "demo")]
    let vm_running_state = Some(VmRunningState {
        timestamp: chrono::Utc::now().timestamp() as _,
        state: match rand::random::<f32>() {
            n if n >= 0.0 && n < 0.75 => lnvps_api_common::VmRunningStates::Running,
            _ => lnvps_api_common::VmRunningStates::Stopped,
        },
        cpu_usage: rand::random(),
        mem_usage: rand::random(),
        uptime: rand::random::<u16>() as _,
        net_in: 1024 * 1024 * rand::random::<u8>() as u64,
        net_out: 1024 * 1024 * rand::random::<u8>() as u64,
        disk_write: 1024 * rand::random::<u8>() as u64,
        disk_read: 1024 * rand::random::<u8>() as u64,
    });

    #[cfg(not(feature = "demo"))]
    let vm_running_state = vm_state_cache.get_state(vm_id).await;

    vm_running_state
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ListVmsQuery {
    #[serde(flatten)]
    page: PageQuery,
    #[serde(deserialize_with = "lnvps_api_common::deserialize_from_str_optional")]
    user_id: Option<u64>,
    #[serde(deserialize_with = "lnvps_api_common::deserialize_from_str_optional")]
    host_id: Option<u64>,
    pubkey: Option<String>,
    #[serde(deserialize_with = "lnvps_api_common::deserialize_from_str_optional")]
    region_id: Option<u64>,
    include_deleted: Option<bool>,
}

/// Render a set of VMs as [`AdminVmInfo`], in the order given.
///
/// Every admin endpoint that returns `AdminVmInfo` — the list, the single-VM
/// view and the bulk status endpoint — goes through here, so they cannot drift
/// apart in shape, and none of them can reintroduce a per-VM query: all the
/// data comes from [`AdminVmBatch`], which bulk-loads one table at a time.
pub(crate) async fn load_admin_vm_infos(
    db: &std::sync::Arc<dyn lnvps_db::LNVpsDb>,
    vm_state_cache: &VmStateCache,
    vms: &[lnvps_db::Vm],
) -> anyhow::Result<Vec<AdminVmInfo>> {
    let batch = AdminVmBatch::load(db, vms).await?;
    let mut out = Vec::with_capacity(vms.len());
    for vm in vms {
        let running_state = get_vm_state(vm_state_cache, vm.id).await;
        out.push(AdminVmInfo::from_vm_batched(vm, &batch, running_state)?);
    }
    Ok(out)
}

/// Maximum number of VM ids accepted by the bulk status endpoint
const BULK_VM_STATUS_MAX_IDS: usize = 100;

#[derive(Deserialize)]
struct AdminBulkVmStatusRequest {
    /// VM ids to load (max [`BULK_VM_STATUS_MAX_IDS`])
    ids: Vec<u64>,
}

/// Load the status of specific VMs by id.
///
/// POST (rather than GET) so a large id list travels in the body instead of the
/// query string. Ids that do not resolve to a VM are omitted from the response
/// rather than failing the whole batch; results are returned in request order.
async fn admin_bulk_vm_status(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Json(req): Json<AdminBulkVmStatusRequest>,
) -> ApiResult<Vec<AdminVmInfo>> {
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::View)?;

    if req.ids.is_empty() {
        return ApiData::ok(vec![]);
    }
    if req.ids.len() > BULK_VM_STATUS_MAX_IDS {
        return Err(ApiError::bad_request(format!(
            "Too many ids requested, max {BULK_VM_STATUS_MAX_IDS}"
        )));
    }

    // De-duplicate while preserving request order
    let mut seen = std::collections::HashSet::new();
    let ids: Vec<u64> = req.ids.into_iter().filter(|id| seen.insert(*id)).collect();

    let mut vms = Vec::with_capacity(ids.len());
    for id in ids {
        match this.db.get_vm(id).await {
            Ok(v) => vms.push(v),
            Err(e) => info!("Bulk VM status: skipping VM {id}: {e}"),
        }
    }

    // Same loader (and same bulk loads) as GET /api/admin/v1/vms
    let out = load_admin_vm_infos(&this.db, &this.vm_state_cache, &vms).await?;

    ApiData::ok(out)
}

/// List all VMs with pagination and filtering
async fn admin_list_vms(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Query(query): Query<ListVmsQuery>,
) -> ApiPaginatedResult<AdminVmInfo> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::View)?;

    let limit = query.page.limit.unwrap_or(50).min(100); // Max 100 items per page
    let offset = query.page.offset.unwrap_or(0);

    // Use the new filtered database method
    let (vms, total) = this
        .db
        .admin_list_vms_filtered(
            limit,
            offset,
            query.user_id,
            query.host_id,
            query.pubkey.as_deref(), // Convert Option<String> to Option<&str>
            query.region_id,
            query.include_deleted,
        )
        .await?;

    // Shared loader bulk-loads every table the payload needs (no N+1)
    let admin_vms = load_admin_vm_infos(&this.db, &this.vm_state_cache, &vms).await?;

    ApiPaginatedData::ok(admin_vms, total, limit, offset)
}

/// Get detailed information about a specific VM
async fn admin_get_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    State(vm_state_cache): State<VmStateCache>,
    Path(id): Path<u64>,
) -> ApiResult<AdminVmInfo> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::View)?;

    let vm = this.db.get_vm(id).await?;
    let admin_vm = load_admin_vm_infos(&this.db, &vm_state_cache, std::slice::from_ref(&vm))
        .await?
        .pop()
        .ok_or_else(|| ApiError::not_found("VM not found"))?;

    ApiData::ok(admin_vm)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdminPatchVmRequest {
    /// Set the disabled state of the VM
    disabled: Option<bool>,
    /// Set/clear the admin-only notes on the VM. `Some(Some(..))` sets the
    /// notes, `Some(None)` clears them, omitted leaves them unchanged.
    #[serde(
        default,
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    admin_notes: Option<Option<String>>,
    /// Manually override the VM's NIC MAC address.
    ///
    /// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or bare hex; it is
    /// stored normalised as lowercase colon-separated. Explicit `null` unsets
    /// the address back to the [`UNSET_MAC_ADDRESS`] sentinel, freeing it for
    /// another VM; omitted leaves it unchanged.
    #[serde(
        default,
        deserialize_with = "lnvps_api_common::deserialize_nullable_option"
    )]
    mac_address: Option<Option<String>>,
}

/// The value this codebase stores for "this VM has no MAC yet".
const UNSET_MAC_ADDRESS: &str = "ff:ff:ff:ff:ff:ff";

/// Validate and normalise an admin-supplied MAC address.
///
/// Returns the canonical lowercase colon-separated form. Rejects anything that
/// isn't a 6 byte unicast address: a multicast/broadcast MAC (low bit of the
/// first octet set) or the all-zero address cannot be used by a guest NIC, and
/// `ff:ff:ff:ff:ff:ff` in particular is the sentinel this codebase uses for
/// "never provisioned".
fn normalize_mac_address(mac: &str) -> Result<String, ApiError> {
    let cleaned: String = mac
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-' && *c != '.')
        .collect();

    if cleaned.len() != 12 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request(
            "Invalid MAC address, expected 6 hex octets (eg. bc:24:11:00:00:01)",
        ));
    }

    let octets: Vec<String> = cleaned
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_lowercase())
        .collect();

    let first = u8::from_str_radix(&octets[0], 16)
        .map_err(|_| ApiError::bad_request("Invalid MAC address"))?;
    if first & 0x01 != 0 {
        return Err(ApiError::bad_request(
            "Invalid MAC address, multicast/broadcast addresses cannot be assigned to a VM",
        ));
    }
    if octets.iter().all(|o| o == "00") {
        return Err(ApiError::bad_request(
            "Invalid MAC address, the all-zero address cannot be assigned to a VM",
        ));
    }

    Ok(octets.join(":"))
}

/// Patch (update) a VM
async fn admin_patch_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<AdminPatchVmRequest>,
) -> ApiResult<JobResponse> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;

    // Verify VM exists
    let mut vm = this.db.get_vm(id).await?;

    // A deleted VM has no host VM and no router entries left, so nothing may be
    // pushed to a host for it — but its row still holds a MAC, and freeing that
    // address for reuse is exactly the kind of clean-up this endpoint is for.
    // Database-only fields stay editable; anything needing a host is refused.
    let deleted = vm.deleted;
    if deleted && req.disabled.is_some() {
        return Err(ApiError::conflict(
            "Cannot change the disabled state of a deleted VM",
        ));
    }

    let mut needs_reconfigure = false;
    let mut needs_save = false;
    let mut mac_changed = false;

    // Handle disabled state change
    if let Some(disabled) = req.disabled {
        if vm.disabled != disabled {
            vm.disabled = disabled;
            needs_reconfigure = true;
        }
    }

    // Handle a manual MAC address override. `null` unsets it back to the
    // sentinel, which releases the address for another VM.
    if let Some(mac_address) = &req.mac_address {
        let mac_address = match mac_address {
            Some(mac) => normalize_mac_address(mac)?,
            None => {
                // Unsetting a live VM's MAC would strand it: its ARP entries
                // and NIC still reference the old address and nothing would
                // re-derive a new one.
                if !deleted {
                    return Err(ApiError::conflict(
                        "Cannot unset the MAC address of a live VM, set a replacement address instead",
                    ));
                }
                UNSET_MAC_ADDRESS.to_string()
            }
        };
        if vm.mac_address != mac_address {
            // A duplicate MAC on the same L2 segment breaks both VMs, so refuse
            // to hand one VM's address to another. Deleted VMs are not counted
            // (`list_vms_by_mac` skips them), which is what makes unsetting a
            // live VM's MAC unnecessary before reusing it elsewhere.
            if mac_address != UNSET_MAC_ADDRESS
                && this
                    .db
                    .list_vms_by_mac(&mac_address)
                    .await?
                    .iter()
                    .any(|v| v.id != vm.id)
            {
                return Err(ApiError::conflict(
                    "MAC address is already in use by another VM",
                ));
            }
            vm.mac_address = mac_address;
            mac_changed = true;
            needs_reconfigure = !deleted;
            needs_save = deleted;
        }
    }

    // Handle admin notes change (DB-only metadata, no host reconfigure needed)
    if let Some(admin_notes) = &req.admin_notes
        && vm.admin_notes != *admin_notes
    {
        vm.admin_notes = admin_notes.clone();
        needs_save = true;
    }

    // DB-only change (admin notes, or a MAC edit on a deleted VM): persist
    // without touching the host. A deleted VM never reaches the job paths
    // below, so no job can be queued against a machine that no longer exists.
    if needs_save && !needs_reconfigure {
        this.db.update_vm(&vm).await?;
        info!(
            "Admin {} updated VM {} (deleted={}): mac_address={}",
            auth.user_id, id, deleted, vm.mac_address
        );
        return ApiData::ok(JobResponse {
            job_id: String::new(),
        });
    }

    if needs_reconfigure {
        this.db.update_vm(&vm).await?;
        info!(
            "Admin {} updated VM {}: disabled={} mac_address={}",
            auth.user_id, id, vm.disabled, vm.mac_address
        );

        if mac_changed {
            // Static-ARP networks pin the VM's IPv4 to its MAC on the router,
            // so every IPv4 assignment has to be re-pointed at the new address
            // or the VM loses connectivity.
            for assignment in this.db.list_vm_ip_assignments(id).await? {
                if matches!(
                    assignment.ip.parse::<std::net::IpAddr>(),
                    Ok(std::net::IpAddr::V6(_))
                ) {
                    continue;
                }
                if let Err(e) = this
                    .work_commander
                    .send(WorkJob::UpdateVmIp {
                        assignment_id: assignment.id,
                        admin_user_id: Some(auth.user_id),
                    })
                    .await
                {
                    error!(
                        "Failed to queue IP update job for assignment {}: {}",
                        assignment.id, e
                    );
                }
            }
        }

        // Send work job to reconfigure the VM on the host
        let configure_job = WorkJob::ConfigureVm {
            vm_id: id,
            admin_user_id: Some(auth.user_id),
        };

        match this.work_commander.send(configure_job).await {
            Ok(stream_id) => {
                info!("VM configure job queued with stream ID: {}", stream_id);
                return ApiData::ok(JobResponse { job_id: stream_id });
            }
            Err(e) => {
                error!("Failed to queue VM configure job: {}", e);
                return ApiData::err("VM updated but failed to queue reconfigure job");
            }
        }
    }

    // No changes were made, return empty job_id
    ApiData::ok(JobResponse {
        job_id: String::new(),
    })
}

#[derive(Deserialize)]
struct AdminTransferVmRequest {
    /// The user account to transfer this VM to
    user_id: u64,
    reason: Option<String>,
}

/// Transfer a VM to another user account
async fn admin_transfer_vm(
    auth: AdminAuth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<AdminTransferVmRequest>,
) -> ApiResult<()> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;

    // Verify VM exists
    let vm = this.db.get_vm(id).await?;

    if vm.deleted {
        return Err(ApiError::conflict("Cannot transfer a deleted VM"));
    }

    lnvps_api_common::record_audit(
        this.db.as_ref(),
        lnvps_api_common::with_client(
            lnvps_db::NewAuditEntry::new("admin", Some(auth.user_id), "admin.vm.transfer")
                .auth("nip98", None)
                .target("vm", id),
            &client,
        ),
    )
    .await?;

    let old_user_id = vm.user_id;

    if req.user_id == old_user_id {
        return Err(ApiError::conflict("VM already belongs to this user"));
    }

    // Verify the target user exists
    let _user = this.db.get_user(req.user_id).await?;

    // Atomically move VM + subscription ownership
    this.db.admin_transfer_vm(id, req.user_id).await?;

    // Log the transfer in VM history
    let vm_history_logger = VmHistoryLogger::new(this.db.clone());
    let metadata = Some(serde_json::json!({
        "admin_user_id": auth.user_id,
        "admin_action": true,
        "reason": req.reason,
    }));
    if let Err(e) = vm_history_logger
        .log_vm_transferred(id, Some(auth.user_id), old_user_id, req.user_id, metadata)
        .await
    {
        error!("Failed to log VM {} transfer: {}", id, e);
    }

    info!(
        "Admin {} transferred VM {} from user {} to user {}",
        auth.user_id, id, old_user_id, req.user_id
    );

    ApiData::ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminMigrateVmRequest {
    /// Host to move the VM onto
    target_host_id: u64,
    /// Attempt an online (live) migration instead of stopping the VM first.
    #[serde(default)]
    live: bool,
    reason: Option<String>,
    #[serde(default)]
    ip_policy: IpPolicy,
    #[serde(default)]
    keep_source: Option<bool>,
    #[serde(default)]
    target_disk_id: Option<u64>,
    #[serde(default)]
    timeout_secs_per_gb: Option<u64>,
    #[serde(default)]
    dry_run: bool,
}

impl AdminMigrateVmRequest {
    fn options(&self) -> MigrationOptions {
        MigrationOptions {
            ip_policy: self.ip_policy,
            keep_source: self.keep_source.unwrap_or(true),
            target_disk_id: self.target_disk_id,
            timeout_secs_per_gb: self.timeout_secs_per_gb,
        }
    }
}

#[derive(Serialize, Debug)]
#[serde(untagged)]
enum AdminMigrateVmResponse {
    Queued { job_id: String, plan: MigrationPlan },
    DryRun { dry_run: bool, plan: MigrationPlan },
}

/// Migrate a VM to another host (issue #66)
///
/// Queued rather than performed inline: a migration copies disk state and can
/// run for minutes, and it must be serialised with the other lifecycle
/// operations for that VM. Capacity, region and storage pre-flight checks run
/// on the worker; only the cheap, definitely-wrong cases are rejected here.
async fn admin_migrate_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<AdminMigrateVmRequest>,
) -> ApiResult<AdminMigrateVmResponse> {
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;

    let vm = this.db.get_vm(id).await?;
    if vm.deleted {
        return Err(ApiError::conflict("Cannot migrate a deleted VM"));
    }
    if vm.host_id == req.target_host_id {
        return Err(ApiError::conflict("VM is already on this host"));
    }

    // Fail an unknown/disabled host here rather than in a background job the
    // caller has to go looking for.
    let target = this.db.get_host(req.target_host_id).await?;
    if !target.enabled && !req.dry_run {
        return Err(ApiError::conflict("Target host is disabled"));
    }

    let options = req.options();
    let plan = load_migration_plan(&this.db, id, req.target_host_id, &options).await?;
    if req.dry_run {
        return ApiData::ok(AdminMigrateVmResponse::DryRun {
            dry_run: true,
            plan,
        });
    }
    if !plan.allowed() {
        return Err(ApiError::conflict(format!(
            "Migration refused: {}",
            plan.refusals.join("; ")
        )));
    }

    let job = WorkJob::MigrateVm {
        vm_id: id,
        target_host_id: req.target_host_id,
        live: req.live,
        admin_user_id: Some(auth.user_id),
        reason: req.reason,
        options,
    };

    match this.work_commander.send(job).await {
        Ok(stream_id) => {
            info!(
                "Admin {} queued migration of VM {} to host {} (stream {})",
                auth.user_id, id, req.target_host_id, stream_id
            );
            ApiData::ok(AdminMigrateVmResponse::Queued {
                job_id: stream_id,
                plan,
            })
        }
        Err(e) => {
            error!("Failed to queue VM migration job: {}", e);
            ApiData::err("Failed to queue VM migration job")
        }
    }
}

/// Start a VM
async fn admin_start_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<JobResponse> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;

    // Verify VM exists
    let vm = this.db.get_vm(id).await?;

    if vm.deleted {
        return Err(ApiError::conflict("Cannot start a deleted VM"));
    }

    // Send start job via Redis stream for distributed processing
    let start_job = WorkJob::StartVm {
        vm_id: id,
        admin_user_id: Some(auth.user_id),
    };

    match this.work_commander.send(start_job).await {
        Ok(stream_id) => {
            info!("VM start job queued with stream ID: {}", stream_id);
            ApiData::ok(JobResponse { job_id: stream_id })
        }
        Err(e) => {
            error!("Failed to queue VM start job: {}", e);
            ApiData::err("Failed to queue VM start job")
        }
    }
}

/// Stop a VM
async fn admin_stop_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<JobResponse> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;

    // Verify VM exists
    let vm = this.db.get_vm(id).await?;

    if vm.deleted {
        return Err(ApiError::conflict("Cannot stop a deleted VM"));
    }

    // Send stop job via Redis stream for distributed processing
    let stop_job = WorkJob::StopVm {
        vm_id: id,
        admin_user_id: Some(auth.user_id),
    };

    match this.work_commander.send(stop_job).await {
        Ok(stream_id) => {
            info!("VM stop job queued with stream ID: {}", stream_id);
            ApiData::ok(JobResponse { job_id: stream_id })
        }
        Err(e) => {
            error!("Failed to queue VM stop job: {}", e);
            ApiData::err("Failed to queue VM stop job")
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdminDeleteVmRequest {
    reason: Option<String>,
    /// Permanently purge the VM and all related records (history, payments,
    /// subscription) from the database, even if it has payment history.
    /// Requires the `super_admin` role. Never-paid VMs are always purged
    /// regardless of this flag.
    purge: Option<bool>,
}

#[derive(Deserialize)]
struct AdminExtendVmRequest {
    days: u32,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct AdminProcessRefundRequest {
    payment_method: Option<String>,
    refund_from_date: Option<DateTime<Utc>>,
    reason: Option<String>,
    lightning_invoice: Option<String>,
    #[serde(default)]
    destination: Option<String>,
}

/// Delete a VM
async fn admin_delete_vm(
    auth: AdminAuth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    req: Json<AdminDeleteVmRequest>,
) -> ApiResult<JobResponse> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Delete)?;

    // Purging a VM with payment history is destructive and irreversible, so it
    // is restricted to super-admins. Never-paid VMs are purged automatically by
    // the worker regardless of this flag. Authorize before looking up the VM.
    let purge = req.purge.unwrap_or(false);
    if purge {
        auth.require_step_up()?;
    }
    if purge && !auth.is_super_admin(&this.db).await? {
        return Err(ApiError::forbidden(
            "Only super admins can permanently purge a VM",
        ));
    }

    // Verify VM exists
    let vm = this.db.get_vm(id).await?;

    // An already-deleted VM can still be purged (that is the whole point of a
    // purge). Only reject a plain delete of an already-deleted VM.
    if vm.deleted && !purge {
        return Err(ApiError::conflict("VM is already deleted"));
    }

    lnvps_api_common::record_audit(
        this.db.as_ref(),
        lnvps_api_common::with_client(
            lnvps_db::NewAuditEntry::new(
                "admin",
                Some(auth.user_id),
                if purge {
                    "admin.vm.purge"
                } else {
                    "admin.vm.delete"
                },
            )
            .auth("nip98", None)
            .target("vm", id)
            .change(None, req.reason.clone()),
            &client,
        ),
    )
    .await?;

    // Send delete job via Redis stream for distributed processing
    let delete_job = WorkJob::DeleteVm {
        vm_id: id,
        reason: req.reason.clone(),
        admin_user_id: Some(auth.user_id),
        purge,
        by_owner: false,
    };

    match this.work_commander.send(delete_job).await {
        Ok(stream_id) => {
            info!("VM deletion job queued with stream ID: {}", stream_id);
            ApiData::ok(JobResponse { job_id: stream_id })
        }
        Err(e) => {
            error!("Failed to queue VM deletion job: {}", e);
            ApiData::err("Failed to queue VM deletion job")
        }
    }
}

/// Extend a VM's expiration date
/// Extend a single VM's subscription by `days`, log the change to VM history,
/// and dispatch a `SpawnVm` job. Shared by the single-VM and bulk endpoints.
///
/// Returns the new expiry. The VM must already have been verified as
/// non-deleted by the caller.
async fn extend_vm_by_days(
    this: &RouterState,
    admin_user_id: u64,
    vm_id: u64,
    line_item_id: u64,
    days: u32,
    reason: Option<String>,
) -> anyhow::Result<DateTime<Utc>> {
    // Extend the subscription expiry (single source of truth, use shortcut function)
    let mut sub = this
        .db
        .get_subscription_by_line_item_id(line_item_id)
        .await?;
    let old_expires = sub.expires.unwrap_or(Utc::now());
    let new_expires = old_expires + Days::new(days as u64);
    sub.expires = Some(new_expires);
    // Granting paid time marks the subscription as set up and active, otherwise the
    // worker's unpaid-VM cleanup (which keys off `is_setup`) would delete this VM
    // despite the admin having extended it.
    sub.is_setup = true;
    sub.is_active = true;
    this.db.update_subscription(&sub).await?;

    // Log the extension in VM history
    let vm_history_logger = VmHistoryLogger::new(this.db.clone());
    let metadata = Some(serde_json::json!({
        "admin_user_id": admin_user_id,
        "admin_action": true
    }));

    if let Err(e) = vm_history_logger
        .log_vm_extended(
            vm_id,
            Some(admin_user_id),
            old_expires,
            new_expires,
            days,
            reason,
            metadata,
        )
        .await
    {
        error!("Failed to log VM {} extension: {}", vm_id, e);
    }

    info!(
        "Admin {} extended VM {} by {} days until {}",
        admin_user_id, vm_id, days, new_expires
    );

    // Trigger SpawnVm so the worker provisions the VM if it has never been
    // spawned (mac == ff:ff:ff:ff:ff:ff) or syncs its state if it already has.
    if let Err(e) = this.work_commander.send(WorkJob::SpawnVm { vm_id }).await {
        error!("Failed to queue SpawnVm job for VM {}: {}", vm_id, e);
    }

    Ok(new_expires)
}

async fn admin_extend_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<AdminExtendVmRequest>,
) -> ApiResult<()> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;

    // Verify VM exists
    let vm = this.db.get_vm(id).await?;

    if vm.deleted {
        return Err(ApiError::conflict("Cannot extend a deleted VM"));
    }

    // Validate days (reasonable limits)
    if req.days == 0 {
        return ApiData::err("Must extend by at least 1 day");
    }
    if req.days > 365 {
        return ApiData::err("Cannot extend by more than 365 days");
    }

    extend_vm_by_days(
        &this,
        auth.user_id,
        id,
        vm.subscription_line_item_id,
        req.days,
        req.reason.clone(),
    )
    .await?;

    ApiData::ok(())
}

#[derive(Deserialize)]
struct AdminExtendAllVmsRequest {
    days: u32,
    reason: Option<String>,
}

#[derive(serde::Serialize)]
struct AdminExtendAllVmsResult {
    /// Number of VMs that were extended
    extended: u64,
    /// Number of VMs that errored during extension (see server logs)
    failed: u64,
}

/// Extend all active VMs by `days` in a single request.
///
/// "Active" means non-deleted VMs whose subscription has been set up (paid at
/// least once) — this **includes currently-expired VMs** so an admin can
/// revive a lapsed customer VM, e.g. to compensate for downtime. Never-paid
/// pending orders (`is_setup = 0`) and deleted VMs are filtered out at the
/// database level (`list_active_vms`).
async fn admin_extend_all_vms(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Json(req): Json<AdminExtendAllVmsRequest>,
) -> ApiResult<AdminExtendAllVmsResult> {
    // Fleet-wide mutation: gated behind the dedicated bulk_update permission so
    // it can be granted independently of ordinary single-VM edits.
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::BulkUpdate)?;

    // Validate days (reasonable limits)
    if req.days == 0 {
        return ApiData::err("Must extend by at least 1 day");
    }
    if req.days > 365 {
        return ApiData::err("Cannot extend by more than 365 days");
    }

    // Fetch only the VMs we intend to extend (non-deleted, set-up — expired
    // included) — the DB does the filtering so we don't pull the whole fleet
    // (incl. never-paid orders) into memory.
    let vms = this.db.list_active_vms().await?;

    let mut extended = 0u64;
    let mut failed = 0u64;

    for vm in vms {
        match extend_vm_by_days(
            &this,
            auth.user_id,
            vm.id,
            vm.subscription_line_item_id,
            req.days,
            req.reason.clone(),
        )
        .await
        {
            Ok(_) => extended += 1,
            Err(e) => {
                error!("Failed to extend VM {} during bulk extend: {}", vm.id, e);
                failed += 1;
            }
        }
    }

    info!(
        "Admin {} bulk-extended {} VM(s) by {} days ({} failed)",
        auth.user_id, extended, req.days, failed
    );

    ApiData::ok(AdminExtendAllVmsResult { extended, failed })
}

/// Get a VM's network transfer, by day, plus its use of the monthly allowance.
///
/// The admin twin of `GET /api/v1/vm/{id}/traffic`, for answering "what is this
/// VM doing" without impersonating the customer.
async fn admin_get_vm_traffic(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(vm_id): Path<u64>,
    Query(q): Query<AdminVmTrafficQuery>,
) -> ApiResult<AdminVmTrafficInfo> {
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::View)?;

    let vm = this.db.get_vm(vm_id).await?;

    let today = Utc::now().date_naive();
    let (period_start, period_end) = quota_period(today);
    let (start, end) = match resolve_traffic_range(q.start, q.end, today) {
        Ok(r) => r,
        Err(e) => return ApiData::err(&e),
    };

    let days = this.db.list_vm_traffic(vm_id, start, end).await?;
    let (bytes_in, bytes_out) = this
        .db
        .get_vm_traffic_total(vm_id, period_start, period_end)
        .await?;

    let transfer_gb = if let Some(t) = vm.template_id {
        this.db.get_vm_template(t).await?.transfer_gb
    } else if let Some(t) = vm.custom_template_id {
        this.db.get_custom_vm_template(t).await?.transfer_gb
    } else {
        None
    };

    ApiData::ok(AdminVmTrafficInfo {
        vm_id,
        user_id: vm.user_id,
        summary: ApiVmTrafficSummary::new(
            transfer_gb,
            period_start,
            period_end,
            bytes_out,
            bytes_in,
        ),
        days: days
            .into_iter()
            .map(|d| AdminVmTrafficDay {
                day: d.day,
                bytes_in: d.bytes_in,
                bytes_out: d.bytes_out,
            })
            .collect(),
    })
}

/// List VM history with pagination
async fn admin_list_vm_history(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(vm_id): Path<u64>,
    Query(page): Query<PageQuery>,
) -> ApiPaginatedResult<AdminVmHistoryInfo> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::View)?;

    // Verify VM exists
    let _vm = this.db.get_vm(vm_id).await?;

    let limit = page.limit.unwrap_or(50).min(100); // Max 100 items per page
    let offset = page.offset.unwrap_or(0);

    // Get VM history with pagination
    let history_entries = this
        .db
        .list_vm_history_paginated(vm_id, limit, offset)
        .await?;

    // For total count, we'll get all history entries and count them
    // This is not ideal for large datasets, but works for now
    let all_history = this.db.list_vm_history(vm_id).await?;
    let total = all_history.len() as u64;

    let mut admin_history = Vec::new();
    for history in history_entries {
        let admin_history_info =
            AdminVmHistoryInfo::from_vm_history_with_admin_data(&this.db, &history).await?;
        admin_history.push(admin_history_info);
    }

    ApiPaginatedData::ok(admin_history, total, limit, offset)
}

/// Get specific VM history entry
async fn admin_get_vm_history(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path((vm_id, history_id)): Path<(u64, u64)>,
) -> ApiResult<AdminVmHistoryInfo> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::View)?;

    // Verify VM exists
    let _vm = this.db.get_vm(vm_id).await?;

    // Get history entry
    let history = this.db.get_vm_history(history_id).await?;

    // Verify history entry belongs to this VM
    if history.vm_id != vm_id {
        return Err(ApiError::not_found(
            "History entry does not belong to this VM",
        ));
    }

    let admin_history_info =
        AdminVmHistoryInfo::from_vm_history_with_admin_data(&this.db, &history).await?;

    ApiData::ok(admin_history_info)
}

/// List VM payments with pagination
async fn admin_list_vm_payments(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(vm_id): Path<u64>,
    Query(page): Query<PageQuery>,
) -> ApiPaginatedResult<AdminVmPaymentInfo> {
    // Check permission
    auth.require_permission(AdminResource::Payments, AdminAction::View)?;

    // Verify VM exists
    let vm = this.db.get_vm(vm_id).await?;

    let limit = page.limit.unwrap_or(50).min(100);
    let offset = page.offset.unwrap_or(0);

    let payments = this
        .db
        .list_vm_subscription_payments_paginated(vm.id, limit, offset)
        .await?;

    let total = this.db.count_vm_subscription_payments(vm.id).await?;

    let base_currency = this.db.get_vm_base_currency(vm_id).await?;

    let payment_ids: Vec<Vec<u8>> = payments.iter().map(|p| p.id.clone()).collect();
    let discounts = payment_discounts(&this.db, &payment_ids).await?;

    let admin_payments: Vec<AdminVmPaymentInfo> = payments
        .iter()
        .map(|p| {
            AdminVmPaymentInfo::from_subscription_payment(p, vm_id, base_currency.clone())
                .with_discount(discounts.get(&p.id).cloned())
        })
        .collect();

    ApiPaginatedData::ok(admin_payments, total, limit, offset)
}

/// Get specific VM payment
async fn admin_get_vm_payment(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path((vm_id, payment_id)): Path<(u64, String)>,
) -> ApiResult<AdminVmPaymentInfo> {
    // Check permission
    auth.require_permission(AdminResource::Payments, AdminAction::View)?;

    // Verify VM exists
    let vm = this.db.get_vm(vm_id).await?;

    // Decode payment ID from hex
    let payment_id_bytes = hex::decode(&payment_id).map_err(|_| "Invalid payment ID format")?;

    // Get subscription payment
    let payment = this.db.get_subscription_payment(&payment_id_bytes).await?;

    // Verify the payment's subscription belongs to this VM
    let payment_vm = this
        .db
        .get_vm_by_subscription(payment.subscription_id)
        .await?;
    if payment_vm.id != vm.id {
        return Err(ApiError::not_found("Payment does not belong to this VM"));
    }

    let base_currency = this.db.get_vm_base_currency(vm_id).await?;
    let discount = this
        .db
        .get_discount_redemptions_by_payments(std::slice::from_ref(&payment.id))
        .await?
        .pop()
        .map(Into::into);
    let admin_payment_info =
        AdminVmPaymentInfo::from_subscription_payment(&payment, vm_id, base_currency)
            .with_discount(discount);

    ApiData::ok(admin_payment_info)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CalculateRefundQuery {
    pub method: Option<String>,
    #[serde(deserialize_with = "lnvps_api_common::deserialize_from_str_optional")]
    pub from_date: Option<i64>,
}

/// Calculate pro-rated refund amount for a VM
async fn admin_calculate_vm_refund(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path(vm_id): Path<u64>,
    Query(query): Query<CalculateRefundQuery>,
) -> ApiResult<AdminRefundAmountInfo> {
    // Check permission
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;

    // Verify VM exists
    let vm = this.db.get_vm(vm_id).await?;

    // Parse payment method
    let payment_method = match query.method.as_deref() {
        Some(method_str) => match method_str.parse::<lnvps_db::PaymentMethod>() {
            Ok(method) => method,
            Err(_) => return ApiData::err("Invalid payment method"),
        },
        None => lnvps_db::PaymentMethod::Lightning, // Default
    };

    // Parse from_date parameter or use current time
    let calculation_date = if let Some(timestamp) = query.from_date {
        match DateTime::from_timestamp(timestamp, 0) {
            Some(parsed_date) => parsed_date,
            None => return ApiData::err("Invalid from_date timestamp"),
        }
    } else {
        Utc::now()
    };

    // Create pricing engine instance with real exchange rates. Refunds are
    // computed from stored payment amounts, so an empty VAT client is fine here.
    let pricing_engine =
        PricingEngine::new(this.db.clone(), this.exchange.clone(), VatClient::new());

    // Calculate the refund amount from the specified date
    let refund_result = pricing_engine
        .calculate_vm_refund_amount_from_date(vm_id, payment_method, calculation_date)
        .await?;

    let vm_sub = this
        .db
        .get_subscription_by_line_item_id(vm.subscription_line_item_id)
        .await?;
    let refund_info = AdminRefundAmountInfo {
        amount: refund_result.amount.value(),
        currency: refund_result.amount.currency().to_string(),
        rate: refund_result.rate.rate,
        expires: vm_sub.expires,
        seconds_remaining: vm_sub
            .expires
            .map(|e| (e - calculation_date).num_seconds())
            .unwrap_or(0),
    };

    ApiData::ok(refund_info)
}

/// Process a refund for a VM: pay the customer over Lightning and record it.
///
/// The payout runs in `WorkJob::ProcessVmRefund` because the Lightning node
/// lives in the worker, so the response is a job id and the outcome arrives as
/// job feedback. Everything that can be judged from the request is judged here
/// first — the invoice has to parse, carry an amount and still be live — so a
/// caller learns about a bad request synchronously rather than from a job that
/// failed after the fact.
///
/// Only Lightning is automated. Revolut and PayPal refunds are issued in the
/// provider's own dashboard and recorded with
/// `POST /vms/{id}/payments/{payment_id}/refund`; queueing a job for them
/// would report success for something nothing here can do.
async fn admin_process_vm_refund(
    auth: AdminAuth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Path(vm_id): Path<u64>,
    Json(req): Json<AdminProcessRefundRequest>,
) -> ApiResult<JobResponse> {
    // Money leaving the business is a payments write, like recording one; the
    // VM permission alone would let whoever can delete a VM send funds out.
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Update)?;
    auth.require_permission(AdminResource::Payments, AdminAction::Update)?;
    auth.require_step_up()?;
    lnvps_api_common::enforce_account_limit(lnvps_api_common::AccountAction::Refund, auth.user_id)
        .await?;

    // Verify VM exists
    let _vm = this.db.get_vm(vm_id).await?;

    // Validate payment method
    let payment_method = req
        .payment_method
        .clone()
        .unwrap_or_else(|| "lightning".to_string());
    match payment_method.as_str() {
        "lightning" | "revolut" | "paypal" | "gateway" => {}
        "scruple" => return ApiData::err(crate::admin::scruple::MANUAL_REFUND_NOTICE),
        _ => {
            return ApiData::err(
                "Invalid payment method. Must be 'lightning', 'gateway', 'revolut', or 'paypal'",
            );
        }
    }

    if payment_method == "gateway" {
        if req.lightning_invoice.is_some() {
            return ApiData::err("Lightning invoice should not be provided for gateway refunds");
        }
        let refund_job = WorkJob::ProcessVmRefund {
            vm_id,
            admin_user_id: auth.user_id,
            refund_from_date: req.refund_from_date,
            reason: req.reason.clone(),
            payment_method,
            lightning_invoice: None,
            destination: req.destination.clone(),
        };
        return match this.work_commander.send(refund_job).await {
            Ok(stream_id) => ApiData::ok(JobResponse { job_id: stream_id }),
            Err(e) => {
                error!("Failed to queue VM refund job: {}", e);
                ApiData::err("Failed to queue VM refund job")
            }
        };
    }

    // For lightning payments, require invoice
    if payment_method == "lightning" && req.lightning_invoice.is_none() {
        return ApiData::err("Lightning invoice is required when payment method is 'lightning'");
    }

    // For non-lightning payments, ensure invoice is not provided
    if payment_method != "lightning" && req.lightning_invoice.is_some() {
        return ApiData::err(
            "Lightning invoice should only be provided when payment method is 'lightning'",
        );
    }

    if payment_method != "lightning" {
        info!(
            "Admin {} attempted an automated {} refund for VM {} — refused, not automated",
            auth.user_id, payment_method, vm_id
        );
        return Err(ApiError::not_implemented(format!(
            "Automated {payment_method} refunds are not implemented: no funds are moved and no \
             record is written. Issue the refund in the provider's dashboard and record it with \
             POST /api/admin/v1/vms/{{vm_id}}/payments/{{payment_id}}/refund."
        )));
    }

    // Validated here rather than in the worker: a bad invoice is a bad request,
    // and the caller can only be told so while it is still holding the
    // connection. The worker re-checks the amount against what is owed, which
    // it cannot know without the pricing engine and the ledger.
    let invoice = req.lightning_invoice.as_deref().unwrap_or_default().trim();
    let parsed = Bolt11Invoice::from_str(invoice)
        .map_err(|e| ApiError::bad_request(format!("Invalid lightning invoice: {e}")))?;
    if parsed.amount_milli_satoshis().is_none() {
        return Err(ApiError::bad_request(
            "Lightning invoice must specify an amount — an amountless invoice leaves the sum \
             refunded up to the payer",
        ));
    }
    if parsed.is_expired() {
        return Err(ApiError::bad_request("Lightning invoice has expired"));
    }

    lnvps_api_common::record_audit(
        this.db.as_ref(),
        lnvps_api_common::with_client(
            lnvps_db::NewAuditEntry::new("admin", Some(auth.user_id), "admin.refund")
                .auth("nip98", None)
                .target("vm", vm_id)
                .change(
                    None,
                    Some(format!(
                        "lightning refund {} msat from {:?}",
                        parsed.amount_milli_satoshis().unwrap_or_default(),
                        req.refund_from_date
                    )),
                ),
            &client,
        ),
    )
    .await?;

    let refund_job = WorkJob::ProcessVmRefund {
        vm_id,
        admin_user_id: auth.user_id,
        refund_from_date: req.refund_from_date,
        reason: req.reason.clone(),
        payment_method,
        lightning_invoice: Some(invoice.to_string()),
        destination: None,
    };

    match this.work_commander.send(refund_job).await {
        Ok(stream_id) => {
            info!(
                "Admin {} queued a lightning refund for VM {} as job {}",
                auth.user_id, vm_id, stream_id
            );
            ApiData::ok(JobResponse { job_id: stream_id })
        }
        Err(e) => {
            error!("Failed to queue VM refund job: {}", e);
            ApiData::err("Failed to queue VM refund job")
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AdminRecordRefundRequest {
    /// Gross magnitude refunded (net + tax), in the refunded payment's own
    /// currency and smallest unit. Defaults to everything still refundable on
    /// that payment.
    amount: Option<u64>,
    /// Why the money was returned. Stored on the refund row and the VM history.
    reason: Option<String>,
    /// Proof the money actually moved — Lightning preimage, Revolut refund id,
    /// bank reference. Free text; stored on the refund row's metadata.
    external_ref: Option<String>,
    /// When the money left, unix seconds. Defaults to now. This is the date the
    /// refund lands in reports, so backdating one into a closed VAT period is
    /// possible and deliberate — a refund belongs to the period it happened in.
    refunded_at: Option<i64>,
}

/// Record a refund that has already been paid out by hand, against the payment
/// it reverses (issue #193).
///
/// Nothing here moves money — the payout path is part 3 of the issue. This is
/// the accounting record for an operator who has refunded a customer through
/// their wallet, Revolut or a bank, and until it existed there was nowhere to
/// put such a refund at all: `SubscriptionPaymentType` had no refund variant,
/// so P/L, the OSS VAT return and every earnings figure counted refunded money
/// as revenue forever.
///
/// The row is deliberately a copy of the payment it reverses rather than a
/// fresh calculation: same currency, same frozen exchange `rate`, same VAT
/// rate, country and treatment, with `amount`/`tax` pro-rated. VAT is owed on
/// what was charged, so reversing it at today's rates (which is what
/// `GET /refund` computes, from the cost plan) would misstate the return.
async fn admin_record_payment_refund(
    auth: AdminAuth,
    client: lnvps_api_common::ClientInfo,
    State(this): State<RouterState>,
    Path((vm_id, payment_id)): Path<(u64, String)>,
    Json(req): Json<AdminRecordRefundRequest>,
) -> ApiResult<AdminVmPaymentInfo> {
    // Money leaving the business is a payments write, like completing one.
    auth.require_permission(AdminResource::Payments, AdminAction::Update)?;
    auth.require_step_up()?;
    lnvps_api_common::enforce_account_limit(lnvps_api_common::AccountAction::Refund, auth.user_id)
        .await?;

    let vm = this.db.get_vm(vm_id).await?;
    let payment = load_vm_payment(&this, &vm, &payment_id).await?;

    if !payment.is_paid {
        return Err(ApiError::conflict(
            "Cannot refund a payment that was never paid",
        ));
    }
    if payment.payment_type.is_refund() {
        return Err(ApiError::bad_request(
            "Cannot refund a refund — record the reversal against the original payment",
        ));
    }

    // Partial refunds are allowed, so the ceiling is what is left after the
    // ones already recorded. Without this, a payment could be refunded twice
    // over and the ledger would owe the customer money we never sent.
    let existing = this.db.list_refunds_for_payment(&payment.id).await?;
    let already: u64 = existing.iter().map(refunded_gross).sum();
    let refundable = refundable_remaining(&payment, &existing);
    if refundable == 0 {
        return Err(ApiError::conflict(format!(
            "Payment {payment_id} is already fully refunded ({already} of {})",
            gross_charged(&payment)
        )));
    }

    let amount = req.amount.unwrap_or(refundable);
    if amount == 0 {
        return Err(ApiError::bad_request(
            "Refund amount must be greater than 0",
        ));
    }
    if amount > refundable {
        return Err(ApiError::conflict(format!(
            "Refund of {amount} exceeds the {refundable} still refundable on payment \
             {payment_id} ({already} of {} already refunded)",
            gross_charged(&payment)
        )));
    }

    let refunded_at = match req.refunded_at {
        Some(ts) => DateTime::from_timestamp(ts, 0)
            .ok_or_else(|| ApiError::bad_request("Invalid refunded_at timestamp"))?,
        None => Utc::now(),
    };

    let refund = build_refund_row(
        &payment,
        amount,
        refunded_at,
        auth.user_id,
        RefundEvidence {
            reason: req.reason.as_deref(),
            external_ref: req.external_ref.as_deref(),
            instrument: None,
        },
    );
    let refund_id = refund.id.clone();

    // The id is derived from what is being recorded, so a resubmitted request
    // lands on the same id: a double-clicked modal is a conflict rather than a
    // second refund.
    if this.db.get_subscription_payment(&refund_id).await.is_ok() {
        return Err(ApiError::conflict(
            "This exact refund is already recorded (same payment, amount, timestamp and admin)",
        ));
    }

    lnvps_api_common::record_audit(
        this.db.as_ref(),
        lnvps_api_common::with_client(
            lnvps_db::NewAuditEntry::new("admin", Some(auth.user_id), "admin.refund")
                .auth("nip98", None)
                .target("payment", payment_id.as_str())
                .change(
                    None,
                    Some(format!("{} {} recorded", amount, refund.currency)),
                ),
            &client,
        ),
    )
    .await?;
    this.db.insert_subscription_payment(&refund).await?;

    info!(
        "Admin {} recorded a refund of {} {} against payment {} for VM {}",
        auth.user_id, amount, refund.currency, payment_id, vm_id
    );

    // Audit trail next to the PaymentReceived it reverses. A failure to write
    // history must not lose the accounting row that is already committed.
    let history = VmHistoryLogger::new(this.db.clone());
    if let Err(e) = history
        .log_vm_refunded(
            vm_id,
            Some(auth.user_id),
            &payment.id,
            &refund_id,
            amount,
            &refund.currency,
            req.reason.as_deref(),
            None,
        )
        .await
    {
        error!("Refund recorded but VM history entry failed for VM {vm_id}: {e}");
    }

    let base_currency = this.db.get_vm_base_currency(vm_id).await?;
    ApiData::ok(AdminVmPaymentInfo::from_subscription_payment(
        &refund,
        vm_id,
        base_currency,
    ))
}

/// Refunds recorded against one payment, and what is still refundable on it.
async fn admin_list_payment_refunds(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path((vm_id, payment_id)): Path<(u64, String)>,
) -> ApiResult<AdminPaymentRefundsInfo> {
    auth.require_permission(AdminResource::Payments, AdminAction::View)?;

    let vm = this.db.get_vm(vm_id).await?;
    let payment = load_vm_payment(&this, &vm, &payment_id).await?;
    let refunds = this.db.list_refunds_for_payment(&payment.id).await?;
    let base_currency = this.db.get_vm_base_currency(vm_id).await?;

    let refunded_total: u64 = refunds.iter().map(refunded_gross).sum();
    ApiData::ok(AdminPaymentRefundsInfo {
        payment_id: hex::encode(&payment.id),
        currency: payment.currency.clone(),
        amount: gross_charged(&payment),
        refunded_total,
        refundable_remaining: gross_charged(&payment).saturating_sub(refunded_total),
        // A refund row carries no discount of its own: the discount is on the
        // payment it reverses, which the caller already has.
        refunds: refunds
            .iter()
            .map(|r| AdminVmPaymentInfo::from_subscription_payment(r, vm_id, base_currency.clone()))
            .collect(),
    })
}

/// Decode a hex payment id and confirm the payment belongs to `vm`.
///
/// Shared by the refund handlers so a payment id from another customer's VM is
/// a 404 rather than something that can be refunded against the wrong VM.
async fn load_vm_payment(
    this: &RouterState,
    vm: &lnvps_db::Vm,
    payment_id: &str,
) -> Result<lnvps_db::SubscriptionPayment, ApiError> {
    let payment_id_bytes =
        hex::decode(payment_id).map_err(|_| ApiError::bad_request("Invalid payment ID format"))?;
    let payment = this.db.get_subscription_payment(&payment_id_bytes).await?;
    let payment_vm = this
        .db
        .get_vm_by_subscription(payment.subscription_id)
        .await?;
    if payment_vm.id != vm.id {
        return Err(ApiError::not_found("Payment does not belong to this VM"));
    }
    Ok(payment)
}

/// Create a VM for a specific user (admin action)
async fn admin_create_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Json(req): Json<AdminCreateVmRequest>,
) -> ApiResult<JobResponse> {
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Create)?;

    // Verify the target user exists
    let _user = this.db.get_user(req.user_id).await?;

    // Verify template exists
    let template = this.db.get_vm_template(req.template_id).await?;
    if let Some(host_id) = req.host_id {
        let host = this.db.get_host(host_id).await?;
        if host.region_id != template.region_id {
            return Err(ApiError::bad_request(format!(
                "Host {host_id} is not in template {}'s region",
                template.id
            )));
        }
        if host.deleted {
            return Err(ApiError::bad_request(format!("Host {host_id} is deleted")));
        }
    }

    // Verify image exists
    let _image = this.db.get_os_image(req.image_id).await?;

    // Verify SSH key exists and belongs to the user
    let ssh_key = this.db.get_user_ssh_key(req.ssh_key_id).await?;
    if ssh_key.user_id != req.user_id {
        return ApiData::err("SSH key does not belong to the specified user");
    }

    let create_job = WorkJob::CreateVm {
        user_id: req.user_id,
        template_id: req.template_id,
        image_id: req.image_id,
        ssh_key_id: req.ssh_key_id,
        ref_code: req.ref_code,
        admin_user_id: auth.user_id,
        reason: req.reason,
        host_id: req.host_id,
    };

    match this.work_commander.send(create_job).await {
        Ok(stream_id) => {
            info!("VM creation job queued with stream ID: {}", stream_id);
            ApiData::ok(JobResponse { job_id: stream_id })
        }
        Err(e) => {
            error!("Failed to queue VM creation job: {}", e);
            ApiData::err("Failed to queue VM creation job")
        }
    }
}

/// Create a VM from a custom spec for a specific user (admin action).
///
/// The spec, pricing and capacity checks all live in `provision_custom`, which
/// the worker calls; what is validated here is only what makes an obviously bad
/// request a 4xx instead of a failed job.
async fn admin_create_custom_vm(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Json(req): Json<AdminCreateCustomVmRequest>,
) -> ApiResult<JobResponse> {
    auth.require_permission(AdminResource::VirtualMachines, AdminAction::Create)?;

    // Reject unknown enum spellings before any lookup, so a typo is a 400
    // rather than a job that fails out of band.
    req.spec
        .to_template()
        .map_err(|e| ApiError::bad_request(format!("Invalid VM spec: {e}")))?;

    let _user = this.db.get_user(req.user_id).await?;
    let _pricing = this.db.get_custom_pricing(req.spec.pricing_id).await?;
    let _image = this.db.get_os_image(req.image_id).await?;

    let ssh_key = this.db.get_user_ssh_key(req.ssh_key_id).await?;
    if ssh_key.user_id != req.user_id {
        return ApiData::err("SSH key does not belong to the specified user");
    }

    let create_job = WorkJob::CreateCustomVm {
        user_id: req.user_id,
        spec: req.spec,
        image_id: req.image_id,
        ssh_key_id: req.ssh_key_id,
        ref_code: req.ref_code,
        admin_user_id: auth.user_id,
        reason: req.reason,
    };

    match this.work_commander.send(create_job).await {
        Ok(stream_id) => {
            info!(
                "Custom VM creation job queued with stream ID: {}",
                stream_id
            );
            ApiData::ok(JobResponse { job_id: stream_id })
        }
        Err(e) => {
            error!("Failed to queue custom VM creation job: {}", e);
            ApiData::err("Failed to queue custom VM creation job")
        }
    }
}

/// Manually mark a VM payment as paid (admin override).
///
/// This calls `subscription_payment_paid` which atomically sets `is_paid=true`,
/// records `paid_at`, and extends the VM expiry by the payment's `time_value`.
/// After that it dispatches a `CheckVm` work job (or `ProcessVmUpgrade`
/// for upgrade payments) exactly like the normal payment-provider flow.
async fn admin_complete_vm_payment(
    auth: AdminAuth,
    State(this): State<RouterState>,
    Path((vm_id, payment_id)): Path<(u64, String)>,
) -> ApiResult<AdminVmPaymentInfo> {
    auth.require_permission(AdminResource::Payments, AdminAction::Update)?;

    // Verify VM exists
    let vm = this.db.get_vm(vm_id).await?;

    // Decode payment ID from hex
    let payment_id_bytes = hex::decode(&payment_id).map_err(|_| "Invalid payment ID format")?;

    // Get subscription payment and verify it belongs to this VM
    let payment = this.db.get_subscription_payment(&payment_id_bytes).await?;
    let payment_vm = this
        .db
        .get_vm_by_subscription(payment.subscription_id)
        .await?;
    if payment_vm.id != vm.id {
        return Err(ApiError::not_found("Payment does not belong to this VM"));
    }

    if payment.is_paid {
        return Err(ApiError::conflict("Payment is already completed"));
    }

    // Mark as paid (atomically sets is_paid, paid_at, extends VM expiry via time_value)
    this.db.subscription_payment_paid(&payment).await?;
    crate::admin::subscriptions::ensure_payment_applied(&this.db, &payment_id_bytes).await?;

    info!(
        "Admin {} manually completed VM payment {} for VM {}",
        auth.user_id, payment_id, vm_id
    );

    // Dispatch the appropriate work job
    let job = if payment.payment_type == SubscriptionPaymentType::Upgrade {
        // Parse upgrade config from the payment's metadata field
        let config = payment
            .metadata
            .as_ref()
            .and_then(|json| serde_json::from_value::<UpgradeConfig>(json.clone()).ok())
            .unwrap_or_else(|| UpgradeConfig::new(None, None, None));
        WorkJob::ProcessVmUpgrade { vm_id, config }
    } else {
        WorkJob::CheckVm { vm_id }
    };
    if let Err(e) = this.work_commander.send(job).await {
        error!(
            "Payment completed but failed to dispatch work job for VM {}: {}",
            vm_id, e
        );
    }

    // Re-read the payment to get updated paid_at / is_paid
    let updated = this.db.get_subscription_payment(&payment_id_bytes).await?;
    let base_currency = this.db.get_vm_base_currency(vm_id).await?;
    let discount = this
        .db
        .get_discount_redemptions_by_payments(std::slice::from_ref(&updated.id))
        .await?
        .pop()
        .map(Into::into);
    ApiData::ok(
        AdminVmPaymentInfo::from_subscription_payment(&updated, vm_id, base_currency)
            .with_discount(discount),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a disabled host must still resolve for admin VM listings.
    /// `list_hosts()` skips disabled hosts, which made `GET /api/admin/v1/vms`
    /// fail with "VM references non-existent host" after disabling a host.
    /// The batch reads `list_hosts_all()`/`list_host_region_all()` for exactly
    /// this reason.
    #[tokio::test]
    async fn admin_vm_batch_resolves_disabled_host() {
        use lnvps_api_common::MockDb;
        use lnvps_db::LNVpsDbBase;

        let db = MockDb::default();
        let mut host = db.get_host(1).await.unwrap();
        host.enabled = false;
        db.update_host(&host).await.unwrap();
        let user_id = db.upsert_user(&[1u8; 32]).await.unwrap();
        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = None;
        let vm_id = db.insert_vm(&vm).await.unwrap();

        let db: std::sync::Arc<dyn lnvps_db::LNVpsDb> = std::sync::Arc::new(db);
        assert!(
            db.list_hosts().await.unwrap().iter().all(|h| h.id != 1),
            "precondition: list_hosts() hides disabled hosts"
        );

        let vms = vec![db.get_vm(vm_id).await.unwrap()];
        let infos = load_admin_vm_infos(&db, &VmStateCache::new(), &vms)
            .await
            .unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].host_id, 1);
        assert!(!infos[0].host_name.is_empty());
        assert!(!infos[0].region_name.is_empty());
    }

    /// Regression: a deleted host must still resolve for admin VM listings.
    /// Deleting a host that has history flags it rather than removing the row
    /// precisely so its VMs keep rendering, and listing VMs with
    /// `include_deleted` returns exactly those VMs, so the batch's
    /// `list_hosts_all()` must not filter deleted hosts out.
    #[tokio::test]
    async fn admin_vm_batch_resolves_deleted_host() {
        use lnvps_api_common::MockDb;
        use lnvps_db::{AdminDb, LNVpsDbBase};

        let db = MockDb::default();
        let user_id = db.upsert_user(&[1u8; 32]).await.unwrap();
        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = None;
        let vm_id = db.insert_vm(&vm).await.unwrap();
        db.delete_vm(vm_id).await.unwrap();
        // The host has VM history, so this flags it instead of removing it
        db.admin_delete_host(1).await.unwrap();

        let db: std::sync::Arc<dyn lnvps_db::LNVpsDb> = std::sync::Arc::new(db);
        assert!(
            db.list_hosts_all().await.unwrap().iter().any(|h| h.id == 1),
            "precondition: list_hosts_all() keeps deleted hosts"
        );

        let vms = vec![db.get_vm(vm_id).await.unwrap()];
        let infos = load_admin_vm_infos(&db, &VmStateCache::new(), &vms)
            .await
            .unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].host_id, 1);
        assert!(!infos[0].host_name.is_empty());
        assert!(!infos[0].region_name.is_empty());
    }

    /// The list, single-VM and bulk-status endpoints all build their payload
    /// through [`AdminVmBatch`], which bulk-loads each table once.
    #[tokio::test]
    async fn admin_vm_batch_builds_payloads_in_order() {
        use lnvps_api_common::MockDb;
        use lnvps_db::LNVpsDbBase;

        let db = MockDb::default();
        let user_id = db.upsert_user(&[1u8; 32]).await.unwrap();
        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = None;
        let vm1 = db.insert_vm(&vm).await.unwrap();
        let vm2 = db.insert_vm(&vm).await.unwrap();

        let db: std::sync::Arc<dyn lnvps_db::LNVpsDb> = std::sync::Arc::new(db);
        let state_cache = VmStateCache::new();

        // Single load (GET /vms/{id})
        let one = db.get_vm(vm1).await.unwrap();
        let infos = load_admin_vm_infos(&db, &state_cache, std::slice::from_ref(&one))
            .await
            .unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].id, one.id);
        assert_eq!(infos[0].user_id, one.user_id);
        assert_eq!(infos[0].host_id, one.host_id);
        assert!(!infos[0].host_name.is_empty());
        assert_eq!(infos[0].traffic.bytes_out, 0);

        // Batch load (list / bulk status) preserves request order
        let vms = vec![db.get_vm(vm2).await.unwrap(), db.get_vm(vm1).await.unwrap()];
        let infos = load_admin_vm_infos(&db, &state_cache, &vms).await.unwrap();
        assert_eq!(
            infos.iter().map(|i| i.id).collect::<Vec<_>>(),
            vec![vm2, vm1]
        );

        // Empty batch is a no-op and issues no lookups
        let batch = AdminVmBatch::load(&db, &[]).await.unwrap();
        assert!(batch.hosts.is_empty());
        assert!(
            load_admin_vm_infos(&db, &state_cache, &[])
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// Every per-VM table the payload renders — ssh keys, ip assignments,
    /// traffic, subscription and its line items — comes out of the batch.
    #[tokio::test]
    async fn admin_vm_batch_renders_every_per_vm_table() {
        use lnvps_api_common::MockDb;
        use lnvps_db::{LNVpsDbBase, LineItemType};

        let db = MockDb::default();
        let user_id = db.upsert_user(&[2u8; 32]).await.unwrap();
        let ssh_key_id = db
            .insert_user_ssh_key(&lnvps_db::UserSshKey {
                id: 0,
                name: "laptop".to_string(),
                user_id,
                created: Utc::now(),
                key_data: "ssh-ed25519 AAAA".to_string().into(),
            })
            .await
            .unwrap();

        let sub_id = db
            .insert_subscription(&lnvps_db::Subscription {
                id: 0,
                user_id,
                company_id: 1,
                name: "vps sub".to_string(),
                description: None,
                created: Utc::now(),
                expires: Some(Utc::now() + Days::new(30)),
                is_active: true,
                is_setup: true,
                currency: "EUR".to_string(),
                interval_amount: 1,
                interval_type: lnvps_db::IntervalType::Month,
                setup_fee: 0,
                auto_renewal_enabled: true,
                external_id: None,
            })
            .await
            .unwrap();
        let line_item_id = db
            .insert_subscription_line_item(&lnvps_db::SubscriptionLineItem {
                id: 0,
                subscription_id: sub_id,
                subscription_type: LineItemType::Vps,
                name: "vps".to_string(),
                description: None,
                amount: 999,
                setup_amount: 0,
                configuration: None,
                deactivated_at: None,
                parent_line_item_id: None,
            })
            .await
            .unwrap();

        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = Some(ssh_key_id);
        vm.subscription_line_item_id = line_item_id;
        let vm_id = db.insert_vm(&vm).await.unwrap();

        db.insert_vm_ip_assignment(&lnvps_db::VmIpAssignment {
            id: 0,
            vm_id,
            ip_range_id: 1,
            ip: "185.18.221.10".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
        db.add_vm_traffic(vm_id, Utc::now().date_naive(), 1_000, 2_000)
            .await
            .unwrap();

        let db: std::sync::Arc<dyn lnvps_db::LNVpsDb> = std::sync::Arc::new(db);
        let vms = vec![db.get_vm(vm_id).await.unwrap()];
        let info = load_admin_vm_infos(&db, &VmStateCache::new(), &vms)
            .await
            .unwrap()
            .remove(0);

        assert_eq!(info.ssh_key_id, ssh_key_id);
        assert_eq!(info.ssh_key_name, "laptop");
        assert_eq!(info.ip_addresses.len(), 1);
        assert_eq!(info.ip_addresses[0].ip, "185.18.221.10");
        assert_eq!(info.traffic.bytes_in, 1_000);
        assert_eq!(info.traffic.bytes_out, 2_000);
        assert!(info.auto_renewal_enabled);
        assert!(info.expires.is_some());
        let sub = info.subscription.expect("subscription rendered");
        assert_eq!(sub.id, sub_id);
        assert_eq!(sub.line_items.len(), 1);
        assert_eq!(
            sub.line_items[0].resource,
            Some(lnvps_api_common::ApiSubscriptionLineItemResource::Vps { vm_id })
        );
        assert_eq!(sub.payment_count, 0);
        assert_eq!(sub.user_pubkey, hex::encode([2u8; 32]));
    }

    async fn migrate_fixture() -> (
        RouterState,
        std::sync::Arc<lnvps_api_common::ChannelWorkCommander>,
        u64,
    ) {
        use lnvps_api_common::{ChannelWorkCommander, MockDb, MockExchangeRate, VatClient};
        use lnvps_db::{LNVpsDbBase, VmHost, VmHostDisk, VmHostKind};
        use std::sync::Arc;

        crate::verbose_errors_for_tests();
        let db = MockDb::default();
        db.hosts.lock().await.insert(
            2,
            VmHost {
                id: 2,
                kind: VmHostKind::Dummy,
                region_id: 1,
                name: "mock-host-2".to_string(),
                cpu: 64,
                cpu_arch: lnvps_db::CpuArch::X86_64,
                memory: 512 * lnvps_api_common::GB,
                enabled: true,
                load_cpu: 1.0,
                load_memory: 1.0,
                load_disk: 1.0,
                ..Default::default()
            },
        );
        db.host_disks.lock().await.insert(
            2,
            VmHostDisk {
                id: 2,
                host_id: 2,
                name: "mock-disk-2".to_string(),
                size: 10_000 * lnvps_api_common::GB,
                enabled: true,
                ..Default::default()
            },
        );
        let user_id = db.upsert_user(&[4u8; 32]).await.unwrap();
        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = None;
        let vm_id = db.insert_vm(&vm).await.unwrap();
        let commander = Arc::new(ChannelWorkCommander::new());
        let db: Arc<dyn lnvps_db::LNVpsDb> = Arc::new(db);
        (
            RouterState {
                node_control: None,
                db,
                work_commander: commander.clone(),
                feedback: None,
                vm_state_cache: VmStateCache::new(),
                exchange: Arc::new(MockExchangeRate::default()),
                vat: VatClient::new(),
                chain: None,
            },
            commander,
            vm_id,
        )
    }

    fn vm_admin() -> AdminAuth {
        AdminAuth {
            user_id: 1,
            pubkey: vec![1u8; 32],
            permissions: [crate::admin::model::Permission {
                resource: AdminResource::VirtualMachines,
                action: AdminAction::Update,
            }]
            .into_iter()
            .collect(),
            nip98_auth: None,
            step_up: false,
        }
    }

    async fn queued(commander: &lnvps_api_common::ChannelWorkCommander) -> Vec<WorkJob> {
        use lnvps_api_common::WorkCommander;
        match tokio::time::timeout(std::time::Duration::from_millis(50), commander.recv()).await {
            Ok(Ok(jobs)) => jobs.into_iter().map(|j| j.job).collect(),
            _ => vec![],
        }
    }

    #[tokio::test]
    async fn migrate_dry_run_returns_the_plan_and_queues_nothing() {
        let (this, commander, vm_id) = migrate_fixture().await;
        let req: AdminMigrateVmRequest =
            serde_json::from_str(r#"{"target_host_id":2,"dry_run":true}"#).unwrap();
        let out = admin_migrate_vm(vm_admin(), State(this.clone()), Path(vm_id), Json(req))
            .await
            .unwrap();
        let body = serde_json::to_value(&out.0.data).unwrap();
        assert_eq!(body["dry_run"], true);
        assert_eq!(body["plan"]["method"], "hypervisor");
        assert_eq!(body["plan"]["target_disk_id"], 2);
        assert!(body["plan"]["refusals"].as_array().unwrap().is_empty());
        assert!(body.get("job_id").is_none());
        assert!(queued(&commander).await.is_empty());
        assert_eq!(this.db.get_vm(vm_id).await.unwrap().host_id, 1);
    }

    #[test]
    fn migrate_request_rejects_unknown_fields() {
        let err = serde_json::from_str::<AdminMigrateVmRequest>(
            r#"{"target_host_id":2,"dry_runn":true}"#,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[tokio::test]
    async fn migrate_old_request_shape_still_queues_a_job() {
        let (this, commander, vm_id) = migrate_fixture().await;
        let req: AdminMigrateVmRequest =
            serde_json::from_str(r#"{"target_host_id":2,"live":true,"reason":"drain"}"#).unwrap();
        let out = admin_migrate_vm(vm_admin(), State(this), Path(vm_id), Json(req))
            .await
            .unwrap();
        let body = serde_json::to_value(&out.0.data).unwrap();
        assert!(body["job_id"].is_string());
        let jobs = queued(&commander).await;
        let [
            WorkJob::MigrateVm {
                target_host_id: 2,
                live: true,
                options,
                ..
            },
        ] = jobs.as_slice()
        else {
            panic!("{jobs:?}");
        };
        assert_eq!(*options, MigrationOptions::default());
    }

    #[tokio::test]
    async fn migrate_refusals_are_returned_before_queueing() {
        let (this, commander, vm_id) = migrate_fixture().await;
        let req: AdminMigrateVmRequest = serde_json::from_str(
            r#"{"target_host_id":2,"ip_policy":"reassign","keep_source":false,"target_disk_id":99}"#,
        )
        .unwrap();
        let err = admin_migrate_vm(vm_admin(), State(this), Path(vm_id), Json(req))
            .await
            .err()
            .unwrap();
        assert!(err.error.contains("disk 99"), "{}", err.error);
        assert!(queued(&commander).await.is_empty());
    }
    #[tokio::test]
    async fn admin_bulk_vm_status_endpoint() {
        use crate::admin::model::Permission;
        use lnvps_api_common::{
            ChannelWorkCommander, MockDb, MockExchangeRate, VatClient, VmStateCache,
        };
        use lnvps_db::LNVpsDbBase;
        use std::sync::Arc;

        crate::verbose_errors_for_tests();
        let db = MockDb::default();
        let user_id = db.upsert_user(&[3u8; 32]).await.unwrap();
        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = None;
        let vm1 = db.insert_vm(&vm).await.unwrap();
        let vm2 = db.insert_vm(&vm).await.unwrap();

        let db: Arc<dyn lnvps_db::LNVpsDb> = Arc::new(db);
        let this = RouterState {
            node_control: None,
            db: db.clone(),
            work_commander: Arc::new(ChannelWorkCommander::new()),
            feedback: None,
            vm_state_cache: VmStateCache::new(),
            exchange: Arc::new(MockExchangeRate::default()),
            vat: VatClient::new(),
            chain: None,
        };
        let auth = |permissions: Vec<Permission>| AdminAuth {
            user_id: 1,
            pubkey: vec![1u8; 32],
            permissions: permissions.into_iter().collect(),
            nip98_auth: None,
            step_up: false,
        };
        let viewer = || {
            auth(vec![Permission {
                resource: AdminResource::VirtualMachines,
                action: AdminAction::View,
            }])
        };

        // Unknown ids are skipped, duplicates collapsed, order preserved
        let out = admin_bulk_vm_status(
            viewer(),
            State(this.clone()),
            Json(AdminBulkVmStatusRequest {
                ids: vec![vm2, vm1, vm2, 9999],
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            out.0.data.iter().map(|v| v.id).collect::<Vec<_>>(),
            vec![vm2, vm1]
        );

        // Empty request short-circuits
        let out = admin_bulk_vm_status(
            viewer(),
            State(this.clone()),
            Json(AdminBulkVmStatusRequest { ids: vec![] }),
        )
        .await
        .unwrap();
        assert!(out.0.data.is_empty());

        // Over the cap is refused rather than silently truncated
        let err = admin_bulk_vm_status(
            viewer(),
            State(this.clone()),
            Json(AdminBulkVmStatusRequest {
                ids: (1..=(BULK_VM_STATUS_MAX_IDS as u64 + 1)).collect(),
            }),
        )
        .await
        .err()
        .expect("over cap");
        assert!(err.error.contains("Too many ids"), "{}", err.error);

        // Requires virtual_machines::view
        assert!(
            admin_bulk_vm_status(
                auth(vec![]),
                State(this),
                Json(AdminBulkVmStatusRequest { ids: vec![vm1] }),
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn admin_bulk_vm_status_request_parses_ids() {
        let req: AdminBulkVmStatusRequest =
            serde_json::from_str(r#"{"ids": [1, 2, 2, 3]}"#).unwrap();
        assert_eq!(req.ids, vec![1, 2, 2, 3]);

        // De-duplication keeps request order
        let mut seen = std::collections::HashSet::new();
        let ids: Vec<u64> = req.ids.into_iter().filter(|id| seen.insert(*id)).collect();
        assert_eq!(ids, vec![1, 2, 3]);

        assert!(serde_json::from_str::<AdminBulkVmStatusRequest>(r#"{}"#).is_err());
    }

    #[test]
    fn admin_patch_vm_request_admin_notes_nullable() {
        // Set notes
        let req: AdminPatchVmRequest =
            serde_json::from_str(r#"{"admin_notes": "abusive user"}"#).unwrap();
        assert_eq!(req.admin_notes, Some(Some("abusive user".to_string())));

        // Clear notes (explicit null)
        let req: AdminPatchVmRequest = serde_json::from_str(r#"{"admin_notes": null}"#).unwrap();
        assert_eq!(req.admin_notes, Some(None));

        // Omitted => leave unchanged
        let req: AdminPatchVmRequest = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(req.admin_notes, None);

        // Coexists with disabled
        let req: AdminPatchVmRequest =
            serde_json::from_str(r#"{"disabled": true, "admin_notes": "x"}"#).unwrap();
        assert_eq!(req.disabled, Some(true));
        assert_eq!(req.admin_notes, Some(Some("x".to_string())));

        // MAC override is optional and independent of the other fields
        let req: AdminPatchVmRequest =
            serde_json::from_str(r#"{"mac_address": "BC:24:11:00:00:01"}"#).unwrap();
        assert_eq!(req.mac_address, Some(Some("BC:24:11:00:00:01".to_string())));
        assert_eq!(req.disabled, None);

        // Explicit null unsets the MAC; omitted leaves it unchanged
        let req: AdminPatchVmRequest = serde_json::from_str(r#"{"mac_address": null}"#).unwrap();
        assert_eq!(req.mac_address, Some(None));
        let req: AdminPatchVmRequest = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(req.mac_address, None);
    }

    #[test]
    fn normalize_mac_address_accepts_and_rejects() {
        // Canonical form, separators and case are all normalised
        for input in [
            "bc:24:11:00:00:01",
            "BC:24:11:00:00:01",
            "bc-24-11-00-00-01",
            "bc24.1100.0001",
            "BC2411000001",
        ] {
            assert_eq!(
                normalize_mac_address(input).unwrap(),
                "bc:24:11:00:00:01",
                "{input}"
            );
        }
        assert_eq!(
            normalize_mac_address("  bc:24:11:00:00:01  ").unwrap(),
            "bc:24:11:00:00:01"
        );

        // Wrong length / non-hex
        for bad in [
            "",
            "bc:24:11:00:00",
            "bc:24:11:00:00:01:02",
            "zz:24:11:00:00:01",
        ] {
            let err = normalize_mac_address(bad).expect_err(bad);
            assert!(err.error.contains("Invalid MAC address"), "{}", err.error);
        }

        // Multicast (low bit of first octet) and the provisioning sentinel
        for bad in ["01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff"] {
            let err = normalize_mac_address(bad).expect_err(bad);
            assert!(err.error.contains("multicast"), "{}", err.error);
        }

        // All-zero address
        let err = normalize_mac_address("00:00:00:00:00:00").expect_err("all zero");
        assert!(err.error.contains("all-zero"), "{}", err.error);
    }

    /// A manual MAC change is persisted, re-points every IPv4 static-ARP entry
    /// (`UpdateVmIp`) and reconfigures the NIC on the host (`ConfigureVm`).
    #[tokio::test]
    async fn admin_patch_vm_updates_mac_address() {
        use crate::admin::model::Permission;
        use lnvps_api_common::{
            ChannelWorkCommander, MockDb, MockExchangeRate, VatClient, VmStateCache, WorkCommander,
        };
        use lnvps_db::LNVpsDbBase;
        use std::sync::Arc;

        crate::verbose_errors_for_tests();
        let db = MockDb::default();
        let user_id = db.upsert_user(&[9u8; 32]).await.unwrap();
        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = None;
        let vm_id = db.insert_vm(&vm).await.unwrap();

        // One IPv4 (re-pointed) and one IPv6 (SLAAC, no static ARP)
        db.insert_vm_ip_assignment(&lnvps_db::VmIpAssignment {
            id: 0,
            vm_id,
            ip_range_id: 1,
            ip: "185.18.221.10".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
        db.insert_vm_ip_assignment(&lnvps_db::VmIpAssignment {
            id: 0,
            vm_id,
            ip_range_id: 1,
            ip: "2001:db8::1".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();

        // A second VM already holding the MAC we later try to steal
        let mut other = MockDb::mock_vm();
        other.user_id = user_id;
        other.ssh_key_id = None;
        other.mac_address = "bc:24:11:00:00:02".to_string();
        let other_id = db.insert_vm(&other).await.unwrap();
        let mut other = db.get_vm(other_id).await.unwrap();
        other.mac_address = "bc:24:11:00:00:02".to_string();
        db.update_vm(&other).await.unwrap();

        let jobs = Arc::new(ChannelWorkCommander::new());
        let db: Arc<dyn lnvps_db::LNVpsDb> = Arc::new(db);
        let this = RouterState {
            node_control: None,
            db: db.clone(),
            work_commander: jobs.clone(),
            feedback: None,
            vm_state_cache: VmStateCache::new(),
            exchange: Arc::new(MockExchangeRate::default()),
            vat: VatClient::new(),
            chain: None,
        };
        let admin = || AdminAuth {
            user_id: 1,
            pubkey: vec![1u8; 32],
            permissions: [Permission {
                resource: AdminResource::VirtualMachines,
                action: AdminAction::Update,
            }]
            .into_iter()
            .collect(),
            nip98_auth: None,
            step_up: false,
        };

        // Happy path: normalised and saved
        let _ = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                mac_address: Some(Some("BC-24-11-00-00-01".to_string())),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            db.get_vm(vm_id).await.unwrap().mac_address,
            "bc:24:11:00:00:01"
        );

        // The IPv4 assignment is re-pointed, the IPv6 one is left alone, and
        // the host NIC is reconfigured.
        let mut queued = Vec::new();
        while let Ok(Ok(msgs)) =
            tokio::time::timeout(std::time::Duration::from_millis(50), jobs.recv()).await
        {
            queued.extend(msgs.into_iter().map(|m| m.job));
        }
        assert_eq!(
            queued
                .iter()
                .filter(|j| matches!(j, WorkJob::UpdateVmIp { .. }))
                .count(),
            1,
            "only the IPv4 assignment should be re-pointed: {queued:?}"
        );
        assert!(
            queued
                .iter()
                .any(|j| matches!(j, WorkJob::ConfigureVm { vm_id: v, .. } if *v == vm_id)),
            "{queued:?}"
        );

        // Same MAC again is a no-op (no job queued)
        let out = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                mac_address: Some(Some("bc:24:11:00:00:01".to_string())),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(out.0.data.job_id.is_empty());

        // Invalid MAC is rejected before anything is written
        let err = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                mac_address: Some(Some("nope".to_string())),
                ..Default::default()
            }),
        )
        .await
        .err()
        .expect("invalid mac");
        assert!(err.error.contains("Invalid MAC address"), "{}", err.error);

        // Another VM's MAC is refused
        let err = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                mac_address: Some(Some("bc:24:11:00:00:02".to_string())),
                ..Default::default()
            }),
        )
        .await
        .err()
        .expect("duplicate mac");
        assert!(err.error.contains("already in use"), "{}", err.error);
        assert_eq!(
            db.get_vm(vm_id).await.unwrap().mac_address,
            "bc:24:11:00:00:01"
        );

        // Requires virtual_machines::update
        assert!(
            admin_patch_vm(
                AdminAuth {
                    user_id: 1,
                    pubkey: vec![1u8; 32],
                    permissions: Default::default(),
                    nip98_auth: None,
                    step_up: false,
                },
                State(this.clone()),
                Path(vm_id),
                Json(AdminPatchVmRequest::default()),
            )
            .await
            .is_err()
        );

        // Unsetting a live VM's MAC would strand it
        let err = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                mac_address: Some(None),
                ..Default::default()
            }),
        )
        .await
        .err()
        .expect("unset on live vm");
        assert!(err.error.contains("live VM"), "{}", err.error);

        // A deleted VM stays editable (its MAC has to be releasable), but
        // nothing may be pushed to a host that no longer runs it.
        db.delete_vm(vm_id).await.unwrap();
        let out = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                mac_address: Some(Some("bc:24:11:00:00:03".to_string())),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(out.0.data.job_id.is_empty());
        assert_eq!(
            db.get_vm(vm_id).await.unwrap().mac_address,
            "bc:24:11:00:00:03"
        );

        // ...including unsetting it entirely
        let out = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                mac_address: Some(None),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(out.0.data.job_id.is_empty());
        assert_eq!(
            db.get_vm(vm_id).await.unwrap().mac_address,
            UNSET_MAC_ADDRESS
        );

        // A deleted VM's disabled state is still refused (it needs a host)
        let err = admin_patch_vm(
            admin(),
            State(this.clone()),
            Path(vm_id),
            Json(AdminPatchVmRequest {
                disabled: Some(true),
                ..Default::default()
            }),
        )
        .await
        .err()
        .expect("deleted vm");
        assert!(err.error.contains("deleted VM"), "{}", err.error);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), jobs.recv())
                .await
                .is_err(),
            "no job may be queued for a deleted VM"
        );
    }

    /// A deleted VM does not hold its MAC against a live one, so the address
    /// can be reused without unsetting it first.
    #[tokio::test]
    async fn deleted_vm_does_not_hold_its_mac() {
        use lnvps_api_common::MockDb;
        use lnvps_db::LNVpsDbBase;

        let db = MockDb::default();
        let user_id = db.upsert_user(&[10u8; 32]).await.unwrap();
        let mut vm = MockDb::mock_vm();
        vm.user_id = user_id;
        vm.ssh_key_id = None;
        let vm_id = db.insert_vm(&vm).await.unwrap();
        let mut vm = db.get_vm(vm_id).await.unwrap();
        vm.mac_address = "bc:24:11:00:00:0a".to_string();
        db.update_vm(&vm).await.unwrap();

        assert_eq!(
            db.list_vms_by_mac("bc:24:11:00:00:0a").await.unwrap().len(),
            1
        );
        db.delete_vm(vm_id).await.unwrap();
        assert!(
            db.list_vms_by_mac("bc:24:11:00:00:0a")
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// The spec is flattened, so the body stays the same shape the customer
    /// custom-order endpoint accepts.
    #[test]
    fn admin_create_custom_vm_request_spec_is_flat() {
        let req: AdminCreateCustomVmRequest = serde_json::from_str(
            r#"{"user_id": 1, "pricing_id": 2, "cpu": 4, "memory": 8589934592,
                "disk": 107374182400, "disk_type": "ssd", "disk_interface": "pcie",
                "cpu_arch": "x86_64", "image_id": 3, "ssh_key_id": 4}"#,
        )
        .unwrap();
        assert_eq!(req.user_id, 1);
        assert_eq!(req.spec.pricing_id, 2);
        assert_eq!(req.spec.cpu, 4);
        assert_eq!(req.spec.disk_type, "ssd");
        assert_eq!(req.spec.cpu_arch.as_deref(), Some("x86_64"));
        assert!(req.spec.cpu_feature.is_empty());
        assert_eq!(req.image_id, 3);
        assert_eq!(req.ssh_key_id, 4);
        assert!(req.ref_code.is_none());

        let t = req.spec.to_template().unwrap();
        assert_eq!(t.pricing_id, 2);
        assert_eq!(t.disk_type, lnvps_db::DiskType::SSD);
    }

    #[tokio::test]
    async fn admin_create_vm_pins_any_live_host_in_the_templates_region() {
        use crate::admin::model::Permission;
        use lnvps_api_common::{
            ChannelWorkCommander, MockDb, MockExchangeRate, VatClient, VmStateCache, WorkCommander,
        };
        use lnvps_db::LNVpsDbBase;
        use std::sync::Arc;

        let mock = MockDb::default();
        let user_id = mock.upsert_user(&[9u8; 32]).await.unwrap();
        let key_id = mock
            .insert_user_ssh_key(&lnvps_db::UserSshKey {
                user_id,
                name: "k".to_string(),
                key_data: "ssh-ed25519 AAAA".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let mut elsewhere = mock.hosts.lock().await.get(&1).unwrap().clone();
        elsewhere.id = 2;
        elsewhere.region_id = 2;
        mock.hosts.lock().await.insert(2, elsewhere);
        let mut gone = mock.hosts.lock().await.get(&1).unwrap().clone();
        gone.id = 3;
        gone.deleted = true;
        mock.hosts.lock().await.insert(3, gone);
        let mut off = mock.hosts.lock().await.get(&1).unwrap().clone();
        off.id = 4;
        off.enabled = false;
        mock.hosts.lock().await.insert(4, off);

        let jobs = Arc::new(ChannelWorkCommander::new());
        let db: Arc<dyn lnvps_db::LNVpsDb> = Arc::new(mock);
        let this = RouterState {
            node_control: None,
            db,
            work_commander: jobs.clone(),
            feedback: None,
            vm_state_cache: VmStateCache::new(),
            exchange: Arc::new(MockExchangeRate::default()),
            vat: VatClient::new(),
            chain: None,
        };
        let admin = || AdminAuth {
            user_id: 1,
            pubkey: vec![1u8; 32],
            permissions: [Permission {
                resource: AdminResource::VirtualMachines,
                action: AdminAction::Create,
            }]
            .into_iter()
            .collect(),
            nip98_auth: None,
            step_up: false,
        };
        let request = |host_id| AdminCreateVmRequest {
            user_id,
            template_id: 1,
            image_id: 1,
            ssh_key_id: key_id,
            ref_code: None,
            reason: None,
            host_id,
        };

        for host_id in [2, 3] {
            assert!(
                admin_create_vm(admin(), State(this.clone()), Json(request(Some(host_id))))
                    .await
                    .is_err(),
                "host {host_id} was accepted"
            );
        }

        admin_create_vm(admin(), State(this.clone()), Json(request(Some(4))))
            .await
            .unwrap();
        let queued = tokio::time::timeout(std::time::Duration::from_millis(200), jobs.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            queued.iter().any(|m| matches!(
                m.job,
                WorkJob::CreateVm {
                    host_id: Some(4),
                    ..
                }
            )),
            "the pinned disabled host was not passed to the job"
        );
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::admin::test_support::{Fixture, admin, fixture};

    #[tokio::test]
    async fn an_order_short_of_credit_is_not_completed_by_hand() {
        let f = fixture().await;
        let vm = f.state.db.get_vm(f.vm_id).await.unwrap();
        let (subscription_id, lines) = f
            .state
            .db
            .insert_subscription_with_line_items(
                &lnvps_db::Subscription {
                    id: 0,
                    user_id: f.owner_id,
                    company_id: 1,
                    name: "s".to_string(),
                    description: None,
                    created: chrono::Utc::now(),
                    expires: None,
                    is_active: true,
                    is_setup: true,
                    currency: "EUR".to_string(),
                    interval_amount: 1,
                    interval_type: lnvps_db::IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![lnvps_db::SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: lnvps_db::LineItemType::Vps,
                    name: "vm".to_string(),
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
        f.mock
            .vms
            .lock()
            .await
            .get_mut(&vm.id)
            .unwrap()
            .subscription_line_item_id = lines[0];
        for by_subscription in [true, false] {
            let id = vec![u8::from(by_subscription) + 1; 32];
            f.state
                .db
                .insert_subscription_payment(&lnvps_db::SubscriptionPayment {
                    id: id.clone(),
                    subscription_id,
                    user_id: f.owner_id,
                    created: chrono::Utc::now(),
                    expires: chrono::Utc::now(),
                    amount: 1_000,
                    currency: "EUR".to_string(),
                    payment_method: lnvps_db::PaymentMethod::Revolut,
                    payment_type: lnvps_db::SubscriptionPaymentType::Upgrade,
                    external_data: "".into(),
                    external_id: None,
                    is_paid: false,
                    rate: 1.0,
                    time_value: Some(0),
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
                    renewal_source: None,
                    status: Default::default(),
                })
                .await
                .unwrap();
            f.mock
                .account_credit_debits
                .lock()
                .await
                .push(lnvps_db::AccountCreditDebit {
                    id: id[0].into(),
                    user_id: f.owner_id,
                    subscription_payment_id: Some(id.clone()),
                    amount: 900,
                    currency: "EUR".to_string(),
                    payment_amount: 900,
                    ..Default::default()
                });
            let auth = admin(
                7,
                &[
                    (AdminResource::Payments, AdminAction::Update),
                    (AdminResource::SubscriptionPayments, AdminAction::Update),
                ],
            );
            let refused = if by_subscription {
                crate::admin::subscriptions::admin_complete_subscription_payment(
                    auth,
                    State(f.state.clone()),
                    Path(hex::encode(&id)),
                )
                .await
                .is_err()
            } else {
                admin_complete_vm_payment(
                    auth,
                    State(f.state.clone()),
                    Path((f.vm_id, hex::encode(&id))),
                )
                .await
                .is_err()
            };
            assert!(refused);
            assert_eq!(f.queued_jobs().await, 0);
        }
        let credit = f.state.db.get_account_credit(f.owner_id, "EUR").await;
        assert_eq!(credit.unwrap().balance, 200);
    }
    use lnvps_api_common::{ClientInfo, MOCK_SUPER_ADMIN_USER};
    use lnvps_db::{
        IntervalType, LNVpsDbBase, LineItemType, PaymentMethod, Subscription, SubscriptionLineItem,
        SubscriptionPayment,
    };
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn invoice(msat: u64) -> String {
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
        let secret = [7u8; 32];
        InvoiceBuilder::new(Currency::Regtest)
            .description("refund".to_string())
            .payment_hash(
                <bitcoin::hashes::sha256::Hash as bitcoin::hashes::Hash>::from_slice(&secret)
                    .unwrap(),
            )
            .payment_secret(PaymentSecret(secret))
            .duration_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH).unwrap())
            .expiry_time(Duration::from_secs(3600))
            .min_final_cltv_expiry_delta(144)
            .amount_milli_satoshis(msat)
            .build_signed(|s| {
                let sk = bitcoin::secp256k1::SecretKey::from_slice(&[0xcd; 32]).unwrap();
                bitcoin::secp256k1::Secp256k1::signing_only().sign_ecdsa_recoverable(s, &sk)
            })
            .unwrap()
            .to_string()
    }

    async fn paid_payment(f: &Fixture) -> Vec<u8> {
        let vm = f.mock.get_vm(f.vm_id).await.unwrap();
        let (sub_id, _) = f
            .mock
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id: f.owner_id,
                    company_id: 1,
                    name: "vm".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: Some(Utc::now()),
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
                    amount: 100,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();
        let line = f
            .mock
            .subscription_line_items
            .lock()
            .await
            .values()
            .find(|l| l.subscription_id == sub_id)
            .unwrap()
            .id;
        f.mock
            .vms
            .lock()
            .await
            .get_mut(&vm.id)
            .unwrap()
            .subscription_line_item_id = line;
        let id = vec![9u8; 32];
        f.mock
            .insert_subscription_payment(&SubscriptionPayment {
                id: id.clone(),
                subscription_id: sub_id,
                user_id: f.owner_id,
                created: Utc::now(),
                expires: Utc::now(),
                amount: 12_500_000,
                currency: "BTC".to_string(),
                payment_method: PaymentMethod::Lightning,
                payment_type: SubscriptionPaymentType::Renewal,
                external_data: "".into(),
                external_id: None,
                is_paid: true,
                rate: 80_000.0,
                time_value: Some(2_592_000),
                metadata: None,
                tax: 0,
                processing_fee: 0,
                paid_at: Some(Utc::now()),
                tax_rate: None,
                tax_country_code: None,
                tax_treatment: None,
                tax_evidence: None,
                tax_breakdown: None,
                refunded_payment_id: None,
                status: Default::default(),
                renewal_source: None,
            })
            .await
            .unwrap();
        id
    }

    fn delete_request(purge: bool) -> Json<AdminDeleteVmRequest> {
        Json(AdminDeleteVmRequest {
            reason: Some("abuse".into()),
            purge: Some(purge),
        })
    }

    fn deleter() -> AdminAuth {
        admin(
            MOCK_SUPER_ADMIN_USER,
            &[(AdminResource::VirtualMachines, AdminAction::Delete)],
        )
    }

    #[tokio::test]
    async fn a_vm_delete_is_audited_and_queued() {
        let f = fixture().await;
        admin_delete_vm(
            deleter(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path(f.vm_id),
            delete_request(false),
        )
        .await
        .unwrap();
        assert_eq!(f.audit_actions().await, vec!["admin.vm.delete"]);
        assert_eq!(f.queued_jobs().await, 1);
    }

    #[tokio::test]
    async fn a_vm_purge_is_audited_as_a_purge() {
        let f = fixture().await;
        admin_delete_vm(
            deleter(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path(f.vm_id),
            delete_request(true),
        )
        .await
        .unwrap();
        assert_eq!(f.audit_actions().await, vec!["admin.vm.purge"]);
        assert_eq!(f.queued_jobs().await, 1);
    }

    #[tokio::test]
    async fn a_failed_audit_write_blocks_a_purge() {
        let f = fixture().await;
        f.break_audit_log();
        let res = admin_delete_vm(
            deleter(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path(f.vm_id),
            delete_request(true),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(f.queued_jobs().await, 0);
    }

    fn transfer_request(to: u64) -> Json<AdminTransferVmRequest> {
        Json(AdminTransferVmRequest {
            user_id: to,
            reason: None,
        })
    }

    fn mover() -> AdminAuth {
        admin(9, &[(AdminResource::VirtualMachines, AdminAction::Update)])
    }

    #[tokio::test]
    async fn a_vm_transfer_is_audited() {
        let f = fixture().await;
        let to = f.mock.upsert_user(&[4u8; 32]).await.unwrap();
        admin_transfer_vm(
            mover(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path(f.vm_id),
            transfer_request(to),
        )
        .await
        .unwrap();
        assert_eq!(
            f.audit_actions().await,
            vec!["admin.vm.transfer", "vm.history.transferred"]
        );
        assert_eq!(f.mock.get_vm(f.vm_id).await.unwrap().user_id, to);
    }

    #[tokio::test]
    async fn a_failed_audit_write_blocks_a_transfer() {
        let f = fixture().await;
        let to = f.mock.upsert_user(&[4u8; 32]).await.unwrap();
        f.break_audit_log();
        let res = admin_transfer_vm(
            mover(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path(f.vm_id),
            transfer_request(to),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(f.mock.get_vm(f.vm_id).await.unwrap().user_id, f.owner_id);
    }

    fn refunder() -> AdminAuth {
        admin(
            9,
            &[
                (AdminResource::VirtualMachines, AdminAction::Update),
                (AdminResource::Payments, AdminAction::Update),
            ],
        )
    }

    fn lightning_refund() -> Json<AdminProcessRefundRequest> {
        Json(AdminProcessRefundRequest {
            payment_method: Some("lightning".into()),
            refund_from_date: None,
            reason: Some("customer".into()),
            lightning_invoice: Some(invoice(1_000_000)),
            destination: None,
        })
    }

    #[tokio::test]
    async fn a_lightning_refund_is_audited_and_queued() {
        let f = fixture().await;
        admin_process_vm_refund(
            refunder(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path(f.vm_id),
            lightning_refund(),
        )
        .await
        .unwrap();
        assert_eq!(f.audit_actions().await, vec!["admin.refund"]);
        assert_eq!(f.queued_jobs().await, 1);
    }

    #[tokio::test]
    async fn a_failed_audit_write_blocks_a_lightning_refund() {
        let f = fixture().await;
        f.break_audit_log();
        let res = admin_process_vm_refund(
            refunder(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path(f.vm_id),
            lightning_refund(),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(f.queued_jobs().await, 0);
    }

    fn record_request() -> Json<AdminRecordRefundRequest> {
        Json(AdminRecordRefundRequest {
            amount: Some(1_000_000),
            reason: Some("manual".into()),
            external_ref: Some("ref-1".into()),
            refunded_at: None,
        })
    }

    #[tokio::test]
    async fn a_recorded_refund_is_audited() {
        let f = fixture().await;
        let payment = paid_payment(&f).await;
        admin_record_payment_refund(
            refunder(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path((f.vm_id, hex::encode(&payment))),
            record_request(),
        )
        .await
        .unwrap();
        assert_eq!(
            f.audit_actions().await,
            vec!["admin.refund", "vm.history.refunded"]
        );
        let rows = f.mock.list_refunds_for_payment(&payment).await.unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn a_failed_audit_write_blocks_a_recorded_refund() {
        let f = fixture().await;
        let payment = paid_payment(&f).await;
        f.break_audit_log();
        let res = admin_record_payment_refund(
            refunder(),
            ClientInfo::default(),
            State(f.state.clone()),
            Path((f.vm_id, hex::encode(&payment))),
            record_request(),
        )
        .await;
        assert!(res.is_err());
        let rows = f.mock.list_refunds_for_payment(&payment).await.unwrap();
        assert!(rows.is_empty());
    }
}
