use anyhow::{Error, Result, anyhow};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use sqlx::migrate::MigrateError;
use thiserror::Error;

#[cfg(feature = "admin")]
mod admin;
pub mod audit;
pub mod comma_separated;
pub mod encrypted_string;
pub mod encryption;
mod model;
#[cfg(feature = "mysql")]
mod mysql;
#[cfg(feature = "nostr-domain")]
pub mod nostr;
mod settlement;

#[cfg(feature = "nostr-domain")]
use crate::nostr::LNVPSNostrDb;
#[cfg(feature = "admin")]
pub use admin::*;
pub use audit::{AuditEntry, AuditFilter, NewAuditEntry};
pub use comma_separated::CommaSeparated;
pub use encrypted_string::EncryptedString;
pub use encryption::EncryptionContext;
pub use model::*;
#[cfg(feature = "mysql")]
pub use mysql::*;
pub use settlement::*;
use try_procedure::OpError;

/// Compute the email hash used for lookups: SHA-256 of lowercased, trimmed email.
pub fn email_hash(email: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(email.trim().to_lowercase().as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Derive the synthetic 32-byte identity used as the `pubkey` for an external
/// OAuth/OIDC account: `SHA-256("{provider}:{subject}")`.
///
/// This is a stable, opaque identifier — the same `(provider, subject)` always
/// maps to the same user. It is NOT a real Nostr key; users created this way are
/// stored with [`model::AccountType::OAuth`].
pub fn oauth_pubkey(provider: &str, subject: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(provider.as_bytes());
    hasher.update(b":");
    hasher.update(subject.as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Derive the synthetic 32-byte identity used as the `pubkey` for a passwordless
/// WebAuthn/passkey account: `SHA-256("webauthn:{user_handle}")`.
///
/// The `user_handle` is the stable per-account UUID minted at registration and
/// stored in the credential (returned by the authenticator during discoverable
/// login). Like [`oauth_pubkey`] the result is an opaque identity, NOT a real
/// Nostr key; such accounts are stored with [`model::AccountType::Webauthn`].
pub fn webauthn_pubkey(user_handle: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    // NUL separator (not the `:` used by `oauth_pubkey`) so the webauthn and
    // oauth identity namespaces are provably disjoint: an OAuth provider tag
    // cannot contain a NUL byte, so no `(provider, subject)` can collide here.
    hasher.update(b"webauthn\0");
    hasher.update(user_handle.as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Hash a one-time verification secret (email-verification token, WhatsApp
/// code) for storage, returning lowercase hex.
///
/// These secrets are password-reset-class: whoever holds the value can confirm
/// the action it guards, so the DB only ever stores the SHA-256 hash. The raw
/// value is sent to the user out-of-band and compared by hash on submission.
pub fn hash_verify_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[derive(Error, Debug)]
pub enum DbError {
    #[error("sqlx: {0}")]
    SqlxError(#[from] sqlx::Error),

    #[error("{0}")]
    Source(#[source] Box<dyn std::error::Error + 'static + Send + Sync>),

    #[error("{0}")]
    Other(#[source] anyhow::Error),

    #[error("Unknown database error")]
    Unknown,
}

impl DbError {
    /// Whether this error represents a "row not found" result, i.e. a query
    /// that expected exactly one row returned none. Useful for mapping to an
    /// HTTP 404 at the API layer.
    pub fn is_row_not_found(&self) -> bool {
        matches!(self, DbError::SqlxError(sqlx::Error::RowNotFound))
    }

    pub fn row_not_found() -> Self {
        DbError::SqlxError(sqlx::Error::RowNotFound)
    }
}

pub trait OptionalRow<T> {
    fn optional_row(self) -> DbResult<Option<T>>;
}

impl<T> OptionalRow<T> for DbResult<T> {
    fn optional_row(self) -> DbResult<Option<T>> {
        match self {
            Ok(row) => Ok(Some(row)),
            Err(e) if e.is_row_not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl From<DbError> for OpError<anyhow::Error> {
    fn from(e: DbError) -> OpError<Error> {
        match &e {
            DbError::SqlxError(_) => {
                // TODO: match error types
                OpError::Fatal(anyhow!(e))
            }
            _ => OpError::Fatal(anyhow!(e)),
        }
    }
}

impl From<MigrateError> for DbError {
    fn from(value: MigrateError) -> Self {
        match value {
            MigrateError::Execute(e) => DbError::SqlxError(e),
            MigrateError::ExecuteMigration(e, _) => DbError::SqlxError(e),
            MigrateError::Source(e) => DbError::Source(e),
            _ => DbError::Source(
                anyhow!("Unknown migration error: {}", value).into_boxed_dyn_error(),
            ),
        }
    }
}

impl From<anyhow::Error> for DbError {
    fn from(value: Error) -> Self {
        Self::Source(value.into_boxed_dyn_error())
    }
}

pub type DbResult<T> = Result<T, DbError>;

#[async_trait]
pub trait LNVpsDbBase: Send + Sync {
    /// Migrate database
    async fn migrate(&self) -> DbResult<()>;

    /// Insert/Fetch user by pubkey
    async fn upsert_user(&self, pubkey: &[u8; 32]) -> DbResult<u64>;

    /// Insert/Fetch an external OAuth/OIDC user by their synthetic identity
    /// (see [`oauth_pubkey`]). Created accounts are marked
    /// [`model::AccountType::OAuth`] and do not opt into NIP-17 DMs (their
    /// `pubkey` is not a real Nostr key).
    async fn upsert_oauth_user(&self, pubkey: &[u8; 32]) -> DbResult<u64>;

    /// Insert/Fetch a passwordless WebAuthn/passkey user by their synthetic
    /// identity (see [`webauthn_pubkey`]). Created accounts are marked
    /// [`model::AccountType::Webauthn`] and do not opt into NIP-17 DMs.
    async fn upsert_webauthn_user(&self, pubkey: &[u8; 32]) -> DbResult<u64>;

    /// Store a newly-registered WebAuthn credential; returns the new row id.
    async fn insert_webauthn_credential(&self, cred: &WebauthnCredential) -> DbResult<u64>;

    /// List all WebAuthn credentials belonging to a user.
    async fn list_webauthn_credentials(&self, user_id: u64) -> DbResult<Vec<WebauthnCredential>>;

    /// Look up a single WebAuthn credential by its raw credential id.
    async fn get_webauthn_credential(&self, cred_id: &[u8]) -> DbResult<WebauthnCredential>;

    /// Persist an updated passkey blob (e.g. bumped signature counter) and mark
    /// the credential as just used.
    async fn update_webauthn_credential(&self, id: u64, passkey: &str) -> DbResult<()>;

    /// Delete a WebAuthn credential owned by `user_id`. Scoped by user so a
    /// caller can never remove another account's credential.
    async fn delete_webauthn_credential(&self, id: u64, user_id: u64) -> DbResult<()>;

    async fn insert_api_token(&self, token: &ApiToken) -> DbResult<u64>;
    async fn get_api_token_by_hash(&self, token_hash: &str) -> DbResult<ApiToken>;
    async fn list_api_tokens(&self, user_id: u64) -> DbResult<Vec<ApiToken>>;
    async fn delete_api_token(&self, id: u64, user_id: u64) -> DbResult<()>;
    async fn touch_api_token(&self, id: u64, ip: Option<&str>) -> DbResult<()>;

    /// Get a user by id
    async fn get_user(&self, id: u64) -> DbResult<User>;

    /// Update user record
    async fn update_user(&self, user: &User) -> DbResult<()>;

    /// Store IP-derived geolocation evidence for a user (place-of-supply / VAT).
    ///
    /// Written independently of [`update_user`] so background geolocation does
    /// not race with user-initiated profile edits. `country_code` is ISO 3166-1
    /// alpha-3 (or `None` if the IP could not be resolved to a country).
    async fn set_user_geo(
        &self,
        user_id: u64,
        country_code: Option<&str>,
        ip: &str,
    ) -> DbResult<()>;

    /// Delete user record
    async fn delete_user(&self, id: u64) -> DbResult<()>;

    /// Get user by email verification token
    async fn get_user_by_email_verify_token(&self, token: &str) -> DbResult<User>;

    /// Get user by their pending Telegram link token
    async fn get_user_by_telegram_link_token(&self, token: &str) -> DbResult<User>;

    /// Complete Telegram linking: store the chat id, enable the contact
    /// preference, and clear the one-time link token for the given user.
    async fn link_telegram_chat(&self, user_id: u64, chat_id: i64) -> DbResult<()>;

    /// Keep who ordered a swap, and from where. Rows outlive the user.
    async fn insert_swap_order_client(&self, record: &SwapOrderClient) -> DbResult<u64>;

    /// Delete swap order client records older than `days`. Returns the number removed.
    async fn purge_swap_order_clients(&self, days: u32) -> DbResult<u64>;

    /// Clear the stored IP on users whose last-seen IP is older than `days`,
    /// keeping the country that was derived from it. Returns the number cleared.
    async fn purge_user_geo_ips(&self, days: u32) -> DbResult<u64>;

    async fn insert_abuse_case(&self, case: &AbuseCase) -> DbResult<u64>;

    async fn get_abuse_case(&self, id: u64) -> DbResult<AbuseCase>;

    async fn list_abuse_cases(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        vm_id: Option<u64>,
        open: Option<bool>,
    ) -> DbResult<(Vec<AbuseCase>, u64)>;

    /// Close a case. Its retention period runs from here. No-op once closed.
    async fn close_abuse_case(&self, id: u64) -> DbResult<()>;

    async fn insert_abuse_action(&self, action: &AbuseAction) -> DbResult<u64>;

    async fn get_abuse_action(&self, id: u64) -> DbResult<AbuseAction>;

    async fn list_abuse_actions(&self, case_id: u64) -> DbResult<Vec<AbuseAction>>;

    async fn set_abuse_action_notified(&self, id: u64) -> DbResult<()>;

    async fn insert_abuse_challenge(&self, challenge: &AbuseChallenge) -> DbResult<u64>;

    async fn get_abuse_challenge(&self, id: u64) -> DbResult<AbuseChallenge>;

    async fn list_abuse_challenges(&self, case_id: u64) -> DbResult<Vec<AbuseChallenge>>;

    async fn decide_abuse_challenge(
        &self,
        id: u64,
        outcome: AbuseChallengeOutcome,
        response: &str,
        decided_by: u64,
    ) -> DbResult<()>;

    /// Delete closed cases past retention: 12 months after closing, or 6 months
    /// after receipt for a Canadian copyright notice with no proceedings started.
    async fn purge_abuse_cases(&self) -> DbResult<u64>;

    async fn insert_sanctions_list(&self, list: &SanctionsList) -> DbResult<u64>;

    async fn get_sanctions_list(&self, id: u64) -> DbResult<SanctionsList>;

    async fn list_sanctions_lists(&self) -> DbResult<Vec<SanctionsListInfo>>;

    async fn touch_sanctions_list(&self, id: u64) -> DbResult<()>;

    async fn prune_sanctions_lists(&self, source: &str, keep: u64) -> DbResult<u64>;

    async fn insert_sanctions_match(&self, m: &SanctionsMatch) -> DbResult<Option<u64>>;

    async fn get_sanctions_match(&self, id: u64) -> DbResult<SanctionsMatch>;

    async fn list_sanctions_matches(
        &self,
        filter: &SanctionsMatchFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<SanctionsMatch>, u64)>;

    async fn resolve_sanctions_match(
        &self,
        id: u64,
        status: SanctionsMatchStatus,
        admin_id: u64,
        reason: &str,
    ) -> DbResult<bool>;

    async fn insert_payment_screening(&self, s: &PaymentScreening) -> DbResult<bool>;

    async fn get_payment_screening(&self, payment_ref: &str) -> DbResult<Option<PaymentScreening>>;

    async fn update_payment_screening(&self, s: &PaymentScreening) -> DbResult<()>;

    async fn list_payment_screenings(
        &self,
        filter: &PaymentScreeningFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<PaymentScreening>, u64)>;

    async fn release_payment_screening(&self, payment_ref: &str) -> DbResult<bool>;

    /// List all users
    async fn list_users(&self) -> DbResult<Vec<User>>;

    /// Fetch multiple users by id in a single query. Missing ids are simply absent
    /// from the result; an empty `ids` slice returns an empty vec.
    async fn list_users_by_ids(&self, ids: &[u64]) -> DbResult<Vec<User>>;

    /// List users with pagination
    async fn list_users_paginated(&self, limit: u64, offset: u64) -> DbResult<Vec<User>>;

    /// Get total count of users
    async fn count_users(&self) -> DbResult<u64>;

    /// Insert a saved payment method for a user; returns the new id
    async fn insert_user_payment_method(&self, pm: &UserPaymentMethod) -> DbResult<u64>;

    /// List a user's saved payment methods (optionally filtered to one provider)
    async fn list_user_payment_methods(
        &self,
        user_id: u64,
        provider: Option<&str>,
    ) -> DbResult<Vec<UserPaymentMethod>>;

    /// Get a single saved payment method by id
    async fn get_user_payment_method(&self, id: u64) -> DbResult<UserPaymentMethod>;

    /// Admin: list saved payment methods across all users (optionally filtered
    /// to a single user), paginated. Returns the page plus the total count.
    async fn admin_list_user_payment_methods_paginated(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
    ) -> DbResult<(Vec<UserPaymentMethod>, u64)>;

    /// Update a saved payment method (enabled/default/card metadata)
    async fn update_user_payment_method(&self, pm: &UserPaymentMethod) -> DbResult<()>;

    /// Delete a saved payment method by id
    async fn delete_user_payment_method(&self, id: u64) -> DbResult<()>;

    /// Insert a new user ssh key
    async fn insert_user_ssh_key(&self, new_key: &UserSshKey) -> DbResult<u64>;

    /// Get user ssh key by id
    async fn get_user_ssh_key(&self, id: u64) -> DbResult<UserSshKey>;

    /// Fetch multiple ssh keys by id in a single query. Missing ids are simply
    /// absent from the result; an empty `ids` slice returns an empty vec.
    async fn list_user_ssh_keys_by_ids(&self, ids: &[u64]) -> DbResult<Vec<UserSshKey>>;

    /// Delete a user ssh key by id
    async fn delete_user_ssh_key(&self, id: u64) -> DbResult<()>;

    /// List a users ssh keys
    async fn list_user_ssh_key(&self, user_id: u64) -> DbResult<Vec<UserSshKey>>;

    /// Get VM host regions
    async fn list_host_region(&self) -> DbResult<Vec<Region>>;

    /// Every region, including disabled ones.
    ///
    /// Same reasoning as [LNVpsDbBase::list_hosts_all]: `enabled` is a
    /// placement flag, and admin views must still resolve a disabled region.
    async fn list_host_region_all(&self) -> DbResult<Vec<Region>>;

    /// Get VM host region by id
    async fn get_host_region(&self, id: u64) -> DbResult<Region>;

    /// Get VM host region by name
    async fn get_host_region_by_name(&self, name: &str) -> DbResult<Region>;

    /// List VM's owned by a specific user
    async fn list_hosts(&self) -> DbResult<Vec<VmHost>>;

    /// List every host, including disabled and deleted hosts and hosts in
    /// disabled regions.
    ///
    /// `enabled` is a scheduling flag - "place no new VMs here" - not a claim
    /// that the host has stopped existing, and `deleted` only hides the host
    /// from listings. Reconciliation observes physical reality and must see
    /// every host, and bulk VM loads resolve `vm.host_id` through this list, so
    /// it must never filter: a deleted VM on a deleted host still has to render.
    /// Only placement/capacity paths should use the filtered
    /// [LNVpsDbBase::list_hosts].
    async fn list_hosts_all(&self) -> DbResult<Vec<VmHost>>;

    /// List hosts with pagination
    async fn list_hosts_paginated(&self, limit: u64, offset: u64) -> DbResult<(Vec<VmHost>, u64)>;

    /// List hosts with region information for admin interface
    async fn list_hosts_with_regions_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<(VmHost, Region)>, u64)>;

    /// List VM's owned by a specific user
    async fn get_host(&self, id: u64) -> DbResult<VmHost>;

    /// Update host resources (usually from [auto_discover])
    async fn update_host(&self, host: &VmHost) -> DbResult<()>;

    /// Create a new host
    async fn create_host(&self, host: &VmHost) -> DbResult<u64>;

    /// List enabled storage disks on the host
    async fn list_host_disks(&self, host_id: u64) -> DbResult<Vec<VmHostDisk>>;

    /// List every storage disk on the host, including disabled pools.
    ///
    /// Draining a pool starts by disabling it, which is precisely when disks
    /// move; reconciliation must still be able to name the pool a disk landed
    /// on. Placement/capacity paths keep using [LNVpsDbBase::list_host_disks].
    async fn list_host_disks_all(&self, host_id: u64) -> DbResult<Vec<VmHostDisk>>;

    /// Get a specific host disk
    async fn get_host_disk(&self, disk_id: u64) -> DbResult<VmHostDisk>;

    /// Update a host disk
    async fn update_host_disk(&self, disk: &VmHostDisk) -> DbResult<()>;

    /// Create a new host disk
    async fn create_host_disk(&self, disk: &VmHostDisk) -> DbResult<u64>;

    /// Get OS image by id
    async fn get_os_image(&self, id: u64) -> DbResult<VmOsImage>;

    /// List available OS images
    async fn list_os_image(&self) -> DbResult<Vec<VmOsImage>>;

    /// Count active (non-deleted) VMs grouped by OS image id
    async fn count_vms_by_os_image(&self) -> DbResult<Vec<(u64, u64)>>;

    /// Update an OS image (sha2, sha2_url, and other fields)
    async fn update_os_image(&self, image: &VmOsImage) -> DbResult<()>;

    /// List available IP Ranges
    async fn get_ip_range(&self, id: u64) -> DbResult<IpRange>;

    /// List available IP Ranges
    async fn list_ip_range(&self) -> DbResult<Vec<IpRange>>;

    /// List available IP Ranges in a given region
    async fn list_ip_range_in_region(&self, region_id: u64) -> DbResult<Vec<IpRange>>;

    /// Get a VM cost plan by id
    async fn get_cost_plan(&self, id: u64) -> DbResult<VmCostPlan>;

    /// List all VM cost plans
    async fn list_cost_plans(&self) -> DbResult<Vec<VmCostPlan>>;

    /// List VM cost plans with database-level pagination. Returns (rows, total_count).
    async fn list_cost_plans_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmCostPlan>, u64)>;

    /// Insert a new VM cost plan
    async fn insert_cost_plan(&self, cost_plan: &VmCostPlan) -> DbResult<u64>;

    /// Update a VM cost plan
    async fn update_cost_plan(&self, cost_plan: &VmCostPlan) -> DbResult<()>;

    /// Delete a VM cost plan
    async fn delete_cost_plan(&self, id: u64) -> DbResult<()>;

    /// Get VM template by id
    async fn get_vm_template(&self, id: u64) -> DbResult<VmTemplate>;

    /// List VM templates available for new orders (enabled and unexpired)
    async fn list_vm_templates(&self) -> DbResult<Vec<VmTemplate>>;

    /// Every VM template, including disabled and expired ones.
    ///
    /// An existing VM keeps referencing the template it was ordered on long
    /// after that plan stops being sold, so any view that renders existing VMs
    /// must read from here rather than [LNVpsDbBase::list_vm_templates].
    async fn list_vm_templates_all(&self) -> DbResult<Vec<VmTemplate>>;

    /// Insert a new VM template
    async fn insert_vm_template(&self, template: &VmTemplate) -> DbResult<u64>;

    /// Last raw traffic counter reading for a VM, or `None` if none has been
    /// taken (a VM that has never been sampled, or one sampled before this
    /// feature existed).
    async fn get_vm_traffic_sample(&self, vm_id: u64) -> DbResult<Option<VmTrafficSample>>;

    /// Store the raw counter reading a future delta will be measured against.
    async fn upsert_vm_traffic_sample(
        &self,
        vm_id: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) -> DbResult<()>;

    /// Add a measured delta to a VM's counters for one UTC day.
    ///
    /// Additive rather than a write of the whole figure: the worker only ever
    /// knows the increment since its last pass, and two passes must not
    /// overwrite each other.
    async fn add_vm_traffic(
        &self,
        vm_id: u64,
        day: NaiveDate,
        bytes_in: u64,
        bytes_out: u64,
    ) -> DbResult<()>;

    /// Daily traffic rows for a VM over an inclusive date range, oldest first.
    /// Days with no recorded traffic are absent rather than zero.
    async fn list_vm_traffic(
        &self,
        vm_id: u64,
        start: NaiveDate,
        end: NaiveDate,
    ) -> DbResult<Vec<VmTrafficDaily>>;

    /// Per-VM traffic totals across the fleet over an inclusive date range,
    /// heaviest sender first.
    ///
    /// The "who is pushing all the traffic" query. Ordered by outbound bytes
    /// because that is the direction that costs transit and the direction a
    /// quota counts; ties break on `vm_id` so pagination is stable.
    async fn list_vm_traffic_totals(
        &self,
        start: NaiveDate,
        end: NaiveDate,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmTrafficTotal>, u64)>;

    /// Per-VM `(bytes_in, bytes_out)` totals over an inclusive date range, for
    /// many VMs in one query. VMs with no rows in the range are absent from the
    /// result rather than reported as zero.
    async fn list_vm_traffic_totals_by_vms(
        &self,
        vm_ids: &[u64],
        start: NaiveDate,
        end: NaiveDate,
    ) -> DbResult<Vec<VmTrafficTotal>>;

    /// Total `(bytes_in, bytes_out)` for a VM over an inclusive date range.
    ///
    /// Summed in SQL rather than over [`Self::list_vm_traffic`] because the
    /// common caller (quota checks on every VM) wants only the total.
    async fn get_vm_traffic_total(
        &self,
        vm_id: u64,
        start: NaiveDate,
        end: NaiveDate,
    ) -> DbResult<(u64, u64)>;

    /// List all VM's
    async fn list_vms(&self) -> DbResult<Vec<Vm>>;

    /// List all VM's on a given host
    async fn list_vms_on_host(&self, host_id: u64) -> DbResult<Vec<Vm>>;

    /// Count active (non-deleted) VM's on a given host
    async fn count_active_vms_on_host(&self, host_id: u64) -> DbResult<u64>;

    /// List expired VM's
    async fn list_expired_vms(&self) -> DbResult<Vec<Vm>>;

    /// List active VM's — non-deleted VM's whose subscription has been set up
    /// (paid at least once). Includes VM's that are currently **expired** (a
    /// real customer VM that has lapsed but not yet been purged); excludes
    /// never-paid pending orders (`is_setup = 0`) and deleted VM's.
    async fn list_active_vms(&self) -> DbResult<Vec<Vm>>;

    /// List VM's owned by a specific user
    async fn list_user_vms(&self, id: u64) -> DbResult<Vec<Vm>>;

    /// Get a VM by id
    async fn get_vm(&self, vm_id: u64) -> DbResult<Vm>;

    /// List non-deleted VM's using a given MAC address.
    ///
    /// A MAC must be unique on the L2 segment it is bridged onto, so this is
    /// used to reject a manual MAC change that would collide with another VM.
    async fn list_vms_by_mac(&self, mac_address: &str) -> DbResult<Vec<Vm>>;

    /// Insert a new VM record
    async fn insert_vm(&self, vm: &Vm) -> DbResult<u64>;

    /// Insert a VM record with an explicit id.
    ///
    /// Used when importing a pre-existing host VM whose id is fixed by the
    /// host's VM id mapping (e.g. Proxmox `vmid = db_id + 100`). Fails if the
    /// id is already taken.
    async fn insert_vm_with_id(&self, vm: &Vm) -> DbResult<u64>;

    /// Delete a VM by id
    async fn delete_vm(&self, vm_id: u64) -> DbResult<()>;

    /// Permanently delete a VM and all of its related records from the database.
    ///
    /// Unlike [`delete_vm`](Self::delete_vm) (which soft-deletes by setting
    /// `deleted = 1`), this removes the VM row entirely along with every entity
    /// that references it: `vm_history`, `vm_firewall_rule`, `vm_ip_assignment`,
    /// and the VM's own `subscription` (its `subscription_line_item` rows and
    /// `subscription_payment` history). Intended for purging never-paid (new)
    /// VMs and for super-admin forced deletions of test VMs. This is
    /// irreversible and discards payment history, so callers must gate it
    /// appropriately.
    async fn hard_delete_vm(&self, vm_id: u64) -> DbResult<()>;

    /// List ids of soft-deleted VMs whose subscription was never paid
    /// (`vm.deleted = 1` and `subscription.is_setup = 0`).
    ///
    /// These carry no customer or payment data and are safe to purge entirely.
    /// Used by the startup cleanup that back-fills the never-paid purge for VMs
    /// that were soft-deleted before hard-deletion was introduced.
    async fn list_deleted_never_paid_vm_ids(&self) -> DbResult<Vec<u64>>;

    /// Update a VM
    async fn update_vm(&self, vm: &Vm) -> DbResult<()>;

    /// Move a VM to another host and storage pool (issue #66).
    ///
    /// Deliberately not part of [`update_vm`], which never writes `host_id`:
    /// placement is owned by the hypervisor, so it may only change after a
    /// migration has actually happened (or been observed on the hosts), never
    /// as a side effect of saving an unrelated edit to a `Vm` struct.
    async fn update_vm_host(&self, vm_id: u64, host_id: u64, disk_id: u64) -> DbResult<()>;

    /// Replace a VM's captured SSH host keys (`None` clears them).
    ///
    /// Separate from [`update_vm`] on purpose: the keys are written by the
    /// worker after boot, so folding them into the full-row update would let
    /// any caller holding a VM loaded before the capture wipe them.
    async fn set_vm_ssh_host_keys(&self, vm_id: u64, keys: Option<&str>) -> DbResult<()>;

    async fn set_vm_desired_running(&self, vm_id: u64, desired: bool) -> DbResult<()>;

    /// Get a VM by its subscription line item ID
    async fn get_vm_by_line_item(&self, line_item_id: u64) -> DbResult<Vm>;

    async fn get_vm_by_line_item_including_deleted(&self, line_item_id: u64) -> DbResult<Vm>;

    /// The (non-deleted) VMs attached to any of the given line items, in one
    /// query. Rows carry `subscription_line_item_id` for grouping.
    async fn list_vms_by_line_items(&self, line_item_ids: &[u64]) -> DbResult<Vec<Vm>>;

    /// Get a VM by subscription ID — finds the VM(Renewal/Upgrade) line item for the subscription
    async fn get_vm_by_subscription(&self, subscription_id: u64) -> DbResult<Vm>;

    /// List subscription payments for a VM (via vm → line_item → subscription)
    async fn list_vm_subscription_payments(&self, vm_id: u64)
    -> DbResult<Vec<SubscriptionPayment>>;

    /// List unpaid, non-expired subscription payments for a VM
    async fn list_pending_vm_subscription_payments(
        &self,
        vm_id: u64,
    ) -> DbResult<Vec<SubscriptionPayment>>;

    /// List subscription payments for a VM with pagination
    async fn list_vm_subscription_payments_paginated(
        &self,
        vm_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<SubscriptionPayment>>;

    /// Count total subscription payments for a VM (for pagination metadata)
    async fn count_vm_subscription_payments(&self, vm_id: u64) -> DbResult<u64>;

    /// List VM ip assignments
    async fn insert_vm_ip_assignment(&self, ip_assignment: &VmIpAssignment) -> DbResult<u64>;

    /// Update VM ip assignments (arp/dns refs)
    async fn update_vm_ip_assignment(&self, ip_assignment: &VmIpAssignment) -> DbResult<()>;

    /// List VM ip assignments
    async fn list_vm_ip_assignments(&self, vm_id: u64) -> DbResult<Vec<VmIpAssignment>>;

    /// List the (non-deleted) ip assignments of many VMs in a single query.
    /// Rows carry `vm_id`, so the caller groups them itself.
    async fn list_vm_ip_assignments_by_vms(&self, vm_ids: &[u64]) -> DbResult<Vec<VmIpAssignment>>;

    /// List VM ip assignments by IP range
    async fn list_vm_ip_assignments_in_range(&self, range_id: u64)
    -> DbResult<Vec<VmIpAssignment>>;

    /// Delete assigned VM ips
    async fn delete_vm_ip_assignments_by_vm_id(&self, vm_id: u64) -> DbResult<()>;

    /// Delete assigned VM ips
    async fn hard_delete_vm_ip_assignments_by_vm_id(&self, vm_id: u64) -> DbResult<()>;

    /// Permanently remove a single IP assignment.
    ///
    /// For undoing an assignment that was inserted and then abandoned (a failed
    /// spawn), where a soft delete would leave a row claiming an address that
    /// was never used. Per-id rather than per-VM because the VM may be a live
    /// one with other assignments that must survive.
    async fn hard_delete_vm_ip_assignment(&self, assignment_id: u64) -> DbResult<()>;

    /// Delete assigned VM ip
    async fn delete_vm_ip_assignment(&self, assignment_id: u64) -> DbResult<()>;

    async fn list_vm_extra_allowed_ips(&self, vm_id: u64) -> DbResult<Vec<VmExtraAllowedIp>>;

    async fn insert_vm_extra_allowed_ip(&self, entry: &VmExtraAllowedIp) -> DbResult<u64>;

    async fn delete_vm_extra_allowed_ip(&self, vm_id: u64, id: u64) -> DbResult<()>;

    /// Create a firewall rule, returns the new rule id
    async fn insert_vm_firewall_rule(&self, rule: &VmFirewallRule) -> DbResult<u64>;

    /// Get a single firewall rule by id
    async fn get_vm_firewall_rule(&self, rule_id: u64) -> DbResult<VmFirewallRule>;

    /// List firewall rules for a VM, ordered by priority
    async fn list_vm_firewall_rules(&self, vm_id: u64) -> DbResult<Vec<VmFirewallRule>>;

    /// Update an existing firewall rule
    async fn update_vm_firewall_rule(&self, rule: &VmFirewallRule) -> DbResult<()>;

    /// Delete a firewall rule by id
    async fn delete_vm_firewall_rule(&self, rule_id: u64) -> DbResult<()>;

    /// Update the per-VM default firewall policy (None = inherit host default)
    async fn update_vm_firewall_policy(
        &self,
        vm_id: u64,
        policy_in: Option<VmFirewallPolicy>,
        policy_out: Option<VmFirewallPolicy>,
    ) -> DbResult<()>;

    /// Return the list of active custom pricing models for a given region
    async fn list_custom_pricing(&self, region_id: u64) -> DbResult<Vec<VmCustomPricing>>;

    /// Every custom pricing model, enabled or not, across all regions. Small,
    /// shared table — loaded whole rather than one row per VM being rendered.
    async fn list_all_custom_pricing(&self) -> DbResult<Vec<VmCustomPricing>>;

    /// List all custom pricing models with optional filters and database-level pagination.
    /// `region_id = None` returns all regions. `enabled = None` returns all.
    /// Returns (rows, total_count).
    async fn list_custom_pricing_paginated(
        &self,
        region_id: Option<u64>,
        enabled: Option<bool>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmCustomPricing>, u64)>;

    /// Get a custom pricing model
    async fn get_custom_pricing(&self, id: u64) -> DbResult<VmCustomPricing>;

    /// Get a custom pricing model
    async fn get_custom_vm_template(&self, id: u64) -> DbResult<VmCustomTemplate>;

    /// Fetch multiple custom VM templates by id in a single query.
    async fn list_custom_vm_templates_by_ids(&self, ids: &[u64])
    -> DbResult<Vec<VmCustomTemplate>>;

    /// Insert custom vm template
    async fn insert_custom_vm_template(&self, template: &VmCustomTemplate) -> DbResult<u64>;

    /// Update custom vm template
    async fn update_custom_vm_template(&self, template: &VmCustomTemplate) -> DbResult<()>;

    /// Delete `vm_custom_template` rows not referenced by any VM.
    ///
    /// A custom template exists 1:1 with the VM that owns it, so any row with no
    /// referencing VM is an orphan (e.g. left behind by a historical hard-delete)
    /// and safe to remove. Returns the number of rows deleted.
    async fn delete_orphaned_custom_vm_templates(&self) -> DbResult<u64>;

    /// Return the list of disk prices for a given custom pricing model
    async fn list_custom_pricing_disk(&self, pricing_id: u64)
    -> DbResult<Vec<VmCustomPricingDisk>>;

    /// Get router config
    async fn get_router(&self, router_id: u64) -> DbResult<Router>;

    /// List all routers
    async fn list_routers(&self) -> DbResult<Vec<Router>>;

    /// Get DNS server config
    async fn get_dns_server(&self, dns_server_id: u64) -> DbResult<DnsServer>;

    /// List all DNS servers
    async fn list_dns_servers(&self) -> DbResult<Vec<DnsServer>>;

    /// List DNS servers with pagination, returning (rows, total_count)
    async fn list_dns_servers_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<DnsServer>, u64)>;

    /// Insert a new DNS server, returning its id
    async fn insert_dns_server(&self, dns_server: &DnsServer) -> DbResult<u64>;

    /// Update an existing DNS server
    async fn update_dns_server(&self, dns_server: &DnsServer) -> DbResult<()>;

    /// Delete a DNS server (only if not referenced by any IP ranges)
    async fn delete_dns_server(&self, dns_server_id: u64) -> DbResult<()>;

    /// Count IP ranges referencing a DNS server (forward or reverse)
    async fn count_dns_server_ip_ranges(&self, dns_server_id: u64) -> DbResult<u64>;

    /// Update only the DNS server references + zone ids for an IP range
    async fn update_ip_range_dns(&self, range: &IpRange) -> DbResult<()>;

    /// List cached tunnels for a router
    async fn list_router_tunnels(&self, router_id: u64) -> DbResult<Vec<RouterTunnel>>;

    /// Insert or update (by router_id+name) a cached tunnel, returning its id
    async fn upsert_router_tunnel(&self, tunnel: &RouterTunnel) -> DbResult<u64>;

    /// Delete a cached tunnel by id
    async fn delete_router_tunnel(&self, id: u64) -> DbResult<()>;

    /// Insert a per-tunnel traffic sample, returning its id
    async fn insert_router_tunnel_traffic(&self, sample: &RouterTunnelTraffic) -> DbResult<u64>;

    /// List traffic samples for a router/tunnel within a time window
    async fn list_router_tunnel_traffic(
        &self,
        router_id: u64,
        tunnel_name: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> DbResult<Vec<RouterTunnelTraffic>>;

    /// List cached BGP sessions for a router
    async fn list_router_bgp_sessions(&self, router_id: u64) -> DbResult<Vec<RouterBgpSession>>;

    /// Insert or update (by router_id+name) a cached BGP session, returning its id
    async fn upsert_router_bgp_session(&self, session: &RouterBgpSession) -> DbResult<u64>;

    /// Set the administrative enabled flag for a cached BGP session (by router_id+name)
    async fn set_router_bgp_session_enabled(
        &self,
        router_id: u64,
        name: &str,
        enabled: bool,
    ) -> DbResult<()>;

    /// Delete a cached BGP session by id
    async fn delete_router_bgp_session(&self, id: u64) -> DbResult<()>;

    /// List cached BGP routes (originated + default) for a router
    async fn list_router_bgp_routes(&self, router_id: u64) -> DbResult<Vec<RouterBgpRoute>>;

    /// Replace the cached route snapshot for a router with `routes`.
    ///
    /// A router's table can hold multiple routes to the same prefix (differing
    /// next-hops / metrics / ECMP), so routes are not keyed by prefix — the whole
    /// snapshot is replaced atomically on each refresh.
    async fn replace_router_bgp_routes(
        &self,
        router_id: u64,
        routes: &[RouterBgpRoute],
    ) -> DbResult<()>;

    /// Get VM IP assignment
    async fn get_vm_ip_assignment(&self, id: u64) -> DbResult<VmIpAssignment>;

    /// Get VM IP assignment by IP address
    async fn get_vm_ip_assignment_by_ip(&self, ip: &str) -> DbResult<VmIpAssignment>;

    /// Get access policy
    async fn get_access_policy(&self, access_policy_id: u64) -> DbResult<AccessPolicy>;

    /// Get company
    async fn get_company(&self, company_id: u64) -> DbResult<Company>;

    /// List all companies
    async fn list_companies(&self) -> DbResult<Vec<Company>>;

    /// Get base currency for a VM based on its region's company
    async fn get_vm_base_currency(&self, vm_id: u64) -> DbResult<String>;

    /// Get company ID for a VM based on its region's company
    async fn get_vm_company_id(&self, vm_id: u64) -> DbResult<u64>;

    /// Insert a new VM history record
    async fn insert_vm_history(&self, history: &VmHistory) -> DbResult<u64>;

    /// List VM history for a given VM
    async fn list_vm_history(&self, vm_id: u64) -> DbResult<Vec<VmHistory>>;

    /// List VM history for a given VM with pagination
    async fn list_vm_history_paginated(
        &self,
        vm_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<VmHistory>>;

    /// Get VM history entry by id
    async fn get_vm_history(&self, id: u64) -> DbResult<VmHistory>;

    // ── Support agent conversations ──────────────────────────────

    /// Fetch the conversation for `conversation_key`, creating it if absent.
    ///
    /// `user_id` is the resolved LNVPS user, or `None` for an unrecognised
    /// sender. On an existing row it refreshes `user_id`, so a sender who was
    /// anonymous when the thread started becomes linked once they register.
    ///
    /// See the `agent_conversation` migration for the key namespacing rules.
    async fn upsert_agent_conversation(
        &self,
        conversation_key: &str,
        user_id: Option<u64>,
    ) -> DbResult<AgentConversation>;

    /// Get a conversation by id.
    async fn get_agent_conversation(&self, id: u64) -> DbResult<AgentConversation>;

    /// Get a conversation by id, with the same message counters the listing
    /// carries. Errors when the conversation does not exist.
    async fn get_agent_conversation_overview(&self, id: u64)
    -> DbResult<AgentConversationOverview>;

    /// List conversations for review, most recently active first, with their
    /// message counters. Returns the page and the total matching the filter.
    async fn list_agent_conversations(
        &self,
        filter: &AgentConversationFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AgentConversationOverview>, u64)>;

    /// Count every message in a conversation, ignoring the watermark.
    async fn count_agent_messages(&self, conversation_id: u64) -> DbResult<u64>;

    /// Highest message id in a conversation, or `0` when it has none. Bounds a
    /// watermark an admin sets so it can never point past the transcript.
    async fn max_agent_message_id(&self, conversation_id: u64) -> DbResult<u64>;

    /// Overwrite a conversation's memory: its summary and watermark.
    ///
    /// Separate from [`Self::compact_agent_conversation`], which keeps the
    /// watermark monotonic so concurrent compactions cannot re-expose folded
    /// messages. This one deliberately allows it to move backwards (and the
    /// summary to be cleared), because that is the whole point of an admin
    /// resetting an agent whose memory of a customer has gone wrong. No message
    /// rows are touched.
    async fn set_agent_conversation_memory(
        &self,
        conversation_id: u64,
        summary: Option<&str>,
        compacted_upto: u64,
    ) -> DbResult<()>;

    /// Append messages to a conversation, in order. Returns the new message ids.
    ///
    /// The log is append-only; there is deliberately no update or delete.
    async fn append_agent_messages(
        &self,
        conversation_id: u64,
        messages: &[NewAgentMessage],
    ) -> DbResult<Vec<u64>>;

    /// List the messages a conversation should replay as LLM context: those
    /// above the `compacted_upto` watermark, oldest first.
    async fn list_agent_messages_after_watermark(
        &self,
        conversation_id: u64,
    ) -> DbResult<Vec<AgentMessage>>;

    /// List every message in a conversation, oldest first, ignoring the
    /// watermark. This is the training/audit export path.
    async fn list_agent_messages_paginated(
        &self,
        conversation_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<AgentMessage>>;

    /// Record a compaction: store the new summary and advance the watermark.
    ///
    /// No messages are removed — `compacted_upto` simply bounds what is
    /// replayed, leaving the transcript intact for training.
    async fn compact_agent_conversation(
        &self,
        conversation_id: u64,
        summary: &str,
        compacted_upto: u64,
    ) -> DbResult<()>;

    /// Record that the agent emailed a conversation to support: stamps the
    /// time, bumps the counter and keeps the latest reason and VM ids.
    async fn record_agent_escalation(
        &self,
        conversation_id: u64,
        reason: &str,
        vm_ids: &str,
    ) -> DbResult<()>;

    /// Execute a raw SQL query that doesn't return data
    async fn execute_query(&self, query: &str) -> DbResult<u64>;

    /// Execute a raw SQL query with string parameters that doesn't return data  
    async fn execute_query_with_string_params(
        &self,
        query: &str,
        params: Vec<String>,
    ) -> DbResult<u64>;

    /// Fetch raw string data from database bypassing EncryptedString decoding
    async fn fetch_raw_strings(&self, query: &str) -> DbResult<Vec<(u64, String)>>;

    /// Resolve the recipients of a bulk message.
    ///
    /// An empty [`BulkMessageTarget`] selects every active customer (any user
    /// with at least one non-deleted VM); otherwise the populated filters are
    /// unioned and de-duplicated by user id.
    ///
    /// Contact preferences are deliberately **not** applied here — users with
    /// no usable contact method are returned too, so the caller can report them
    /// as unreachable instead of silently dropping them.
    async fn get_bulk_message_recipients(
        &self,
        target: &crate::BulkMessageTarget,
    ) -> DbResult<Vec<crate::User>>;

    /// Get all user IDs that have admin privileges (active role assignments)
    async fn list_admin_user_ids(&self) -> DbResult<Vec<u64>>;

    // ========================================================================
    // Subscription Billing System Methods
    // ========================================================================

    // Subscriptions
    async fn list_subscriptions(&self) -> DbResult<Vec<Subscription>>;
    async fn list_subscriptions_by_user(&self, user_id: u64) -> DbResult<Vec<Subscription>>;

    /// List all active subscriptions expiring within `within_seconds` seconds from now.
    async fn list_expiring_subscriptions(&self, within_seconds: u64)
    -> DbResult<Vec<Subscription>>;

    /// List all active subscriptions that have already expired.
    async fn list_expired_subscriptions(&self) -> DbResult<Vec<Subscription>>;

    /// List subscriptions that need lifecycle management (active with expires set).
    /// This filters out: inactive subscriptions, subscriptions never paid (expires IS NULL).
    async fn list_lifecycle_subscriptions(&self) -> DbResult<Vec<Subscription>>;

    /// Subscriptions whose purchase payment was never confirmed (`is_setup = 0`)
    /// and which were created more than `older_than_seconds` ago.
    ///
    /// The complement of [`Self::list_lifecycle_subscriptions`], which cannot
    /// see these: a never-paid subscription has a NULL `expires` and (since the
    /// customer never paid) `is_active = 0`, so both of that query's filters
    /// exclude it and nothing would ever revisit an abandoned checkout.
    async fn list_never_paid_subscriptions(
        &self,
        older_than_seconds: u64,
    ) -> DbResult<Vec<Subscription>>;

    /// Deactivate a subscription: set `is_active = false`.
    /// Also sets `ended_at = NOW()` on all linked `ip_range_subscription` rows.
    async fn deactivate_subscription(&self, id: u64) -> DbResult<()>;

    /// List subscriptions with database-level pagination. `user_id = None` returns all users.
    /// Returns (rows, total_count).
    async fn list_subscriptions_paginated(
        &self,
        user_id: Option<u64>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<Subscription>, u64)>;
    /// List subscriptions with database-level pagination and admin filtering.
    /// All filters are optional and combine with AND. `search` is a case-insensitive
    /// substring match against name and description; `is_active` filters on the active
    /// flag; `auto_renewal` filters on the auto-renewal flag. Returns (rows, total_count)
    /// where the count reflects the filtered set.
    async fn admin_list_subscriptions_filtered(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        search: Option<&str>,
        is_active: Option<bool>,
        auto_renewal: Option<bool>,
    ) -> DbResult<(Vec<Subscription>, u64)>;
    async fn list_subscriptions_active(&self, user_id: u64) -> DbResult<Vec<Subscription>>;
    async fn get_subscription(&self, id: u64) -> DbResult<Subscription>;
    async fn get_subscription_by_ext_id(&self, external_id: &str) -> DbResult<Subscription>;
    async fn insert_subscription(&self, subscription: &Subscription) -> DbResult<u64>;
    /// Insert a subscription with its line items.
    /// Returns `(subscription_id, line_item_ids)`.
    async fn insert_subscription_with_line_items(
        &self,
        subscription: &Subscription,
        line_items: Vec<SubscriptionLineItem>,
    ) -> DbResult<(u64, Vec<u64>)>;
    async fn update_subscription(&self, subscription: &Subscription) -> DbResult<()>;
    async fn delete_subscription(&self, id: u64) -> DbResult<()>;
    /// Permanently remove a subscription along with its line items and payment
    /// history, in one transaction. Unlike [`Self::delete_subscription`] this
    /// clears `subscription_payment` rows (which have no ON DELETE CASCADE), so
    /// a subscription that has been paid can be removed.
    ///
    /// Refuses while a VM or app deployment still references one of the
    /// subscription's line items — those resources must be deleted first.
    async fn hard_delete_subscription(&self, id: u64) -> DbResult<()>;
    async fn get_subscription_base_currency(&self, subscription_id: u64) -> DbResult<String>;

    // Subscription Line Items
    async fn list_subscription_line_items(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<SubscriptionLineItem>>;
    async fn get_subscription_line_item(&self, id: u64) -> DbResult<SubscriptionLineItem>;

    /// Get subscription directly from line item ID (avoids doing two lookups)
    async fn get_subscription_by_line_item_id(&self, line_item_id: u64) -> DbResult<Subscription>;

    /// Fetch multiple subscriptions by id in a single query.
    async fn list_subscriptions_by_ids(&self, ids: &[u64]) -> DbResult<Vec<Subscription>>;

    /// Fetch multiple subscription line items by id in a single query. Each row
    /// carries its `subscription_id`, so this is also how a batch of line item
    /// ids is resolved to the subscriptions owning them.
    async fn list_subscription_line_items_by_ids(
        &self,
        ids: &[u64],
    ) -> DbResult<Vec<SubscriptionLineItem>>;

    /// Line items belonging to any of the given subscriptions, in one query.
    async fn list_subscription_line_items_by_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> DbResult<Vec<SubscriptionLineItem>>;

    /// Payment counts per subscription, as `(subscription_id, count)` pairs.
    /// Subscriptions with no payments are absent from the result.
    async fn count_subscription_payments_by_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> DbResult<Vec<(u64, u64)>>;

    async fn insert_subscription_line_item(
        &self,
        line_item: &SubscriptionLineItem,
    ) -> DbResult<u64>;
    async fn update_subscription_line_item(&self, line_item: &SubscriptionLineItem)
    -> DbResult<()>;
    async fn delete_subscription_line_item(&self, id: u64) -> DbResult<()>;

    // Subscription Payments
    async fn list_subscription_payments(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<SubscriptionPayment>>;

    /// List subscription payments with database-level pagination. Returns (rows, total_count).
    async fn list_subscription_payments_paginated(
        &self,
        subscription_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<SubscriptionPayment>, u64)>;

    async fn list_subscription_payments_by_user(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<SubscriptionPayment>>;
    async fn get_subscription_payment(&self, id: &Vec<u8>) -> DbResult<SubscriptionPayment>;
    async fn get_subscription_payment_by_ext_id(
        &self,
        external_id: &str,
    ) -> DbResult<SubscriptionPayment>;
    /// List all payments made with a given payment method.
    ///
    /// Used by the on-chain watcher to correlate incoming deposits back to
    /// payments by receive address (stored encrypted in `external_data`, so
    /// the match must happen in memory).
    async fn list_subscription_payments_by_method(
        &self,
        method: PaymentMethod,
    ) -> DbResult<Vec<SubscriptionPayment>>;
    async fn get_subscription_payment_with_company(
        &self,
        id: &Vec<u8>,
    ) -> DbResult<SubscriptionPaymentWithCompany>;
    /// Every [`SubscriptionPaymentType::Refund`] row recorded against `payment_id`.
    ///
    /// A payment can be refunded more than once (partial refunds), so the guard
    /// against refunding more than was taken has to sum what already exists.
    async fn list_refunds_for_payment(
        &self,
        payment_id: &Vec<u8>,
    ) -> DbResult<Vec<SubscriptionPayment>>;
    async fn insert_subscription_payment(&self, payment: &SubscriptionPayment) -> DbResult<()>;
    async fn list_expired_unpaid_gateway_payments(
        &self,
        now: DateTime<Utc>,
    ) -> DbResult<Vec<SubscriptionPayment>>;
    async fn update_subscription_payment(&self, payment: &SubscriptionPayment) -> DbResult<()>;
    async fn delete_collecting_subscription_payment(&self, id: &Vec<u8>) -> DbResult<()>;
    async fn gateway_payment_stats(
        &self,
        company_id: u64,
        since: DateTime<Utc>,
    ) -> DbResult<(u64, Option<DateTime<Utc>>)>;
    async fn settle_subscription_payment(
        &self,
        payment: &SubscriptionPayment,
        options: SettleOptions,
    ) -> DbResult<Settlement>;
    async fn subscription_payment_paid(
        &self,
        payment: &SubscriptionPayment,
    ) -> DbResult<Settlement> {
        self.settle_subscription_payment(payment, SettleOptions::default())
            .await
    }
    async fn last_paid_subscription_invoice(&self) -> DbResult<Option<SubscriptionPayment>>;

    // Available IP Space
    async fn list_available_ip_space(&self) -> DbResult<Vec<AvailableIpSpace>>;

    /// List available IP spaces with optional filters and database-level pagination.
    /// Returns (rows, total_count).
    async fn list_available_ip_space_paginated(
        &self,
        is_available: Option<bool>,
        is_reserved: Option<bool>,
        registry: Option<u8>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AvailableIpSpace>, u64)>;
    async fn get_available_ip_space(&self, id: u64) -> DbResult<AvailableIpSpace>;
    async fn get_available_ip_space_by_cidr(&self, cidr: &str) -> DbResult<AvailableIpSpace>;
    async fn insert_available_ip_space(&self, space: &AvailableIpSpace) -> DbResult<u64>;
    async fn update_available_ip_space(&self, space: &AvailableIpSpace) -> DbResult<()>;
    async fn delete_available_ip_space(&self, id: u64) -> DbResult<()>;

    // IP Space Pricing
    async fn list_ip_space_pricing_by_space(
        &self,
        available_ip_space_id: u64,
    ) -> DbResult<Vec<IpSpacePricing>>;

    /// List pricing for an IP space with database-level pagination. Returns (rows, total_count).
    async fn list_ip_space_pricing_by_space_paginated(
        &self,
        available_ip_space_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpSpacePricing>, u64)>;
    async fn get_ip_space_pricing(&self, id: u64) -> DbResult<IpSpacePricing>;
    async fn get_ip_space_pricing_by_prefix(
        &self,
        available_ip_space_id: u64,
        prefix_size: u16,
    ) -> DbResult<IpSpacePricing>;
    async fn insert_ip_space_pricing(&self, pricing: &IpSpacePricing) -> DbResult<u64>;
    async fn update_ip_space_pricing(&self, pricing: &IpSpacePricing) -> DbResult<()>;
    async fn delete_ip_space_pricing(&self, id: u64) -> DbResult<()>;

    // IP Range Subscriptions
    async fn list_ip_range_subscriptions_by_line_item(
        &self,
        subscription_line_item_id: u64,
    ) -> DbResult<Vec<IpRangeSubscription>>;

    /// Ip range subscriptions for many line items in one query. Rows carry
    /// `subscription_line_item_id` for grouping.
    async fn list_ip_range_subscriptions_by_line_items(
        &self,
        subscription_line_item_ids: &[u64],
    ) -> DbResult<Vec<IpRangeSubscription>>;
    async fn list_ip_range_subscriptions_by_subscription(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<IpRangeSubscription>>;
    async fn list_ip_range_subscriptions_by_user(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<IpRangeSubscription>>;

    /// List IP range subscriptions for a given space with optional filters and DB-level pagination.
    /// Returns (rows, total_count).
    async fn list_ip_range_subscriptions_by_space_paginated(
        &self,
        available_ip_space_id: u64,
        user_id: Option<u64>,
        is_active: Option<bool>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpRangeSubscription>, u64)>;
    async fn get_ip_range_subscription(&self, id: u64) -> DbResult<IpRangeSubscription>;
    async fn get_ip_range_subscription_by_cidr(&self, cidr: &str) -> DbResult<IpRangeSubscription>;
    async fn insert_ip_range_subscription(
        &self,
        subscription: &IpRangeSubscription,
    ) -> DbResult<u64>;
    async fn update_ip_range_subscription(
        &self,
        subscription: &IpRangeSubscription,
    ) -> DbResult<()>;
    async fn delete_ip_range_subscription(&self, id: u64) -> DbResult<()>;

    // ASN Subscriptions
    async fn list_asn_subscriptions_by_line_item(
        &self,
        subscription_line_item_id: u64,
    ) -> DbResult<Vec<AsnSubscription>>;

    /// ASN subscriptions for many line items in one query.
    async fn list_asn_subscriptions_by_line_items(
        &self,
        subscription_line_item_ids: &[u64],
    ) -> DbResult<Vec<AsnSubscription>>;
    async fn list_asn_subscriptions_by_subscription(
        &self,
        subscription_id: u64,
    ) -> DbResult<Vec<AsnSubscription>>;
    async fn list_asn_subscriptions_by_user(&self, user_id: u64) -> DbResult<Vec<AsnSubscription>>;
    /// List ASN subscriptions with optional status filter and DB-level
    /// pagination (admin views). Returns (rows, total_count).
    async fn list_asn_subscriptions_paginated(
        &self,
        status: Option<AsnSubscriptionStatus>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AsnSubscription>, u64)>;
    async fn get_asn_subscription(&self, id: u64) -> DbResult<AsnSubscription>;
    async fn get_asn_subscription_by_asn(&self, asn: u32) -> DbResult<AsnSubscription>;
    async fn insert_asn_subscription(&self, subscription: &AsnSubscription) -> DbResult<u64>;
    async fn update_asn_subscription(&self, subscription: &AsnSubscription) -> DbResult<()>;
    async fn delete_asn_subscription(&self, id: u64) -> DbResult<()>;

    // ========================================================================
    // Payment Method Configuration
    // ========================================================================

    /// List all payment method configurations
    async fn list_payment_method_configs(&self) -> DbResult<Vec<PaymentMethodConfig>>;

    /// List payment method configurations with database-level pagination. Returns (rows, total_count).
    async fn list_payment_method_configs_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<PaymentMethodConfig>, u64)>;

    /// List payment method configurations for a company
    async fn list_payment_method_configs_for_company(
        &self,
        company_id: u64,
    ) -> DbResult<Vec<PaymentMethodConfig>>;

    /// List enabled payment method configurations for a company
    async fn list_enabled_payment_method_configs_for_company(
        &self,
        company_id: u64,
    ) -> DbResult<Vec<PaymentMethodConfig>>;

    /// Get a payment method configuration by id
    async fn get_payment_method_config(&self, id: u64) -> DbResult<PaymentMethodConfig>;

    /// Get a payment method configuration by company and payment method type
    /// Returns a single result since each company can only have one config per payment method
    async fn get_payment_method_config_for_company(
        &self,
        company_id: u64,
        method: PaymentMethod,
    ) -> DbResult<PaymentMethodConfig>;

    /// Insert a new payment method configuration
    async fn insert_payment_method_config(&self, config: &PaymentMethodConfig) -> DbResult<u64>;

    /// Update a payment method configuration
    async fn update_payment_method_config(&self, config: &PaymentMethodConfig) -> DbResult<()>;

    /// Delete a payment method configuration
    async fn delete_payment_method_config(&self, id: u64) -> DbResult<()>;

    // ========================================================================
    // Referral Program
    // ========================================================================

    /// Get a user's referral entry by user id
    async fn get_referral_by_user(&self, user_id: u64) -> DbResult<Referral>;

    /// Get a referral entry by its code
    async fn get_referral_by_code(&self, code: &str) -> DbResult<Referral>;

    /// Insert a new referral entry
    async fn insert_referral(&self, referral: &Referral) -> DbResult<u64>;

    /// Update an existing referral entry.
    ///
    /// If the `code` changes, every VM that recorded the previous code at
    /// ordering time is re-pointed to the new code (in the same transaction),
    /// preserving that referral's historical usage/commission attribution.
    async fn update_referral(&self, referral: &Referral) -> DbResult<()>;

    /// Delete a referral enrollment (used when a user leaves the program). The
    /// caller must ensure no payout records reference it (the FK has no cascade).
    async fn delete_referral(&self, referral_id: u64) -> DbResult<()>;

    /// List every referral enrollment (used by the automated payout job).
    async fn list_all_referrals(&self) -> DbResult<Vec<Referral>>;

    /// Insert a new referral payout record
    async fn insert_referral_payout(&self, payout: &ReferralPayout) -> DbResult<u64>;

    /// Update a referral payout record
    async fn update_referral_payout(&self, payout: &ReferralPayout) -> DbResult<()>;

    /// Delete a referral payout record (used to release a reserved payout when
    /// the outgoing Lightning payment fails, so the balance can be retried).
    async fn delete_referral_payout(&self, payout_id: u64) -> DbResult<()>;

    /// List all payout records for a referral
    async fn list_referral_payouts(&self, referral_id: u64) -> DbResult<Vec<ReferralPayout>>;

    /// List the first paid subscription payment per VM that used this referral code.
    /// This is the basis for computing earned amounts (per currency).
    async fn list_referral_usage(&self, code: &str) -> DbResult<Vec<ReferralCostUsage>>;

    /// Database-paginated variant of [`list_referral_usage`]. Returns a page of
    /// rows (ordered most recent first) plus the total row count for the code.
    async fn list_referral_usage_paginated(
        &self,
        code: &str,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<ReferralCostUsage>, u64)>;

    /// Count VMs that used this referral code but have never made a paid subscription payment.
    async fn count_failed_referrals(&self, code: &str) -> DbResult<u64>;

    // ========================================================================
    // Discounts
    // ========================================================================

    /// Get a discount by id
    async fn get_discount(&self, id: u64) -> DbResult<Discount>;

    /// Get a discount by the code a customer entered.
    ///
    /// Returns every matching row regardless of `active`/window/limits: the
    /// pricing engine decides eligibility, so it can tell "expired" apart from
    /// "no such code" when reporting to admins.
    async fn get_discount_by_code(&self, code: &str) -> DbResult<Discount>;

    /// List discounts for a company, newest first, with the total row count.
    async fn list_discounts_paginated(
        &self,
        company_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<Discount>, u64)>;

    /// Insert a new discount, returning its id
    async fn insert_discount(&self, discount: &Discount) -> DbResult<u64>;

    /// Update an existing discount.
    ///
    /// `used_count` is deliberately not writable here — it is owned by
    /// [`Self::settle_discount_redemption`], and letting an edit overwrite it would
    /// reopen an exhausted campaign by accident.
    async fn update_discount(&self, discount: &Discount) -> DbResult<()>;

    /// Delete a discount. Fails while redemptions reference it (the FK has no
    /// cascade); deactivate instead of deleting to keep campaign reporting.
    async fn delete_discount(&self, id: u64) -> DbResult<()>;

    /// Count how many **settled** redemptions `user_id` has of `discount_id`.
    ///
    /// Unsettled rows are invoices that may never be paid, and must not count
    /// against a per-user limit.
    async fn count_discount_redemptions(&self, discount_id: u64, user_id: u64) -> DbResult<u64>;

    /// Record that a discount was applied to a payment that has just been
    /// invoiced. The row is unsettled, so it consumes no limit yet.
    ///
    /// Idempotent: a second call for the same payment changes nothing, because
    /// a payment can carry only one discount.
    async fn insert_discount_redemption(&self, redemption: &DiscountRedemption) -> DbResult<()>;

    /// The discount applied to a payment, if any.
    async fn get_discount_redemption_by_payment(
        &self,
        subscription_payment_id: &Vec<u8>,
    ) -> DbResult<Option<DiscountRedemption>>;

    /// The discounts applied to a set of payments, each joined with its
    /// discount code.
    ///
    /// Batched deliberately: payment listings render a whole page of rows, and
    /// calling [`Self::get_discount_redemption_by_payment`] per row would be an
    /// N+1. Payments carrying no discount are simply absent from the result.
    async fn get_discount_redemptions_by_payments(
        &self,
        subscription_payment_ids: &[Vec<u8>],
    ) -> DbResult<Vec<DiscountRedemptionWithCode>>;

    /// Settle the discount on a paid payment: mark the row settled and
    /// increment the discount's `used_count`, in one transaction.
    ///
    /// Idempotent — settlement paths are replayed (webhook redelivery, an
    /// invoice listener resuming from its cursor), and only the first call for
    /// a payment counts. Returns the settled row, or `None` when the payment
    /// carried no discount or was already settled.
    ///
    /// `used_count` is incremented unconditionally rather than being gated on
    /// `usage_limit`: the limit is enforced when the discount is *quoted*, and
    /// by this point the customer has already paid a discounted invoice, which
    /// must be honoured. Letting the count exceed the limit records what really
    /// happened and still refuses every subsequent quote.
    async fn settle_discount_redemption(
        &self,
        subscription_payment_id: &Vec<u8>,
    ) -> DbResult<Option<DiscountRedemption>>;

    /// List redemptions of a discount, newest first, with the total row count
    /// (campaign reporting).
    async fn list_discount_redemptions_paginated(
        &self,
        discount_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<DiscountRedemption>, u64)>;

    /// Total amount given away by a discount, per currency (campaign cost).
    /// Settled redemptions only.
    ///
    /// Returned per currency rather than as one number because redemptions are
    /// recorded in the currency the customer paid in, and summing sats with
    /// cents would be meaningless.
    async fn sum_discount_redemptions(&self, discount_id: u64) -> DbResult<Vec<(String, u64)>>;

    // ========================================================================
    // Account credit
    // ========================================================================

    /// The user's balance in `currency`, or a zero row when they have none.
    /// `auto_apply` is the user's flag, shared by all their balances.
    async fn get_account_credit(&self, user_id: u64, currency: &str) -> DbResult<AccountCredit>;

    /// Every balance row the user has, one per currency.
    async fn list_account_credits(&self, user_id: u64) -> DbResult<Vec<AccountCredit>>;

    /// Set the user's auto-apply flag on all their balances.
    async fn set_account_credit_auto_apply(&self, user_id: u64, auto_apply: bool) -> DbResult<()>;

    /// Credit held by unsettled, unexpired debits in `currency`.
    async fn get_account_credit_reserved(&self, user_id: u64, currency: &str) -> DbResult<u64>;

    /// Book a refund row and return `credits` ((currency, minor units), may be
    /// empty) to the refunded customer's balances, in one transaction. Each
    /// `refund` ledger event references the refund row. Either both land or
    /// neither does, so the books never show a refund the customer did not
    /// receive.
    ///
    /// Returns `false` (and changes nothing) when a row with `refund.id`
    /// already exists, so a retry with the same derived id cannot pay twice.
    async fn insert_refund_to_credit(
        &self,
        refund: &SubscriptionPayment,
        credits: &[(String, u64)],
        note: Option<&str>,
    ) -> DbResult<bool>;

    /// Shift the `currency` balance by a signed `delta` and write a ledger
    /// event in one transaction. A negative delta may not take the balance
    /// below what is reserved.
    async fn adjust_account_credit(
        &self,
        user_id: u64,
        currency: &str,
        delta: i64,
        kind: &str,
        note: Option<&str>,
    ) -> DbResult<AccountCredit>;

    async fn list_account_credit_events_in_currency(
        &self,
        user_id: u64,
        currency: &str,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AccountCreditEvent>, u64)>;

    async fn list_account_credit_events(
        &self,
        user_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AccountCreditEvent>, u64)>;

    /// Every ledger event of `kind` in `currency` created at or after `since`,
    /// across all users, oldest first.
    async fn list_account_credit_events_by_kind(
        &self,
        kind: &str,
        currency: &str,
        since: DateTime<Utc>,
    ) -> DbResult<Vec<AccountCreditEvent>>;

    /// Hold `debit.amount` of the user's balance until `debit.expires`.
    /// Returns the debit id, or `None` when the unreserved balance is short.
    async fn reserve_account_credit(&self, debit: &AccountCreditDebit) -> DbResult<Option<u64>>;

    async fn attach_account_credit_debit(
        &self,
        id: u64,
        subscription_payment_id: &Vec<u8>,
        expires: DateTime<Utc>,
    ) -> DbResult<()>;

    /// Drop an unsettled reservation.
    async fn release_account_credit_debit(&self, id: u64) -> DbResult<()>;

    async fn get_account_credit_debit_by_payment(
        &self,
        subscription_payment_id: &Vec<u8>,
    ) -> DbResult<Option<AccountCreditDebit>> {
        Ok(self
            .list_account_credit_debits_by_payment(subscription_payment_id)
            .await?
            .into_iter()
            .next())
    }

    /// Every debit held against a payment: one per balance currency when the
    /// bill was covered by several balances.
    async fn list_account_credit_debits_by_payment(
        &self,
        subscription_payment_id: &Vec<u8>,
    ) -> DbResult<Vec<AccountCreditDebit>>;

    async fn insert_account_credit_topup(&self, topup: &AccountCreditTopup) -> DbResult<u64>;

    async fn get_account_credit_topup_by_hash(
        &self,
        invoice_hash: &Vec<u8>,
    ) -> DbResult<Option<AccountCreditTopup>>;

    async fn get_account_credit_topup_by_ext_id(
        &self,
        external_id: &str,
    ) -> DbResult<Option<AccountCreditTopup>>;

    async fn list_account_credit_topups_by_method(
        &self,
        method: PaymentMethod,
    ) -> DbResult<Vec<AccountCreditTopup>>;

    /// Record the deposit that pays an unpaid on-chain or FixedFloat top-up:
    /// its outpoint and the msat actually received, which replaces the amount
    /// the customer asked for. No-op once the top-up is paid.
    async fn set_account_credit_topup_deposit(
        &self,
        id: u64,
        external_id: &str,
        amount: u64,
    ) -> DbResult<()>;

    async fn get_account_credit_topup(&self, id: u64) -> DbResult<Option<AccountCreditTopup>>;

    /// Mark a top-up paid and credit `credit_amount` to the user's
    /// `credit_currency` balance. Idempotent.
    async fn settle_account_credit_topup(
        &self,
        id: u64,
        credit_currency: &str,
        credit_amount: u64,
    ) -> DbResult<Option<AccountCreditTopup>> {
        self.settle_account_credit_topup_noted(id, credit_currency, credit_amount, None)
            .await
    }

    async fn settle_account_credit_topup_noted(
        &self,
        id: u64,
        credit_currency: &str,
        credit_amount: u64,
        note: Option<&str>,
    ) -> DbResult<Option<AccountCreditTopup>>;

    async fn list_account_credit_topups(
        &self,
        user_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AccountCreditTopup>, u64)>;

    async fn list_unpaid_account_credit_topups(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<AccountCreditTopup>>;

    async fn get_onchain_address_owner(
        &self,
        address: &str,
    ) -> DbResult<Option<OnchainAddressOwner>>;

    async fn list_pending_onchain_address_owners(
        &self,
        user_id: u64,
    ) -> DbResult<Vec<OnchainAddressOwner>>;

    async fn mark_onchain_address_owner_notified(&self, id: u64, outpoint: &str) -> DbResult<bool>;

    async fn credit_onchain_address_owner(
        &self,
        id: u64,
        outpoint: &str,
        amount_msat: u64,
        note: &str,
    ) -> DbResult<Option<u64>>;

    async fn create_scruple_wallet(
        &self,
        company_id: u64,
        seed: &EncryptedString,
        paid_index: u32,
        floor_index: u32,
    ) -> DbResult<bool>;

    async fn get_scruple_wallet(&self, company_id: u64) -> DbResult<Option<ScrupleWallet>>;

    async fn advance_scruple_wallet(
        &self,
        company_id: u64,
        paid_index: u32,
        floor_index: u32,
    ) -> DbResult<()>;

    async fn last_paid_scruple_index(&self, company_id: u64) -> DbResult<Option<u32>>;

    async fn reserve_scruple_index(&self, company_id: u64) -> DbResult<Option<u32>>;

    async fn insert_scruple_address(
        &self,
        company_id: u64,
        derivation_index: u32,
        address: &str,
        reference: &[u8],
    ) -> DbResult<()>;

    async fn set_scruple_quote(&self, address: &str, quote: &ScrupleQuote) -> DbResult<()>;

    async fn get_scruple_address(&self, address: &str) -> DbResult<Option<ScrupleAddress>>;

    async fn list_scruple_addresses(
        &self,
        company_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<ScrupleAddress>, u64)>;

    async fn insert_scruple_deposit(&self, deposit: &ScrupleDeposit) -> DbResult<ScrupleDeposit>;

    async fn get_scruple_deposit(&self, txid: &str, vout: u32) -> DbResult<Option<ScrupleDeposit>>;

    async fn set_scruple_deposit_status(
        &self,
        id: u64,
        status: ScrupleDepositStatus,
    ) -> DbResult<()>;

    async fn list_detected_scruple_deposits(&self, user_id: u64) -> DbResult<Vec<ScrupleDeposit>>;

    async fn list_scruple_deposits(
        &self,
        company_id: u64,
        status: Option<ScrupleDepositStatus>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<ScrupleDeposit>, u64)>;

    // ----- Marketplace (operator-run compute nodes) -----

    /// Get a marketplace operator enrolment by id
    async fn get_marketplace_operator(&self, id: u64) -> DbResult<MarketplaceOperator>;

    /// Get a user's marketplace operator enrolment (one per user)
    async fn get_marketplace_operator_by_user(&self, user_id: u64)
    -> DbResult<MarketplaceOperator>;

    /// List every operator enrolment (used by the payout accrual job)
    async fn list_marketplace_operators(&self) -> DbResult<Vec<MarketplaceOperator>>;

    /// Enrol a user as a marketplace operator, returning the new id
    async fn insert_marketplace_operator(&self, operator: &MarketplaceOperator) -> DbResult<u64>;

    /// Update an operator's payout configuration, rate override or enabled flag.
    /// `user_id` and `created` are immutable and are not written.
    async fn update_marketplace_operator(&self, operator: &MarketplaceOperator) -> DbResult<()>;

    /// Delete an operator enrolment. Fails while the operator still has nodes:
    /// nodes must be drained and removed first, so an enrolment cannot be
    /// deleted out from under running customer VMs.
    async fn delete_marketplace_operator(&self, id: u64) -> DbResult<()>;

    /// Get a marketplace node by id
    async fn get_marketplace_node(&self, id: u64) -> DbResult<MarketplaceNode>;

    /// Get a marketplace node by the TLS certificate fingerprint it registered.
    ///
    /// Used to tell an operator that some other node already serves this
    /// certificate — most often because a node's state directory was copied
    /// when its machine was cloned — instead of failing on a unique index.
    async fn get_marketplace_node_by_tls_fingerprint(
        &self,
        fingerprint: &[u8],
    ) -> DbResult<MarketplaceNode>;

    /// Get the marketplace node terminating `tunnel_id`, if any.
    ///
    /// The tunnel table deliberately records nothing about what a tunnel is
    /// *for*, so realising a peer has to come back this way to find whose guest
    /// addresses belong behind it. `uk_marketplace_node_tunnel` makes the
    /// answer single-valued.
    async fn get_marketplace_node_by_tunnel(
        &self,
        tunnel_id: u64,
    ) -> DbResult<Option<MarketplaceNode>>;

    /// Get the marketplace node whose listing fee is billed by `line_item_id`.
    ///
    /// The back-reference direction matches `vm.subscription_line_item_id`: the
    /// node points at its line item, so this is a lookup, not a join table.
    async fn get_marketplace_node_by_line_item(
        &self,
        line_item_id: u64,
    ) -> DbResult<MarketplaceNode>;

    /// Marketplace nodes attached to any of the given line items, in one query.
    async fn list_marketplace_nodes_by_line_items(
        &self,
        line_item_ids: &[u64],
    ) -> DbResult<Vec<MarketplaceNode>>;

    /// List the nodes belonging to one operator
    async fn list_marketplace_nodes(&self, operator_id: u64) -> DbResult<Vec<MarketplaceNode>>;

    /// Record what a probe found on a node.
    async fn insert_marketplace_node_health(&self, health: &MarketplaceNodeHealth)
    -> DbResult<u64>;

    /// A node's probe history, most recent first.
    ///
    /// Paged at the database, like every other list: a node probed every few
    /// hours for a year is thousands of rows, and an admin reading a trend
    /// wants the last few.
    async fn list_marketplace_node_health(
        &self,
        node_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<MarketplaceNodeHealth>, i64)>;

    /// List every node, optionally filtered to a single status (admin review
    /// queues, placement scans and the SLA sweep all want one status at a time)
    async fn list_all_marketplace_nodes(
        &self,
        status: Option<MarketplaceNodeStatus>,
    ) -> DbResult<Vec<MarketplaceNode>>;

    /// Admin listing of nodes with database-level pagination. Filters combine
    /// with AND and are all optional. Returns `(rows, total_count)` where the
    /// count reflects the filtered set. Newest first, so a review queue shows
    /// the registrations an admin has not seen yet at the top.
    async fn admin_list_marketplace_nodes_paginated(
        &self,
        limit: u64,
        offset: u64,
        status: Option<MarketplaceNodeStatus>,
        operator_id: Option<u64>,
    ) -> DbResult<(Vec<MarketplaceNode>, u64)>;

    /// Admin listing of operator enrolments with database-level pagination.
    async fn admin_list_marketplace_operators_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<MarketplaceOperator>, u64)>;

    /// The host backed by this node, if approval has created one.
    ///
    /// Approval is what creates the host, so this is also how a second approval
    /// is recognised as a repeat rather than allowed to insert a duplicate and
    /// fail on the unique index.
    async fn get_marketplace_node_host(&self, node_id: u64) -> DbResult<Option<VmHost>>;

    /// Register a new node, returning the new id
    async fn insert_marketplace_node(&self, node: &MarketplaceNode) -> DbResult<u64>;

    /// Update a node's name, key, status, trust tier or assigned tunnel.
    /// `operator_id` and
    /// `created` are immutable and are not written: a node cannot change hands,
    /// because its earnings history and its hardware would diverge.
    async fn update_marketplace_node(&self, node: &MarketplaceNode) -> DbResult<()>;

    /// Record control-channel contact from a node. Separate from
    /// [`update_marketplace_node`] because it runs on every heartbeat and must
    /// not race with an admin editing the same row.
    async fn touch_marketplace_node(&self, id: u64, seen: DateTime<Utc>) -> DbResult<()>;

    /// Delete a node. Fails while a `vm_host` still references it.
    async fn delete_marketplace_node(&self, id: u64) -> DbResult<()>;

    // ----- Tunnels -----

    /// Get an assigned tunnel by id
    async fn get_tunnel(&self, id: u64) -> DbResult<Tunnel>;

    /// Get a tunnel by the peer's public key. This is how a route server
    /// resolves an incoming handshake to an allocation.
    async fn get_tunnel_by_peer_pubkey(&self, peer_pubkey: &[u8]) -> DbResult<Tunnel>;

    /// List every tunnel
    async fn list_tunnels(&self) -> DbResult<Vec<Tunnel>>;

    /// List the tunnels owned by one user. Ownership is not a type: this
    /// returns whatever that account owns, whichever table links to it.
    async fn list_tunnels_for_user(&self, user_id: u64) -> DbResult<Vec<Tunnel>>;

    /// Allocate a tunnel, returning the new id
    async fn insert_tunnel(&self, tunnel: &Tunnel) -> DbResult<u64>;

    /// Update a tunnel's routing and peer details. `user_id` and `created` are
    /// immutable and are not written: moving an allocation to another owner
    /// would hand one tenant's addresses and key to another.
    async fn update_tunnel(&self, tunnel: &Tunnel) -> DbResult<()>;

    /// Delete a tunnel, releasing its addresses and key back to the pool. Fails
    /// while a marketplace node still references it.
    async fn delete_tunnel(&self, id: u64) -> DbResult<()>;

    // ----- Tunnel pools -----

    /// Get a tunnel pool by id
    async fn get_tunnel_pool(&self, id: u64) -> DbResult<TunnelPool>;

    /// List tunnel pools, optionally only those a region's nodes may be
    /// allocated from. The allocator asks by region; the admin UI asks for all.
    async fn list_tunnel_pools(&self, region_id: Option<u64>) -> DbResult<Vec<TunnelPool>>;

    /// List the tunnels carved out of one pool. This is what the allocator
    /// subtracts from the pool's blocks to find a free link, so it must return
    /// every allocation, enabled or not — a disabled tunnel still owns its
    /// addresses.
    async fn list_tunnels_in_pool(&self, pool_id: u64) -> DbResult<Vec<Tunnel>>;

    /// Admin listing of tunnel pools with database-level pagination, optionally
    /// filtered to one region. Returns `(rows, total_count)` for the filtered
    /// set.
    async fn admin_list_tunnel_pools_paginated(
        &self,
        limit: u64,
        offset: u64,
        region_id: Option<u64>,
    ) -> DbResult<(Vec<TunnelPool>, u64)>;

    /// Create a tunnel pool, returning the new id
    async fn insert_tunnel_pool(&self, pool: &TunnelPool) -> DbResult<u64>;

    /// Update a pool. `router_id` and `created` are immutable and are not
    /// written: moving a pool to another route server would leave every tunnel
    /// carved from it pointing at an interface that does not exist there.
    async fn update_tunnel_pool(&self, pool: &TunnelPool) -> DbResult<()>;

    /// Delete a pool. Fails while any tunnel is still carved out of it.
    async fn delete_tunnel_pool(&self, id: u64) -> DbResult<()>;

    /// Record that this interface's desired state has changed, and return the
    /// new generation.
    ///
    /// Its own method rather than a field on [`Self::update_tunnel_pool`]
    /// because most of what moves an interface is not an edit to its row: a
    /// device registered, a plan lapsed, a service linked. A caller changing
    /// the MTU should not be able to state a generation at all, let alone an
    /// older one.
    async fn bump_tunnel_pool_generation(&self, id: u64) -> DbResult<u64>;

    // ----- IP providers -----

    async fn list_ip_providers(&self) -> DbResult<Vec<IpProvider>>;
    async fn get_ip_provider(&self, id: u64) -> DbResult<IpProvider>;
    async fn get_ip_provider_by_name(&self, name: &str) -> DbResult<Option<IpProvider>>;
    async fn insert_ip_provider(&self, provider: &IpProvider) -> DbResult<u64>;
    async fn update_ip_provider(&self, provider: &IpProvider) -> DbResult<()>;
    /// Refused while orders reference the provider, so the audit trail keeps its subject.
    async fn delete_ip_provider(&self, id: u64) -> DbResult<()>;
    async fn list_ip_provider_regions(
        &self,
        provider_id: Option<u64>,
        region_id: Option<u64>,
    ) -> DbResult<Vec<IpProviderRegion>>;
    async fn get_ip_provider_region(&self, id: u64) -> DbResult<IpProviderRegion>;
    async fn insert_ip_provider_region(&self, rule: &IpProviderRegion) -> DbResult<u64>;
    async fn update_ip_provider_region(&self, rule: &IpProviderRegion) -> DbResult<()>;
    async fn delete_ip_provider_region(&self, id: u64) -> DbResult<()>;

    // ----- VMs waiting for an IP -----

    async fn get_vm_ip_wait(&self, vm_id: u64) -> DbResult<Option<VmIpWait>>;
    async fn insert_vm_ip_wait(&self, wait: &VmIpWait) -> DbResult<u64>;
    /// Oldest first.
    async fn list_vm_ip_waits(&self, region_id: Option<u64>) -> DbResult<Vec<VmIpWait>>;
    async fn set_vm_ip_wait_order(&self, vm_id: u64, ip_order_id: Option<u64>) -> DbResult<()>;
    async fn set_vm_ip_wait_released(&self, vm_id: u64, released: bool) -> DbResult<()>;
    async fn delete_vm_ip_wait(&self, vm_id: u64) -> DbResult<()>;

    async fn insert_vm_migration(&self, migration: &VmMigration) -> DbResult<u64>;
    async fn update_vm_migration(&self, migration: &VmMigration) -> DbResult<()>;
    async fn get_active_vm_migration(&self, vm_id: u64) -> DbResult<Option<VmMigration>>;
    async fn list_vm_migrations(&self, vm_id: u64) -> DbResult<Vec<VmMigration>>;
    async fn list_open_vm_migrations(&self) -> DbResult<Vec<VmMigration>>;

    // ----- On-demand IP orders -----

    async fn insert_ip_order(&self, order: &IpOrder) -> DbResult<u64>;
    async fn get_ip_order(&self, id: u64) -> DbResult<IpOrder>;
    async fn get_ip_order_by_key(&self, key: &str) -> DbResult<Option<IpOrder>>;
    async fn update_ip_order(&self, order: &IpOrder) -> DbResult<()>;
    /// Raise the quantity of an order that has not been approved yet. Returns
    /// whether it was raised, which it only is while the order is still
    /// awaiting approval and the new quantity is larger.
    async fn grow_ip_order_quantity(&self, id: u64, quantity: u32) -> DbResult<bool>;
    /// Move an order between states only if it is still in `from`. Returns
    /// whether this caller made the move, which is what stops two workers
    /// both buying the same order.
    async fn transition_ip_order(
        &self,
        id: u64,
        from: IpOrderState,
        to: IpOrderState,
    ) -> DbResult<bool>;
    async fn list_ip_orders(
        &self,
        state: Option<IpOrderState>,
        region_id: Option<u64>,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpOrder>, u64)>;
    /// Total cost of orders that have committed money (ordering, ordered or
    /// delivered) at or after `since`, in `currency`.
    async fn sum_ip_order_cost_since(&self, since: DateTime<Utc>, currency: &str) -> DbResult<u64>;
    async fn transform_column_batch(
        &self,
        table: &str,
        id_expr: &str,
        column: &str,
        skip_prefix: &str,
        limit: u64,
        transform: &(dyn for<'a> Fn(&'a str) -> anyhow::Result<Option<String>> + Send + Sync),
    ) -> DbResult<u64>;
    async fn append_audit(&self, entry: NewAuditEntry) -> DbResult<AuditEntry>;
    async fn list_audit(
        &self,
        filter: &AuditFilter,
        limit: u64,
        offset: u64,
    ) -> DbResult<Vec<AuditEntry>>;
    /// Truncate the stored IP on audit rows older than `days` to /24 (IPv4) or /48 (IPv6).
    /// The row hash covers the truncated form, so the chain stays valid. Returns rows changed.
    async fn truncate_audit_ips(&self, days: u32) -> DbResult<u64>;
    async fn audit_range(&self, after_id: u64, limit: u64) -> DbResult<Vec<AuditEntry>>;
    async fn insert_ip_order_audit(
        &self,
        ip_order_id: u64,
        event: &str,
        detail: Option<&str>,
        actor_user_id: Option<u64>,
    ) -> DbResult<u64>;
    async fn list_ip_order_audit(&self, ip_order_id: u64) -> DbResult<Vec<IpOrderAudit>>;
    async fn insert_ip_order_range(
        &self,
        ip_order_id: u64,
        ip_range_id: u64,
        cidr: &str,
    ) -> DbResult<u64>;
    async fn list_ip_order_ranges_for_order(&self, ip_order_id: u64)
    -> DbResult<Vec<IpOrderRange>>;
    async fn list_ip_order_ranges(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<IpOrderRange>, u64)>;
    async fn get_ip_order_range_by_range(&self, ip_range_id: u64)
    -> DbResult<Option<IpOrderRange>>;
    async fn mark_ip_order_range_released(&self, id: u64) -> DbResult<()>;
    async fn insert_ip_range(&self, range: &IpRange) -> DbResult<u64>;
    async fn get_ip_range_by_cidr(&self, cidr: &str) -> DbResult<Option<IpRange>>;
    async fn set_ip_range_enabled(&self, id: u64, enabled: bool) -> DbResult<()>;

    // ----- VM add-ons -----

    async fn list_vm_addon_prices(
        &self,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<VmAddonPrice>, u64)>;
    async fn get_vm_addon_price(&self, id: u64) -> DbResult<VmAddonPrice>;
    async fn get_vm_addon_price_for_region(
        &self,
        region_id: u64,
        kind: VmAddonKind,
    ) -> DbResult<Option<VmAddonPrice>>;
    async fn insert_vm_addon_price(&self, price: &VmAddonPrice) -> DbResult<u64>;
    async fn update_vm_addon_price(&self, price: &VmAddonPrice) -> DbResult<()>;
    async fn delete_vm_addon_price(&self, id: u64) -> DbResult<()>;

    async fn list_vm_addons(&self, vm_id: u64) -> DbResult<Vec<VmAddon>>;
    async fn get_vm_addon_by_line_item(&self, line_item_id: u64) -> DbResult<Option<VmAddon>>;
    async fn set_vm_addon(
        &self,
        vm_id: u64,
        kind: VmAddonKind,
        quantity: u32,
        amount: u64,
        name: &str,
    ) -> DbResult<VmAddon>;

    // ----- VPN -----

    /// Get a VPN service by id
    async fn get_vpn_service(&self, id: u64) -> DbResult<VpnService>;

    /// List VPN services. `enabled_only` restricts to those still selling.
    async fn list_vpn_services(&self, enabled_only: bool) -> DbResult<Vec<VpnService>>;

    /// Create a VPN service, returning the new id
    async fn insert_vpn_service(&self, service: &VpnService) -> DbResult<u64>;

    /// Update a service's price, DNS, default limit and enabled flag.
    /// `company_id` and `created` are immutable and are not written: moving a
    /// service to another company would leave every plan sold on it booked
    /// against a company that no longer owns it.
    async fn update_vpn_service(&self, service: &VpnService) -> DbResult<()>;

    /// Delete a service. Fails while any interface terminates it or any plan is
    /// allocated from it.
    async fn delete_vpn_service(&self, id: u64) -> DbResult<()>;

    /// The service a tunnel pool terminates, if any.
    ///
    /// `None` is a marketplace pool: it carves point-to-point links out of its
    /// own block and terminates one peer per node, exactly as before VPNs
    /// existed. This is the only thing that distinguishes the two, because the
    /// pool itself does not record what it is for.
    async fn get_vpn_service_for_pool(&self, tunnel_pool_id: u64) -> DbResult<Option<VpnService>>;

    /// The interfaces terminating a service, in pool id order. Every one of
    /// them carries the same device peer set.
    async fn list_vpn_service_pools(&self, vpn_service_id: u64) -> DbResult<Vec<TunnelPool>>;

    /// Make a pool terminate a service. Replaces any existing link for that
    /// pool, since an interface terminates at most one.
    ///
    /// Fails if the pool's block differs from that of the service's other
    /// pools. Every interface on a service shares one block, because a device
    /// holds one address in every region; a pool carrying a different block
    /// would route a subset of the devices and black-hole the rest.
    async fn link_vpn_service_pool(&self, vpn_service_id: u64, tunnel_pool_id: u64)
    -> DbResult<()>;

    /// Stop a pool terminating anything, returning it to a plain tunnel pool.
    async fn unlink_vpn_service_pool(&self, tunnel_pool_id: u64) -> DbResult<()>;

    /// Get a VPN plan by id
    /// List VPN plans across accounts, newest first, for administration.
    ///
    /// Filtered rather than listed whole because a plan is only ever looked at
    /// for a reason: one customer, or one service being wound down.
    async fn admin_list_vpn_subscriptions_filtered(
        &self,
        limit: u64,
        offset: u64,
        user_id: Option<u64>,
        vpn_service_id: Option<u64>,
    ) -> DbResult<(Vec<VpnSubscription>, u64)>;

    async fn get_vpn_subscription(&self, id: u64) -> DbResult<VpnSubscription>;

    /// Get the VPN plan for an account, if it has ever had one.
    ///
    /// `None` rather than an error because "this user has no plan" is the
    /// ordinary case on every request from everybody who has not bought one.
    async fn get_vpn_subscription_for_user(
        &self,
        user_id: u64,
    ) -> DbResult<Option<VpnSubscription>>;

    /// Get the VPN plan billed by a line item, if any. This is how a settled
    /// payment is resolved back to the plan it paid for.
    async fn get_vpn_subscription_by_line_item(
        &self,
        subscription_line_item_id: u64,
    ) -> DbResult<Option<VpnSubscription>>;

    /// Create a VPN plan, returning the new id
    async fn insert_vpn_subscription(&self, sub: &VpnSubscription) -> DbResult<u64>;

    /// Update a plan's current line item. `user_id`, `vpn_service_id` and
    /// `created` are immutable and are not written: moving a plan to another
    /// service would strand every device's address.
    async fn update_vpn_subscription(&self, sub: &VpnSubscription) -> DbResult<()>;

    /// Permanently remove a plan, along with every device on it and each
    /// device's tunnel.
    ///
    /// This is for a plan that was never paid for, which by definition was
    /// never configured on a route server. A lapsed plan is *kept*, devices and
    /// all, so that a returning customer only has to pay again — see the module
    /// docs on `subscription::vpn`.
    async fn delete_vpn_subscription(&self, id: u64) -> DbResult<()>;

    /// Get a device by id
    async fn get_vpn_device(&self, id: u64) -> DbResult<VpnDevice>;

    /// Get a device by its public key. This is how a route server's observed
    /// peer is resolved back to what it should be.
    async fn get_vpn_device_by_pubkey(&self, peer_pubkey: &[u8]) -> DbResult<Option<VpnDevice>>;

    /// List the devices on one plan, in slot order. Includes disabled ones: a
    /// disabled device still owns its slot and its address.
    async fn list_vpn_devices(&self, vpn_subscription_id: u64) -> DbResult<Vec<VpnDevice>>;

    /// Every peer allocated from a service, whatever its billing state.
    ///
    /// The allocator's view, not the route server's: a disabled or unpaid
    /// device still owns its address, and reissuing it would deliver one
    /// customer's traffic to another the moment the first one paid again.
    async fn list_vpn_tunnels_in_service(&self, vpn_service_id: u64) -> DbResult<Vec<Tunnel>>;

    /// Every peer **this interface** should carry: the rows allocated to this
    /// pool, enabled, on a plan whose subscription is paid and unexpired.
    ///
    /// Keyed on the pool rather than the service because a device now has one
    /// peer per interface, so the pool already selects its own. What it cannot
    /// select on its own is billing: a lapsed customer's rows still exist and
    /// still own their addresses, and this is where suspension is applied. That
    /// is why the planner cannot simply call `list_tunnels_in_pool`.
    ///
    /// One query rather than a walk over plans, because this runs on every
    /// reconcile of every pool and the peer set is the whole customer base.
    async fn list_active_vpn_tunnels_in_pool(&self, tunnel_pool_id: u64) -> DbResult<Vec<Tunnel>>;

    /// A device's peers: one per interface its service terminates, all holding
    /// the same key and the same addresses.
    ///
    /// Identical by construction, so a caller that only wants the key or the
    /// address -- rendering a config, showing a device in an admin list -- can
    /// take the first and be right.
    async fn list_vpn_device_tunnels(&self, vpn_device_id: u64) -> DbResult<Vec<Tunnel>>;

    /// The prefixes routed behind each of `tunnel_ids`.
    ///
    /// Batched because the planner needs them for every peer on a pool, and a
    /// query per peer is what made the marketplace guest lookup a storm once
    /// the peer set was the whole customer base.
    async fn list_tunnel_routes(&self, tunnel_ids: &[u64]) -> DbResult<Vec<TunnelRoute>>;

    /// Make the prefixes behind `tunnel_id` exactly `prefixes`.
    ///
    /// Declarative, and recomputed before a reconcile rather than written at
    /// each point a route changes: a missed write would black-hole a customer
    /// until somebody noticed, while a recompute is self-correcting.
    async fn replace_tunnel_routes(&self, tunnel_id: u64, prefixes: &[String]) -> DbResult<()>;

    /// Register a device **and its peers**, returning the new id.
    ///
    /// One `tunnel` per interface the plan's service terminates, each carrying
    /// `peer`'s key and addresses, plus the link rows joining them to the
    /// device. In one transaction, because a device whose peers appeared on
    /// some interfaces and not others is a customer whose VPN works in some
    /// regions and not others, with nothing to indicate why.
    ///
    /// The caller claims the slot; `uk_vpn_device_slot` is what makes the limit
    /// unforgeable under concurrent registrations, and
    /// `uk_tunnel_pool_address4`/`6` do the same for addresses within an
    /// interface.
    async fn insert_vpn_device_with_peers(
        &self,
        device: &VpnDevice,
        peer: &VpnPeerTemplate,
    ) -> DbResult<u64>;

    /// Update a device's label. `vpn_subscription_id`, `slot` and `created` are
    /// immutable and are not written: the peers behind a device are what the
    /// customer's configs point at.
    async fn update_vpn_device(&self, device: &VpnDevice) -> DbResult<()>;

    /// Delete a device, releasing its slot and every address it held.
    ///
    /// Its peers go with it, in one transaction and in foreign-key order. A
    /// tunnel left behind is a key still configured on a route server after
    /// LNVPS has forgotten it exists, which is the one failure that matters
    /// when a device is revoked.
    async fn delete_vpn_device(&self, id: u64) -> DbResult<()>;

    // ----- App catalog -----

    /// List catalog apps. When `enabled_only` is set, only apps offered in the
    /// catalog are returned (for the customer-facing listing).
    async fn list_apps(&self, enabled_only: bool) -> DbResult<Vec<App>>;
    /// Admin listing of catalog apps with database-level pagination. Filters are
    /// optional and combine with AND: `enabled` filters on the catalog flag,
    /// `search` is a case-insensitive substring match against name, display name
    /// and description. Returns `(rows, total_count)` where the count reflects
    /// the filtered set. `app` has no soft-delete, so there is nothing to
    /// include or exclude beyond `enabled`.
    async fn admin_list_apps_filtered(
        &self,
        limit: u64,
        offset: u64,
        enabled: Option<bool>,
        search: Option<&str>,
    ) -> DbResult<(Vec<App>, u64)>;
    async fn get_app(&self, id: u64) -> DbResult<App>;
    async fn get_app_by_name(&self, name: &str) -> DbResult<App>;
    async fn insert_app(&self, app: &App) -> DbResult<u64>;
    async fn update_app(&self, app: &App) -> DbResult<()>;
    async fn delete_app(&self, id: u64) -> DbResult<()>;

    // ----- App tags -----

    /// The whole tag vocabulary, ordered by slug so a chip row or facet bar is
    /// stable across renders.
    async fn list_app_tags(&self) -> DbResult<Vec<AppTag>>;
    /// The vocabulary with the number of **enabled** apps carrying each tag.
    ///
    /// The count is what lets a frontend render a facet bar, and decide not to
    /// generate a landing page for a tag with one app behind it, without first
    /// fetching every app. Disabled apps are excluded because they are not in
    /// the public catalog, so counting them would advertise results a visitor
    /// cannot see.
    async fn list_app_tags_with_counts(&self) -> DbResult<Vec<(AppTag, u64)>>;
    async fn get_app_tag(&self, id: u64) -> DbResult<AppTag>;
    async fn get_app_tag_by_slug(&self, slug: &str) -> DbResult<AppTag>;
    async fn insert_app_tag(&self, tag: &AppTag) -> DbResult<u64>;
    async fn update_app_tag(&self, tag: &AppTag) -> DbResult<()>;
    /// Delete a tag, cascading its assignments. Returns how many assignments
    /// went with it — deleting a tag silently untags apps, so the caller needs
    /// to be able to say what it just did.
    async fn delete_app_tag(&self, id: u64) -> DbResult<u64>;
    /// Tags for many apps in one query, as `(app_id, tag)` pairs ordered by
    /// `app_id` then `slug`.
    ///
    /// Bulk by construction: the catalog listing maps every enabled app in one
    /// pass, so a per-app lookup here would be an N+1. An empty `app_ids`
    /// returns empty without touching the database.
    async fn list_app_tag_assignments(&self, app_ids: &[u64]) -> DbResult<Vec<(u64, AppTag)>>;
    /// Replace an app's tag set with exactly `tag_ids`. Adds what is missing
    /// and removes what is no longer listed; an empty slice clears the set.
    async fn set_app_tags(&self, app_id: u64, tag_ids: &[u64]) -> DbResult<()>;

    // ----- App clusters -----

    /// List app clusters. When `enabled_only` is set, only clusters that accept
    /// new deployments are returned.
    async fn list_app_clusters(&self, enabled_only: bool) -> DbResult<Vec<AppCluster>>;
    /// Admin listing of app clusters with database-level pagination. Filters are
    /// optional and combine with AND: `enabled` filters on the accepting-new-
    /// deployments flag, `region_id` restricts to one region, `search` is a
    /// case-insensitive substring match against name and ingress domain. Returns
    /// `(rows, total_count)`. `app_cluster` has no soft-delete.
    async fn admin_list_app_clusters_filtered(
        &self,
        limit: u64,
        offset: u64,
        enabled: Option<bool>,
        region_id: Option<u64>,
        search: Option<&str>,
    ) -> DbResult<(Vec<AppCluster>, u64)>;
    async fn get_app_cluster(&self, id: u64) -> DbResult<AppCluster>;
    async fn insert_app_cluster(&self, cluster: &AppCluster) -> DbResult<u64>;
    async fn update_app_cluster(&self, cluster: &AppCluster) -> DbResult<()>;
    async fn delete_app_cluster(&self, id: u64) -> DbResult<()>;

    // ----- App deployments -----

    /// List a user's app deployments (excludes soft-deleted rows).
    async fn list_user_app_deployments(&self, user_id: u64) -> DbResult<Vec<AppDeployment>>;
    /// List every non-deleted app deployment (used by the operator to reconcile).
    async fn list_all_app_deployments(&self) -> DbResult<Vec<AppDeployment>>;
    /// Admin listing of app deployments with database-level pagination and
    /// filtering (see [`AppDeploymentFilter`]). Returns `(rows, total_count)`
    /// where the count reflects the filtered set.
    async fn admin_list_app_deployments_filtered(
        &self,
        limit: u64,
        offset: u64,
        filter: &AppDeploymentFilter,
    ) -> DbResult<(Vec<AppDeployment>, u64)>;
    async fn get_app_deployment(&self, id: u64) -> DbResult<AppDeployment>;
    /// Resolve the deployment billed by a given subscription line item.
    async fn get_app_deployment_by_line_item(&self, line_item_id: u64) -> DbResult<AppDeployment>;

    /// App deployments attached to any of the given line items, in one query.
    async fn list_app_deployments_by_line_items(
        &self,
        line_item_ids: &[u64],
    ) -> DbResult<Vec<AppDeployment>>;
    /// Find a non-deleted deployment by its `name` on a given cluster, if any.
    /// Used to enforce unique deployment names per cluster (the name becomes the
    /// ingress hostname subdomain, so duplicates would collide).
    async fn find_app_deployment_by_cluster_name(
        &self,
        cluster_id: u64,
        name: &str,
    ) -> DbResult<Option<AppDeployment>>;
    async fn find_app_deployment_by_custom_domain(
        &self,
        domain: &str,
    ) -> DbResult<Option<AppDeployment>>;
    async fn insert_app_deployment(&self, deployment: &AppDeployment) -> DbResult<u64>;
    async fn update_app_deployment(&self, deployment: &AppDeployment) -> DbResult<()>;
    /// Mark a deployment's custom domain as observed resolving to us, which is
    /// what releases it from being held.
    ///
    /// One field on its own for the same reason as the usage writers: the
    /// operator holds a row copy read at the top of the pass, and writing the
    /// whole row back would undo an edit the customer made in between.
    async fn set_app_deployment_custom_domain_verified(&self, id: u64) -> DbResult<()>;

    /// Record (or clear) the public L4 port allocated to a deployment. Kept
    /// apart from [`Self::update_app_deployment`] so a status write-back made
    /// from a stale copy of the row cannot overwrite an allocation.
    async fn set_app_deployment_public_port(&self, id: u64, port: Option<u16>) -> DbResult<()>;
    /// Record the usage the cluster last reported for a deployment, stamping
    /// the observation time.
    ///
    /// Separate from [`Self::update_app_deployment`] on purpose: usage is
    /// written by the operator every reconcile while the API writes the rest of
    /// the row from a copy it read earlier, so folding the two together would
    /// let each overwrite the other's field with a stale value.
    async fn update_app_deployment_usage(
        &self,
        id: u64,
        cpu_milli: u32,
        memory_bytes: u64,
        storage_bytes: Option<u64>,
    ) -> DbResult<()>;
    /// Replace a deployment's per-service and per-volume usage with this
    /// observation.
    ///
    /// Wholesale replacement, not a merge: a service or volume dropped from the
    /// compose must stop being reported rather than sit at its last reading
    /// forever.
    async fn replace_app_deployment_usage_breakdown(
        &self,
        id: u64,
        services: &[AppDeploymentServiceUsage],
        volumes: &[AppDeploymentVolumeUsage],
    ) -> DbResult<()>;
    /// Per-service and per-volume usage for a set of deployments, empty for any
    /// deployment nothing has been observed for.
    ///
    /// Takes a set rather than one id so a listing costs two queries instead of
    /// two per row; callers group the rows by `deployment_id`.
    async fn list_app_deployment_usage_breakdown(
        &self,
        ids: &[u64],
    ) -> DbResult<(
        Vec<AppDeploymentServiceUsage>,
        Vec<AppDeploymentVolumeUsage>,
    )>;
    /// A deployment's backups, newest first, excluding deleted ones.
    async fn list_app_deployment_backups(
        &self,
        deployment_id: u64,
    ) -> DbResult<Vec<AppDeploymentBackup>>;
    async fn list_app_deployment_backups_paginated(
        &self,
        deployment_id: u64,
        limit: u64,
        offset: u64,
    ) -> DbResult<(Vec<AppDeploymentBackup>, u64)>;
    /// One backup by id. Callers check ownership through its deployment.
    async fn get_app_deployment_backup(&self, id: u64) -> DbResult<AppDeploymentBackup>;
    /// Record a backup artifact; returns its id. `id` on the input is ignored.
    async fn insert_app_deployment_backup(&self, backup: &AppDeploymentBackup) -> DbResult<u64>;
    /// Write back progress: state, object key, size, message and timestamps.
    /// Everything else on the row is immutable once recorded.
    async fn update_app_deployment_backup(&self, backup: &AppDeploymentBackup) -> DbResult<()>;
    /// Backups still owing work (pending or running) across one cluster's
    /// deployments — the operator's sweep, which is scoped to its own cluster
    /// because only that operator can create the Jobs.
    async fn list_active_app_deployment_backups(
        &self,
        cluster_id: u64,
    ) -> DbResult<Vec<AppDeploymentBackup>>;
    /// When the last *scheduled* run for a deployment started, so the operator
    /// can tell whether the next one is due. `None` when the schedule has never
    /// run. Customer-requested runs are excluded on purpose: an on-demand
    /// backup must not silently cancel the automatic one.
    async fn last_scheduled_app_deployment_backup(
        &self,
        deployment_id: u64,
    ) -> DbResult<Option<DateTime<Utc>>>;
    /// Soft-delete a backup (sets `deleted = 1`). The row outlives the object
    /// so a pruned backup cannot be listed again while its object is still
    /// being removed.
    async fn delete_app_deployment_backup(&self, id: u64) -> DbResult<()>;
    /// Soft-delete a deployment (sets `deleted = 1`); the operator tears down
    /// the Kubernetes resources on its next reconcile.
    async fn delete_app_deployment(&self, id: u64) -> DbResult<()>;
    /// Permanently remove a deployment and its billing records (subscription,
    /// line items and payment history) in one transaction. The billing rows are
    /// kept if the subscription still bills another resource.
    ///
    /// Kubernetes teardown is unaffected: the operator garbage-collects any
    /// `app-{id}` namespace whose deployment is no longer in its active set, and
    /// a purged row is absent from that set exactly like a soft-deleted one.
    async fn hard_delete_app_deployment(&self, id: u64) -> DbResult<()>;
}

/// Super trait that combines all database functionality based on enabled features
#[cfg(all(feature = "admin", feature = "nostr-domain"))]
#[async_trait]
pub trait LNVpsDb: LNVpsDbBase + AdminDb + LNVPSNostrDb + Send + Sync {}

#[cfg(all(feature = "admin", not(feature = "nostr-domain")))]
#[async_trait]
pub trait LNVpsDb: LNVpsDbBase + AdminDb + Send + Sync {}

#[cfg(all(not(feature = "admin"), feature = "nostr-domain"))]
#[async_trait]
pub trait LNVpsDb: LNVpsDbBase + LNVPSNostrDb + Send + Sync {}

#[cfg(all(not(feature = "admin"), not(feature = "nostr-domain")))]
#[async_trait]
pub trait LNVpsDb: LNVpsDbBase + Send + Sync {}

// Blanket implementations for each feature combination
#[cfg(all(feature = "admin", feature = "nostr-domain"))]
impl<T> LNVpsDb for T where T: LNVpsDbBase + AdminDb + LNVPSNostrDb + Send + Sync {}

#[cfg(all(feature = "admin", not(feature = "nostr-domain")))]
impl<T> LNVpsDb for T where T: LNVpsDbBase + AdminDb + Send + Sync {}

#[cfg(all(not(feature = "admin"), feature = "nostr-domain"))]
impl<T> LNVpsDb for T where T: LNVpsDbBase + LNVPSNostrDb + Send + Sync {}

#[cfg(all(not(feature = "admin"), not(feature = "nostr-domain")))]
impl<T> LNVpsDb for T where T: LNVpsDbBase + Send + Sync {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_optional_row_keeps_real_errors() {
        assert_eq!(DbResult::Ok(1).optional_row().unwrap(), Some(1));
        let missing: DbResult<u8> = Err(DbError::row_not_found());
        assert_eq!(missing.optional_row().unwrap(), None);
        let failed: DbResult<u8> = Err(DbError::SqlxError(sqlx::Error::PoolClosed));
        assert!(failed.optional_row().is_err());
    }

    #[test]
    fn test_is_row_not_found() {
        assert!(DbError::SqlxError(sqlx::Error::RowNotFound).is_row_not_found());
        assert!(DbError::row_not_found().is_row_not_found());
        assert!(!DbError::Unknown.is_row_not_found());
        assert!(!DbError::SqlxError(sqlx::Error::PoolClosed).is_row_not_found());
    }

    #[test]
    fn test_webauthn_pubkey_stable_and_distinct() {
        // Deterministic for the same handle.
        let a = webauthn_pubkey("11111111-2222-3333-4444-555555555555");
        let b = webauthn_pubkey("11111111-2222-3333-4444-555555555555");
        assert_eq!(a, b);
        // Different handles differ.
        assert_ne!(a, webauthn_pubkey("00000000-0000-0000-0000-000000000000"));
        // Namespaced away from oauth identities sharing the same string.
        assert_ne!(
            a,
            oauth_pubkey("webauthn", "11111111-2222-3333-4444-555555555555")
        );
    }

    #[test]
    fn test_account_type_display() {
        assert_eq!(model::AccountType::Nostr.to_string(), "nostr");
        assert_eq!(model::AccountType::OAuth.to_string(), "oauth");
        assert_eq!(model::AccountType::Webauthn.to_string(), "webauthn");
    }

    #[test]
    fn test_hash_verify_token() {
        // Deterministic and lowercase-hex SHA-256.
        let h = hash_verify_token("012345");
        assert_eq!(h.len(), 64);
        assert_eq!(h, hash_verify_token("012345"));
        assert!(
            h.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        // Different input -> different hash.
        assert_ne!(h, hash_verify_token("012346"));
        // Known vector: SHA-256("012345").
        assert_eq!(
            h,
            "2224512ef44a62e580bb1c0dcb33aff688f4e7da8a488aeb4e7ca402c5cacf45".to_string()
        );
    }
}
