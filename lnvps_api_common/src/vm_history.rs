use anyhow::{Result, bail};
use chrono::Utc;
use lnvps_db::{LNVpsDb, Vm, VmHistory, VmHistoryActionType};
use payments_rs::currency::{Currency, CurrencyAmount};
use serde_json::{Value, json};
use std::str::FromStr;
use std::sync::Arc;

fn serialize_json_to_bytes(value: Option<Value>) -> Option<Vec<u8>> {
    value.and_then(|v| serde_json::to_vec(&v).ok())
}

/// Format a timestamp the way it is shown to customers in history entries.
fn format_time(time: chrono::DateTime<Utc>) -> String {
    time.format("%-d %B %Y at %H:%M UTC").to_string()
}

/// Turn a plain count into a phrase with a correctly pluralised unit,
/// e.g. `1 day` / `7 days`.
fn plural(count: u64, unit: &str) -> String {
    if count == 1 {
        format!("{count} {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

/// Render a duration in the largest sensible whole unit, so a customer reads
/// "30 days added" rather than "2592000 seconds added".
fn format_duration(seconds: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;

    if seconds >= DAY {
        let days = seconds / DAY;
        let hours = (seconds % DAY) / HOUR;
        if hours > 0 {
            format!("{} {}", plural(days, "day"), plural(hours, "hour"))
        } else {
            plural(days, "day")
        }
    } else if seconds >= HOUR && seconds.is_multiple_of(HOUR) {
        plural(seconds / HOUR, "hour")
    } else if seconds >= MINUTE && seconds.is_multiple_of(MINUTE) {
        plural(seconds / MINUTE, "minute")
    } else {
        plural(seconds, "second")
    }
}

/// Format a money amount the way it is shown on invoices.
fn format_amount(amount: u64, currency: &str) -> String {
    let parsed = Currency::from_str(currency).unwrap_or(Currency::BTC);
    CurrencyAmount::from_u64(parsed, amount).to_string()
}

/// Append `(reason: ...)` to a sentence when a reason was supplied.
fn with_reason(text: String, reason: Option<&str>) -> String {
    match reason {
        Some(r) if !r.trim().is_empty() => format!("{text} (reason: {})", r.trim()),
        _ => text,
    }
}

#[derive(Clone)]
pub struct VmHistoryLogger {
    db: Arc<dyn LNVpsDb>,
}

impl VmHistoryLogger {
    pub fn new(db: Arc<dyn LNVpsDb>) -> Self {
        Self { db }
    }

    async fn store(&self, history: &VmHistory) -> Result<u64> {
        let id = self.db.insert_vm_history(history).await?;
        let entry = lnvps_db::NewAuditEntry::new(
            if history.initiated_by_user.is_some() {
                "user"
            } else {
                "system"
            },
            history.initiated_by_user,
            &format!(
                "vm.history.{}",
                history.action_type.to_string().to_lowercase()
            ),
        )
        .target("vm", history.vm_id);
        if let Err(e) = crate::record_audit(self.db.as_ref(), entry).await {
            log::warn!("vm history {id} not mirrored to the audit log: {}", e.error);
        }
        Ok(id)
    }

    pub async fn log_vm_created(
        &self,
        vm: &Vm,
        initiated_by_user: Option<u64>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let vm_state = json!({
            "host_id": vm.host_id,
            "user_id": vm.user_id,
            "image_id": vm.image_id,
            "template_id": vm.template_id,
            "custom_template_id": vm.custom_template_id,
            "ssh_key_id": vm.ssh_key_id,
            "disk_id": vm.disk_id,
            "mac_address": vm.mac_address,
            "ref_code": vm.ref_code
        });

        let history = VmHistory {
            id: 0, // Will be set by database
            vm_id: vm.id,
            action_type: VmHistoryActionType::Created,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: serialize_json_to_bytes(Some(vm_state)),
            metadata: serialize_json_to_bytes(metadata),
            description: Some(match self.image_name(vm.image_id).await {
                Some(image) => format!("VM created running {image}"),
                None => "VM created".to_string(),
            }),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_started(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Started,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(metadata),
            description: Some("VM started".to_string()),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_stopped(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Stopped,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(metadata),
            description: Some("VM stopped".to_string()),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_snapshot(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        action_type: VmHistoryActionType,
        snapshot: &str,
    ) -> Result<()> {
        let description = match action_type {
            VmHistoryActionType::SnapshotCreated => format!("Snapshot {snapshot} created"),
            VmHistoryActionType::SnapshotRestored => format!(
                "VM restored to snapshot {snapshot}, the disk is as it was when it was taken"
            ),
            VmHistoryActionType::SnapshotDeleted => format!("Snapshot {snapshot} deleted"),
            _ => bail!("{action_type} is not a snapshot action"),
        };
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(Some(json!({"snapshot": snapshot}))),
            description: Some(description),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_migration_phase(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        migration_id: u64,
        phase: &str,
        description: String,
        metadata: Option<Value>,
    ) -> Result<()> {
        let mut meta = metadata.unwrap_or_else(|| json!({}));
        meta["migration_id"] = json!(migration_id);
        meta["phase"] = json!(phase);
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::MigrationProgress,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(Some(meta)),
            description: Some(description),
        };
        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_restarted(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Restarted,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(metadata),
            description: Some("VM restarted".to_string()),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_deleted(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        reason: Option<&str>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let description = with_reason("VM deleted".to_string(), reason);

        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Deleted,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(metadata),
            description: Some(description),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_expired(&self, vm_id: u64, metadata: Option<Value>) -> Result<()> {
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Expired,
            timestamp: Utc::now(),
            initiated_by_user: None, // System action
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(metadata),
            description: Some("VM expired, renew it to restore service".to_string()),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_renewed(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        old_expires: chrono::DateTime<Utc>,
        new_expires: chrono::DateTime<Utc>,
        payment_amount: Option<u64>,
        payment_currency: Option<&str>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let mut meta = metadata.unwrap_or_else(|| json!({}));
        if let Some(amount) = payment_amount {
            meta["payment_amount"] = json!(amount);
        }
        if let Some(currency) = payment_currency {
            meta["payment_currency"] = json!(currency);
        }

        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Renewed,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: serialize_json_to_bytes(Some(json!({"expires": old_expires}))),
            new_state: serialize_json_to_bytes(Some(json!({"expires": new_expires}))),
            metadata: serialize_json_to_bytes(Some(meta)),
            description: Some(format!("VM renewed until {}", format_time(new_expires))),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_extended(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        old_expires: chrono::DateTime<Utc>,
        new_expires: chrono::DateTime<Utc>,
        days_extended: u32,
        reason: Option<String>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let mut meta = metadata.unwrap_or_else(|| json!({}));
        meta["days_extended"] = json!(days_extended);
        meta["admin_action"] = json!(true);
        if let Some(r) = &reason {
            meta["reason"] = json!(r);
        }

        let description = with_reason(
            format!(
                "VM extended by {}, now expires {}",
                plural(days_extended as u64, "day"),
                format_time(new_expires)
            ),
            reason.as_deref(),
        );

        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Renewed,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: serialize_json_to_bytes(Some(json!({"expires": old_expires}))),
            new_state: serialize_json_to_bytes(Some(json!({"expires": new_expires}))),
            metadata: serialize_json_to_bytes(Some(meta)),
            description: Some(description),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_reinstalled(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        old_image_id: u64,
        new_image_id: u64,
        metadata: Option<Value>,
    ) -> Result<()> {
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Reinstalled,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: serialize_json_to_bytes(Some(json!({"image_id": old_image_id}))),
            new_state: serialize_json_to_bytes(Some(json!({"image_id": new_image_id}))),
            metadata: serialize_json_to_bytes(metadata),
            description: Some(match self.image_name(new_image_id).await {
                Some(image) => {
                    format!("VM reinstalled with {image}, all data on the disk was erased")
                }
                None => "VM reinstalled, all data on the disk was erased".to_string(),
            }),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_transferred(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        old_user_id: u64,
        new_user_id: u64,
        metadata: Option<Value>,
    ) -> Result<()> {
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Transferred,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: serialize_json_to_bytes(Some(json!({"user_id": old_user_id}))),
            new_state: serialize_json_to_bytes(Some(json!({"user_id": new_user_id}))),
            metadata: serialize_json_to_bytes(metadata),
            description: Some("VM ownership transferred to another account".to_string()),
        };

        self.store(&history).await?;
        Ok(())
    }

    /// Record that a VM moved from one host to another (issue #66).
    ///
    /// `detected` distinguishes the two ways a VM changes host: an admin asked
    /// for the migration, or the placement poller found the VM running
    /// somewhere other than where the database said it was (e.g. someone
    /// migrated it by hand in the Proxmox UI) and reconciled the record. The
    /// second case has no initiating user, so without the flag the two are
    /// indistinguishable after the fact.
    ///
    /// `disks` is the VM's disk before and after the move, when the caller
    /// knows it: a host move usually moves the storage too, and a customer
    /// cares which media their VM landed on, so the media type is named in the
    /// description when it changes.
    #[allow(clippy::too_many_arguments)]
    pub async fn log_vm_migrated(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        old_host_id: u64,
        new_host_id: u64,
        detected: bool,
        disks: Option<(u64, u64)>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let mut meta = metadata.unwrap_or_else(|| json!({}));
        meta["detected"] = json!(detected);
        if let Some((old_disk_id, new_disk_id)) = disks {
            meta["old_disk_id"] = json!(old_disk_id);
            meta["new_disk_id"] = json!(new_disk_id);
        }

        // Only mention storage when it actually changed, and only name the
        // media type when both disks resolve to a known type.
        let storage_note = match disks {
            Some((old_disk_id, new_disk_id)) if old_disk_id != new_disk_id => {
                match (
                    self.disk_type(old_disk_id).await,
                    self.disk_type(new_disk_id).await,
                ) {
                    (Some(old), Some(new)) if old != new => {
                        format!(", storage moved from {old} to {new}")
                    }
                    (_, Some(new)) => format!(", storage moved to another {new} disk"),
                    _ => ", storage moved to a different disk".to_string(),
                }
            }
            _ => String::new(),
        };

        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Migrated,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: serialize_json_to_bytes(Some(json!({
                "host_id": old_host_id,
                "disk_id": disks.map(|(old, _)| old),
            }))),
            new_state: serialize_json_to_bytes(Some(json!({
                "host_id": new_host_id,
                "disk_id": disks.map(|(_, new)| new),
            }))),
            metadata: serialize_json_to_bytes(Some(meta)),
            description: Some(format!(
                "{}{}",
                if detected {
                    "VM was found running on a different host, our records were updated to match"
                } else {
                    "VM was moved to a different host"
                },
                storage_note
            )),
        };

        self.store(&history).await?;
        Ok(())
    }

    /// Record that money was returned to the customer for this VM (issue #193).
    ///
    /// Written when a refund is entered against one of the VM's payments, so
    /// the audit trail carries the reversal next to the `PaymentReceived` it
    /// undoes: `amount`/`currency` are the magnitude refunded, and the metadata
    /// names the refunded payment and the refund row that records it.
    #[allow(clippy::too_many_arguments)]
    pub async fn log_vm_refunded(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        refunded_payment_id: &[u8],
        refund_payment_id: &[u8],
        amount: u64,
        currency: &str,
        reason: Option<&str>,
        metadata: Option<Value>,
    ) -> Result<()> {
        let mut meta = metadata.unwrap_or_else(|| json!({}));
        meta["refunded_payment_id"] = json!(hex::encode(refunded_payment_id));
        meta["refund_payment_id"] = json!(hex::encode(refund_payment_id));
        meta["amount"] = json!(amount);
        meta["currency"] = json!(currency);
        // A caller (the owner deleting their own VM) may say this was not an
        // admin action; anything else is one.
        if meta.get("admin_action").is_none() {
            meta["admin_action"] = json!(true);
        }
        if let Some(r) = reason {
            meta["reason"] = json!(r);
        }

        let description = with_reason(
            format!("Refund of {} issued", format_amount(amount, currency)),
            reason,
        );

        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::Refunded,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(Some(meta)),
            description: Some(description),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_state_changed(
        &self,
        vm_id: u64,
        old_state: &str,
        new_state: &str,
        metadata: Option<Value>,
    ) -> Result<()> {
        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::StateChanged,
            timestamp: Utc::now(),
            initiated_by_user: None, // System action
            previous_state: serialize_json_to_bytes(Some(json!({"state": old_state}))),
            new_state: serialize_json_to_bytes(Some(json!({"state": new_state}))),
            metadata: serialize_json_to_bytes(metadata),
            description: Some(format!(
                "VM state changed from {} to {}",
                old_state, new_state
            )),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_payment_received(
        &self,
        vm_id: u64,
        payment_amount: u64,
        payment_currency: &str,
        time_added_seconds: u64,
        metadata: Option<Value>,
    ) -> Result<()> {
        let mut meta = metadata.unwrap_or_else(|| json!({}));
        meta["payment_amount"] = json!(payment_amount);
        meta["payment_currency"] = json!(payment_currency);
        meta["time_added_seconds"] = json!(time_added_seconds);

        let formatted_amount = format_amount(payment_amount, payment_currency);

        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::PaymentReceived,
            timestamp: Utc::now(),
            initiated_by_user: None, // Payment is usually external
            previous_state: None,
            new_state: None,
            metadata: serialize_json_to_bytes(Some(meta)),
            description: Some(format!(
                "Payment of {} received, {} added to VM expiry",
                formatted_amount,
                format_duration(time_added_seconds)
            )),
        };

        self.store(&history).await?;
        Ok(())
    }

    pub async fn log_vm_configuration_changed(
        &self,
        vm_id: u64,
        initiated_by_user: Option<u64>,
        old_vm: &Vm,
        new_vm: &Vm,
        metadata: Option<Value>,
    ) -> Result<()> {
        let previous_state = json!({
            "host_id": old_vm.host_id,
            "image_id": old_vm.image_id,
            "template_id": old_vm.template_id,
            "custom_template_id": old_vm.custom_template_id,
            "ssh_key_id": old_vm.ssh_key_id,
            "disk_id": old_vm.disk_id,
            "mac_address": old_vm.mac_address
        });

        let new_state = json!({
            "host_id": new_vm.host_id,
            "image_id": new_vm.image_id,
            "template_id": new_vm.template_id,
            "custom_template_id": new_vm.custom_template_id,
            "ssh_key_id": new_vm.ssh_key_id,
            "disk_id": new_vm.disk_id,
            "mac_address": new_vm.mac_address
        });

        let history = VmHistory {
            id: 0,
            vm_id,
            action_type: VmHistoryActionType::ConfigurationChanged,
            timestamp: Utc::now(),
            initiated_by_user,
            previous_state: serialize_json_to_bytes(Some(previous_state)),
            new_state: serialize_json_to_bytes(Some(new_state)),
            metadata: serialize_json_to_bytes(metadata.clone()),
            description: Some(
                self.describe_config_change(old_vm, new_vm, metadata.as_ref())
                    .await,
            ),
        };

        self.store(&history).await?;
        Ok(())
    }

    /// Best-effort lookup of a human name for an OS image (e.g. `Ubuntu 24.04`).
    /// History logging must never fail because of this, so lookup errors just
    /// drop the name from the sentence.
    async fn image_name(&self, image_id: u64) -> Option<String> {
        self.db
            .get_os_image(image_id)
            .await
            .ok()
            .map(|i| i.to_string())
    }

    /// Best-effort lookup of a disk's media type as a customer-facing label
    /// (`SSD` / `HDD`).
    async fn disk_type(&self, disk_id: u64) -> Option<String> {
        self.db
            .get_host_disk(disk_id)
            .await
            .ok()
            .map(|d| d.kind.to_string().to_uppercase())
    }

    /// Describe a change of the disk the VM's storage lives on. Which media the
    /// VM sits on is the part a customer actually cares about (an HDD to SSD
    /// move changes performance), so the type is named whenever both disks can
    /// be resolved.
    async fn describe_disk_move(&self, old_disk_id: u64, new_disk_id: u64) -> String {
        match (
            self.disk_type(old_disk_id).await,
            self.disk_type(new_disk_id).await,
        ) {
            (Some(old), Some(new)) if old != new => {
                format!("VM storage moved from {old} to {new}")
            }
            (_, Some(new)) => format!("VM storage moved to a different {new} disk"),
            _ => "VM storage moved to a different disk".to_string(),
        }
    }

    /// Build a customer-readable sentence for a configuration change.
    ///
    /// `ConfigurationChanged` covers several very different events (IP address
    /// added or removed, resources upgraded, disk moved, image or SSH key
    /// swapped), so a generic "configuration was changed" tells the customer
    /// nothing. The callers already put the specifics in `metadata`; this reads
    /// them back out and falls back to diffing the VM record.
    async fn describe_config_change(
        &self,
        old_vm: &Vm,
        new_vm: &Vm,
        metadata: Option<&Value>,
    ) -> String {
        if let Some(meta) = metadata {
            if let Some(ip) = meta.get("assigned_ip").and_then(|v| v.as_str()) {
                return format!("IP address {ip} assigned to VM");
            }
            if let Some(ip) = meta.get("unassigned_ip").and_then(|v| v.as_str()) {
                return format!("IP address {ip} removed from VM");
            }
            if let Some(specs) = meta.get("new_specs").or_else(|| meta.get("changes")) {
                let cpu = specs.get("cpu").and_then(|v| v.as_u64());
                let memory = specs
                    .get("memory")
                    .and_then(|v| v.as_u64())
                    .map(|b| b / crate::GB);
                let disk = specs
                    .get("disk_size")
                    .or_else(|| specs.get("disk"))
                    .and_then(|v| v.as_u64())
                    .map(|b| b / crate::GB);

                let mut parts = Vec::new();
                if let Some(cpu) = cpu {
                    parts.push(plural(cpu, "CPU core"));
                }
                if let Some(memory) = memory {
                    parts.push(format!("{memory} GB memory"));
                }
                if let Some(disk) = disk {
                    parts.push(format!("{disk} GB disk"));
                }
                if !parts.is_empty() {
                    return format!("VM resources changed to {}", parts.join(", "));
                }
            }
            if meta.get("reason").and_then(|v| v.as_str()) == Some("disk moved on host") {
                return self
                    .describe_disk_move(old_vm.disk_id, new_vm.disk_id)
                    .await;
            }
        }

        let mut changes = Vec::new();
        if old_vm.image_id != new_vm.image_id {
            match self.image_name(new_vm.image_id).await {
                Some(image) => changes.push(format!("OS image changed to {image}")),
                None => changes.push("OS image changed".to_string()),
            }
        }
        if old_vm.ssh_key_id != new_vm.ssh_key_id {
            changes.push("SSH key changed".to_string());
        }
        if old_vm.template_id != new_vm.template_id
            || old_vm.custom_template_id != new_vm.custom_template_id
        {
            changes.push("VM resources changed".to_string());
        }
        if old_vm.host_id != new_vm.host_id {
            changes.push("VM moved to a different host".to_string());
        }
        if old_vm.disk_id != new_vm.disk_id {
            changes.push(
                self.describe_disk_move(old_vm.disk_id, new_vm.disk_id)
                    .await,
            );
        }
        if old_vm.mac_address != new_vm.mac_address {
            changes.push("network hardware address changed".to_string());
        }

        if changes.is_empty() {
            "VM configuration updated".to_string()
        } else {
            let mut desc = changes.join(", ");
            let first = desc.remove(0).to_uppercase().to_string();
            format!("{first}{desc}")
        }
    }

    pub async fn get_vm_history(&self, vm_id: u64) -> Result<Vec<VmHistory>> {
        Ok(self.db.list_vm_history(vm_id).await?)
    }

    pub async fn get_vm_history_paginated(
        &self,
        vm_id: u64,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<VmHistory>> {
        Ok(self
            .db
            .list_vm_history_paginated(vm_id, limit, offset)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MockDb;
    use std::sync::Arc;

    fn make_logger() -> VmHistoryLogger {
        let db = Arc::new(MockDb::empty());
        VmHistoryLogger::new(db)
    }

    #[tokio::test]
    async fn vm_history_entries_are_mirrored_to_the_audit_log() {
        let logger = make_logger();
        logger
            .log_vm_refunded(31, Some(1), &[1], &[2], 10, "BTC", None, None)
            .await
            .unwrap();
        let rows = logger.db.audit_range(0, 10).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].action, "vm.history.refunded");
        assert_eq!(rows[0].target_id.as_deref(), Some("31"));
    }

    /// A refund is an admin action unless the caller says otherwise: the owner
    /// deleting their own VM is not.
    #[tokio::test]
    async fn refund_admin_action_defaults_true_and_can_be_cleared() {
        let logger = make_logger();
        logger
            .log_vm_refunded(31, Some(1), &[1], &[2], 10, "BTC", None, None)
            .await
            .unwrap();
        logger
            .log_vm_refunded(
                31,
                Some(1),
                &[1],
                &[3],
                10,
                "BTC",
                None,
                Some(json!({ "admin_action": false })),
            )
            .await
            .unwrap();
        let flags: Vec<Value> = logger
            .db
            .list_vm_history(31)
            .await
            .unwrap()
            .iter()
            .map(|h| {
                serde_json::from_slice::<Value>(h.metadata.as_ref().unwrap()).unwrap()
                    ["admin_action"]
                    .clone()
            })
            .collect();
        assert!(flags.contains(&json!(true)));
        assert!(flags.contains(&json!(false)));
    }

    /// Regression test for d88e153: log_vm_payment_received must format the payment amount
    /// using CurrencyAmount::Display rather than printing the raw u64 integer.
    /// Before the fix the description was "VM 1 received payment of 1000 BTC (3600 seconds added)"
    /// (raw integer). After the fix it is "VM 1 received payment of BTC 0.00000001 (3600 seconds added)".
    #[tokio::test]
    async fn test_payment_received_description_uses_formatted_amount() {
        let logger = make_logger();
        // 1000 milli-satoshis in BTC currency
        logger
            .log_vm_payment_received(1, 1000, "BTC", 3600, None)
            .await
            .unwrap();

        let db = logger.db.clone();
        let history = db.list_vm_history(1).await.unwrap();
        assert_eq!(history.len(), 1);
        let description = history[0].description.as_deref().unwrap_or("");
        // The description must NOT contain the raw bare integer "1000 BTC"
        // (which would indicate CurrencyAmount formatting was not used).
        assert!(
            !description.contains("1000 BTC"),
            "description should not contain raw integer amount '1000 BTC', got: {description}"
        );
        // CurrencyAmount::Display for 1000 millisats produces "BTC 0.00000001"
        assert!(
            description.contains("BTC 0.00000001"),
            "description should contain formatted amount 'BTC 0.00000001', got: {description}"
        );
        // Durations are humanised, not printed as raw seconds
        assert!(
            description.contains("1 hour") && !description.contains("3600"),
            "description should humanise the duration, got: {description}"
        );
    }

    /// Customer-facing descriptions must not leak internal database ids.
    #[tokio::test]
    async fn test_descriptions_are_plain_text_without_internal_ids() {
        let logger = make_logger();
        logger.log_vm_started(30, None, None).await.unwrap();
        logger
            .log_vm_transferred(30, Some(9), 3, 7, None)
            .await
            .unwrap();
        logger
            .log_vm_migrated(30, None, 1, 2, true, None, None)
            .await
            .unwrap();
        logger
            .log_vm_refunded(30, Some(1), &[0xab, 0xcd], &[0x12], 1000, "BTC", None, None)
            .await
            .unwrap();

        let history = logger.db.list_vm_history(30).await.unwrap();
        assert_eq!(history.len(), 4);
        for h in &history {
            let d = h.description.as_deref().unwrap_or("");
            assert!(!d.contains("user 3"), "leaks user id: {d}");
            assert!(!d.contains("host 1"), "leaks host id: {d}");
            assert!(!d.contains("abcd"), "leaks payment id: {d}");
            assert!(!d.contains("database"), "leaks db jargon: {d}");
        }
        let by_action = |action: &str| {
            history
                .iter()
                .find(|h| h.action_type.to_string() == action)
                .and_then(|h| h.description.clone())
                .unwrap_or_default()
        };
        assert_eq!(by_action("started"), "VM started");
        // Refund amounts are formatted like invoice amounts
        assert!(by_action("refunded").contains("BTC 0.00000001"));
    }

    #[test]
    fn test_format_duration_units() {
        assert_eq!(format_duration(30), "30 seconds");
        assert_eq!(format_duration(60), "1 minute");
        assert_eq!(format_duration(3600), "1 hour");
        assert_eq!(format_duration(7200), "2 hours");
        assert_eq!(format_duration(86400), "1 day");
        assert_eq!(format_duration(30 * 86400), "30 days");
        assert_eq!(format_duration(86400 + 3600), "1 day 1 hour");
        assert_eq!(format_duration(86400 + 90), "1 day");
    }

    #[test]
    fn test_plural_and_reason_helpers() {
        assert_eq!(plural(1, "day"), "1 day");
        assert_eq!(plural(2, "day"), "2 days");
        assert_eq!(with_reason("VM deleted".to_string(), None), "VM deleted");
        assert_eq!(
            with_reason("VM deleted".to_string(), Some("  abuse ")),
            "VM deleted (reason: abuse)"
        );
        assert_eq!(
            with_reason("VM deleted".to_string(), Some("   ")),
            "VM deleted"
        );
    }

    #[test]
    fn test_format_time_and_amount() {
        let t = chrono::DateTime::parse_from_rfc3339("2025-03-05T09:07:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(format_time(t), "5 March 2025 at 09:07 UTC");
        assert_eq!(format_amount(1000, "BTC"), "BTC 0.00000001");
    }

    #[tokio::test]
    async fn test_config_change_descriptions_from_metadata() {
        let logger = make_logger();
        let vm = lnvps_db::Vm {
            id: 31,
            host_id: 1,
            user_id: 1,
            image_id: 1,
            template_id: Some(1),
            custom_template_id: None,
            subscription_line_item_id: 0,
            ssh_key_id: Some(1),
            disk_id: 1,
            mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
            ssh_host_keys: None,
            user_data: None,
            user_data_cleared: false,
            deleted: false,
            ref_code: None,
            disabled: false,
            fw_policy_in: None,
            fw_policy_out: None,
            admin_notes: None,
            desired_running: false,
        };

        let ip_assigned = logger
            .describe_config_change(&vm, &vm, Some(&json!({"assigned_ip": "1.2.3.4"})))
            .await;
        assert_eq!(ip_assigned, "IP address 1.2.3.4 assigned to VM");

        let ip_removed = logger
            .describe_config_change(&vm, &vm, Some(&json!({"unassigned_ip": "1.2.3.4"})))
            .await;
        assert_eq!(ip_removed, "IP address 1.2.3.4 removed from VM");

        let upgraded = logger
            .describe_config_change(
                &vm,
                &vm,
                Some(&json!({"new_specs": {"cpu": 4, "memory": 4 * crate::GB, "disk_size": 80 * crate::GB}})),
            )
            .await;
        assert_eq!(
            upgraded,
            "VM resources changed to 4 CPU cores, 4 GB memory, 80 GB disk"
        );

        let mut moved = vm.clone();
        moved.disk_id = 99; // unknown disk: type cannot be resolved
        let disk_moved = logger
            .describe_config_change(&vm, &moved, Some(&json!({"reason": "disk moved on host"})))
            .await;
        assert_eq!(disk_moved, "VM storage moved to a different disk");

        let mut changed = vm.clone();
        changed.ssh_key_id = Some(2);
        let ssh = logger.describe_config_change(&vm, &changed, None).await;
        assert_eq!(ssh, "SSH key changed");

        let noop = logger.describe_config_change(&vm, &vm, None).await;
        assert_eq!(noop, "VM configuration updated");
    }

    /// A storage move must name the media type, since HDD vs SSD is the part
    /// the customer feels.
    #[tokio::test]
    async fn test_disk_move_descriptions_include_disk_type() {
        let db = Arc::new(MockDb::empty());
        {
            let mut disks = db.host_disks.lock().await;
            disks.insert(
                1,
                lnvps_db::VmHostDisk {
                    id: 1,
                    host_id: 1,
                    name: "spinning".to_string(),
                    size: crate::GB * 1000,
                    kind: lnvps_db::DiskType::HDD,
                    interface: lnvps_db::DiskInterface::SATA,
                    enabled: true,
                },
            );
            disks.insert(
                2,
                lnvps_db::VmHostDisk {
                    id: 2,
                    host_id: 1,
                    name: "fast".to_string(),
                    size: crate::GB * 1000,
                    kind: lnvps_db::DiskType::SSD,
                    interface: lnvps_db::DiskInterface::PCIe,
                    enabled: true,
                },
            );
            disks.insert(
                3,
                lnvps_db::VmHostDisk {
                    id: 3,
                    host_id: 2,
                    name: "fast2".to_string(),
                    size: crate::GB * 1000,
                    kind: lnvps_db::DiskType::SSD,
                    interface: lnvps_db::DiskInterface::PCIe,
                    enabled: true,
                },
            );
        }
        let logger = VmHistoryLogger::new(db.clone());

        assert_eq!(
            logger.describe_disk_move(1, 2).await,
            "VM storage moved from HDD to SSD"
        );
        assert_eq!(
            logger.describe_disk_move(2, 3).await,
            "VM storage moved to a different SSD disk"
        );
        // Unknown disks degrade gracefully rather than failing the log write
        assert_eq!(
            logger.describe_disk_move(2, 999).await,
            "VM storage moved to a different disk"
        );

        // Host migration carries the same storage detail
        logger
            .log_vm_migrated(40, Some(1), 1, 2, false, Some((1, 3)), None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(40).await.unwrap();
        assert_eq!(
            history[0].description.as_deref(),
            Some("VM was moved to a different host, storage moved from HDD to SSD")
        );

        // Same disk on both sides: no storage clause at all
        logger
            .log_vm_migrated(41, Some(1), 1, 2, false, Some((2, 2)), None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(41).await.unwrap();
        assert_eq!(
            history[0].description.as_deref(),
            Some("VM was moved to a different host")
        );
    }

    #[tokio::test]
    async fn test_serialize_json_to_bytes_some_value() {
        let val = serde_json::json!({"key": "value"});
        let result = serialize_json_to_bytes(Some(val.clone()));
        assert!(result.is_some());
        let decoded: serde_json::Value = serde_json::from_slice(&result.unwrap()).unwrap();
        assert_eq!(decoded, val);
    }

    #[tokio::test]
    async fn test_serialize_json_to_bytes_none() {
        let result = serialize_json_to_bytes(None);
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_log_vm_created() {
        let logger = make_logger();
        let vm = lnvps_db::Vm {
            id: 42,
            host_id: 0,
            user_id: 0,
            image_id: 0,
            template_id: None,
            custom_template_id: None,
            subscription_line_item_id: 0,
            ssh_key_id: Some(1),
            disk_id: 0,
            mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
            ssh_host_keys: None,
            user_data: None,
            user_data_cleared: false,
            deleted: false,
            ref_code: None,
            disabled: false,
            fw_policy_in: None,
            fw_policy_out: None,
            admin_notes: None,
            desired_running: false,
        };
        logger.log_vm_created(&vm, Some(1), None).await.unwrap();
        let history = logger.db.list_vm_history(42).await.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].action_type.to_string(), "created");
        assert!(
            history[0]
                .description
                .as_deref()
                .unwrap_or("")
                .starts_with("VM created")
        );
    }

    #[tokio::test]
    async fn test_log_vm_started() {
        let logger = make_logger();
        logger.log_vm_started(7, None, None).await.unwrap();
        let history = logger.db.list_vm_history(7).await.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].action_type.to_string(), "started");
    }

    #[tokio::test]
    async fn test_log_vm_snapshot() {
        let logger = make_logger();
        for (action, text) in [
            (VmHistoryActionType::SnapshotCreated, "Snapshot s1 created"),
            (
                VmHistoryActionType::SnapshotRestored,
                "restored to snapshot s1",
            ),
            (VmHistoryActionType::SnapshotDeleted, "Snapshot s1 deleted"),
        ] {
            logger
                .log_vm_snapshot(40, Some(1), action, "s1")
                .await
                .unwrap();
            let history = logger.db.list_vm_history(40).await.unwrap();
            assert!(
                history
                    .iter()
                    .any(|h| h.description.as_deref().unwrap().contains(text)),
                "{text}"
            );
        }
        assert!(
            logger
                .log_vm_snapshot(40, None, VmHistoryActionType::Started, "s1")
                .await
                .is_err()
        );
        let mut kinds: Vec<_> = logger
            .db
            .list_vm_history(40)
            .await
            .unwrap()
            .iter()
            .map(|h| h.action_type.to_string())
            .collect();
        kinds.sort();
        assert_eq!(
            kinds,
            ["snapshot_created", "snapshot_deleted", "snapshot_restored"]
        );
    }

    #[tokio::test]
    async fn migration_phases_name_the_migration_and_phase() {
        let logger = make_logger();
        logger
            .log_vm_migration_phase(41, Some(2), 7, "copy", "Copying disk".to_string(), None)
            .await
            .unwrap();
        let h = logger.db.list_vm_history(41).await.unwrap();
        assert_eq!(h[0].action_type.to_string(), "migration_progress");
        assert!(matches!(
            "migration_progress".parse::<VmHistoryActionType>().unwrap(),
            VmHistoryActionType::MigrationProgress
        ));
        let meta: Value = serde_json::from_slice(h[0].metadata.as_ref().unwrap()).unwrap();
        assert_eq!(meta["migration_id"], 7);
        assert_eq!(meta["phase"], "copy");
        assert_eq!(h[0].description.as_deref(), Some("Copying disk"));
    }

    #[tokio::test]
    async fn test_log_vm_stopped() {
        let logger = make_logger();
        logger.log_vm_stopped(8, None, None).await.unwrap();
        let history = logger.db.list_vm_history(8).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "stopped");
    }

    #[tokio::test]
    async fn test_log_vm_restarted() {
        let logger = make_logger();
        logger.log_vm_restarted(9, None, None).await.unwrap();
        let history = logger.db.list_vm_history(9).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "restarted");
    }

    #[tokio::test]
    async fn test_log_vm_deleted_with_reason() {
        let logger = make_logger();
        logger
            .log_vm_deleted(10, None, Some("test reason"), None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(10).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "deleted");
        assert!(
            history[0]
                .description
                .as_deref()
                .unwrap_or("")
                .contains("test reason")
        );
    }

    #[tokio::test]
    async fn test_log_vm_deleted_without_reason() {
        let logger = make_logger();
        logger.log_vm_deleted(11, None, None, None).await.unwrap();
        let history = logger.db.list_vm_history(11).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "deleted");
    }

    #[tokio::test]
    async fn test_log_vm_expired() {
        let logger = make_logger();
        logger.log_vm_expired(12, None).await.unwrap();
        let history = logger.db.list_vm_history(12).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "expired");
    }

    #[tokio::test]
    async fn test_log_vm_renewed() {
        let logger = make_logger();
        let old = chrono::Utc::now();
        let new = old + chrono::TimeDelta::days(30);
        logger
            .log_vm_renewed(13, None, old, new, Some(1000), Some("BTC"), None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(13).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "renewed");
        assert!(history[0].new_state.is_some());
        assert!(history[0].previous_state.is_some());
        // metadata should include payment_amount
        let meta_bytes = history[0].metadata.as_ref().unwrap();
        let meta: serde_json::Value = serde_json::from_slice(meta_bytes).unwrap();
        assert_eq!(meta["payment_amount"], 1000);
        assert_eq!(meta["payment_currency"], "BTC");
    }

    #[tokio::test]
    async fn test_log_vm_extended_with_reason() {
        let logger = make_logger();
        let old = chrono::Utc::now();
        let new = old + chrono::TimeDelta::days(7);
        logger
            .log_vm_extended(
                14,
                Some(99),
                old,
                new,
                7,
                Some("admin gift".to_string()),
                None,
            )
            .await
            .unwrap();
        let history = logger.db.list_vm_history(14).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "renewed");
        assert!(
            history[0]
                .description
                .as_deref()
                .unwrap_or("")
                .contains("(reason: admin gift)")
        );
        let meta: serde_json::Value =
            serde_json::from_slice(history[0].metadata.as_ref().unwrap()).unwrap();
        assert_eq!(meta["days_extended"], 7);
        assert_eq!(meta["admin_action"], true);
    }

    #[tokio::test]
    async fn test_log_vm_extended_without_reason() {
        let logger = make_logger();
        let old = chrono::Utc::now();
        let new = old + chrono::TimeDelta::days(3);
        logger
            .log_vm_extended(15, None, old, new, 3, None, None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(15).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "renewed");
    }

    #[tokio::test]
    async fn test_log_vm_reinstalled() {
        let logger = make_logger();
        logger
            .log_vm_reinstalled(16, Some(5), 1, 2, None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(16).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "reinstalled");
        let prev: serde_json::Value =
            serde_json::from_slice(history[0].previous_state.as_ref().unwrap()).unwrap();
        let next: serde_json::Value =
            serde_json::from_slice(history[0].new_state.as_ref().unwrap()).unwrap();
        assert_eq!(prev["image_id"], 1);
        assert_eq!(next["image_id"], 2);
    }

    #[tokio::test]
    async fn test_log_vm_transferred() {
        let logger = make_logger();
        logger
            .log_vm_transferred(16, Some(9), 3, 7, None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(16).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "transferred");
        let prev: serde_json::Value =
            serde_json::from_slice(history[0].previous_state.as_ref().unwrap()).unwrap();
        let next: serde_json::Value =
            serde_json::from_slice(history[0].new_state.as_ref().unwrap()).unwrap();
        assert_eq!(prev["user_id"], 3);
        assert_eq!(next["user_id"], 7);
    }

    #[tokio::test]
    async fn test_log_vm_state_changed() {
        let logger = make_logger();
        logger
            .log_vm_state_changed(17, "running", "stopped", None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(17).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "state_changed");
        let desc = history[0].description.as_deref().unwrap_or("");
        assert!(desc.contains("running") && desc.contains("stopped"));
    }

    #[tokio::test]
    async fn test_log_vm_configuration_changed() {
        let logger = make_logger();
        let old_vm = lnvps_db::Vm {
            id: 18,
            host_id: 1,
            user_id: 1,
            image_id: 1,
            template_id: Some(1),
            custom_template_id: None,
            subscription_line_item_id: 0,
            ssh_key_id: Some(1),
            disk_id: 1,
            mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
            ssh_host_keys: None,
            user_data: None,
            user_data_cleared: false,
            deleted: false,
            ref_code: None,
            disabled: false,
            fw_policy_in: None,
            fw_policy_out: None,
            admin_notes: None,
            desired_running: false,
        };
        let mut new_vm = old_vm.clone();
        new_vm.image_id = 2;
        logger
            .log_vm_configuration_changed(18, Some(1), &old_vm, &new_vm, None)
            .await
            .unwrap();
        let history = logger.db.list_vm_history(18).await.unwrap();
        assert_eq!(history[0].action_type.to_string(), "configuration_changed");
    }

    #[tokio::test]
    async fn test_get_vm_history() {
        let logger = make_logger();
        logger.log_vm_started(20, None, None).await.unwrap();
        logger.log_vm_stopped(20, None, None).await.unwrap();
        let history = logger.get_vm_history(20).await.unwrap();
        assert_eq!(history.len(), 2);
    }

    #[tokio::test]
    async fn test_get_vm_history_paginated() {
        let logger = make_logger();
        for _ in 0..5 {
            logger.log_vm_started(21, None, None).await.unwrap();
        }
        let page = logger.get_vm_history_paginated(21, 2, 0).await.unwrap();
        assert_eq!(page.len(), 2);
        let page2 = logger.get_vm_history_paginated(21, 2, 2).await.unwrap();
        assert_eq!(page2.len(), 2);
        let page3 = logger.get_vm_history_paginated(21, 2, 4).await.unwrap();
        assert_eq!(page3.len(), 1);
    }
}
