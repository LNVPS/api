use crate::host::{
    FullVmInfo, UserDataUnsupported, VmHostClient, VmResources, VmSnapshot, check_new_snapshot,
    check_restorable, clear_snapshots, get_host_client, validate_snapshot_name,
};
use crate::provisioner::VmNetworkProvisioner;
use crate::router::{ArpEntry, Router, get_router};
use crate::settings::{ProvisionerConfig, Settings};
use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::{Datelike, NaiveDate, Utc};
use ipnetwork::IpNetwork;
use isocountry::CountryCode;
use lnvps_api_common::DnsServer;
use lnvps_api_common::retry::{OpResult, Pipeline, RetryPolicy};
use lnvps_api_common::{
    AvailableIp, CostResult, HostCapacityService, NetworkProvisioner, NewPaymentInfo,
    PricingEngine, UpgradeConfig, UpgradeCostQuote, VmStateCache, apply_custom_pricing_limits,
    round_msat_to_sat, select_custom_pricing, upgrade_bandwidth,
};
use lnvps_api_common::{ExchangeRateService, SnapshotAction, VmHistoryLogger, op_fatal};
use lnvps_db::{
    CpuArch, IntervalType, IpRange, IpRangeAllocationMode, LNVpsDb, LineItemType, OsDistribution,
    PaymentMethod, PaymentType, Subscription, SubscriptionLineItem, SubscriptionPayment,
    SubscriptionPaymentType, Vm, VmAddonKind, VmCustomTemplate, VmHistoryActionType,
    VmIpAssignment, VmOsImage, VmTemplate,
};

/// Ensure an OS image's CPU architecture is compatible with the target
/// template's architecture.
///
/// A `CpuArch::Unknown` on either side means "unspecified/any" and is always
/// accepted (keeps legacy images/templates working). Two concrete, differing
/// architectures (e.g. an x86_64 image on an arm64 template) are rejected so
/// an incompatible image can never be provisioned onto a host.
fn ensure_image_arch_compatible(image_arch: CpuArch, template_arch: CpuArch) -> Result<()> {
    if matches!(image_arch, CpuArch::Unknown) || matches!(template_arch, CpuArch::Unknown) {
        return Ok(());
    }
    if image_arch != template_arch {
        bail!(
            "OS image architecture ({}) is not compatible with the template architecture ({})",
            image_arch,
            template_arch
        );
    }
    Ok(())
}
use log::{debug, info, warn};
use payments_rs::currency::{Currency, CurrencyAmount};
use payments_rs::fiat::FiatPaymentService;
use payments_rs::lightning::{AddInvoiceRequest, LightningNode};
use std::collections::HashMap;
use std::ops::Add;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// Placeholder MAC for a VM that has no network assignment yet. A real MAC is
/// generated during spawn; on rollback the VM is reset back to this so we never
/// leave a VM with a MAC but no IP.
pub(crate) const UNASSIGNED_MAC: &str = "ff:ff:ff:ff:ff:ff";

fn parse_release_version(version: &str) -> Option<(u16, Option<u16>)> {
    let end = version
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(version.len());
    let (release, suffix) = version.split_at(end);
    if !suffix.is_empty()
        && !suffix
            .trim_start_matches(|c: char| c.is_ascii_whitespace() || matches!(c, '-' | '_'))
            .eq_ignore_ascii_case("lts")
    {
        return None;
    }

    let mut parts = release.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().map(str::parse).transpose().ok()?;
    let patch = parts.next();
    if patch.is_some_and(str::is_empty) || parts.next().is_some() {
        return None;
    }
    Some((major, minor))
}

/// Whether an Enterprise Linux image ships cloud-init 22.1 or later, which starts
/// at 8.7 and 9.1. CentOS Stream has no point releases. A bare `8` or `9` label also covers older builds, so the URL has
/// to show which build it is: a supported point release, or, when it names none, a
/// build date from 2023 on (8.7 and 9.1 are from 2022) or the `latest` build.
fn enterprise_linux_runs_user_data(image: &VmOsImage, version: &str) -> bool {
    let supported = |major, minor| match major {
        8 => minor >= 7,
        9 => minor >= 1,
        _ => major >= 10,
    };
    let major = match parse_release_version(version) {
        Some((major, Some(minor))) => return supported(major, minor),
        Some((major @ (8 | 9), None)) => major,
        Some((major, None)) => return major >= 10,
        None => return false,
    };
    // Archives keep the `latest` filename and name the release in a directory.
    let mut releases = image
        .url
        .split(['/', '-'])
        .filter_map(|part| match parse_release_version(part) {
            Some((m, Some(minor))) if m == major => Some(minor),
            _ => None,
        })
        .peekable();
    if releases.peek().is_some() {
        return releases.all(|minor| supported(major, minor));
    }
    image.url_filename().is_ok_and(|name| {
        name.contains("latest")
            || name.split('-').any(|part| {
                part.get(..8)
                    .and_then(|date| NaiveDate::parse_from_str(date, "%Y%m%d").ok())
                    .is_some_and(|date| date.year() >= 2023)
            })
    })
}

pub(crate) fn check_user_data_image(image: &VmOsImage, user_data: Option<&str>) -> Result<()> {
    if user_data.is_none() {
        return Ok(());
    }
    let version = image.version.trim();
    let latest = version.eq_ignore_ascii_case("latest");
    let supported = match image.distribution {
        OsDistribution::Ubuntu => {
            latest
                || parse_release_version(version).is_some_and(|(major, minor)| {
                    minor
                        .is_some_and(|minor| (1..=12).contains(&minor) && (major, minor) >= (22, 4))
                })
        }
        OsDistribution::Debian => {
            latest || parse_release_version(version).is_some_and(|(major, _)| major >= 12)
        }
        OsDistribution::Fedora => {
            parse_release_version(version).is_some_and(|(major, _)| major >= 36)
        }
        // Leap 42 is older than Leap 15.
        OsDistribution::OpenSUSE => {
            version.eq_ignore_ascii_case("tumbleweed")
                || parse_release_version(version).is_some_and(|(major, minor)| {
                    (16..42).contains(&major) || (major == 15 && minor.is_some_and(|m| m >= 6))
                })
        }
        OsDistribution::CentOS
        | OsDistribution::RedHatEnterprise
        | OsDistribution::AlmaLinux
        | OsDistribution::RockyLinux => enterprise_linux_runs_user_data(image, version),
        OsDistribution::ArchLinux => true,
        OsDistribution::Alpine | OsDistribution::Gentoo => image
            .url_filename()
            .is_ok_and(|name| name.contains("-cloudinit-")),
        OsDistribution::NixOS => {
            image.flavour.eq_ignore_ascii_case("cloudinit")
                || image.flavour.eq_ignore_ascii_case("encrypted")
        }
        OsDistribution::FreeBSD
        | OsDistribution::OpenBSD
        | OsDistribution::NetBSD
        | OsDistribution::VoidLinux => false,
    };
    if !supported {
        return Err(UserDataUnsupported::Image.into());
    }
    Ok(())
}

/// Main provisioner class for LNVPS (VMs)
#[derive(Clone)]
pub struct VmProvisioner {
    read_only: bool,
    db: Arc<dyn LNVpsDb>,
    pub network: VmNetworkProvisioner,
    provisioner_config: ProvisionerConfig,
    pub delete_after: u16,
    host_clients: Option<Arc<dyn Fn(&lnvps_db::VmHost) -> Arc<dyn VmHostClient> + Send + Sync>>,
}

impl VmProvisioner {
    /// Create a retry policy for network operations (DNS, Router, Host)
    fn retry_policy() -> RetryPolicy {
        RetryPolicy::default()
    }

    pub fn new(settings: Settings, db: Arc<dyn LNVpsDb>) -> Self {
        Self {
            network: VmNetworkProvisioner::new(db.clone(), Self::retry_policy()),
            provisioner_config: settings.provisioner,
            read_only: settings.read_only,
            delete_after: settings.delete_after,
            db,
            host_clients: None,
        }
    }

    #[cfg(test)]
    pub fn with_host_clients(
        mut self,
        f: impl Fn(&lnvps_db::VmHost) -> Arc<dyn VmHostClient> + Send + Sync + 'static,
    ) -> Self {
        self.host_clients = Some(Arc::new(f));
        self
    }

    pub async fn host_client(&self, host: &lnvps_db::VmHost) -> Result<Arc<dyn VmHostClient>> {
        if let Some(f) = &self.host_clients {
            return Ok(f(host));
        }
        get_host_client(&self.db, host, &self.provisioner_config).await
    }

    pub fn config(&self) -> &ProvisionerConfig {
        &self.provisioner_config
    }

    /// The database, for the host-client factory: a marketplace node's client
    /// is built from the node row as well as the config.
    pub fn db(&self) -> &Arc<dyn LNVpsDb> {
        &self.db
    }

    /// Do any necessary initialization
    pub async fn init(&self) -> Result<()> {
        Ok(())
    }

    /// Get database handle
    pub fn get_db(&self) -> Arc<dyn LNVpsDb> {
        self.db.clone()
    }

    /// Whether this provisioner refuses operations that change host state
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Resolve a VM's CPU/memory/disk from whichever template it uses.
    ///
    /// Unlike `FullVmInfo::load` this needs no SSH key, image or IP records, so
    /// it also works for a VM that was imported rather than provisioned.
    pub(crate) async fn vm_resources(db: &Arc<dyn LNVpsDb>, vm: &Vm) -> Result<VmResources> {
        if let Some(t) = vm.template_id {
            let t = db.get_vm_template(t).await?;
            Ok(VmResources {
                cpu: t.cpu,
                memory: t.memory,
                disk_size: t.disk_size,
            })
        } else if let Some(t) = vm.custom_template_id {
            let t = db.get_custom_vm_template(t).await?;
            Ok(VmResources {
                cpu: t.cpu,
                memory: t.memory,
                disk_size: t.disk_size,
            })
        } else {
            bail!("VM {} has no template", vm.id)
        }
    }

    /// Provision a new VM for a user on the database
    ///
    /// Note:
    /// 1. Does not create a VM on the host machine
    /// 2. Does not assign any IP resources
    pub async fn provision(
        &self,
        user_id: u64,
        template_id: u64,
        image_id: u64,
        ssh_key_id: u64,
        ref_code: Option<String>,
        user_data: Option<String>,
    ) -> Result<Vm> {
        self.provision_on_host(
            user_id,
            template_id,
            image_id,
            ssh_key_id,
            ref_code,
            None,
            user_data,
        )
        .await
    }

    async fn foreign_ref_code(&self, user_id: u64, ref_code: Option<String>) -> Option<String> {
        let code = ref_code?;
        match self.db.get_referral_by_code(&code).await {
            Ok(referral) if referral.user_id == user_id => None,
            _ => Some(code),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn provision_on_host(
        &self,
        user_id: u64,
        template_id: u64,
        image_id: u64,
        ssh_key_id: u64,
        ref_code: Option<String>,
        host_id: Option<u64>,
        user_data: Option<String>,
    ) -> Result<Vm> {
        let user = self.db.get_user(user_id).await?;
        lnvps_api_common::sanctions::ensure_orders_allowed(self.db.as_ref(), user.id).await?;
        let template = self.db.get_vm_template(template_id).await?;
        let image = self.db.get_os_image(image_id).await?;
        let ssh_key = self.db.get_user_ssh_key(ssh_key_id).await?;
        if ssh_key.user_id != user.id {
            bail!("SSH key does not belong to this user");
        }

        if !template.enabled {
            bail!("Cant create VM from disabled template");
        }
        if let Some(exp) = template.expires.as_ref()
            && exp < &Utc::now()
        {
            bail!("Cant create VM from expired template");
        }
        if !image.enabled {
            bail!("Cant create VM from disabled os image");
        }
        ensure_image_arch_compatible(image.cpu_arch, template.cpu_arch)?;
        check_user_data_image(&image, user_data.as_deref())?;

        // TODO: cache capacity somewhere
        let cap = HostCapacityService::new(self.db.clone());
        let host = cap
            .get_host_for_template_ip_aware(template.region_id, &template, host_id)
            .await?;

        if user_data.is_some() {
            let client = self.host_client(&host.host).await?;
            if !client.supports_user_data().await? {
                return Err(UserDataUnsupported::Host.into());
            }
        }

        let pick_disk = if let Some(hd) = host.disks.first() {
            hd
        } else {
            bail!("No host disk found")
        };

        let region = self.db.get_host_region(template.region_id).await?;
        let cost_plan = self.db.get_cost_plan(template.cost_plan_id).await?;

        // Create subscription for this VM
        let subscription = Subscription {
            id: 0,
            user_id: user.id,
            company_id: region.company_id,
            name: format!("{} subscription", template.name),
            description: None,
            created: Utc::now(),
            expires: None,
            is_active: false,
            is_setup: false,
            currency: cost_plan.currency.clone(),
            interval_amount: cost_plan.interval_amount,
            interval_type: cost_plan.interval_type,
            setup_fee: 0,
            // Default new VM subscriptions to auto-renew. Renewal only actually
            // fires when the user has a saved payment method (the worker checks),
            // so this is a no-op for users without one.
            auto_renewal_enabled: true,
            external_id: None,
        };
        let line_item = SubscriptionLineItem {
            id: 0,
            subscription_id: 0,
            subscription_type: LineItemType::Vps,
            name: template.name.clone(),
            description: None,
            amount: cost_plan.amount,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: None,
        };
        let (subscription_id, line_item_ids) = self
            .db
            .insert_subscription_with_line_items(&subscription, vec![line_item])
            .await?;
        let subscription_line_item_id = line_item_ids[0];

        let mut new_vm = Vm {
            id: 0,
            host_id: host.host.id,
            user_id: user.id,
            image_id: image.id,
            template_id: Some(template.id),
            custom_template_id: None,
            subscription_line_item_id,
            ssh_key_id: Some(ssh_key.id),
            disk_id: pick_disk.disk.id,
            mac_address: "ff:ff:ff:ff:ff:ff".to_string(),
            ssh_host_keys: None,
            user_data: user_data.map(Into::into),
            user_data_cleared: false,
            deleted: false,
            ref_code: self.foreign_ref_code(user.id, ref_code).await,
            disabled: false,
            fw_policy_in: None,
            fw_policy_out: None,
            admin_notes: None,
            desired_running: false,
        };

        let new_id = self.db.insert_vm(&new_vm).await?;
        new_vm.id = new_id;

        // Update subscription and line item names now that the VM ID is known
        let mut sub = self.db.get_subscription(subscription_id).await?;
        sub.name = format!("VM{} subscription", new_vm.id);
        self.db.update_subscription(&sub).await?;

        let mut li = self
            .db
            .get_subscription_line_item(subscription_line_item_id)
            .await?;
        li.name = format!("VM{} - {}", new_vm.id, template.name);
        self.db.update_subscription_line_item(&li).await?;

        Ok(new_vm)
    }

    /// Provision a new VM for a user on the database
    ///
    /// Note:
    /// 1. Does not create a VM on the host machine
    /// 2. Does not assign any IP resources
    pub async fn provision_custom(
        &self,
        user_id: u64,
        mut template: VmCustomTemplate,
        image_id: u64,
        ssh_key_id: u64,
        ref_code: Option<String>,
        user_data: Option<String>,
    ) -> Result<Vm> {
        let user = self.db.get_user(user_id).await?;
        lnvps_api_common::sanctions::ensure_orders_allowed(self.db.as_ref(), user.id).await?;
        let pricing = self.db.get_custom_pricing(template.pricing_id).await?;
        let image = self.db.get_os_image(image_id).await?;
        let ssh_key = self.db.get_user_ssh_key(ssh_key_id).await?;
        if ssh_key.user_id != user.id {
            bail!("SSH key does not belong to this user");
        }

        if !pricing.enabled {
            bail!("Cant create VM from disabled custom pricing");
        }
        if let Some(exp) = pricing.expires.as_ref()
            && exp < &Utc::now()
        {
            bail!("Cant create VM from expired custom pricing");
        }
        if !image.enabled {
            bail!("Cant create VM from disabled os image");
        }
        ensure_image_arch_compatible(image.cpu_arch, template.cpu_arch)?;
        check_user_data_image(&image, user_data.as_deref())?;

        apply_custom_pricing_limits(&mut template, &pricing);

        // Reject out-of-range specs at order time (pricing itself no longer
        // validates, so existing/grandfathered VMs can still be priced/renewed).
        PricingEngine::validate_custom_vm_spec(&self.db, &template).await?;

        let cap = HostCapacityService::new(self.db.clone());
        let host = cap
            .get_host_for_template_ip_aware(pricing.region_id, &template, None)
            .await?;

        if user_data.is_some() {
            let client = self.host_client(&host.host).await?;
            if !client.supports_user_data().await? {
                return Err(UserDataUnsupported::Host.into());
            }
        }

        let pick_disk = if let Some(hd) = host.disks.first() {
            hd
        } else {
            bail!("No host disk found")
        };

        // insert custom templates
        let template_id = self.db.insert_custom_vm_template(&template).await?;
        let region = self.db.get_host_region(pricing.region_id).await?;

        // Create subscription for this custom VM. It bills on the pricing model's
        // interval (monthly unless the model says otherwise); the amount is
        // computed at payment time.
        let subscription = Subscription {
            id: 0,
            user_id: user.id,
            company_id: region.company_id,
            name: "Custom VM subscription".to_string(),
            description: None,
            created: Utc::now(),
            expires: None,
            is_active: false,
            is_setup: false,
            currency: pricing.currency.clone(),
            interval_amount: pricing.interval_amount.max(1),
            interval_type: pricing.interval_type,
            setup_fee: 0,
            // Default new custom VM subscriptions to auto-renew (see note above).
            auto_renewal_enabled: true,
            external_id: None,
        };
        let line_item = SubscriptionLineItem {
            id: 0,
            subscription_id: 0,
            subscription_type: LineItemType::Vps,
            name: pricing.name.clone(),
            description: None,
            // Recorded base monthly amount; the exact charge is recomputed from
            // the VM's specs (and IP assignments) at payment time. Filled in
            // below once the VM id is known.
            amount: 0,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: None,
        };
        let (subscription_id, line_item_ids) = self
            .db
            .insert_subscription_with_line_items(&subscription, vec![line_item])
            .await?;
        let subscription_line_item_id = line_item_ids[0];

        let mut new_vm = Vm {
            id: 0,
            host_id: host.host.id,
            user_id: user.id,
            image_id: image.id,
            template_id: None,
            custom_template_id: Some(template_id),
            subscription_line_item_id,
            ssh_key_id: Some(ssh_key.id),
            disk_id: pick_disk.disk.id,
            mac_address: "ff:ff:ff:ff:ff:ff".to_string(),
            ssh_host_keys: None,
            user_data: user_data.map(Into::into),
            user_data_cleared: false,
            deleted: false,
            ref_code: self.foreign_ref_code(user.id, ref_code).await,
            disabled: false,
            fw_policy_in: None,
            fw_policy_out: None,
            admin_notes: None,
            desired_running: false,
        };

        let new_id = self.db.insert_vm(&new_vm).await?;
        new_vm.id = new_id;

        // Update subscription and line item names now that the VM ID is known
        let mut sub = self.db.get_subscription(subscription_id).await?;
        sub.name = format!("VM{} subscription", new_vm.id);
        self.db.update_subscription(&sub).await?;

        let mut li = self
            .db
            .get_subscription_line_item(subscription_line_item_id)
            .await?;
        li.name = format!("VM{} - {}", new_vm.id, pricing.name);
        // Record the base amount per billing interval now that the VM id is known. With no IP
        // assignments yet this prices the base config plus the minimum 1x IPv4/IPv6.
        let price = PricingEngine::get_custom_vm_cost_amount(&self.db, &template).await?;
        li.amount = price.total();
        self.db.update_subscription_line_item(&li).await?;

        Ok(new_vm)
    }

    /// Import a VM that already exists on a host but isn't tracked in the
    /// database (issue #166).
    ///
    /// The VM is assigned to `user_id` and billed via the region's custom
    /// pricing (which is required — import fails if the region has none). The
    /// VM's current specs (CPU/memory/disk) are captured into a custom template.
    /// No changes are made on the host; this only creates the database records.
    ///
    /// The database VM id is fixed by the host's id mapping (e.g. Proxmox
    /// `vmid = db_id + 100`) so that all subsequent lifecycle operations target
    /// the correct host VM.
    pub async fn import_vm(&self, host_id: u64, host_vm_id: i64, user_id: u64) -> Result<Vm> {
        // A probe's domain name parses to an id past `i64::MAX`, so it arrives
        // here as a negative number: comparing the unsigned interpretation is
        // what catches it. Left to the database's unsigned range it would be an
        // accident rather than a guard, and only after a row was attempted.
        if crate::provisioner::is_probe(host_vm_id as u64) {
            bail!("Host VM {host_vm_id} is an LNVPS probe and is not importable");
        }
        let user = self.db.get_user(user_id).await?;
        let host = self.db.get_host(host_id).await?;

        // Discover the VM on the host
        let client = get_host_client(&self.db, &host, &self.provisioner_config).await?;
        let spec = client
            .list_host_vms()
            .await?
            .into_iter()
            .find(|v| v.host_vm_id == host_vm_id)
            .ok_or_else(|| anyhow!("VM {} not found on host {}", host_vm_id, host_id))?;

        // The host VM must map to a managed database id
        let vm_id = spec.mapped_vm_id.ok_or_else(|| {
            anyhow!(
                "Host VM {} is outside the managed id range and cannot be imported",
                host_vm_id
            )
        })?;

        // Reject if a live VM already occupies this id
        if let Ok(existing) = self.db.get_vm(vm_id).await
            && !existing.deleted
        {
            bail!("VM {} is already tracked in the database", vm_id);
        }

        // Region custom pricing is required for import
        let pricing = self
            .db
            .list_custom_pricing(host.region_id)
            .await?
            .into_iter()
            // Never an hourly model: an imported VM would silently become
            // credit-only billing, which its owner did not choose.
            .find(|p| {
                p.enabled
                    && p.interval_type != IntervalType::Hour
                    && p.expires.map(|e| e > Utc::now()).unwrap_or(true)
            })
            .ok_or_else(|| {
                anyhow!(
                    "No enabled custom pricing for region {}, cannot import VM",
                    host.region_id
                )
            })?;

        // Pick the host disk backing this VM (match on the storage pool name,
        // else fall back to the first enabled/available disk).
        let host_disks = self.db.list_host_disks(host.id).await?;
        let disk = spec
            .disk_storage
            .as_ref()
            .and_then(|store| host_disks.iter().find(|d| &d.name == store))
            .or_else(|| host_disks.iter().find(|d| d.enabled))
            .or_else(|| host_disks.first())
            .ok_or_else(|| anyhow!("No host disk found for host {}", host.id))?
            .clone();

        // Placeholder OS image (image_id is a required FK). The imported VM
        // keeps its real disk; the image is only cosmetic / used on reinstall.
        let image = self
            .db
            .list_os_image()
            .await?
            .into_iter()
            .find(|i| i.enabled)
            .ok_or_else(|| anyhow!("No OS image available to use as import placeholder"))?;

        // Capture the current specs into a custom template
        let template = VmCustomTemplate {
            id: 0,
            cpu: spec.cpu,
            memory: spec.memory,
            disk_size: spec.disk_size,
            disk_type: disk.kind,
            disk_interface: disk.interface,
            pricing_id: pricing.id,
            // An imported VM's addresses are attached separately; record the
            // single-IPv4 offer every VM had before counts were sellable.
            ip4_count: 1,
            ip6_count: 1,
            cpu_mfg: pricing.cpu_mfg,
            cpu_arch: pricing.cpu_arch,
            cpu_features: pricing.cpu_features.clone(),
            disk_iops_read: pricing.disk_iops_read,
            disk_iops_write: pricing.disk_iops_write,
            disk_mbps_read: pricing.disk_mbps_read,
            disk_mbps_write: pricing.disk_mbps_write,
            network_mbps: pricing.network_mbps,
            cpu_limit: pricing.cpu_limit,
            firewall_rule_limit: None,
            transfer_gb: pricing.transfer_gb,
        };
        let template_id = self.db.insert_custom_vm_template(&template).await?;
        let region = self.db.get_host_region(host.region_id).await?;

        // Create a subscription for this imported VM (mirrors provision_custom)
        let subscription = Subscription {
            id: 0,
            user_id: user.id,
            company_id: region.company_id,
            name: "Imported VM subscription".to_string(),
            description: None,
            created: Utc::now(),
            expires: None,
            is_active: false,
            is_setup: false,
            currency: pricing.currency.clone(),
            interval_amount: pricing.interval_amount.max(1),
            interval_type: pricing.interval_type,
            setup_fee: 0,
            auto_renewal_enabled: true,
            external_id: None,
        };
        let line_item = SubscriptionLineItem {
            id: 0,
            subscription_id: 0,
            subscription_type: LineItemType::Vps,
            name: pricing.name.clone(),
            description: None,
            amount: 0,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: None,
        };
        let (subscription_id, line_item_ids) = self
            .db
            .insert_subscription_with_line_items(&subscription, vec![line_item])
            .await?;
        let subscription_line_item_id = line_item_ids[0];

        let new_vm = Vm {
            id: vm_id,
            host_id: host.id,
            user_id: user.id,
            image_id: image.id,
            template_id: None,
            custom_template_id: Some(template_id),
            subscription_line_item_id,
            ssh_key_id: None,
            disk_id: disk.id,
            mac_address: spec
                .mac_address
                .clone()
                .unwrap_or_else(|| "ff:ff:ff:ff:ff:ff".to_string()),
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

        // Insert with the explicit (mapped) id so lifecycle ops target the right host VM
        self.db.insert_vm_with_id(&new_vm).await?;

        // Name the subscription/line item and record the base monthly amount
        let mut sub = self.db.get_subscription(subscription_id).await?;
        sub.name = format!("VM{} subscription", new_vm.id);
        self.db.update_subscription(&sub).await?;

        let mut li = self
            .db
            .get_subscription_line_item(subscription_line_item_id)
            .await?;
        li.name = format!("VM{} - {}", new_vm.id, pricing.name);
        let price = PricingEngine::get_custom_vm_cost_amount(&self.db, &template).await?;
        li.amount = price.total();
        self.db.update_subscription_line_item(&li).await?;

        Ok(new_vm)
    }

    /// Apply vm config to host
    pub async fn apply_vm_config_to_host(&self, vm_id: u64) -> OpResult<()> {
        let info = FullVmInfo::load(vm_id, self.db.clone()).await?;
        let client = get_host_client(&self.db, &info.host, &self.provisioner_config).await?;
        client.configure_vm(&info).await
    }

    /// Create the pipeline instance for spawning this vm
    pub async fn spawn_vm_pipeline(
        &self,
        vm_id: u64,
    ) -> Result<Pipeline<'_, SpawnVmContext, anyhow::Error>> {
        if self.read_only {
            bail!("Cant spawn VM's in read-only mode")
        }

        let info = FullVmInfo::load(vm_id, self.db.clone()).await?;
        check_user_data_image(&info.image, info.vm.user_data.as_ref().map(|s| s.as_str()))?;

        let ctx = SpawnVmContext {
            db: self.db.clone(),
            network: self.network.clone(),
            host_client: self.host_client(&info.host).await?,
            generated_mac: None,
            created_ips: vec![],
            // What the row held before this run touched anything, so a rollback
            // can put it back instead of assuming there was nothing there.
            mac_before: info.vm.mac_address.clone(),
            info,
        };
        Ok(Pipeline::new(ctx)
            .with_retry_policy(Self::retry_policy())
            .step_with_rollback(
                "ip_allocation",
                |ctx| {
                    Box::pin(async move {
                        ctx.assign_ips().await?;
                        // Save VM immediately so MAC is available in DB for ARP setup
                        ctx.db.update_vm(&ctx.info.vm).await?;
                        Ok(())
                    })
                },
                |ctx| {
                    Box::pin(async move {
                        // rollback any remote resources as we didn't save the assignments to the database yet
                        ctx.rollback_assign_ips().await
                    })
                },
            )
            .step_with_rollback(
                "host_spawn",
                |ctx| {
                    Box::pin(async move {
                        ctx.info.vm.desired_running = true;
                        ctx.host_client.create_vm(&ctx.info).await?;
                        ctx.db
                            .set_vm_desired_running(ctx.info.vm.id, true)
                            .await
                            .map_err(|e| lnvps_api_common::retry::OpError::Fatal(e.into()))?;
                        Ok(())
                    })
                },
                |ctx| Box::pin(async move { ctx.host_client.delete_vm(&ctx.info.vm).await }),
            )
            .step_with_rollback(
                "arp_setup",
                |ctx| {
                    Box::pin(async move {
                        for ip in &mut ctx.info.ips {
                            let range = ctx.db.get_ip_range(ip.ip_range_id).await?;
                            ctx.network.validate_ip_assignment(ip, &range)?;
                            ctx.network
                                .update_ip_assignment_access_policy(ip, &range)
                                .await?;
                        }
                        Ok(())
                    })
                },
                |ctx| {
                    Box::pin(async move {
                        for ip in &mut ctx.info.ips {
                            if ip.arp_ref.is_some() {
                                let range = ctx.db.get_ip_range(ip.ip_range_id).await?;
                                ctx.network
                                    .remove_ip_assignment_access_policy(ip, &range)
                                    .await?;
                            }
                        }
                        Ok(())
                    })
                },
            )
            // DNS is best-effort: forward (A/AAAA) and reverse (PTR) records are
            // convenience only and must never fail/tear down an otherwise
            // healthy deploy. In particular OVH rejects a PTR with a 4xx (fatal,
            // no retry) until the forward name resolves — the classic
            // chicken-and-egg — which previously destroyed the VM. On failure we
            // log and continue; any missing records are reconciled later.
            .step_with_rollback(
                "dns_forward",
                |ctx| {
                    Box::pin(async move {
                        for ip in &mut ctx.info.ips {
                            if let Err(e) = ctx.network.update_forward_ip_dns(ip).await {
                                warn!(
                                    "Forward DNS for {} failed (continuing, will reconcile later): {}",
                                    ip.ip, e
                                );
                            }
                        }
                        Ok(())
                    })
                },
                |ctx| {
                    Box::pin(async move {
                        for ip in &mut ctx.info.ips {
                            if ip.dns_forward_ref.is_some() {
                                ctx.network.remove_ip_dns(ip).await?;
                            }
                        }
                        Ok(())
                    })
                },
            )
            .step_with_rollback(
                "dns_reverse",
                |ctx| {
                    Box::pin(async move {
                        for ip in &mut ctx.info.ips {
                            if let Err(e) = ctx.network.update_reverse_ip_dns(ip).await {
                                warn!(
                                    "Reverse DNS for {} failed (continuing, will reconcile later): {}",
                                    ip.ip, e
                                );
                            }
                        }
                        Ok(())
                    })
                },
                |ctx| {
                    Box::pin(async move {
                        for ip in &mut ctx.info.ips {
                            if ip.dns_reverse_ref.is_some() {
                                ctx.network.remove_ip_dns(ip).await?;
                            }
                        }
                        Ok(())
                    })
                },
            )
            .step_with_rollback(
                "save_ips",
                |ctx| {
                    Box::pin(async move {
                        for ip in &mut ctx.info.ips {
                            if ip.id != 0 {
                                // IP already inserted, skip
                                continue;
                            }
                            ctx.network.persist_ip_assignment(ip).await?;
                            // Remember it so a rollback removes this row and
                            // only this row.
                            ctx.created_ips.push(ip.id);
                        }
                        Ok(())
                    })
                },
                |ctx| {
                    Box::pin(async move {
                        // Only the assignments this run inserted. A spawn is
                        // also re-run over VMs that already exist (the worker
                        // does it when a VM is missing from the host the
                        // database names), and wiping every assignment of a
                        // live VM would take its addresses, static ARP and DNS
                        // with it. They can be hard-deleted because they were
                        // never used.
                        let created: Vec<u64> = ctx.created_ips.clone();
                        if created.is_empty() {
                            return Ok(());
                        }
                        let mut ips = ctx.db.list_vm_ip_assignments(ctx.info.vm.id).await?;
                        for ip in ips.iter_mut().filter(|i| created.contains(&i.id)) {
                            let range = ctx.db.get_ip_range(ip.ip_range_id).await?;
                            ctx.network.delete_ip_assignment(ip, &range).await?;
                        }
                        for id in created {
                            ctx.db.hard_delete_vm_ip_assignment(id).await?;
                        }
                        ctx.created_ips.clear();
                        Ok(())
                    })
                },
            ))
    }

    /// Delete a VM and its associated resources.
    ///
    /// When `purge` is set the VM is permanently removed from the database along
    /// with all of its related records (history, firewall rules, IP
    /// assignments, and its subscription + payment history) via
    /// [`LNVpsDb::hard_delete_vm`]. Otherwise the VM is soft-deleted
    /// (`deleted = 1`), matching production behaviour for paid VMs, and its
    /// subscription is deactivated so billing stops (issue #361) — the same
    /// rule the admin app-deployment delete applies.
    ///
    /// Callers pass `purge = true` for never-paid (new) VMs and super-admin
    /// forced deletions so that they leave nothing behind in the database.
    pub async fn delete_vm(&self, vm_id: u64, purge: bool) -> OpResult<()> {
        let vm = self.db.get_vm(vm_id).await?;
        let line_item_id = vm.subscription_line_item_id;
        let host = self.db.get_host(vm.host_id).await?;

        let client = get_host_client(&self.db, &host, &self.provisioner_config).await?;
        let pipeline = Pipeline::new((self.db.clone(), client, self.network.clone()))
            .step("host_delete_vm", |ctx| Box::pin(ctx.1.delete_vm(&vm)))
            .step("delete_ips", |ctx| {
                Box::pin(ctx.2.delete_all_ip_assignments(vm_id))
            })
            .step("delete_vm_db", move |ctx| {
                Box::pin(async move {
                    if purge {
                        Ok(ctx.0.hard_delete_vm(vm_id).await?)
                    } else {
                        // Stop billing before soft-deleting: a soft-deleted VM
                        // that keeps an active, auto-renewing subscription is
                        // still invoiced and still reports as active in admin.
                        // Only this VM's line item stops; the subscription ends
                        // once nothing on it is active, so other products
                        // sharing it keep running and billing.
                        // The VM's line item and its add-ons (e.g. paid
                        // snapshots) all stop with it.
                        let item = ctx.0.get_subscription_line_item(line_item_id).await?;
                        let items = ctx
                            .0
                            .list_subscription_line_items(item.subscription_id)
                            .await?;
                        let owned = SubscriptionLineItem::with_addons(&items, line_item_id);
                        for li in items.iter().filter(|li| owned.contains(&li.id)) {
                            if li.deactivated_at.is_none() {
                                let mut li = li.clone();
                                li.deactivated_at = Some(Utc::now());
                                ctx.0.update_subscription_line_item(&li).await?;
                            }
                        }
                        // Only products independent of this VM keep the
                        // subscription alive.
                        let others_active = items
                            .iter()
                            .any(|li| !owned.contains(&li.id) && li.is_active());
                        if !others_active {
                            let mut sub = ctx.0.get_subscription(item.subscription_id).await?;
                            if sub.is_active || sub.auto_renewal_enabled {
                                sub.is_active = false;
                                sub.auto_renewal_enabled = false;
                                ctx.0.update_subscription(&sub).await?;
                            }
                        }
                        Ok(ctx.0.delete_vm(vm_id).await?)
                    }
                })
            });
        pipeline.execute().await?;
        Ok(())
    }

    /// Re-install a VM: stop it, wipe & re-import the primary disk from the
    /// current image template, then start it again. This is the pipeline that
    /// previously ran inline in the web API request; it now lives here so it can
    /// be driven from the worker (serialised with spawn, avoiding races).
    ///
    /// `FullVmInfo` is loaded fresh so any image change persisted by the caller
    /// is reflected in the imported template.
    pub async fn reinstall_vm(&self, vm_id: u64) -> OpResult<()> {
        if self.read_only {
            op_fatal!("Cant re-install VM's in read-only mode");
        }

        let info = FullVmInfo::load(vm_id, self.db.clone()).await?;
        check_user_data_image(&info.image, info.vm.user_data.as_ref().map(|s| s.as_str()))?;
        let host_client = self.host_client(&info.host).await?;

        struct ReinstallContext {
            db: Arc<dyn LNVpsDb>,
            vm_id: u64,
            client: Arc<dyn VmHostClient>,
            info: FullVmInfo,
        }

        let ctx = ReinstallContext {
            db: self.db.clone(),
            vm_id,
            client: host_client,
            info,
        };

        Pipeline::new(ctx)
            .with_retry_policy(Self::retry_policy())
            .step("stop_vm", |ctx| {
                Box::pin(async move {
                    info!("Stopping VM {} for reinstall", ctx.vm_id);
                    ctx.client.stop_vm(&ctx.info.vm).await
                })
            })
            .step("refresh_cloud_init", |ctx| {
                Box::pin(async move {
                    let fresh = FullVmInfo::load(ctx.vm_id, ctx.db.clone()).await?;
                    Self::check_reinstall_vm(&ctx.info.vm, &fresh.vm)?;
                    check_user_data_image(
                        &fresh.image,
                        fresh.vm.user_data.as_ref().map(|script| script.as_str()),
                    )?;
                    ctx.client.refresh_cloud_init(&fresh).await?;
                    let current = ctx.db.get_vm(ctx.vm_id).await?;
                    Self::check_reinstall_vm(&fresh.vm, &current)?;
                    ctx.info = fresh;
                    Ok(())
                })
            })
            .step("clear_snapshots", |ctx| {
                Box::pin(async move {
                    let cleared = clear_snapshots(ctx.client.as_ref(), &ctx.info.vm).await?;
                    if cleared > 0 {
                        info!(
                            "Deleted {} snapshots of VM {} for reinstall",
                            cleared, ctx.vm_id
                        );
                    }
                    Ok(())
                })
            })
            .step("remove_cleared_user_data", |ctx| {
                Box::pin(async move { ctx.client.remove_cleared_user_data(&ctx.info.vm).await })
            })
            .step("unlink_disk", |ctx| {
                Box::pin(async move {
                    info!("Unlinking disk for VM {}", ctx.vm_id);
                    ctx.client.unlink_primary_disk(&ctx.info.vm).await
                })
            })
            .step("import_template_disk", |ctx| {
                Box::pin(async move {
                    // import_template_disk already imports AND resizes the primary
                    // disk to the template size; a separate resize step here would
                    // ask Proxmox to resize to the same size, which it rejects as a
                    // disallowed shrink and surfaces as a 500 (see issue #142).
                    info!("Importing template disk for VM {}", ctx.vm_id);
                    ctx.client.import_template_disk(&ctx.info).await
                })
            })
            .step("start_vm", |ctx| {
                Box::pin(async move {
                    info!("Starting VM {} after reinstall", ctx.vm_id);
                    ctx.client.start_vm(&ctx.info.vm).await
                })
            })
            .execute()
            .await?;
        Ok(())
    }

    fn check_reinstall_vm(expected: &Vm, current: &Vm) -> OpResult<()> {
        if current.deleted
            || current.user_id != expected.user_id
            || current.ssh_key_id != expected.ssh_key_id
            || current.image_id != expected.image_id
            || current.host_id != expected.host_id
            || current.disk_id != expected.disk_id
            || current.user_data_cleared != expected.user_data_cleared
        {
            op_fatal!("The VM changed during reinstall. Start a new reinstall request.");
        }
        Ok(())
    }

    async fn snapshot_client(&self, vm_id: u64) -> OpResult<(lnvps_db::Vm, Arc<dyn VmHostClient>)> {
        let vm = self.db.get_vm(vm_id).await?;
        let host = self.db.get_host(vm.host_id).await?;
        let client = get_host_client(&self.db, &host, &self.provisioner_config).await?;
        Ok((vm, client))
    }

    pub async fn list_snapshots(&self, vm_id: u64) -> OpResult<Vec<VmSnapshot>> {
        let (vm, client) = self.snapshot_client(vm_id).await?;
        client.list_snapshots(&vm).await
    }

    pub async fn snapshot_slots(&self, vm_id: u64) -> Result<usize> {
        Ok(self
            .db
            .list_vm_addons(vm_id)
            .await?
            .into_iter()
            .find(|a| a.kind == VmAddonKind::Snapshot)
            .map(|a| a.quantity as usize)
            .unwrap_or(0))
    }

    pub async fn trim_snapshots(&self, vm_id: u64, keep: usize) -> OpResult<Vec<String>> {
        let (vm, client) = self.snapshot_client(vm_id).await?;
        let mut held = client.list_snapshots(&vm).await?;
        held.sort_by_key(|s| s.created);
        let excess = held.len().saturating_sub(keep);
        let mut deleted = Vec::with_capacity(excess);
        for s in held.into_iter().take(excess) {
            info!(
                "Deleting snapshot {} of VM {} over its slots",
                s.name, vm_id
            );
            client.delete_snapshot(&vm, &s.name).await?;
            deleted.push(s.name);
        }
        Ok(deleted)
    }

    pub async fn create_snapshot(
        &self,
        vm_id: u64,
        name: &str,
        description: Option<&str>,
    ) -> OpResult<()> {
        if self.read_only {
            op_fatal!("Cant snapshot VM's in read-only mode");
        }
        let (vm, client) = self.snapshot_client(vm_id).await?;
        let existing = client.list_snapshots(&vm).await?;
        let limit = self.snapshot_slots(vm_id).await?;
        check_new_snapshot(&existing, limit, name, description)?;
        info!("Snapshotting VM {} as {}", vm_id, name);
        client.create_snapshot(&vm, name, description).await
    }

    pub async fn rollback_snapshot(&self, vm_id: u64, name: &str) -> OpResult<()> {
        if self.read_only {
            op_fatal!("Cant restore VM's in read-only mode");
        }
        validate_snapshot_name(name)?;
        let (vm, client) = self.snapshot_client(vm_id).await?;
        check_restorable(&client.list_snapshots(&vm).await?, name)?;
        info!("Restoring VM {} to snapshot {}", vm_id, name);
        client.rollback_snapshot(&vm, name).await?;
        let info = FullVmInfo::load(vm_id, self.db.clone()).await?;
        client.configure_vm(&info).await?;
        client.start_vm(&vm).await
    }

    pub async fn delete_snapshot(&self, vm_id: u64, name: &str) -> OpResult<()> {
        validate_snapshot_name(name)?;
        let (vm, client) = self.snapshot_client(vm_id).await?;
        client.delete_snapshot(&vm, name).await
    }

    pub async fn run_snapshot_action(
        &self,
        vm_id: u64,
        user_id: Option<u64>,
        action: &SnapshotAction,
        history: &VmHistoryLogger,
    ) -> OpResult<()> {
        let (result, logged) = match action {
            SnapshotAction::Create { name, description } => (
                self.create_snapshot(vm_id, name, description.as_deref())
                    .await,
                VmHistoryActionType::SnapshotCreated,
            ),
            SnapshotAction::Restore { name } => (
                self.rollback_snapshot(vm_id, name).await,
                VmHistoryActionType::SnapshotRestored,
            ),
            SnapshotAction::Delete { name } => (
                self.delete_snapshot(vm_id, name).await,
                VmHistoryActionType::SnapshotDeleted,
            ),
        };
        if result.is_ok()
            && let Err(e) = history
                .log_vm_snapshot(vm_id, user_id, logged, action.name())
                .await
        {
            warn!("Failed to log snapshot history for VM {}: {}", vm_id, e);
        }
        result
    }

    /// Start a VM
    pub async fn start_vm(&self, vm_id: u64) -> OpResult<()> {
        let vm = self.db.get_vm(vm_id).await?;
        let host = self.db.get_host(vm.host_id).await?;

        let client = get_host_client(&self.db, &host, &self.provisioner_config).await?;
        client.start_vm(&vm).await?;
        lnvps_api_common::host::record_desired_running(&self.db, client.as_ref(), &vm, true)
            .await?;
        Ok(())
    }

    /// Stop a running VM
    pub async fn stop_vm(&self, vm_id: u64) -> OpResult<()> {
        let vm = self.db.get_vm(vm_id).await?;
        let host = self.db.get_host(vm.host_id).await?;

        let client = get_host_client(&self.db, &host, &self.provisioner_config).await?;
        client.stop_vm(&vm).await?;
        lnvps_api_common::host::record_desired_running(&self.db, client.as_ref(), &vm, false)
            .await?;
        Ok(())
    }

    /// Convert a VM from standard template to custom template
    pub async fn convert_to_custom_template(&self, vm_id: u64, cfg: &UpgradeConfig) -> Result<()> {
        let (mut vm, _, new_custom_template) = self.create_upgrade_template(vm_id, cfg).await?;

        // Insert the new custom template
        let custom_template_id = self
            .db
            .insert_custom_vm_template(&new_custom_template)
            .await?;

        // Update the VM to use the custom template instead of the standard template
        vm.template_id = None;
        vm.custom_template_id = Some(custom_template_id);

        self.db.update_vm(&vm).await?;

        // Bill the subscription on the custom pricing model's interval
        let new_pricing = self
            .db
            .get_custom_pricing(new_custom_template.pricing_id)
            .await?;
        let line_item = self
            .db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let mut subscription = self.db.get_subscription(line_item.subscription_id).await?;
        subscription.interval_amount = new_pricing.interval_amount.max(1);
        subscription.interval_type = new_pricing.interval_type;
        self.db.update_subscription(&subscription).await?;

        // Calculate the new base-currency cost for the new custom template and update the line
        // item's amount so the displayed subscription cost reflects the upgraded specs.
        let new_price =
            PricingEngine::get_custom_vm_cost_amount(&self.db, &new_custom_template).await?;

        // Update the line item: mark as VmRenewal (no longer VmUpgrade), store the new config,
        // and update the renewal amount to the new template's base-currency cost.
        let mut updated_line_item = line_item;
        updated_line_item.subscription_type = LineItemType::Vps;
        updated_line_item.configuration = Some(serde_json::to_value(cfg)?);
        updated_line_item.amount = new_price.total();
        self.db
            .update_subscription_line_item(&updated_line_item)
            .await?;

        Ok(())
    }

    /// Update the subscription line item's renewal amount for a VM that already uses a custom
    /// template.  Called after the custom template's specs have been updated in the database so
    /// that `ApiSubscriptionLineItem.price` reflects the new cost.
    pub async fn update_line_item_cost_for_custom_vm(&self, vm_id: u64) -> Result<()> {
        let vm = self.db.get_vm(vm_id).await?;
        let custom_template_id = vm
            .custom_template_id
            .ok_or_else(|| anyhow::anyhow!("VM does not have a custom template"))?;
        let template = self.db.get_custom_vm_template(custom_template_id).await?;

        let new_price = PricingEngine::get_custom_vm_cost_amount(&self.db, &template).await?;

        let mut line_item = self
            .db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        line_item.amount = new_price.total();
        self.db.update_subscription_line_item(&line_item).await?;

        Ok(())
    }

    /// Create a new custom template using a vm's existing standard template
    async fn create_upgrade_template(
        &self,
        vm_id: u64,
        cfg: &UpgradeConfig,
    ) -> Result<(Vm, VmTemplate, VmCustomTemplate)> {
        let vm = self.db.get_vm(vm_id).await?;

        // Only allow upgrading VMs with standard templates
        let template_id = vm
            .template_id
            .ok_or_else(|| anyhow::anyhow!("VM must have a standard template to upgrade"))?;
        let current_template = self.db.get_vm_template(template_id).await?;

        // The same selection the upgrade quote used, so the customer is moved
        // onto the model they were charged for.
        let subscription = self
            .db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await?;
        let custom_pricing = select_custom_pricing(
            &self.db,
            current_template.region_id,
            current_template.disk_type,
            current_template.disk_interface,
            current_template.cpu_mfg,
            current_template.cpu_arch,
            &current_template.cpu_features,
            Some((
                subscription.interval_type,
                subscription.interval_amount.max(1),
            )),
        )
        .await?;

        let (transfer_gb, network_mbps) = upgrade_bandwidth(
            cfg,
            &custom_pricing,
            current_template.transfer_gb,
            current_template.network_mbps,
        )?;

        // Build the new custom template with upgraded specs, copying resource limits from pricing
        let new_custom_template = VmCustomTemplate {
            id: 0,
            cpu: cfg.new_cpu.unwrap_or(current_template.cpu),
            memory: cfg.new_memory.unwrap_or(current_template.memory),
            disk_size: cfg.new_disk.unwrap_or(current_template.disk_size),
            disk_type: current_template.disk_type,
            disk_interface: current_template.disk_interface,
            pricing_id: custom_pricing.id,
            // An upgrade changes cpu/memory/disk only; the VM keeps the address
            // counts it was sold, so its price must not move on that dimension.
            ip4_count: current_template.ip4_count,
            ip6_count: current_template.ip6_count,
            cpu_mfg: current_template.cpu_mfg.clone(),
            cpu_arch: current_template.cpu_arch.clone(),
            cpu_features: current_template.cpu_features.clone(),
            disk_iops_read: custom_pricing.disk_iops_read,
            disk_iops_write: custom_pricing.disk_iops_write,
            disk_mbps_read: custom_pricing.disk_mbps_read,
            disk_mbps_write: custom_pricing.disk_mbps_write,
            network_mbps,
            cpu_limit: custom_pricing.cpu_limit,
            transfer_gb,
            ..Default::default()
        };

        // Validate the upgrade (ensure we're not downgrading)
        ensure!(
            new_custom_template.cpu >= current_template.cpu,
            "Cannot downgrade CPU"
        );
        ensure!(
            new_custom_template.memory >= current_template.memory,
            "Cannot downgrade memory"
        );
        ensure!(
            new_custom_template.disk_size >= current_template.disk_size,
            "Cannot downgrade disk"
        );

        Ok((vm, current_template, new_custom_template))
    }

    pub fn v6_to_allocation(
        v6: &mut AvailableIp,
        vm_id: u64,
        mac_address: &str,
    ) -> OpResult<VmIpAssignment> {
        match v6.mode {
            // it's a bit awkward, but we need to update the IP AFTER its been picked
            // simply because sometimes we don't know the MAC of the NIC yet
            IpRangeAllocationMode::SlaacEui64 => {
                let mac = NetworkProvisioner::parse_mac(mac_address)?;
                let addr = NetworkProvisioner::calculate_eui64(&mac, &v6.ip)?;
                v6.ip =
                    IpNetwork::new(addr, v6.ip.prefix()).context("failed to parse IPv6 address")?;
            }
            _ => {}
        }
        Ok(VmIpAssignment {
            vm_id,
            ip_range_id: v6.range_id,
            ip: v6.ip.ip().to_string(),
            ..Default::default()
        })
    }
}

/// Context object for spawning vms using [Pipeline]
pub struct SpawnVmContext {
    db: Arc<dyn LNVpsDb>,
    /// Vm to be spawned
    info: FullVmInfo,
    /// The client impl to provision this vm on the host
    host_client: Arc<dyn VmHostClient>,
    /// Network provisioner access
    network: VmNetworkProvisioner,

    /// Generated mac address, can be rolled back if the entry has an ID
    generated_mac: Option<ArpEntry>,

    /// Ids of the IP assignments this run inserted, so a rollback can remove
    /// exactly those and leave a pre-existing VM's addresses alone.
    created_ips: Vec<u64>,

    /// The VM's MAC as the pipeline found it.
    ///
    /// A spawn is not only run on brand-new VMs: the worker also re-runs it
    /// when a VM cannot be found on the host the database points at, which
    /// happens whenever placement has drifted. Rolling such a run back must
    /// restore this value rather than the unassigned placeholder — the MAC of a
    /// live VM is its identity to the router's static ARP, the firewall and
    /// SLAAC, and losing it also makes every "has this VM been provisioned?"
    /// check answer no.
    mac_before: String,
}

impl SpawnVmContext {
    async fn get_range_router(&self, range: &IpRange) -> OpResult<Option<Arc<dyn Router>>> {
        if let Some(ap) = range.access_policy_id {
            let ap = self.db.get_access_policy(ap).await?;
            if let Some(rid) = ap.router_id {
                return Ok(Some(get_router(&self.db, rid).await?));
            }
        }
        Ok(None)
    }

    async fn assign_mac(&mut self, assignment: &mut VmIpAssignment) -> OpResult<()> {
        if let Some(mac) = self.generated_mac.as_ref() {
            self.info.vm.mac_address = mac.mac_address.to_string();
            return Ok(());
        }
        let range = self.db.get_ip_range(assignment.ip_range_id).await?;
        if !self.info.ranges.iter().any(|r| r.id == range.id) {
            self.info.ranges.push(range.clone()); // always push the ranges, even if assignment fails
        }

        // ask router first if it wants to set the MAC
        if let Some(router) = self.get_range_router(&range).await?
            && let Some(mac) = router
                .generate_mac(&assignment.ip, &format!("VM{}", assignment.vm_id))
                .await?
        {
            self.info.vm.mac_address = mac.mac_address.clone();
            assignment.arp_ref = mac.id.clone();
            self.generated_mac = Some(mac);
            return Ok(());
        }

        // ask the host next to generate the mac
        let mac = self.host_client.generate_mac(&self.info.vm).await?;
        self.info.vm.mac_address = mac.clone();
        self.generated_mac = Some(ArpEntry {
            id: None,
            address: assignment.ip.clone(),
            mac_address: mac,
            interface: None,
            comment: None,
        });
        Ok(())
    }

    async fn assign_ips(&mut self) -> OpResult<()> {
        if !self.info.ips.is_empty() {
            info!(
                "VM {} already has {} ips, skipping",
                self.info.vm.id,
                self.info.ips.len()
            );
            // TODO: we should try to fill any missing assignments here too
            return Ok(());
        }

        let (ip4_count, ip6_count) = self.info.ip_counts();
        let network = NetworkProvisioner::new(self.db.clone());
        // Asking for zero IPv4 is a valid offer; asking for some and not getting
        // them is unsatisfiable, so the picker failing here is fatal.
        let picked = match network
            .pick_ips_for_region(self.info.host.region_id, ip4_count, ip6_count)
            .await
        {
            Ok(p) => p,
            Err(e) => op_fatal!("Cannot provision VM: {}", e),
        };

        for v4 in picked.ip4 {
            let mut assignment = VmIpAssignment {
                vm_id: self.info.vm.id,
                ip_range_id: v4.range_id,
                ip: v4.ip.ip().to_string(),
                ..Default::default()
            };

            // The router-generated vMAC is per-VM, not per-address, so it is only
            // generated for the first assignment; later ones reuse the VM's MAC.
            self.assign_mac(&mut assignment).await?;
            self.info.ips.push(assignment);
            if !self.info.ranges.iter().any(|r| r.id == v4.range_id) {
                self.info
                    .ranges
                    .push(self.db.get_ip_range(v4.range_id).await?);
            }
        }

        for mut v6 in picked.ip6 {
            let assignment = VmProvisioner::v6_to_allocation(
                &mut v6,
                self.info.vm.id,
                &self.info.vm.mac_address,
            )?;
            self.info.ips.push(assignment);
            if !self.info.ranges.iter().any(|r| r.id == v6.range_id) {
                self.info
                    .ranges
                    .push(self.db.get_ip_range(v6.range_id).await?);
            }
        }

        Ok(())
    }

    async fn rollback_assign_ips(&mut self) -> OpResult<()> {
        // The router-generated vMAC is a single remote resource (tied to the v4
        // address), not one-per-IP. Remove it exactly once and tolerate a
        // missing entry so rollback always completes. Previously this looped
        // over every IP and re-removed the same vMAC — with v4+v6 that meant a
        // second removal of an already-deleted entry, which the real OVH client
        // reports as a hard error and aborts the rollback.
        if let Some(arp_id) = self.generated_mac.as_ref().and_then(|m| m.id.clone()) {
            // Find the router from whichever assigned range has one.
            let mut router = None;
            for ip in &self.info.ips {
                if let Some(range) = self.info.ranges.iter().find(|r| r.id == ip.ip_range_id)
                    && let Some(r) = self.get_range_router(range).await?
                {
                    router = Some(r);
                    break;
                }
            }
            if let Some(router) = router
                && let Err(e) = router.remove_arp_entry(&arp_id).await
            {
                warn!(
                    "Failed to remove vMAC {} during rollback (continuing): {}",
                    arp_id, e
                );
            }
        }

        // Put the MAC back to whatever the pipeline found. The forward step
        // persisted the generated MAC to the DB, so a VM that had none must not
        // be left with a MAC and no IP assignment — but a VM that arrived with
        // one keeps it, because this run did not give it that MAC and its
        // ARP/firewall/SLAAC identity depends on it.
        if self.info.vm.mac_address != self.mac_before {
            self.info.vm.mac_address = self.mac_before.clone();
            self.db.update_vm(&self.info.vm).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::mocks::UserDataHost;
    use lnvps_api_common::VmRunningState;

    #[tokio::test]
    async fn user_data_image_compatibility_checks_release_and_artifact() -> Result<()> {
        use OsDistribution::*;

        let db = MockDb::default();
        let mut image = db.get_os_image(1).await?;
        for (distribution, version, artifact, supported) in [
            (Debian, "11", "debian-11-genericcloud-amd64.raw", false),
            (Debian, "12", "debian-12-genericcloud-amd64.raw", true),
            (Debian, "12.8", "debian.img", true),
            (Debian, "12junk", "debian.img", false),
            (Debian, "12..8", "debian.img", false),
            (Debian, "bullseye", "debian.img", false),
            (Debian, "LaTeSt", "debian.img", true),
            (Ubuntu, "20", "ubuntu.img", false),
            (Ubuntu, "20.04", "focal-server-cloudimg-amd64.img", false),
            (Ubuntu, "20.04LTS", "ubuntu.img", false),
            (Ubuntu, "focal", "ubuntu.img", false),
            (Ubuntu, "22.04.1", "jammy-server-cloudimg-amd64.img", true),
            (Ubuntu, "22.04", "ubuntu.img", true),
            (Ubuntu, "22.04.4", "ubuntu.img", true),
            (Ubuntu, "22.10", "ubuntu.img", true),
            (Ubuntu, "24.04 LTS", "ubuntu.img", true),
            (Ubuntu, "24.10", "ubuntu.img", true),
            (Ubuntu, "24.04.1.2.3", "ubuntu.img", false),
            (Ubuntu, "24.00", "ubuntu.img", false),
            (Ubuntu, "22.13 LTS", "ubuntu.img", false),
            (Ubuntu, "22.04LTS", "ubuntu.img", true),
            (Ubuntu, "22.04 LTS", "ubuntu.img", true),
            (Ubuntu, "22.04_LTS", "ubuntu.img", true),
            (Ubuntu, "22.04junk", "ubuntu.img", false),
            (Ubuntu, "22.04.4junk", "ubuntu.img", false),
            (Ubuntu, "latest", "ubuntu-server-cloudimg-amd64.img", true),
            (CentOS, "7", "CentOS-7-x86_64-GenericCloud.qcow2", false),
            (CentOS, "7.9", "centos.qcow2", false),
            (
                CentOS,
                "8",
                "CentOS-8-GenericCloud-8.4.2105-20210603.0.x86_64.qcow2",
                false,
            ),
            (CentOS, "8.5", "centos.qcow2", false),
            (
                CentOS,
                "9",
                "CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2",
                true,
            ),
            (
                CentOS,
                "9",
                "CentOS-Stream-GenericCloud-9-20220101.0.x86_64.qcow2",
                false,
            ),
            (
                CentOS,
                "9",
                "CentOS-Stream-GenericCloud-9-20261212.0.aarch64.qcow2",
                true,
            ),
            (
                CentOS,
                "9",
                "CentOS-Stream-GenericCloud-9-20239999.0.x86_64.qcow2",
                false,
            ),
            (CentOS, "10", "centos.qcow2", true),
            (CentOS, "stream", "centos.qcow2", false),
            (
                RedHatEnterprise,
                "7",
                "rhel-server-7.9-x86_64-kvm.qcow2",
                false,
            ),
            (RedHatEnterprise, "8.6", "rhel-8.6-x86_64-kvm.qcow2", false),
            (RedHatEnterprise, "8.7", "rhel-8.7-x86_64-kvm.qcow2", true),
            (RedHatEnterprise, "9", "rhel-9.0-x86_64-kvm.qcow2", false),
            (RedHatEnterprise, "9", "rhel-9.1-x86_64-kvm.qcow2", true),
            (RedHatEnterprise, "9.0", "rhel-latest.qcow2", false),
            (RedHatEnterprise, "9.1", "rhel.qcow2", true),
            (RedHatEnterprise, "Plow", "rhel.qcow2", false),
            (
                AlmaLinux,
                "8",
                "AlmaLinux-8-GenericCloud-8.10-20260831.x86_64.qcow2",
                true,
            ),
            (
                AlmaLinux,
                "8",
                "AlmaLinux-8-GenericCloud-8.6-20220513.x86_64.qcow2",
                false,
            ),
            (
                AlmaLinux,
                "8",
                "AlmaLinux-8-GenericCloud-latest.x86_64.qcow2",
                true,
            ),
            (AlmaLinux, "8", "almalinux.qcow2", false),
            (AlmaLinux, "10", "almalinux.qcow2", true),
            (
                RockyLinux,
                "9",
                "Rocky-9-GenericCloud.latest.x86_64.qcow2",
                true,
            ),
            (
                RockyLinux,
                "9",
                "Rocky-9-GenericCloud-9.0-20220706.0.x86_64.qcow2",
                false,
            ),
            (RockyLinux, "10.1", "rocky.qcow2", true),
            (
                RockyLinux,
                "9",
                "vault/rocky/9.0/images/x86_64/Rocky-9-GenericCloud.latest.x86_64.qcow2",
                false,
            ),
            (
                RockyLinux,
                "9",
                "pub/rocky/9.9/images/x86_64/Rocky-9-GenericCloud.latest.x86_64.qcow2",
                true,
            ),
            (
                RockyLinux,
                "9",
                "Rocky-9-GenericCloud-9.0-20230101.0.x86_64.qcow2",
                false,
            ),
            (RockyLinux, "Latest", "rocky-latest.qcow2", false),
            (RockyLinux, "9junk", "rocky-latest.qcow2", false),
            (Fedora, "35", "fedora.qcow2", false),
            (Fedora, "36", "fedora.qcow2", true),
            (Fedora, "44", "fedora.qcow2", true),
            (Fedora, "latest", "fedora.qcow2", false),
            (Fedora, "cloud", "fedora.qcow2", false),
            (OpenSUSE, "15", "opensuse.qcow2", false),
            (OpenSUSE, "15.5", "opensuse.qcow2", false),
            (OpenSUSE, "15.6", "opensuse.qcow2", true),
            (OpenSUSE, "16.0", "opensuse.qcow2", true),
            (OpenSUSE, "42.3", "opensuse.qcow2", false),
            (OpenSUSE, "Tumbleweed", "opensuse.qcow2", true),
            (OpenSUSE, "leap", "opensuse.qcow2", false),
            (
                ArchLinux,
                "Latest",
                "Arch-Linux-x86_64-cloudimg.qcow2",
                true,
            ),
            (FreeBSD, "14.2", "freebsd.qcow2", false),
            (OpenBSD, "7.8", "openbsd.qcow2", false),
            (NetBSD, "10.1", "netbsd.qcow2", false),
            (VoidLinux, "Latest", "void.qcow2", false),
            (Alpine, "3.24", "alpine-x86_64-cloudinit-r0.qcow2", true),
            (Alpine, "3.24", "alpine-x86_64-tiny-r0.qcow2", false),
            (
                Gentoo,
                "Latest",
                "di-amd64-cloudinit-20261217T134558Z.qcow2",
                true,
            ),
            (Gentoo, "Latest", "gentoo.qcow2", false),
        ] {
            image.distribution = distribution;
            image.version = version.into();
            image.url = format!("https://example.com/{artifact}");
            assert_eq!(
                check_user_data_image(&image, Some("#!/bin/sh\n")).is_ok(),
                supported,
                "{distribution} {version}: {artifact}"
            );
            check_user_data_image(&image, None)?;
        }

        image.distribution = NixOS;
        for (flavour, supported) in [
            ("cloudinit", true),
            ("Encrypted", true),
            ("minimal", false),
            ("", false),
        ] {
            image.flavour = flavour.into();
            assert_eq!(
                check_user_data_image(&image, Some("#!/bin/sh\n")).is_ok(),
                supported,
                "NixOS flavour {flavour:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn catalog_replacement_blocks_scripted_spawn_and_reinstall_before_host_access()
    -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (user, key) = add_user(&db).await?;
        let provisioner =
            make_provisioner(db.clone()).with_host_clients(|_| Arc::new(UserDataHost::new(1)));
        let vm = provisioner
            .provision(user.id, 1, 1, key.id, None, Some("#!/bin/sh\n".into()))
            .await?;
        db.os_images
            .lock()
            .await
            .get_mut(&vm.image_id)
            .unwrap()
            .distribution = OsDistribution::FreeBSD;
        let provisioner =
            provisioner.with_host_clients(|_| panic!("incompatible image reached the host"));

        let error = provisioner
            .spawn_vm_pipeline(vm.id)
            .await
            .err()
            .expect("spawn should refuse the incompatible image");
        assert!(error.is::<UserDataUnsupported>());
        let error = provisioner.reinstall_vm(vm.id).await.unwrap_err();
        assert!(error.is_fatal());
        assert!(error.inner().is::<UserDataUnsupported>());
        let error = lnvps_api_common::ApiError::from(error);
        assert_eq!(error.code, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(error.error, UserDataUnsupported::Image.to_string());
        Ok(())
    }

    #[tokio::test]
    async fn marketplace_node_forwards_user_data_steps() -> Result<()> {
        use crate::host::marketplace_node::MarketplaceNodeHost;
        use lnvps_api_common::node_control::NodeControl;
        use std::sync::atomic::{AtomicU64, Ordering};

        let db = Arc::new(MockDb::default());
        let (user, key) = add_user(&db).await?;
        let vm = make_provisioner(db.clone())
            .provision(user.id, 1, 1, key.id, None, None)
            .await?;
        let info = FullVmInfo::load(vm.id, db.clone()).await?;

        // Only the inner refresh runs the hook. The trait default would call
        // `configure_vm` without it.
        let refreshed = Arc::new(AtomicU64::new(0));
        let mut inner = UserDataHost::new(1);
        let calls = inner.calls.clone();
        inner.refresh_hook = Some(Arc::new({
            let refreshed = refreshed.clone();
            move |vm_id| {
                refreshed.store(vm_id, Ordering::Relaxed);
                Box::pin(async { Ok(()) })
            }
        }));
        let host = MarketplaceNodeHost::new(
            Arc::new(inner),
            NodeControl::new(&"01".repeat(32))?,
            Default::default(),
            Default::default(),
        );
        host.refresh_cloud_init(&info).await?;
        assert_eq!(refreshed.load(Ordering::Relaxed), vm.id);

        host.remove_cleared_user_data(&vm).await?;
        assert_eq!(
            calls.lock().unwrap().last(),
            Some(&"remove_cleared_user_data")
        );
        Ok(())
    }

    #[cfg(feature = "agent")]
    #[tokio::test]
    async fn reinstall_refreshes_transferred_vm_cloud_init_before_replacing_disk() -> Result<()> {
        use lnvps_db::AdminDb;

        let db = Arc::new(MockDb::default());
        let (old_owner, old_key) = add_user(&db).await?;
        let (new_owner, new_key) = add_user(&db).await?;
        let host = Arc::new(UserDataHost::new(1));
        let provisioner = make_provisioner(db.clone()).with_host_clients({
            let host = host.clone();
            move |_| host.clone()
        });
        let vm = provisioner
            .provision(
                old_owner.id,
                1,
                1,
                old_key.id,
                None,
                Some("#!/bin/sh\necho previous-owner".into()),
            )
            .await?;
        let info = FullVmInfo::load(vm.id, db.clone()).await?;
        host.configure_vm(&info).await?;
        assert!(host.attached_user_data.lock().unwrap().is_some());

        db.admin_transfer_vm(vm.id, new_owner.id).await?;
        let mut transferred = db.get_vm(vm.id).await?;
        transferred.ssh_key_id = Some(new_key.id);
        db.update_vm(&transferred).await?;
        host.calls.lock().unwrap().clear();

        provisioner.reinstall_vm(vm.id).await?;

        assert!(host.attached_user_data.lock().unwrap().is_none());
        let calls = host.calls.lock().unwrap();
        let phases: Vec<_> = calls
            .iter()
            .copied()
            .filter(|call| {
                matches!(
                    *call,
                    "stop_vm"
                        | "configure_vm"
                        | "list_snapshots"
                        | "remove_cleared_user_data"
                        | "unlink_primary_disk"
                        | "import_template_disk"
                        | "start_vm"
                )
            })
            .collect();
        assert_eq!(
            phases,
            [
                "stop_vm",
                "configure_vm",
                "list_snapshots",
                "remove_cleared_user_data",
                "unlink_primary_disk",
                "import_template_disk",
                "start_vm"
            ]
        );
        Ok(())
    }

    #[test]
    fn reinstall_rejects_a_script_erased_since_the_last_check() {
        let vm = Vm::default();
        let mut erased = vm.clone();
        erased.user_data_cleared = true;
        assert!(VmProvisioner::check_reinstall_vm(&vm, &vm).is_ok());
        assert!(VmProvisioner::check_reinstall_vm(&vm, &erased).is_err());
    }

    #[tokio::test]
    async fn reinstall_rejects_key_change_during_refresh() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (owner, key) = add_user(&db).await?;
        let new_key_id = db
            .insert_user_ssh_key(&UserSshKey {
                name: "replacement-key".into(),
                key_data: "ssh-rsa BBB==".into(),
                ..key.clone()
            })
            .await?;
        let mut host = UserDataHost::new(1);
        host.refresh_hook = Some(Arc::new({
            let db = db.clone();
            move |vm_id| {
                let db = db.clone();
                Box::pin(async move {
                    let mut vm = db.get_vm(vm_id).await?;
                    vm.ssh_key_id = Some(new_key_id);
                    db.update_vm(&vm).await?;
                    Ok(())
                })
            }
        }));
        let host = Arc::new(host);
        let provisioner = make_provisioner(db.clone()).with_host_clients({
            let host = host.clone();
            move |_| host.clone()
        });
        let vm = provisioner
            .provision(owner.id, 1, 1, key.id, None, None)
            .await?;

        let result = provisioner.reinstall_vm(vm.id).await;
        assert_eq!(db.get_vm(vm.id).await?.ssh_key_id, Some(new_key_id));
        let error = result.expect_err("a key change during refresh must abort reinstall");
        assert!(error.is_fatal());
        assert!(
            error
                .inner()
                .to_string()
                .contains("The VM changed during reinstall")
        );
        assert_eq!(*host.calls.lock().unwrap(), ["stop_vm", "configure_vm"]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn reinstall_retries_transient_refresh_failure_and_stops_on_permanent_failure()
    -> Result<()> {
        use lnvps_api_common::retry::OpError;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let _snapshots = crate::mocks::MockVmHost::exclusive_snapshots().await;
        for permanent in [false, true] {
            let db = Arc::new(MockDb::default());
            let (owner, key) = add_user(&db).await?;
            let mut host = UserDataHost::new(1);
            let attempts = AtomicUsize::new(0);
            host.refresh_hook = Some(Arc::new(move |_| {
                let attempt = attempts.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move {
                    if permanent {
                        Err(OpError::Fatal(anyhow!("seed refresh refused")))
                    } else if attempt == 0 {
                        Err(OpError::Transient(anyhow!("seed refresh interrupted")))
                    } else {
                        Ok(())
                    }
                })
            }));
            let host = Arc::new(host);
            let provisioner = make_provisioner(db.clone()).with_host_clients({
                let host = host.clone();
                move |_| host.clone()
            });
            let vm = provisioner
                .provision(owner.id, 1, 1, key.id, None, None)
                .await?;

            let result = provisioner.reinstall_vm(vm.id).await;
            if permanent {
                let error = result.expect_err("permanent refresh failure must abort reinstall");
                assert!(error.inner().to_string().contains("seed refresh refused"));
                assert_eq!(*host.calls.lock().unwrap(), ["stop_vm", "configure_vm"]);
            } else {
                result?;
                assert_eq!(
                    *host.calls.lock().unwrap(),
                    [
                        "stop_vm",
                        "configure_vm",
                        "configure_vm",
                        "list_snapshots",
                        "remove_cleared_user_data",
                        "unlink_primary_disk",
                        "import_template_disk",
                        "start_vm",
                    ]
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn user_data_is_checked_before_order_writes_and_stored_for_both_orders() -> Result<()> {
        for custom in [false, true] {
            for (distribution, filename, capability, expected_error) in [
                (OsDistribution::Debian, "debian-12.img", 1, None),
                (
                    OsDistribution::Debian,
                    "debian-12.img",
                    0,
                    Some("cannot deliver"),
                ),
                (
                    OsDistribution::Debian,
                    "debian-12.img",
                    2,
                    Some("capability lookup failed"),
                ),
                (
                    OsDistribution::FreeBSD,
                    "freebsd.qcow2",
                    2,
                    Some("OS image"),
                ),
                (
                    OsDistribution::Alpine,
                    "alpine-3.24.4-x86_64-tiny-r0.qcow2",
                    2,
                    Some("OS image"),
                ),
                (OsDistribution::Alpine, "alpine.qcow2", 2, Some("OS image")),
                (
                    OsDistribution::Alpine,
                    "alpine-3.24.4-x86_64-cloudinit-r0.qcow2",
                    1,
                    None,
                ),
            ] {
                let db = Arc::new(MockDb::default());
                let mut image = db.get_os_image(1).await?;
                image.distribution = distribution;
                image.url = format!("https://example.com/{filename}");
                db.os_images.lock().await.insert(image.id, image);
                let (user, key) = add_user(&db).await?;
                let prov = make_provisioner(db.clone())
                    .with_host_clients(move |_| Arc::new(UserDataHost::new(capability)));
                let before_vms = db.vms.lock().await.len();
                let before_subs = db.subscriptions.lock().await.len();
                let before_payments = db.subscription_payments.lock().await.len();
                let script = "#!/bin/sh\necho stored-script";
                let result = if custom {
                    let pricing_id =
                        insert_custom_pricing(&db, DiskType::SSD, DiskInterface::PCIe).await?;
                    prov.provision_custom(
                        user.id,
                        VmCustomTemplate {
                            cpu: 2,
                            memory: 4 * GB,
                            disk_size: 50 * GB,
                            disk_type: DiskType::SSD,
                            disk_interface: DiskInterface::PCIe,
                            pricing_id,
                            ..Default::default()
                        },
                        1,
                        key.id,
                        None,
                        Some(script.into()),
                    )
                    .await
                } else {
                    prov.provision_on_host(user.id, 1, 1, key.id, None, None, Some(script.into()))
                        .await
                };
                if let Some(expected_error) = expected_error {
                    let error = result.unwrap_err();
                    assert!(error.to_string().contains(expected_error), "{error}");
                    if error.is::<UserDataUnsupported>() {
                        assert_eq!(
                            lnvps_api_common::ApiError::from(error).code,
                            axum::http::StatusCode::BAD_REQUEST
                        );
                    } else {
                        assert_eq!(expected_error, "capability lookup failed");
                    }
                    assert_eq!(db.vms.lock().await.len(), before_vms);
                    assert_eq!(db.subscriptions.lock().await.len(), before_subs);
                    assert_eq!(db.subscription_payments.lock().await.len(), before_payments);
                } else {
                    let vm = result?;
                    assert_eq!(vm.user_data.as_ref().unwrap().as_str(), script);
                    assert_eq!(
                        db.get_vm(vm.id).await?.user_data.as_ref().unwrap().as_str(),
                        script
                    );
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn late_payment_revives_vm_without_script_but_build_needs_ssh_key_reassigned()
    -> Result<()> {
        let db = Arc::new(MockDb::default());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let (user, key) = add_user(&db).await?;
        let provisioner =
            make_provisioner(db.clone()).with_host_clients(|_| Arc::new(UserDataHost::new(1)));
        let vm = provisioner
            .provision(
                user.id,
                1,
                1,
                key.id,
                None,
                Some("#!/bin/sh\necho erased".into()),
            )
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        db.delete_vm(vm.id).await?;
        assert_eq!(
            db.vms.lock().await[&vm.id]
                .user_data
                .as_ref()
                .unwrap()
                .as_str(),
            ""
        );
        sub_handler.complete_payment(&payment).await?;
        let mut revived = db.get_vm(vm.id).await?;
        assert!(!revived.deleted);
        assert!(revived.user_data.is_none());
        assert!(revived.ssh_key_id.is_none());
        let error = FullVmInfo::load(vm.id, db.clone())
            .await
            .err()
            .expect("revived VM still needs an SSH key");
        assert_eq!(
            error.to_string(),
            format!("VM {} has no SSH key assigned", vm.id)
        );
        assert!(!error.to_string().contains("script was cleared"));
        revived.ssh_key_id = Some(key.id);
        db.update_vm(&revived).await?;
        let info = FullVmInfo::load(vm.id, db.clone()).await?;
        assert!(info.vm.user_data.is_none());
        let data = lnvps_api_common::host::cloud_init::user_data(&info)?;
        assert!(data.starts_with("#cloud-config\n"));
        assert!(!data.contains("echo erased"));
        Ok(())
    }

    #[test]
    fn image_arch_compat_matching_and_any() {
        // Exact match
        assert!(ensure_image_arch_compatible(CpuArch::X86_64, CpuArch::X86_64).is_ok());
        assert!(ensure_image_arch_compatible(CpuArch::ARM64, CpuArch::ARM64).is_ok());
        // Unknown on either side == "any"
        assert!(ensure_image_arch_compatible(CpuArch::Unknown, CpuArch::ARM64).is_ok());
        assert!(ensure_image_arch_compatible(CpuArch::X86_64, CpuArch::Unknown).is_ok());
        assert!(ensure_image_arch_compatible(CpuArch::Unknown, CpuArch::Unknown).is_ok());
    }

    #[test]
    fn image_arch_compat_mismatch_rejected() {
        assert!(ensure_image_arch_compatible(CpuArch::X86_64, CpuArch::ARM64).is_err());
        assert!(ensure_image_arch_compatible(CpuArch::ARM64, CpuArch::X86_64).is_err());
    }

    use crate::mocks::{MockDnsServer, MockNode, MockOnChainProvider, MockRouter};
    use crate::settings::mock_settings;
    use crate::subscription::{
        SubscriptionHandler, SubscriptionLineItemHandler, VmLineItemHandler,
    };
    use lnvps_api_common::{
        ChannelWorkCommander, GB, InMemoryRateCache, MockDb, MockExchangeRate, TB, Ticker,
        WorkCommander, WorkJob,
    };
    use lnvps_db::{
        AccessPolicy, DiskInterface, DiskType, IntervalType, LNVpsDbBase, NetworkAccessPolicy,
        RouterKind, Subscription, User, UserSshKey, VmCustomPricing, VmCustomPricingDisk,
        VmTemplate,
    };
    use std::net::IpAddr;
    use std::str::FromStr;

    const ROUTER_BRIDGE: &str = "bridge1";

    pub fn settings() -> Settings {
        mock_settings()
    }

    async fn add_user(db: &Arc<MockDb>) -> Result<(User, UserSshKey)> {
        let pubkey: [u8; 32] = rand::random();

        let user_id = db.upsert_user(&pubkey).await?;
        let mut new_key = UserSshKey {
            id: 0,
            name: "test-key".to_string(),
            user_id,
            created: Default::default(),
            key_data: "ssh-rsa AAA==".into(),
        };
        let ssh_key = db.insert_user_ssh_key(&new_key).await?;
        new_key.id = ssh_key;
        Ok((db.get_user(user_id).await?, new_key))
    }

    #[tokio::test]
    async fn basic() -> Result<()> {
        env_logger::try_init().ok();
        let settings = settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        // add static arp policy
        {
            let mut r = db.router.lock().await;
            r.insert(
                1,
                lnvps_db::Router {
                    id: 1,
                    name: "mock-router".to_string(),
                    enabled: true,
                    kind: RouterKind::MockRouter,
                    url: "https://localhost".to_string(),
                    token: "username:password".into(),
                },
            );
            let mut p = db.access_policy.lock().await;
            p.insert(
                1,
                AccessPolicy {
                    id: 1,
                    name: "static-arp".to_string(),
                    kind: NetworkAccessPolicy::StaticArp,
                    router_id: Some(1),
                    interface: Some(ROUTER_BRIDGE.to_string()),
                },
            );
            let mut i = db.ip_range.lock().await;
            let r = i.get_mut(&1).unwrap();
            r.access_policy_id = Some(1);
            r.reverse_zone_id = Some("mock-rev-zone-id".to_string());
            r.reverse_dns_server_id = Some(1);
            let r = i.get_mut(&2).unwrap();
            r.reverse_zone_id = Some("mock-v6-rev-zone-id".to_string());
            r.reverse_dns_server_id = Some(1);
        }

        let wrk: Arc<dyn WorkCommander> = Arc::new(ChannelWorkCommander::new());
        let dns = MockDnsServer::new();
        dns.zones.lock().await.clear(); // reset dns server zones
        let sub_handler = SubscriptionHandler::new(
            settings,
            db.clone(),
            node.clone(),
            Arc::new(MockOnChainProvider::default()),
            None,
            rates.clone(),
            lnvps_api_common::VatClient::new(),
            wrk.clone(),
            VmStateCache::new(),
        )?;
        let provisioner = sub_handler.vm_provisioner();

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(
                user.id,
                1,
                1,
                ssh_key.id,
                Some("mock-ref".to_string()),
                None,
            )
            .await?;
        println!("{:?}", vm);

        let sub = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;

        // renew vm
        let payment = sub_handler
            .renew_subscription(sub.id, PaymentMethod::Lightning, 1)
            .await?;
        assert!(
            vm.subscription_line_item_id > 0,
            "VM must have a subscription line item"
        );
        // No VAT rates are loaded into the pricing engine's VatClient in this
        // test and the mock company/user have no EU country, so the place-of-
        // supply determination yields no tax. (VAT logic is covered by the
        // pricing engine unit tests.)
        assert_eq!(payment.tax, 0);

        // check invoice amount matches rounded amount+tax
        let inv = node.invoices.lock().await;
        if let Some(i) = inv.get(&hex::encode(payment.id)) {
            assert_eq!(i.amount, round_msat_to_sat(payment.amount + payment.tax));
        } else {
            bail!("Invoice doesnt exist");
        }

        // spawn vm
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        let vm = db.get_vm(vm.id).await?;
        // check resources
        let router = MockRouter::new();
        let arp_entries = router.list_arp_entry().await?;
        // Find the ARP entry for this VM (MockRouter state is shared across tests)
        let arp = arp_entries
            .iter()
            .find(|e| e.mac_address == vm.mac_address)
            .expect("ARP entry for VM should exist");
        assert_eq!(&vm.mac_address, &arp.mac_address);
        assert_eq!(vm.ref_code, Some("mock-ref".to_string()));
        assert_eq!(ROUTER_BRIDGE, arp.interface.as_ref().unwrap());
        println!("{:?}", arp);

        let ips = db.list_vm_ip_assignments(vm.id).await?;
        assert_eq!(2, ips.len());

        // lookup v4 ip
        let v4 = ips.iter().find(|r| r.ip_range_id == 1).unwrap();
        println!("{:?}", v4);
        assert_eq!(v4.ip, arp.address);
        assert_eq!(v4.ip_range_id, 1);
        assert_eq!(v4.vm_id, vm.id);
        assert!(v4.dns_forward.is_some());
        assert!(v4.dns_reverse.is_some());
        assert!(v4.dns_reverse_ref.is_some());
        assert!(v4.dns_forward_ref.is_some());
        assert_eq!(v4.dns_reverse, v4.dns_forward);

        // assert IP address is not CIDR
        assert!(IpAddr::from_str(&v4.ip).is_ok());
        assert!(!v4.ip.ends_with("/8"));
        assert!(!v4.ip.ends_with("/24"));

        // lookup v6 ip
        let v6 = ips.iter().find(|r| r.ip_range_id == 2).unwrap();
        println!("{:?}", v6);
        assert_eq!(v6.ip_range_id, 2);
        assert_eq!(v6.vm_id, vm.id);
        assert!(v6.dns_forward.is_some());
        assert!(v6.dns_reverse.is_some());
        assert!(v6.dns_reverse_ref.is_some());
        assert!(v6.dns_forward_ref.is_some());
        assert_eq!(v6.dns_reverse, v6.dns_forward);

        // test zones have dns entries
        {
            let zones = dns.zones.lock().await;
            assert_eq!(zones.get("mock-rev-zone-id").unwrap().len(), 1);
            assert_eq!(zones.get("mock-v6-rev-zone-id").unwrap().len(), 1);
            assert_eq!(zones.get("mock-forward-zone-id").unwrap().len(), 2);

            let v6 = zones
                .get("mock-v6-rev-zone-id")
                .unwrap()
                .iter()
                .next()
                .unwrap();
            assert_eq!(v6.1.kind, "PTR");
            assert!(v6.1.name.ends_with("0.0.d.f.ip6.arpa"));
        }

        // now expire
        provisioner.delete_vm(vm.id, false).await?;

        // test arp/dns is removed
        let arp = router.list_arp_entry().await?;
        // Verify this specific VM's ARP entry was removed (MockRouter state is shared)
        assert!(!arp.iter().any(|e| e.mac_address == vm.mac_address));

        // test dns entries are deleted
        {
            let zones = dns.zones.lock().await;
            assert_eq!(zones.get("mock-rev-zone-id").unwrap().len(), 0);
            assert_eq!(zones.get("mock-v6-rev-zone-id").unwrap().len(), 0);
            assert_eq!(zones.get("mock-forward-zone-id").unwrap().len(), 0);
        }

        // ensure IPS are deleted
        let ips = db.list_vm_ip_assignments(vm.id).await?;
        for ip in ips {
            println!("{:?}", ip);
            assert!(ip.arp_ref.is_none());
            assert!(ip.dns_forward.is_none());
            assert!(ip.dns_reverse.is_none());
            assert!(ip.dns_reverse_ref.is_none());
            assert!(ip.dns_forward_ref.is_none());
            assert!(ip.deleted);
        }

        Ok(())
    }

    #[tokio::test]
    async fn test_no_capacity() -> Result<()> {
        env_logger::try_init().ok();
        let settings = settings();
        let db = Arc::new(MockDb::default());
        let prov = VmProvisioner::new(settings.clone(), db.clone());

        let large_template = VmTemplate {
            id: 0,
            name: "mock-large-template".to_string(),
            enabled: true,
            created: Default::default(),
            expires: None,
            cpu: 64,
            cpu_mfg: Default::default(),
            cpu_arch: Default::default(),
            cpu_features: Default::default(),
            memory: 512 * GB,
            disk_size: 20 * TB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            cost_plan_id: 1,
            region_id: 1,
            ..Default::default()
        };
        let id = db.insert_vm_template(&large_template).await?;

        let (user, ssh_key) = add_user(&db).await?;

        let prov = prov.provision(user.id, id, 1, ssh_key.id, None, None).await;
        assert!(prov.is_err());
        if let Err(e) = prov {
            println!("{}", e);
            assert!(
                e.to_string()
                    .to_lowercase()
                    .contains("no hosts with enough capacity")
            )
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_provision_rejects_foreign_ssh_key() -> Result<()> {
        env_logger::try_init().ok();
        let settings = settings();
        let db = Arc::new(MockDb::default());
        let prov = VmProvisioner::new(settings.clone(), db.clone());

        let template = VmTemplate {
            id: 0,
            name: "mock-template".to_string(),
            enabled: true,
            cost_plan_id: 1,
            region_id: 1,
            ..Default::default()
        };
        let id = db.insert_vm_template(&template).await?;

        // Two separate users, each with their own SSH key
        let (user_a, _key_a) = add_user(&db).await?;
        let (_user_b, key_b) = add_user(&db).await?;

        // user_a tries to order a VM using user_b's SSH key
        let res = prov.provision(user_a.id, id, 1, key_b.id, None, None).await;
        assert!(res.is_err());
        let msg = res.unwrap_err().to_string().to_lowercase();
        assert!(
            msg.contains("ssh key does not belong"),
            "unexpected error: {msg}"
        );
        Ok(())
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    /// Build a minimal provisioner backed by the given MockDb (no DNS, no rates needed).
    fn make_provisioner(db: Arc<MockDb>) -> VmProvisioner {
        VmProvisioner::new(mock_settings(), db)
    }

    async fn make_sub_handler(db: Arc<MockDb>) -> Result<SubscriptionHandler> {
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;
        Ok(SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            lnvps_api_common::VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )?)
    }

    /// Insert a VmCustomPricing + one VmCustomPricingDisk into db and return the pricing id.
    async fn insert_custom_pricing(
        db: &MockDb,
        disk_type: DiskType,
        disk_interface: DiskInterface,
    ) -> Result<u64> {
        let mut pricing_map = db.custom_pricing.lock().await;
        let pricing_id = pricing_map.keys().max().unwrap_or(&0) + 1;
        pricing_map.insert(
            pricing_id,
            VmCustomPricing {
                id: pricing_id,
                name: "test-pricing".to_string(),
                enabled: true,
                region_id: 1,
                currency: "EUR".to_string(),
                cpu_cost: 100,
                memory_cost: 50,
                ip4_cost: 150,
                ip6_cost: 5,
                min_cpu: 1,
                max_cpu: 32,
                min_memory: GB,
                max_memory: 128 * GB,
                ..Default::default()
            },
        );
        drop(pricing_map);

        let mut disk_map = db.custom_pricing_disk.lock().await;
        let disk_id = disk_map.keys().max().unwrap_or(&0) + 1;
        disk_map.insert(
            disk_id,
            VmCustomPricingDisk {
                id: disk_id,
                pricing_id,
                kind: disk_type,
                interface: disk_interface,
                cost: 5,
                min_disk_size: GB,
                max_disk_size: 10 * TB,
            },
        );
        Ok(pricing_id)
    }

    /// Create a minimal subscription + line item for test VMs.
    /// Returns the line_item_id to set on the Vm.
    async fn make_test_subscription(db: &Arc<MockDb>, user_id: u64) -> Result<u64> {
        let (_sub_id, line_item_ids) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "test sub".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
                    is_active: false,
                    is_setup: false,
                    currency: "BTC".to_string(),
                    interval_amount: 1,
                    interval_type: IntervalType::Month,
                    setup_fee: 0,
                    auto_renewal_enabled: false,
                    external_id: None,
                },
                vec![lnvps_db::SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: lnvps_db::LineItemType::Vps,
                    name: "test item".to_string(),
                    description: None,
                    amount: 1000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await?;
        Ok(line_item_ids[0])
    }

    /// Insert a VM that uses the default mock standard template (template_id = 1).
    async fn insert_standard_template_vm(db: &Arc<MockDb>) -> Result<u64> {
        let (user, ssh_key) = add_user(db).await?;
        let subscription_line_item_id = make_test_subscription(db, user.id).await?;
        let vm_id = db
            .insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id: user.id,
                image_id: 1,
                template_id: Some(1),
                custom_template_id: None,
                subscription_line_item_id,
                ssh_key_id: Some(ssh_key.id),
                disk_id: 1,
                mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
                deleted: false,
                ..Default::default()
            })
            .await?;
        Ok(vm_id)
    }

    // ── create_upgrade_template tests ────────────────────────────────────────

    /// CPU-only upgrade: new_cpu is applied; memory and disk come from the template.
    #[tokio::test]
    async fn test_create_upgrade_template_cpu_upgrade() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        let cfg = UpgradeConfig {
            new_cpu: Some(4),
            new_memory: None,
            new_disk: None,
            ..Default::default()
        };
        let (_, template, new_tpl) = prov.create_upgrade_template(vm_id, &cfg).await?;

        assert_eq!(new_tpl.cpu, 4, "cpu should be upgraded value");
        assert_eq!(
            new_tpl.memory, template.memory,
            "memory should be unchanged"
        );
        assert_eq!(
            new_tpl.disk_size, template.disk_size,
            "disk should be unchanged"
        );
        assert_eq!(new_tpl.disk_type, template.disk_type);
        assert_eq!(new_tpl.disk_interface, template.disk_interface);
        assert_eq!(new_tpl.pricing_id, pricing_id);
        Ok(())
    }

    /// Memory-only upgrade: new_memory is applied; cpu and disk come from the template.
    #[tokio::test]
    async fn test_create_upgrade_template_memory_upgrade() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        let cfg = UpgradeConfig {
            new_cpu: None,
            new_memory: Some(8 * GB),
            new_disk: None,
            ..Default::default()
        };
        let (_, template, new_tpl) = prov.create_upgrade_template(vm_id, &cfg).await?;

        assert_eq!(new_tpl.cpu, template.cpu, "cpu should be unchanged");
        assert_eq!(new_tpl.memory, 8 * GB, "memory should be upgraded value");
        assert_eq!(
            new_tpl.disk_size, template.disk_size,
            "disk should be unchanged"
        );
        assert_eq!(new_tpl.pricing_id, pricing_id);
        Ok(())
    }

    /// Disk-only upgrade: new_disk is applied; cpu and memory come from the template.
    #[tokio::test]
    async fn test_create_upgrade_template_disk_upgrade() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        let cfg = UpgradeConfig {
            new_cpu: None,
            new_memory: None,
            new_disk: Some(128 * GB),
            ..Default::default()
        };
        let (_, template, new_tpl) = prov.create_upgrade_template(vm_id, &cfg).await?;

        assert_eq!(new_tpl.cpu, template.cpu, "cpu should be unchanged");
        assert_eq!(
            new_tpl.memory, template.memory,
            "memory should be unchanged"
        );
        assert_eq!(new_tpl.disk_size, 128 * GB, "disk should be upgraded value");
        assert_eq!(new_tpl.pricing_id, pricing_id);
        Ok(())
    }

    /// All fields upgraded together.
    #[tokio::test]
    async fn test_create_upgrade_template_all_fields() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        let cfg = UpgradeConfig {
            new_cpu: Some(8),
            new_memory: Some(16 * GB),
            new_disk: Some(256 * GB),
            ..Default::default()
        };
        let (_, _, new_tpl) = prov.create_upgrade_template(vm_id, &cfg).await?;

        assert_eq!(new_tpl.cpu, 8);
        assert_eq!(new_tpl.memory, 16 * GB);
        assert_eq!(new_tpl.disk_size, 256 * GB);
        assert_eq!(new_tpl.pricing_id, pricing_id);
        Ok(())
    }

    /// All UpgradeConfig fields None: every prop must be copied from the current template.
    #[tokio::test]
    async fn test_create_upgrade_template_no_changes() -> Result<()> {
        let db = Arc::new(MockDb::default());
        insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        let cfg = UpgradeConfig {
            new_cpu: None,
            new_memory: None,
            new_disk: None,
            ..Default::default()
        };
        let (_, template, new_tpl) = prov.create_upgrade_template(vm_id, &cfg).await?;

        assert_eq!(new_tpl.cpu, template.cpu);
        assert_eq!(new_tpl.memory, template.memory);
        assert_eq!(new_tpl.disk_size, template.disk_size);
        assert_eq!(new_tpl.disk_type, template.disk_type);
        assert_eq!(new_tpl.disk_interface, template.disk_interface);
        Ok(())
    }

    /// Error: VM has a custom template instead of a standard template.
    #[tokio::test]
    async fn test_create_upgrade_template_custom_template_vm_errors() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;

        let (user, ssh_key) = add_user(&db).await?;
        let custom_tpl_id = db
            .insert_custom_vm_template(&VmCustomTemplate {
                id: 0,
                cpu: 2,
                memory: 2 * GB,
                disk_size: 64 * GB,
                disk_type: DiskType::SSD,
                disk_interface: DiskInterface::PCIe,
                pricing_id,
                ..Default::default()
            })
            .await?;
        let vm_id = db
            .insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id: user.id,
                image_id: 1,
                template_id: None,
                custom_template_id: Some(custom_tpl_id),
                ssh_key_id: Some(ssh_key.id),
                disk_id: 1,
                mac_address: "aa:bb:cc:dd:ee:f0".to_string(),
                deleted: false,
                ..Default::default()
            })
            .await?;

        let prov = make_provisioner(db);
        let cfg = UpgradeConfig {
            new_cpu: Some(4),
            new_memory: None,
            new_disk: None,
            ..Default::default()
        };
        let result = prov.create_upgrade_template(vm_id, &cfg).await;
        assert!(result.is_err(), "should fail for custom-template VMs");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("standard template"),
            "error should mention standard template"
        );
        Ok(())
    }

    /// Error: attempting to downgrade CPU.
    #[tokio::test]
    async fn test_create_upgrade_template_cpu_downgrade_errors() -> Result<()> {
        let db = Arc::new(MockDb::default());
        insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        // Mock template has cpu = 2; requesting 1 is a downgrade.
        let cfg = UpgradeConfig {
            new_cpu: Some(1),
            new_memory: None,
            new_disk: None,
            ..Default::default()
        };
        let result = prov.create_upgrade_template(vm_id, &cfg).await;
        assert!(result.is_err(), "should fail for CPU downgrade");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("downgrade"),
            "error should mention downgrade"
        );
        Ok(())
    }

    /// Error: attempting to downgrade memory.
    #[tokio::test]
    async fn test_create_upgrade_template_memory_downgrade_errors() -> Result<()> {
        let db = Arc::new(MockDb::default());
        insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        // Mock template has memory = 2 GB; requesting 1 GB is a downgrade.
        let cfg = UpgradeConfig {
            new_cpu: None,
            new_memory: Some(GB),
            new_disk: None,
            ..Default::default()
        };
        let result = prov.create_upgrade_template(vm_id, &cfg).await;
        assert!(result.is_err(), "should fail for memory downgrade");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("downgrade"),
            "error should mention downgrade"
        );
        Ok(())
    }

    /// Error: attempting to downgrade disk.
    #[tokio::test]
    async fn test_create_upgrade_template_disk_downgrade_errors() -> Result<()> {
        let db = Arc::new(MockDb::default());
        insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        // Mock template has disk_size = 64 GB; requesting 32 GB is a downgrade.
        let cfg = UpgradeConfig {
            new_cpu: None,
            new_memory: None,
            new_disk: Some(32 * GB),
            ..Default::default()
        };
        let result = prov.create_upgrade_template(vm_id, &cfg).await;
        assert!(result.is_err(), "should fail for disk downgrade");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("downgrade"),
            "error should mention downgrade"
        );
        Ok(())
    }

    /// Error: no custom pricing available that matches the template's disk type/interface.
    #[tokio::test]
    async fn test_create_upgrade_template_no_compatible_pricing_errors() -> Result<()> {
        let db = Arc::new(MockDb::default());
        // Insert pricing for HDD/SATA only — incompatible with the mock template (SSD/PCIe).
        insert_custom_pricing(&*db, DiskType::HDD, DiskInterface::SATA).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db);

        let cfg = UpgradeConfig {
            new_cpu: Some(4),
            new_memory: None,
            new_disk: None,
            ..Default::default()
        };
        let result = prov.create_upgrade_template(vm_id, &cfg).await;
        assert!(
            result.is_err(),
            "should fail when no compatible pricing exists"
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("no custom pricing"),
            "error should mention missing custom pricing"
        );
        Ok(())
    }

    /// Insert a disabled custom pricing + disk into the mock db, returns pricing_id
    async fn insert_disabled_custom_pricing(db: &MockDb) -> Result<u64> {
        let mut pricing_map = db.custom_pricing.lock().await;
        let pricing_id = pricing_map.keys().max().unwrap_or(&0) + 1;
        pricing_map.insert(
            pricing_id,
            VmCustomPricing {
                id: pricing_id,
                name: "test-disabled".to_string(),
                enabled: false,
                region_id: 1,
                currency: "EUR".to_string(),
                cpu_cost: 100,
                memory_cost: 50,
                ip4_cost: 200,
                ip6_cost: 0,
                min_cpu: 1,
                max_cpu: 8,
                min_memory: GB,
                max_memory: 128 * GB,
                ..Default::default()
            },
        );
        drop(pricing_map);

        let mut disk_map = db.custom_pricing_disk.lock().await;
        let disk_id = disk_map.keys().max().unwrap_or(&0) + 1;
        disk_map.insert(
            disk_id,
            VmCustomPricingDisk {
                id: disk_id,
                pricing_id,
                kind: DiskType::SSD,
                interface: DiskInterface::PCIe,
                cost: 10,
                min_disk_size: GB,
                max_disk_size: 10 * TB,
            },
        );
        Ok(pricing_id)
    }

    #[tokio::test]
    async fn test_provision_custom_fails_with_disabled_pricing() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_disabled_custom_pricing(&db).await?;

        let (user, ssh_key) = add_user(&db).await?;
        let template = VmCustomTemplate {
            id: 0,
            cpu: 2,
            memory: 4 * GB,
            disk_size: 50 * GB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            pricing_id,
            ..Default::default()
        };

        let prov = make_provisioner(db);
        let result = prov
            .provision_custom(user.id, template, 1, ssh_key.id, None, None)
            .await;

        assert!(
            result.is_err(),
            "provision_custom should fail with disabled pricing"
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("disabled"),
            "error should mention disabled"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_renew_vm_with_disabled_pricing_succeeds() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_disabled_custom_pricing(&db).await?;

        // Insert a custom template linked to the disabled pricing
        let (user, ssh_key) = add_user(&db).await?;
        let custom_template_id = db
            .insert_custom_vm_template(&VmCustomTemplate {
                id: 0,
                cpu: 2,
                memory: 4 * GB,
                disk_size: 50 * GB,
                disk_type: DiskType::SSD,
                disk_interface: DiskInterface::PCIe,
                pricing_id,
                ..Default::default()
            })
            .await?;

        // Directly insert VM (bypassing provision_custom) to simulate an existing VM
        // that was created before the pricing was disabled
        let subscription_line_item_id = make_test_subscription(&db, user.id).await?;
        let _vm_id = db
            .insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id: user.id,
                image_id: 1,
                template_id: None,
                custom_template_id: Some(custom_template_id),
                subscription_line_item_id,
                ssh_key_id: Some(ssh_key.id),
                disk_id: 1,
                mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
                deleted: false,
                ..Default::default()
            })
            .await?;

        let sub = db
            .get_subscription_line_item(subscription_line_item_id)
            .await?;
        let prov = make_sub_handler(db).await?;
        let payment = prov
            .renew_subscription(sub.id, PaymentMethod::Lightning, 1)
            .await?;

        assert_eq!(payment.currency, "BTC", "payment currency should be BTC");
        assert!(
            payment.time_value.is_some(),
            "time_value must be set for VM renewal"
        );
        assert!(
            payment.time_value.unwrap() > 0,
            "time_value must be positive"
        );
        // With rate 69_420 EUR/BTC and custom pricing (2cpu@100 + 4GB@50 + 150 ip4 + 0 ip6 + 50GB@10*5)
        // = (200 + 200 + 150 + 0 + 500)  = 1050 EUR cents → ~1.51M millisats at 69420 rate
        // Sanity check: well above zero and below 10_000_000 (10k sats)
        assert!(
            payment.amount > 0 && payment.amount < 10_000_000_000,
            "amount {} is unreasonably large (double-conversion bug?)",
            payment.amount
        );
        Ok(())
    }

    // ── standard template disabled/expired tests ──────────────────────────────

    #[tokio::test]
    async fn test_provision_fails_with_disabled_template() -> Result<()> {
        let db = Arc::new(MockDb::default());
        {
            let mut templates = db.templates.lock().await;
            templates.get_mut(&1).unwrap().enabled = false;
        }
        let (user, ssh_key) = add_user(&db).await?;
        let result = make_provisioner(db)
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await;
        assert!(result.is_err(), "should fail with disabled template");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("disabled"),
            "error should mention disabled"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_provision_fails_with_expired_template() -> Result<()> {
        let db = Arc::new(MockDb::default());
        {
            let mut templates = db.templates.lock().await;
            templates.get_mut(&1).unwrap().expires =
                Some(Utc::now() - chrono::Duration::seconds(1));
        }
        let (user, ssh_key) = add_user(&db).await?;
        let result = make_provisioner(db)
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await;
        assert!(result.is_err(), "should fail with expired template");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("expired"),
            "error should mention expired"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_renew_vm_with_disabled_template_succeeds() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (user, ssh_key) = add_user(&db).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        {
            let mut templates = db.templates.lock().await;
            templates.get_mut(&1).unwrap().enabled = false;
        }
        let vm = db.get_vm(vm_id).await?;
        let sub = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let prov = make_sub_handler(db).await?;
        let payment = prov
            .renew_subscription(sub.subscription_id, PaymentMethod::Lightning, 1)
            .await?;

        assert_eq!(payment.currency, "BTC");
        assert!(
            payment.time_value.is_some(),
            "time_value must be set for VM renewal"
        );
        assert!(payment.time_value.unwrap() > 0);
        // cost_plan amount=132 EUR cents at rate 69420 EUR/BTC → ~1,902 millisats
        // Sanity: > 0 and well under 1 billion millisats
        assert!(
            payment.amount > 0 && payment.amount < 1_000_000_000,
            "amount {} is unreasonably large (double-conversion bug?)",
            payment.amount
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_renew_vm_with_expired_template_succeeds() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let (user, ssh_key) = add_user(&db).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        {
            let mut templates = db.templates.lock().await;
            templates.get_mut(&1).unwrap().expires =
                Some(Utc::now() - chrono::Duration::seconds(1));
        }

        let vm = db.get_vm(vm_id).await?;
        let sub = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let prov = make_sub_handler(db).await?;
        let payment = prov
            .renew_subscription(sub.subscription_id, PaymentMethod::Lightning, 1)
            .await?;

        assert_eq!(payment.currency, "BTC");
        assert!(
            payment.time_value.is_some(),
            "time_value must be set for VM renewal"
        );
        assert!(payment.time_value.unwrap() > 0);
        assert!(
            payment.amount > 0 && payment.amount < 1_000_000_000,
            "amount {} is unreasonably large (double-conversion bug?)",
            payment.amount
        );
        Ok(())
    }

    // ── custom pricing expired tests ──────────────────────────────────────────

    #[tokio::test]
    async fn test_provision_custom_fails_with_expired_pricing() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&db, DiskType::SSD, DiskInterface::PCIe).await?;
        {
            let mut pricing_map = db.custom_pricing.lock().await;
            pricing_map.get_mut(&pricing_id).unwrap().expires =
                Some(Utc::now() - chrono::Duration::seconds(1));
        }
        let (user, ssh_key) = add_user(&db).await?;
        let template = VmCustomTemplate {
            id: 0,
            cpu: 2,
            memory: 4 * GB,
            disk_size: 50 * GB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            pricing_id,
            ..Default::default()
        };
        let result = make_provisioner(db)
            .provision_custom(user.id, template, 1, ssh_key.id, None, None)
            .await;
        assert!(result.is_err(), "should fail with expired custom pricing");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .to_lowercase()
                .contains("expired"),
            "error should mention expired"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_renew_vm_with_expired_custom_pricing_succeeds() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_disabled_custom_pricing(&db).await?;
        {
            let mut pricing_map = db.custom_pricing.lock().await;
            let p = pricing_map.get_mut(&pricing_id).unwrap();
            p.enabled = true;
            p.expires = Some(Utc::now() - chrono::Duration::seconds(1));
        }
        let (user, ssh_key) = add_user(&db).await?;
        let custom_template_id = db
            .insert_custom_vm_template(&VmCustomTemplate {
                id: 0,
                cpu: 2,
                memory: 4 * GB,
                disk_size: 50 * GB,
                disk_type: DiskType::SSD,
                disk_interface: DiskInterface::PCIe,
                pricing_id,
                ..Default::default()
            })
            .await?;
        let subscription_line_item_id = make_test_subscription(&db, user.id).await?;
        let vm_id = db
            .insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id: user.id,
                image_id: 1,
                template_id: None,
                custom_template_id: Some(custom_template_id),
                subscription_line_item_id,
                ssh_key_id: Some(ssh_key.id),
                disk_id: 1,
                mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
                deleted: false,
                ..Default::default()
            })
            .await?;

        let vm = db.get_vm(vm_id).await?;
        let sub = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let prov = make_sub_handler(db).await?;
        let payment = prov
            .renew_subscription(sub.subscription_id, PaymentMethod::Lightning, 1)
            .await?;

        assert_eq!(payment.currency, "BTC");
        assert!(
            payment.time_value.is_some(),
            "time_value must be set for VM renewal"
        );
        assert!(payment.time_value.unwrap() > 0);
        // Custom pricing: cpu=2@100 + mem=4GB@50 + ip4@200 + disk=50GB@10*5 = 200+200+200+0+500
        // = 1100 EUR cents at rate 69420 → ~1.59M millisats
        // Sanity: > 0 and well under 1 billion millisats
        assert!(
            payment.amount > 0 && payment.amount < 1_000_000_000,
            "amount {} is unreasonably large (double-conversion bug?)",
            payment.amount
        );
        Ok(())
    }

    // ── provision subscription creation tests ────────────────────────────────

    /// provision() creates a subscription and line item linked to the VM.
    #[tokio::test]
    async fn test_provision_creates_subscription() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let prov = make_provisioner(db.clone());
        let (user, ssh_key) = add_user(&db).await?;

        let vm = prov
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        assert!(
            vm.subscription_line_item_id > 0,
            "VM must have a subscription_line_item_id"
        );

        // Line item must exist
        let line_item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        assert_eq!(line_item.subscription_type, lnvps_db::LineItemType::Vps);

        // Subscription must exist and have interval from cost_plan
        let sub = db.get_subscription(line_item.subscription_id).await?;
        assert_eq!(sub.user_id, user.id);
        // Default cost_plan has interval_amount=1, interval_type=Month
        assert_eq!(sub.interval_amount, 1);
        assert!(
            matches!(sub.interval_type, IntervalType::Month),
            "expected Month interval"
        );
        assert!(!sub.is_active, "subscription should start inactive");
        assert!(!sub.is_setup, "subscription should start un-setup");

        Ok(())
    }

    /// provision_custom() creates a subscription with 1-Month interval.
    #[tokio::test]
    async fn test_provision_custom_creates_subscription() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let prov = make_provisioner(db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;

        let template = lnvps_db::VmCustomTemplate {
            id: 0,
            cpu: 2,
            memory: 4 * GB,
            disk_size: 50 * GB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            pricing_id,
            ..Default::default()
        };

        let vm = prov
            .provision_custom(user.id, template, 1, ssh_key.id, None, None)
            .await?;

        assert!(vm.subscription_line_item_id > 0);

        let line_item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        assert_eq!(line_item.subscription_type, lnvps_db::LineItemType::Vps);
        // Regression: the recorded line item amount must reflect the base monthly
        // cost of the custom template, not zero.
        assert!(
            line_item.amount > 0,
            "custom VM line_item.amount must be the base cost, not zero"
        );

        let sub = db.get_subscription(line_item.subscription_id).await?;
        assert_eq!(sub.user_id, user.id);
        // Custom VMs always use 1-Month interval
        assert_eq!(sub.interval_amount, 1);
        assert!(
            matches!(sub.interval_type, IntervalType::Month),
            "expected Month interval"
        );
        assert!(!sub.is_active);
        assert!(!sub.is_setup);

        Ok(())
    }

    /// A custom pricing model's billing interval seeds the VM's subscription, and
    /// the line item shows what one interval costs, in whole minor units rounded
    /// up from the model's finer rate scale.
    #[tokio::test]
    async fn test_provision_custom_uses_the_pricing_interval() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let prov = make_provisioner(db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let template = lnvps_db::VmCustomTemplate {
            id: 0,
            cpu: 2,
            memory: 4 * GB,
            disk_size: 50 * GB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            pricing_id,
            ..Default::default()
        };

        let monthly_vm = prov
            .provision_custom(user.id, template.clone(), 1, ssh_key.id, None, None)
            .await?;
        let monthly_item = db
            .get_subscription_line_item(monthly_vm.subscription_line_item_id)
            .await?;
        let monthly_sub = db.get_subscription(monthly_item.subscription_id).await?;
        assert!(matches!(monthly_sub.interval_type, IntervalType::Month));

        // Re-denominate the same prices per hour at 1/10_000 of a cent.
        {
            let mut p = db.custom_pricing.lock().await;
            let pricing = p.get_mut(&pricing_id).unwrap();
            pricing.interval_type = IntervalType::Hour;
            pricing.interval_amount = 1;
            pricing.rate_scale = 10_000;
            for v in [
                &mut pricing.cpu_cost,
                &mut pricing.memory_cost,
                &mut pricing.ip4_cost,
                &mut pricing.ip6_cost,
            ] {
                *v = (*v * 10_000).div_ceil(720);
            }
        }
        for d in db.custom_pricing_disk.lock().await.values_mut() {
            d.cost = (d.cost * 10_000).div_ceil(720);
        }
        let hourly_vm = prov
            .provision_custom(user.id, template, 1, ssh_key.id, None, None)
            .await?;
        let hourly_item = db
            .get_subscription_line_item(hourly_vm.subscription_line_item_id)
            .await?;
        let sub = db.get_subscription(hourly_item.subscription_id).await?;
        assert!(matches!(sub.interval_type, IntervalType::Hour));
        assert_eq!(1, sub.interval_amount);
        // One hour is about 1/720th of the month, in whole cents rounded up
        // (a fraction of a cent is never given away, nor dropped to zero).
        assert!(hourly_item.amount >= 1);
        assert!(hourly_item.amount <= monthly_item.amount.div_ceil(720) + 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_provision_custom_in_milli_euro_keeps_the_fraction() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let prov = make_provisioner(db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        {
            let mut p = db.custom_pricing.lock().await;
            let pricing = p.get_mut(&pricing_id).unwrap();
            pricing.currency = "MEUR".to_string();
            pricing.interval_type = IntervalType::Hour;
            pricing.interval_amount = 1;
            pricing.rate_scale = 1;
            pricing.cpu_cost = 137;
            pricing.memory_cost = 0;
            pricing.ip4_cost = 0;
            pricing.ip6_cost = 0;
        }
        for d in db.custom_pricing_disk.lock().await.values_mut() {
            d.cost = 0;
        }
        let template = lnvps_db::VmCustomTemplate {
            id: 0,
            cpu: 2,
            memory: 4 * GB,
            disk_size: 50 * GB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            pricing_id,
            ..Default::default()
        };
        let vm = prov
            .provision_custom(user.id, template, 1, ssh_key.id, None, None)
            .await?;
        let item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let sub = db.get_subscription(item.subscription_id).await?;
        assert_eq!(sub.currency, "MEUR");
        assert_eq!(item.amount, 274);
        Ok(())
    }

    #[tokio::test]
    async fn test_provision_custom_applies_chosen_bandwidth() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let prov = make_provisioner(db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let pricing_id = insert_custom_pricing(&db, DiskType::SSD, DiskInterface::PCIe).await?;
        {
            let mut p = db.custom_pricing.lock().await;
            let pricing = p.get_mut(&pricing_id).unwrap();
            pricing.transfer_gb = Some(1000);
            pricing.min_transfer_gb = 1000;
            pricing.max_transfer_gb = 8000;
            pricing.transfer_cost_per_tb = 100;
            pricing.network_mbps = Some(500);
            pricing.min_network_mbps = 500;
            pricing.max_network_mbps = 500;
        }
        let spec = |transfer_gb: Option<u32>| lnvps_db::VmCustomTemplate {
            cpu: 2,
            memory: 4 * GB,
            disk_size: 50 * GB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            pricing_id,
            transfer_gb,
            ..Default::default()
        };

        let vm = prov
            .provision_custom(user.id, spec(Some(4000)), 1, ssh_key.id, None, None)
            .await?;
        let template = db
            .get_custom_vm_template(vm.custom_template_id.unwrap())
            .await?;
        assert_eq!(template.transfer_gb, Some(4000));
        assert_eq!(template.network_mbps, Some(500), "plan default speed");
        let line_item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        assert_eq!(line_item.amount, 200 + 200 + 250 + 400);

        assert!(
            prov.provision_custom(user.id, spec(Some(9000)), 1, ssh_key.id, None, None)
                .await
                .is_err(),
            "transfer above the plan maximum is refused"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_create_upgrade_template_carries_bandwidth() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&db, DiskType::SSD, DiskInterface::PCIe).await?;
        db.custom_pricing
            .lock()
            .await
            .get_mut(&pricing_id)
            .unwrap()
            .transfer_gb = Some(1000);
        let vm_id = insert_standard_template_vm(&db).await?;
        let template_id = db.get_vm(vm_id).await?.template_id.unwrap();
        db.templates
            .lock()
            .await
            .get_mut(&template_id)
            .unwrap()
            .transfer_gb = Some(2000);
        let prov = make_provisioner(db.clone());

        let cfg = UpgradeConfig {
            new_cpu: Some(4),
            ..Default::default()
        };
        let (_, _, new_tpl) = prov.create_upgrade_template(vm_id, &cfg).await?;
        assert_eq!(
            new_tpl.transfer_gb,
            Some(2000),
            "the VM keeps its allowance"
        );
        assert_eq!(new_tpl.network_mbps, None);

        let cfg = UpgradeConfig {
            new_transfer_gb: Some(1500),
            ..Default::default()
        };
        assert!(prov.create_upgrade_template(vm_id, &cfg).await.is_err());
        Ok(())
    }

    // ── subscription line item amount update tests ───────────────────────────

    /// Regression: convert_to_custom_template must update line_item.amount to the new
    /// base-currency cost of the custom template so that the subscription's displayed
    /// renewal cost is not stale after a standard→custom upgrade.
    #[tokio::test]
    async fn test_convert_to_custom_template_updates_line_item_amount() -> Result<()> {
        let db = Arc::new(MockDb::default());
        insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db.clone());

        // Record the old line item amount before the upgrade.
        let vm = db.get_vm(vm_id).await?;
        let old_line_item = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let old_amount = old_line_item.amount;

        // Upgrade: add more CPU so the new cost will be higher.
        let cfg = UpgradeConfig {
            new_cpu: Some(4),
            new_memory: None,
            new_disk: None,
            ..Default::default()
        };
        prov.convert_to_custom_template(vm_id, &cfg).await?;

        // After conversion the line item amount must reflect the new custom template cost
        // and must differ from the old standard-template amount.
        let vm_after = db.get_vm(vm_id).await?;
        let new_line_item = db
            .get_subscription_line_item(vm_after.subscription_line_item_id)
            .await?;

        assert_ne!(
            new_line_item.amount, old_amount,
            "line_item.amount must be updated after upgrade (was stale: {})",
            old_amount
        );
        assert!(
            new_line_item.amount > 0,
            "new line_item.amount must be positive"
        );
        Ok(())
    }

    /// A standard monthly VM that is upgraded is never converted onto an HOURLY
    /// custom model, even when that is the only compatible one: hourly is
    /// credit-only billing the customer never chose, so the upgrade is refused
    /// and the VM is left exactly as it was.
    #[tokio::test]
    async fn test_convert_to_custom_template_refuses_an_hourly_only_region() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        {
            let mut p = db.custom_pricing.lock().await;
            let h = p.get_mut(&pricing_id).unwrap();
            h.interval_type = IntervalType::Hour;
            h.interval_amount = 1;
            h.rate_scale = 10_000;
        }
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db.clone());

        let cfg = UpgradeConfig {
            new_cpu: Some(4),
            ..Default::default()
        };
        assert!(prov.convert_to_custom_template(vm_id, &cfg).await.is_err());

        let vm = db.get_vm(vm_id).await?;
        assert!(vm.template_id.is_some() && vm.custom_template_id.is_none());
        let sub = db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await?;
        assert!(matches!(sub.interval_type, IntervalType::Month));
        Ok(())
    }

    /// With both a monthly and an hourly model available, a monthly VM converts
    /// onto the monthly one whichever the database lists first.
    #[tokio::test]
    async fn test_convert_to_custom_template_prefers_the_vms_interval() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let monthly_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        let hourly_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;
        {
            let mut p = db.custom_pricing.lock().await;
            let h = p.get_mut(&hourly_id).unwrap();
            h.interval_type = IntervalType::Hour;
            h.interval_amount = 1;
            h.rate_scale = 10_000;
        }
        let vm_id = insert_standard_template_vm(&db).await?;
        let prov = make_provisioner(db.clone());
        let cfg = UpgradeConfig {
            new_cpu: Some(4),
            ..Default::default()
        };
        // The mock lists models in arbitrary order; repeat so both orders occur.
        for _ in 0..8 {
            let (_, _, tpl) = prov.create_upgrade_template(vm_id, &cfg).await?;
            assert_eq!(monthly_id, tpl.pricing_id);
        }
        Ok(())
    }

    /// A custom order for several IPv4 addresses gets exactly that many, all
    /// distinct, and the best-effort IPv6 alongside them.
    #[tokio::test]
    async fn test_assign_ips_allocates_requested_ip4_count() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&db, DiskType::SSD, DiskInterface::PCIe).await?;
        let (user, ssh_key) = add_user(&db).await?;

        let template_id = db
            .insert_custom_vm_template(&VmCustomTemplate {
                id: 0,
                cpu: 2,
                memory: 2 * GB,
                disk_size: 64 * GB,
                disk_type: DiskType::SSD,
                disk_interface: DiskInterface::PCIe,
                pricing_id,
                ip4_count: 3,
                ip6_count: 1,
                ..Default::default()
            })
            .await?;

        let subscription_line_item_id = make_test_subscription(&db, user.id).await?;
        let vm_id = db
            .insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id: user.id,
                image_id: 1,
                template_id: None,
                custom_template_id: Some(template_id),
                subscription_line_item_id,
                ssh_key_id: Some(ssh_key.id),
                disk_id: 1,
                ..Default::default()
            })
            .await?;

        let db_dyn: Arc<dyn LNVpsDb> = db.clone();
        let info = FullVmInfo::load(vm_id, db_dyn.clone()).await?;
        let mut ctx = SpawnVmContext {
            db: db_dyn.clone(),
            network: VmNetworkProvisioner::new(db_dyn.clone(), VmProvisioner::retry_policy()),
            host_client: Arc::new(crate::mocks::MockVmHost::new()),
            generated_mac: None,
            created_ips: vec![],
            mac_before: info.vm.mac_address.clone(),
            info,
        };

        ctx.assign_ips().await?;

        let v4: Vec<&lnvps_db::VmIpAssignment> = ctx
            .info
            .ips
            .iter()
            .filter(|i| i.ip.parse::<std::net::IpAddr>().map(|a| a.is_ipv4()) == Ok(true))
            .collect();
        assert_eq!(3, v4.len(), "must assign the ordered IPv4 count");
        let unique: std::collections::HashSet<&String> = v4.iter().map(|i| &i.ip).collect();
        assert_eq!(3, unique.len(), "assigned addresses must be distinct");
        assert!(
            !ctx.info.vm.mac_address.is_empty(),
            "the VM still gets one MAC for the whole set"
        );

        Ok(())
    }

    /// An order the region cannot satisfy fails rather than under-provisioning.
    #[tokio::test]
    async fn test_assign_ips_fails_when_ip4_short() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&db, DiskType::SSD, DiskInterface::PCIe).await?;
        let (user, ssh_key) = add_user(&db).await?;

        // /30 leaves a single usable address once network, broadcast and gateway
        // are reserved.
        if let Some(r) = db.ip_range.lock().await.get_mut(&1) {
            r.cidr = "10.0.0.0/30".to_string();
            r.gateway = "10.0.0.1/30".to_string();
            r.allocation_mode = lnvps_db::IpRangeAllocationMode::Sequential;
        }

        let template_id = db
            .insert_custom_vm_template(&VmCustomTemplate {
                id: 0,
                cpu: 2,
                memory: 2 * GB,
                disk_size: 64 * GB,
                disk_type: DiskType::SSD,
                disk_interface: DiskInterface::PCIe,
                pricing_id,
                ip4_count: 2,
                ip6_count: 0,
                ..Default::default()
            })
            .await?;

        let subscription_line_item_id = make_test_subscription(&db, user.id).await?;
        let vm_id = db
            .insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id: user.id,
                image_id: 1,
                template_id: None,
                custom_template_id: Some(template_id),
                subscription_line_item_id,
                ssh_key_id: Some(ssh_key.id),
                disk_id: 1,
                ..Default::default()
            })
            .await?;

        let db_dyn: Arc<dyn LNVpsDb> = db.clone();
        let info = FullVmInfo::load(vm_id, db_dyn.clone()).await?;
        let mut ctx = SpawnVmContext {
            db: db_dyn.clone(),
            network: VmNetworkProvisioner::new(db_dyn.clone(), VmProvisioner::retry_policy()),
            host_client: Arc::new(crate::mocks::MockVmHost::new()),
            generated_mac: None,
            created_ips: vec![],
            mac_before: info.vm.mac_address.clone(),
            info,
        };

        assert!(
            ctx.assign_ips().await.is_err(),
            "an unsatisfiable IPv4 count must not silently under-provision"
        );

        Ok(())
    }

    /// Regression: update_line_item_cost_for_custom_vm must update line_item.amount for a VM
    /// that already uses a custom template after its specs are changed.
    #[tokio::test]
    async fn test_update_line_item_cost_for_custom_vm_updates_amount() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let pricing_id = insert_custom_pricing(&*db, DiskType::SSD, DiskInterface::PCIe).await?;

        let (user, ssh_key) = add_user(&db).await?;

        // Start with a small custom template (2 CPU).
        let small_template_id = db
            .insert_custom_vm_template(&VmCustomTemplate {
                id: 0,
                cpu: 2,
                memory: 4 * GB,
                disk_size: 64 * GB,
                disk_type: DiskType::SSD,
                disk_interface: DiskInterface::PCIe,
                pricing_id,
                ..Default::default()
            })
            .await?;

        let subscription_line_item_id = make_test_subscription(&db, user.id).await?;
        let vm_id = db
            .insert_vm(&Vm {
                id: 0,
                host_id: 1,
                user_id: user.id,
                image_id: 1,
                template_id: None,
                custom_template_id: Some(small_template_id),
                subscription_line_item_id,
                ssh_key_id: Some(ssh_key.id),
                disk_id: 1,
                mac_address: "aa:bb:cc:dd:ee:f1".to_string(),
                deleted: false,
                ..Default::default()
            })
            .await?;

        let prov = make_provisioner(db.clone());

        // Read the amount before the template update.
        let vm = db.get_vm(vm_id).await?;
        let old_amount = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?
            .amount;

        // Simulate the worker upgrading the template to 4 CPU.
        {
            let mut custom_template_map = db.custom_template.lock().await;
            let tpl = custom_template_map.get_mut(&small_template_id).unwrap();
            tpl.cpu = 4;
        }

        // Now call the helper that should refresh the line item cost.
        prov.update_line_item_cost_for_custom_vm(vm_id).await?;

        let new_amount = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?
            .amount;

        assert_ne!(
            new_amount, old_amount,
            "line_item.amount must be updated after custom template spec change (was stale: {})",
            old_amount
        );
        assert!(new_amount > 0, "new line_item.amount must be positive");
        Ok(())
    }

    /// provision() sets ref_code on the VM.
    #[tokio::test]
    async fn test_provision_sets_ref_code() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let prov = make_provisioner(db.clone());
        let (user, ssh_key) = add_user(&db).await?;

        let vm = prov
            .provision(user.id, 1, 1, ssh_key.id, Some("TEST123".to_string()), None)
            .await?;

        assert_eq!(vm.ref_code, Some("TEST123".to_string()));
        Ok(())
    }

    #[tokio::test]
    async fn test_provision_drops_own_ref_code() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let prov = make_provisioner(db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        db.insert_referral(&lnvps_db::Referral {
            user_id: user.id,
            code: "SELF1".to_string(),
            ..Default::default()
        })
        .await?;

        let vm = prov
            .provision(user.id, 1, 1, ssh_key.id, Some("SELF1".to_string()), None)
            .await?;

        assert_eq!(vm.ref_code, None);
        Ok(())
    }

    // ── subscription / VM lifecycle tests ────────────────────────────────────

    /// Regression (issue #361): soft-deleting a VM must deactivate its
    /// subscription and stop auto-renewal, otherwise the deleted VM keeps
    /// being invoiced and still reports as active in the admin API.
    #[tokio::test]
    async fn test_delete_vm_deactivates_subscription() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;

        // Pay for it so the subscription becomes active and auto-renewing.
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        sub_handler.complete_payment(&payment).await?;
        let mut sub = db.get_subscription(li.subscription_id).await?;
        assert!(sub.is_active, "precondition: paid subscription is active");
        sub.auto_renewal_enabled = true;
        db.update_subscription(&sub).await?;

        // Soft delete (purge = false), the path taken for a paid VM.
        provisioner.delete_vm(vm.id, false).await?;

        assert!(db.get_vm(vm.id).await?.deleted, "VM must be soft-deleted");
        let sub = db.get_subscription(li.subscription_id).await?;
        assert!(
            !sub.is_active,
            "subscription must be deactivated when its VM is deleted"
        );
        assert!(
            !sub.auto_renewal_enabled,
            "auto-renewal must be off for a deleted VM"
        );
        Ok(())
    }

    /// Deleting a VM from a subscription that also bills another product
    /// deactivates only the VM's line item: the subscription stays active and
    /// renewals keep pricing the other product, without the VM.
    #[tokio::test]
    async fn test_delete_vm_on_shared_subscription_deactivates_only_its_line() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        sub_handler.complete_payment(&payment).await?;
        let mut sub = db.get_subscription(li.subscription_id).await?;
        sub.auto_renewal_enabled = true;
        db.update_subscription(&sub).await?;
        let ip_line = db
            .insert_subscription_line_item(&SubscriptionLineItem {
                id: 0,
                subscription_id: li.subscription_id,
                subscription_type: LineItemType::IpRange,
                name: "extra range".to_string(),
                description: None,
                amount: 500,
                setup_amount: 0,
                configuration: None,
                deactivated_at: None,
                parent_line_item_id: None,
            })
            .await?;

        provisioner.delete_vm(vm.id, false).await?;

        assert!(db.get_vm(vm.id).await?.deleted);
        let sub = db.get_subscription(li.subscription_id).await?;
        assert!(
            sub.is_active && sub.auto_renewal_enabled,
            "the IP range still bills"
        );
        assert!(
            !db.get_subscription_line_item(li.id).await?.is_active(),
            "the VM's line item stops"
        );
        assert!(db.get_subscription_line_item(ip_line).await?.is_active());

        // A renewal now prices only the IP range, not the deleted VM.
        let quote = sub_handler
            .quote_renewal(li.subscription_id, PaymentMethod::Lightning, 1, None)
            .await?;
        // No VM line priced: nothing buys VM time any more. What is left is the
        // IP range alone.
        assert_eq!(quote.time_value, 0, "the deleted VM is no longer billed");
        assert!(quote.amount > 0, "the IP range still is");
        Ok(())
    }

    /// Every line on the subscription belongs to the VM (its own line plus a
    /// paid add-on), so deleting the VM ends the whole subscription.
    #[tokio::test]
    async fn test_delete_vm_with_only_addons_ends_the_subscription() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        sub_handler.complete_payment(&payment).await?;
        let addon = db
            .insert_subscription_line_item(&SubscriptionLineItem {
                id: 0,
                subscription_id: li.subscription_id,
                subscription_type: LineItemType::IpRange,
                name: "snapshots".to_string(),
                description: None,
                amount: 200,
                setup_amount: 0,
                configuration: None,
                deactivated_at: None,
                parent_line_item_id: Some(li.id),
            })
            .await?;

        provisioner.delete_vm(vm.id, false).await?;

        let sub = db.get_subscription(li.subscription_id).await?;
        assert!(
            !sub.is_active && !sub.auto_renewal_enabled,
            "nothing left to bill"
        );
        assert!(
            !db.get_subscription_line_item(addon).await?.is_active(),
            "the add-on stops too"
        );
        Ok(())
    }

    /// After any non-upgrade payment is completed, `WorkJob::SpawnVm` must be
    /// queued regardless of payment type. The MAC-address guard inside the
    /// worker makes it safe to queue SpawnVm for both first and renewal payments.
    #[tokio::test]
    async fn test_payment_activates_subscription_and_queues_vm() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let wrk = Arc::new(ChannelWorkCommander::new());
        let sub_handler = make_sub_handler_with_commander(db.clone(), wrk.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        // Provision a VM (subscription starts inactive, expires=None)
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let sub_before = db.get_subscription(li.subscription_id).await?;
        assert!(!sub_before.is_active, "subscription must start inactive");
        assert!(sub_before.expires.is_none(), "expires must start as None");

        // Create and complete a payment
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        sub_handler.complete_payment(&payment).await?;

        // Subscription must now be active with an expiry date
        let sub_after = db.get_subscription(li.subscription_id).await?;
        assert!(
            sub_after.is_active,
            "subscription must be active after payment"
        );
        assert!(
            sub_after.expires.is_some(),
            "expires must be set after payment"
        );
        assert!(
            sub_after.expires.unwrap() > Utc::now(),
            "expires must be in the future"
        );
        assert!(
            sub_after.is_setup,
            "is_setup must be true after first payment"
        );

        // WorkJob::SpawnVm must be queued for every non-upgrade payment.
        // recv() is non-blocking here since complete_payment already sent the job
        // synchronously above.
        let msgs = tokio::time::timeout(std::time::Duration::from_millis(100), wrk.recv())
            .await
            .expect("timed out waiting for WorkJob::SpawnVm")?;
        let found_spawn_vm = msgs
            .iter()
            .any(|m| matches!(&m.job, WorkJob::SpawnVm { vm_id } if *vm_id == vm.id));
        assert!(
            found_spawn_vm,
            "expected WorkJob::SpawnVm {{ vm_id: {} }} in queued jobs: {:?}",
            vm.id,
            msgs.iter()
                .map(|m| format!("{:?}", m.job))
                .collect::<Vec<_>>()
        );

        Ok(())
    }

    /// Two payments created before either is confirmed (both appear as Purchase
    /// type) must both queue `WorkJob::SpawnVm`. The MAC-address guard in the
    /// worker makes the second job a no-op once the VM is already provisioned.
    #[tokio::test]
    async fn test_double_payment_both_queue_spawn_vm() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let wrk = Arc::new(ChannelWorkCommander::new());
        let sub_handler = make_sub_handler_with_commander(db.clone(), wrk.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;

        // Create two payments before either is confirmed.
        let p1 = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        let p2 = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;

        // Confirm both.
        sub_handler.complete_payment(&p1).await?;
        sub_handler.complete_payment(&p2).await?;

        // Drain the queue — both payments must have queued SpawnVm.
        // ChannelWorkCommander::recv() returns one message at a time, so drain
        // in a loop until no more messages arrive within a short timeout.
        let mut all_msgs = Vec::new();
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(100), wrk.recv()).await {
                Ok(Ok(msgs)) if !msgs.is_empty() => all_msgs.extend(msgs),
                _ => break,
            }
        }

        let spawn_count = all_msgs
            .iter()
            .filter(|m| matches!(&m.job, WorkJob::SpawnVm { vm_id } if *vm_id == vm.id))
            .count();
        assert_eq!(
            spawn_count,
            2,
            "expected 2 SpawnVm jobs, got {:?}",
            all_msgs
                .iter()
                .map(|m| format!("{:?}", m.job))
                .collect::<Vec<_>>()
        );

        Ok(())
    }

    /// When `on_expired` is called for a VM line item `on_expired` must succeed
    /// and the VM must remain present in the database (it is only stopped, not
    /// deleted).  `stop_vm` is best-effort on the hypervisor; a no-op for a VM
    /// that hasn't been spawned yet is acceptable.
    #[tokio::test]
    async fn test_on_expired_stops_vm() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let wrk: Arc<dyn WorkCommander> = Arc::new(ChannelWorkCommander::new());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let vm_id = vm.id;

        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let sub = db.get_subscription(li.subscription_id).await?;

        let handler = VmLineItemHandler::new(
            vm_id,
            db.clone(),
            wrk.clone(),
            provisioner,
            VmStateCache::new(),
        )
        .await?;

        // on_expired must succeed (stop is best-effort; silently no-ops for unspawned VMs)
        handler.on_expired(&sub, &li).await?;

        // VM must still exist in the DB — on_expired only stops, it does NOT delete
        assert!(
            db.get_vm(vm_id).await.is_ok(),
            "VM must still exist in DB after on_expired (stop only, not delete)"
        );

        Ok(())
    }

    /// When `on_grace_period_exceeded` is called the VM must be deleted
    /// (MockDb soft-deletes on `delete_vm`, setting `deleted = true`).
    #[tokio::test]
    async fn test_on_grace_period_exceeded_deletes_vm() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let wrk: Arc<dyn WorkCommander> = Arc::new(ChannelWorkCommander::new());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let vm_id = vm.id;

        // Confirm VM exists in DB before deletion
        assert!(
            db.get_vm(vm_id).await.is_ok(),
            "VM must exist before deletion"
        );

        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let sub = db.get_subscription(li.subscription_id).await?;

        let handler = VmLineItemHandler::new(
            vm_id,
            db.clone(),
            wrk.clone(),
            provisioner,
            VmStateCache::new(),
        )
        .await?;
        handler.on_grace_period_exceeded(&sub, &li).await?;

        // VM must be soft-deleted after grace period exceeded
        assert!(
            db.get_vm(vm_id).await?.deleted,
            "VM must be marked deleted after grace period"
        );

        Ok(())
    }

    /// Regression test for the VM 1701 bug: an already-setup VM whose on-chain
    /// renewal deposit has been sighted in the mempool (`external_id` = the
    /// deposit outpoint) but not yet confirmed must NOT be deleted when the
    /// grace period ends — the confirmation can land well after the 1h quote
    /// expiry. (The #194 guard covered only never-paid VMs.)
    #[tokio::test]
    async fn test_on_grace_period_exceeded_defers_deletion_for_unconfirmed_onchain_deposit()
    -> Result<()> {
        let db = Arc::new(MockDb::default());
        let wrk: Arc<dyn WorkCommander> = Arc::new(ChannelWorkCommander::new());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let vm_id = vm.id;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let sub = db.get_subscription(li.subscription_id).await?;

        // On-chain renewal whose quote has expired but whose deposit was
        // detected in the mempool (external_id set by the watcher at Detected).
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::OnChain, 1)
            .await?;
        {
            let mut payments = db.subscription_payments.lock().await;
            let p = payments
                .iter_mut()
                .find(|p| p.id == payment.id)
                .expect("payment");
            p.is_paid = false;
            p.expires = Utc::now() - chrono::Duration::hours(1); // quote expired
            p.external_id = Some(
                "b64a0fb7c5e23dd3c566612aab02d806df1fc812c31a1f139f02914fa1a37b22:0".to_string(),
            );
        }

        let handler = VmLineItemHandler::new(
            vm_id,
            db.clone(),
            wrk.clone(),
            provisioner,
            VmStateCache::new(),
        )
        .await?;
        handler.on_grace_period_exceeded(&sub, &li).await?;

        assert!(
            !db.get_vm(vm_id).await?.deleted,
            "VM with an unconfirmed on-chain deposit must not be deleted at grace period end"
        );

        Ok(())
    }

    /// An expired on-chain renewal with NO mempool sighting (`external_id`
    /// unset) must not block deletion — the VM is deleted as normal.
    #[tokio::test]
    async fn test_on_grace_period_exceeded_deletes_when_no_onchain_deposit_detected() -> Result<()>
    {
        let db = Arc::new(MockDb::default());
        let wrk: Arc<dyn WorkCommander> = Arc::new(ChannelWorkCommander::new());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let vm_id = vm.id;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let sub = db.get_subscription(li.subscription_id).await?;

        // On-chain renewal, quote expired, never detected in the mempool.
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::OnChain, 1)
            .await?;
        {
            let mut payments = db.subscription_payments.lock().await;
            let p = payments
                .iter_mut()
                .find(|p| p.id == payment.id)
                .expect("payment");
            p.is_paid = false;
            p.expires = Utc::now() - chrono::Duration::hours(1);
            p.external_id = None;
        }

        let handler = VmLineItemHandler::new(
            vm_id,
            db.clone(),
            wrk.clone(),
            provisioner,
            VmStateCache::new(),
        )
        .await?;
        handler.on_grace_period_exceeded(&sub, &li).await?;

        assert!(
            db.get_vm(vm_id).await?.deleted,
            "VM with an expired on-chain quote and no deposit sighting must still be deleted"
        );

        Ok(())
    }

    /// Renewing an already-expired subscription extends `expires` beyond the
    /// previous expiry date and re-activates the subscription.
    #[tokio::test]
    async fn test_renew_after_expiry_extends_expires() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;

        // First payment — activates subscription
        let payment1 = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        sub_handler.complete_payment(&payment1).await?;

        let sub_after_first = db.get_subscription(li.subscription_id).await?;
        let first_expiry = sub_after_first
            .expires
            .expect("expires must be set after first payment");
        assert!(sub_after_first.is_active);

        // Manually wind the expiry into the past to simulate an expired subscription
        {
            let mut subs = db.subscriptions.lock().await;
            let sub = subs.get_mut(&li.subscription_id).unwrap();
            sub.expires = Some(Utc::now() - chrono::Duration::days(5));
            sub.is_active = false;
        }

        // Second payment — must re-activate and extend beyond the (now-past) expiry
        let payment2 = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;
        sub_handler.complete_payment(&payment2).await?;

        let sub_after_second = db.get_subscription(li.subscription_id).await?;
        assert!(
            sub_after_second.is_active,
            "subscription must be re-activated after second payment"
        );
        let second_expiry = sub_after_second
            .expires
            .expect("expires must be set after second payment");
        assert!(
            second_expiry > Utc::now(),
            "new expiry must be in the future"
        );
        assert!(
            second_expiry > first_expiry,
            "new expiry must be later than the first expiry"
        );

        Ok(())
    }

    /// The admin override marks a payment paid itself and then asks the worker
    /// to run the handlers; `apply_payment` must do that side of the work
    /// without extending the subscription a second time.
    #[tokio::test]
    async fn test_apply_payment_runs_handlers_without_repaying() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let wrk = Arc::new(ChannelWorkCommander::new());
        let sub_handler = make_sub_handler_with_commander(db.clone(), wrk.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;

        // What the admin endpoint does before dispatching the work job.
        db.subscription_payment_paid(&payment).await?;
        let expiry_after_paid = db
            .get_subscription(li.subscription_id)
            .await?
            .expires
            .expect("expires must be set once the payment is paid");

        sub_handler.apply_payment(&payment).await?;

        assert_eq!(
            db.get_subscription(li.subscription_id).await?.expires,
            Some(expiry_after_paid),
            "apply_payment must not extend the subscription again"
        );

        let msgs = tokio::time::timeout(std::time::Duration::from_millis(100), wrk.recv())
            .await
            .expect("timed out waiting for WorkJob::SpawnVm")?;
        assert!(
            msgs.iter()
                .any(|m| matches!(&m.job, WorkJob::SpawnVm { vm_id } if *vm_id == vm.id)),
            "expected WorkJob::SpawnVm {{ vm_id: {} }} in queued jobs: {:?}",
            vm.id,
            msgs.iter()
                .map(|m| format!("{:?}", m.job))
                .collect::<Vec<_>>()
        );

        Ok(())
    }

    /// Re-running the handlers for one payment (an admin re-dispatch, or a
    /// redelivered work job) must not make the audit trail claim the customer
    /// paid twice.
    #[tokio::test]
    async fn test_apply_payment_twice_records_one_payment() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let sub_handler = make_sub_handler(db.clone()).await?;
        let provisioner = sub_handler.vm_provisioner();
        let (user, ssh_key) = add_user(&db).await?;

        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        let payment = sub_handler
            .renew_subscription(li.id, PaymentMethod::Lightning, 1)
            .await?;

        sub_handler.complete_payment(&payment).await?;
        sub_handler.apply_payment(&payment).await?;

        let payment_hex = hex::encode(&payment.id);
        let received = db
            .list_vm_history(vm.id)
            .await?
            .into_iter()
            .filter(|h| {
                matches!(
                    h.action_type,
                    lnvps_db::VmHistoryActionType::PaymentReceived
                ) && h
                    .metadata
                    .as_ref()
                    .and_then(|m| serde_json::from_slice::<serde_json::Value>(m).ok())
                    .and_then(|v| v["payment_id"].as_str().map(|p| p == payment_hex))
                    .unwrap_or(false)
            })
            .count();
        assert_eq!(received, 1, "one payment must be recorded once");

        Ok(())
    }

    /// Helper: build a SubscriptionHandler wired to a specific WorkCommander.
    async fn make_sub_handler_with_commander(
        db: Arc<MockDb>,
        wrk: Arc<dyn WorkCommander>,
    ) -> Result<SubscriptionHandler> {
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        rates.set_rate(Ticker::btc_rate("EUR")?, 69_420.0).await;
        Ok(SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            node,
            Arc::new(MockOnChainProvider::default()),
            None,
            rates,
            lnvps_api_common::VatClient::new(),
            wrk,
            VmStateCache::new(),
        )?)
    }

    /// Covers the import flow scenarios. Run as a single test because
    /// [`DummyVmHost`] discovery is backed by a process-wide registry, so
    /// splitting these into parallel tests would race on that global state.
    #[tokio::test]
    async fn test_import_vm() -> Result<()> {
        use lnvps_api_common::HostVmSpec;

        fn spec(host_vm_id: i64, mapped: u64) -> HostVmSpec {
            HostVmSpec {
                host_vm_id,
                mapped_vm_id: Some(mapped),
                name: Some("legacy-vm".to_string()),
                cpu: 2,
                memory: 2 * GB,
                disk_size: 20 * GB,
                disk_storage: Some("mock-disk".to_string()),
                mac_address: Some("bc:24:11:aa:bb:cc".to_string()),
                running: true,
            }
        }

        // --- Scenario 1: successful import builds a custom template from specs
        let db = Arc::new(MockDb::default());
        insert_custom_pricing(&db, DiskType::SSD, DiskInterface::PCIe).await?;
        let (user, _ssh_key) = add_user(&db).await?;
        crate::host::dummy_host::DummyVmHost::set_host_vms(vec![spec(200, 100)]).await;

        let provisioner = make_provisioner(db.clone());
        let vm = provisioner.import_vm(1, 200, user.id).await?;

        assert_eq!(vm.id, 100);
        assert_eq!(vm.user_id, user.id);
        assert_eq!(vm.host_id, 1);
        assert_eq!(vm.disk_id, 1);
        assert_eq!(vm.mac_address, "bc:24:11:aa:bb:cc");
        assert!(vm.template_id.is_none());
        let custom_template_id = vm.custom_template_id.expect("custom template set");

        let tmpl = db.get_custom_vm_template(custom_template_id).await?;
        assert_eq!(tmpl.cpu, 2);
        assert_eq!(tmpl.memory, 2 * GB);
        assert_eq!(tmpl.disk_size, 20 * GB);
        assert_eq!(tmpl.disk_type, DiskType::SSD);
        assert_eq!(tmpl.disk_interface, DiskInterface::PCIe);

        let li = db
            .get_subscription_line_item(vm.subscription_line_item_id)
            .await?;
        assert!(li.amount > 0, "line item should have a priced amount");

        let fetched = db.get_vm(100).await?;
        assert_eq!(fetched.custom_template_id, Some(custom_template_id));

        // --- Scenario 2: re-importing an already-tracked VM fails
        let err = provisioner
            .import_vm(1, 200, user.id)
            .await
            .expect_err("re-import must fail");
        assert!(
            err.to_string().contains("already tracked"),
            "unexpected error: {}",
            err
        );

        // --- Scenario 3: VM not present on host
        let err = provisioner
            .import_vm(1, 9999, user.id)
            .await
            .expect_err("import must fail when VM not present on host");
        assert!(err.to_string().contains("not found"), "unexpected: {}", err);

        // --- Scenario 4: region has no custom pricing
        let db2 = Arc::new(MockDb::default());
        let (user2, _k2) = add_user(&db2).await?;
        crate::host::dummy_host::DummyVmHost::set_host_vms(vec![spec(205, 105)]).await;
        let provisioner2 = make_provisioner(db2.clone());
        let err = provisioner2
            .import_vm(1, 205, user2.id)
            .await
            .expect_err("import must fail without custom pricing");
        assert!(
            err.to_string().contains("custom pricing"),
            "unexpected error: {}",
            err
        );

        // --- Scenario 5: a probe id is refused, not imported
        //
        // A probe domain is named from an id no customer VM can have, so it
        // parses cleanly and would otherwise be imported; the failure would
        // come from the column's range, as an accident rather than a guard.
        let probe = crate::provisioner::probe_vm_id(1) as i64;
        let err = provisioner
            .import_vm(1, probe, user.id)
            .await
            .expect_err("a probe must not be importable");
        assert!(err.to_string().contains("probe"), "unexpected: {}", err);

        Ok(())
    }
}
