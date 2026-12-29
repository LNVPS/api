use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::mpsc::{Receiver, Sender};

use lnvps_db::{
    IpRange, LNVpsDb, UserSshKey, Vm, VmCustomTemplate, VmExtraAllowedIp, VmFirewallRule, VmHost,
    VmHostDisk, VmHostKind, VmIpAssignment, VmOsImage, VmTemplate,
};

use crate::HostVmSpec;
use crate::VmRunningState;
use crate::host::config::ProvisionerConfig;
use crate::retry::{OpError, OpResult};

pub mod cloud_init;
pub mod config;
#[cfg(feature = "libvirt")]
mod libvirt;
pub mod marketplace_node;
pub mod marketplace_pki;
#[cfg(feature = "proxmox")]
mod proxmox;
#[cfg(feature = "proxmox")]
pub mod proxmox_config;

pub mod dummy_host;
pub mod sparse;

/// A request to move a VM from the host this client talks to onto another host.
///
/// Expressed in host-native terms (a Proxmox node name, a storage pool name)
/// because the target host record means nothing to the hypervisor; the caller
/// resolves the database host/disk into these fields.
#[derive(Debug, Clone)]
pub struct MigrateVmRequest {
    /// Host-native name of the destination (Proxmox node name).
    pub target_node: String,
    /// Attempt a live (online) migration instead of stopping the VM first.
    pub online: bool,
    /// Destination storage pool, when the disk has to land somewhere new.
    ///
    /// `None` means a pool of the same name exists on the destination, and
    /// leaves the copy decision to the host client: only the hypervisor knows
    /// whether that pool is shared (nothing to copy) or node-local (the disk
    /// must travel, under the same name).
    pub target_storage: Option<String>,
}

pub type DiskReader = std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>;

pub struct DiskStream {
    pub size: u64,
    pub format: DiskFormat,
    pub sector_size: Option<u64>,
    pub reader: DiskReader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskFormat {
    Raw,
    QCow2,
}

impl DiskFormat {
    pub fn extension(&self) -> &'static str {
        match self {
            DiskFormat::Raw => "raw",
            DiskFormat::QCow2 => "qcow2",
        }
    }
}

pub type DiskChunkSender = tokio::sync::mpsc::Sender<std::io::Result<Vec<u8>>>;

pub fn disk_channel(depth: usize) -> (DiskChunkSender, DiskReader) {
    let (tx, rx) = tokio::sync::mpsc::channel(depth);
    (
        tx,
        Box::pin(ChannelReader {
            rx,
            pending: Vec::new(),
            offset: 0,
        }),
    )
}

struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    pending: Vec<u8>,
    offset: usize,
}

impl tokio::io::AsyncRead for ChannelReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        loop {
            if self.offset < self.pending.len() {
                let n = buf.remaining().min(self.pending.len() - self.offset);
                let start = self.offset;
                buf.put_slice(&self.pending[start..start + n]);
                self.offset += n;
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    self.pending = chunk;
                    self.offset = 0;
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub struct HashingReader {
    inner: DiskReader,
    state: Arc<std::sync::Mutex<(sha2::Sha256, u64)>>,
}

#[derive(Clone)]
pub struct HashingProbe(Arc<std::sync::Mutex<(sha2::Sha256, u64)>>);

impl HashingProbe {
    pub fn bytes(&self) -> u64 {
        self.0.lock().map(|s| s.1).unwrap_or(0)
    }

    pub fn finish(&self) -> (u64, String) {
        use sha2::Digest;
        let s = self.0.lock().expect("hash state");
        (s.1, hex::encode(s.0.clone().finalize()))
    }
}

impl HashingReader {
    pub fn wrap(inner: DiskReader) -> (DiskReader, HashingProbe) {
        use sha2::Digest;
        let state = Arc::new(std::sync::Mutex::new((sha2::Sha256::new(), 0u64)));
        (
            Box::pin(Self {
                inner,
                state: state.clone(),
            }),
            HashingProbe(state),
        )
    }
}

impl tokio::io::AsyncRead for HashingReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use sha2::Digest;
        let before = buf.filled().len();
        let res = self.inner.as_mut().poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &res {
            let fresh = &buf.filled()[before..];
            if let Ok(mut s) = self.state.lock() {
                s.0.update(fresh);
                s.1 += fresh.len() as u64;
            }
        }
        res
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportedDisk {
    pub bytes: u64,
    pub data_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSnapshot {
    pub name: String,
    pub description: Option<String>,
    pub created: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotRejection {
    Invalid(String),
    Conflict(String),
    NotFound(String),
}

impl std::fmt::Display for SnapshotRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Invalid(m) | Self::Conflict(m) | Self::NotFound(m)) = self;
        f.write_str(m)
    }
}

impl std::error::Error for SnapshotRejection {}

impl SnapshotRejection {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid",
            Self::Conflict(_) => "conflict",
            Self::NotFound(_) => "not_found",
        }
    }

    pub fn from_kind(kind: &str, message: String) -> Option<Self> {
        match kind {
            "invalid" => Some(Self::Invalid(message)),
            "conflict" => Some(Self::Conflict(message)),
            "not_found" => Some(Self::NotFound(message)),
            _ => None,
        }
    }
}

pub fn check_restorable(existing: &[VmSnapshot], name: &str) -> Result<(), SnapshotRejection> {
    let Some(at) = existing.iter().position(|s| s.name == name) else {
        return Err(SnapshotRejection::NotFound(format!(
            "Snapshot {name} does not exist"
        )));
    };
    let newer: Vec<&str> = existing[at + 1..].iter().map(|s| s.name.as_str()).collect();
    if !newer.is_empty() {
        return Err(SnapshotRejection::Conflict(format!(
            "Only the newest snapshot can be restored, delete {} first",
            newer.join(", ")
        )));
    }
    Ok(())
}

impl From<SnapshotRejection> for OpError<anyhow::Error> {
    fn from(value: SnapshotRejection) -> Self {
        OpError::Fatal(value.into())
    }
}

pub fn validate_snapshot_name(name: &str) -> Result<(), SnapshotRejection> {
    let mut chars = name.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
    if !first_ok
        || name == "current"
        || name.len() < 2
        || name.len() > 40
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(SnapshotRejection::Invalid(
            "Snapshot name must start with a letter and use only letters, digits, '_' and '-' (2 to 40 characters)".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_snapshot_description(description: &str) -> Result<(), SnapshotRejection> {
    if description.chars().count() > 200 || description.chars().any(|c| c.is_control()) {
        return Err(SnapshotRejection::Invalid(
            "Snapshot description must be at most 200 characters on a single line".to_string(),
        ));
    }
    Ok(())
}

pub fn check_new_snapshot(
    existing: &[VmSnapshot],
    limit: usize,
    name: &str,
    description: Option<&str>,
) -> Result<(), SnapshotRejection> {
    validate_snapshot_name(name)?;
    if let Some(d) = description {
        validate_snapshot_description(d)?;
    }
    if existing.iter().any(|s| s.name == name) {
        return Err(SnapshotRejection::Conflict(format!(
            "A snapshot named {name} already exists"
        )));
    }
    if limit == 0 {
        return Err(SnapshotRejection::Conflict(
            "Buy snapshot slots for this VM first".to_string(),
        ));
    }
    if existing.len() >= limit {
        return Err(SnapshotRejection::Conflict(format!(
            "This VM has {limit} snapshot slots, delete a snapshot or buy more slots"
        )));
    }
    Ok(())
}

pub async fn record_desired_running(
    db: &Arc<dyn LNVpsDb>,
    client: &dyn VmHostClient,
    vm: &Vm,
    desired: bool,
) -> Result<()> {
    db.set_vm_desired_running(vm.id, desired).await?;
    let mut vm = vm.clone();
    vm.desired_running = desired;
    if let Err(e) = client.set_autostart(&vm, desired).await {
        log::warn!("Failed to set autostart={} on VM {}: {}", desired, vm.id, e);
    }
    Ok(())
}

pub async fn clear_snapshots(client: &dyn VmHostClient, vm: &Vm) -> OpResult<usize> {
    let snapshots = client.list_snapshots(vm).await?;
    for snapshot in &snapshots {
        client.delete_snapshot(vm, &snapshot.name).await?;
    }
    Ok(snapshots.len())
}

pub struct TerminalStream {
    pub rx: Receiver<Vec<u8>>,
    pub tx: Sender<Vec<u8>>,
}

/// Extract hostname/IP from a URL or return the input if it's already a plain host
/// e.g. "https://192.168.1.1:8006/" -> "192.168.1.1"
///      "192.168.1.1" -> "192.168.1.1"
pub fn extract_host_from_url(input: &str) -> String {
    // Strip protocol prefix if present
    let without_protocol = input
        .strip_prefix("https://")
        .or_else(|| input.strip_prefix("http://"))
        .unwrap_or(input);

    // Take everything before the first ':' or '/' (to strip port and path)
    without_protocol
        .split(|c| c == ':' || c == '/')
        .next()
        .unwrap_or(input)
        .to_string()
}

#[derive(Debug)]
pub enum UserDataUnsupported {
    Host,
    Image,
}

impl std::fmt::Display for UserDataUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Host => "This region's host cannot deliver user_data",
            Self::Image => "This OS image does not support user_data. Select an image with multipart cloud-init support.",
        })
    }
}

impl std::error::Error for UserDataUnsupported {}

/// Generic type for creating VM's
#[async_trait]
pub trait VmHostClient: Send + Sync {
    async fn supports_user_data(&self) -> OpResult<bool> {
        Ok(false)
    }

    async fn get_info(&self) -> OpResult<VmHostInfo>;

    /// List all VMs present on the host, described in host-native terms.
    ///
    /// Used for discovering/importing VMs that exist on the host but aren't
    /// tracked in the database. Defaults to unsupported for hosts that don't
    /// implement discovery.
    async fn list_host_vms(&self) -> OpResult<Vec<HostVmSpec>> {
        use crate::retry::OpError;
        Err(OpError::Fatal(anyhow!(
            "VM discovery is not supported on this host type"
        )))
    }

    /// Move a VM from this host to another host of the same kind.
    ///
    /// The VM keeps its id, MAC and IP assignments — only its placement
    /// changes. Implementations must leave the VM on the source host when the
    /// migration fails, so the caller can keep the database pointing at a host
    /// that actually has the VM.
    async fn migrate_vm(&self, _vm: &Vm, _req: &MigrateVmRequest) -> OpResult<()> {
        use crate::retry::OpError;
        Err(OpError::Fatal(anyhow!(
            "VM migration is not supported on this host type"
        )))
    }

    async fn list_snapshots(&self, vm: &Vm) -> OpResult<Vec<VmSnapshot>>;

    async fn export_primary_disk(&self, _vm: &Vm) -> OpResult<DiskStream> {
        Err(OpError::Fatal(anyhow!(
            "Exporting a VM disk is not supported on this host type"
        )))
    }

    async fn create_vm_from_disk(
        &self,
        _cfg: &FullVmInfo,
        _disk: DiskStream,
    ) -> OpResult<ImportedDisk> {
        Err(OpError::Fatal(anyhow!(
            "Importing a VM disk is not supported on this host type"
        )))
    }

    async fn retire_vm(&self, vm: &Vm) -> OpResult<()> {
        self.stop_vm(vm).await
    }

    async fn set_autostart(&self, _vm: &Vm, _enabled: bool) -> OpResult<()> {
        Ok(())
    }

    async fn boot_time(&self) -> OpResult<Option<i64>> {
        Ok(None)
    }

    async fn create_snapshot(&self, vm: &Vm, name: &str, description: Option<&str>)
    -> OpResult<()>;

    async fn rollback_snapshot(&self, vm: &Vm, name: &str) -> OpResult<()>;

    async fn delete_snapshot(&self, vm: &Vm, name: &str) -> OpResult<()>;

    /// Download OS image to the host
    async fn download_os_image(&self, image: &VmOsImage) -> OpResult<()>;

    /// Create a random MAC address for the NIC
    async fn generate_mac(&self, vm: &Vm) -> OpResult<String>;

    /// Start a VM
    async fn start_vm(&self, vm: &Vm) -> OpResult<()>;

    /// Stop a VM
    async fn stop_vm(&self, vm: &Vm) -> OpResult<()>;

    /// Reset VM (Hard)
    async fn reset_vm(&self, vm: &Vm) -> OpResult<()>;

    /// Spawn a VM
    async fn create_vm(&self, cfg: &FullVmInfo) -> OpResult<()>;

    /// Delete a VM
    async fn delete_vm(&self, vm: &Vm) -> OpResult<()>;

    /// Unlink/delete the primary disk of a VM
    async fn unlink_primary_disk(&self, vm: &Vm) -> OpResult<()>;

    /// Remove any orphaned/unused disks left attached to a VM.
    ///
    /// This must never touch the live primary disk — it only sweeps up disks
    /// that are detached from the running config (e.g. Proxmox `unused[n]`
    /// entries accumulated by repeated reinstalls). Defaults to a no-op for
    /// hosts that don't support the concept.
    /// The volume name this host caches an OS image under, when it caches them
    /// as named volumes. `None` for hosts that do not, which is how a caller
    /// asks whether the image can be written by something other than us.
    fn os_image_volume_name(&self, _image: &VmOsImage) -> Option<String> {
        None
    }

    /// Re-read the image pool, after something other than this client wrote to
    /// it — a marketplace node fetching an image itself. libvirt lists a
    /// directory pool from its own cache, so without this the file is on disk
    /// and the volume does not exist.
    async fn refresh_image_pool(&self) -> OpResult<()> {
        Ok(())
    }

    async fn delete_unused_disks(&self, _vm: &Vm) -> OpResult<()> {
        Ok(())
    }

    /// Import a fresh disk from the OS template
    async fn import_template_disk(&self, cfg: &FullVmInfo) -> OpResult<()>;

    /// Refresh the boot seed of a stopped VM, even if its primary disk is absent.
    async fn refresh_cloud_init(&self, cfg: &FullVmInfo) -> OpResult<()> {
        self.configure_vm(cfg).await
    }

    /// Delete the host's copy of an erased script. Does nothing for a VM that never
    /// had one. Call this once neither the VM config nor a snapshot can reference it.
    async fn remove_cleared_user_data(&self, _vm: &Vm) -> OpResult<()> {
        Ok(())
    }

    /// Resize the primary disk of a VM
    async fn resize_disk(&self, cfg: &FullVmInfo) -> OpResult<()>;

    /// Get the running status of a VM
    async fn get_vm_state(&self, vm: &Vm) -> OpResult<VmRunningState>;

    /// Get the running status of all VMs on this host
    async fn get_all_vm_states(&self) -> OpResult<Vec<(u64, VmRunningState)>>;

    /// Apply vm configuration (patch)
    async fn configure_vm(&self, cfg: &FullVmInfo) -> OpResult<()>;

    /// Re-apply the VM configuration **only if** the config on the host has
    /// drifted from the config we expect from the database.
    ///
    /// Returns the list of drifted field names (empty when nothing changed).
    /// Defaults to a no-op for hosts that cannot read back their config.
    async fn patch_config(&self, _cfg: &FullVmInfo) -> OpResult<Vec<String>> {
        Ok(vec![])
    }

    /// Update VM firewall configuration and IPsets
    async fn patch_firewall(&self, cfg: &FullVmInfo) -> OpResult<()>;

    /// Get resource usage data
    async fn get_time_series_data(
        &self,
        vm: &Vm,
        series: TimeSeries,
    ) -> OpResult<Vec<TimeSeriesData>>;

    /// Connect to terminal serial port
    async fn connect_terminal(&self, vm: &Vm) -> OpResult<TerminalStream>;
}

pub async fn get_vm_host_client(
    db: &Arc<dyn LNVpsDb>,
    vm_id: u64,
    cfg: &ProvisionerConfig,
) -> Result<Arc<dyn VmHostClient>> {
    let vm = db.get_vm(vm_id).await?;
    let host = db.get_host(vm.host_id).await?;
    get_host_client(db, &host, cfg).await
}

pub async fn get_host_client(
    db: &Arc<dyn LNVpsDb>,
    host: &VmHost,
    // Only read by the hypervisor-specific arms below, so it is unused when the
    // crate is built with neither `proxmox` nor `libvirt` enabled.
    #[cfg_attr(
        not(any(feature = "proxmox", feature = "libvirt")),
        allow(unused_variables)
    )]
    cfg: &ProvisionerConfig,
) -> Result<Arc<dyn VmHostClient>> {
    Ok(match host.kind.clone() {
        #[cfg(feature = "proxmox")]
        VmHostKind::Proxmox if cfg.proxmox.is_some() => {
            let cfg = cfg.proxmox.clone().unwrap();
            Arc::new(proxmox::ProxmoxClient::new(
                host.ip.parse()?,
                &host.name,
                host.api_token.as_str(),
                cfg.mac_prefix,
                cfg.qemu,
                cfg.ssh,
            ))
        }
        #[cfg(feature = "libvirt")]
        VmHostKind::LibVirt if cfg.libvirt.is_some() => {
            let cfg = cfg.libvirt.clone().unwrap();
            Arc::new(libvirt::LibVirtHost::new(&host.ip, cfg)?)
        }
        // A marketplace node is just another libvirt host: same client, same
        // flows, reached over the tunnel instead of the LAN. What differs is
        // trust — each node is verified against the certificate it registered,
        // so nothing else answering on its tunnel address can report that a
        // customer's VM is fine.
        #[cfg(feature = "libvirt")]
        VmHostKind::MarketplaceNode if cfg.libvirt.is_some() && cfg.marketplace.is_some() => {
            let libvirt = cfg.libvirt.clone().unwrap();
            let marketplace = cfg.marketplace.clone().unwrap();
            let node_id = host
                .marketplace_node_id
                .ok_or_else(|| anyhow::anyhow!("Host {} is not backed by a node", host.id))?;
            let pki = marketplace_pki::node_pki_path(&marketplace, node_id);
            // The control endpoint is the node's tunnel address, filled in when
            // its tunnel is allocated. A node can register its certificate
            // before that, so the anchor can exist while the address is still
            // blank; dialling it would fail later as an opaque libvirt connect
            // error rather than the named one.
            if host.ip.trim().is_empty() {
                bail!("Node {node_id} has no tunnel address yet, so there is nothing to dial");
            }
            // Written when the node presents its certificate. Absent means it
            // never has, and connecting without it would mean not checking
            // which machine answered.
            if !pki.join("cacert.pem").exists() {
                bail!(
                    "Node {node_id} has not registered a libvirt certificate; \
                     it cannot be verified and will not be dialled"
                );
            }
            let uri = marketplace_pki::connection_uri(&host.ip, &pki);
            let inner: Arc<dyn VmHostClient> = Arc::new(libvirt::LibVirtHost::new(&uri, libvirt)?);
            // With a control key the node can be asked to fetch its own OS
            // images, which is the difference between LNVPS paying for every
            // gigabyte twice and the machine using the connection it has.
            // Without one it is still driven, just fed.
            match marketplace.control_key.as_deref() {
                Some(key) => Arc::new(marketplace_node::MarketplaceNodeHost::new(
                    inner,
                    crate::node_control::NodeControl::new(key)?,
                    db.get_marketplace_node(node_id).await?,
                    host.clone(),
                )),
                None => inner,
            }
        }
        VmHostKind::Dummy => {
            if cfg!(test) {
                Arc::new(dummy_host::DummyVmHost::new().with_host_id(host.id))
            } else {
                Arc::new(dummy_host::DummyVmHost::new_persistent().with_host_id(host.id))
            }
        }
        _ => bail!("Unknown host config: {}", host.kind),
    })
}

/// All VM info necessary to provision a VM and its associated resources
pub struct FullVmInfo {
    /// Instance to create
    pub vm: Vm,
    /// Host where the VM will be spawned
    pub host: VmHost,
    /// Disk where this VM will be saved on the host
    pub disk: VmHostDisk,
    /// VM template resources
    pub template: Option<VmTemplate>,
    /// VM custom template resources
    pub custom_template: Option<VmCustomTemplate>,
    /// The OS image used to create the VM
    pub image: VmOsImage,
    /// List of IP resources assigned to this VM
    pub ips: Vec<VmIpAssignment>,
    /// Ranges associated with [ips]
    pub ranges: Vec<IpRange>,
    pub extra_allowed_ips: Vec<VmExtraAllowedIp>,
    /// SSH key to access the VM
    pub ssh_key: UserSshKey,
    /// User-configured firewall rules for this VM (ordered by priority)
    pub firewall_rules: Vec<VmFirewallRule>,
    pub transfer_throttled: bool,
}

impl FullVmInfo {
    pub async fn load(vm_id: u64, db: Arc<dyn LNVpsDb>) -> Result<Self> {
        let vm = db.get_vm(vm_id).await?;
        let host = db.get_host(vm.host_id).await?;
        let image = db.get_os_image(vm.image_id).await?;
        let disk = db.get_host_disk(vm.disk_id).await?;
        let ssh_key_id = vm
            .ssh_key_id
            .ok_or_else(|| anyhow!("VM {} has no SSH key assigned", vm_id))?;
        let ssh_key = db.get_user_ssh_key(ssh_key_id).await?;
        let ips = db.list_vm_ip_assignments(vm_id).await?;

        let ip_range_ids: HashSet<u64> = ips.iter().map(|i| i.ip_range_id).collect();
        let ip_ranges: Vec<_> = ip_range_ids.iter().map(|i| db.get_ip_range(*i)).collect();
        let ranges: Vec<IpRange> = join_all(ip_ranges)
            .await
            .into_iter()
            .filter_map(Result::ok)
            .collect();

        let template = if let Some(t) = vm.template_id {
            Some(db.get_vm_template(t).await?)
        } else {
            None
        };
        let custom_template = if let Some(t) = vm.custom_template_id {
            Some(db.get_custom_vm_template(t).await?)
        } else {
            None
        };
        let firewall_rules = db.list_vm_firewall_rules(vm_id).await?;
        let extra_allowed_ips = db.list_vm_extra_allowed_ips(vm_id).await?;
        let transfer_gb = match (&template, &custom_template) {
            (Some(t), _) => t.transfer_gb,
            (_, Some(t)) => t.transfer_gb,
            _ => None,
        };
        let transfer_throttled =
            crate::vm_over_transfer_quota(&db, vm_id, transfer_gb, chrono::Utc::now().date_naive())
                .await?;
        // create VM
        Ok(FullVmInfo {
            vm,
            host,
            template,
            custom_template,
            image,
            ips,
            disk,
            ranges,
            extra_allowed_ips,
            ssh_key,
            firewall_rules,
            transfer_throttled,
        })
    }

    /// CPU cores
    pub fn resources(&self) -> Result<VmResources> {
        if let Some(t) = &self.template {
            Ok(VmResources {
                cpu: t.cpu,
                memory: t.memory,
                disk_size: t.disk_size,
            })
        } else if let Some(t) = &self.custom_template {
            Ok(VmResources {
                cpu: t.cpu,
                memory: t.memory,
                disk_size: t.disk_size,
            })
        } else {
            bail!("Invalid VM config, no template");
        }
    }

    /// IPv4 and IPv6 address counts this VM's offer specifies.
    ///
    /// A VM with neither template falls back to one IPv4, which is what every
    /// offer implied before counts existed.
    pub fn ip_counts(&self) -> (u16, u16) {
        if let Some(t) = &self.template {
            (t.ip4_count, t.ip6_count)
        } else if let Some(t) = &self.custom_template {
            (t.ip4_count, t.ip6_count)
        } else {
            (1, 1)
        }
    }

    pub async fn vm_resources(vm_id: u64, db: Arc<dyn LNVpsDb>) -> Result<VmResources> {
        let vm = db.get_vm(vm_id).await?;
        if let Some(t) = vm.template_id {
            let template = db.get_vm_template(t).await?;
            Ok(VmResources {
                cpu: template.cpu,
                memory: template.memory,
                disk_size: template.disk_size,
            })
        } else if let Some(t) = vm.custom_template_id {
            let custom = db.get_custom_vm_template(t).await?;
            Ok(VmResources {
                cpu: custom.cpu,
                memory: custom.memory,
                disk_size: custom.disk_size,
            })
        } else {
            bail!("Invalid VM config, no template");
        }
    }

    /// Resource limits for this VM (derived from template or custom template).
    /// Returns `VmLimits::default()` (all `None`) if no limits are configured.
    pub fn limits(&self) -> VmLimits {
        let mut limits = self.plan_limits();
        if self.transfer_throttled {
            limits.network_mbps = Some(crate::throttled_network_mbps(limits.network_mbps));
        }
        limits
    }

    fn plan_limits(&self) -> VmLimits {
        if let Some(t) = &self.template {
            VmLimits {
                disk_iops_read: t.disk_iops_read,
                disk_iops_write: t.disk_iops_write,
                disk_mbps_read: t.disk_mbps_read,
                disk_mbps_write: t.disk_mbps_write,
                network_mbps: t.network_mbps,
                cpu_limit: t.cpu_limit,
            }
        } else if let Some(t) = &self.custom_template {
            VmLimits {
                disk_iops_read: t.disk_iops_read,
                disk_iops_write: t.disk_iops_write,
                disk_mbps_read: t.disk_mbps_read,
                disk_mbps_write: t.disk_mbps_write,
                network_mbps: t.network_mbps,
                cpu_limit: t.cpu_limit,
            }
        } else {
            VmLimits::default()
        }
    }
}

#[derive(Clone)]
pub struct VmResources {
    pub cpu: u16,
    pub memory: u64,
    pub disk_size: u64,
}

/// Optional resource limits for a VM.  `None` fields mean uncapped.
#[derive(Clone, Default)]
pub struct VmLimits {
    /// Maximum disk read IOPS (None = uncapped)
    pub disk_iops_read: Option<u32>,
    /// Maximum disk write IOPS (None = uncapped)
    pub disk_iops_write: Option<u32>,
    /// Maximum disk read throughput in MB/s (None = uncapped)
    pub disk_mbps_read: Option<u32>,
    /// Maximum disk write throughput in MB/s (None = uncapped)
    pub disk_mbps_write: Option<u32>,
    /// Maximum network bandwidth in Mbit/s (None = uncapped)
    pub network_mbps: Option<u32>,
    /// Maximum CPU usage as a fraction of allocated cores (None = uncapped)
    pub cpu_limit: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSeriesData {
    pub timestamp: u64,
    pub cpu: f32,
    pub memory: f32,
    pub memory_size: u64,
    pub net_in: f32,
    pub net_out: f32,
    pub disk_write: f32,
    pub disk_read: f32,
}

#[derive(Debug, Clone)]
pub enum TimeSeries {
    Hourly,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Debug, Clone)]
pub struct VmHostInfo {
    pub cpu: u16,
    pub memory: u64,
    pub disks: Vec<VmHostDiskInfo>,
}

#[derive(Debug, Clone)]
pub struct VmHostDiskInfo {
    pub name: String,
    pub size: u64,
    pub used: u64,
}

#[cfg(test)]
mod tests {
    use crate::host::{
        FullVmInfo, SnapshotRejection, VmSnapshot, check_new_snapshot, check_restorable,
        validate_snapshot_description, validate_snapshot_name,
    };
    use crate::{GB, TB};
    use chrono::Utc;
    use lnvps_db::{
        CpuArch, DiskInterface, DiskType, IpRange, IpRangeAllocationMode, OsDistribution,
        UserSshKey, Vm, VmHost, VmHostDisk, VmIpAssignment, VmOsImage, VmTemplate,
    };

    #[test]
    fn snapshot_names_follow_the_strictest_host_rule() {
        for ok in ["ab", "before-upgrade", "Snap_1", &"a".repeat(40)] {
            assert!(validate_snapshot_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "a",
            "1abc",
            "-a",
            "a b",
            "a/b",
            "a.b",
            "naïve",
            "current",
            &"a".repeat(41),
        ] {
            assert!(validate_snapshot_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn new_snapshots_are_checked_against_the_vm() {
        let held = |n: &str| VmSnapshot {
            name: n.to_string(),
            description: None,
            created: None,
        };
        assert!(check_new_snapshot(&[], 3, "one", Some("fine")).is_ok());
        assert!(matches!(
            check_new_snapshot(&[], 3, "1", None),
            Err(SnapshotRejection::Invalid(_))
        ));
        assert!(matches!(
            check_new_snapshot(&[], 3, "one", Some("a\nb")),
            Err(SnapshotRejection::Invalid(_))
        ));
        assert!(matches!(
            check_new_snapshot(&[held("one")], 3, "one", None),
            Err(SnapshotRejection::Conflict(_))
        ));
        let full: Vec<_> = ["s1", "s2", "s3"].into_iter().map(held).collect();
        assert!(matches!(
            check_new_snapshot(&full, 3, "s4", None),
            Err(SnapshotRejection::Conflict(m)) if m.contains('3')
        ));
        assert!(check_new_snapshot(&full, 4, "s4", None).is_ok());
        assert!(matches!(
            check_new_snapshot(&[], 0, "one", None),
            Err(SnapshotRejection::Conflict(m)) if m.contains("Buy")
        ));
        assert_eq!(
            SnapshotRejection::NotFound("gone".into()).to_string(),
            "gone"
        );
    }

    #[test]
    fn only_the_newest_snapshot_is_restorable() {
        let held: Vec<_> = ["a", "b", "c"]
            .into_iter()
            .map(|n| VmSnapshot {
                name: n.to_string(),
                description: None,
                created: None,
            })
            .collect();
        assert!(check_restorable(&held, "c").is_ok());
        assert!(matches!(
            check_restorable(&held, "a"),
            Err(SnapshotRejection::Conflict(m)) if m.contains("b, c")
        ));
        assert!(matches!(
            check_restorable(&held, "x"),
            Err(SnapshotRejection::NotFound(_))
        ));
    }

    #[test]
    fn snapshot_rejections_round_trip_through_their_kind() {
        for r in [
            SnapshotRejection::Invalid("i".into()),
            SnapshotRejection::Conflict("c".into()),
            SnapshotRejection::NotFound("n".into()),
        ] {
            assert_eq!(
                SnapshotRejection::from_kind(r.kind(), r.to_string()),
                Some(r)
            );
        }
        assert_eq!(SnapshotRejection::from_kind("other", "x".into()), None);
    }

    #[test]
    fn snapshot_descriptions_are_short_and_single_line() {
        assert!(validate_snapshot_description("").is_ok());
        assert!(validate_snapshot_description("before the big change").is_ok());
        assert!(validate_snapshot_description(&"x".repeat(200)).is_ok());
        assert!(validate_snapshot_description(&"x".repeat(201)).is_err());
        assert!(validate_snapshot_description("two\nlines").is_err());
    }

    pub fn mock_full_vm() -> FullVmInfo {
        let template = VmTemplate {
            id: 1,
            name: "example".to_string(),
            enabled: true,
            created: Default::default(),
            expires: None,
            cpu: 2,
            cpu_mfg: Default::default(),
            cpu_arch: Default::default(),
            cpu_features: Default::default(),
            memory: 2 * GB,
            disk_size: 100 * GB,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            cost_plan_id: 1,
            region_id: 1,
            ..Default::default()
        };
        FullVmInfo {
            vm: Vm {
                id: 1,
                host_id: 1,
                user_id: 1,
                image_id: 1,
                template_id: Some(template.id),
                custom_template_id: None,
                subscription_line_item_id: 0,
                ssh_key_id: Some(1),
                disk_id: 1,
                mac_address: "ff:ff:ff:ff:ff:fe".to_string(),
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
            },
            host: VmHost {
                id: 1,
                kind: Default::default(),
                region_id: 1,
                name: "mock".to_string(),
                ip: "https://localhost:8006".to_string(),
                cpu: 20,
                cpu_mfg: Default::default(),
                cpu_arch: Default::default(),
                cpu_features: Default::default(),
                memory: 128 * GB,
                enabled: true,
                api_token: "mock".into(),
                load_cpu: 1.0,
                load_memory: 1.0,
                load_disk: 1.0,
                vlan_id: Some(100),
                mtu: None,
                ssh_user: None,
                ssh_key: None,
                sunset_date: None,
                marketplace_node_id: None,
                deleted: false,
            },
            disk: VmHostDisk {
                id: 1,
                host_id: 1,
                name: "ssd".to_string(),
                size: TB * 20,
                kind: DiskType::SSD,
                interface: DiskInterface::PCIe,
                enabled: true,
            },
            template: Some(template.clone()),
            custom_template: None,
            image: VmOsImage {
                id: 1,
                distribution: OsDistribution::Ubuntu,
                flavour: "Server".to_string(),
                version: "24.04.03".to_string(),
                enabled: true,
                release_date: Utc::now(),
                url: "http://localhost.com/ubuntu_server_24.04.img".to_string(),
                cpu_arch: CpuArch::X86_64,
                default_username: None,
                sha2: None,
                sha2_url: None,
                encrypted: false,
            },
            ips: vec![
                VmIpAssignment {
                    id: 1,
                    vm_id: 1,
                    ip_range_id: 1,
                    ip: "192.168.1.2".to_string(),
                    deleted: false,
                    arp_ref: None,
                    dns_forward: None,
                    dns_forward_ref: None,
                    dns_reverse: None,
                    dns_reverse_ref: None,
                },
                VmIpAssignment {
                    id: 2,
                    vm_id: 1,
                    ip_range_id: 2,
                    ip: "192.168.2.2".to_string(),
                    deleted: false,
                    arp_ref: None,
                    dns_forward: None,
                    dns_forward_ref: None,
                    dns_reverse: None,
                    dns_reverse_ref: None,
                },
                VmIpAssignment {
                    id: 3,
                    vm_id: 1,
                    ip_range_id: 3,
                    ip: "fd00::ff:ff:ff:ff:ff".to_string(),
                    deleted: false,
                    arp_ref: None,
                    dns_forward: None,
                    dns_forward_ref: None,
                    dns_reverse: None,
                    dns_reverse_ref: None,
                },
            ],
            ranges: vec![
                IpRange {
                    id: 1,
                    cidr: "192.168.1.0/24".to_string(),
                    gateway: "192.168.1.1/16".to_string(),
                    enabled: true,
                    region_id: 1,
                    ..Default::default()
                },
                IpRange {
                    id: 2,
                    cidr: "192.168.2.0/24".to_string(),
                    gateway: "10.10.10.10".to_string(),
                    enabled: true,
                    region_id: 2,
                    ..Default::default()
                },
                IpRange {
                    id: 3,
                    cidr: "fd00::/64".to_string(),
                    gateway: "fd00::1".to_string(),
                    enabled: true,
                    region_id: 1,
                    allocation_mode: IpRangeAllocationMode::SlaacEui64,
                    ..Default::default()
                },
            ],
            ssh_key: UserSshKey {
                id: 1,
                name: "test".to_string(),
                user_id: 1,
                created: Default::default(),
                key_data: "ssh-ed25519 AAA=".into(),
            },
            firewall_rules: vec![],
            extra_allowed_ips: vec![],
            transfer_throttled: false,
        }
    }
}

#[cfg(all(test, feature = "libvirt"))]
mod marketplace_client_tests {
    use lnvps_db::{VmHost, VmHostKind};
    use tempfile::TempDir;

    use super::config::{MarketplaceLibvirtConfig, ProvisionerConfig, QemuConfig};
    use super::*;

    /// A database the marketplace arm can read a node row from. None of these
    /// tests get far enough to need one that has the node in it: they all fail
    /// before the lookup, which is the point.
    fn db() -> Arc<dyn LNVpsDb> {
        Arc::new(crate::MockDb::default())
    }

    fn host(node_id: Option<u64>) -> VmHost {
        VmHost {
            id: 1,
            kind: VmHostKind::MarketplaceNode,
            ip: "10.66.0.2".to_string(),
            marketplace_node_id: node_id,
            ..Default::default()
        }
    }

    fn config(dir: &TempDir) -> ProvisionerConfig {
        for name in ["ca.pem", "client.pem", "client.key"] {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        ProvisionerConfig {
            proxmox: None,
            libvirt: Some(config::LibVirtConfig {
                qemu: QemuConfig {
                    machine: "q35".to_string(),
                    os_type: "l26".to_string(),
                    bridge: "br-lnvps".to_string(),
                    cpu: "host".to_string(),
                    kvm: true,
                    arch: "x86_64".to_string(),
                    balloon_min_pct: None,
                    firewall_config: None,
                },
                image_pool: None,
                image_cache_dir: None,
                vlan_aware_bridge: false,
                secure_boot: false,
                shutdown_timeout_secs: None,
            }),
            marketplace: Some(MarketplaceLibvirtConfig {
                ca_cert: dir.path().join("ca.pem"),
                client_cert: dir.path().join("client.pem"),
                client_key: dir.path().join("client.key"),
                pki_dir: dir.path().join("pki"),
                control_key: None,
            }),
            autostart: Default::default(),
        }
    }

    /// A node that never registered a certificate is refused rather than
    /// dialled. Connecting without one would mean not checking which machine
    /// answered — and the machine is the operator's, on an address their own
    /// guests share a namespace with.
    #[tokio::test]
    async fn an_unverifiable_node_is_not_dialled() {
        let dir = TempDir::new().unwrap();
        let err = get_host_client(&db(), &host(Some(9)), &config(&dir))
            .await
            .err()
            .expect("an unverifiable node must not produce a client");

        assert!(err.to_string().contains("libvirt certificate"), "{err}");
    }

    /// A marketplace host with no node behind it is a broken row, and is named
    /// as such rather than producing a connection to nowhere.
    #[tokio::test]
    async fn a_host_with_no_node_is_an_error() {
        let dir = TempDir::new().unwrap();
        let err = get_host_client(&db(), &host(None), &config(&dir))
            .await
            .err()
            .expect("a host with no node must not produce a client");

        assert!(err.to_string().contains("not backed by a node"), "{err}");
    }

    /// Without a client identity, no VM is placed on a node at all. The
    /// alternative is an unauthenticated hypervisor connection over the tunnel,
    /// which is worse than not having the feature.
    #[tokio::test]
    async fn no_client_identity_means_no_marketplace_hosts() {
        let dir = TempDir::new().unwrap();
        let mut cfg = config(&dir);
        cfg.marketplace = None;

        assert!(get_host_client(&db(), &host(Some(9)), &cfg).await.is_err());
    }

    /// A node can register its certificate before its tunnel is allocated, so
    /// the anchor can exist while the host's address is still blank. Dialling
    /// that would fail later as an opaque libvirt connect error rather than the
    /// named one the design calls for.
    #[tokio::test]
    async fn a_node_with_no_tunnel_address_is_not_dialled() {
        let dir = TempDir::new().unwrap();
        let cfg = config(&dir);

        // The anchor the node would have written, so only the blank address can
        // be what refuses it.
        let pki = dir.path().join("pki").join("9");
        std::fs::create_dir_all(&pki).unwrap();
        std::fs::write(pki.join("cacert.pem"), b"node-ca").unwrap();

        let mut host = host(Some(9));
        host.ip = String::new();

        let err = get_host_client(&db(), &host, &cfg)
            .await
            .err()
            .expect("a node with no address must not produce a client");
        assert!(err.to_string().contains("no tunnel address"), "{err}");
    }
}
