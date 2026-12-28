//! Hypervisor provisioning configuration.
//!
//! These types are deserialized from the `provisioner` section of the API's
//! `config.yaml` and consumed by [`crate::host::get_host_client`] to build a
//! [`crate::host::VmHostClient`]. They live here rather than in `lnvps_api`'s
//! settings module so that any crate able to construct a host client can also
//! describe one.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProvisionerConfig {
    pub proxmox: Option<ProxmoxConfig>,
    pub libvirt: Option<LibVirtConfig>,
    /// How LNVPS drives libvirt on a marketplace node. When unset, nodes can be
    /// enrolled and networked but no VM can be placed on one: the connection
    /// would have no credentials, and refusing to build it is better than
    /// falling back to an unauthenticated one on a listener a customer VM can
    /// address.
    #[serde(default)]
    pub marketplace: Option<MarketplaceLibvirtConfig>,
    #[serde(default)]
    pub autostart: AutostartConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case", default)]
pub struct AutostartConfig {
    pub retry_sweeps: u32,
    pub backoff_after_failures: u32,
    pub backoff_sweeps: u32,
    pub starts_per_sweep: u32,
    pub syncs_per_sweep: u32,
    pub sync_sweeps: u32,
}

pub const VM_SWEEP_SECS: u64 = 30;
pub const START_TASK_CAP_SECS: u64 = 300;
pub const HOURLY_RETRY_SECS: u64 = 3600;

impl Default for AutostartConfig {
    fn default() -> Self {
        Self {
            retry_sweeps: (START_TASK_CAP_SECS / VM_SWEEP_SECS) as u32,
            backoff_after_failures: 2,
            backoff_sweeps: (HOURLY_RETRY_SECS / VM_SWEEP_SECS) as u32,
            starts_per_sweep: 1,
            syncs_per_sweep: 1,
            sync_sweeps: (HOURLY_RETRY_SECS / VM_SWEEP_SECS) as u32,
        }
    }
}

impl AutostartConfig {
    pub fn retry_secs(&self, failures: u32) -> u64 {
        let sweeps = if failures >= self.backoff_after_failures {
            self.backoff_sweeps
        } else {
            self.retry_sweeps
        };
        sweeps as u64 * VM_SWEEP_SECS
    }

    pub fn sync_secs(&self) -> u64 {
        self.sync_sweeps as u64 * VM_SWEEP_SECS
    }
}

/// LNVPS's client identity for marketplace nodes' libvirtd, and where the
/// per-node trust material it implies is kept.
///
/// One client certificate for the fleet rather than one per node: every node is
/// told to accept exactly this DN, and a per-node certificate would be a
/// per-node key to issue, ship and rotate for a decision that is identical
/// everywhere.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct MarketplaceLibvirtConfig {
    /// PEM of the CA that signed the client certificate. Also sent to nodes, so
    /// rotating it reaches the fleet on the next poll rather than requiring a
    /// new node package.
    pub ca_cert: PathBuf,
    /// PEM of LNVPS's client certificate. Its subject must be the DN nodes are
    /// told to allow.
    pub client_cert: PathBuf,
    /// PEM of the matching private key — what actually proves a connection is
    /// LNVPS's.
    pub client_key: PathBuf,
    /// Where per-node trust directories are written. libvirt reads its client
    /// credentials from a directory, so each node gets one containing that
    /// node's certificate as the CA to verify against.
    ///
    /// A cache rather than a record: nodes re-present their certificate on
    /// every poll, so a deployment that loses this directory repairs itself
    /// within one poll interval instead of needing an operator to act.
    #[serde(default = "default_marketplace_pki_dir")]
    pub pki_dir: PathBuf,
    /// LNVPS's control key (`nsec…` or hex), the same identity the API signs
    /// node calls with. A copy rather than a reference to `nostr.nsec`, because
    /// this config is what a host client is built from and it has no way to
    /// reach the rest of the settings. Without it a node is still driven over
    /// libvirt, but cannot be asked to fetch its own OS images.
    #[serde(default)]
    pub control_key: Option<String>,
}

fn default_marketplace_pki_dir() -> PathBuf {
    PathBuf::from("/var/lib/lnvps/marketplace-pki")
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxmoxConfig {
    /// Generic VM configuration
    pub qemu: QemuConfig,
    /// SSH config for issuing commands via CLI
    pub ssh: Option<SshConfig>,
    /// MAC address prefix for NIC (eg. bc:24:11)
    pub mac_prefix: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct LibVirtConfig {
    /// Generic VM configuration
    pub qemu: QemuConfig,
    /// Storage pool used to cache OS images on the host (default: `default`).
    ///
    /// VM disks are cloned from images in this pool; it may be the same pool
    /// the VM disks live in.
    #[serde(default)]
    pub image_pool: Option<String>,
    /// Local directory used to cache downloaded OS images before they are
    /// uploaded to a host (default: a `lnvps-os-images` dir under the system
    /// temp dir).
    #[serde(default)]
    pub image_cache_dir: Option<PathBuf>,
    /// Declares that [`QemuConfig::bridge`] has VLAN filtering enabled
    /// (`vlan_filtering=1`, e.g. a Proxmox-style VLAN-aware bridge).
    ///
    /// libvirt accepts a `<vlan>` tag on any bridge interface, but a plain
    /// Linux bridge silently ignores it and puts the VM on the untagged
    /// network. VM creation therefore fails when the host has a `vlan_id` and
    /// this is not set, rather than quietly breaking tenant isolation.
    #[serde(default)]
    pub vlan_aware_bridge: bool,
    /// Enable UEFI secure boot for guests.
    ///
    /// Requires an OVMF secure-boot firmware on the host and a signed
    /// bootloader in the guest image, so it defaults to `false` — enabling it
    /// for an unsigned image makes the VM fail to boot.
    #[serde(default)]
    pub secure_boot: bool,
    /// How long a graceful (ACPI) shutdown is given before the VM is powered
    /// off by force. Default 60s.
    ///
    /// Without a forced stop, a guest that ignores ACPI would leave `stop_vm`
    /// reporting success while the VM keeps running.
    #[serde(default)]
    pub shutdown_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SshConfig {
    /// Location of SSH key used to run commands on the host
    pub key: PathBuf,
    /// Username used to run commands on the host, default = root
    pub user: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct QemuConfig {
    /// Machine type (q35)
    pub machine: String,
    /// OS Type
    pub os_type: String,
    /// Network bridge used for the networking interface
    pub bridge: String,
    /// CPU type
    pub cpu: String,
    /// Enable virtualization inside VM
    pub kvm: bool,
    /// CPU architecture
    pub arch: String,
    /// Auto-ballooning floor as a percentage of the VM's sold RAM.
    ///
    /// When set (1..=99), created/reconfigured VMs carry a `balloon` value of
    /// `memory_mb * balloon_min_pct / 100`, guaranteeing the guest at least
    /// that percentage of its RAM while allowing Proxmox auto-ballooning to
    /// reclaim the remainder under host memory pressure (a pressure-relief
    /// valve against host OOM-kills). Unset / `0` / `>= 100` leaves the
    /// `balloon` key out, which disables dynamic ballooning (current default).
    pub balloon_min_pct: Option<u8>,
    /// Firewall configuration options
    pub firewall_config: Option<FirewallConfig>,
}

impl QemuConfig {
    /// Compute the Proxmox `balloon` value (in MB) for a VM with the given
    /// sold memory, honouring [`QemuConfig::balloon_min_pct`].
    ///
    /// Returns `None` (no `balloon` key, i.e. dynamic ballooning disabled)
    /// when the floor is unset, `0`, or `>= 100`.
    pub fn balloon_mb(&self, memory_mb: u64) -> Option<i32> {
        match self.balloon_min_pct {
            Some(pct) if (1..100).contains(&pct) => Some((memory_mb * pct as u64 / 100) as i32),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FirewallPolicy {
    Accept,
    Reject,
    Drop,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct FirewallConfig {
    /// Enable DHCP
    pub dhcp: Option<bool>,
    /// Enable firewall
    pub enable: Option<bool>,
    /// Enable IP filtering
    pub ip_filter: Option<bool>,
    /// Enable MAC filtering
    pub mac_filter: Option<bool>,
    /// Enable NDP (Neighbor Discovery Protocol)
    pub ndp: Option<bool>,
    /// Input policy (ACCEPT, REJECT, DROP)
    pub policy_in: Option<FirewallPolicy>,
    /// Output policy (ACCEPT, REJECT, DROP)
    pub policy_out: Option<FirewallPolicy>,
}
