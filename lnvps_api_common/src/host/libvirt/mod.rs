//! LibVirt / QEMU-KVM host backend.
//!
//! Layout:
//! - [`conn`]    — async-safe wrapper over libvirt's blocking C API
//! - [`error`]   — libvirt error code → retry classification
//! - [`xml`]     — domain / volume XML types and builders
//! - [`storage`] — storage pool and volume operations
//! - [`image`]   — OS image download and checksum verification
//! - [`stats`]   — domain state and usage sampling
//!
//! # Guest personalisation
//!
//! Cloud-init seed generation is **not implemented yet**, so a VM created here
//! boots with no injected SSH key, hostname or network configuration. Rather
//! than pretend otherwise, [`LibVirtHost::create_vm`] refuses to run unless the
//! operator explicitly opts in via `allow-unconfigured-guests`.

mod conn;
mod console;
mod error;
mod image;
mod iso9660;
mod nwfilter;
mod stats;
mod storage;
mod xml;

#[cfg(test)]
mod qemu_tests;

use crate::host::cloud_init;
use crate::host::config::LibVirtConfig;
use crate::host::{
    DiskFormat, DiskStream, FullVmInfo, HostVmSpec, TerminalStream, TimeSeries, TimeSeriesData,
    VmHostClient, VmHostDiskInfo, VmHostInfo, VmSnapshot, disk_channel,
};
use crate::retry::{OpError, OpResult};
use crate::{KB, VmRunningState};
use anyhow::{Context, Result, anyhow};
use conn::LibVirtConn;
use error::{is_not_found, is_snapshot_not_found, map_virt_error};
use lnvps_db::{Vm, VmOsImage};
use log::{debug, info, warn};
use rand::random;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use virt::connect::Connect;
use virt::domain::Domain;
use virt::sys::{
    VIR_CONNECT_LIST_STORAGE_POOLS_ACTIVE, VIR_DOMAIN_AFFECT_LIVE, VIR_DOMAIN_BLOCK_RESIZE_BYTES,
    VIR_DOMAIN_MEM_CONFIG, VIR_DOMAIN_MEM_LIVE, VIR_DOMAIN_UNDEFINE_CHECKPOINTS_METADATA,
    VIR_DOMAIN_UNDEFINE_NVRAM, VIR_DOMAIN_UNDEFINE_SNAPSHOTS_METADATA, VIR_DOMAIN_VCPU_CONFIG,
    VIR_DOMAIN_VCPU_LIVE,
};
use xml::{
    PRIMARY_DISK_TARGET, VolumeFormat, build_domain, domain_name, os_image_volume,
    parse_live_devices, parse_snapshot, primary_disk_volume, seed_volume, snapshot_xml,
    vm_id_from_domain_name,
};

#[derive(Debug)]
pub struct LibVirtHost {
    conn: LibVirtConn,
    cfg: LibVirtConfig,
    nwfilters: Arc<dyn NwFilterApi>,
}

impl LibVirtHost {
    pub fn new(url: &str, cfg: LibVirtConfig) -> Result<Self> {
        Ok(Self {
            conn: LibVirtConn::open(url)?,
            cfg,
            nwfilters: Arc::new(ConnectNwFilters),
        })
    }

    fn image_pool(&self) -> String {
        self.cfg
            .image_pool
            .clone()
            .unwrap_or_else(|| "default".to_string())
    }

    fn image_cache_dir(&self) -> PathBuf {
        self.cfg
            .image_cache_dir
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("lnvps-os-images"))
    }

    fn shutdown_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.shutdown_timeout_secs.unwrap_or(60))
    }

    /// Resolve the host path of a VM's primary disk volume.
    ///
    /// Needed because the domain XML must reference the disk as a file (see
    /// [`xml::build_domain`]).
    async fn primary_disk_path(&self, cfg: &FullVmInfo) -> OpResult<String> {
        let pool_name = cfg.disk.name.clone();
        let volume = primary_disk_volume(cfg.vm.id);
        self.conn
            .run(move |c| {
                let pool = storage::find_pool(c, &pool_name)?;
                let vol = storage::find_volume(&pool, &volume)?.ok_or_else(|| {
                    OpError::Fatal(anyhow!(
                        "disk volume {} does not exist in pool {}",
                        volume,
                        pool_name
                    ))
                })?;
                vol.path()
                    .map_err(|e| map_virt_error("storage_vol_path", e))
            })
            .await
    }

    /// Is the domain for this VM currently running?
    async fn is_active(&self, vm_id: u64) -> OpResult<bool> {
        self.conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))
            })
            .await
    }

    /// Build the cloud-init NoCloud seed image for a VM and publish it as a
    /// storage volume, returning its host path.
    ///
    /// Re-uploaded on every apply: the seed encodes the SSH key and IP
    /// assignments, so a stale one silently locks the customer out after a key
    /// rotation or IP change.
    async fn write_seed(&self, cfg: &FullVmInfo) -> OpResult<String> {
        let iso = Self::build_seed_image(cfg)?;
        let pool_name = cfg.disk.name.clone();
        let volume = seed_volume(cfg.vm.id);
        self.conn
            .run(move |c| {
                let pool = storage::find_pool(c, &pool_name)?;
                let vol = storage::upload_bytes(c, &pool, &volume, &iso, VolumeFormat::Raw)?;
                vol.path()
                    .map_err(|e| map_virt_error("storage_vol_path", e))
            })
            .await
    }

    /// Make sure the OS image exists as a volume on the host, downloading and
    /// uploading it if not. Returns the volume name.
    async fn ensure_image_volume(&self, img: &VmOsImage) -> OpResult<String> {
        let format = VolumeFormat::from_url(&img.url);
        let volume = os_image_volume(img.id, format);
        let pool_name = self.image_pool();

        let exists = {
            let pool_name = pool_name.clone();
            let volume = volume.clone();
            self.conn
                .run(move |c| {
                    let pool = storage::find_pool(c, &pool_name)?;
                    Ok(storage::find_volume(&pool, &volume)?.is_some())
                })
                .await?
        };
        if exists {
            return Ok(volume);
        }

        info!(
            "OS image {} not present on host, downloading {}",
            img.id, img.url
        );
        let local = image::download_to_cache(img, &self.image_cache_dir()).await?;

        let pool_for_upload = pool_name.clone();
        let volume_for_upload = volume.clone();
        self.conn
            .run(move |c| {
                let pool = storage::find_pool(c, &pool_for_upload)?;
                // Another API instance may have uploaded it while we were
                // downloading; don't waste the transfer.
                if storage::find_volume(&pool, &volume_for_upload)?.is_some() {
                    return Ok(());
                }
                storage::upload_volume(c, &pool, &volume_for_upload, &local, format)?;
                Ok(())
            })
            .await?;

        Ok(volume)
    }

    /// Render a VM's cloud-init NoCloud seed image.
    fn build_seed_image(cfg: &FullVmInfo) -> OpResult<Vec<u8>> {
        let user_data = cloud_init::user_data(cfg).map_err(OpError::Fatal)?;
        let meta_data = cloud_init::meta_data(cfg).map_err(OpError::Fatal)?;
        let network = cloud_init::network_config(cfg).map_err(OpError::Fatal)?;

        iso9660::build(
            "cidata",
            &[
                iso9660::IsoFile::new("user-data", user_data),
                iso9660::IsoFile::new("meta-data", meta_data),
                iso9660::IsoFile::new("network-config", network.yaml),
            ],
        )
        .map_err(OpError::Fatal)
    }

    /// Delete a VM's primary disk from every pool that has one.
    ///
    /// Pools are swept rather than targeted because the caller may only have a
    /// [`Vm`] (no host-disk record), and because a failed create can leave the
    /// volume behind in a pool the current config no longer points at.
    async fn delete_primary_disk(&self, vm_id: u64) -> OpResult<()> {
        self.delete_volume_everywhere(primary_disk_volume(vm_id))
            .await
    }

    async fn delete_volume_everywhere(&self, volume: String) -> OpResult<()> {
        self.conn
            .run(move |c| {
                let pools = c
                    .list_all_storage_pools(VIR_CONNECT_LIST_STORAGE_POOLS_ACTIVE)
                    .map_err(|e| map_virt_error("list_storage_pools", e))?;
                for pool in pools {
                    storage::delete_volume(&pool, &volume)?;
                }
                Ok(())
            })
            .await
    }

    /// Look up a domain by VM id inside a blocking libvirt closure.
    fn lookup_domain(c: &Connect, vm_id: u64) -> OpResult<Option<Domain>> {
        match c.lookup_domain_by_name(&domain_name(vm_id)) {
            Ok(d) => Ok(Some(d)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(map_virt_error("lookup_domain", e)),
        }
    }

    fn require_domain(c: &Connect, vm_id: u64) -> OpResult<Domain> {
        Self::lookup_domain(c, vm_id)?.ok_or_else(|| {
            OpError::Fatal(anyhow!(
                "domain {} does not exist on this host",
                domain_name(vm_id)
            ))
        })
    }
    async fn define_nwfilter(&self, cfg: &FullVmInfo, only_if_domain: bool) -> OpResult<()> {
        let vm_id = cfg.vm.id;
        let rules = cfg.firewall_rules.clone();
        let nwfilters = self.nwfilters.clone();

        self.conn
            .run(move |c| {
                // libvirt matches nwfilters by UUID, not name: re-defining
                // without the existing UUID fails outright, so the current one
                // has to be carried over.
                let name = nwfilter::filter_name(vm_id);
                let existing = nwfilters.uuid_by_name(c, &name);

                let xml =
                    nwfilter::build(vm_id, &rules, existing.as_deref()).map_err(OpError::Fatal)?;
                if only_if_domain && LibVirtHost::lookup_domain(c, vm_id)?.is_none() {
                    debug!("no domain for VM {}, nwfilter not defined", vm_id);
                    return Ok(());
                }
                nwfilters.define(c, &xml).map_err(|e| {
                    OpError::Transient(anyhow!(
                        "libvirt define_nwfilter: {} (code={:?})",
                        e.message,
                        e.code
                    ))
                })?;
                debug!(
                    "applied {} firewall rule(s) to VM {}",
                    rules.iter().filter(|r| r.enabled).count(),
                    vm_id
                );
                Ok(())
            })
            .await
    }
}

#[async_trait::async_trait]
impl VmHostClient for LibVirtHost {
    async fn supports_user_data(&self) -> OpResult<bool> {
        Ok(true)
    }

    async fn get_info(&self) -> OpResult<VmHostInfo> {
        self.conn
            .run(|c| {
                let info = c.node_info().map_err(|e| map_virt_error("node_info", e))?;
                let storage = c
                    .list_all_storage_pools(VIR_CONNECT_LIST_STORAGE_POOLS_ACTIVE)
                    .map_err(|e| map_virt_error("list_storage_pools", e))?;
                Ok(VmHostInfo {
                    cpu: info.cpus as u16,
                    memory: info.memory * KB,
                    disks: storage
                        .iter()
                        .filter_map(|p| {
                            let info = p.info().ok()?;
                            Some(VmHostDiskInfo {
                                name: p.name().context("storage pool name is missing").ok()?,
                                size: info.capacity,
                                used: info.allocation,
                            })
                        })
                        .collect(),
                })
            })
            .await
    }

    /// Enumerate every domain on the host, for importing VMs that exist on the
    /// hypervisor but aren't tracked in the database.
    ///
    /// NOTE: this reports *all* domains, including any the operator runs for
    /// themselves. That is correct for an LNVPS-owned host, but a host we do
    /// not own must never expose it — see `work/marketplace.md`.
    async fn list_host_vms(&self) -> OpResult<Vec<HostVmSpec>> {
        self.conn
            .run(|c| {
                let domains = c
                    .list_all_domains(0)
                    .map_err(|e| map_virt_error("list_all_domains", e))?;

                let mut out = Vec::with_capacity(domains.len());
                for domain in domains {
                    let name = domain.name().ok();
                    let info = domain
                        .info()
                        .map_err(|e| map_virt_error("domain_info", e))?;

                    // Tolerate a single unreadable domain rather than aborting
                    // discovery for the whole host.
                    let devices = domain
                        .xml_desc(0)
                        .ok()
                        .and_then(|x| parse_live_devices(&x).ok())
                        .unwrap_or_default();

                    // Resolve the primary disk back to a pool + size.
                    let (disk_size, disk_storage) = devices
                        .disk_files
                        .first()
                        .and_then(|path| c.lookup_storage_vol_by_path(path).ok())
                        .map(|vol| {
                            let size = vol.info().map(|i| i.capacity).unwrap_or(0);
                            let pool = vol.lookup_storage_pool().ok().and_then(|p| p.name().ok());
                            (size, pool)
                        })
                        .unwrap_or((0, None));

                    out.push(HostVmSpec {
                        // libvirt only assigns a numeric id while a domain is
                        // running; -1 marks "inactive", as virsh reports it.
                        host_vm_id: domain.id().map(|id| id as i64).unwrap_or(-1),
                        mapped_vm_id: name.as_deref().and_then(vm_id_from_domain_name),
                        name,
                        cpu: info.nr_virt_cpu as u16,
                        // libvirt reports memory in KiB.
                        memory: info.max_mem * KB,
                        disk_size,
                        disk_storage,
                        mac_address: devices.interface_macs.first().cloned(),
                        running: domain.is_active().unwrap_or(false),
                    });
                }
                Ok(out)
            })
            .await
    }

    async fn export_primary_disk(&self, vm: &Vm) -> OpResult<DiskStream> {
        let vm_id = vm.id;
        let (size, format, path) = self
            .conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                if domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))?
                {
                    return Err(OpError::Fatal(anyhow!(
                        "domain {} is running; stop it before exporting its disk",
                        domain_name(vm_id)
                    )));
                }
                let xml = domain
                    .xml_desc(0)
                    .map_err(|e| map_virt_error("domain_xml", e))?;
                let devices = parse_live_devices(&xml).map_err(OpError::Fatal)?;
                let path = devices.disk_files.first().cloned().ok_or_else(|| {
                    OpError::Fatal(anyhow!("domain {} has no disk", domain_name(vm_id)))
                })?;
                let vol = c
                    .lookup_storage_vol_by_path(&path)
                    .map_err(|e| map_virt_error("lookup_storage_vol_by_path", e))?;
                let size = vol
                    .info_flags(virt::sys::VIR_STORAGE_VOL_GET_PHYSICAL)
                    .map_err(|e| map_virt_error("storage_vol_info", e))?
                    .allocation;
                let vol_xml = vol
                    .xml_desc(0)
                    .map_err(|e| map_virt_error("storage_vol_xml", e))?;
                if vol_xml
                    .split("<backingStore>")
                    .nth(1)
                    .is_some_and(|tail| tail.contains("<path>"))
                {
                    return Err(OpError::Fatal(anyhow!(
                        "disk {path} has a backing file; flatten it before migrating"
                    )));
                }
                let format =
                    if vol_xml.contains("type='qcow2'") || vol_xml.contains("type=\"qcow2\"") {
                        DiskFormat::QCow2
                    } else {
                        DiskFormat::Raw
                    };
                Ok((size, format, path))
            })
            .await?;

        let (tx, reader) = disk_channel(16);
        let conn = self.conn.handle()?;
        tokio::task::spawn_blocking(move || {
            let res = conn
                .lookup_storage_vol_by_path(&path)
                .map_err(|e| map_virt_error("lookup_storage_vol_by_path", e))
                .and_then(|vol| storage::download_volume(&conn, &vol, size, &tx));
            if let Err(e) = res {
                let _ = tx.blocking_send(Err(std::io::Error::other(format!("{e:?}"))));
            }
        });
        Ok(DiskStream {
            size,
            format,
            sector_size: None,
            reader,
        })
    }

    async fn set_autostart(&self, vm: &Vm, enabled: bool) -> OpResult<()> {
        let vm_id = vm.id;
        self.conn
            .run(move |c| {
                let Some(domain) = LibVirtHost::lookup_domain(c, vm_id)? else {
                    return Ok(());
                };
                domain
                    .set_autostart(enabled)
                    .map_err(|e| map_virt_error("set_autostart", e))?;
                Ok(())
            })
            .await
    }

    async fn retire_vm(&self, vm: &Vm) -> OpResult<()> {
        self.stop_vm(vm).await?;
        let vm_id = vm.id;
        self.conn
            .run(move |c| {
                let Some(domain) = LibVirtHost::lookup_domain(c, vm_id)? else {
                    return Ok(());
                };
                domain
                    .set_autostart(false)
                    .map_err(|e| map_virt_error("set_autostart", e))?;
                Ok(())
            })
            .await
    }

    async fn list_snapshots(&self, vm: &Vm) -> OpResult<Vec<VmSnapshot>> {
        let vm_id = vm.id;
        self.conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                let snapshots = domain
                    .list_all_snapshots(0)
                    .map_err(|e| map_virt_error("list_snapshots", e))?;
                let mut out = Vec::with_capacity(snapshots.len());
                for snapshot in snapshots {
                    let xml = snapshot
                        .xml_desc(0)
                        .map_err(|e| map_virt_error("snapshot_xml_desc", e))?;
                    out.push(parse_snapshot(&xml).map_err(OpError::Fatal)?);
                }
                out.sort_by_key(|s| s.created);
                Ok(out)
            })
            .await
    }

    async fn create_snapshot(
        &self,
        vm: &Vm,
        name: &str,
        description: Option<&str>,
    ) -> OpResult<()> {
        let vm_id = vm.id;
        let xml = snapshot_xml(name, description);
        let was_running = self.is_active(vm_id).await?;
        if was_running {
            VmHostClient::stop_vm(self, vm).await?;
        }
        let created = self
            .conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                domain
                    .create_snapshot_xml(&xml, 0)
                    .map_err(|e| map_virt_error("create_snapshot", e))?;
                Ok(())
            })
            .await;
        if was_running && let Err(e) = VmHostClient::start_vm(self, vm).await {
            warn!("VM {} did not restart after snapshotting: {:?}", vm_id, e);
            created?;
            return Err(e);
        }
        created
    }

    async fn rollback_snapshot(&self, vm: &Vm, name: &str) -> OpResult<()> {
        let vm_id = vm.id;
        let name = name.to_string();
        if self.is_active(vm_id).await? {
            VmHostClient::stop_vm(self, vm).await?;
        }
        self.conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                let snapshot = Domain::lookup_snapshot_by_name(&domain, &name, 0)
                    .map_err(|e| map_virt_error("lookup_snapshot", e))?;
                snapshot
                    .revert(0)
                    .map_err(|e| map_virt_error("revert_snapshot", e))?;
                if domain.is_active().unwrap_or(false) {
                    domain
                        .destroy()
                        .map_err(|e| map_virt_error("destroy_domain", e))?;
                }
                Ok(())
            })
            .await
    }

    async fn delete_snapshot(&self, vm: &Vm, name: &str) -> OpResult<()> {
        let vm_id = vm.id;
        let name = name.to_string();
        self.conn
            .run(move |c| {
                let Some(domain) = LibVirtHost::lookup_domain(c, vm_id)? else {
                    return Ok(());
                };
                let snapshot = match Domain::lookup_snapshot_by_name(&domain, &name, 0) {
                    Ok(s) => s,
                    Err(e) if is_snapshot_not_found(&e) => return Ok(()),
                    Err(e) => return Err(map_virt_error("lookup_snapshot", e)),
                };
                snapshot
                    .delete(0)
                    .map_err(|e| map_virt_error("delete_snapshot", e))
            })
            .await
    }

    async fn download_os_image(&self, image: &VmOsImage) -> OpResult<()> {
        self.ensure_image_volume(image).await?;
        Ok(())
    }

    fn os_image_volume_name(&self, image: &VmOsImage) -> Option<String> {
        Some(os_image_volume(
            image.id,
            VolumeFormat::from_url(&image.url),
        ))
    }

    async fn refresh_image_pool(&self) -> OpResult<()> {
        let pool_name = self.image_pool();
        self.conn
            .run(move |c| {
                let pool = storage::find_pool(c, &pool_name)?;
                pool.refresh(0)
                    .map_err(|e| map_virt_error("refresh_storage_pool", e))
            })
            .await
    }

    async fn generate_mac(&self, _vm: &Vm) -> OpResult<String> {
        // 52:54:00 is the QEMU/KVM assigned OUI.
        Ok(format!(
            "52:54:00:{}:{}:{}",
            hex::encode([random::<u8>()]),
            hex::encode([random::<u8>()]),
            hex::encode([random::<u8>()])
        ))
    }

    async fn start_vm(&self, vm: &Vm) -> OpResult<()> {
        let vm_id = vm.id;
        self.conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                // Starting an already-running domain is an error in libvirt but
                // the desired state is already met, and this runs under retry.
                if domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))?
                {
                    return Ok(());
                }
                domain
                    .create()
                    .map_err(|e| map_virt_error("start_domain", e))?;
                Ok(())
            })
            .await
    }

    async fn stop_vm(&self, vm: &Vm) -> OpResult<()> {
        let vm_id = vm.id;
        self.conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                if !domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))?
                {
                    return Ok(());
                }
                // ACPI shutdown gives the guest a chance to flush its
                // filesystems; a hard destroy risks corrupting them.
                domain
                    .shutdown()
                    .map_err(|e| map_virt_error("shutdown_domain", e))?;
                Ok(())
            })
            .await?;

        // A guest that ignores ACPI (no OS installed, crashed, or simply
        // refusing) would otherwise leave `stop_vm` reporting success while the
        // VM keeps running and keeps billing resources. Wait, then pull power.
        let deadline = Instant::now() + self.shutdown_timeout();
        while Instant::now() < deadline {
            if !self.is_active(vm_id).await? {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        warn!(
            "VM {} did not shut down within {:?}, forcing power off",
            vm_id,
            self.shutdown_timeout()
        );
        self.conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                if !domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))?
                {
                    return Ok(());
                }
                domain
                    .destroy()
                    .map_err(|e| map_virt_error("destroy_domain", e))?;
                Ok(())
            })
            .await
    }

    async fn reset_vm(&self, vm: &Vm) -> OpResult<()> {
        let vm_id = vm.id;
        self.conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                if domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))?
                {
                    domain
                        .reset()
                        .map_err(|e| map_virt_error("reset_domain", e))?;
                } else {
                    // "Reset" of a stopped VM is understood as "make it run".
                    domain
                        .create()
                        .map_err(|e| map_virt_error("start_domain", e))?;
                }
                Ok(())
            })
            .await
    }

    async fn create_vm(&self, cfg: &FullVmInfo) -> OpResult<()> {
        // Validate before touching any host state so a bad config fails without
        // leaving a disk behind.
        xml::validate(cfg).map_err(OpError::Fatal)?;

        let autostart = cfg.vm.desired_running;
        let vm_id = cfg.vm.id;

        // This runs under retry, so it must be idempotent. Re-importing the
        // template disk for an existing VM would wipe a live customer disk, so
        // an existing domain is only ensured to be running.
        let exists = self
            .conn
            .run(move |c| Ok(LibVirtHost::lookup_domain(c, vm_id)?.is_some()))
            .await?;
        if exists {
            info!(
                "domain {} already exists, ensuring it is running",
                domain_name(vm_id)
            );
            return self.start_vm(&cfg.vm).await;
        }

        self.import_template_disk(cfg).await?;

        // The nwfilter must exist before the domain references it, or libvirt
        // refuses to define the domain at all.
        self.define_nwfilter(cfg, false).await?;

        // Both volumes must exist before the XML is built: their resolved paths
        // go into the domain definition.
        let disk_path = self.primary_disk_path(cfg).await?;
        let seed_path = self.write_seed(cfg).await?;
        let domain_xml = build_domain(
            cfg,
            &self.cfg.qemu,
            self.cfg.secure_boot,
            &disk_path,
            Some(&seed_path),
            self.cfg.vlan_aware_bridge,
        )
        .map_err(OpError::Fatal)?
        .to_xml()
        .map_err(OpError::Fatal)?;

        self.conn
            .run(move |c| {
                let domain = c
                    .define_domain_xml(&domain_xml)
                    .map_err(|e| map_virt_error("define_domain", e))?;
                if !domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))?
                {
                    domain
                        .create()
                        .map_err(|e| map_virt_error("start_domain", e))?;
                }
                domain
                    .set_autostart(autostart)
                    .map_err(|e| map_virt_error("set_autostart", e))?;
                info!("created domain {}", domain_name(vm_id));
                Ok(())
            })
            .await
    }

    async fn delete_vm(&self, vm: &Vm) -> OpResult<()> {
        let vm_id = vm.id;

        // Collect the volumes the domain actually references before removing
        // the definition, otherwise disks attached by hand are orphaned.
        let extra_volumes = self
            .conn
            .run(move |c| {
                let Some(domain) = LibVirtHost::lookup_domain(c, vm_id)? else {
                    return Ok(Vec::new());
                };

                let volumes = domain
                    .xml_desc(0)
                    .ok()
                    .and_then(|x| parse_live_devices(&x).ok())
                    .map(|d| d.disk_volumes)
                    .unwrap_or_default();

                if domain
                    .is_active()
                    .map_err(|e| map_virt_error("domain_is_active", e))?
                {
                    domain
                        .destroy()
                        .map_err(|e| map_virt_error("destroy_domain", e))?;
                }

                // Without these flags libvirt refuses to undefine a domain that
                // has UEFI NVRAM, snapshots or checkpoints attached.
                match domain.undefine_flags(
                    VIR_DOMAIN_UNDEFINE_NVRAM
                        | VIR_DOMAIN_UNDEFINE_SNAPSHOTS_METADATA
                        | VIR_DOMAIN_UNDEFINE_CHECKPOINTS_METADATA,
                ) {
                    Ok(()) => {}
                    Err(e) if is_not_found(&e) => {}
                    Err(e) => return Err(map_virt_error("undefine_domain", e)),
                }
                Ok(volumes)
            })
            .await?;

        let nwfilters = self.nwfilters.clone();
        self.conn
            .run(move |c| remove_vm_nwfilter(nwfilters.as_ref(), c, vm_id))
            .await?;

        if !extra_volumes.is_empty() {
            self.conn
                .run(move |c| {
                    for (pool_name, volume) in extra_volumes {
                        let pool = match storage::find_pool(c, &pool_name) {
                            Ok(p) => p,
                            // Pool gone: nothing left to delete.
                            Err(OpError::Fatal(_)) => continue,
                            Err(e) => return Err(e),
                        };
                        storage::delete_volume(&pool, &volume)?;
                    }
                    Ok(())
                })
                .await?;
        }

        // Sweep for volumes left behind by a create that failed before the
        // domain was defined.
        self.delete_primary_disk(vm_id).await?;
        self.delete_volume_everywhere(seed_volume(vm_id)).await?;
        stats::CPU.forget(vm_id);
        info!("deleted domain {}", domain_name(vm_id));
        Ok(())
    }

    async fn unlink_primary_disk(&self, vm: &Vm) -> OpResult<()> {
        self.delete_primary_disk(vm.id).await
    }

    async fn import_template_disk(&self, cfg: &FullVmInfo) -> OpResult<()> {
        let image_volume = self.ensure_image_volume(&cfg.image).await?;
        let resources = cfg.resources().map_err(OpError::Fatal)?;

        let image_pool = self.image_pool();
        let disk_pool = cfg.disk.name.clone();
        let target = primary_disk_volume(cfg.vm.id);
        let disk_size = resources.disk_size;

        self.conn
            .run(move |c| {
                let src_pool = storage::find_pool(c, &image_pool)?;
                let src = storage::find_volume(&src_pool, &image_volume)?.ok_or_else(|| {
                    OpError::Transient(anyhow!(
                        "OS image volume {} vanished from pool {}",
                        image_volume,
                        image_pool
                    ))
                })?;

                let dst_pool = storage::find_pool(c, &disk_pool)?;
                storage::clone_volume(&dst_pool, &src, &target, disk_size, VolumeFormat::QCow2)?;
                Ok(())
            })
            .await
    }

    async fn refresh_cloud_init(&self, cfg: &FullVmInfo) -> OpResult<()> {
        self.write_seed(cfg).await?;
        Ok(())
    }

    async fn resize_disk(&self, cfg: &FullVmInfo) -> OpResult<()> {
        let resources = cfg.resources().map_err(OpError::Fatal)?;
        let disk_pool = cfg.disk.name.clone();
        let target = primary_disk_volume(cfg.vm.id);
        let disk_size = resources.disk_size;

        let vm_id = cfg.vm.id;
        self.conn
            .run(move |c| {
                let running = LibVirtHost::lookup_domain(c, vm_id)?
                    .filter(|d| d.is_active().unwrap_or(false));

                match running {
                    // A running domain holds a write lock on its image, so the
                    // storage API (which shells out to `qemu-img resize`) fails
                    // with "Failed to get write lock". QEMU has to grow its own
                    // disk, which also makes the new size visible to the guest
                    // immediately instead of after a power cycle.
                    Some(domain) => domain
                        .block_resize(
                            PRIMARY_DISK_TARGET,
                            disk_size,
                            VIR_DOMAIN_BLOCK_RESIZE_BYTES,
                        )
                        .map_err(|e| map_virt_error("block_resize", e))?,
                    // Stopped: no QEMU process, so resize the volume directly.
                    None => {
                        let pool = storage::find_pool(c, &disk_pool)?;
                        let vol = storage::find_volume(&pool, &target)?.ok_or_else(|| {
                            OpError::Fatal(anyhow!("disk volume {} does not exist", target))
                        })?;
                        storage::resize_volume(&vol, disk_size)?;
                    }
                }
                Ok(())
            })
            .await?;

        info!("resized disk for VM {} to {} bytes", vm_id, disk_size);
        Ok(())
    }

    async fn get_vm_state(&self, vm: &Vm) -> OpResult<VmRunningState> {
        let vm_id = vm.id;
        let sample = self
            .conn
            .run(move |c| {
                let domain = LibVirtHost::require_domain(c, vm_id)?;
                sample_domain(&domain)
            })
            .await?;
        Ok(sample.into_state(vm_id))
    }

    async fn get_all_vm_states(&self) -> OpResult<Vec<(u64, VmRunningState)>> {
        let raw = self
            .conn
            .run(|c| {
                let domains = c
                    .list_all_domains(0)
                    .map_err(|e| map_virt_error("list_all_domains", e))?;

                let mut out = Vec::new();
                for domain in domains {
                    let Ok(name) = domain.name() else { continue };
                    // Foreign VMs sharing the host are not ours to report on.
                    let Some(vm_id) = vm_id_from_domain_name(&name) else {
                        continue;
                    };
                    let Ok(sample) = sample_domain(&domain) else {
                        continue;
                    };
                    out.push((vm_id, sample));
                }
                Ok(out)
            })
            .await?;

        Ok(raw
            .into_iter()
            .map(|(vm_id, sample)| (vm_id, sample.into_state(vm_id)))
            .collect())
    }

    async fn configure_vm(&self, cfg: &FullVmInfo) -> OpResult<()> {
        let disk_path = self.primary_disk_path(cfg).await?;
        // Keep the filter in step with the config being applied.
        self.define_nwfilter(cfg, false).await?;
        // Regenerate the seed so key/IP changes reach the guest on next boot.
        let seed_path = self.write_seed(cfg).await?;
        let domain = build_domain(
            cfg,
            &self.cfg.qemu,
            self.cfg.secure_boot,
            &disk_path,
            Some(&seed_path),
            self.cfg.vlan_aware_bridge,
        )
        .map_err(OpError::Fatal)?;
        let domain_xml = domain.to_xml().map_err(OpError::Fatal)?;
        let interface_xml = domain.interface_xml().map_err(OpError::Fatal)?;

        let vm_id = cfg.vm.id;
        let resources = cfg.resources().map_err(OpError::Fatal)?;

        self.conn
            .run(move |c| {
                // Re-defining replaces the persistent config, so everything here
                // is guaranteed to be in effect after the next boot.
                c.define_domain_xml(&domain_xml)
                    .map_err(|e| map_virt_error("define_domain", e))?;

                // Best effort on top of that: apply CPU/memory to the running
                // domain so a customer who just upgraded doesn't have to wait
                // for a reboot. Growing beyond the values the domain booted
                // with needs a restart, and libvirt says so — that is reported,
                // not treated as a failure, because the config *is* saved.
                let Some(domain) = LibVirtHost::lookup_domain(c, vm_id)? else {
                    return Ok(());
                };
                if !domain.is_active().unwrap_or(false) {
                    return Ok(());
                }

                // libvirt's memory APIs are in KiB, not bytes.
                let memory_kib = resources.memory / KB;
                if let Err(e) =
                    domain.set_memory_flags(memory_kib, VIR_DOMAIN_MEM_LIVE | VIR_DOMAIN_MEM_CONFIG)
                {
                    warn!(
                        "VM {}: memory change to {} KiB needs a restart to take effect: {}",
                        vm_id,
                        memory_kib,
                        e.message()
                    );
                }
                if let Err(e) = domain.set_vcpus_flags(
                    resources.cpu as u32,
                    VIR_DOMAIN_VCPU_LIVE | VIR_DOMAIN_VCPU_CONFIG,
                ) {
                    warn!(
                        "VM {}: vCPU change to {} needs a restart to take effect: {}",
                        vm_id,
                        resources.cpu,
                        e.message()
                    );
                }
                if let Some(xml) = &interface_xml {
                    domain
                        .update_device_flags(xml, VIR_DOMAIN_AFFECT_LIVE)
                        .map_err(|e| map_virt_error("update_interface", e))?;
                }
                Ok(())
            })
            .await
    }

    async fn patch_firewall(&self, cfg: &FullVmInfo) -> OpResult<()> {
        self.define_nwfilter(cfg, true).await
    }

    async fn get_time_series_data(
        &self,
        _vm: &Vm,
        _series: TimeSeries,
    ) -> OpResult<Vec<TimeSeriesData>> {
        // Unlike Proxmox, libvirt keeps no RRD history — historical series need
        // an external store (Prometheus) rather than a host query.
        Ok(Vec::new())
    }

    async fn connect_terminal(&self, vm: &Vm) -> OpResult<TerminalStream> {
        console::connect(self.conn.handle()?, vm.id)
    }
}

struct DomainSample {
    info: virt::domain::DomainInfo,
    net: (u64, u64),
    disk: (u64, u64),
    memory: Vec<(u32, u64)>,
}

impl DomainSample {
    fn into_state(self, vm_id: u64) -> VmRunningState {
        let mut state = stats::state_from_info(&self.info, vm_id, &stats::CPU);
        state.mem_usage = stats::memory_usage(&self.info, &self.memory);
        state.net_in = self.net.0;
        state.net_out = self.net.1;
        state.disk_read = self.disk.0;
        state.disk_write = self.disk.1;
        state
    }
}

fn sample_domain(domain: &virt::domain::Domain) -> OpResult<DomainSample> {
    let info = domain
        .info()
        .map_err(|e| map_virt_error("domain_info", e))?;
    let mut sample = DomainSample {
        info,
        net: (0, 0),
        disk: (0, 0),
        memory: domain
            .memory_stats(0)
            .map(|m| m.into_iter().map(|s| (s.tag, s.val)).collect())
            .unwrap_or_default(),
    };
    let devices = domain
        .xml_desc(0)
        .ok()
        .and_then(|x| parse_live_devices(&x).ok());
    if let Some(devices) = devices {
        for iface in &devices.interface_targets {
            if let Ok(s) = domain.interface_stats(iface) {
                sample.net.0 += s.rx_bytes.max(0) as u64;
                sample.net.1 += s.tx_bytes.max(0) as u64;
            }
        }
        for dev in &devices.disk_targets {
            if let Ok(s) = domain.block_stats(dev) {
                sample.disk.0 += s.rd_bytes.max(0) as u64;
                sample.disk.1 += s.wr_bytes.max(0) as u64;
            }
        }
    }
    Ok(sample)
}

trait NwFilterApi: std::fmt::Debug + Send + Sync {
    fn undefine_by_name(&self, c: &Connect, name: &str) -> Result<(), NwFilterFailure>;
    fn uuid_by_name(&self, c: &Connect, name: &str) -> Option<String>;
    fn define(&self, c: &Connect, xml: &str) -> Result<(), NwFilterFailure>;
}

struct NwFilterFailure {
    code: virt::error::ErrorNumber,
    message: String,
}

#[derive(Debug)]
struct ConnectNwFilters;

impl NwFilterApi for ConnectNwFilters {
    fn undefine_by_name(&self, c: &Connect, name: &str) -> Result<(), NwFilterFailure> {
        c.lookup_nwfilter_by_name(name)
            .and_then(|f| f.undefine())
            .map_err(nwfilter_failure)
    }

    fn uuid_by_name(&self, c: &Connect, name: &str) -> Option<String> {
        c.lookup_nwfilter_by_name(name)
            .ok()
            .and_then(|f| f.uuid_string().ok())
    }

    fn define(&self, c: &Connect, xml: &str) -> Result<(), NwFilterFailure> {
        c.define_nwfilter_xml(xml)
            .map(|_| ())
            .map_err(nwfilter_failure)
    }
}

fn nwfilter_failure(e: virt::error::Error) -> NwFilterFailure {
    NwFilterFailure {
        code: e.code().unwrap_or(virt::error::ErrorNumber::InternalError),
        message: e.message().to_string(),
    }
}

fn remove_vm_nwfilter(api: &dyn NwFilterApi, c: &Connect, vm_id: u64) -> OpResult<()> {
    match api.undefine_by_name(c, &nwfilter::filter_name(vm_id)) {
        Ok(()) => Ok(()),
        Err(e) if error::missing_nwfilter_code(e.code) => Ok(()),
        Err(e) => Err(OpError::Transient(anyhow!(
            "libvirt undefine_nwfilter: {} (code={:?})",
            e.message,
            e.code
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::config::QemuConfig;
    use crate::host::tests::mock_full_vm;

    fn qemu_cfg() -> QemuConfig {
        QemuConfig {
            machine: "q35".to_string(),
            os_type: "l26".to_string(),
            bridge: "vmbr0".to_string(),
            cpu: "kvm64".to_string(),
            kvm: true,
            arch: "x86_64".to_string(),
            balloon_min_pct: None,
            firewall_config: None,
        }
    }

    fn cfg() -> LibVirtConfig {
        LibVirtConfig {
            qemu: qemu_cfg(),
            image_pool: Some("default-pool".to_string()),
            image_cache_dir: None,
            secure_boot: false,
            vlan_aware_bridge: true,
            shutdown_timeout_secs: Some(1),
        }
    }

    fn host() -> Result<LibVirtHost> {
        LibVirtHost::new("test:///default", cfg())
    }

    fn vm_info() -> FullVmInfo {
        let mut info = mock_full_vm();
        info.disk.name = "default-pool".to_string();
        info
    }

    #[tokio::test]
    async fn exporting_needs_a_stopped_domain_and_retiring_tolerates_a_missing_one() -> Result<()> {
        let host = host()?;
        let mut vm = vm_info().vm;
        vm.id = 424_242;
        assert!(matches!(
            host.export_primary_disk(&vm).await,
            Err(OpError::Fatal(_))
        ));
        host.retire_vm(&vm).await.ok();
        Ok(())
    }

    #[tokio::test]
    async fn set_autostart_tolerates_a_missing_domain() -> Result<()> {
        let host = host()?;
        let mut vm = vm_info().vm;
        vm.id = 424_243;
        host.set_autostart(&vm, true).await?;
        Ok(())
    }

    #[tokio::test]
    async fn get_info_reports_host_resources() -> Result<()> {
        let host = host()?;
        let info = host.get_info().await.map_err(|e| anyhow!("{:?}", e))?;
        assert!(info.cpu > 0);
        assert!(info.memory > 0);
        assert!(!info.disks.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn generated_mac_uses_qemu_oui() -> Result<()> {
        let host = host()?;
        let vm = vm_info().vm;
        let mac = host
            .generate_mac(&vm)
            .await
            .map_err(|e| anyhow!("{:?}", e))?;
        assert!(mac.starts_with("52:54:00:"), "got {mac}");
        assert_eq!(mac.split(':').count(), 6);
        Ok(())
    }

    #[test]
    fn seed_image_names_the_nic_as_proxmox_does() -> Result<()> {
        let info = vm_info();
        let seed = LibVirtHost::build_seed_image(&info).map_err(|e| anyhow!("{e:?}"))?;
        let text = String::from_utf8_lossy(&seed);

        let expected = format!(
            "macaddress: \"{}\"\n    set-name: eth0\n",
            info.vm.mac_address.to_lowercase()
        );
        assert!(text.contains(&expected), "got {text}");
        Ok(())
    }

    /// The seed carries the customer's SSH key and IP configuration into the
    /// guest, so it must be rendered from the *current* config every time.
    #[test]
    fn seed_image_carries_the_current_key() -> Result<()> {
        let mut info = vm_info();
        let first = LibVirtHost::build_seed_image(&info).map_err(|e| anyhow!("{e:?}"))?;
        let text = String::from_utf8_lossy(&first).to_string();

        assert!(
            text.contains(info.ssh_key.key_data.as_str()),
            "ssh key missing from the seed image"
        );
        assert!(
            !text.contains("[ENCRYPTED]"),
            "EncryptedString's Display placeholder leaked into the seed"
        );
        assert!(
            text.contains("instance-id: lnvps-vm-1"),
            "meta-data missing"
        );
        assert!(text.contains("version: 2"), "network-config missing");
        assert!(text.contains(&info.vm.mac_address.to_lowercase()));

        // A rotated key must change the image, or the customer keeps the old
        // key and never notices until they cannot log in.
        info.ssh_key.key_data = "ssh-ed25519 AAAArotated rotated@key".to_string().into();
        let second = LibVirtHost::build_seed_image(&info).map_err(|e| anyhow!("{e:?}"))?;
        assert_ne!(first, second);
        assert!(String::from_utf8_lossy(&second).contains("AAAArotated"));
        Ok(())
    }

    #[tokio::test]
    async fn user_data_is_supported() -> Result<()> {
        assert!(host()?.supports_user_data().await?);
        Ok(())
    }

    #[test]
    fn seed_image_carries_script_and_preserves_no_script_document() -> Result<()> {
        let mut info = vm_info();
        let original = LibVirtHost::build_seed_image(&info)?;
        let config = cloud_init::user_data(&info)?;
        assert!(
            original
                .windows(config.len())
                .any(|bytes| bytes == config.as_bytes())
        );
        info.vm.user_data = Some("#!/bin/sh\necho seed-script".into());
        let scripted = LibVirtHost::build_seed_image(&info)?;
        let document = cloud_init::user_data(&info)?;
        assert!(
            scripted
                .windows(document.len())
                .any(|bytes| bytes == document.as_bytes())
        );
        assert!(document.contains("Content-Type: text/x-shellscript-per-once; charset=\"utf-8\""));
        assert!(document.contains("Content-Transfer-Encoding: base64"));
        info.vm.user_data = None;
        assert_eq!(original, LibVirtHost::build_seed_image(&info)?);
        Ok(())
    }

    /// The mock driver can't store the new seed. The old one, which may hold an
    /// erased script, must be gone even then. `qemu_tests` checks the contents.
    #[tokio::test]
    async fn refresh_cloud_init_never_leaves_the_old_seed() -> Result<()> {
        let host = host()?;
        let mut info = vm_info();
        info.vm.id = 424_247;
        let volume = seed_volume(info.vm.id);
        let old = xml::VolumeXML::new(&volume, 4096, VolumeFormat::Raw).to_xml()?;
        host.conn
            .run(move |c| {
                let pool = storage::find_pool(c, "default-pool")?;
                virt::storage_vol::StorageVol::create_xml(&pool, &old, 0)
                    .map_err(|e| map_virt_error("create_storage_vol", e))?;
                Ok(())
            })
            .await?;

        assert!(host.refresh_cloud_init(&info).await.is_err());

        let left = host
            .conn
            .run(move |c| {
                let pool = storage::find_pool(c, "default-pool")?;
                Ok(storage::find_volume(&pool, &volume)?.is_some())
            })
            .await?;
        assert!(!left);
        Ok(())
    }

    #[test]
    fn seed_image_is_reproducible() -> Result<()> {
        let info = vm_info();
        // Same config in, same bytes out.
        assert_eq!(
            LibVirtHost::build_seed_image(&info).map_err(|e| anyhow!("{e:?}"))?,
            LibVirtHost::build_seed_image(&info).map_err(|e| anyhow!("{e:?}"))?
        );
        Ok(())
    }

    #[tokio::test]
    async fn configure_vm_requires_an_existing_disk() -> Result<()> {
        let host = host()?;
        // Applying config to a VM that was never created must fail loudly
        // rather than define a domain pointing at a non-existent disk.
        let err = host.configure_vm(&vm_info()).await.expect_err("must fail");
        assert!(matches!(err, OpError::Fatal(_)));
        Ok(())
    }

    /// A rule libvirt cannot express must fail before anything is applied,
    /// rather than being dropped from the generated filter.
    #[tokio::test]
    async fn unrepresentable_firewall_rules_are_rejected() -> Result<()> {
        let host = host()?;
        let mut info = vm_info();

        info.firewall_rules.push(lnvps_db::VmFirewallRule {
            id: 1,
            vm_id: info.vm.id,
            // Ports with no protocol: emitting <all/> would open every port.
            protocol: lnvps_db::VmFirewallProtocol::Any,
            dst_port_start: Some(22),
            enabled: true,
            ..Default::default()
        });

        let err = host
            .patch_firewall(&info)
            .await
            .expect_err("rules must not be silently widened");
        assert!(matches!(err, OpError::Fatal(_)));
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_operations_error_instead_of_panicking() -> Result<()> {
        let host = host()?;
        let vm = vm_info().vm;

        // Previously `todo!()` — a panic reachable from an HTTP handler, then a
        // fatal error the customer saw as a 500 on every graph.
        assert!(
            host.get_time_series_data(&vm, TimeSeries::Hourly)
                .await?
                .is_empty()
        );
        assert!(matches!(
            host.connect_terminal(&vm).await,
            Err(OpError::Fatal(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn lifecycle_operations_report_missing_domains() -> Result<()> {
        let host = host()?;
        let vm = vm_info().vm;

        // Previously these silently returned Ok(()) while doing nothing, so the
        // API believed VMs were started and stopped that never existed.
        for res in [
            host.start_vm(&vm).await,
            host.stop_vm(&vm).await,
            host.reset_vm(&vm).await,
        ] {
            let err = res.expect_err("missing domain must be an error");
            assert!(matches!(err, OpError::Fatal(_)));
            assert!(format!("{err:?}").contains("does not exist"));
        }

        // ...and state must not be reported as a confident "Stopped".
        assert!(host.get_vm_state(&vm).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn delete_vm_is_idempotent() -> Result<()> {
        let host = host()?;
        let vm = vm_info().vm;
        // Rollback runs this on VMs that may never have been created.
        host.delete_vm(&vm).await.map_err(|e| anyhow!("{:?}", e))?;
        host.delete_vm(&vm).await.map_err(|e| anyhow!("{:?}", e))?;
        host.unlink_primary_disk(&vm)
            .await
            .map_err(|e| anyhow!("{:?}", e))?;
        Ok(())
    }

    #[derive(Debug, Default)]
    struct RecordingNwFilters {
        calls: std::sync::Mutex<Vec<String>>,
        defined: std::sync::Mutex<Vec<String>>,
        fail_with: Option<virt::error::ErrorNumber>,
    }

    impl NwFilterApi for RecordingNwFilters {
        fn undefine_by_name(&self, _c: &Connect, name: &str) -> Result<(), NwFilterFailure> {
            self.calls.lock().unwrap().push(name.to_string());
            match self.fail_with {
                None => Ok(()),
                Some(code) => Err(NwFilterFailure {
                    code,
                    message: "injected".to_string(),
                }),
            }
        }

        fn uuid_by_name(&self, _c: &Connect, _name: &str) -> Option<String> {
            None
        }

        fn define(&self, _c: &Connect, xml: &str) -> Result<(), NwFilterFailure> {
            self.defined.lock().unwrap().push(xml.to_string());
            Ok(())
        }
    }

    fn recording_host(
        fail_with: Option<virt::error::ErrorNumber>,
    ) -> Result<(LibVirtHost, Arc<RecordingNwFilters>)> {
        let fake = Arc::new(RecordingNwFilters {
            fail_with,
            ..Default::default()
        });
        let mut host = host()?;
        host.nwfilters = fake.clone();
        Ok((host, fake))
    }

    #[tokio::test]
    async fn delete_vm_undefines_its_nwfilter() -> Result<()> {
        let (host, fake) = recording_host(None)?;
        let mut vm = vm_info().vm;
        vm.id = 424_246;
        host.delete_vm(&vm).await.map_err(|e| anyhow!("{:?}", e))?;
        assert_eq!(
            *fake.calls.lock().unwrap(),
            vec![nwfilter::filter_name(vm.id)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn firewall_changes_define_no_nwfilter_for_a_vm_never_created() -> Result<()> {
        let (host, fake) = recording_host(None)?;
        let mut info = vm_info();
        info.vm.id = 424_247;
        host.patch_firewall(&info)
            .await
            .map_err(|e| anyhow!("{:?}", e))?;
        assert!(host.configure_vm(&info).await.is_err());
        assert!(fake.defined.lock().unwrap().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn firewall_changes_define_the_nwfilter_of_an_existing_vm() -> Result<()> {
        let (host, fake) = recording_host(None)?;
        let mut info = vm_info();
        info.vm.id = 424_248;
        let xml = format!(
            "<domain type='test'><name>{}</name><memory>1024</memory><os><type>hvm</type></os></domain>",
            domain_name(info.vm.id)
        );
        host.conn
            .run(move |c| {
                c.define_domain_xml(&xml)
                    .map(|_| ())
                    .map_err(|e| map_virt_error("define_domain", e))
            })
            .await
            .map_err(|e| anyhow!("{:?}", e))?;
        host.patch_firewall(&info)
            .await
            .map_err(|e| anyhow!("{:?}", e))?;
        assert_eq!(fake.defined.lock().unwrap().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn delete_vm_returns_a_real_nwfilter_error() -> Result<()> {
        let (host, _) = recording_host(Some(virt::error::ErrorNumber::OperationFailed))?;
        let mut vm = vm_info().vm;
        vm.id = 424_246;
        assert!(host.delete_vm(&vm).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn delete_vm_succeeds_on_a_driver_without_nwfilters() -> Result<()> {
        let host = host()?;
        let mut vm = vm_info().vm;
        vm.id = 424_245;
        host.delete_vm(&vm).await.map_err(|e| anyhow!("{:?}", e))?;
        host.delete_vm(&vm).await.map_err(|e| anyhow!("{:?}", e))?;
        Ok(())
    }

    #[tokio::test]
    async fn get_all_vm_states_ignores_foreign_domains() -> Result<()> {
        let host = host()?;
        // The test driver ships a domain called "test" which is not ours.
        let states = host
            .get_all_vm_states()
            .await
            .map_err(|e| anyhow!("{:?}", e))?;
        let names: Vec<u64> = states.iter().map(|(id, _)| *id).collect();
        assert!(
            states.is_empty(),
            "foreign domains must not be reported as LNVPS VMs: {names:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn resize_disk_requires_an_existing_volume() -> Result<()> {
        let host = host()?;
        let err = host
            .resize_disk(&vm_info())
            .await
            .expect_err("no disk exists yet");
        assert!(matches!(err, OpError::Fatal(_)));
        Ok(())
    }
}
