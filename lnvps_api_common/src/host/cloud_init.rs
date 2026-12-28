//! Cloud-init document generation shared by the hypervisor backends.
//!
//! Proxmox delivers these through host snippets (`cicustom`), libvirt through a
//! NoCloud seed image. The *content* is identical either way, so the IP/gateway
//! handling in particular lives here rather than being reimplemented per
//! backend — it has enough edge cases (SLAAC, off-subnet gateways, multiple
//! ranges) that two copies would inevitably diverge.

use crate::host::FullVmInfo;
use crate::network::parse_gateway;
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnetwork::IpNetwork;
use lnvps_db::IpRangeAllocationMode;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::net::IpAddr;

/// DNS resolvers forced into every guest's `/etc/resolv.conf`.
pub const GUEST_DNS_SERVERS: &[&str] = &[
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    // IPv6 variants of the same providers (Cloudflare, Google, Quad9).
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
    "2620:fe::fe",
];

/// Guest hostname for a VM.
///
/// Matches the Proxmox backend's VM name so a guest keeps the same identity
/// wherever it is hosted.
pub fn hostname(vm_id: u64) -> String {
    format!("VM{vm_id}")
}

/// A rendered netplan v2 document plus the address counts that produced it.
///
/// The counts let the Proxmox backend keep its existing rule of only writing a
/// network snippet when the simple `ipconfig` path cannot express the layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    pub yaml: String,
    pub v4_count: usize,
    pub v6_count: usize,
}

/// Build a cloud-init v2 (netplan) network configuration for a VM.
///
/// Addresses are matched to the NIC by MAC rather than by interface name,
/// because the guest's name for it depends on the distro's naming scheme.
pub fn network_config(value: &FullVmInfo) -> Result<NetworkConfig> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut gw4 = None;
    let mut gw6 = None;
    let mut accept_ra = false;

    for ip in &value.ips {
        let addr: IpAddr = match ip.ip.parse() {
            Ok(a) => a,
            Err(_) => continue,
        };
        let ip_range = match value.ranges.iter().find(|r| r.id == ip.ip_range_id) {
            Some(r) => r,
            None => continue,
        };
        if addr.is_ipv6() && matches!(ip_range.allocation_mode, IpRangeAllocationMode::SlaacEui64) {
            // The host hands out the address; what the database holds is
            // informational only.
            accept_ra = true;
            continue;
        }
        let range: IpNetwork = ip_range.cidr.parse()?;
        let range_gw: IpNetwork = parse_gateway(&ip_range.gateway)?;
        // The shorter of the two prefixes, so an off-subnet gateway falls
        // inside the guest's own prefix and is therefore on-link. Without it the
        // guest would send its default route to an address it believes is
        // somewhere else, and the explicit `on-link` route below would be the
        // only thing making it reachable.
        //
        // That route is what covers a gateway the widening cannot reach, such as
        // a `/128` range (a probe's own address). The same widening is in the
        // `ipconfig` path a single-address customer VM uses, so the two agree.
        let prefix = range.prefix().min(range_gw.prefix());
        let cidr = IpNetwork::new(addr, prefix)?.to_string();
        if addr.is_ipv4() {
            // Only one default route per family is meaningful; addresses from a
            // second range stay reachable on-link through the widened prefix.
            gw4.get_or_insert_with(|| range_gw.ip());
            v4.push(cidr);
        } else {
            gw6.get_or_insert_with(|| range_gw.ip());
            v6.push(cidr);
        }
    }

    // Quoted, and this is not cosmetic. YAML 1.1 reads a colon-separated run of
    // digits as a base-60 integer, so a MAC with no hex letters in it —
    // `52:54:01:00:00:01` — is parsed as the number 41135256001. netplan then
    // refuses it ("Invalid MAC address"), cloud-init aborts its network stage,
    // and the guest boots with no network at all on a host that is working.
    //
    // It bites intermittently, which is worse than always: a MAC containing any
    // letter is a string and works, so roughly one VM in sixteen breaks and the
    // rest are fine.
    let mut cfg = String::from("version: 2\nethernets:\n  nic0:\n    match:\n      macaddress: \"");
    cfg.push_str(&value.vm.mac_address.to_lowercase());
    cfg.push_str("\"\n    set-name: eth0\n    dhcp4: false\n    dhcp6: false\n");
    if accept_ra {
        cfg.push_str("    accept-ra: true\n");
    }
    if let Some(mtu) = value.host.mtu {
        cfg.push_str(&format!("    mtu: {mtu}\n"));
    }
    cfg.push_str("    addresses:\n");
    for a in v4.iter().chain(v6.iter()) {
        // Quoted for the same reason as the MAC: an address is a value with
        // colons in it, and the parser's opinion of those is not ours.
        cfg.push_str(&format!("      - \"{a}\"\n"));
    }
    // `on-link` when the gateway is not inside the guest's own prefix: without
    // it the guest has no way to reach the router at all, because the address
    // it is told to send everything to is one it believes is somewhere else.
    // netplan is explicit about this and silently produces an unusable
    // configuration otherwise.
    let on_link = |gw: IpAddr| {
        let covered = v4
            .iter()
            .chain(v6.iter())
            .filter_map(|a| a.parse::<IpNetwork>().ok())
            .any(|a| a.contains(gw));
        if covered {
            ""
        } else {
            "\n        on-link: true"
        }
    };
    let routes: Vec<String> = gw4
        .into_iter()
        .chain(gw6)
        .map(|gw| format!("      - to: default\n        via: \"{gw}\"{}", on_link(gw)))
        .collect();
    if !routes.is_empty() {
        cfg.push_str("    routes:\n");
        for r in &routes {
            cfg.push_str(r);
            cfg.push('\n');
        }
    }
    if !GUEST_DNS_SERVERS.is_empty() {
        cfg.push_str("    nameservers:\n      addresses:\n");
        for server in GUEST_DNS_SERVERS {
            cfg.push_str(&format!("        - \"{server}\"\n"));
        }
    }

    Ok(NetworkConfig {
        yaml: cfg,
        v4_count: v4.len(),
        v6_count: v6.len(),
    })
}

/// NoCloud `meta-data` document.
///
/// `instance-id` is derived from the VM id and stays stable for the life of the
/// VM: cloud-init re-runs its per-instance modules whenever it changes, which
/// would regenerate host keys and reset the hostname on every boot.
pub fn meta_data(value: &FullVmInfo) -> Result<String> {
    let data = MetaData {
        instance_id: format!("lnvps-vm-{}", value.vm.id),
        local_hostname: hostname(value.vm.id),
    };
    Ok(serde_yaml_ng::to_string(&data)?)
}

/// NoCloud `user-data` document.
pub fn user_data(value: &FullVmInfo) -> Result<String> {
    user_data_with_package_upgrade(value, false)
}

pub fn user_data_with_package_upgrade(value: &FullVmInfo, package_upgrade: bool) -> Result<String> {
    // NOTE: `EncryptedString`'s Display impl deliberately renders "[ENCRYPTED]"
    // so secrets cannot leak into logs. Using it here would authorise that
    // literal string as the customer's SSH key and lock them out of their VM.
    let key = value.ssh_key.key_data.as_str().to_string();
    if key.is_empty() {
        anyhow::bail!("VM {} has an empty SSH key", value.vm.id);
    }
    let mut users = vec![UserEntry::Default];

    // Cloud images ship a distro-specific unprivileged user (`debian`,
    // `ubuntu`, ...). Recreating it explicitly with the customer's key means
    // the key lands on the account they will actually try to log in as.
    if let Some(username) = value
        .image
        .default_username
        .as_ref()
        .filter(|u| !u.is_empty())
    {
        users.push(UserEntry::User(CloudInitUser {
            name: username.clone(),
            sudo: "ALL=(ALL) NOPASSWD:ALL".to_string(),
            // No password is ever set, so the account is key-only.
            lock_passwd: true,
            ssh_authorized_keys: vec![key.clone()],
        }));
    }

    let has_dns = !GUEST_DNS_SERVERS.is_empty();
    let data = UserData {
        hostname: hostname(value.vm.id),
        // The hostname must survive reboots and DHCP.
        preserve_hostname: false,
        manage_etc_hosts: true,
        users,
        // Also authorise the key for the image's default account, which is what
        // `ssh_authorized_keys` at the top level applies to.
        ssh_authorized_keys: vec![key],
        // Password auth stays off: these VMs are on public IPs from first boot.
        ssh_pwauth: false,
        disable_root: true,
        // Keep host keys stable so customers don't get MITM warnings after a
        // configuration change.
        ssh_deletekeys: false,
        manage_resolv_conf: has_dns.then_some(true),
        resolv_conf: has_dns.then(|| ResolvConf {
            nameservers: GUEST_DNS_SERVERS.iter().map(|s| s.to_string()).collect(),
        }),
        // Printed on the serial console when cloud-init finishes, which makes
        // "did personalisation actually run?" answerable from the console log.
        final_message: format!(
            "LNVPS {} ready after $UPTIME seconds",
            hostname(value.vm.id)
        ),
    };

    let mut config = format!("#cloud-config\n{}", serde_yaml_ng::to_string(&data)?);
    if package_upgrade && value.vm.user_data.is_some() {
        config.push_str("package_upgrade: true\n");
    }
    let Some(script) = &value.vm.user_data else {
        return Ok(config);
    };
    let script = script.as_str();
    anyhow::ensure!(
        !script.is_empty(),
        "VM {} script was cleared when the VM was deleted; the VM cannot be built with it",
        value.vm.id
    );
    let boundary = format!("lnvps-{:x}", Sha256::digest(script.as_bytes()));
    multipart_user_data(&config, script, &boundary)
}

fn multipart_user_data(config: &str, script: &str, boundary: &str) -> Result<String> {
    let delimiter = format!("--{boundary}");
    for part in [config, script] {
        anyhow::ensure!(
            !part
                .split(['\r', '\n'])
                .any(|line| line.starts_with(&delimiter)),
            "Cloud-init MIME boundary occurs inside a part"
        );
    }
    let encode = |part: &str| {
        let encoded = STANDARD.encode(part.as_bytes());
        encoded
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n")
    };
    let config = encode(config);
    let script = encode(script);
    Ok(format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\
         MIME-Version: 1.0\r\n\r\n\
         --{boundary}\r\nContent-Type: text/cloud-config; charset=\"utf-8\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {config}\r\n--{boundary}\r\n\
         Content-Type: text/x-shellscript-per-once; charset=\"utf-8\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {script}\r\n--{boundary}--\r\n"
    ))
}

#[derive(Debug, Serialize)]
struct MetaData {
    #[serde(rename = "instance-id")]
    instance_id: String,
    #[serde(rename = "local-hostname")]
    local_hostname: String,
}

#[derive(Debug, Serialize)]
struct UserData {
    hostname: String,
    preserve_hostname: bool,
    manage_etc_hosts: bool,
    users: Vec<UserEntry>,
    ssh_authorized_keys: Vec<String>,
    ssh_pwauth: bool,
    disable_root: bool,
    ssh_deletekeys: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    manage_resolv_conf: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolv_conf: Option<ResolvConf>,
    final_message: String,
}

/// cloud-init's `users:` list mixes the literal string `default` with mappings.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum UserEntry {
    #[serde(serialize_with = "serialize_default_user")]
    Default,
    User(CloudInitUser),
}

fn serialize_default_user<S: serde::Serializer>(s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str("default")
}

#[derive(Debug, Serialize)]
struct CloudInitUser {
    name: String,
    sudo: String,
    lock_passwd: bool,
    ssh_authorized_keys: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ResolvConf {
    nameservers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::tests::mock_full_vm;

    #[test]
    fn hostname_matches_proxmox_naming() {
        assert_eq!(hostname(42), "VM42");
    }

    /// An all-digit MAC survives a YAML parser.
    ///
    /// YAML 1.1 reads `52:54:01:00:00:01` as a base-60 integer — 41135256001 —
    /// and netplan then rejects it as an invalid MAC, cloud-init aborts its
    /// network stage, and the guest boots with no network at all on a host that
    /// is working perfectly. A MAC containing any hex letter is a string and is
    /// unaffected, so this breaks about one VM in sixteen and looks like bad
    /// hardware. Found by a probe VM, whose MAC is derived from a node id and is
    /// therefore always all-digits.
    #[test]
    fn an_all_digit_mac_is_not_a_number() -> Result<()> {
        let mut vm = mock_full_vm();
        vm.vm.mac_address = "52:54:01:00:00:01".to_string();

        let cfg = network_config(&vm)?;

        // Asserted on the text, not by parsing it back. The parser in this
        // workspace is YAML 1.2, which dropped sexagesimal integers and so
        // reads this correctly whether or not it is quoted; the parser that
        // actually consumes this file is netplan's, which is 1.1. A test that
        // round-tripped through our own parser would pass with the bug present.
        assert!(
            cfg.yaml.contains(r#"macaddress: "52:54:01:00:00:01""#),
            "an unquoted MAC is a number to the parser that reads it:\n{}",
            cfg.yaml
        );
        Ok(())
    }

    #[test]
    fn network_config_sets_addresses_and_routes() -> Result<()> {
        let cfg = mock_full_vm();
        let net = network_config(&cfg)?;

        assert!(net.yaml.starts_with("version: 2"), "got {}", net.yaml);
        // Matched by MAC because the guest's interface name is distro-specific.
        assert!(
            net.yaml.contains(&cfg.vm.mac_address.to_lowercase()),
            "got {}",
            net.yaml
        );
        assert!(net.yaml.contains("dhcp4: false"), "got {}", net.yaml);
        assert!(net.yaml.contains("to: default"), "got {}", net.yaml);
        assert!(net.v4_count >= 1);
        Ok(())
    }

    #[test]
    fn network_config_skips_unparsable_ips() -> Result<()> {
        let mut cfg = mock_full_vm();
        cfg.ips[0].ip = "not-an-ip".to_string();
        // A bad row must not abort the whole config and leave the VM offline.
        let net = network_config(&cfg)?;
        assert!(!net.yaml.contains("not-an-ip"));
        Ok(())
    }

    /// A gateway the widened prefix cannot cover is routed `on-link`, and one it
    /// can is not. Without the first, the guest sends every packet to an address
    /// it believes is somewhere else; with the second, it would ARP for the whole
    /// prefix on the link.
    #[test]
    fn an_uncovered_gateway_is_routed_on_link() -> Result<()> {
        let mut cfg = mock_full_vm();
        cfg.ips.truncate(1);
        cfg.ips[0].ip = "203.0.113.2".to_string();
        cfg.ranges.truncate(1);
        cfg.ranges[0].cidr = "203.0.113.0/24".to_string();
        cfg.ranges[0].gateway = "203.0.114.1/32".to_string();

        let off_subnet = network_config(&cfg)?;
        assert!(
            off_subnet.yaml.contains("on-link: true"),
            "a gateway outside the guest's prefix needs an on-link route:\n{}",
            off_subnet.yaml
        );

        // Inside the prefix: no on-link, or the guest treats the whole prefix as
        // local and resolves addresses on the link that nothing answers for.
        cfg.ranges[0].gateway = "203.0.113.1/32".to_string();
        let on_subnet = network_config(&cfg)?;
        assert!(
            !on_subnet.yaml.contains("on-link: true"),
            "an on-subnet gateway must not widen the link:\n{}",
            on_subnet.yaml
        );
        Ok(())
    }

    #[test]
    fn meta_data_has_stable_instance_id() -> Result<()> {
        let cfg = mock_full_vm();
        let a = meta_data(&cfg)?;
        let b = meta_data(&cfg)?;
        // A changing instance-id makes cloud-init redo per-instance setup on
        // every boot, regenerating host keys.
        assert_eq!(a, b);
        assert!(a.contains("instance-id: lnvps-vm-1"), "got {a}");
        assert!(a.contains("local-hostname: VM1"), "got {a}");
        Ok(())
    }

    #[test]
    fn network_config_hands_the_guest_its_resolvers() -> Result<()> {
        let out = network_config(&mock_full_vm())?.yaml;
        assert!(
            out.contains("    nameservers:\n      addresses:\n"),
            "{out}"
        );
        for server in GUEST_DNS_SERVERS {
            assert!(out.contains(&format!("        - \"{server}\"")), "{out}");
        }
        Ok(())
    }

    #[test]
    fn network_config_carries_the_hosts_mtu() -> Result<()> {
        let mut cfg = mock_full_vm();
        assert!(!network_config(&cfg)?.yaml.contains("mtu:"));
        cfg.host.mtu = Some(1280);
        let out = network_config(&cfg)?.yaml;
        assert!(out.contains("    mtu: 1280\n"), "{out}");
        Ok(())
    }

    #[test]
    fn user_data_multipart_preserves_both_payloads() -> Result<()> {
        let mut cfg = mock_full_vm();
        use base64::{Engine, engine::general_purpose::STANDARD};

        cfg.ssh_key.key_data = "ssh-ed25519 AAAAtest café ☃".into();
        let config = user_data(&cfg)?;
        assert!(config.contains("café ☃"));
        for script in [
            "#!/bin/sh\necho café ☃\r\necho done",
            "#!/bin/sh\r\necho ok\r\n",
            "#!/bin/sh\necho ok\n\n",
        ] {
            cfg.vm.user_data = Some(script.into());
            let out = user_data(&cfg)?;
            let boundary = format!("lnvps-{:x}", Sha256::digest(script.as_bytes()));
            assert!(out.starts_with(&format!(
                "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\nMIME-Version: 1.0\r\n"
            )));
            let parts: Vec<_> = out.split(&format!("\r\n--{boundary}")).collect();
            assert_eq!(parts.len(), 4);
            for (part, content_type, expected) in [
                (parts[1], "text/cloud-config", config.as_bytes()),
                (parts[2], "text/x-shellscript-per-once", script.as_bytes()),
            ] {
                let (headers, payload) = part.split_once("\r\n\r\n").unwrap();
                assert_eq!(
                    headers,
                    format!(
                        "\r\nContent-Type: {content_type}; charset=\"utf-8\"\r\nContent-Transfer-Encoding: base64"
                    )
                );
                let lines: Vec<_> = payload.split("\r\n").collect();
                assert!(
                    lines
                        .iter()
                        .all(|line| !line.is_empty() && line.len() <= 76)
                );
                assert!(lines[..lines.len() - 1].iter().all(|line| line.len() == 76));
                assert_eq!(STANDARD.decode(lines.concat())?, expected);
            }
            assert_eq!(parts[3], "--\r\n");
            assert_eq!(out, user_data(&cfg)?);
        }
        Ok(())
    }

    #[test]
    fn package_upgrade_is_opt_in_and_only_for_scripted_guests() -> Result<()> {
        let mut cfg = mock_full_vm();
        assert_eq!(
            user_data(&cfg)?,
            user_data_with_package_upgrade(&cfg, true)?
        );
        cfg.vm.user_data = Some("#!/bin/sh\necho first-boot".into());
        let plain = user_data(&cfg)?;
        let proxmox = user_data_with_package_upgrade(&cfg, true)?;
        let boundary = format!(
            "lnvps-{:x}",
            Sha256::digest(cfg.vm.user_data.as_ref().unwrap().as_str().as_bytes())
        );
        let decode = |out: &str| -> Result<String> {
            let part = out.split(&format!("\r\n--{boundary}")).nth(1).unwrap();
            let payload = part.split_once("\r\n\r\n").unwrap().1.replace("\r\n", "");
            Ok(String::from_utf8(STANDARD.decode(payload)?)?)
        };
        assert!(!decode(&plain)?.contains("package_upgrade"));
        assert_eq!(
            decode(&proxmox)?,
            format!("{}package_upgrade: true\n", decode(&plain)?)
        );
        assert!(!decode(&proxmox)?.contains("chpasswd"));
        Ok(())
    }

    #[test]
    fn user_data_refuses_a_script_cleared_on_deletion() {
        let mut cfg = mock_full_vm();
        cfg.vm.user_data = Some("".into());
        let error = user_data(&cfg).unwrap_err().to_string();
        assert!(error.contains("script was cleared when the VM was deleted"));
        assert!(error.contains("cannot be built with it"));
    }

    #[test]
    fn multipart_rejects_boundary_in_either_part() {
        for collision in ["--test", "text\n--test--\n", "text\r\n--test \r\n"] {
            assert!(multipart_user_data(collision, "#!/bin/sh", "test").is_err());
            assert!(multipart_user_data("#cloud-config", collision, "test").is_err());
        }
        assert!(multipart_user_data("#cloud-config", "#!/bin/sh\necho --test", "test").is_ok());
    }

    #[test]
    fn user_data_without_script_golden() -> Result<()> {
        let mut cfg = mock_full_vm();
        cfg.image.default_username = Some("debian".to_string());
        cfg.ssh_key.key_data = "ssh-ed25519 AAAAtest user@host".into();
        assert_eq!(
            user_data(&cfg)?,
            concat!(
                "#cloud-config\n",
                "hostname: VM1\n",
                "preserve_hostname: false\n",
                "manage_etc_hosts: true\n",
                "users:\n",
                "- default\n",
                "- name: debian\n",
                "  sudo: ALL=(ALL) NOPASSWD:ALL\n",
                "  lock_passwd: true\n",
                "  ssh_authorized_keys:\n",
                "  - ssh-ed25519 AAAAtest user@host\n",
                "ssh_authorized_keys:\n",
                "- ssh-ed25519 AAAAtest user@host\n",
                "ssh_pwauth: false\n",
                "disable_root: true\n",
                "ssh_deletekeys: false\n",
                "manage_resolv_conf: true\n",
                "resolv_conf:\n",
                "  nameservers:\n",
                "  - 1.1.1.1\n",
                "  - 8.8.8.8\n",
                "  - 9.9.9.9\n",
                "  - 2606:4700:4700::1111\n",
                "  - 2001:4860:4860::8888\n",
                "  - 2620:fe::fe\n",
                "final_message: LNVPS VM1 ready after $UPTIME seconds\n",
            )
        );
        Ok(())
    }

    #[test]
    fn user_data_carries_the_ssh_key() -> Result<()> {
        let cfg = mock_full_vm();
        let out = user_data(&cfg)?;

        assert!(out.starts_with("#cloud-config\n"), "got {out}");
        assert!(
            out.contains(cfg.ssh_key.key_data.as_str()),
            "ssh key missing from user-data: {out}"
        );
        // Regression: `EncryptedString: Display` renders "[ENCRYPTED]", so
        // `to_string()` here would authorise that literal text as the key.
        assert!(
            !out.contains("[ENCRYPTED]"),
            "the placeholder Display value leaked into user-data: {out}"
        );
        assert!(out.contains("hostname: VM1"), "got {out}");
        // Public IPs from first boot: password auth must never be enabled.
        assert!(out.contains("ssh_pwauth: false"), "got {out}");
        assert!(out.contains("disable_root: true"), "got {out}");
        assert!(out.contains("nameservers:"), "got {out}");
        Ok(())
    }

    #[test]
    fn user_data_creates_the_image_default_user() -> Result<()> {
        let mut cfg = mock_full_vm();
        cfg.image.default_username = Some("debian".to_string());
        let out = user_data(&cfg)?;

        assert!(out.contains("name: debian"), "got {out}");
        assert!(out.contains("NOPASSWD"), "got {out}");
        assert!(out.contains("- default"), "got {out}");
        Ok(())
    }

    #[test]
    fn user_data_without_default_username_still_authorises_the_key() -> Result<()> {
        let mut cfg = mock_full_vm();
        cfg.image.default_username = None;
        let out = user_data(&cfg)?;

        assert!(out.contains("- default"), "got {out}");
        assert!(out.contains(cfg.ssh_key.key_data.as_str()), "got {out}");
        Ok(())
    }

    #[test]
    fn user_data_rejects_an_empty_ssh_key() {
        let mut cfg = mock_full_vm();
        cfg.ssh_key.key_data = "".to_string().into();
        // Silently shipping a keyless VM leaves the customer locked out with no
        // error to point at.
        assert!(user_data(&cfg).is_err());
    }

    #[test]
    fn rotating_the_key_changes_the_document() -> Result<()> {
        let mut cfg = mock_full_vm();
        let before = user_data(&cfg)?;
        cfg.ssh_key.key_data = "ssh-ed25519 AAAArotated user@host".to_string().into();
        let after = user_data(&cfg)?;
        assert_ne!(before, after);
        assert!(after.contains("AAAArotated"), "got {after}");
        Ok(())
    }

    #[test]
    fn user_data_is_valid_yaml() -> Result<()> {
        let cfg = mock_full_vm();
        let out = user_data(&cfg)?;
        // cloud-init silently ignores a document it cannot parse, which would
        // leave the VM unreachable with no error anywhere.
        let parsed: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(out.trim_start_matches("#cloud-config\n"))?;
        assert!(parsed.get("users").is_some());
        Ok(())
    }
}
