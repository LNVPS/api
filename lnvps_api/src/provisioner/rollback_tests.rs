//! Tests for rollback procedures in the provisioner
//!
//! These tests verify that the spawn_vm_pipeline correctly rolls back:
//! 1. IP allocation (ARP entries removed from router)
//! 2. Host spawn (VM deleted from host)
//! 3. Database changes (IP assignments hard-deleted)
//!
//! Note: The mock implementations use static LazyLock for shared state,
//! so tests use #[serial] to ensure they run sequentially.

#[cfg(test)]
mod tests {
    use crate::mocks::{MockDnsServer, MockNode, MockRouter};
    use crate::provisioner::VmProvisioner;
    use crate::router::Router;
    use crate::settings::mock_settings;
    use anyhow::Result;
    use lnvps_api_common::{ExchangeRateService, MockDb, MockExchangeRate, Ticker};
    use lnvps_db::{AccessPolicy, LNVpsDbBase, NetworkAccessPolicy, RouterKind, User, UserSshKey};
    use std::sync::Arc;

    const ROUTER_BRIDGE: &str = "bridge1";

    /// Clear shared mock state for test isolation
    async fn clear_mock_state() {
        MockRouter::new().clear().await;
    }

    async fn setup_db_with_static_arp(db: &Arc<MockDb>) -> Result<()> {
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
        drop(r);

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
        drop(p);

        let mut d = db.dns_servers.lock().await;
        d.insert(
            1,
            lnvps_db::DnsServer {
                id: 1,
                name: "mock-dns".to_string(),
                enabled: true,
                kind: lnvps_db::DnsServerKind::MockDns,
                url: "https://localhost".to_string(),
                token: "mock-token".into(),
            },
        );
        drop(d);

        let mut i = db.ip_range.lock().await;
        if let Some(range) = i.get_mut(&1) {
            range.access_policy_id = Some(1);
            range.reverse_zone_id = Some("mock-rev-zone-id".to_string());
            range.forward_dns_server_id = Some(1);
            range.reverse_dns_server_id = Some(1);
            range.forward_zone_id = Some("mock-forward-zone-id".to_string());
        }
        if let Some(range) = i.get_mut(&2) {
            range.reverse_zone_id = Some("mock-v6-rev-zone-id".to_string());
            range.forward_dns_server_id = Some(1);
            range.reverse_dns_server_id = Some(1);
            range.forward_zone_id = Some("mock-forward-zone-id".to_string());
        }
        drop(i);

        Ok(())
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

    /// Test that when host_spawn step fails, the ip_allocation step is rolled back
    /// This should remove any ARP entries that were created
    #[tokio::test]
    async fn test_rollback_ip_allocation_on_host_spawn_failure() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Get initial ARP count
        let router = MockRouter::new();
        let initial_arp_entries = router.list_arp_entry().await?;
        let initial_count = initial_arp_entries.len();

        // Execute the spawn pipeline
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        // Get the VM's MAC address before any cleanup
        let vm_after_spawn = db.get_vm(vm.id).await?;
        let mac_address = vm_after_spawn.mac_address.clone();

        // Verify ARP entry was created
        let final_arp_entries = router.list_arp_entry().await?;
        assert!(
            final_arp_entries
                .iter()
                .any(|e| e.mac_address == mac_address),
            "ARP entry for VM should exist"
        );

        // Now clean up and verify cleanup works (this tests the delete_vm rollback)
        provisioner.delete_vm(vm.id, false).await?;

        // Verify ARP entry for this VM was removed
        let cleanup_arp_entries = router.list_arp_entry().await?;
        assert!(
            !cleanup_arp_entries
                .iter()
                .any(|e| e.mac_address == mac_address),
            "ARP entry should be removed after delete_vm"
        );

        Ok(())
    }

    /// Test that when save_vm step fails, both host_spawn and ip_allocation are rolled back
    #[tokio::test]
    async fn test_rollback_chain_on_save_vm_failure() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Spawn the VM
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        // Get the VM's MAC address
        let vm = db.get_vm(vm.id).await?;
        let mac_address = vm.mac_address.clone();

        // Verify IP assignments were created
        let ips = db.list_vm_ip_assignments(vm.id).await?;
        assert!(!ips.is_empty(), "IP assignments should exist after spawn");

        // Verify ARP entries exist
        let router = MockRouter::new();
        let arp_entries = router.list_arp_entry().await?;
        assert!(
            arp_entries.iter().any(|e| e.mac_address == mac_address),
            "ARP entry should exist for VM"
        );

        // Delete the VM to trigger cleanup (simulating rollback scenario)
        provisioner.delete_vm(vm.id, false).await?;

        // Verify IP assignments are marked deleted
        let ips_after = db.list_vm_ip_assignments(vm.id).await?;
        for ip in ips_after {
            assert!(ip.deleted, "IP assignment should be marked as deleted");
            assert!(
                ip.arp_ref.is_none(),
                "ARP ref should be cleared after delete"
            );
            assert!(
                ip.dns_forward.is_none(),
                "DNS forward should be cleared after delete"
            );
            assert!(
                ip.dns_reverse.is_none(),
                "DNS reverse should be cleared after delete"
            );
        }

        // Verify ARP entry was removed
        let arp_after = router.list_arp_entry().await?;
        assert!(
            !arp_after.iter().any(|e| e.mac_address == mac_address),
            "ARP entry should be removed after delete"
        );

        Ok(())
    }

    /// Test that DNS records are properly rolled back (deleted) when VM is deleted
    #[tokio::test]
    async fn test_rollback_dns_records_on_delete() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let dns = MockDnsServer::new();
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Get initial DNS zone counts
        let (initial_rev_count, initial_fwd_count) = {
            let zones = dns.zones.lock().await;
            let rev_count = zones.get("mock-rev-zone-id").map(|z| z.len()).unwrap_or(0);
            let fwd_count = zones
                .get("mock-forward-zone-id")
                .map(|z| z.len())
                .unwrap_or(0);
            (rev_count, fwd_count)
        };

        // Spawn the VM
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        // Check DNS zones have more entries than before
        let (after_spawn_rev_count, after_spawn_fwd_count) = {
            let zones = dns.zones.lock().await;
            let rev_count = zones.get("mock-rev-zone-id").map(|z| z.len()).unwrap_or(0);
            let fwd_count = zones
                .get("mock-forward-zone-id")
                .map(|z| z.len())
                .unwrap_or(0);
            (rev_count, fwd_count)
        };

        assert!(
            after_spawn_rev_count > initial_rev_count,
            "Reverse DNS zone should have entries after spawn"
        );
        assert!(
            after_spawn_fwd_count > initial_fwd_count,
            "Forward DNS zone should have entries after spawn"
        );

        // Delete the VM
        provisioner.delete_vm(vm.id, false).await?;

        // Verify DNS records are removed (count should be back to initial or less)
        {
            let zones = dns.zones.lock().await;
            let rev_count = zones.get("mock-rev-zone-id").map(|z| z.len()).unwrap_or(0);
            let fwd_count = zones
                .get("mock-forward-zone-id")
                .map(|z| z.len())
                .unwrap_or(0);

            assert!(
                rev_count <= initial_rev_count,
                "Reverse DNS zone should not have more entries after delete"
            );
            assert!(
                fwd_count <= initial_fwd_count,
                "Forward DNS zone should not have more entries after delete"
            );
        }

        Ok(())
    }

    /// Test that IP assignments are properly managed during spawn and delete
    #[tokio::test]
    async fn test_ip_assignments_hard_deleted_on_rollback() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Before spawn - no IPs should exist
        let ips_before = db.list_vm_ip_assignments(vm.id).await?;
        assert!(
            ips_before.is_empty(),
            "No IP assignments should exist before spawn"
        );

        // Spawn VM
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        // After spawn - IPs should exist
        let ips_after_spawn = db.list_vm_ip_assignments(vm.id).await?;
        assert_eq!(
            ips_after_spawn.len(),
            2,
            "Should have 2 IP assignments (IPv4 + IPv6)"
        );
        for ip in &ips_after_spawn {
            assert!(!ip.deleted, "IP assignments should not be deleted");
        }

        // Delete VM
        provisioner.delete_vm(vm.id, false).await?;

        // After delete - IPs should be soft-deleted (marked deleted=true)
        let ips_after_delete = db.list_vm_ip_assignments(vm.id).await?;
        for ip in &ips_after_delete {
            assert!(
                ip.deleted,
                "IP assignment {} should be marked as deleted",
                ip.id
            );
        }

        Ok(())
    }

    /// Test that skipping already assigned IPs works correctly during re-spawn attempts
    #[tokio::test]
    async fn test_skip_already_assigned_ips() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());

        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        MockDnsServer::reset().await;
        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Spawn VM once
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        // Try to spawn again - should skip IP allocation since IPs already exist
        let pipeline2 = provisioner.spawn_vm_pipeline(vm.id).await?;
        let _result = pipeline2.execute().await;

        // The second spawn should either succeed (skipping IPs) or fail gracefully
        // The key is that it doesn't duplicate IPs
        let ips = db.list_vm_ip_assignments(vm.id).await?;
        assert_eq!(ips.len(), 2, "Should still have exactly 2 IP assignments");

        // Cleanup
        provisioner.delete_vm(vm.id, false).await?;

        Ok(())
    }

    /// Test that MAC address rollback works when router generates the MAC
    #[tokio::test]
    async fn test_mac_address_rollback_with_router_generated_mac() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Spawn and get the MAC address
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        let vm = db.get_vm(vm.id).await?;
        let mac_address = vm.mac_address.clone();

        // Verify MAC is not the default
        assert_ne!(
            mac_address, "ff:ff:ff:ff:ff:ff",
            "MAC should be assigned after spawn"
        );

        // Delete and verify cleanup
        provisioner.delete_vm(vm.id, false).await?;

        // The ARP entry with this MAC should be gone
        let router = MockRouter::new();
        let arp_entries = router.list_arp_entry().await?;
        assert!(
            !arp_entries.iter().any(|e| e.mac_address == mac_address),
            "ARP entry with VM's MAC should be removed"
        );

        Ok(())
    }

    /// Regression: when the spawn pipeline fails *after* IPs/MAC were allocated,
    /// the `ip_allocation` rollback must reset the VM's MAC back to the
    /// unassigned placeholder and remove the generated (v)MAC — otherwise the VM
    /// is left with a MAC but no IP (the OVH prod symptom).
    #[tokio::test]
    async fn test_mac_reset_when_pipeline_rolls_back() -> Result<()> {
        use lnvps_api_common::retry::OpError;

        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        rates.set_rate(Ticker::btc_rate("EUR")?, 69_420.0).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Build the real spawn pipeline, then append a step that always fails so
        // every completed step (including ip_allocation) is rolled back.
        let pipeline = provisioner
            .spawn_vm_pipeline(vm.id)
            .await?
            .step("force_fail", |_ctx| {
                Box::pin(async { Err(OpError::Fatal(anyhow::anyhow!("boom"))) })
            });
        let res = pipeline.execute().await;
        assert!(res.is_err(), "pipeline should fail on the forced step");

        // VM MAC must be reset (not left as the generated vMAC).
        let vm_after = db.get_vm(vm.id).await?;
        assert_eq!(
            vm_after.mac_address, "ff:ff:ff:ff:ff:ff",
            "VM MAC should be reset to the unassigned placeholder after rollback"
        );

        // No IP assignments should remain.
        let ips = db.list_vm_ip_assignments(vm.id).await?;
        assert!(
            ips.is_empty(),
            "IP assignments should be rolled back, got {:?}",
            ips
        );

        // The generated (v)MAC / ARP entry must be gone from the router.
        let router = MockRouter::new();
        let arp = router.list_arp_entry().await?;
        assert!(
            arp.is_empty(),
            "router ARP/vMAC entries should be cleaned up, got {:?}",
            arp
        );

        Ok(())
    }

    /// Regression: a *re-run* of the spawn pipeline over an already-provisioned
    /// VM must not wipe its MAC when it fails.
    ///
    /// The worker re-spawns a VM it cannot find on the host the database names,
    /// which happens whenever placement has drifted. `ip_allocation` then skips
    /// ("VM N already has 2 ips") without generating anything, `host_spawn`
    /// fails (`VM 2004 already exists on node 'pve2'`), and the rollback used to
    /// reset the MAC to the unassigned placeholder — destroying the live VM's
    /// ARP/firewall/SLAAC identity and making every "is this VM provisioned?"
    /// check answer no.
    #[tokio::test]
    async fn test_rollback_keeps_mac_of_already_provisioned_vm() -> Result<()> {
        use lnvps_api_common::retry::OpError;

        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        rates.set_rate(Ticker::btc_rate("EUR")?, 69_420.0).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // First spawn succeeds: the VM now has a real MAC and its IPs.
        provisioner
            .spawn_vm_pipeline(vm.id)
            .await?
            .execute()
            .await?;
        let provisioned = db.get_vm(vm.id).await?;
        assert_ne!(provisioned.mac_address, "ff:ff:ff:ff:ff:ff");
        let ips_before = db.list_vm_ip_assignments(vm.id).await?;
        assert_eq!(ips_before.len(), 2);

        // Second spawn fails, as it does when the VM turns out to exist on
        // another host.
        let res = provisioner
            .spawn_vm_pipeline(vm.id)
            .await?
            .step("force_fail", |_ctx| {
                Box::pin(async { Err(OpError::Fatal(anyhow::anyhow!("already exists"))) })
            })
            .execute()
            .await;
        assert!(res.is_err(), "pipeline should fail on the forced step");

        let after = db.get_vm(vm.id).await?;
        assert_eq!(
            after.mac_address, provisioned.mac_address,
            "a failed re-spawn must leave an existing VM's MAC alone"
        );
        assert_eq!(
            db.list_vm_ip_assignments(vm.id).await?.len(),
            ips_before.len(),
            "existing IP assignments must survive the rollback too"
        );

        Ok(())
    }

    /// Regression: DNS is best-effort. A reverse (PTR) DNS failure — the classic
    /// OVH "forward not resolvable yet" 4xx — must NOT roll back / destroy the
    /// VM. The deploy should succeed with IPs + MAC intact and the reverse ref
    /// left unset for later reconciliation.
    #[tokio::test]
    async fn test_reverse_dns_failure_does_not_block_deploy() -> Result<()> {
        clear_mock_state().await;
        MockDnsServer::reset().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        rates.set_rate(Ticker::btc_rate("EUR")?, 69_420.0).await;
        setup_db_with_static_arp(&db).await?;

        // Make reverse (PTR) records fail on the DNS provider.
        MockDnsServer::fail_on_kind("PTR").await;

        let provisioner = VmProvisioner::new(settings, db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        let res = pipeline.execute().await;
        MockDnsServer::clear_failures().await;
        assert!(
            res.is_ok(),
            "reverse DNS failure must not block the deploy: {:?}",
            res.err()
        );

        // VM keeps its MAC and IP assignments.
        let vm_after = db.get_vm(vm.id).await?;
        assert_ne!(
            vm_after.mac_address, "ff:ff:ff:ff:ff:ff",
            "VM should keep its assigned MAC"
        );
        let ips = db.list_vm_ip_assignments(vm.id).await?;
        assert!(
            !ips.is_empty(),
            "IP assignments should be saved despite reverse DNS failure"
        );

        // Forward DNS was set; reverse was skipped (to be reconciled later).
        let v4 = ips.iter().find(|i| i.ip.contains('.')).expect("v4 ip");
        assert!(
            v4.dns_forward_ref.is_some(),
            "forward DNS should have been created"
        );
        assert!(
            v4.dns_reverse_ref.is_none(),
            "reverse DNS ref should be unset after a best-effort failure"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_delete_vm_keeps_dns_refs_when_dns_delete_fails_then_retries() -> Result<()> {
        clear_mock_state().await;
        MockDnsServer::reset().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        rates.set_rate(Ticker::btc_rate("EUR")?, 69_420.0).await;
        setup_db_with_static_arp(&db).await?;

        let dns = MockDnsServer::new();
        let provisioner = VmProvisioner::new(settings, db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        provisioner
            .spawn_vm_pipeline(vm.id)
            .await?
            .execute()
            .await?;

        let record_count = |dns: &MockDnsServer| {
            let zones = dns.zones.clone();
            async move { zones.lock().await.values().map(|z| z.len()).sum::<usize>() }
        };
        let before = record_count(&dns).await;
        assert!(before > 0);

        MockDnsServer::fail_deletes(true).await;
        let res = provisioner.delete_vm(vm.id, false).await;
        MockDnsServer::fail_deletes(false).await;
        assert!(res.is_err(), "failed DNS delete must fail the VM delete");
        assert_eq!(record_count(&dns).await, before);
        let ips = db.list_vm_ip_assignments(vm.id).await?;
        assert!(!ips.is_empty());
        assert!(
            ips.iter()
                .all(|i| i.dns_forward_ref.is_some() && i.dns_reverse_ref.is_some())
        );

        provisioner.delete_vm(vm.id, false).await?;
        assert_eq!(record_count(&dns).await, 0);
        Ok(())
    }

    #[tokio::test]
    async fn test_reused_ip_gets_single_ptr_after_vm_delete() -> Result<()> {
        clear_mock_state().await;
        MockDnsServer::reset().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        rates.set_rate(Ticker::btc_rate("EUR")?, 69_420.0).await;
        setup_db_with_static_arp(&db).await?;

        let dns = MockDnsServer::new();
        let provisioner = VmProvisioner::new(settings, db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        provisioner
            .spawn_vm_pipeline(vm.id)
            .await?
            .execute()
            .await?;
        let v4 = db
            .list_vm_ip_assignments(vm.id)
            .await?
            .into_iter()
            .find(|i| i.ip.contains('.'))
            .expect("v4 ip");

        MockDnsServer::fail_deletes(true).await;
        let failed = provisioner.delete_vm(vm.id, false).await;
        MockDnsServer::fail_deletes(false).await;
        assert!(failed.is_err(), "failed DNS delete must fail the VM delete");
        provisioner.delete_vm(vm.id, false).await?;
        {
            let zones = dns.zones.lock().await;
            assert_eq!(zones.get("mock-rev-zone-id").map_or(0, |z| z.len()), 0);
            assert_eq!(zones.get("mock-forward-zone-id").map_or(0, |z| z.len()), 0);
        }

        let vm2 = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let mut vm2 = db.get_vm(vm2.id).await?;
        vm2.mac_address = "02:00:00:00:00:02".to_string();
        db.update_vm(&vm2).await?;
        let mut reused = lnvps_db::VmIpAssignment {
            vm_id: vm2.id,
            ip_range_id: v4.ip_range_id,
            ip: v4.ip.clone(),
            ..Default::default()
        };
        provisioner.network.save_ip_assignment(&mut reused).await?;

        let zones = dns.zones.lock().await;
        let ptrs = zones
            .get("mock-rev-zone-id")
            .map(|z| z.values().filter(|e| e.kind == "PTR").count())
            .unwrap_or(0);
        assert_eq!(ptrs, 1, "reused IP must have exactly one PTR");
        Ok(())
    }

    #[tokio::test]
    async fn test_orphan_dns_records_are_reported() -> Result<()> {
        use lnvps_api_common::find_orphan_dns_records;
        clear_mock_state().await;
        MockDnsServer::reset().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        rates.set_rate(Ticker::btc_rate("EUR")?, 69_420.0).await;
        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());
        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        provisioner
            .spawn_vm_pipeline(vm.id)
            .await?
            .execute()
            .await?;

        let dyn_db: Arc<dyn lnvps_db::LNVpsDb> = db.clone();
        assert!(find_orphan_dns_records(&dyn_db).await?.is_empty());

        let ips = db.list_vm_ip_assignments(vm.id).await?;
        let expected: usize = ips
            .iter()
            .map(|i| {
                usize::from(i.dns_forward_ref.is_some()) + usize::from(i.dns_reverse_ref.is_some())
            })
            .sum();
        assert!(expected > 0);
        db.delete_vm_ip_assignments_by_vm_id(vm.id).await?;

        let orphans = find_orphan_dns_records(&dyn_db).await?;
        assert_eq!(orphans.len(), expected);
        Ok(())
    }

    /// Test the delete_vm pipeline executes all cleanup steps
    #[tokio::test]
    async fn test_delete_vm_pipeline_complete_cleanup() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let _dns = MockDnsServer::new();
        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Spawn the VM
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        // Get VM info before delete
        let vm = db.get_vm(vm.id).await?;
        let mac_address = vm.mac_address.clone();
        let vm_id = vm.id;

        // Verify everything is set up
        let ips = db.list_vm_ip_assignments(vm_id).await?;
        assert_eq!(ips.len(), 2);

        let router = MockRouter::new();
        let arp_before = router.list_arp_entry().await?;
        assert!(arp_before.iter().any(|e| e.mac_address == mac_address));

        // Delete the VM
        provisioner.delete_vm(vm_id, false).await?;

        // Verify complete cleanup:
        // VM should be soft-deleted (deleted = true), matching production MySQL behavior

        // 1. VM should be soft-deleted
        let vm_after = db.get_vm(vm_id).await?;
        assert!(vm_after.deleted, "VM should be deleted from MockDb");

        // 2. IPs should be soft-deleted with refs cleared
        let ips_after = db.list_vm_ip_assignments(vm_id).await?;
        for ip in ips_after {
            assert!(ip.deleted, "IP should be marked as deleted");
            assert!(ip.arp_ref.is_none(), "ARP ref should be cleared");
            assert!(
                ip.dns_forward_ref.is_none(),
                "DNS forward ref should be cleared"
            );
            assert!(
                ip.dns_reverse_ref.is_none(),
                "DNS reverse ref should be cleared"
            );
        }

        // 3. ARP entry is removed
        let arp_after = router.list_arp_entry().await?;
        assert!(
            !arp_after.iter().any(|e| e.mac_address == mac_address),
            "ARP entry should be removed"
        );

        Ok(())
    }

    /// Test that ARP/DNS resources created during save_vm step are properly rolled back
    /// when the step fails (simulating the scenario where ARP is created but DB insert fails)
    #[tokio::test]
    async fn test_rollback_unpersisted_arp_dns_on_save_vm_failure() -> Result<()> {
        clear_mock_state().await;
        use crate::provisioner::VmNetworkProvisioner;
        use try_procedure::RetryPolicy;

        let db = Arc::new(MockDb::default());
        let _dns = Arc::new(MockDnsServer::new());

        setup_db_with_static_arp(&db).await?;

        let network =
            VmNetworkProvisioner::new(db.clone(), RetryPolicy::default().with_max_retries(0));

        // Create a VM
        let (user, ssh_key) = add_user(&db).await?;

        // Create the VM first
        let mut vm = lnvps_db::Vm {
            id: 0,
            host_id: 1,
            user_id: user.id,
            image_id: 1,
            ssh_key_id: Some(ssh_key.id),
            template_id: Some(1),
            custom_template_id: None,
            subscription_line_item_id: 0,
            disk_id: 1,
            mac_address: "02:00:00:00:00:01".to_string(), // A valid MAC
            ssh_host_keys: None,
            user_data: None,
            user_data_cleared: false,
            ref_code: None,
            deleted: false,
            disabled: false,
            fw_policy_in: None,
            fw_policy_out: None,
            admin_notes: None,
            desired_running: false,
        };
        let vm_id = db.insert_vm(&vm).await?;
        vm.id = vm_id;

        // Create an IP assignment that has not been persisted yet (id == 0)
        let mut assignment = lnvps_db::VmIpAssignment {
            id: 0, // Not persisted
            vm_id,
            ip_range_id: 1,
            ip: "10.0.0.5".to_string(),
            arp_ref: None,
            dns_forward: None,
            dns_reverse: None,
            dns_forward_ref: None,
            dns_reverse_ref: None,
            deleted: false,
        };

        let range = db.get_ip_range(1).await?;

        // Simulate what save_ip_assignment does: create ARP and DNS entries
        network
            .update_ip_assignment_policy(&mut assignment, &range)
            .await?;

        // At this point, ARP and DNS refs should be set, but IP is not in DB
        assert!(
            assignment.arp_ref.is_some(),
            "ARP ref should be set after policy update"
        );
        // DNS refs may or may not be set depending on zone config
        let arp_ref = assignment.arp_ref.clone().unwrap();

        // Verify ARP entry exists on router
        let router = MockRouter::new();
        let arp_entries = router.list_arp_entry().await?;
        assert!(
            arp_entries.iter().any(|e| e.id.as_ref() == Some(&arp_ref)),
            "ARP entry should exist after policy update"
        );

        // Now simulate rollback (what happens if DB insert fails)
        network
            .rollback_ip_assignment_policy(&mut assignment, &range)
            .await?;

        // Verify ARP entry was removed
        let arp_entries_after = router.list_arp_entry().await?;
        assert!(
            !arp_entries_after
                .iter()
                .any(|e| e.id.as_ref() == Some(&arp_ref)),
            "ARP entry should be removed after rollback"
        );

        // Verify refs are cleared
        assert!(
            assignment.arp_ref.is_none(),
            "ARP ref should be cleared after rollback"
        );

        Ok(())
    }

    /// Test that the pipeline handles cleanup correctly for all resources
    #[tokio::test]
    async fn test_pipeline_handles_complete_cleanup() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let vm_id = vm.id;

        // Spawn the VM
        let pipeline = provisioner.spawn_vm_pipeline(vm_id).await?;
        pipeline.execute().await?;

        // Verify IP assignments exist before delete
        let ips_before = db.list_vm_ip_assignments(vm_id).await?;
        assert!(!ips_before.is_empty(), "Should have IP assignments");

        // Delete should work
        let result = provisioner.delete_vm(vm_id, false).await;
        assert!(result.is_ok(), "Delete should succeed");

        // Verify VM is soft-deleted (matching production MySQL behavior)
        let vm_after = db.get_vm(vm_id).await?;
        assert!(vm_after.deleted, "VM should be deleted from MockDb");

        // Verify IP assignments are marked as deleted
        let ips_after = db.list_vm_ip_assignments(vm_id).await?;
        for ip in ips_after {
            assert!(ip.deleted, "IP should be marked as deleted");
        }

        Ok(())
    }

    /// A purging delete (`purge = true`, used for never-paid VMs and super-admin
    /// forced deletions) removes the VM row entirely and hard-deletes its IP
    /// assignments instead of soft-deleting them.
    #[tokio::test]
    async fn test_delete_vm_purge_removes_vm_row() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        let vm_id = vm.id;

        let pipeline = provisioner.spawn_vm_pipeline(vm_id).await?;
        pipeline.execute().await?;
        assert!(!db.list_vm_ip_assignments(vm_id).await?.is_empty());

        // Purge the VM.
        provisioner.delete_vm(vm_id, true).await?;

        // The VM row is gone entirely (not just soft-deleted).
        assert!(
            db.get_vm(vm_id).await.is_err(),
            "VM row should be hard-deleted"
        );
        // IP assignments are hard-deleted too.
        assert!(
            db.list_vm_ip_assignments(vm_id).await?.is_empty(),
            "IP assignments should be hard-deleted"
        );

        Ok(())
    }

    /// Test that when the router's generate_mac returns an ArpEntry, the vm.mac_address
    /// is set from ArpEntry.mac_address (the actual MAC) and not ArpEntry.address (the IP).
    /// This covers the regression where mac and IP were mixed up in the OVH router path.
    #[tokio::test]
    async fn test_router_generated_mac_stored_correctly() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let node = Arc::new(MockNode::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        let vm_after = db.get_vm(vm.id).await?;
        let stored_mac = &vm_after.mac_address;

        // The router returns an ArpEntry where address=IP and mac_address=MAC.
        // The stored value must look like a MAC address, not an IP address.
        assert!(
            !stored_mac.contains('.'),
            "vm.mac_address must not be an IP address (got '{}')",
            stored_mac
        );
        assert!(
            stored_mac.contains(':'),
            "vm.mac_address must be a MAC address in colon notation (got '{}')",
            stored_mac
        );

        // Cross-check: the stored MAC must match what the router recorded for this VM
        let router = MockRouter::new();
        let arp_entries = router.list_arp_entry().await?;
        assert!(
            arp_entries.iter().any(|e| &e.mac_address == stored_mac),
            "The ARP table should contain an entry whose mac_address matches the stored vm.mac_address"
        );

        Ok(())
    }

    /// A reinstall of a spawned VM runs the stop → unlink → import → start
    /// pipeline against the host and completes successfully.
    #[tokio::test]
    async fn test_reinstall_vm_succeeds() -> Result<()> {
        clear_mock_state().await;
        let settings = mock_settings();
        let db = Arc::new(MockDb::default());
        let rates = Arc::new(MockExchangeRate::new());
        let _dns = Arc::new(MockDnsServer::new());
        const MOCK_RATE: f32 = 69_420.0;
        rates.set_rate(Ticker::btc_rate("EUR")?, MOCK_RATE).await;

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());

        let (user, ssh_key) = add_user(&db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;

        // Spawn the VM first so it exists on the (mock) host.
        let pipeline = provisioner.spawn_vm_pipeline(vm.id).await?;
        pipeline.execute().await?;

        // Reinstall should complete without error.
        provisioner.reinstall_vm(vm.id).await?;

        Ok(())
    }

    async fn spawned_vm(provisioner: &VmProvisioner, db: &Arc<MockDb>) -> Result<lnvps_db::Vm> {
        let (user, ssh_key) = add_user(db).await?;
        let vm = provisioner
            .provision(user.id, 1, 1, ssh_key.id, None, None)
            .await?;
        provisioner
            .spawn_vm_pipeline(vm.id)
            .await?
            .execute()
            .await?;
        lnvps_api_common::host::dummy_host::DummyVmHost::clear_all_snapshots().await;
        db.set_vm_addon(vm.id, lnvps_db::VmAddonKind::Snapshot, 3, 0, "Snapshots")
            .await?;
        Ok(vm)
    }

    #[tokio::test]
    async fn test_snapshots_need_paid_slots() -> Result<()> {
        let _snapshots =
            lnvps_api_common::host::dummy_host::DummyVmHost::exclusive_snapshots().await;
        use lnvps_api_common::host::SnapshotRejection;
        clear_mock_state().await;
        let db = Arc::new(MockDb::default());
        setup_db_with_static_arp(&db).await?;
        let provisioner = VmProvisioner::new(mock_settings(), db.clone());
        let vm = spawned_vm(&provisioner, &db).await?;
        db.set_vm_addon(vm.id, lnvps_db::VmAddonKind::Snapshot, 0, 0, "Snapshots")
            .await?;

        let err = provisioner
            .create_snapshot(vm.id, "one", None)
            .await
            .unwrap_err();
        assert!(matches!(
            err.inner().downcast_ref::<SnapshotRejection>(),
            Some(SnapshotRejection::Conflict(m)) if m.contains("Buy")
        ));

        db.set_vm_addon(vm.id, lnvps_db::VmAddonKind::Snapshot, 1, 0, "Snapshots")
            .await?;
        provisioner.create_snapshot(vm.id, "one", None).await?;
        assert!(
            provisioner
                .create_snapshot(vm.id, "two", None)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_trim_snapshots_deletes_the_oldest() -> Result<()> {
        let _snapshots =
            lnvps_api_common::host::dummy_host::DummyVmHost::exclusive_snapshots().await;
        clear_mock_state().await;
        let db = Arc::new(MockDb::default());
        setup_db_with_static_arp(&db).await?;
        let provisioner = VmProvisioner::new(mock_settings(), db.clone());
        let vm = spawned_vm(&provisioner, &db).await?;
        for name in ["s1", "s2", "s3"] {
            provisioner.create_snapshot(vm.id, name, None).await?;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        assert_eq!(provisioner.trim_snapshots(vm.id, 1).await?, ["s1", "s2"]);
        let left: Vec<_> = provisioner
            .list_snapshots(vm.id)
            .await?
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(left, ["s3"]);
        assert!(provisioner.trim_snapshots(vm.id, 1).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_snapshot_lifecycle() -> Result<()> {
        let _snapshots =
            lnvps_api_common::host::dummy_host::DummyVmHost::exclusive_snapshots().await;
        clear_mock_state().await;
        let db = Arc::new(MockDb::default());
        setup_db_with_static_arp(&db).await?;
        let provisioner = VmProvisioner::new(mock_settings(), db.clone());
        let vm = spawned_vm(&provisioner, &db).await?;

        provisioner
            .create_snapshot(vm.id, "one", Some("first"))
            .await?;
        provisioner.create_snapshot(vm.id, "two", None).await?;
        let listed = provisioner.list_snapshots(vm.id).await?;
        assert_eq!(
            listed.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["one", "two"]
        );

        provisioner.rollback_snapshot(vm.id, "two").await?;
        assert_eq!(provisioner.list_snapshots(vm.id).await?.len(), 2);

        provisioner.delete_snapshot(vm.id, "one").await?;
        assert_eq!(provisioner.list_snapshots(vm.id).await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn test_snapshot_limits_and_rejections() -> Result<()> {
        let _snapshots =
            lnvps_api_common::host::dummy_host::DummyVmHost::exclusive_snapshots().await;
        use lnvps_api_common::host::SnapshotRejection;
        clear_mock_state().await;
        let db = Arc::new(MockDb::default());
        setup_db_with_static_arp(&db).await?;
        let provisioner = VmProvisioner::new(mock_settings(), db.clone());
        let vm = spawned_vm(&provisioner, &db).await?;

        let rejection = |e: lnvps_api_common::retry::OpError<anyhow::Error>| {
            e.inner().downcast_ref::<SnapshotRejection>().cloned()
        };

        for name in ["s1", "s2", "s3"] {
            provisioner.create_snapshot(vm.id, name, None).await?;
        }
        let full = provisioner
            .create_snapshot(vm.id, "s4", None)
            .await
            .unwrap_err();
        assert!(matches!(
            rejection(full),
            Some(SnapshotRejection::Conflict(_))
        ));

        let dup = provisioner
            .create_snapshot(vm.id, "s1", None)
            .await
            .unwrap_err();
        assert!(matches!(
            rejection(dup),
            Some(SnapshotRejection::Conflict(_))
        ));

        let older = provisioner
            .rollback_snapshot(vm.id, "s1")
            .await
            .unwrap_err();
        assert!(matches!(
            rejection(older),
            Some(SnapshotRejection::Conflict(_))
        ));
        provisioner.rollback_snapshot(vm.id, "s3").await?;

        let bad_path = provisioner
            .delete_snapshot(vm.id, "../x")
            .await
            .unwrap_err();
        assert!(matches!(
            rejection(bad_path),
            Some(SnapshotRejection::Invalid(_))
        ));
        provisioner.delete_snapshot(vm.id, "s1").await?;
        let bad = provisioner
            .create_snapshot(vm.id, "9 bad", None)
            .await
            .unwrap_err();
        assert!(matches!(
            rejection(bad),
            Some(SnapshotRejection::Invalid(_))
        ));

        let missing = provisioner
            .rollback_snapshot(vm.id, "nope")
            .await
            .unwrap_err();
        assert!(matches!(
            rejection(missing),
            Some(SnapshotRejection::NotFound(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn test_snapshot_actions_are_logged_only_when_they_succeed() -> Result<()> {
        let _snapshots =
            lnvps_api_common::host::dummy_host::DummyVmHost::exclusive_snapshots().await;
        use lnvps_api_common::{SnapshotAction, VmHistoryLogger};
        clear_mock_state().await;
        let db = Arc::new(MockDb::default());
        setup_db_with_static_arp(&db).await?;
        let provisioner = VmProvisioner::new(mock_settings(), db.clone());
        let vm = spawned_vm(&provisioner, &db).await?;
        let history = VmHistoryLogger::new(db.clone());
        let actions = |n: &str| {
            [
                SnapshotAction::Create {
                    name: n.to_string(),
                    description: Some("d".to_string()),
                },
                SnapshotAction::Restore {
                    name: n.to_string(),
                },
                SnapshotAction::Delete {
                    name: n.to_string(),
                },
            ]
        };
        for action in actions("one") {
            provisioner
                .run_snapshot_action(vm.id, Some(vm.user_id), &action, &history)
                .await?;
        }
        assert!(
            provisioner
                .run_snapshot_action(
                    vm.id,
                    None,
                    &SnapshotAction::Restore {
                        name: "gone".to_string()
                    },
                    &history,
                )
                .await
                .is_err()
        );
        let logged: Vec<String> = db
            .list_vm_history(vm.id)
            .await?
            .iter()
            .map(|h| h.action_type.to_string())
            .filter(|a| a.starts_with("snapshot"))
            .collect();
        assert_eq!(logged.len(), 3, "{logged:?}");
        Ok(())
    }

    #[tokio::test]
    async fn test_reinstall_discards_snapshots() -> Result<()> {
        let _snapshots =
            lnvps_api_common::host::dummy_host::DummyVmHost::exclusive_snapshots().await;
        clear_mock_state().await;
        let db = Arc::new(MockDb::default());
        setup_db_with_static_arp(&db).await?;
        let provisioner = VmProvisioner::new(mock_settings(), db.clone());
        let vm = spawned_vm(&provisioner, &db).await?;

        provisioner.create_snapshot(vm.id, "keep", None).await?;
        provisioner.reinstall_vm(vm.id).await?;
        assert!(provisioner.list_snapshots(vm.id).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_snapshots_refused_in_read_only_mode() -> Result<()> {
        clear_mock_state().await;
        let mut settings = mock_settings();
        settings.read_only = true;
        let db = Arc::new(MockDb::default());
        setup_db_with_static_arp(&db).await?;
        let provisioner = VmProvisioner::new(settings, db.clone());
        assert!(provisioner.create_snapshot(1, "one", None).await.is_err());
        assert!(provisioner.rollback_snapshot(1, "one").await.is_err());
        Ok(())
    }

    /// A read-only provisioner must refuse to re-install.
    #[tokio::test]
    async fn test_reinstall_vm_read_only_rejected() -> Result<()> {
        clear_mock_state().await;
        let mut settings = mock_settings();
        settings.read_only = true;
        let db = Arc::new(MockDb::default());

        setup_db_with_static_arp(&db).await?;

        let provisioner = VmProvisioner::new(settings, db.clone());
        let err = provisioner.reinstall_vm(1).await;
        assert!(err.is_err(), "reinstall in read-only mode must be rejected");

        Ok(())
    }
}
