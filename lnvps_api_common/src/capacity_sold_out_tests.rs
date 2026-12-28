use super::*;
use crate::GB;
use crate::mock::MockDb;
use lnvps_db::{DiskInterface, DiskType};

async fn sold_out(hc: &HostCapacityService, offer: &impl SoldOutOffer) -> Result<bool> {
    let caps = hc.host_capacities().await?;
    hc.almost_sold_out(&caps, 1, offer).await
}

async fn paid_vm(db: &MockDb, id: u64, cpu: u16, memory: u64, disk_size: u64) {
    use lnvps_db::{Subscription, SubscriptionLineItem};
    db.templates.lock().await.insert(
        100 + id,
        VmTemplate {
            id: 100 + id,
            name: format!("vm template {id}"),
            enabled: true,
            cpu,
            memory,
            disk_size,
            disk_type: DiskType::SSD,
            disk_interface: DiskInterface::PCIe,
            cost_plan_id: 1,
            region_id: 1,
            ip4_count: 1,
            ..Default::default()
        },
    );
    db.vms.lock().await.insert(
        id,
        lnvps_db::Vm {
            id,
            host_id: 1,
            user_id: 1,
            image_id: 1,
            template_id: Some(100 + id),
            subscription_line_item_id: id,
            disk_id: 1,
            ..Default::default()
        },
    );
    db.subscription_line_items.lock().await.insert(
        id,
        SubscriptionLineItem {
            id,
            subscription_id: id,
            subscription_type: lnvps_db::LineItemType::Vps,
            name: format!("vm {id}"),
            description: None,
            amount: 100,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: None,
        },
    );
    db.subscriptions.lock().await.insert(
        id,
        Subscription {
            id,
            user_id: 1,
            company_id: 1,
            name: format!("sub {id}"),
            description: None,
            created: Utc::now(),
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
    );
}

fn offer() -> VmTemplate {
    VmTemplate {
        id: 1,
        name: "offer".to_string(),
        enabled: true,
        cpu: 1,
        memory: GB,
        disk_size: GB,
        disk_type: DiskType::SSD,
        disk_interface: DiskInterface::PCIe,
        cost_plan_id: 1,
        region_id: 1,
        ip4_count: 1,
        ..Default::default()
    }
}

async fn host_setup(db: &MockDb, cpu: u16, memory: u64, disk: u64) {
    let mut h = db.hosts.lock().await.get(&1).unwrap().clone();
    h.cpu = cpu;
    h.memory = memory;
    h.load_cpu = 1.0;
    h.load_memory = 1.0;
    h.load_disk = 1.0;
    db.hosts.lock().await.insert(1, h);
    let mut d = db.host_disks.lock().await.get(&1).unwrap().clone();
    d.size = disk;
    db.host_disks.lock().await.insert(1, d);
}

#[tokio::test]
async fn almost_sold_out_cpu_exactly_90_is_false() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 100, 1000 * GB, 1000 * GB).await;
    paid_vm(&db, 1, 90, GB, GB).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(!sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_cpu_above_90_is_true() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 100, 1000 * GB, 1000 * GB).await;
    paid_vm(&db, 1, 91, GB, GB).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_memory_exactly_90_is_false() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 100 * GB, 1000 * GB).await;
    paid_vm(&db, 1, 1, 90 * GB, GB).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(!sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_memory_above_90_is_true() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 100 * GB, 1000 * GB).await;
    paid_vm(&db, 1, 1, 91 * GB, GB).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_disk_exactly_90_is_false() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 100 * GB).await;
    paid_vm(&db, 1, 1, GB, 90 * GB).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(!sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_disk_above_90_is_true() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 100 * GB).await;
    paid_vm(&db, 1, 1, GB, 91 * GB).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(sold_out(&hc, &offer()).await?);
    Ok(())
}

async fn ip_range_with_30(db: &MockDb) {
    let mut ranges = db.ip_range.lock().await;
    ranges.remove(&2);
    ranges.get_mut(&1).unwrap().cidr = "10.0.0.0/27".to_string();
    ranges.get_mut(&1).unwrap().gateway = "10.0.1.1".to_string();
}

async fn assign_ips(db: &MockDb, n: u64) {
    use lnvps_db::VmIpAssignment;
    let mut m = db.ip_assignments.lock().await;
    for i in 0..n {
        m.insert(
            i,
            VmIpAssignment {
                id: i,
                vm_id: 1,
                ip_range_id: 1,
                ip: format!("10.0.0.{}", i + 2),
                ..Default::default()
            },
        );
    }
}

#[tokio::test]
async fn almost_sold_out_ip_exactly_90_is_false() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 1000 * GB).await;
    ip_range_with_30(&db).await;
    assign_ips(&db, 27).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(!sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_ip_above_90_is_true() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 1000 * GB).await;
    ip_range_with_30(&db).await;
    assign_ips(&db, 28).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(sold_out(&hc, &offer()).await?);
    Ok(())
}

async fn second_host(db: &MockDb) {
    let mut h = db.hosts.lock().await.get(&1).unwrap().clone();
    h.id = 2;
    db.hosts.lock().await.insert(2, h);
    let mut d = db.host_disks.lock().await.get(&1).unwrap().clone();
    d.id = 2;
    d.host_id = 2;
    db.host_disks.lock().await.insert(2, d);
}

async fn vm_on(db: &MockDb, id: u64, host_id: u64, cpu: u16, memory: u64, disk: u64) {
    paid_vm(db, id, cpu, memory, disk).await;
    db.vms.lock().await.get_mut(&id).unwrap().host_id = host_id;
    db.vms.lock().await.get_mut(&id).unwrap().disk_id = host_id;
}

#[tokio::test]
async fn almost_sold_out_two_hosts_aggregate() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 50, 1000 * GB, 1000 * GB).await;
    second_host(&db).await;
    vm_on(&db, 1, 1, 45, GB, GB).await;
    vm_on(&db, 2, 2, 45, GB, GB).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(!sold_out(&hc, &offer()).await?);
    vm_on(&db, 3, 2, 1, GB, GB).await;
    assert!(sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_counts_ip_ranges_once() -> Result<()> {
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 1000 * GB).await;
    second_host(&db).await;
    ip_range_with_30(&db).await;
    assign_ips(&db, 27).await;
    let hc = HostCapacityService::new(db.clone());
    assert!(!sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_ignores_ip4_when_region_sells_stockless() -> Result<()> {
    use lnvps_db::{IpProvider, IpProviderKind, IpProviderRegion, IpWhenNoIp, LNVpsDbBase};
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 1000 * GB).await;
    ip_range_with_30(&db).await;
    assign_ips(&db, 30).await;
    db.insert_ip_provider(&IpProvider {
        id: 0,
        name: "mock".to_string(),
        kind: IpProviderKind::Mock,
        enabled: true,
        url: String::new(),
        token: "".into(),
        subsidiary: "IE".to_string(),
        rir: "ripe".to_string(),
        gateway: "203.0.113.254".to_string(),
        access_policy_id: None,
        approval_required: false,
        monthly_spend_cap: 1000,
        currency: "EUR".to_string(),
        enable_ranges_on_delivery: true,
    })
    .await?;
    db.insert_ip_provider_region(&IpProviderRegion {
        provider_id: 1,
        region_id: 1,
        prefix_len: 32,
        quantity: 1,
        enabled: true,
        when_no_ip: IpWhenNoIp::OrderAndWait,
        sell_without_capacity: true,
        ..Default::default()
    })
    .await?;
    let hc = HostCapacityService::new(db.clone());
    assert!(!sold_out(&hc, &offer()).await?);
    Ok(())
}

#[tokio::test]
async fn almost_sold_out_custom_offer_uses_its_disk_options() -> Result<()> {
    use lnvps_db::{VmCustomPricing, VmCustomPricingDisk};
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 100 * GB).await;
    paid_vm(&db, 1, 1, GB, 91 * GB).await;
    let pricing = VmCustomPricing {
        region_id: 1,
        min_ip4: 1,
        ..Default::default()
    };
    let disks = vec![VmCustomPricingDisk {
        id: 1,
        pricing_id: 1,
        kind: DiskType::SSD,
        interface: DiskInterface::PCIe,
        cost: 10,
        min_disk_size: GB,
        max_disk_size: 100 * GB,
    }];
    let offer = CustomOffer {
        pricing: &pricing,
        disks: &disks,
    };
    let hc = HostCapacityService::new(db.clone());
    assert!(sold_out(&hc, &offer).await?);
    Ok(())
}

#[tokio::test]
async fn one_host_load_serves_every_offer_in_the_listing() -> Result<()> {
    use lnvps_db::{VmCustomPricing, VmCustomPricingDisk};
    let db = Arc::new(MockDb::default());
    host_setup(&db, 1000, 1000 * GB, 100 * GB).await;
    paid_vm(&db, 1, 1, GB, 91 * GB).await;
    let pricing = VmCustomPricing {
        region_id: 1,
        min_ip4: 1,
        ..Default::default()
    };
    let disks = vec![VmCustomPricingDisk {
        id: 1,
        pricing_id: 1,
        kind: DiskType::SSD,
        interface: DiskInterface::PCIe,
        cost: 10,
        min_disk_size: GB,
        max_disk_size: 100 * GB,
    }];
    let custom = CustomOffer {
        pricing: &pricing,
        disks: &disks,
    };
    let hc = HostCapacityService::new(db.clone());
    let before = db
        .list_hosts_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    let caps = hc.host_capacities().await?;
    assert!(hc.almost_sold_out(&caps, 1, &offer()).await?);
    let hdd = VmTemplate {
        disk_type: DiskType::HDD,
        ..offer()
    };
    assert!(!hc.almost_sold_out(&caps, 1, &hdd).await?);
    assert!(hc.almost_sold_out(&caps, 1, &custom).await?);
    let after = db
        .list_hosts_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(after - before, 1);
    Ok(())
}
