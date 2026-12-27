use lnvps_db::{
    EncryptedString, IntervalType, LNVpsDbBase, LNVpsDbMysql, LineItemType, PaymentMethod,
    Subscription, SubscriptionLineItem, SubscriptionPayment, SubscriptionPaymentType, Vm,
};
use sqlx::Executor;
use sqlx::mysql::MySqlPoolOptions;

const SCRIPT: &str = "#!/bin/sh\necho script";

async fn db(name: &str) -> Option<LNVpsDbMysql> {
    let url = std::env::var("LNVPS_TEST_DATABASE_URL").ok()?;
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    pool.execute(format!("DROP DATABASE IF EXISTS {name}").as_str())
        .await
        .unwrap();
    pool.execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    let base = url.rsplit_once('/').map(|(b, _)| b).unwrap_or(&url);
    let db = LNVpsDbMysql::new(&format!("{base}/{name}")).await.unwrap();
    db.migrate().await.unwrap();
    for sql in [
        "insert ignore into company(id,name,email,base_currency) values(1,'C','c@example.com','EUR')",
        "insert into region(id,name,enabled,company_id) values(1,'R',1,1)",
        "insert into vm_host(id,kind,region_id,name,ip,cpu,memory,enabled,api_token) values(1,65535,1,'h','https://localhost',4,4294967296,1,'')",
        "insert into vm_host_disk(id,host_id,name,size,kind,interface,enabled) values(1,1,'d',1000000000000,1,2,1)",
        "insert into vm_os_image(id,distribution,flavour,version,enabled,url,release_date) values(1,0,'Server','24.04',1,'https://example.com/i.img','2024-04-25')",
        "insert into vm_cost_plan(id,name,amount,currency,interval_amount,interval_type) values(1,'p',200,'EUR',1,1)",
        "insert into vm_template(id,name,enabled,cpu,memory,disk_size,disk_type,disk_interface,cost_plan_id,region_id) values(1,'t',1,1,1073741824,42949672960,1,2,1,1)",
    ] {
        db.execute(sql).await.unwrap();
    }
    Some(db)
}

/// One subscription with a VM for each entry of `scripts`.
async fn insert_vms(db: &LNVpsDbMysql, scripts: &[Option<&str>]) -> (u64, u64, Vec<u64>) {
    let user_id = db.upsert_user(&[7u8; 32]).await.unwrap();
    let line_item = SubscriptionLineItem {
        id: 0,
        subscription_id: 0,
        subscription_type: LineItemType::Vps,
        name: "vm".to_string(),
        description: None,
        amount: 1000,
        setup_amount: 0,
        configuration: None,
        deactivated_at: None,
        parent_line_item_id: None,
    };
    let (sub_id, line_items) = db
        .insert_subscription_with_line_items(
            &Subscription {
                id: 0,
                user_id,
                company_id: 1,
                name: "s".to_string(),
                description: None,
                created: chrono::Utc::now(),
                expires: None,
                is_active: false,
                is_setup: false,
                currency: "EUR".to_string(),
                interval_amount: 1,
                interval_type: IntervalType::Month,
                setup_fee: 0,
                auto_renewal_enabled: false,
                external_id: None,
            },
            vec![line_item; scripts.len()],
        )
        .await
        .unwrap();
    let mut vms = Vec::new();
    for (script, subscription_line_item_id) in scripts.iter().zip(line_items) {
        let vm = Vm {
            host_id: 1,
            user_id,
            image_id: 1,
            template_id: Some(1),
            subscription_line_item_id,
            disk_id: 1,
            mac_address: "ff:ff:ff:ff:ff:ff".to_string(),
            user_data: script.map(EncryptedString::from),
            ..Default::default()
        };
        vms.push(db.insert_vm(&vm).await.unwrap());
    }
    (user_id, sub_id, vms)
}

async fn script(db: &LNVpsDbMysql, vm_id: u64) -> (Option<String>, bool) {
    let vm = db.get_vm(vm_id).await.unwrap();
    (
        vm.user_data.map(|s| s.as_str().to_string()),
        vm.user_data_cleared,
    )
}

#[cfg(feature = "admin")]
#[tokio::test]
async fn transfer_records_that_a_script_was_erased() {
    use lnvps_db::AdminDb;

    let Some(db) = db("user_data_transfer").await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let (_, _, vms) = insert_vms(&db, &[Some(SCRIPT), None]).await;
    assert_eq!(script(&db, vms[0]).await, (Some(SCRIPT.to_string()), false));
    let new_owner = db.upsert_user(&[8u8; 32]).await.unwrap();

    // The second transfer finds no script and must keep the record.
    for _ in 0..2 {
        db.admin_transfer_vm(vms[0], new_owner).await.unwrap();
        assert_eq!(script(&db, vms[0]).await, (None, true));
    }
    db.admin_transfer_vm(vms[1], new_owner).await.unwrap();
    assert_eq!(script(&db, vms[1]).await, (None, false));
    db.execute("DROP DATABASE user_data_transfer")
        .await
        .unwrap();
}

#[tokio::test]
async fn late_payment_records_that_a_script_was_erased() {
    let Some(db) = db("user_data_revival").await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let (user_id, sub_id, vms) = insert_vms(&db, &[Some(SCRIPT), None, Some(SCRIPT)]).await;
    let now = chrono::Utc::now();
    let payment = SubscriptionPayment {
        id: vec![3u8; 32],
        subscription_id: sub_id,
        user_id,
        created: now,
        expires: now,
        amount: 1000,
        currency: "BTC".to_string(),
        payment_method: PaymentMethod::Lightning,
        payment_type: SubscriptionPaymentType::Purchase,
        external_data: EncryptedString::from("invoice"),
        external_id: None,
        is_paid: false,
        rate: 1.0,
        time_value: Some(2592000),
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
        status: Default::default(),
        renewal_source: None,
    };
    db.insert_subscription_payment(&payment).await.unwrap();
    db.delete_vm(vms[0]).await.unwrap();
    db.delete_vm(vms[1]).await.unwrap();

    db.subscription_payment_paid(&payment).await.unwrap();

    assert_eq!(script(&db, vms[0]).await, (None, true));
    assert_eq!(script(&db, vms[1]).await, (None, false));
    // Never deleted, so the payment leaves its script alone.
    assert_eq!(script(&db, vms[2]).await, (Some(SCRIPT.to_string()), false));
    db.execute("DROP DATABASE user_data_revival").await.unwrap();
}
