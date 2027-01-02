#[cfg(test)]
mod tests {
    use crate::client::*;
    use crate::db;
    use lnvps_db::{
        IntervalType, LNVpsDbBase, LineItemType, Subscription, SubscriptionLineItem, Vm,
    };
    use nostr::Keys;
    use serde_json::{Value, json};
    use sqlx::Executor;
    use std::time::{Duration, Instant};

    const PRICE_MSAT: u64 = 20_000_000;

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
    }

    async fn data(resp: reqwest::Response) -> Value {
        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert!(status.is_success(), "{status}: {body}");
        serde_json::from_str::<Value>(&body).unwrap()["data"].clone()
    }

    fn send(address: &str, amount: &str) -> String {
        let out = std::process::Command::new(env("SCRUPLE_E2E_BIN"))
            .args(["send", "--network", &env("SCRUPLE_E2E_NETWORK")])
            .args(["--data-dir", &env("SCRUPLE_E2E_DATA_DIR")])
            .args(["--wallet", &env("SCRUPLE_E2E_PAYER")])
            .args(["--to", address, "--amount", amount])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        text
    }

    async fn poll(client: &TestClient, path: &str, what: &str, done: impl Fn(&Value) -> bool) {
        let start = Instant::now();
        loop {
            let v = data(client.get_auth(path).await.unwrap()).await;
            if done(&v) {
                eprintln!("{what} after {:?}: {v}", start.elapsed());
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(1500),
                "{what} timed out: {v}"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn seed_vm(keys: &Keys) -> (u64, u64) {
        let pool = db::connect().await.unwrap();
        let user_id = db::ensure_user(&pool, keys).await.unwrap();
        for sql in [
            "insert ignore into region(id,name,enabled,company_id) values(901,'XSL',1,(select min(id) from company))",
            "insert ignore into vm_host(id,kind,region_id,name,ip,cpu,memory,enabled,api_token) values(901,65535,901,'h','https://localhost',4,4294967296,0,'')",
            "insert ignore into vm_host_disk(id,host_id,name,size,kind,interface,enabled) values(901,901,'d',1000000000000,1,2,1)",
            "insert ignore into vm_os_image(id,distribution,flavour,version,enabled,url,release_date) values(901,0,'Server','24.04',1,'https://example.com/xsl.img','2024-04-25')",
            "insert ignore into vm_cost_plan(id,name,amount,currency,interval_amount,interval_type) values(901,'p',200,'EUR',1,1)",
            "insert ignore into vm_template(id,name,enabled,cpu,memory,disk_size,disk_type,disk_interface,cost_plan_id,region_id) values(901,'t',1,1,1073741824,42949672960,1,2,901,901)",
        ] {
            pool.execute(sql).await.unwrap();
        }
        let company_id: u64 = sqlx::query_scalar("select min(id) from company")
            .fetch_one(&pool)
            .await
            .unwrap();
        let db = db::lnvps_db().await.unwrap();
        let (sub_id, items) = db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id,
                    name: "xsl".to_string(),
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
                vec![SubscriptionLineItem {
                    id: 0,
                    subscription_id: 0,
                    subscription_type: LineItemType::Vps,
                    name: "vm".to_string(),
                    description: None,
                    amount: 200,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await
            .unwrap();
        let vm_id = db
            .insert_vm(&Vm {
                host_id: 901,
                user_id,
                image_id: 901,
                template_id: Some(901),
                subscription_line_item_id: items[0],
                disk_id: 901,
                mac_address: "aa:bb:cc:dd:ee:90".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        (sub_id, vm_id)
    }

    async fn configure(admin: &TestClient) -> u64 {
        let company_id = {
            let pool = db::connect().await.unwrap();
            sqlx::query_scalar::<_, u64>("select min(id) from company")
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        let created = data(
            admin
                .post_auth(
                    "/api/admin/v1/payment_methods",
                    &json!({
                        "company_id": company_id,
                        "name": "Scruple",
                        "config": {
                            "type": "scruple",
                            "url": env("SCRUPLE_E2E_URL"),
                            "network": env("SCRUPLE_E2E_NETWORK"),
                            "min_confirmations": 3,
                            "poll_secs": 10,
                        }
                    }),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(created["enabled"], false);
        created["id"].as_u64().unwrap()
    }

    async fn offered(client: &TestClient) -> bool {
        let methods = data(client.get("/api/v1/payment/methods").await.unwrap()).await;
        methods
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "scruple")
    }

    #[tokio::test]
    #[ignore = "needs a funded Scruple testnet wallet, a scruple-electrum server and a miner"]
    async fn scruple_pays_for_a_topup_and_a_vm() {
        assert_ne!(env("SCRUPLE_E2E_NETWORK"), "mainnet");
        bootstrap_admin().await.unwrap();
        let admin = admin_client();
        let keys = Keys::generate();
        let (sub_id, vm_id) = seed_vm(&keys).await;
        let customer = user_client_with_keys(keys);

        let id = configure(&admin).await;
        let base = format!("/api/admin/v1/payment_methods/{id}");
        let enable = json!({ "enabled": true });
        let refused = admin.patch_auth(&base, &enable).await.unwrap();
        assert!(!refused.status().is_success(), "enabled without a price");
        let price = json!({ "config": { "type": "scruple", "price_msat": PRICE_MSAT } });
        data(admin.patch_auth(&base, &price).await.unwrap()).await;
        data(admin.patch_auth(&base, &enable).await.unwrap()).await;
        assert!(offered(&customer).await);
        let status = data(
            admin
                .get_auth(&format!("{base}/scruple/status"))
                .await
                .unwrap(),
        )
        .await;
        eprintln!("status: {status}");
        assert_eq!(status["available"], true);
        assert_eq!(status["has_seed"], true);
        assert_eq!(status["server"]["synced"], true);

        let topup = data(
            customer
                .post_auth(
                    "/api/v1/account/credit/topup",
                    &json!({ "amount": 2_000_000, "method": "scruple" }),
                )
                .await
                .unwrap(),
        )
        .await;
        eprintln!("top-up: {topup}");
        let quote = &topup["data"]["scruple"];
        assert_eq!(quote["amount"], "0.10000000");
        assert_eq!(quote["grains"], 10_000_000);

        let renewal = data(
            customer
                .get_auth(&format!("/api/v1/vm/{vm_id}/renew?method=scruple"))
                .await
                .unwrap(),
        )
        .await;
        eprintln!("renewal: {renewal}");
        let vm_quote = &renewal["data"]["scruple"];
        assert_ne!(vm_quote["address"], quote["address"]);

        send(quote["address"].as_str().unwrap(), "0.1");
        let topup_path = format!(
            "/api/v1/account/credit/topup/{}",
            topup["payment_hash"].as_str().unwrap()
        );
        poll(&customer, &topup_path, "top-up seen", |v| {
            v["data"]["scruple"]["outpoint"].is_string()
        })
        .await;
        poll(
            &customer,
            "/api/v1/account/payments/pending",
            "pending top-up",
            |v| {
                v.as_array().unwrap().iter().any(|p| {
                    p["id"] == topup["payment_hash"]
                        && p["type"] == "topup"
                        && p["deposits"][0]["confirmations"].is_u64()
                        && p["deposits"][0]["required_confirmations"] == 3
                })
            },
        )
        .await;
        poll(&customer, &topup_path, "top-up paid", |v| {
            v["is_paid"] == true
        })
        .await;
        let credit = data(customer.get_auth("/api/v1/account/credit").await.unwrap()).await;
        eprintln!("credit: {credit}");
        assert!(credit["balance"].as_u64().unwrap() > 0);

        send(
            vm_quote["address"].as_str().unwrap(),
            vm_quote["amount"].as_str().unwrap(),
        );
        let payment_path = format!(
            "/api/v1/subscriptions/{sub_id}/payments/{}",
            renewal["id"].as_str().unwrap()
        );
        poll(&customer, &payment_path, "renewal seen", |v| {
            v["data"]["scruple"]["outpoint"].is_string()
        })
        .await;
        poll(&customer, &payment_path, "renewal paid", |v| {
            v["is_paid"] == true
        })
        .await;
        let sub = db::lnvps_db()
            .await
            .unwrap()
            .get_subscription(sub_id)
            .await
            .unwrap();
        let days = (sub.expires.unwrap() - chrono::Utc::now()).num_days();
        assert!((27..=31).contains(&days), "{days} days");

        let deposits = data(
            admin
                .get_auth(&format!("{base}/scruple/deposits?status=settled"))
                .await
                .unwrap(),
        )
        .await;
        eprintln!("deposits: {deposits}");
        assert_eq!(deposits.as_array().unwrap().len(), 2);

        let refund = admin
            .post_auth(
                &format!("/api/admin/v1/vms/{vm_id}/refund"),
                &json!({ "payment_method": "scruple" }),
            )
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        eprintln!("refund: {refund}");

        let backup = data(
            admin
                .post_auth(&format!("{base}/scruple/seed/backup"), &json!({}))
                .await
                .unwrap(),
        )
        .await;
        recover_and_check(
            backup["mnemonic"].as_str().unwrap(),
            &[
                quote["address"].as_str().unwrap(),
                vm_quote["address"].as_str().unwrap(),
            ],
        );
        let started = Instant::now();
        let restored = data(
            admin
                .with_timeout(Duration::from_secs(600))
                .post_auth(
                    &format!("{base}/scruple/seed/restore"),
                    &json!({ "mnemonic": backup["mnemonic"] }),
                )
                .await
                .unwrap(),
        )
        .await;
        eprintln!("restore: {restored} after {:?}", started.elapsed());
        assert_eq!(restored["paid_index"], 2);
        assert_eq!(restored["next_index"], 502);
    }

    fn recover_and_check(mnemonic: &str, paid: &[&str]) {
        let dir = std::env::temp_dir().join(format!("scruple-e2e-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("recovered.json");
        let _ = std::fs::remove_file(&wallet);
        let wallet = wallet.to_str().unwrap();
        let run = |args: &[&str]| {
            let out = std::process::Command::new(env("SCRUPLE_E2E_BIN"))
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "scruple {} failed", args[1]);
            String::from_utf8_lossy(&out.stdout).to_string()
        };
        run(&[
            "wallet",
            "recover",
            "--wallet",
            wallet,
            "--mnemonic",
            mnemonic,
        ]);
        let network = env("SCRUPLE_E2E_NETWORK");
        let listed = run(&["wallet", "list", "--network", &network, "--wallet", wallet]);
        for address in paid {
            assert!(listed.contains(address), "{address} was not recovered");
        }
        let balance = run(&[
            "balance",
            "--network",
            &network,
            "--data-dir",
            &env("SCRUPLE_E2E_DATA_DIR"),
            "--wallet",
            wallet,
        ]);
        eprintln!("recovered wallet:\n{balance}");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            !balance.contains("spendable: \u{2108}0.00000000"),
            "{balance}"
        );
    }
}
