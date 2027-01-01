//! E2E tests for VM orders placed with a client order ID.
//!
//! The tests hold rows or tables locked from their own connections to pause the
//! API at the point under test.

#[cfg(test)]
mod tests {
    use crate::client::*;
    use crate::db;
    use crate::nip98::make_nip98_auth_with_payload;
    use lnvps_db::{DbError, LNVpsDbBase, UserSshKey, VmOrderClaim};
    use nostr::Keys;
    use reqwest::StatusCode;
    use serde_json::{Value, json};
    use sqlx::{MySql, MySqlPool, Transaction};
    use std::time::Duration;
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout};

    const STANDARD: &str = "/api/v1/vm";
    const CUSTOM: &str = "/api/v1/vm/custom-template";
    type OrderId = [u8; 16];
    /// VMs, subscriptions, line items, custom templates and order IDs.
    type OrderRows = (i64, i64, i64, i64, i64);

    /// A random version 4 UUID, the only kind the API accepts.
    fn order_id() -> OrderId {
        let mut id: OrderId = db::rand_bytes32()[..16].try_into().unwrap();
        id[6] = id[6] & 0x0f | 0x40;
        id[8] = id[8] & 0x3f | 0x80;
        id
    }

    fn uuid(id: &OrderId) -> String {
        let hex = hex::encode(id);
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    }

    #[derive(Clone)]
    struct Account {
        client: TestClient,
        user: u64,
        ssh_key: u64,
    }

    impl Account {
        async fn submit(
            &self,
            path: &str,
            mut order: Value,
            id: Option<&OrderId>,
        ) -> reqwest::Response {
            if let Some(id) = id {
                order["order_id"] = json!(uuid(id));
            }
            let body = serde_json::to_vec(&order).unwrap();
            let url = self.client.url(path);
            let keys = self.client.keys.as_ref().unwrap();
            let auth = make_nip98_auth_with_payload(keys, &url, "POST", &body).unwrap();
            self.client
                .http
                .post(&url)
                .header("Authorization", auth)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap()
        }

        fn spawn(&self, order: Value, id: OrderId) -> JoinHandle<reqwest::Response> {
            let account = self.clone();
            tokio::spawn(async move { account.submit(STANDARD, order, Some(&id)).await })
        }
    }

    async fn expect(response: reqwest::Response, status: StatusCode) -> Value {
        let body = assert_status(response, status).await.unwrap();
        serde_json::from_str(&body).unwrap()
    }

    /// The IDs of the VM and subscription in a successful order reply.
    async fn pair(response: reqwest::Response) -> (u64, u64) {
        let body = expect(response, StatusCode::OK).await;
        (
            body["data"]["id"].as_u64().unwrap(),
            body["data"]["subscription_id"].as_u64().unwrap(),
        )
    }

    async fn finish(request: JoinHandle<reqwest::Response>) -> reqwest::Response {
        timeout(Duration::from_secs(10), request)
            .await
            .expect("the order never got a reply")
            .unwrap()
    }

    /// Everything a customer can order, in its own region.
    struct Catalogue {
        pool: MySqlPool,
        company: u64,
        region: u64,
        host: u64,
        image: u64,
        monthly_plan: u64,
        hourly_plan: u64,
        /// Basic, larger and hourly.
        templates: [u64; 3],
        /// Monthly and hourly.
        pricing: [u64; 2],
    }

    impl Catalogue {
        async fn new() -> Self {
            let pool = db::connect().await.unwrap();
            // A failed test leaves its rows behind, so images and ranges must differ.
            let [a, b, ..] = db::rand_bytes32();
            let insert = async |sql: String| -> u64 {
                sqlx::query_scalar(&format!("{sql} RETURNING id"))
                    .fetch_one(&pool)
                    .await
                    .unwrap_or_else(|error| panic!("{sql}: {error}"))
            };
            let company = insert(
                "INSERT INTO company (name, email, country_code, base_currency) \
                 VALUES ('e2e-orders', 'orders@example.com', 'USA', 'EUR')"
                    .into(),
            )
            .await;
            let region = insert(format!(
                "INSERT INTO region (name, enabled, company_id) VALUES ('e2e-orders', 1, {company})"
            ))
            .await;
            let host = insert(format!(
                "INSERT INTO vm_host \
                     (kind, region_id, name, ip, cpu, memory, enabled, api_token, cpu_arch) \
                 VALUES (0, {region}, 'e2e-orders', 'https://127.0.0.1:9', 32, 68719476736, 1, '', 1)"
            ))
            .await;
            insert(format!(
                "INSERT INTO vm_host_disk (host_id, name, size, kind, interface, enabled) \
                 VALUES ({host}, 'e2e-orders', 1099511627776, 1, 0, 1)"
            ))
            .await;
            for (cidr, gateway) in [
                (format!("10.{a}.{b}.0/26"), format!("10.{a}.{b}.1")),
                (
                    format!("2001:db8:{a:x}:{b:x}::/64"),
                    format!("2001:db8:{a:x}:{b:x}::1"),
                ),
            ] {
                insert(format!(
                    "INSERT INTO ip_range \
                         (cidr, gateway, enabled, region_id, allocation_mode, use_full_range) \
                     VALUES ('{cidr}', '{gateway}', 1, {region}, 1, 0)"
                ))
                .await;
            }
            let image = insert(format!(
                "INSERT INTO vm_os_image \
                     (distribution, flavour, version, enabled, release_date, url, cpu_arch) \
                 VALUES (1, 'e2e-orders', '{a}.{b}', 1, NOW(), 'https://example.com/image', 1)"
            ))
            .await;
            let plan = async |interval: u8| {
                insert(format!(
                    "INSERT INTO vm_cost_plan \
                         (name, amount, currency, interval_amount, interval_type) \
                     VALUES ('e2e-orders', 500, 'EUR', 1, {interval})"
                ))
                .await
            };
            let (monthly_plan, hourly_plan) = (plan(1).await, plan(3).await);
            let template = async |cpu: u8, plan: u64| {
                insert(format!(
                    "INSERT INTO vm_template \
                         (name, enabled, cpu, memory, disk_size, disk_type, disk_interface, \
                          cost_plan_id, region_id, cpu_arch) \
                     VALUES ('e2e-orders', 1, {cpu}, 1073741824, 10737418240, 1, 0, \
                             {plan}, {region}, 1)"
                ))
                .await
            };
            let templates = [
                template(1, monthly_plan).await,
                template(2, monthly_plan).await,
                template(1, hourly_plan).await,
            ];
            let custom_pricing = async |interval: u8| {
                let id = insert(format!(
                    "INSERT INTO vm_custom_pricing \
                         (name, enabled, region_id, currency, cpu_cost, memory_cost, ip4_cost, \
                          ip6_cost, interval_type) \
                     VALUES ('e2e-orders', 1, {region}, 'EUR', 210, 50, 60, 10, {interval})"
                ))
                .await;
                insert(format!(
                    "INSERT INTO vm_custom_pricing_disk (pricing_id, kind, interface, cost) \
                     VALUES ({id}, 1, 0, 20)"
                ))
                .await;
                id
            };
            let pricing = [custom_pricing(1).await, custom_pricing(3).await];
            Self {
                company,
                region,
                host,
                image,
                monthly_plan,
                hourly_plan,
                templates,
                pricing,
                pool,
            }
        }

        async fn cleanup(self) {
            let vms: Vec<(u64, u64)> =
                sqlx::query_as("SELECT id, user_id FROM vm WHERE host_id = ?")
                    .bind(self.host)
                    .fetch_all(&self.pool)
                    .await
                    .unwrap();
            for (vm, user) in vms {
                db::hard_delete_vm(&self.pool, vm).await.unwrap();
                sqlx::query("DELETE FROM vm_order_identity WHERE user_id = ?")
                    .bind(user)
                    .execute(&self.pool)
                    .await
                    .unwrap();
            }
            for id in self.pricing {
                db::hard_delete_custom_pricing(&self.pool, id)
                    .await
                    .unwrap();
            }
            for id in self.templates {
                db::hard_delete_vm_template(&self.pool, id).await.unwrap();
            }
            for id in [self.monthly_plan, self.hourly_plan] {
                db::hard_delete_cost_plan(&self.pool, id).await.unwrap();
            }
            db::hard_delete_os_image(&self.pool, self.image)
                .await
                .unwrap();
            db::hard_delete_host(&self.pool, self.host).await.unwrap();
            sqlx::query("DELETE FROM ip_range WHERE region_id = ?")
                .bind(self.region)
                .execute(&self.pool)
                .await
                .unwrap();
            db::hard_delete_region(&self.pool, self.region)
                .await
                .unwrap();
            db::hard_delete_company(&self.pool, self.company)
                .await
                .unwrap();
            self.pool.close().await;
        }

        async fn account(&self) -> Account {
            let keys = Keys::generate();
            let user = db::ensure_user(&self.pool, &keys).await.unwrap();
            let lnvps = db::lnvps_db().await.unwrap();
            let ssh_key = lnvps
                .insert_user_ssh_key(&UserSshKey {
                    id: 0,
                    user_id: user,
                    name: "e2e-orders".into(),
                    created: Default::default(),
                    key_data: "ssh-rsa AAA==".into(),
                })
                .await
                .unwrap();
            Account {
                client: user_client_with_keys(keys),
                user,
                ssh_key,
            }
        }

        fn standard(&self, account: &Account, template: usize) -> Value {
            json!({
                "template_id": self.templates[template],
                "image_id": self.image,
                "ssh_key_id": account.ssh_key
            })
        }

        fn custom(&self, account: &Account, pricing: usize) -> Value {
            json!({
                "pricing_id": self.pricing[pricing], "image_id": self.image,
                "ssh_key_id": account.ssh_key, "cpu": 1, "memory": 1_u64 << 30,
                "disk": 10_u64 << 30, "disk_type": "ssd", "disk_interface": "sata",
                "cpu_arch": "x86_64"
            })
        }

        /// The rows an account's orders left. Custom templates without a VM count
        /// too, because nothing else says whose they are.
        async fn rows(&self, user: u64) -> OrderRows {
            let payments: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM subscription_payment WHERE user_id = ?")
                    .bind(user)
                    .fetch_one(&self.pool)
                    .await
                    .unwrap();
            assert_eq!(payments, 0, "an order must not create a payment");
            sqlx::query_as(
                "SELECT (SELECT COUNT(*) FROM vm WHERE user_id = u.id),
                        (SELECT COUNT(*) FROM subscription WHERE user_id = u.id),
                        (SELECT COUNT(*) FROM subscription_line_item l
                         JOIN subscription s ON s.id = l.subscription_id WHERE s.user_id = u.id),
                        (SELECT COUNT(*) FROM vm_custom_template t
                         LEFT JOIN vm v ON v.custom_template_id = t.id
                         WHERE t.pricing_id IN (?, ?) AND (v.id IS NULL OR v.user_id = u.id)),
                        (SELECT COUNT(*) FROM vm_order_identity WHERE user_id = u.id)
                 FROM users u WHERE u.id = ?",
            )
            .bind(self.pricing[0])
            .bind(self.pricing[1])
            .bind(user)
            .fetch_one(&self.pool)
            .await
            .unwrap()
        }

        /// The VM and subscription stored for an order ID, once committed.
        async fn committed(&self, user: u64, id: &OrderId) -> Option<(u64, u64)> {
            sqlx::query_as(
                "SELECT vm_id, subscription_id FROM vm_order_identity
                 WHERE user_id = ? AND order_id = ?",
            )
            .bind(user)
            .bind(id.as_slice())
            .fetch_optional(&self.pool)
            .await
            .unwrap()
        }

        async fn assert_linked(&self, pair: (u64, u64), user: u64) {
            let owners: (u64, u64, u64) = sqlx::query_as(
                "SELECT v.user_id, s.user_id, s.id FROM vm v
                 JOIN subscription_line_item l ON l.id = v.subscription_line_item_id
                 JOIN subscription s ON s.id = l.subscription_id WHERE v.id = ?",
            )
            .bind(pair.0)
            .fetch_one(&self.pool)
            .await
            .unwrap();
            assert_eq!(owners, (user, user, pair.1));
        }

        /// Claim an order ID in an open transaction, so requests for it wait.
        async fn hold_order(&self, user: u64, id: &OrderId) -> HeldRow {
            let mut held = self.hold().await;
            sqlx::query(
                "INSERT INTO vm_order_identity (user_id, order_id, request_digest)
                 VALUES (?, ?, ?)",
            )
            .bind(user)
            .bind(id.as_slice())
            .bind([0u8; 32].as_slice())
            .execute(&mut *held.tx)
            .await
            .unwrap();
            held
        }

        /// Lock an account's row, so its requests wait on the API's main pool.
        async fn hold_account(&self, account: &Account) -> HeldRow {
            let mut held = self.hold().await;
            let keys = account.client.keys.as_ref().unwrap();
            sqlx::query("SELECT id FROM users WHERE pubkey = ? FOR UPDATE")
                .bind(keys.public_key().to_bytes().as_slice())
                .execute(&mut *held.tx)
                .await
                .unwrap();
            held
        }

        async fn hold(&self) -> HeldRow {
            let mut tx = self.pool.begin().await.unwrap();
            let connection = sqlx::query_scalar("SELECT CAST(CONNECTION_ID() AS UNSIGNED)")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            HeldRow { tx, connection }
        }

        async fn waiting(&self, held: &[HeldRow]) -> i64 {
            let mut waiting = 0;
            for row in held {
                waiting += sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(DISTINCT w.requesting_trx_id)
                     FROM information_schema.INNODB_LOCK_WAITS w
                     JOIN information_schema.INNODB_TRX t ON t.trx_id = w.blocking_trx_id
                     WHERE t.trx_mysql_thread_id = ?",
                )
                .bind(row.connection)
                .fetch_one(&self.pool)
                .await
                .unwrap();
            }
            waiting
        }

        async fn wait_for(&self, held: &[HeldRow], count: i64) {
            poll("requests never reached the locked rows", async || {
                (self.waiting(held).await == count).then_some(())
            })
            .await
        }

        async fn deadlocks(&self) -> u64 {
            sqlx::query_scalar(
                "SELECT CAST(VARIABLE_VALUE AS UNSIGNED) FROM information_schema.GLOBAL_STATUS
                 WHERE VARIABLE_NAME = 'INNODB_DEADLOCKS'",
            )
            .fetch_one(&self.pool)
            .await
            .unwrap()
        }

        async fn queries(&self, pattern: &str) -> i64 {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM information_schema.PROCESSLIST
                 WHERE DB = DATABASE() AND ID <> CONNECTION_ID() AND INFO LIKE ?",
            )
            .bind(pattern)
            .fetch_one(&self.pool)
            .await
            .unwrap()
        }
    }

    struct HeldRow {
        tx: Transaction<'static, MySql>,
        connection: u64,
    }

    async fn poll<T>(failure: &str, mut check: impl AsyncFnMut() -> Option<T>) -> T {
        timeout(Duration::from_secs(10), async {
            loop {
                if let Some(value) = check().await {
                    break value;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect(failure)
    }

    #[tokio::test]
    async fn an_order_id_requires_a_signed_payload() {
        let catalogue = Catalogue::new().await;
        let keys = Keys::generate();
        let account = Account {
            client: user_client_with_keys(keys.clone()),
            user: 0,
            ssh_key: 0,
        };
        for (path, mut order) in [
            (STANDARD, catalogue.standard(&account, 0)),
            (CUSTOM, catalogue.custom(&account, 0)),
        ] {
            order["order_id"] = json!(uuid(&order_id()));
            // `post_auth` signs the URL and method only.
            let response = account.client.post_auth(path, &order).await.unwrap();
            assert_eq!(
                expect(response, StatusCode::UNAUTHORIZED).await,
                json!({"error": "A signed payload is required for order_id"})
            );
        }
        // Refused before the API creates the account, so there can't be an order.
        let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE pubkey = ?")
            .bind(keys.public_key().to_bytes().as_slice())
            .fetch_one(&catalogue.pool)
            .await
            .unwrap();
        assert_eq!(accounts, 0);
        catalogue.cleanup().await;
    }

    #[tokio::test]
    async fn the_catalogue_advertises_order_ids() {
        let catalogue = Catalogue::new().await;
        let response = user_client_no_auth()
            .get("/api/v1/vm/templates")
            .await
            .unwrap();
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = expect(response, StatusCode::OK).await;
        assert_eq!(body["data"]["honours_order_id"], json!(true));
        catalogue.cleanup().await;
    }

    #[tokio::test]
    async fn an_order_id_replays_per_account_and_refuses_a_different_order() {
        let catalogue = Catalogue::new().await;
        for is_custom in [false, true] {
            let owner = catalogue.account().await;
            let other = catalogue.account().await;
            let (path, other_path) = if is_custom {
                (CUSTOM, STANDARD)
            } else {
                (STANDARD, CUSTOM)
            };
            let order = |account: &Account| match is_custom {
                true => catalogue.custom(account, 0),
                false => catalogue.standard(account, 0),
            };
            let id = order_id();
            let rows = |orders: i64, keyed: i64| {
                let custom = if is_custom { orders } else { 0 };
                (orders, orders, orders, custom, keyed)
            };

            // The client loses the first reply and orders again.
            drop(owner.submit(path, order(&owner), Some(&id)).await);
            let created = catalogue.committed(owner.user, &id).await.unwrap();
            let replay = owner.submit(path, order(&owner), Some(&id)).await;
            assert_eq!(pair(replay).await, created);
            catalogue.assert_linked(created, owner.user).await;
            assert_eq!(catalogue.rows(owner.user).await, rows(1, 1));

            let (changed, other_order) = if is_custom {
                let mut changed = order(&owner);
                changed["cpu"] = json!(2);
                (changed, catalogue.standard(&owner, 0))
            } else {
                (catalogue.standard(&owner, 1), catalogue.custom(&owner, 0))
            };
            for (path, order) in [(path, changed), (other_path, other_order)] {
                let response = owner.submit(path, order, Some(&id)).await;
                assert_eq!(
                    expect(response, StatusCode::CONFLICT).await,
                    json!({"error": "order_id has already been used"})
                );
            }
            assert_eq!(catalogue.rows(owner.user).await, rows(1, 1));

            let second = pair(other.submit(path, order(&other), Some(&id)).await).await;
            assert_ne!(second, created);
            assert_eq!(catalogue.committed(other.user, &id).await, Some(second));
            catalogue.assert_linked(second, other.user).await;
            assert_eq!(catalogue.rows(other.user).await, rows(1, 1));

            // Without an order ID, every request is a new order.
            let first = pair(owner.submit(path, order(&owner), None).await).await;
            let next = pair(owner.submit(path, order(&owner), None).await).await;
            assert_ne!(first, next);
            catalogue.assert_linked(next, owner.user).await;
            assert_eq!(catalogue.rows(owner.user).await, rows(3, 1));
        }
        catalogue.cleanup().await;
    }

    #[tokio::test]
    async fn concurrent_claims_create_one_order_after_the_first_claim_rolls_back() {
        let catalogue = Catalogue::new().await;
        let account = catalogue.account().await;
        let id = order_id();
        let held = [catalogue.hold_order(account.user, &id).await];
        let order = catalogue.standard(&account, 0);
        let requests = [
            account.spawn(order.clone(), id),
            account.spawn(order.clone(), id),
        ];
        catalogue.wait_for(&held, 2).await;
        let deadlocks = catalogue.deadlocks().await;

        for order in held {
            order.tx.rollback().await.unwrap();
        }
        for request in requests {
            let reply = pair(finish(request).await).await;
            assert_eq!(catalogue.committed(account.user, &id).await, Some(reply));
        }
        // Both waiting claims try to take over, so one of them has to retry.
        assert!(catalogue.deadlocks().await > deadlocks);
        assert_eq!(catalogue.rows(account.user).await, (1, 1, 1, 0, 1));
        catalogue.cleanup().await;
    }

    #[tokio::test]
    async fn an_account_at_its_claim_limit_leaves_room_for_another() {
        let catalogue = Catalogue::new().await;
        let account = catalogue.account().await;
        let other = catalogue.account().await;
        let id = order_id();
        let held = [catalogue.hold_order(account.user, &id).await];
        let order = catalogue.standard(&account, 0);
        let requests = [(); 3].map(|_| account.spawn(order.clone(), id));
        catalogue.wait_for(&held, 3).await;

        let refused = finish(account.spawn(order, id)).await;
        assert_eq!(
            expect(refused, StatusCode::TOO_MANY_REQUESTS).await,
            json!({"error": "Too many concurrent VM orders for this account. Try again shortly."})
        );
        let reply = finish(other.spawn(catalogue.standard(&other, 0), id)).await;
        let created = pair(reply).await;
        assert_eq!(catalogue.committed(other.user, &id).await, Some(created));

        for order in held {
            order.tx.rollback().await.unwrap();
        }
        for request in requests {
            let reply = pair(finish(request).await).await;
            assert_eq!(catalogue.committed(account.user, &id).await, Some(reply));
        }
        assert_eq!(catalogue.rows(account.user).await, (1, 1, 1, 0, 1));
        catalogue.cleanup().await;
    }

    /// Nine requests leave one free connection in the API's main pool of ten. Two
    /// waiting claims would take it if claims used that pool.
    #[tokio::test]
    async fn waiting_claims_leave_the_main_pool_free() {
        const HELD_CONNECTIONS: usize = 9;
        let catalogue = Catalogue::new().await;
        // New accounts can't be stored while the held account's requests wait.
        let busy = catalogue.account().await;
        let other = catalogue.account().await;
        let waiting = [catalogue.account().await, catalogue.account().await];
        let held_account = [catalogue.hold_account(&busy).await];
        let listings = [(); HELD_CONNECTIONS].map(|_| {
            let client = busy.client.clone();
            tokio::spawn(async move { client.get_auth("/api/v1/vm").await.unwrap() })
        });
        catalogue
            .wait_for(&held_account, HELD_CONNECTIONS as i64)
            .await;

        let mut held = Vec::new();
        let mut claims = Vec::new();
        for account in &waiting {
            let id = order_id();
            held.push(catalogue.hold_order(account.user, &id).await);
            claims.push(account.spawn(catalogue.standard(account, 0), id));
        }
        catalogue.wait_for(&held, 2).await;

        let id = order_id();
        let reply = finish(other.spawn(catalogue.standard(&other, 0), id)).await;
        let created = pair(reply).await;
        assert_eq!(catalogue.committed(other.user, &id).await, Some(created));
        assert_eq!(
            catalogue.waiting(&held_account).await,
            HELD_CONNECTIONS as i64
        );

        for row in held.into_iter().chain(held_account) {
            row.tx.rollback().await.unwrap();
        }
        for claim in claims {
            pair(finish(claim).await).await;
        }
        for listing in listings {
            expect(finish(listing).await, StatusCode::OK).await;
        }
        catalogue.cleanup().await;
    }

    /// Twelve requests compete for the eight connections reserved for claims.
    #[tokio::test]
    async fn claims_without_a_connection_are_refused() {
        const CLAIM_CONNECTIONS: i64 = 8;
        let catalogue = Catalogue::new().await;
        let mut accounts = Vec::new();
        let mut held = Vec::new();
        let mut requests = Vec::new();
        for _ in 0..4 {
            let account = catalogue.account().await;
            let id = order_id();
            held.push(catalogue.hold_order(account.user, &id).await);
            for _ in 0..3 {
                requests.push(account.spawn(catalogue.standard(&account, 0), id));
            }
            accounts.push((account, id));
        }
        catalogue.wait_for(&held, CLAIM_CONNECTIONS).await;

        // Claims that got no connection are refused instead of waiting for good.
        poll("the remaining claims were never refused", async || {
            let refused = requests.iter().filter(|r| r.is_finished()).count();
            (refused == requests.len() - CLAIM_CONNECTIONS as usize).then_some(())
        })
        .await;
        let (refused, waiting): (Vec<_>, Vec<_>) =
            requests.into_iter().partition(|r| r.is_finished());
        for request in refused {
            assert_eq!(
                expect(finish(request).await, StatusCode::SERVICE_UNAVAILABLE).await,
                json!({"error": "VM order is busy. Try again shortly."})
            );
        }

        for order in held {
            order.tx.rollback().await.unwrap();
        }
        for request in waiting {
            pair(finish(request).await).await;
        }
        for (account, id) in accounts {
            let retry = finish(account.spawn(catalogue.standard(&account, 0), id)).await;
            assert_eq!(
                catalogue.committed(account.user, &id).await,
                Some(pair(retry).await)
            );
            assert_eq!(catalogue.rows(account.user).await, (1, 1, 1, 0, 1));
        }
        catalogue.cleanup().await;
    }

    /// Calls the database layer as a user of its own. `init_connect` gives that user
    /// a one-second timeout and skips administrators, which the API connects as.
    #[tokio::test]
    async fn a_claim_that_outlasts_the_lock_wait_timeout_is_busy() {
        let catalogue = Catalogue::new().await;
        let account = catalogue.account().await;
        let id = order_id();
        let held = catalogue.hold_order(account.user, &id).await;
        let sql = async |sql: &str| {
            sqlx::raw_sql(sql).execute(&catalogue.pool).await.unwrap();
        };
        sql("CREATE OR REPLACE USER e2e_orders IDENTIFIED BY 'e2e'").await;
        sql("GRANT SELECT, INSERT ON *.* TO e2e_orders").await;
        sql("SET GLOBAL init_connect = 'SET innodb_lock_wait_timeout = 1'").await;
        let url = db::db_url();
        let (_, server) = url.split_once('@').unwrap();
        let lnvps = lnvps_db::LNVpsDbMysql::new(&format!("mysql://e2e_orders:e2e@{server}"))
            .await
            .unwrap();
        // Shorter than the five seconds a claim waits for a connection, which would
        // return the same error.
        let claim = timeout(
            Duration::from_secs(4),
            lnvps.claim_vm_order(account.user, id, [0; 32]),
        )
        .await;
        sql("SET GLOBAL init_connect = ''").await;
        sql("DROP USER e2e_orders").await;
        let error = claim.expect("the claim never gave up").err().unwrap();
        assert!(matches!(error, DbError::VmOrderClaimBusy), "{error}");

        held.tx.rollback().await.unwrap();
        assert!(matches!(
            lnvps.claim_vm_order(account.user, id, [0; 32]).await,
            Ok(VmOrderClaim::New(_))
        ));
        assert_eq!(catalogue.rows(account.user).await, (0, 0, 0, 0, 0));
        catalogue.cleanup().await;
    }

    #[tokio::test]
    async fn a_committed_order_keeps_its_history_after_a_disconnect() {
        let catalogue = Catalogue::new().await;
        let account = catalogue.account().await;
        let lnvps = db::lnvps_db().await.unwrap();
        let id = order_id();
        let history = async |vm: u64| {
            let entries = lnvps.list_vm_history(vm).await.unwrap();
            entries
                .into_iter()
                .map(|e| e.action_type.to_string())
                .collect::<Vec<_>>()
        };
        // Locks the whole table, so the entry that follows the commit waits.
        let mut lock = catalogue.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM vm_history FOR UPDATE")
            .fetch_all(&mut *lock)
            .await
            .unwrap();
        let request = account.spawn(catalogue.standard(&account, 0), id);
        let created = poll("the order was never committed", async || {
            catalogue.committed(account.user, &id).await
        })
        .await;
        assert!(!request.is_finished());
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        // Give the API time to notice that the client is gone.
        sleep(Duration::from_secs(1)).await;
        assert!(history(created.0).await.is_empty());

        lock.rollback().await.unwrap();
        // The database may finish the paused entry by itself. The audit entry comes
        // after it, so it's only there if the API kept going.
        poll("the disconnect stopped the API's follow-up", async || {
            let audited: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_log
                 WHERE action = 'vm.history.created' AND target_type = 'vm' AND target_id = ?",
            )
            .bind(created.0.to_string())
            .fetch_one(&catalogue.pool)
            .await
            .unwrap();
            (audited == 1).then_some(())
        })
        .await;
        assert_eq!(history(created.0).await, ["created"]);

        let order = catalogue.standard(&account, 0);
        let replay = account.submit(STANDARD, order, Some(&id)).await;
        assert_eq!(pair(replay).await, created);
        assert_eq!(history(created.0).await, ["created"]);
        catalogue.cleanup().await;
    }

    /// A replay checks the owner before and after it collects its reply.
    /// Pausing it in between lets the VM change hands meanwhile.
    #[tokio::test]
    async fn a_transfer_during_a_replay_does_not_leak_the_new_owners_settings() {
        const PAUSED: &str = "select * from vm_cost_plan where%";
        bootstrap_admin().await.unwrap();
        let admin = admin_client();
        let catalogue = Catalogue::new().await;
        for returned in [false, true] {
            let owner = catalogue.account().await;
            let interim = catalogue.account().await;
            let order = catalogue.standard(&owner, 0);
            let id = order_id();
            let created = pair(owner.submit(STANDARD, order.clone(), Some(&id)).await).await;
            // The owner's setting, which the interim owner turns the other way.
            sqlx::query("UPDATE subscription SET auto_renewal_enabled = 0 WHERE id = ?")
                .bind(created.1)
                .execute(&catalogue.pool)
                .await
                .unwrap();
            let transfer = async |user: u64| {
                let path = format!("/api/admin/v1/vms/{}/transfer", created.0);
                let body = json!({"user_id": user});
                let response = timeout(Duration::from_secs(10), admin.post_auth(&path, &body))
                    .await
                    .expect("the paused replay blocked the transfer")
                    .unwrap();
                assert_status(response, StatusCode::OK).await.unwrap();
            };

            let mut lock = catalogue.pool.acquire().await.unwrap();
            sqlx::raw_sql("LOCK TABLES vm_cost_plan WRITE")
                .execute(&mut *lock)
                .await
                .unwrap();
            assert_eq!(catalogue.queries(PAUSED).await, 0);
            let replay = owner.spawn(order, id);
            poll("the replay never reached the locked table", async || {
                (catalogue.queries(PAUSED).await > 0).then_some(())
            })
            .await;

            transfer(interim.user).await;
            sqlx::query("UPDATE subscription SET auto_renewal_enabled = 1 WHERE id = ?")
                .bind(created.1)
                .execute(&catalogue.pool)
                .await
                .unwrap();
            if returned {
                transfer(owner.user).await;
            }
            sqlx::raw_sql("UNLOCK TABLES")
                .execute(&mut *lock)
                .await
                .unwrap();
            drop(lock);

            let reply = finish(replay).await;
            if returned {
                let body = expect(reply, StatusCode::OK).await;
                assert_eq!(body["data"]["auto_renewal_enabled"], json!(false));
            } else {
                expect(reply, StatusCode::NOT_FOUND).await;
            }
        }
        catalogue.cleanup().await;
    }

    #[tokio::test]
    async fn hourly_orders_require_credit_up_front() {
        let catalogue = Catalogue::new().await;
        let lnvps = db::lnvps_db().await.unwrap();
        for (path, id) in [
            (CUSTOM, None),
            (STANDARD, Some(order_id())),
            (CUSTOM, Some(order_id())),
        ] {
            let account = catalogue.account().await;
            let is_custom = path == CUSTOM;
            let order = if is_custom {
                catalogue.custom(&account, 1)
            } else {
                catalogue.standard(&account, 2)
            };
            let add_credit = async |amount: i64| {
                lnvps
                    .adjust_account_credit(account.user, "BTC", amount, "e2e-orders", None)
                    .await
                    .unwrap()
            };
            add_credit(1000).await;
            lnvps
                .set_account_credit_auto_apply(account.user, true)
                .await
                .unwrap();
            let refused = account.submit(path, order.clone(), id.as_ref()).await;
            let body = expect(refused, StatusCode::BAD_REQUEST).await;
            assert!(body["error"].as_str().unwrap().contains("Hourly plans"));
            assert_eq!(catalogue.rows(account.user).await, (0, 0, 0, 0, 0));

            add_credit(10_000_000_000).await;
            let created = pair(account.submit(path, order.clone(), id.as_ref()).await).await;
            catalogue.assert_linked(created, account.user).await;
            if let Some(id) = &id {
                assert_eq!(catalogue.committed(account.user, id).await, Some(created));
                let mut equivalent = order;
                if is_custom {
                    equivalent["cpu_arch"] = json!("amd64");
                }
                let replay = account.submit(path, equivalent, Some(id)).await;
                assert_eq!(pair(replay).await, created);
            }
            let sub = lnvps.get_subscription(created.1).await.unwrap();
            assert_eq!(sub.interval_type, lnvps_db::IntervalType::Hour);
            assert!(!sub.is_active && !sub.is_setup);
            let rows = (1, 1, 1, i64::from(is_custom), i64::from(id.is_some()));
            assert_eq!(catalogue.rows(account.user).await, rows);
            // The order itself spends nothing.
            let credit = lnvps.get_account_credit(account.user, "BTC").await.unwrap();
            assert_eq!(credit.balance, 10_000_001_000);
        }
        catalogue.cleanup().await;
    }
}
