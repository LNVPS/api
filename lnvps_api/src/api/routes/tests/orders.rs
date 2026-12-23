use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::middleware;
use axum::response::Response;
use base64::Engine;
use nostr::{EventBuilder, JsonUtil, Keys, Kind, Tag};
use serde_json::{Value, json};
use sqlx::{MySql, MySqlPool, Transaction};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use tower::ServiceExt;
use uuid::Uuid;

use lnvps_api_common::{
    MockDb, WorkCommander, WorkJob, WorkJobMessage, nip98_payload_middleware, payload_hash,
};
use lnvps_db::{IntervalType, LNVpsDbBase, LNVpsDbMysql, UserSshKey, VmHistoryActionType};

use super::{MAX_KEYED_VM_ORDERS_PER_ACCOUNT, mock_router_state};

const CATALOGUE_BASE: u64 = 70_000;
const STANDARD: &str = "/api/v1/vm";
const CUSTOM: &str = "/api/v1/vm/custom-template";
type OrderRows = (i64, i64, i64, i64, i64, i64);

struct Fixture {
    db: Arc<LNVpsDbMysql>,
    pool: MySqlPool,
    url: String,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let url = std::env::var("LNVPS_TEST_DATABASE_URL").ok()?;
        let pool = MySqlPool::connect(&url).await.unwrap();
        let name = format!("vm_order_test_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let (base, _) = url.rsplit_once('/').unwrap();
        let url = format!("{base}/{name}");
        let db = Arc::new(LNVpsDbMysql::new(&url).await.unwrap());
        db.migrate().await.unwrap();
        let pool = MySqlPool::connect(&url).await.unwrap();
        let key_columns: Vec<String> = sqlx::query_scalar(
            "SELECT column_name FROM information_schema.statistics
             WHERE table_schema = DATABASE() AND table_name = 'vm_order_identity'
               AND index_name = 'PRIMARY'
             ORDER BY seq_in_index",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(key_columns, ["user_id", "order_id"]);

        for sql in [
            "INSERT INTO company (id, name, email, country_code, base_currency)
             VALUES (70001, 'Test company', 'catalogue@example.invalid', 'USA', 'EUR')",
            "INSERT INTO region (id, name, enabled, company_id) VALUES (70001, 'Test region', 1, 70001)",
            "INSERT INTO vm_host (id, kind, region_id, name, ip, cpu, memory, enabled, api_token, cpu_arch)
             VALUES (70001, 0, 70001, 'test-host', 'http://127.0.0.1:9', 32, 68719476736, 1, '', 1)",
            "INSERT INTO vm_host_disk (id, host_id, name, size, kind, interface, enabled)
             VALUES (70001, 70001, 'test-disk', 1099511627776, 1, 0, 1)",
            "INSERT INTO ip_range (cidr, gateway, enabled, region_id, allocation_mode, use_full_range)
             VALUES ('192.0.2.0/26', '192.0.2.1', 1, 70001, 1, 0),
                    ('2001:db8::/64', '2001:db8::1', 1, 70001, 1, 0)",
            "INSERT INTO vm_os_image (id, distribution, flavour, version, enabled, release_date, url, cpu_arch)
             VALUES (70001, 1, 'test', '12', 1, UTC_TIMESTAMP(), 'https://example.invalid/image', 1)",
            "INSERT INTO vm_cost_plan (id, name, amount, currency, interval_amount, interval_type)
             VALUES (70001, 'Monthly', 500, 'EUR', 1, 1), (70002, 'Hourly', 500, 'EUR', 1, 3)",
            "INSERT INTO vm_template
                (id, name, enabled, cpu, memory, disk_size, disk_type, disk_interface, cost_plan_id, region_id, cpu_arch)
             VALUES (70001, 'Basic', 1, 1, 1073741824, 10737418240, 1, 0, 70001, 70001, 1),
                    (70002, 'Larger', 1, 2, 2147483648, 21474836480, 1, 0, 70001, 70001, 1),
                    (70003, 'Hourly', 1, 1, 1073741824, 10737418240, 1, 0, 70002, 70001, 1)",
            "INSERT INTO vm_custom_pricing
                (id, name, enabled, region_id, currency, cpu_cost, memory_cost, ip4_cost, ip6_cost, interval_type)
             VALUES (70001, 'Custom monthly', 1, 70001, 'EUR', 210, 50, 60, 10, 1),
                    (70002, 'Custom hourly', 1, 70001, 'EUR', 210, 50, 60, 10, 3)",
            "INSERT INTO vm_custom_pricing_disk (pricing_id, kind, interface, cost)
             VALUES (70001, 1, 0, 20), (70002, 1, 0, 20)",
        ] {
            sqlx::query(sql)
                .execute(&pool)
                .await
                .unwrap_or_else(|error| panic!("seeding {}: {error}", sql.split_whitespace().nth(2).unwrap()));
        }

        Some(Self { db, pool, url })
    }

    async fn cleanup(self) {
        let (_, name) = self.url.rsplit_once('/').unwrap();
        sqlx::query(&format!("DROP DATABASE {name}"))
            .execute(&self.pool)
            .await
            .unwrap();
        self.pool.close().await;
    }

    async fn client(&self) -> Router {
        let db = Arc::new(LNVpsDbMysql::new(&self.url).await.unwrap());
        super::super::routes()
            .with_state(mock_router_state(db).await)
            .layer(middleware::from_fn(nip98_payload_middleware))
    }

    async fn account(&self) -> (Keys, u64, u64) {
        let keys = Keys::generate();
        let user_id = self
            .db
            .upsert_user(&keys.public_key().to_bytes())
            .await
            .unwrap();
        let key_id = self
            .db
            .insert_user_ssh_key(&UserSshKey {
                id: 0,
                user_id,
                name: "test".into(),
                created: Default::default(),
                key_data: "ssh-rsa AAA==".into(),
            })
            .await
            .unwrap();
        (keys, user_id, key_id)
    }

    async fn hold_order(&self, user: u64, id: Uuid) -> (Transaction<'static, MySql>, u64) {
        let mut tx = self.pool.begin().await.unwrap();
        let connection = sqlx::query_scalar("SELECT CAST(CONNECTION_ID() AS UNSIGNED)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO vm_order_identity (user_id, order_id, request_digest)
             VALUES (?, ?, ?)",
        )
        .bind(user)
        .bind(id.as_bytes().as_slice())
        .bind([0u8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        (tx, connection)
    }

    async fn wait_for_claims(&self, connection: u64, count: i64) {
        timeout(Duration::from_secs(5), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(DISTINCT w.requesting_trx_id)
                     FROM information_schema.INNODB_LOCK_WAITS w
                     JOIN information_schema.INNODB_TRX t ON t.trx_id = w.blocking_trx_id
                     WHERE t.trx_mysql_thread_id = ?",
                )
                .bind(connection)
                .fetch_one(&self.pool)
                .await
                .unwrap();
                if waiting == count {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("claims never reached the locked order");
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

    async fn rows(&self) -> OrderRows {
        sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM vm),
                    (SELECT COUNT(*) FROM subscription),
                    (SELECT COUNT(*) FROM subscription_line_item),
                    (SELECT COUNT(*) FROM vm_custom_template),
                    (SELECT COUNT(*) FROM vm_order_identity),
                    (SELECT COUNT(*) FROM subscription_payment)",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn committed_pair(&self, user: u64, order_id: Uuid) -> (u64, u64) {
        sqlx::query_as(
            "SELECT vm_id, subscription_id FROM vm_order_identity WHERE user_id = ? AND order_id = ?",
        )
        .bind(user)
        .bind(order_id.as_bytes().as_slice())
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn assert_linked(&self, pair: (u64, u64), user: u64, custom: bool) {
        let vm = self.db.get_vm(pair.0).await.unwrap();
        let sub = self
            .db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await
            .unwrap();
        assert_eq!((vm.user_id, sub.user_id, sub.id), (user, user, pair.1));
        if custom {
            let template: u64 =
                sqlx::query_scalar("SELECT id FROM vm_custom_template WHERE id = ?")
                    .bind(vm.custom_template_id.unwrap())
                    .fetch_one(&self.pool)
                    .await
                    .unwrap();
            assert_eq!(Some(template), vm.custom_template_id);
        } else {
            assert!(vm.template_id.is_some());
            assert!(vm.custom_template_id.is_none());
        }
    }
}

fn standard(key: u64, template: u64) -> Value {
    json!({"template_id": CATALOGUE_BASE + template, "image_id": CATALOGUE_BASE + 1, "ssh_key_id": key})
}

fn custom(key: u64, pricing: u64) -> Value {
    json!({
        "pricing_id": CATALOGUE_BASE + pricing, "image_id": CATALOGUE_BASE + 1, "ssh_key_id": key,
        "cpu": 1, "memory": 1_u64 << 30, "disk": 10_u64 << 30,
        "disk_type": "ssd", "disk_interface": "sata", "cpu_arch": "x86_64"
    })
}

async fn submit(
    router: &Router,
    keys: &Keys,
    path: &str,
    payload: Value,
    order_id: Option<Uuid>,
) -> Response {
    router
        .clone()
        .oneshot(order_request(keys, path, payload, order_id, true))
        .await
        .unwrap()
}

fn order_request(
    keys: &Keys,
    path: &str,
    mut payload: Value,
    order_id: Option<Uuid>,
    sign_payload: bool,
) -> Request<Body> {
    if let Some(id) = order_id {
        payload["order_id"] = json!(id.to_string());
    }
    let body = serde_json::to_vec(&payload).unwrap();
    let mut tags = vec![
        Tag::parse(["u", &format!("http://localhost{path}")]).unwrap(),
        Tag::parse(["method", "POST"]).unwrap(),
        Tag::parse(["nonce", &Uuid::new_v4().to_string()]).unwrap(),
    ];
    if sign_payload {
        tags.push(Tag::parse(["payload", &payload_hash(&body)]).unwrap());
    }
    let event = EventBuilder::new(Kind::HttpAuth, "")
        .tags(tags)
        .sign_with_keys(keys)
        .unwrap();
    let auth = base64::engine::general_purpose::STANDARD.encode(event.as_json());
    Request::post(path)
        .header(header::AUTHORIZATION, format!("Nostr {auth}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

async fn expect(response: Response, status: StatusCode) -> Value {
    let actual = response.status();
    let body = to_bytes(response.into_body(), 65536).await.unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(actual, status, "{body}");
    body
}

async fn pair(response: Response) -> (u64, u64) {
    let value = expect(response, StatusCode::OK).await;
    (
        value["data"]["id"].as_u64().unwrap(),
        value["data"]["subscription_id"].as_u64().unwrap(),
    )
}

fn with_orders(before: OrderRows, orders: i64, keyed: i64, custom: bool) -> OrderRows {
    let (vms, subscriptions, items, templates, identities, payments) = before;
    (
        vms + orders,
        subscriptions + orders,
        items + orders,
        templates + orders * i64::from(custom),
        identities + keyed,
        payments,
    )
}

#[tokio::test]
async fn keyed_nip98_order_requires_signed_payload_before_creating_rows() {
    let db = Arc::new(MockDb::default());
    let router = super::super::routes()
        .with_state(mock_router_state(db.clone()).await)
        .layer(middleware::from_fn(nip98_payload_middleware));
    let before = (
        db.users.lock().await.len(),
        db.vms.lock().await.len(),
        db.subscriptions.lock().await.len(),
        db.subscription_line_items.lock().await.len(),
        db.custom_template.lock().await.len(),
    );
    let keys = Keys::generate();
    for (path, body) in [(STANDARD, standard(1, 1)), (CUSTOM, custom(1, 1))] {
        let request = order_request(&keys, path, body, Some(Uuid::new_v4()), false);
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(
            expect(response, StatusCode::UNAUTHORIZED).await,
            json!({"error": "A signed payload is required for order_id"})
        );
    }
    assert_eq!(
        before,
        (
            db.users.lock().await.len(),
            db.vms.lock().await.len(),
            db.subscriptions.lock().await.len(),
            db.subscription_line_items.lock().await.len(),
            db.custom_template.lock().await.len(),
        )
    );
}

#[tokio::test]
async fn concurrent_claims_retry_after_the_initial_claim_rolls_back() {
    let Some(fixture) = Fixture::new().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let (keys, user, key) = fixture.account().await;
    let order_id = Uuid::new_v4();
    let before = fixture.rows().await;
    let deadlocks = fixture.deadlocks().await;
    let (initial, connection) = fixture.hold_order(user, order_id).await;
    let mut waiters = Vec::new();
    for router in [fixture.client().await, fixture.client().await] {
        let keys = keys.clone();
        waiters.push(tokio::spawn(async move {
            submit(&router, &keys, STANDARD, standard(key, 1), Some(order_id)).await
        }));
    }

    fixture.wait_for_claims(connection, 2).await;
    initial.rollback().await.unwrap();
    for waiter in waiters {
        let response = timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            pair(response).await,
            fixture.committed_pair(user, order_id).await
        );
    }
    assert!(fixture.deadlocks().await > deadlocks);
    assert_eq!(fixture.rows().await, with_orders(before, 1, 1, false));
    fixture.cleanup().await;
}

struct PausedOrderAlert {
    started: Mutex<Option<oneshot::Sender<String>>>,
    resume: Mutex<Option<oneshot::Receiver<()>>>,
}

#[async_trait]
impl WorkCommander for PausedOrderAlert {
    async fn send(&self, job: WorkJob) -> anyhow::Result<String> {
        let WorkJob::SendAdminNotification { message, .. } = job else {
            panic!("expected a suspicious order alert");
        };
        let resume = self.resume.lock().unwrap().take().unwrap();
        self.started
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .send(message)
            .unwrap();
        resume.await?;
        Ok("alert".into())
    }

    async fn recv(&self) -> anyhow::Result<Vec<WorkJobMessage>> {
        unreachable!()
    }

    async fn ack(&self, _id: &str) -> anyhow::Result<()> {
        unreachable!()
    }
}

#[tokio::test]
async fn committed_order_keeps_its_alert_and_history_after_disconnect() {
    let Some(fixture) = Fixture::new().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let (keys, user, key) = fixture.account().await;
    let mut account = fixture.db.get_user(user).await.unwrap();
    account.email = "test@mail.tm".into();
    fixture.db.update_user(&account).await.unwrap();
    sqlx::query("UPDATE vm_template SET cpu = 16 WHERE id = ?")
        .bind(CATALOGUE_BASE + 1)
        .execute(&fixture.pool)
        .await
        .unwrap();

    let (started, alert) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    let mut state = mock_router_state(fixture.db.clone()).await;
    state.work_sender = Arc::new(PausedOrderAlert {
        started: Mutex::new(Some(started)),
        resume: Mutex::new(Some(paused)),
    });
    let router = super::super::routes()
        .with_state(state)
        .layer(middleware::from_fn(nip98_payload_middleware));
    let order_id = Uuid::new_v4();
    let mut request = Box::pin(submit(
        &router,
        &keys,
        STANDARD,
        standard(key, 1),
        Some(order_id),
    ));
    let message = timeout(Duration::from_secs(5), async {
        tokio::select! {
            message = alert => message.unwrap(),
            response = &mut request => panic!("order replied before the alert: {}", response.status()),
        }
    })
    .await
    .expect("committed order never started its alert");
    let created = fixture.committed_pair(user, order_id).await;
    assert!(message.contains(&format!("ordered VM {}", created.0)));
    assert!(
        fixture
            .db
            .list_vm_history(created.0)
            .await
            .unwrap()
            .is_empty()
    );

    drop(request);
    resume
        .send(())
        .expect("disconnect cancelled the post-commit task");
    let history = timeout(Duration::from_secs(5), async {
        loop {
            let history = fixture.db.list_vm_history(created.0).await.unwrap();
            if !history.is_empty() {
                break history;
            }
        }
    })
    .await
    .expect("the order history was never recorded");
    assert_eq!(history.len(), 1);
    assert!(matches!(
        history[0].action_type,
        VmHistoryActionType::Created
    ));

    let replay = submit(&router, &keys, STANDARD, standard(key, 1), Some(order_id)).await;
    assert_eq!(pair(replay).await, created);
    assert_eq!(
        fixture.db.list_vm_history(created.0).await.unwrap().len(),
        1
    );
    fixture.cleanup().await;
}

#[tokio::test]
async fn one_account_at_its_claim_cap_leaves_room_for_another_account() {
    let Some(fixture) = Fixture::new().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let (keys, user, key) = fixture.account().await;
    let (other, other_user, other_key) = fixture.account().await;
    let order_id = Uuid::new_v4();
    let before = fixture.rows().await;
    let (initial, connection) = fixture.hold_order(user, order_id).await;
    let router = fixture.client().await;
    let mut waiters = Vec::new();
    for _ in 0..MAX_KEYED_VM_ORDERS_PER_ACCOUNT {
        let router = router.clone();
        let keys = keys.clone();
        waiters.push(tokio::spawn(async move {
            submit(&router, &keys, STANDARD, standard(key, 1), Some(order_id)).await
        }));
    }

    fixture
        .wait_for_claims(connection, MAX_KEYED_VM_ORDERS_PER_ACCOUNT as i64)
        .await;
    let response = timeout(
        Duration::from_secs(5),
        submit(&router, &keys, STANDARD, standard(key, 1), Some(order_id)),
    )
    .await
    .unwrap();
    assert_eq!(
        expect(response, StatusCode::TOO_MANY_REQUESTS).await,
        json!({"error": "Too many concurrent VM orders for this account. Try again shortly."})
    );
    let other_order = timeout(
        Duration::from_secs(5),
        submit(
            &router,
            &other,
            STANDARD,
            standard(other_key, 1),
            Some(order_id),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        pair(other_order).await,
        fixture.committed_pair(other_user, order_id).await
    );
    assert_eq!(fixture.rows().await, with_orders(before, 1, 1, false));

    initial.rollback().await.unwrap();
    for waiter in waiters {
        let response = timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            pair(response).await,
            fixture.committed_pair(user, order_id).await
        );
    }
    assert_eq!(fixture.rows().await, with_orders(before, 2, 2, false));
    fixture.cleanup().await;
}

#[tokio::test]
async fn catalogue_advertises_order_ids_and_both_create_routes_replay() {
    let Some(fixture) = Fixture::new().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let router = fixture.client().await;
    let response = router
        .clone()
        .oneshot(
            Request::get("/api/v1/vm/templates")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let catalogue = expect(response, StatusCode::OK).await;
    assert_eq!(catalogue["data"]["honours_order_id"], json!(true));

    let (owner, _, key) = fixture.account().await;
    for (path, payload, is_custom) in [
        (STANDARD, standard(key, 1), false),
        (CUSTOM, custom(key, 1), true),
    ] {
        let before = fixture.rows().await;
        let id = Uuid::new_v4();
        let original = pair(submit(&router, &owner, path, payload.clone(), Some(id)).await).await;
        let replay = pair(submit(&router, &owner, path, payload, Some(id)).await).await;
        assert_eq!(replay, original);
        assert_eq!(fixture.rows().await, with_orders(before, 1, 1, is_custom));
    }
    fixture.cleanup().await;
}

#[tokio::test]
async fn keyed_create_replays_after_discard_and_separates_accounts_and_routes() {
    let Some(fixture) = Fixture::new().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    for (path, other_path, is_custom) in [(STANDARD, CUSTOM, false), (CUSTOM, STANDARD, true)] {
        let starting_rows = fixture.rows().await;
        let (owner, user, key) = fixture.account().await;
        let (other, other_user, other_key) = fixture.account().await;
        let order_id = Uuid::new_v4();
        let body = |key| {
            if is_custom {
                custom(key, 1)
            } else {
                standard(key, 1)
            }
        };
        let first = fixture.client().await;
        let unused = submit(&first, &owner, path, body(key), Some(order_id)).await;
        assert_eq!(unused.status(), StatusCode::OK);
        let created = fixture.committed_pair(user, order_id).await;
        drop(unused);
        drop(first);

        let next = fixture.client().await;
        let replay = submit(&next, &owner, path, body(key), Some(order_id)).await;
        assert_eq!(pair(replay).await, created);
        fixture.assert_linked(created, user, is_custom).await;
        let one_order = with_orders(starting_rows, 1, 1, is_custom);
        assert_eq!(fixture.rows().await, one_order);

        let (changed, other_body) = if is_custom {
            let mut changed = custom(key, 1);
            changed["cpu"] = json!(2);
            (changed, standard(key, 1))
        } else {
            (standard(key, 2), custom(key, 1))
        };
        for (path, changed) in [(path, changed), (other_path, other_body)] {
            let response = submit(&next, &owner, path, changed, Some(order_id)).await;
            assert_eq!(
                expect(response, StatusCode::CONFLICT).await,
                json!({"error": "order_id has already been used"})
            );
            assert_eq!(fixture.rows().await, one_order);
        }

        let second = submit(&next, &other, path, body(other_key), Some(order_id)).await;
        let second_pair = pair(second).await;
        assert_ne!(created, second_pair);
        assert_eq!(
            fixture.committed_pair(other_user, order_id).await,
            second_pair
        );
        assert_eq!(fixture.committed_pair(user, order_id).await, created);
        fixture
            .assert_linked(second_pair, other_user, is_custom)
            .await;
        assert_eq!(
            fixture.rows().await,
            with_orders(starting_rows, 2, 2, is_custom)
        );

        let legacy_one = pair(submit(&next, &owner, path, body(key), None).await).await;
        fixture.assert_linked(legacy_one, user, is_custom).await;
        assert_eq!(
            fixture.rows().await,
            with_orders(starting_rows, 3, 2, is_custom)
        );
        let legacy_two = pair(submit(&next, &owner, path, body(key), None).await).await;
        fixture.assert_linked(legacy_two, user, is_custom).await;
        assert_ne!(legacy_one, legacy_two);
        assert_eq!(
            fixture.rows().await,
            with_orders(starting_rows, 4, 2, is_custom)
        );
    }
    fixture.cleanup().await;
}

#[tokio::test]
async fn hourly_keyed_quote_rolls_back_both_routes_and_allows_funded_retry() {
    let Some(fixture) = Fixture::new().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let router = fixture.client().await;
    for (path, is_custom) in [(STANDARD, false), (CUSTOM, true)] {
        let (owner, user, key) = fixture.account().await;
        let payload = if is_custom {
            custom(key, 2)
        } else {
            standard(key, 3)
        };
        let order_id = Uuid::new_v4();
        let before = fixture.rows().await;
        fixture
            .db
            .adjust_account_credit(user, "BTC", 1000, "test credit", None)
            .await
            .unwrap();
        fixture
            .db
            .set_account_credit_auto_apply(user, true)
            .await
            .unwrap();
        let refusal = expect(
            submit(&router, &owner, path, payload.clone(), Some(order_id)).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert!(refusal["error"].as_str().unwrap().contains("Hourly plans"));
        assert_eq!(fixture.rows().await, before, "refused {path}");

        fixture
            .db
            .adjust_account_credit(user, "BTC", 10_000_000_000, "test credit", None)
            .await
            .unwrap();
        let credit = fixture
            .db
            .get_account_credit(user, "BTC")
            .await
            .unwrap()
            .balance;
        let created =
            pair(submit(&router, &owner, path, payload.clone(), Some(order_id)).await).await;
        assert_eq!(fixture.committed_pair(user, order_id).await, created);
        fixture.assert_linked(created, user, is_custom).await;
        let sub = fixture.db.get_subscription(created.1).await.unwrap();
        assert_eq!(sub.interval_type, IntervalType::Hour);
        assert!(!sub.is_active && !sub.is_setup);
        let expected = with_orders(before, 1, 1, is_custom);
        assert_eq!(fixture.rows().await, expected);

        if is_custom {
            let mut equivalent = payload.clone();
            equivalent["cpu_arch"] = json!("amd64");
            assert_eq!(
                pair(submit(&router, &owner, path, equivalent, Some(order_id)).await).await,
                created
            );
        } else {
            assert_eq!(
                pair(submit(&router, &owner, path, payload, Some(order_id)).await).await,
                created
            );
        }
        assert_eq!(fixture.rows().await, expected);
        assert_eq!(
            fixture
                .db
                .get_account_credit(user, "BTC")
                .await
                .unwrap()
                .balance,
            credit
        );
    }
    drop(router);
    fixture.cleanup().await;
}
