//! E2E tests for the per-subscription lock on invoice requests.
//!
//! A lock taken here comes from another process than the API, so it stands in for
//! a second API process on the same database.

#[cfg(test)]
mod tests {
    use crate::client::*;
    use crate::db;
    use crate::lightning::extract_bolt11;
    use lnvps_db::{
        DbError, IntervalType, LNVpsDbBase, LNVpsDbMysql, LineItemType, Subscription,
        SubscriptionLineItem, SubscriptionPaymentLock, SubscriptionPaymentType, UserPaymentMethod,
    };
    use nostr::Keys;
    use reqwest::StatusCode;
    use serde_json::{Value, json};
    use sqlx::MySqlPool;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::task::JoinHandle;
    use tokio::time::{Instant, sleep, timeout};

    /// A new VM that was never paid for, and its owner.
    struct Order {
        pool: MySqlPool,
        db: LNVpsDbMysql,
        client: TestClient,
        user: u64,
        vm: db::SeededVm,
    }

    impl Order {
        async fn new() -> Self {
            let pool = db::connect().await.unwrap();
            let keys = Keys::generate();
            let user = db::ensure_user(&pool, &keys).await.unwrap();
            // The label names the OS image, which must be unique.
            let label = format!("e2e-invoice-lock-{:08x}", random_id() as u32);
            let vm = db::seed_standalone_vm(&pool, user, &label, "")
                .await
                .unwrap();
            sqlx::query("UPDATE subscription SET is_setup = 0, expires = NULL WHERE id = ?")
                .bind(vm.subscription_id)
                .execute(&pool)
                .await
                .unwrap();
            Self {
                pool,
                db: db::lnvps_db().await.unwrap(),
                client: user_client_with_keys(keys),
                user,
                vm,
            }
        }

        async fn lock(&self, subscription: u64) -> SubscriptionPaymentLock {
            self.db
                .lock_subscription_payments(subscription)
                .await
                .unwrap()
        }

        fn renew(&self, subscription: u64, method: &str) -> JoinHandle<reqwest::Response> {
            let client = self.client.clone();
            let path = format!("/api/v1/subscriptions/{subscription}/renew?method={method}");
            tokio::spawn(async move { client.get_auth(&path).await.unwrap() })
        }

        /// The payment ID and invoice of a successful Lightning request.
        async fn invoice(&self, request: JoinHandle<reqwest::Response>) -> (String, String) {
            let body = expect(request, StatusCode::OK).await;
            let id = body["data"]["id"].as_str().unwrap().to_string();
            (id, extract_bolt11(&body).unwrap())
        }

        /// Payments that are still open, and all payments.
        async fn payments(&self, subscription: u64) -> (i64, i64) {
            sqlx::query_as(
                "SELECT COUNT(IF(is_paid = 0 AND expires > NOW(), 1, NULL)), COUNT(*)
                 FROM subscription_payment WHERE subscription_id = ?",
            )
            .bind(subscription)
            .fetch_one(&self.pool)
            .await
            .unwrap()
        }

        /// The type and VM period of the only payment.
        async fn payment_terms(&self, subscription: u64) -> (SubscriptionPaymentType, Option<u64>) {
            sqlx::query_as(
                "SELECT payment_type, time_value FROM subscription_payment
                 WHERE subscription_id = ?",
            )
            .bind(subscription)
            .fetch_one(&self.pool)
            .await
            .unwrap()
        }

        /// Wait until `query` counts something.
        async fn wait_for(&self, query: &str) {
            timeout(Duration::from_secs(4), async {
                while sqlx::query_scalar::<_, i64>(query)
                    .fetch_one(&self.pool)
                    .await
                    .unwrap()
                    == 0
                {
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("nothing matched {query}"));
        }

        async fn cleanup(&self) {
            sqlx::query("DELETE FROM user_payment_method WHERE user_id = ?")
                .bind(self.user)
                .execute(&self.pool)
                .await
                .unwrap();
            // Subscriptions a test added keep the company from being deleted.
            let added: Vec<u64> =
                sqlx::query_scalar("SELECT id FROM subscription WHERE user_id = ? AND id <> ?")
                    .bind(self.user)
                    .bind(self.vm.subscription_id)
                    .fetch_all(&self.pool)
                    .await
                    .unwrap();
            for id in added {
                db::hard_delete_subscription(&self.pool, id).await.unwrap();
            }
            db::hard_delete_seeded_vm(&self.pool, &self.vm)
                .await
                .unwrap();
            self.pool.close().await;
        }
    }

    const LOCK_WAITERS: &str = "SELECT COUNT(*) FROM information_schema.PROCESSLIST
        WHERE DB = DATABASE() AND STATE = 'User lock'";
    const PAYMENT_WRITES: &str = "SELECT COUNT(*) FROM information_schema.PROCESSLIST
        WHERE DB = DATABASE() AND INFO LIKE 'INSERT INTO subscription_payment %'";
    /// How long a request waits for a taken lock, with a margin.
    const LOCK_WAIT: std::ops::Range<Duration> = Duration::from_secs(4)..Duration::from_secs(8);

    /// Run `checks` on a new order and remove it again, also when they fail.
    async fn with_order<F>(checks: impl FnOnce(Arc<Order>) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let order = Arc::new(Order::new().await);
        let result = tokio::spawn(checks(order.clone())).await;
        order.cleanup().await;
        if let Err(error) = result {
            std::panic::resume_unwind(error.into_panic());
        }
    }

    fn random_id() -> u64 {
        u64::from_be_bytes(db::rand_bytes32()[..8].try_into().unwrap()) >> 1
    }

    async fn expect(request: JoinHandle<reqwest::Response>, status: StatusCode) -> Value {
        let response = timeout(Duration::from_secs(10), request)
            .await
            .expect("the invoice request never got a reply")
            .unwrap();
        let body = assert_status(response, status).await.unwrap();
        serde_json::from_str(&body).unwrap()
    }

    fn is_busy(result: Result<SubscriptionPaymentLock, DbError>) -> bool {
        matches!(result, Err(DbError::SubscriptionPaymentBusy))
    }

    #[tokio::test]
    async fn overlapping_invoice_requests_share_one_pending_invoice() {
        with_order(overlap_checks).await;
    }

    async fn overlap_checks(order: Arc<Order>) {
        let id = order.vm.subscription_id;
        let lock = order.lock(id).await;
        let requests = [(); 2].map(|_| order.renew(id, "lightning"));
        order.wait_for(LOCK_WAITERS).await;
        // Let the other request arrive too.
        sleep(Duration::from_millis(500)).await;
        assert!(requests.iter().all(|request| !request.is_finished()));
        assert_eq!(order.payments(id).await, (0, 0));

        lock.release().await;
        let [first, second] = requests;
        let first = order.invoice(first).await;
        assert_eq!(order.invoice(second).await, first);
        assert_eq!(order.invoice(order.renew(id, "lightning")).await, first);
        assert_eq!(order.payments(id).await, (1, 1));

        // An expired invoice is not handed out again.
        sqlx::query("UPDATE subscription_payment SET expires = NOW() WHERE subscription_id = ?")
            .bind(id)
            .execute(&order.pool)
            .await
            .unwrap();
        let replacement = order.invoice(order.renew(id, "lightning")).await;
        assert_ne!(replacement.0, first.0);
        assert_ne!(replacement.1, first.1);
        assert_eq!(order.payments(id).await, (1, 2));
    }

    #[tokio::test]
    async fn the_lock_is_held_until_the_payment_is_stored() {
        with_order(payment_write_checks).await;
    }

    async fn payment_write_checks(order: Arc<Order>) {
        let id = order.vm.subscription_id;
        // Storing a payment needs its subscription row, so this holds the write.
        let mut row = order.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM subscription WHERE id = ? FOR UPDATE")
            .bind(id)
            .execute(&mut *row)
            .await
            .unwrap();
        let request = order.renew(id, "lightning");
        order.wait_for(PAYMENT_WRITES).await;

        let other_process = {
            let order = order.clone();
            tokio::spawn(async move { order.lock(id).await })
        };
        order.wait_for(LOCK_WAITERS).await;
        assert_eq!(order.payments(id).await, (0, 0));
        row.rollback().await.unwrap();

        // Whoever gets the lock next finds the payment.
        let lock = other_process.await.unwrap();
        assert_eq!(order.payments(id).await, (1, 1));
        lock.release().await;
        let invoice = order.invoice(request).await;
        assert_eq!(order.invoice(order.renew(id, "lightning")).await, invoice);
        assert_eq!(
            order.payment_terms(id).await.0,
            SubscriptionPaymentType::Purchase
        );
    }

    #[tokio::test]
    async fn an_invoice_request_gives_up_when_the_lock_stays_taken() {
        with_order(give_up_checks).await;
    }

    async fn give_up_checks(order: Arc<Order>) {
        let id = order.vm.subscription_id;
        let lock = order.lock(id).await;
        let started = Instant::now();
        assert_eq!(
            expect(
                order.renew(id, "lightning"),
                StatusCode::SERVICE_UNAVAILABLE
            )
            .await,
            json!({"error": "Payment requests are busy, please retry"})
        );
        assert!(LOCK_WAIT.contains(&started.elapsed()));
        assert_eq!(order.payments(id).await, (0, 0));

        lock.release().await;
        order.invoice(order.renew(id, "lightning")).await;
        assert_eq!(order.payments(id).await, (1, 1));
    }

    #[tokio::test]
    async fn saved_wallet_requests_skip_the_lock() {
        with_order(saved_wallet_checks).await;
    }

    async fn saved_wallet_checks(order: Arc<Order>) {
        let id = order.vm.subscription_id;
        let pending = order.invoice(order.renew(id, "lightning")).await;
        order
            .db
            .insert_user_payment_method(&UserPaymentMethod {
                user_id: order.user,
                provider: "nwc".into(),
                external_id: "not-a-wallet".into(),
                enabled: true,
                ..Default::default()
            })
            .await
            .unwrap();

        // Each request stores its own payment instead of returning the pending
        // one. Charging the wallet then fails, because it isn't a real one.
        let lock = order.lock(id).await;
        let request = timeout(Duration::from_secs(2), order.renew(id, "lightning"))
            .await
            .expect("a request from an account with a saved wallet waited for the lock");
        let body = assert_status(request.unwrap(), StatusCode::OK).await;
        let body: Value = serde_json::from_str(&body.unwrap()).unwrap();
        assert_ne!(body["data"]["id"].as_str().unwrap(), pending.0);
        assert_ne!(extract_bolt11(&body).unwrap(), pending.1);
        assert_eq!(order.payments(id).await, (2, 2));

        let charge = timeout(Duration::from_secs(2), order.renew(id, "nwc"))
            .await
            .expect("charging a saved wallet waited for the lock");
        assert_status(charge.unwrap(), StatusCode::INTERNAL_SERVER_ERROR)
            .await
            .unwrap();
        assert_eq!(order.payments(id).await, (3, 3));
        lock.release().await;
    }

    #[tokio::test]
    async fn renewals_without_a_vm_skip_the_lock() {
        with_order(no_vm_checks).await;
    }

    async fn no_vm_checks(order: Arc<Order>) {
        for subscription_type in [LineItemType::App, LineItemType::IpRange] {
            let name = subscription_type.to_string();
            let (id, _) = order
                .db
                .insert_subscription_with_line_items(
                    &Subscription {
                        id: 0,
                        user_id: order.user,
                        company_id: order.vm.company_id,
                        name: name.clone(),
                        description: None,
                        created: chrono::Utc::now(),
                        expires: None,
                        is_active: true,
                        is_setup: true,
                        currency: "BTC".into(),
                        interval_amount: 1,
                        interval_type: IntervalType::Month,
                        setup_fee: 0,
                        auto_renewal_enabled: false,
                        external_id: None,
                    },
                    vec![SubscriptionLineItem {
                        id: 0,
                        subscription_id: 0,
                        subscription_type,
                        name: name.clone(),
                        description: None,
                        amount: 100_000,
                        setup_amount: 0,
                        configuration: None,
                        deactivated_at: None,
                        parent_line_item_id: None,
                    }],
                )
                .await
                .unwrap();
            let lock = order.lock(id).await;
            let response = timeout(Duration::from_secs(2), order.renew(id, "lightning"))
                .await
                .unwrap_or_else(|_| panic!("{name} renewal waited for the lock"))
                .unwrap();
            assert_status(response, StatusCode::OK).await.unwrap();
            assert_eq!(order.payments(id).await, (1, 1));
            assert_eq!(
                order.payment_terms(id).await,
                (SubscriptionPaymentType::Renewal, None)
            );
            lock.release().await;
        }
    }

    #[tokio::test]
    async fn waiting_for_a_subscription_takes_no_lock_connection() {
        let db = db::lnvps_db().await.unwrap();
        let id = random_id();
        let first = db.lock_subscription_payments(id).await.unwrap();
        let waiters = [(); 3].map(|_| {
            let db = db.clone();
            tokio::spawn(async move {
                let started = Instant::now();
                let result = db.lock_subscription_payments(id).await;
                (result, started.elapsed())
            })
        });
        sleep(Duration::from_millis(200)).await;

        // One process has four lock connections, and only `first` uses one.
        let mut others = Vec::new();
        for other in 1..4 {
            others.push(db.lock_subscription_payments(id + other).await.unwrap());
        }
        for waiter in waiters {
            // A full pool would have turned them away after a second.
            let (result, waited) = waiter.await.unwrap();
            assert!(is_busy(result));
            assert!(LOCK_WAIT.contains(&waited));
        }
        first.release().await;
        db.lock_subscription_payments(id)
            .await
            .unwrap()
            .release()
            .await;
        for other in others {
            other.release().await;
        }
    }

    #[tokio::test]
    async fn a_dropped_lock_is_free_for_other_processes() {
        let db = db::lnvps_db().await.unwrap();
        let id = random_id();
        let mut held = Vec::new();
        for held_id in id..id + 4 {
            held.push(db.lock_subscription_payments(held_id).await.unwrap());
        }
        let started = Instant::now();
        assert!(is_busy(db.lock_subscription_payments(id + 4).await));
        assert!(started.elapsed() < Duration::from_secs(3));

        drop(held.pop().unwrap());
        let replacement = db.lock_subscription_payments(id + 4).await.unwrap();
        let other_process = db::lnvps_db().await.unwrap();
        for lock in [
            other_process
                .lock_subscription_payments(id + 3)
                .await
                .unwrap(),
            replacement,
        ]
        .into_iter()
        .chain(held)
        {
            lock.release().await;
        }
    }

    #[test]
    fn a_lock_dropped_outside_its_runtime_is_free() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let id = random_id();
        let db = runtime.block_on(db::lnvps_db()).unwrap();
        let lock = runtime.block_on(db.lock_subscription_payments(id)).unwrap();
        drop(lock);
        runtime.block_on(async {
            let other_process = db::lnvps_db().await.unwrap();
            let lock = other_process.lock_subscription_payments(id).await.unwrap();
            lock.release().await;
        });
    }
}
