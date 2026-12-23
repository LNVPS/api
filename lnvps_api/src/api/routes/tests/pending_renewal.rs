use std::borrow::Cow;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use chrono::Utc;
use futures::Stream;
use payments_rs::lightning::{
    AddInvoiceRequest, AddInvoiceResponse, InvoiceUpdate, LightningNode, PayInvoiceRequest,
    PayInvoiceResponse,
};
use sqlx::MySqlPool;
use sqlx::migrate::Migrator;
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

use lnvps_api_common::{
    ChannelWorkCommander, ExchangeRateService, MockExchangeRate, Ticker, VatClient, VmStateCache,
};
use lnvps_db::{
    DbError, IntervalType, LNVpsDbBase, LNVpsDbMysql, LineItemType, PaymentMethod, Subscription,
    SubscriptionLineItem, SubscriptionPayment, SubscriptionPaymentType,
};

use crate::mocks::{MockNode, MockOnChainProvider};
use crate::subscription::{RenewMode, SubscriptionHandler};

/// The project's Lightning double, holding its first invoice open until told.
#[derive(Default)]
struct HeldInvoice {
    node: MockNode,
    calls: AtomicUsize,
    first_entered: Notify,
    release_first: Notify,
}

#[async_trait]
impl LightningNode for HeldInvoice {
    async fn add_invoice(&self, request: AddInvoiceRequest) -> Result<AddInvoiceResponse> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.first_entered.notify_one();
            self.release_first.notified().await;
        }
        self.node.add_invoice(request).await
    }

    async fn cancel_invoice(&self, _: &[u8]) -> Result<()> {
        anyhow::bail!("Unexpected invoice cancellation")
    }

    async fn pay_invoice(&self, _: PayInvoiceRequest) -> Result<PayInvoiceResponse> {
        anyhow::bail!("Unexpected invoice payment")
    }

    async fn subscribe_invoices(
        &self,
        _: Option<Vec<u8>>,
    ) -> Result<Pin<Box<dyn Stream<Item = InvoiceUpdate> + Send>>> {
        anyhow::bail!("Unexpected invoice subscription")
    }
}

async fn seed_catalogue(db: &LNVpsDbMysql) -> Result<()> {
    const VPN_MIGRATION: i64 = 20260829160000;
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()",
    )
    .fetch_one(db.pool())
    .await?;
    ensure!(
        tables == 0,
        "The isolated renewal test needs a fresh schema"
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../lnvps_db/migrations");
    let migrations = Migrator::new(path.as_path()).await?;
    let prefix = Migrator {
        migrations: Cow::Owned(
            migrations
                .iter()
                .take_while(|m| m.version < VPN_MIGRATION)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    };
    db.migrate_with(&prefix).await?;
    // The historical VPN migration assumes this foreign key was named `2`.
    let fk: String = sqlx::query_scalar(
        "SELECT constraint_name FROM information_schema.key_column_usage
         WHERE table_schema = DATABASE() AND table_name = 'vpn_device'
           AND column_name = 'tunnel_id' AND referenced_table_name = 'tunnel'",
    )
    .fetch_one(db.pool())
    .await?;
    if fk != "2" {
        ensure!(
            fk.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "Unsafe fixture constraint name"
        );
        db.execute(&format!("ALTER TABLE vpn_device DROP FOREIGN KEY `{fk}`"))
            .await?;
        db.execute("ALTER TABLE vpn_device ADD CONSTRAINT `2` FOREIGN KEY (tunnel_id) REFERENCES tunnel (id)")
            .await?;
    }
    db.migrate().await?;

    sqlx::raw_sql(
        "INSERT INTO company (id, name, email, country_code, base_currency)
         VALUES (101, 'Local', 'billing@example.invalid', 'USA', 'EUR');
         INSERT INTO region (id, name, enabled, company_id) VALUES (101, 'Local', 1, 101);
         INSERT INTO vm_host (id, kind, region_id, name, ip, cpu, memory, enabled, api_token, cpu_arch)
         VALUES (101, 0, 101, 'local', 'http://127.0.0.1:1', 16, 17179869184, 1, '', 1);
         INSERT INTO vm_host_disk (host_id, name, size, kind, interface, enabled)
         VALUES (101, 'local-ssd', 1099511627776, 1, 0, 1);
         INSERT INTO ip_range (cidr, gateway, enabled, region_id, allocation_mode, use_full_range)
         VALUES ('192.0.2.0/26', '192.0.2.1', 1, 101, 1, 0),
                ('2001:db8:10::/64', '2001:db8:10::1', 1, 101, 1, 0);
         INSERT INTO vm_os_image (id, distribution, flavour, version, enabled, release_date, url, cpu_arch)
         VALUES (101, 1, 'local', '12', 1, UTC_TIMESTAMP(), 'http://127.0.0.1:1/image', 1);
         INSERT INTO vm_cost_plan (id, name, amount, currency, interval_amount, interval_type)
         VALUES (101, 'Local', 500, 'EUR', 1, 1);
         INSERT INTO vm_template (id, name, enabled, cpu, memory, disk_size, disk_type, disk_interface, cost_plan_id, region_id, cpu_arch)
         VALUES (101, 'Local', 1, 1, 1073741824, 10737418240, 1, 0, 101, 101, 1);",
    )
    .execute(db.pool())
    .await?;
    Ok(())
}

async fn handler(
    db: Arc<LNVpsDbMysql>,
    lightning: Arc<dyn LightningNode>,
) -> Result<SubscriptionHandler> {
    let rates = Arc::new(MockExchangeRate::new());
    rates.set_rate(Ticker::btc_rate("EUR")?, 100_000.0).await;
    SubscriptionHandler::new(
        crate::settings::mock_settings(),
        db,
        lightning,
        Arc::new(MockOnChainProvider::default()),
        None,
        rates,
        VatClient::with_urls("http://127.0.0.1:1/rates", "http://127.0.0.1:1/validate"),
        Arc::new(ChannelWorkCommander::new()),
        VmStateCache::new(),
    )
}

async fn pending_count(db: &LNVpsDbMysql, subscription_id: u64) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM subscription_payment WHERE subscription_id = ? AND is_paid = 0 AND expires > NOW()",
    )
    .bind(subscription_id)
    .fetch_one(db.pool())
    .await?)
}

/// The invoice request exactly as both renewal routes make it.
async fn request(
    handler: SubscriptionHandler,
    subscription_id: u64,
    method: PaymentMethod,
    mode: RenewMode,
) -> Result<SubscriptionPayment> {
    handler
        .renew_subscription_with_discount(subscription_id, method, 1, mode, None)
        .await
}

async fn lock_waiters(db: &LNVpsDbMysql) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.processlist WHERE DB = DATABASE() AND STATE = 'User lock'",
    )
    .fetch_one(db.pool())
    .await?)
}

async fn wait_for_lock(db: &LNVpsDbMysql) -> Result<()> {
    timeout(Duration::from_secs(10), async {
        while lock_waiters(db).await? == 0 {
            sleep(Duration::from_millis(10)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

/// `url` with its database path replaced by `name`, keeping the server and
/// any connection options.
fn with_database(url: &str, name: &str) -> Result<String> {
    ensure!(
        !url.contains('#'),
        "LNVPS_TEST_DATABASE_URL must not contain a fragment"
    );
    let (scheme, rest) = url
        .split_once("://")
        .context("LNVPS_TEST_DATABASE_URL is not a URL")?;
    let (location, options) = rest.split_once('?').unwrap_or((rest, ""));
    let (server, _) = location
        .split_once('/')
        .context("LNVPS_TEST_DATABASE_URL has no database path")?;
    let options = if options.is_empty() {
        String::new()
    } else {
        format!("?{options}")
    };
    Ok(format!("{scheme}://{server}/{name}{options}"))
}

async fn with_renewal_database<F>(checks: impl FnOnce(String) -> F) -> Result<()>
where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let Ok(url) = std::env::var("LNVPS_TEST_DATABASE_URL") else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return Ok(());
    };
    let name = format!("pending_renewal_test_{}", Uuid::new_v4().simple());
    let schema_url = with_database(&url, &name)?;
    let server = MySqlPool::connect(&url).await?;
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&server)
        .await?;
    // Run the checks as their own task so the schema is dropped whether they
    // pass, fail or panic.
    let outcome = tokio::spawn(checks(schema_url)).await;
    sqlx::query(&format!("DROP DATABASE {name}"))
        .execute(&server)
        .await?;
    server.close().await;
    match outcome {
        Ok(result) => result,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

#[tokio::test]
async fn overlapping_invoice_requests_share_one_pending_invoice() -> Result<()> {
    with_renewal_database(overlap_checks).await
}

async fn overlap_checks(url: String) -> Result<()> {
    // Two independent pools stand in for two API processes on one database.
    let first_db = Arc::new(LNVpsDbMysql::new(&url).await?);
    let second_db = Arc::new(LNVpsDbMysql::new(&url).await?);
    seed_catalogue(&first_db).await?;
    let lightning = Arc::new(HeldInvoice::default());
    let first_handler = handler(first_db.clone(), lightning.clone()).await?;
    let second_handler = handler(second_db.clone(), lightning.clone()).await?;
    let user_id = first_db.upsert_user(&rand::random()).await?;
    let ssh_key_id = first_db
        .insert_user_ssh_key(&lnvps_db::UserSshKey {
            user_id,
            name: "fixture".into(),
            key_data: "fixture".into(),
            ..Default::default()
        })
        .await?;
    let vm = first_handler
        .vm_provisioner()
        .provision(user_id, 101, 101, ssh_key_id, None)
        .await?;
    let subscription_id = first_db
        .get_subscription_line_item(vm.subscription_line_item_id)
        .await?
        .subscription_id;
    let interactive = RenewMode::default();

    // Overlap: the first arrival is inside the gateway call when the second
    // arrives. The second either finishes on its own or waits on the lock.
    let first = tokio::spawn(request(
        first_handler,
        subscription_id,
        PaymentMethod::Lightning,
        interactive.clone(),
    ));
    timeout(Duration::from_secs(10), lightning.first_entered.notified()).await?;
    let mut second = tokio::spawn(request(
        second_handler.clone(),
        subscription_id,
        PaymentMethod::Lightning,
        interactive.clone(),
    ));
    let finished_second = tokio::select! {
        result = &mut second => Some(result??),
        result = wait_for_lock(&second_db) => { result?; None },
    };
    lightning.release_first.notify_one();
    let first = timeout(Duration::from_secs(10), first).await???;
    let second = match finished_second {
        Some(payment) => payment,
        None => timeout(Duration::from_secs(10), second).await???,
    };
    assert_eq!(
        pending_count(&first_db, subscription_id).await?,
        1,
        "overlap created more than one pending payment"
    );
    ensure!(
        first.id == second.id && first.external_data == second.external_data,
        "Overlapping replies must contain the same invoice"
    );
    assert_eq!(lightning.calls.load(Ordering::SeqCst), 1);

    // A sequential repeat also gets the same invoice.
    let repeat = request(
        second_handler.clone(),
        subscription_id,
        PaymentMethod::Lightning,
        interactive.clone(),
    )
    .await?;
    ensure!(
        repeat.id == first.id,
        "A sequential repeat created another invoice"
    );
    assert_eq!(lightning.calls.load(Ordering::SeqCst), 1);

    // Control: after expiry a request creates a new invoice.
    sqlx::query("UPDATE subscription_payment SET expires = NOW() WHERE id = ?")
        .bind(&first.id)
        .execute(first_db.pool())
        .await?;
    let replacement = request(
        second_handler.clone(),
        subscription_id,
        PaymentMethod::Lightning,
        interactive.clone(),
    )
    .await?;
    ensure!(
        replacement.id != first.id && replacement.external_data != first.external_data,
        "Expired invoice was reused"
    );
    assert_eq!(pending_count(&first_db, subscription_id).await?, 1);
    assert_eq!(lightning.calls.load(Ordering::SeqCst), 2);

    // Control: saved-method requests (a saved card, as `method=saved`
    // resolves, and a saved Lightning wallet) keep the unchanged path. With
    // this subscription's payment lock held elsewhere they neither wait for
    // the lock nor get the pending interactive invoice.
    let lock_name = "SHA1(CONCAT(DATABASE(), ':subscription-payment:', ?))";
    let mut blocker = first_db.pool().acquire().await?;
    let locked: i64 = sqlx::query_scalar(&format!("SELECT GET_LOCK({lock_name}, 1)"))
        .bind(subscription_id)
        .fetch_one(&mut *blocker)
        .await?;
    assert_eq!(locked, 1);
    for (method, mode) in [
        (PaymentMethod::Revolut, RenewMode::Saved { method_id: None }),
        (
            PaymentMethod::Lightning,
            RenewMode::Saved { method_id: None },
        ),
    ] {
        let saved = timeout(
            Duration::from_secs(2),
            request(second_handler.clone(), subscription_id, method, mode),
        )
        .await
        .context("A saved-method request waited for the invoice lock")?;
        match saved {
            Ok(payment) => assert_ne!(payment.id, replacement.id),
            Err(error) => ensure!(
                !matches!(
                    error.downcast_ref::<DbError>(),
                    Some(DbError::SubscriptionPaymentBusy)
                ),
                "A saved-method request attempted to acquire the invoice lock"
            ),
        }
        assert_eq!(lock_waiters(&first_db).await?, 0);
    }
    let released: i64 = sqlx::query_scalar(&format!("SELECT RELEASE_LOCK({lock_name})"))
        .bind(subscription_id)
        .fetch_one(&mut *blocker)
        .await?;
    assert_eq!(released, 1);
    Ok(())
}

#[tokio::test]
async fn non_vm_renewals_bypass_a_held_invoice_lock() -> Result<()> {
    with_renewal_database(|url| async move {
        let db = Arc::new(LNVpsDbMysql::new(&url).await?);
        seed_catalogue(&db).await?;
        let other_db = LNVpsDbMysql::new(&url).await?;
        let handler = handler(db.clone(), Arc::new(MockNode::default())).await?;
        let user_id = db.upsert_user(&rand::random()).await?;

        for subscription_type in [LineItemType::App, LineItemType::IpRange] {
            let name = subscription_type.to_string();
            let (id, _) = db
                .insert_subscription_with_line_items(
                    &Subscription {
                        id: 0,
                        user_id,
                        company_id: 101,
                        name: name.clone(),
                        description: None,
                        created: Utc::now(),
                        expires: None,
                        is_active: true,
                        is_setup: true,
                        currency: "EUR".into(),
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
                        amount: 500,
                        setup_amount: 0,
                        configuration: None,
                        deactivated_at: None,
                        parent_line_item_id: None,
                    }],
                )
                .await?;
            let lock = other_db.lock_subscription_payments(id).await?;
            let payment = timeout(
                Duration::from_secs(2),
                request(
                    handler.clone(),
                    id,
                    PaymentMethod::Lightning,
                    RenewMode::default(),
                ),
            )
            .await;
            lock.release().await;
            let payment = payment
                .with_context(|| format!("{name} renewal waited for the invoice lock"))??;
            assert_eq!(payment.payment_type, SubscriptionPaymentType::Renewal);
            assert_eq!(payment.time_value, None);
            assert_eq!(pending_count(&db, id).await?, 1);
        }
        Ok(())
    })
    .await
}
