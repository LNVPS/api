use chrono::{Duration, Utc};
use lnvps_db::{
    AccountCreditDebit, EncryptedString, IntervalType, LNVpsDbBase, LNVpsDbMysql, LineItemType,
    PaymentMethod, Subscription, SubscriptionLineItem, SubscriptionPayment,
    SubscriptionPaymentType,
};
use sqlx::Executor;
use sqlx::mysql::MySqlPoolOptions;

const MONTH: u64 = 30 * 86_400;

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
    db.execute(
        "insert ignore into company(id,name,email,base_currency) values(1,'C','c@example.com','EUR')",
    )
    .await
    .unwrap();
    Some(db)
}

async fn order_with_lapsed_hold(
    db: &LNVpsDbMysql,
    payment_type: SubscriptionPaymentType,
    time_value: u64,
) -> SubscriptionPayment {
    let user_id = db.upsert_user(&[7u8; 32]).await.unwrap();
    let now = Utc::now();
    let (subscription_id, _) = db
        .insert_subscription_with_line_items(
            &Subscription {
                id: 0,
                user_id,
                company_id: 1,
                name: "s".to_string(),
                description: None,
                created: now,
                expires: Some(now + Duration::days(10)),
                is_active: true,
                is_setup: true,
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
                subscription_type: LineItemType::IpRange,
                name: "item".to_string(),
                description: None,
                amount: 3_000,
                setup_amount: 0,
                configuration: None,
                deactivated_at: None,
                parent_line_item_id: None,
            }],
        )
        .await
        .unwrap();
    let payment = SubscriptionPayment {
        id: vec![3u8; 32],
        subscription_id,
        user_id,
        created: now,
        expires: now - Duration::seconds(5),
        amount: 3_000,
        currency: "EUR".to_string(),
        payment_method: PaymentMethod::Revolut,
        payment_type,
        external_data: EncryptedString::from("{}"),
        external_id: Some("order".to_string()),
        is_paid: false,
        rate: 1.0,
        time_value: Some(time_value),
        metadata: None,
        tax: 0,
        processing_fee: 1,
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
    db.adjust_account_credit(user_id, "EUR", 2_900, "topup", None)
        .await
        .unwrap();
    let hold = AccountCreditDebit {
        user_id,
        amount: 2_900,
        currency: "EUR".to_string(),
        payment_amount: 2_900,
        expires: now + Duration::hours(1),
        ..Default::default()
    };
    let id = db.reserve_account_credit(&hold).await.unwrap().unwrap();
    db.attach_account_credit_debit(id, &payment.id, payment.expires)
        .await
        .unwrap();
    db.reserve_account_credit(&hold)
        .await
        .unwrap()
        .expect("the lapsed hold frees the credit for another order");
    payment
}

#[tokio::test]
async fn a_short_hold_shrinks_the_bill_and_the_time_together() {
    let Some(db) = db("held_credit_renewal").await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let order = order_with_lapsed_hold(&db, SubscriptionPaymentType::Renewal, MONTH).await;
    let before = db.get_subscription(order.subscription_id).await.unwrap();

    db.subscription_payment_paid(&order).await.unwrap();

    let paid = db.get_subscription_payment(&order.id).await.unwrap();
    assert!(paid.is_paid);
    assert_eq!(paid.amount + paid.tax, 100);
    assert_eq!(paid.time_value, Some(MONTH / 30));
    let after = db.get_subscription(order.subscription_id).await.unwrap();
    assert_eq!(
        (after.expires.unwrap() - before.expires.unwrap()).num_seconds(),
        (MONTH / 30) as i64
    );
    let debits = db
        .list_account_credit_debits_by_payment(&order.id)
        .await
        .unwrap();
    assert!(debits.iter().all(|d| d.settled && d.payment_amount == 0));
    let credit = db.get_account_credit(order.user_id, "EUR").await.unwrap();
    assert_eq!(credit.balance, 2_900);
    db.execute("DROP DATABASE held_credit_renewal")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_short_hold_leaves_a_fixed_price_order_unapplied_and_credits_the_cash() {
    for (name, payment_type) in [
        ("held_credit_upgrade", SubscriptionPaymentType::Upgrade),
        ("held_credit_addon", SubscriptionPaymentType::AddonChange),
    ] {
        let Some(db) = db(name).await else {
            eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
            return;
        };
        let order = order_with_lapsed_hold(&db, payment_type, 0).await;

        for _ in 0..2 {
            db.subscription_payment_paid(&order).await.unwrap();
        }

        let row = db.get_subscription_payment(&order.id).await.unwrap();
        assert!(!row.is_paid, "{payment_type:?}");
        let credit = db.get_account_credit(order.user_id, "EUR").await.unwrap();
        assert_eq!(credit.balance, 2_900 + 101, "{payment_type:?}");
        let (events, _) = db
            .list_account_credit_events(order.user_id, 10, 0)
            .await
            .unwrap();
        assert_eq!(events.iter().map(|e| e.amount).sum::<i64>(), 2_900 + 101);
        db.execute(&format!("DROP DATABASE {name}")).await.unwrap();
    }
}
