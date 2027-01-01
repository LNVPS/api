use chrono::{TimeDelta, Utc};
use lnvps_db::{
    LNVpsDbBase, LNVpsDbMysql, PaymentMethod, ScrupleDeposit, ScrupleDepositStatus, ScrupleQuote,
};
use sqlx::Executor;
use sqlx::mysql::MySqlPoolOptions;

async fn db() -> Option<LNVpsDbMysql> {
    let url = std::env::var("LNVPS_TEST_DATABASE_URL").ok()?;
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    pool.execute("DROP DATABASE IF EXISTS scruple_test")
        .await
        .unwrap();
    pool.execute("CREATE DATABASE scruple_test").await.unwrap();
    let base = url.rsplit_once('/').map(|(b, _)| b).unwrap_or(&url);
    let db = LNVpsDbMysql::new(&format!("{base}/scruple_test"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    db.execute(
        "insert ignore into company(id,name,email,base_currency) values(1,'C','c@example.com','EUR'),(2,'D','d@example.com','EUR')",
    )
    .await
    .unwrap();
    Some(db)
}

#[tokio::test]
async fn scruple_addresses_and_deposits_round_trip() {
    let Some(db) = db().await else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    let user = db.upsert_user(&[9u8; 32]).await.unwrap();
    let names: Vec<String> = (0..20).map(|i| format!("txsl1{i}")).collect();
    assert_eq!(db.insert_scruple_addresses(1, &names).await.unwrap(), 20);
    assert_eq!(db.insert_scruple_addresses(1, &names).await.unwrap(), 0);
    assert_eq!(db.insert_scruple_addresses(2, &names).await.unwrap(), 0);
    assert_eq!(db.count_free_scruple_addresses(1).await.unwrap(), 20);
    assert!(
        db.assign_scruple_address(2, &[1; 32])
            .await
            .unwrap()
            .is_none()
    );

    let references: Vec<[u8; 32]> = (0..20).map(|i| [i + 1; 32]).collect();
    let assigned =
        futures::future::join_all(references.iter().map(|r| db.assign_scruple_address(1, r))).await;
    let mut unique: Vec<String> = assigned
        .into_iter()
        .map(|a| a.unwrap().unwrap().address)
        .collect();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 20, "an address was handed out twice");
    assert!(
        db.assign_scruple_address(1, &[99; 32])
            .await
            .unwrap()
            .is_none()
    );

    db.set_scruple_quote(
        "txsl10",
        &ScrupleQuote {
            user_id: user,
            price_msat: 2_000_000,
            grains: 5,
            expires: Utc::now() + TimeDelta::hours(1),
        },
    )
    .await
    .unwrap();
    let a = db.get_scruple_address("txsl10").await.unwrap().unwrap();
    assert_eq!((a.user_id, a.quoted_grains), (Some(user), Some(5)));
    assert!(a.assigned.is_some() && a.quote_expires.is_some());
    assert!(db.get_scruple_address("nope").await.unwrap().is_none());

    let wanted = ScrupleDeposit {
        scruple_address_id: a.id,
        txid: "aa".repeat(32),
        vout: 1,
        grains: 5,
        value_msat: 7000,
        ..Default::default()
    };
    let first = db.insert_scruple_deposit(&wanted).await.unwrap();
    assert_eq!(first.address, "txsl10");
    assert_eq!(first.user_id, Some(user));
    let again = db
        .insert_scruple_deposit(&ScrupleDeposit {
            value_msat: 1,
            ..wanted.clone()
        })
        .await
        .unwrap();
    assert_eq!((again.id, again.value_msat), (first.id, 7000));

    for status in [
        ScrupleDepositStatus::Settled,
        ScrupleDepositStatus::Reverted,
    ] {
        db.set_scruple_deposit_status(first.id, status)
            .await
            .unwrap();
    }
    let d = db
        .get_scruple_deposit(&wanted.txid, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.status, ScrupleDepositStatus::Reverted);
    assert!(d.settled.is_some());

    let (rows, total) = db.list_scruple_deposits(1, None, 10, 0).await.unwrap();
    assert_eq!((rows.len(), total), (1, 1));
    let settled = Some(ScrupleDepositStatus::Settled);
    assert_eq!(
        db.list_scruple_deposits(1, settled, 10, 0).await.unwrap().1,
        0
    );
    assert_eq!(db.list_scruple_deposits(2, None, 10, 0).await.unwrap().1, 0);
    let (rows, total) = db
        .list_scruple_addresses(1, Some(true), 5, 5)
        .await
        .unwrap();
    assert_eq!((rows.len(), total), (5, 20));
    assert_eq!(
        db.list_scruple_addresses(1, Some(false), 5, 0)
            .await
            .unwrap()
            .1,
        0
    );
    let all = db
        .list_scruple_addresses(1, None, i64::MAX as u64, 0)
        .await
        .unwrap();
    assert_eq!(all.0.len(), 20);
}

#[tokio::test]
async fn the_late_deposit_method_defaults_match_the_enum() {
    assert_eq!(PaymentMethod::OnChain as u16, 4);
    assert_eq!(PaymentMethod::Scruple as u16, 7);
}
