use chrono::{TimeDelta, Utc};
use lnvps_db::{
    EncryptedString, EncryptionContext, LNVpsDbBase, LNVpsDbMysql, PaymentMethod, ScrupleDeposit,
    ScrupleDepositStatus, ScrupleQuote,
};
use sqlx::mysql::MySqlPoolOptions;
use sqlx::{Executor, Row};

const PHRASE: &str = "correct horse battery staple correct horse battery staple";

#[tokio::test]
async fn scruple_wallet_addresses_and_deposits_round_trip() {
    let Some(url) = std::env::var("LNVPS_TEST_DATABASE_URL").ok() else {
        eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping");
        return;
    };
    EncryptionContext::init_from_hex(&"11".repeat(32)).unwrap();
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
    let user = db.upsert_user(&[9u8; 32]).await.unwrap();

    assert!(db.get_scruple_wallet(1).await.unwrap().is_none());
    assert!(db.list_scruple_slots(1).await.unwrap().is_empty());
    let seed = EncryptedString::from(PHRASE);
    assert!(db.create_scruple_wallet(1, &seed, 0).await.unwrap());
    let other = EncryptedString::from("another phrase");
    assert!(!db.create_scruple_wallet(1, &other, 9).await.unwrap());
    let wallet = db.get_scruple_wallet(1).await.unwrap().unwrap();
    assert_eq!(wallet.seed.as_str(), PHRASE);
    assert_eq!((wallet.next_index, wallet.paid_index), (0, 0));
    let stored: String = sqlx::query("SELECT seed FROM scruple_test.scruple_wallet")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get(0);
    assert!(stored.starts_with("ENC1:") && !stored.contains("horse"));

    db.advance_scruple_wallet(1, 5).await.unwrap();
    db.advance_scruple_wallet(1, 0).await.unwrap();
    let wallet = db.get_scruple_wallet(1).await.unwrap().unwrap();
    assert_eq!((wallet.paid_index, wallet.next_index), (5, 5));

    let inserted = futures::future::join_all((0..20u8).map(|i| {
        let db = &db;
        async move {
            db.insert_scruple_address(2, 3, &format!("txsl2{i}"), &[50 + i; 32])
                .await
                .unwrap()
        }
    }))
    .await;
    assert_eq!(
        inserted.iter().filter(|i| **i).count(),
        1,
        "one number, one order"
    );

    assert!(
        db.insert_scruple_address(1, 0, "txsl10", &[1; 32])
            .await
            .unwrap()
    );
    assert!(
        db.insert_scruple_address(1, 7, "txsl17", &[2; 32])
            .await
            .unwrap()
    );
    assert!(
        !db.insert_scruple_address(1, 7, "txsl1x", &[3; 32])
            .await
            .unwrap(),
        "an index was used twice"
    );
    assert_eq!(
        db.get_scruple_wallet(1).await.unwrap().unwrap().next_index,
        8
    );
    db.set_scruple_quote(
        "txsl17",
        &ScrupleQuote {
            user_id: user,
            price_msat: 2_000_000,
            grains: 5,
            expires: Utc::now() + TimeDelta::hours(1),
        },
    )
    .await
    .unwrap();
    let a = db.get_scruple_address("txsl17").await.unwrap().unwrap();
    assert_eq!((a.user_id, a.quoted_grains), (Some(user), Some(5)));
    assert_eq!((a.derivation_index, a.reference), (7, vec![2; 32]));
    assert_eq!(
        db.get_scruple_address("nope").await.unwrap().map(|a| a.id),
        None
    );
    let slots = db.list_scruple_slots(1).await.unwrap();
    assert_eq!(slots.len(), 2);
    assert!(slots.iter().all(|s| !s.paid && !s.deposited));
    let free = slots.iter().find(|s| s.derivation_index == 0).unwrap();
    assert!(db.reuse_scruple_address(free, &[4; 32]).await.unwrap());
    assert!(!db.reuse_scruple_address(free, &[5; 32]).await.unwrap());
    let reused = db.get_scruple_address("txsl10").await.unwrap().unwrap();
    assert_eq!((reused.reference, reused.user_id), (vec![4; 32], None));

    let wanted = ScrupleDeposit {
        scruple_address_id: a.id,
        txid: "aa".repeat(32),
        vout: 1,
        grains: 5,
        value_msat: 7000,
        ..Default::default()
    };
    let first = db.insert_scruple_deposit(&wanted).await.unwrap();
    assert_eq!(first.address, "txsl17");
    assert_eq!(first.user_id, Some(user));
    let again = db
        .insert_scruple_deposit(&ScrupleDeposit {
            value_msat: 1,
            ..wanted.clone()
        })
        .await
        .unwrap();
    assert_eq!((again.id, again.value_msat), (first.id, 7000));
    let slots = db.list_scruple_slots(1).await.unwrap();
    let used = slots.iter().find(|s| s.derivation_index == 7).unwrap();
    assert!(used.paid && used.deposited);
    assert!(!db.reuse_scruple_address(used, &[6; 32]).await.unwrap());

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
    let slots = db.list_scruple_slots(1).await.unwrap();
    let used = slots.iter().find(|s| s.derivation_index == 7).unwrap();
    assert!(!used.paid && used.deposited);

    let (rows, total) = db.list_scruple_deposits(1, None, 10, 0).await.unwrap();
    assert_eq!((rows.len(), total), (1, 1));
    let settled = Some(ScrupleDepositStatus::Settled);
    assert_eq!(
        db.list_scruple_deposits(1, settled, 10, 0).await.unwrap().1,
        0
    );
    assert_eq!(db.list_scruple_deposits(2, None, 10, 0).await.unwrap().1, 0);
    let (rows, total) = db.list_scruple_addresses(1, 1, 0).await.unwrap();
    assert_eq!((rows[0].derivation_index, total), (7, 2));
}

#[tokio::test]
async fn the_late_deposit_method_defaults_match_the_enum() {
    assert_eq!(PaymentMethod::OnChain as u16, 4);
    assert_eq!(PaymentMethod::Scruple as u16, 7);
}
