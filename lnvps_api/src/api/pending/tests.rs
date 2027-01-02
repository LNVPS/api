use super::*;
use crate::api::routes::tests::mock_router_state;
use axum::extract::State as Extract;
use axum::extract::ws::{Message, WebSocketUpgrade};
use lnvps_api_common::MockDb;
use lnvps_db::{
    AccountCreditDebit, IntervalType, LNVpsDbBase, OnChainProviderConfig, PaymentMethodConfig,
    ProviderConfig, ScrupleDepositStatus, ScrupleProviderConfig, ScrupleQuote, Subscription,
};
use payments_rs::onchain::{ScrupleNetwork, ScrupleSeed};
use serde_json::{Value, json};
use std::sync::Arc;

const ADDRESS: &str = "bc1qexample";

struct Fixture {
    db: Arc<MockDb>,
    state: RouterState,
    user_id: u64,
    sub_id: u64,
}

async fn fixture() -> Fixture {
    let db = Arc::new(MockDb::default());
    let state = mock_router_state(db.clone()).await;
    let user_id = db.upsert_user(&[1u8; 32]).await.unwrap();
    let (sub_id, _) = db
        .insert_subscription_with_line_items(
            &Subscription {
                id: 0,
                user_id,
                company_id: 1,
                name: "test".to_string(),
                description: None,
                created: Utc::now(),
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
            vec![],
        )
        .await
        .unwrap();
    db.payment_method_configs.lock().await.clear();
    db.insert_payment_method_config(&PaymentMethodConfig::new_with_config(
        1,
        PaymentMethod::OnChain,
        "BTC".into(),
        true,
        ProviderConfig::OnChain(OnChainProviderConfig {
            url: "https://localhost:10009".into(),
            cert_path: "/tmp/cert".into(),
            macaroon_path: "/tmp/macaroon".into(),
            address_type: Default::default(),
            account: None,
            min_confirmations: 3,
            unpaid_purge_grace_hours: 72,
        }),
    ))
    .await
    .unwrap();
    db.insert_payment_method_config(&PaymentMethodConfig::new_with_config(
        1,
        PaymentMethod::Scruple,
        "XSL".into(),
        true,
        ProviderConfig::Scruple(ScrupleProviderConfig {
            url: "http://127.0.0.1:1".into(),
            network: "testnet".into(),
            min_confirmations: 6,
            price_msat: Some(1_000),
            quote_secs: 3600,
            poll_secs: 60,
            timeout_secs: 5,
            low_addresses: 1,
        }),
    ))
    .await
    .unwrap();
    Fixture {
        db,
        state,
        user_id,
        sub_id,
    }
}

impl Fixture {
    async fn pending(&self) -> Vec<ApiPendingPayment> {
        pending_payments(&self.state, self.user_id).await.unwrap()
    }

    async fn topup(&self, n: u8, method: PaymentMethod, data: &str, age_hours: i64) -> u64 {
        let id = self
            .db
            .insert_account_credit_topup(&AccountCreditTopup {
                user_id: self.user_id,
                amount: 50_000,
                currency: "BTC".to_string(),
                payment_method: method,
                invoice_hash: vec![n; 32],
                external_data: data.to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        self.db
            .account_credit_topups
            .lock()
            .await
            .iter_mut()
            .find(|t| t.id == id)
            .unwrap()
            .created = Utc::now() - chrono::Duration::hours(age_hours);
        id
    }

    async fn payment(
        &self,
        n: u8,
        method: PaymentMethod,
        kind: SubscriptionPaymentType,
        data: &str,
        age_hours: i64,
    ) -> SubscriptionPayment {
        let created = Utc::now() - chrono::Duration::hours(age_hours);
        let payment = SubscriptionPayment {
            id: vec![n; 32],
            subscription_id: self.sub_id,
            user_id: self.user_id,
            created,
            expires: created + chrono::Duration::hours(1),
            amount: 1_000_000,
            currency: "BTC".to_string(),
            payment_method: method,
            payment_type: kind,
            external_data: data.into(),
            external_id: None,
            is_paid: false,
            rate: 1.0,
            time_value: Some(60),
            metadata: None,
            tax: 100_000,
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
        self.db.insert_subscription_payment(&payment).await.unwrap();
        payment
    }

    async fn scruple_address(&self, n: u8, address: &str) -> String {
        self.db
            .insert_scruple_address(1, n.into(), address, &[n; 32])
            .await
            .unwrap();
        self.db
            .set_scruple_quote(
                address,
                &ScrupleQuote {
                    user_id: self.user_id,
                    price_msat: 1_000,
                    grains: 500,
                    expires: Utc::now() - chrono::Duration::hours(1),
                },
            )
            .await
            .unwrap();
        lnvps_api_common::ScrupleData {
            address: address.to_string(),
            grains: 500,
            price_msat: 1_000,
        }
        .to_json()
        .unwrap()
    }

    async fn scruple_deposit(&self, txid: &str, address: &str) -> u64 {
        let row = self.db.get_scruple_address(address).await.unwrap().unwrap();
        self.db
            .insert_scruple_deposit(&ScrupleDeposit {
                scruple_address_id: row.id,
                txid: txid.to_string(),
                vout: 0,
                grains: 700,
                value_msat: 7_000,
                status: ScrupleDepositStatus::Detected,
                ..Default::default()
            })
            .await
            .unwrap()
            .id
    }
}

#[tokio::test]
async fn a_btc_topup_is_listed_while_open_and_while_its_deposit_confirms() {
    let f = fixture().await;
    f.topup(1, PaymentMethod::OnChain, ADDRESS, 0).await;
    let seen = f.topup(2, PaymentMethod::OnChain, ADDRESS, 48).await;
    f.topup(3, PaymentMethod::OnChain, ADDRESS, 48).await;
    f.db.set_account_credit_topup_deposit(seen, "aa:0", 70_000)
        .await
        .unwrap();

    let got = f.pending().await;
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].id, hex::encode([1u8; 32]));
    assert!(got[0].deposits.is_empty());
    assert_eq!(got[1].id, hex::encode([2u8; 32]));
    assert_eq!(got[1].kind, ApiPendingPaymentType::Topup);
    assert_eq!(got[1].amount, Some(70_000));
    let deposit = &got[1].deposits[0];
    assert_eq!(deposit.outpoint, "aa:0");
    assert_eq!(deposit.amount_msat, Some(70_000));
    assert_eq!(deposit.confirmations, None);
    assert_eq!(deposit.required_confirmations, Some(3));
}

#[tokio::test]
async fn an_unpaid_lightning_topup_is_listed_only_until_it_expires() {
    let f = fixture().await;
    f.topup(1, PaymentMethod::Lightning, "lnbc1", 0).await;
    f.topup(2, PaymentMethod::Lightning, "lnbc2", 2).await;

    let got = f.pending().await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].method, ApiPaymentMethod::Lightning);
}

#[tokio::test]
async fn orders_paid_on_chain_are_listed_with_their_deposit() {
    for (kind, repriced) in [
        (SubscriptionPaymentType::Purchase, true),
        (SubscriptionPaymentType::Renewal, true),
        (SubscriptionPaymentType::Upgrade, false),
        (SubscriptionPaymentType::AddonChange, false),
    ] {
        let f = fixture().await;
        let mut p = f
            .payment(4, PaymentMethod::OnChain, kind, ADDRESS, 48)
            .await;
        assert!(f.pending().await.is_empty(), "{kind:?}");

        p.external_id = Some("bb:1".to_string());
        f.db.update_subscription_payment(&p).await.unwrap();
        let got = f.pending().await;
        assert_eq!(got.len(), 1, "{kind:?}");
        assert_eq!(got[0].subscription_id, Some(f.sub_id));
        assert_eq!(got[0].amount, Some(1_100_000));
        assert_eq!(got[0].deposits[0].outpoint, "bb:1");
        assert_eq!(
            got[0].deposits[0].amount_msat,
            repriced.then_some(1_100_000),
            "{kind:?}"
        );
        assert_eq!(got[0].deposits[0].required_confirmations, Some(3));

        p.is_paid = true;
        f.db.update_subscription_payment(&p).await.unwrap();
        assert!(f.pending().await.is_empty(), "{kind:?}");
    }
}

#[tokio::test]
async fn an_open_order_asks_only_for_what_credit_does_not_cover() {
    let f = fixture().await;
    let p = f
        .payment(
            4,
            PaymentMethod::OnChain,
            SubscriptionPaymentType::Renewal,
            ADDRESS,
            0,
        )
        .await;
    f.db.adjust_account_credit(f.user_id, "BTC", 100_000, "admin", None)
        .await
        .unwrap();
    let debit =
        f.db.reserve_account_credit(&AccountCreditDebit {
            user_id: f.user_id,
            amount: 100_000,
            currency: "BTC".to_string(),
            payment_amount: 100_000,
            expires: p.expires,
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();
    f.db.attach_account_credit_debit(debit, &p.id, p.expires)
        .await
        .unwrap();
    f.payment(
        5,
        PaymentMethod::Lightning,
        SubscriptionPaymentType::Renewal,
        "lnbc",
        0,
    )
    .await;

    let got = f.pending().await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].amount, Some(1_000_000));
    assert!(got[0].deposits.is_empty());
}

#[tokio::test]
async fn a_scruple_topup_with_an_unconfirmed_deposit_is_listed() {
    let f = fixture().await;
    let data = f.scruple_address(1, "txsl1topup").await;
    f.topup(1, PaymentMethod::Scruple, &data, 48).await;
    assert!(f.pending().await.is_empty());
    let id = f.scruple_deposit("cc", "txsl1topup").await;

    let got = f.pending().await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].kind, ApiPendingPaymentType::Topup);
    let deposit = &got[0].deposits[0];
    assert_eq!(deposit.outpoint, "cc:0");
    assert_eq!(deposit.grains, Some(700));
    assert_eq!(deposit.amount_msat, Some(7_000));
    assert_eq!(deposit.required_confirmations, Some(6));
    let json = serde_json::to_value(&got[0]).unwrap();
    assert_eq!(json["data"]["scruple"]["outpoint"], "cc:0");
    assert_eq!(json["type"], "topup");
    assert_eq!(got[0].amount, Some(7_000));

    f.db.set_scruple_deposit_status(id, ScrupleDepositStatus::Settled)
        .await
        .unwrap();
    assert!(f.pending().await.is_empty());
}

#[tokio::test]
async fn a_second_scruple_deposit_to_a_settled_address_is_listed() {
    let f = fixture().await;
    let topup_data = f.scruple_address(1, "txsl1topup").await;
    let id = f.topup(1, PaymentMethod::Scruple, &topup_data, 48).await;
    f.db.account_credit_topups
        .lock()
        .await
        .iter_mut()
        .find(|t| t.id == id)
        .unwrap()
        .is_paid = true;
    let order_data = f.scruple_address(2, "txsl1order").await;
    let mut p = f
        .payment(
            2,
            PaymentMethod::Scruple,
            SubscriptionPaymentType::Purchase,
            &order_data,
            48,
        )
        .await;
    p.is_paid = true;
    f.db.update_subscription_payment(&p).await.unwrap();
    f.scruple_address(3, "txsl1gone").await;
    f.scruple_deposit("d1", "txsl1topup").await;
    f.scruple_deposit("d2", "txsl1order").await;
    f.scruple_deposit("d3", "txsl1gone").await;

    let got = f.pending().await;
    let mut kinds: Vec<_> = got
        .iter()
        .map(|p| (p.deposits[0].outpoint.as_str(), p.kind, p.amount))
        .collect();
    kinds.sort_by_key(|k| k.0);
    assert_eq!(
        kinds,
        vec![
            ("d1:0", ApiPendingPaymentType::Topup, Some(7_000)),
            ("d2:0", ApiPendingPaymentType::Renewal, Some(7_000)),
            ("d3:0", ApiPendingPaymentType::Deposit, Some(7_000)),
        ]
    );
    assert!(got.iter().all(|p| p.expires.is_none()));
}

#[tokio::test]
async fn a_deposit_for_a_removed_order_is_listed_until_credited() {
    let f = fixture().await;
    f.db.onchain_address_owners
        .lock()
        .await
        .push(OnchainAddressOwner {
            id: 1,
            user_id: f.user_id,
            notified_outpoint: Some("ee:0".to_string()),
            payment_method: PaymentMethod::OnChain,
            created: Utc::now(),
            ..Default::default()
        });

    let got = f.pending().await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].kind, ApiPendingPaymentType::Deposit);
    assert_eq!(got[0].amount, None);
    assert_eq!(got[0].deposits[0].required_confirmations, Some(3));

    f.db.onchain_address_owners.lock().await[0].credited_outpoint = Some("ee:0".to_string());
    assert!(f.pending().await.is_empty());
}

#[tokio::test]
async fn an_order_whose_deposit_was_credited_instead_is_not_listed() {
    let f = fixture().await;
    let mut p = f
        .payment(
            4,
            PaymentMethod::OnChain,
            SubscriptionPaymentType::Renewal,
            ADDRESS,
            0,
        )
        .await;
    p.external_id = Some("ff:0".to_string());
    f.db.update_subscription_payment(&p).await.unwrap();
    let id = f.topup(1, PaymentMethod::OnChain, "", 0).await;
    let mut topups = f.db.account_credit_topups.lock().await;
    let t = topups.iter_mut().find(|t| t.id == id).unwrap();
    t.external_id = Some("ff:0".to_string());
    t.is_paid = true;
    drop(topups);

    assert!(f.pending().await.is_empty());
}

#[tokio::test]
async fn an_order_closed_by_crediting_the_money_is_not_listed() {
    let f = fixture().await;
    let mut p = f
        .payment(
            4,
            PaymentMethod::OnChain,
            SubscriptionPaymentType::Renewal,
            ADDRESS,
            0,
        )
        .await;
    p.external_id = Some("ab:0".to_string());
    f.db.update_subscription_payment(&p).await.unwrap();
    f.db.subscription_payments.lock().await[0].status = lnvps_db::PaymentStatus::Credited;

    assert!(f.pending().await.is_empty());
}

#[derive(Clone)]
struct Chain {
    hash: String,
    tip: u64,
}

async fn electrum(
    Extract(chain): Extract<Chain>,
    upgrade: WebSocketUpgrade,
) -> axum::response::Response {
    upgrade.on_upgrade(move |mut socket| async move {
        while let Some(Ok(Message::Text(text))) = socket.recv().await {
            let req: Value = serde_json::from_str(&text).unwrap();
            let result = match req["method"].as_str().unwrap() {
                "server.features" => json!({"server_version": "stub", "network": "testnet",
                    "coinbase_maturity": 20, "max_subscriptions": 10}),
                "blockchain.headers.subscribe" => json!({"height": chain.tip}),
                "blockchain.address.get_history" => json!({"items": [
                    {"tx_hash": "cc", "height": chain.tip - 1, "is_coinbase": false},
                    {"tx_hash": "cb", "height": chain.tip, "is_coinbase": true},
                ], "total": 2, "has_more": false}),
                _ => json!({"double_spend_detected": false, "outputs": [
                    {"index": 0, "amount": 700, "addr_version": 1, "addr_hash": chain.hash},
                ]}),
            };
            let reply = json!({"jsonrpc": "2.0", "id": req["id"], "result": result});
            if socket
                .send(Message::Text(reply.to_string().into()))
                .await
                .is_err()
            {
                return;
            }
        }
    })
}

#[tokio::test]
async fn scruple_confirmations_are_read_from_the_chain() {
    let f = fixture().await;
    let words = format!("{}art", "abandon ".repeat(23));
    let address = ScrupleSeed::from_words(&words)
        .unwrap()
        .receive_address(ScrupleNetwork::Testnet, 0)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route("/ws", axum::routing::get(electrum))
        .route(
            "/health",
            axum::routing::get(|| async {
                Json(json!({"status": "ok", "network": "testnet", "height": 100,
                    "node_height": 100, "synced": true}))
            }),
        )
        .with_state(Chain {
            hash: address.hash_hex(),
            tip: 100,
        });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for c in f.db.payment_method_configs.lock().await.values_mut() {
        if c.payment_method == PaymentMethod::Scruple {
            c.config.as_mut().unwrap()["url"] = json!(url);
        }
    }
    let address = address.to_string();
    f.scruple_address(1, &address).await;
    f.scruple_deposit("cc", &address).await;
    f.scruple_deposit("cb", &address).await;

    let got = f.pending().await;
    let mut seen: Vec<_> = got[0]
        .deposits
        .iter()
        .map(|d| {
            (
                d.outpoint.as_str(),
                d.confirmations,
                d.required_confirmations,
            )
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![("cb:0", Some(1), Some(20)), ("cc:0", Some(2), Some(6))]
    );
}

#[tokio::test]
async fn another_customer_sees_nothing() {
    let f = fixture().await;
    let data = f.scruple_address(1, "txsl1topup").await;
    f.topup(1, PaymentMethod::Scruple, &data, 0).await;
    f.scruple_deposit("cc", "txsl1topup").await;
    f.payment(
        2,
        PaymentMethod::OnChain,
        SubscriptionPaymentType::Renewal,
        ADDRESS,
        0,
    )
    .await;

    assert!(
        pending_payments(&f.state, f.user_id + 1)
            .await
            .unwrap()
            .is_empty()
    );
}
