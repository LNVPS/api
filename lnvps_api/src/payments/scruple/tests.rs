use super::*;
use crate::mocks::{MockNode, MockOnChainProvider};
use crate::settings::mock_settings;
use crate::subscription::RenewMode;
use lnvps_api_common::{
    ChannelWorkCommander, ExchangeRateService, MockDb, MockExchangeRate, ScrupleData, Ticker,
    VmStateCache,
};
use lnvps_db::{
    AccountCreditTopup, IntervalType, LNVpsDbBase, LineItemType, PaymentMethodConfig,
    ProviderConfig, Subscription, SubscriptionLineItem, SubscriptionPayment,
    SubscriptionPaymentType, Vm,
};

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const PRICE: u64 = 2_000_000;

struct Fixture {
    db: Arc<MockDb>,
    rates: Arc<MockExchangeRate>,
    sub: SubscriptionHandler,
    handler: ScruplePaymentHandler,
    sub_id: u64,
    user_id: u64,
    vm_id: u64,
}

fn config(price_msat: Option<u64>) -> ScrupleProviderConfig {
    ScrupleProviderConfig {
        url: "http://127.0.0.1:1".into(),
        network: "testnet".into(),
        min_confirmations: 1,
        price_msat,
        quote_secs: 3600,
        poll_secs: 60,
        timeout_secs: 5,
        low_addresses: 1,
    }
}

async fn set_config(db: &MockDb, enabled: bool, price_msat: Option<u64>) {
    db.payment_method_configs
        .lock()
        .await
        .retain(|_, c| c.payment_method != PaymentMethod::Scruple);
    db.insert_payment_method_config(&PaymentMethodConfig::new_with_config(
        1,
        PaymentMethod::Scruple,
        "XSL".into(),
        enabled,
        ProviderConfig::Scruple(config(price_msat)),
    ))
    .await
    .unwrap();
}

async fn fixture() -> Fixture {
    let db = Arc::new(MockDb::default());
    let rates = Arc::new(MockExchangeRate::default());
    rates
        .set_rate(Ticker::btc_rate("EUR").unwrap(), 100_000.0)
        .await;
    set_config(&db, true, Some(PRICE)).await;
    db.create_scruple_wallet(1, &PHRASE.into(), 0)
        .await
        .unwrap();
    let user_id = db.upsert_user(&[1u8; 32]).await.unwrap();
    let (sub_id, items) = db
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
            vec![SubscriptionLineItem {
                id: 0,
                subscription_id: 0,
                subscription_type: LineItemType::Vps,
                name: "vm renewal".to_string(),
                description: None,
                amount: 1000,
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
            host_id: 1,
            user_id,
            image_id: 1,
            template_id: Some(1),
            subscription_line_item_id: items[0],
            disk_id: 1,
            mac_address: "aa:bb:cc:dd:ee:ff".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    let sub = SubscriptionHandler::new(
        mock_settings(),
        db.clone(),
        Arc::new(MockNode::default()),
        Arc::new(MockOnChainProvider::default()),
        None,
        rates.clone(),
        lnvps_api_common::VatClient::new(),
        Arc::new(ChannelWorkCommander::new()),
        VmStateCache::new(),
    )
    .unwrap();
    Fixture {
        handler: ScruplePaymentHandler::new(db.clone(), sub.clone(), 1),
        db,
        rates,
        sub,
        sub_id,
        user_id,
        vm_id,
    }
}

impl Fixture {
    async fn order(&self) -> (SubscriptionPayment, ScrupleData) {
        let p = self
            .sub
            .renew_subscription_with_mode(
                self.sub_id,
                PaymentMethod::Scruple,
                1,
                RenewMode::default(),
            )
            .await
            .unwrap();
        let data = ScrupleData::parse(p.external_data.as_str()).unwrap();
        (p, data)
    }

    async fn payment(&self, id: &[u8]) -> SubscriptionPayment {
        self.db
            .get_subscription_payment(&id.to_vec())
            .await
            .unwrap()
    }

    async fn deposit(&self, txid: &str) -> ScrupleDeposit {
        self.db.get_scruple_deposit(txid, 0).await.unwrap().unwrap()
    }

    async fn credited(&self) -> Vec<AccountCreditTopup> {
        let topups = self.db.account_credit_topups.lock().await;
        topups.iter().filter(|t| t.is_paid).cloned().collect()
    }

    async fn expire_quote(&self, address: &str) {
        let mut rows = self.db.scruple_addresses.lock().await;
        let row = rows.iter_mut().find(|r| r.address == address).unwrap();
        row.quote_expires = Some(Utc::now() - TimeDelta::minutes(1));
    }

    async fn admin_notices(&self) -> usize {
        let mut n = 0;
        while let Ok(Ok(jobs)) =
            tokio::time::timeout(Duration::from_millis(50), self.sub.work_commander().recv()).await
        {
            n += jobs
                .iter()
                .filter(|j| matches!(j.job, WorkJob::SendAdminNotification { .. }))
                .count();
        }
        n
    }
}

fn detected(address: &str, txid: &str, grains: u64) -> ChainPaymentUpdate {
    ChainPaymentUpdate::Detected {
        address: address.into(),
        txid: txid.into(),
        vout: 0,
        amount_msat: grains * 1000,
        confirmations: 0,
        label: None,
    }
}

fn confirmed(address: &str, txid: &str, grains: u64) -> ChainPaymentUpdate {
    ChainPaymentUpdate::Confirmed {
        address: address.into(),
        txid: txid.into(),
        vout: 0,
        amount_msat: grains * 1000,
        confirmations: 1,
        label: None,
    }
}

fn reverted(address: &str, txid: &str) -> ChainPaymentUpdate {
    ChainPaymentUpdate::Reverted {
        address: address.into(),
        txid: txid.into(),
        vout: 0,
    }
}

#[tokio::test]
async fn the_quoted_amount_pays_for_the_quoted_time_once() {
    let f = fixture().await;
    let (order, data) = f.order().await;
    assert_eq!(order.currency, "BTC");
    assert_eq!(data.price_msat, PRICE);
    assert!(
        grains_to_msat(data.grains, PRICE).unwrap()
            >= order.amount + order.tax + order.processing_fee
    );
    let quoted = order.time_value.unwrap();

    f.handler
        .handle(&detected(&data.address, "t1", data.grains))
        .await
        .unwrap();
    let seen = f.payment(&order.id).await;
    assert!(!seen.is_paid);
    assert_eq!(seen.external_id.as_deref(), Some("t1:0"));

    for _ in 0..3 {
        f.handler
            .handle(&confirmed(&data.address, "t1", data.grains))
            .await
            .unwrap();
    }
    let paid = f.payment(&order.id).await;
    assert!(paid.is_paid);
    let got = paid.time_value.unwrap();
    assert!(got.abs_diff(quoted) <= quoted / 1000, "{got} {quoted}");
    assert_eq!(f.db.subscription_payments.lock().await.len(), 1);
    assert!(f.credited().await.is_empty());
    assert_eq!(f.deposit("t1").await.status, ScrupleDepositStatus::Settled);
}

#[tokio::test]
async fn under_and_over_payment_buy_time_in_proportion() {
    for (num, den) in [(1, 2), (2, 1)] {
        let f = fixture().await;
        let (order, data) = f.order().await;
        let quoted = order.time_value.unwrap();
        f.handler
            .handle(&confirmed(&data.address, "t1", data.grains * num / den))
            .await
            .unwrap();
        let paid = f.payment(&order.id).await;
        assert!(paid.is_paid);
        let want = quoted * num / den;
        let got = paid.time_value.unwrap();
        assert!(got.abs_diff(want) <= want / 100, "{got} {want}");
    }
}

#[tokio::test]
async fn a_price_change_does_not_touch_a_live_quote_but_values_a_late_payment() {
    for late in [false, true] {
        let f = fixture().await;
        let (_, data) = f.order().await;
        set_config(&f.db, true, Some(PRICE / 2)).await;
        if late {
            f.expire_quote(&data.address).await;
        }
        f.handler
            .handle(&confirmed(&data.address, "t1", data.grains))
            .await
            .unwrap();
        let price = if late { PRICE / 2 } else { PRICE };
        assert_eq!(
            f.deposit("t1").await.value_msat,
            grains_to_msat(data.grains, price).unwrap()
        );
    }
}

#[tokio::test]
async fn a_disabled_or_unpriced_method_still_settles_what_was_ordered() {
    for (enabled, price) in [(false, Some(PRICE)), (true, None)] {
        let f = fixture().await;
        let (order, data) = f.order().await;
        set_config(&f.db, enabled, price).await;
        f.expire_quote(&data.address).await;
        f.handler
            .handle(&confirmed(&data.address, "t1", data.grains))
            .await
            .unwrap();
        assert!(f.payment(&order.id).await.is_paid);
    }
}

#[tokio::test]
async fn a_second_payment_to_the_same_address_is_another_renewal() {
    let f = fixture().await;
    let (_, data) = f.order().await;
    for txid in ["t1", "t2", "t2"] {
        f.handler
            .handle(&confirmed(&data.address, txid, data.grains))
            .await
            .unwrap();
    }
    let rows = f.db.subscription_payments.lock().await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|p| p.is_paid));
    assert_eq!(rows[1].payment_method, PaymentMethod::Scruple);
    assert_eq!(rows[1].payment_type, SubscriptionPaymentType::Renewal);
    assert_eq!(
        rows[1].external_data.as_str(),
        rows[0].external_data.as_str()
    );
}

#[tokio::test]
async fn a_payment_for_a_removed_order_is_credited_to_its_owner() {
    for remembered in [true, false] {
        let f = fixture().await;
        let (_, data) = f.order().await;
        if remembered {
            f.db.onchain_address_owners
                .lock()
                .await
                .push(lnvps_db::OnchainAddressOwner {
                    id: 1,
                    address: data.address.clone().into(),
                    address_hash: lnvps_db::onchain_address_hash(&data.address),
                    user_id: f.user_id,
                    payment_method: PaymentMethod::Scruple,
                    ..Default::default()
                });
        }
        f.db.subscription_payments.lock().await.clear();
        for _ in 0..2 {
            f.handler
                .handle(&confirmed(&data.address, "t1", data.grains))
                .await
                .unwrap();
        }
        let credited = f.credited().await;
        assert_eq!(credited.len(), 1);
        assert_eq!(credited[0].user_id, f.user_id);
        assert_eq!(credited[0].payment_method, PaymentMethod::Scruple);
        assert_eq!(credited[0].amount, f.deposit("t1").await.value_msat);
    }
}

#[tokio::test]
async fn a_reused_address_pays_the_order_that_holds_it_now() {
    for order_removed in [false, true] {
        let f = fixture().await;
        let old = f
            .sub
            .new_credit_topup_scruple(f.user_id, [7; 32], 4_000_000)
            .await
            .unwrap();
        let address = ScrupleData::parse(&old.external_data).unwrap().address;
        f.db.insert_account_credit_topup(&AccountCreditTopup {
            user_id: f.user_id,
            amount: 4_000_000,
            currency: "BTC".into(),
            payment_method: PaymentMethod::Scruple,
            invoice_hash: vec![7; 32],
            external_data: old.external_data,
            ..Default::default()
        })
        .await
        .unwrap();
        for i in 1..lnvps_db::SCRUPLE_GAP_LIMIT {
            f.db.insert_scruple_address(1, i, &format!("other{i}"), &[i as u8; 32])
                .await
                .unwrap();
        }
        f.expire_quote(&address).await;

        let (order, data) = f.order().await;
        assert_eq!(data.address, address);
        if order_removed {
            f.db.hard_delete_vm(f.vm_id).await.unwrap();
        }
        f.handler
            .handle(&confirmed(&address, "t1", data.grains))
            .await
            .unwrap();

        assert!(
            f.db.account_credit_topups.lock().await[0]
                .external_id
                .is_none()
        );
        if order_removed {
            let owner = f.db.get_onchain_address_owner(&address).await.unwrap();
            assert_eq!(owner.unwrap().payment_id, Some(order.id));
        } else {
            assert!(f.payment(&order.id).await.is_paid);
            assert!(f.credited().await.is_empty());
        }
    }
}

#[tokio::test]
async fn a_credit_topup_is_credited_once() {
    let f = fixture().await;
    let order = f
        .sub
        .new_credit_topup_scruple(f.user_id, [7; 32], 4_000_000)
        .await
        .unwrap();
    let data = ScrupleData::parse(&order.external_data).unwrap();
    f.db.insert_account_credit_topup(&AccountCreditTopup {
        user_id: f.user_id,
        amount: 4_000_000,
        currency: "BTC".into(),
        payment_method: PaymentMethod::Scruple,
        invoice_hash: vec![7; 32],
        external_data: order.external_data,
        ..Default::default()
    })
    .await
    .unwrap();
    f.handler
        .handle(&detected(&data.address, "t1", data.grains))
        .await
        .unwrap();
    for _ in 0..2 {
        f.handler
            .handle(&confirmed(&data.address, "t1", data.grains))
            .await
            .unwrap();
    }
    let credited = f.credited().await;
    assert_eq!(credited.len(), 1);
    assert_eq!(credited[0].amount, 4_000_000);
}

#[tokio::test]
async fn an_unconfirmed_deposit_that_vanishes_frees_the_order() {
    let f = fixture().await;
    let (order, data) = f.order().await;
    f.handler
        .handle(&detected(&data.address, "t1", data.grains))
        .await
        .unwrap();
    f.handler
        .handle(&reverted(&data.address, "t1"))
        .await
        .unwrap();
    let p = f.payment(&order.id).await;
    assert!(!p.is_paid);
    assert_eq!(p.external_id, None);
    assert_eq!(f.deposit("t1").await.status, ScrupleDepositStatus::Reverted);
    assert_eq!(f.admin_notices().await, 0);

    f.handler
        .handle(&confirmed(&data.address, "t1", data.grains))
        .await
        .unwrap();
    assert!(f.payment(&order.id).await.is_paid);
}

#[tokio::test]
async fn a_settled_deposit_that_vanishes_is_reported_and_not_paid_twice() {
    let f = fixture().await;
    let (order, data) = f.order().await;
    f.handler
        .handle(&confirmed(&data.address, "t1", data.grains))
        .await
        .unwrap();
    f.admin_notices().await;
    for _ in 0..2 {
        f.handler
            .handle(&reverted(&data.address, "t1"))
            .await
            .unwrap();
    }
    assert_eq!(f.admin_notices().await, 1);
    assert!(f.payment(&order.id).await.is_paid);

    f.handler
        .handle(&confirmed(&data.address, "t1", data.grains))
        .await
        .unwrap();
    assert_eq!(f.deposit("t1").await.status, ScrupleDepositStatus::Settled);
    assert_eq!(f.db.subscription_payments.lock().await.len(), 1);
    assert!(f.credited().await.is_empty());
}

#[tokio::test]
async fn dust_is_ignored_and_an_unknown_address_is_an_error() {
    let f = fixture().await;
    let (order, data) = f.order().await;
    f.handler
        .handle(&confirmed(&data.address, "t1", 1))
        .await
        .unwrap();
    assert_eq!(f.deposit("t1").await.status, ScrupleDepositStatus::Ignored);
    assert!(!f.payment(&order.id).await.is_paid);
    assert!(
        f.handler
            .handle(&confirmed("nobody", "t2", 1000))
            .await
            .is_err()
    );
    f.handler.handle(&reverted("nobody", "t3")).await.unwrap();
    assert!(
        f.handler
            .handle(&ChainPaymentUpdate::Error("x".into()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_deposit_that_cannot_be_priced_is_retried_then_credited() {
    let f = fixture().await;
    let (order, data) = f.order().await;
    f.db.vms.lock().await.get_mut(&f.vm_id).unwrap().template_id = Some(999);
    let update = confirmed(&data.address, "t1", data.grains);
    assert!(f.handler.handle(&update).await.is_err());
    assert_eq!(f.deposit("t1").await.status, ScrupleDepositStatus::Detected);
    assert!(f.credited().await.is_empty());

    f.db.scruple_deposits.lock().await[0].created = Utc::now() - TimeDelta::hours(2);
    f.handler.handle(&update).await.unwrap();
    assert_eq!(f.deposit("t1").await.status, ScrupleDepositStatus::Settled);
    assert_eq!(f.credited().await.len(), 1);
    assert!(!f.payment(&order.id).await.is_paid);
}

#[tokio::test]
async fn running_out_of_addresses_warns_and_stops_new_orders() {
    let f = fixture().await;
    for i in 0..lnvps_db::SCRUPLE_GAP_LIMIT - 2 {
        f.db.insert_scruple_address(1, i, &format!("other{i}"), &[100 + i as u8; 32])
            .await
            .unwrap();
    }
    f.sub
        .new_credit_topup_scruple(f.user_id, [1; 32], 1_000_000)
        .await
        .unwrap();
    assert_eq!(f.admin_notices().await, 0);
    f.sub
        .new_credit_topup_scruple(f.user_id, [2; 32], 1_000_000)
        .await
        .unwrap();
    assert_eq!(f.admin_notices().await, 1);
    let e = f
        .sub
        .new_credit_topup_scruple(f.user_id, [3; 32], 1_000_000)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("not available"), "{e}");
}

#[tokio::test]
async fn the_exchange_rate_moving_does_not_change_what_a_deposit_is_worth() {
    let f = fixture().await;
    let (_, data) = f.order().await;
    f.rates
        .set_rate(Ticker::btc_rate("EUR").unwrap(), 50_000.0)
        .await;
    f.handler
        .handle(&confirmed(&data.address, "t1", data.grains))
        .await
        .unwrap();
    assert_eq!(
        f.deposit("t1").await.value_msat,
        grains_to_msat(data.grains, PRICE).unwrap()
    );
}
