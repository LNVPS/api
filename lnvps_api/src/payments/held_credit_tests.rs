use super::gateway::handle_gateway_event;
use super::invoice::NodeInvoiceHandler;
use super::onchain::OnChainPaymentHandler;
use super::revolut::RevolutPaymentHandler;
use crate::mocks::{MockNode, MockOnChainProvider};
use crate::refund::VmRefundHandler;
use crate::settings::mock_settings;
use crate::subscription::SubscriptionHandler;
use crate::swap::SwapData;
use anyhow::Result;
use chrono::{DateTime, TimeDelta, Utc};
use lnvps_api_common::{
    ChannelWorkCommander, ExchangeRateService, GatewayEvent, MockDb, MockExchangeRate, ScrupleData,
    Ticker, VatClient, VmStateCache,
};
use lnvps_db::{
    AccountCreditDebit, IntervalType, LNVpsDb, LNVpsDbBase, LNVpsDbMysql, LineItemType,
    PaymentMethod, PaymentMethodConfig, PaymentStatus, ProviderConfig, RevolutProviderConfig,
    Settlement, Subscription, SubscriptionLineItem, SubscriptionPayment, SubscriptionPaymentType,
    Vm,
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MONTH: u64 = 30 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    LightningHash,
    LightningExternalId,
    Revolut,
    #[cfg(feature = "stripe")]
    Stripe,
    Gateway,
    OnChain,
    FixedFloat,
    Scruple,
}

const ROUTES: &[Route] = &[
    Route::LightningHash,
    Route::LightningExternalId,
    Route::Revolut,
    #[cfg(feature = "stripe")]
    Route::Stripe,
    Route::Gateway,
    Route::OnChain,
    Route::FixedFloat,
    Route::Scruple,
];

const ORDERS: [SubscriptionPaymentType; 3] = [
    SubscriptionPaymentType::Renewal,
    SubscriptionPaymentType::Upgrade,
    SubscriptionPaymentType::AddonChange,
];

impl Route {
    fn method(self) -> PaymentMethod {
        match self {
            Route::LightningHash | Route::LightningExternalId => PaymentMethod::Lightning,
            Route::Revolut | Route::Gateway => PaymentMethod::Revolut,
            #[cfg(feature = "stripe")]
            Route::Stripe => PaymentMethod::Stripe,
            Route::OnChain => PaymentMethod::OnChain,
            Route::FixedFloat => PaymentMethod::FixedFloat,
            Route::Scruple => PaymentMethod::Scruple,
        }
    }

    fn is_deposit(self) -> bool {
        matches!(self, Route::OnChain | Route::FixedFloat | Route::Scruple)
    }

    fn currency(self) -> &'static str {
        match self.method() {
            PaymentMethod::Revolut | PaymentMethod::Stripe => "EUR",
            _ => "BTC",
        }
    }

    fn unit(self) -> u64 {
        match self.currency() {
            "EUR" => 1,
            _ => 10_000,
        }
    }
}

struct Lab {
    db: Arc<dyn LNVpsDb>,
    sub: SubscriptionHandler,
    rates: Arc<MockExchangeRate>,
    revolut: MockServer,
    database: Option<(LNVpsDbMysql, String)>,
}

impl Lab {
    async fn new(db: Arc<dyn LNVpsDb>, database: Option<(LNVpsDbMysql, String)>) -> Result<Self> {
        let rates = Arc::new(MockExchangeRate::default());
        rates.set_rate(Ticker::btc_rate("EUR")?, 100_000.0).await;
        let sub = SubscriptionHandler::new(
            mock_settings(),
            db.clone(),
            Arc::new(MockNode::default()),
            Arc::new(MockOnChainProvider::default()),
            None,
            rates.clone(),
            VatClient::new(),
            Arc::new(ChannelWorkCommander::new()),
            VmStateCache::new(),
        )?;
        let revolut = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex("^/api/orders/.+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "order", "token": "t", "state": "completed",
                "created_at": "2027-01-02T00:00:00Z", "updated_at": "2027-01-02T00:00:00Z",
                "amount": 100, "currency": "EUR", "outstanding_amount": 0
            })))
            .mount(&revolut)
            .await;
        Ok(Self {
            db,
            sub,
            rates,
            revolut,
            database,
        })
    }

    async fn all(name: &str) -> Result<Vec<Self>> {
        let mock = MockDb::default();
        for plan in mock.cost_plans.lock().await.values_mut() {
            plan.amount = 3_000;
        }
        let mut labs = vec![Self::new(Arc::new(mock), None).await?];
        labs.extend(Self::mariadb(name).await?);
        Ok(labs)
    }

    async fn mariadb(name: &str) -> Result<Option<Self>> {
        let Ok(url) = std::env::var("LNVPS_TEST_DATABASE_URL") else {
            eprintln!("LNVPS_TEST_DATABASE_URL not set, skipping MariaDB");
            return Ok(None);
        };
        let admin = LNVpsDbMysql::new(&url).await?;
        admin
            .execute(&format!("DROP DATABASE IF EXISTS {name}"))
            .await?;
        admin.execute(&format!("CREATE DATABASE {name}")).await?;
        let base = url.rsplit_once('/').map(|(b, _)| b).unwrap_or(&url);
        let my = LNVpsDbMysql::new(&format!("{base}/{name}")).await?;
        my.migrate().await?;
        for sql in [
            "insert ignore into company(id,name,email,base_currency) values(1,'C','c@example.com','EUR')",
            "insert into region(id,name,enabled,company_id) values(1,'R',1,1)",
            "insert into vm_host(id,kind,region_id,name,ip,cpu,memory,enabled,api_token) values(1,65535,1,'h','https://localhost',4,4294967296,1,'')",
            "insert into vm_host_disk(id,host_id,name,size,kind,interface,enabled) values(1,1,'d',1000000000000,1,2,1)",
            "insert into vm_os_image(id,distribution,flavour,version,enabled,url,release_date) values(1,0,'Server','24.04',1,'https://example.com/i.img','2024-04-25')",
            "insert into vm_cost_plan(id,name,amount,currency,interval_amount,interval_type) values(1,'p',3000,'EUR',1,1)",
            "insert into vm_template(id,name,enabled,cpu,memory,disk_size,disk_type,disk_interface,cost_plan_id,region_id) values(1,'t',1,1,1073741824,42949672960,1,2,1,1)",
        ] {
            my.execute(sql).await?;
        }
        Ok(Some(
            Self::new(Arc::new(my.clone()), Some((my, name.to_string()))).await?,
        ))
    }

    async fn close(self) -> Result<()> {
        if let Some((my, name)) = &self.database {
            my.execute(&format!("DROP DATABASE {name}")).await?;
        }
        Ok(())
    }

    async fn order(
        &self,
        route: Route,
        payment_type: SubscriptionPaymentType,
        hold_expires: DateTime<Utc>,
    ) -> Result<SubscriptionPayment> {
        let id: [u8; 32] = rand::random();
        let tag = hex::encode(&id[..8]);
        let user_id = self.db.upsert_user(&id).await?;
        let (subscription_id, lines) = self
            .db
            .insert_subscription_with_line_items(
                &Subscription {
                    id: 0,
                    user_id,
                    company_id: 1,
                    name: "s".to_string(),
                    description: None,
                    created: Utc::now(),
                    expires: None,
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
                    subscription_type: LineItemType::Vps,
                    name: "vm".to_string(),
                    description: None,
                    amount: 3_000,
                    setup_amount: 0,
                    configuration: None,
                    deactivated_at: None,
                    parent_line_item_id: None,
                }],
            )
            .await?;
        self.db
            .insert_vm(&Vm {
                host_id: 1,
                user_id,
                image_id: 1,
                template_id: Some(1),
                subscription_line_item_id: lines[0],
                disk_id: 1,
                mac_address: "ff:ff:ff:ff:ff:ff".to_string(),
                ..Default::default()
            })
            .await?;
        let external_data = match route {
            Route::FixedFloat => SwapData {
                coin: "XMR".to_string(),
                order_id: "o".to_string(),
                order_token: "t".to_string(),
                deposit_address: "d".to_string(),
                deposit_amount: "1".to_string(),
                receive_address: tag.clone(),
            }
            .to_json()?,
            Route::Scruple => ScrupleData {
                address: tag.clone(),
                grains: 1,
                price_msat: 1,
            }
            .to_json()?,
            _ => tag.clone(),
        };
        let buys_time = payment_type == SubscriptionPaymentType::Renewal;
        let payment = SubscriptionPayment {
            id: id.to_vec(),
            subscription_id,
            user_id,
            created: Utc::now(),
            expires: hold_expires,
            amount: 3_000 * route.unit(),
            currency: route.currency().to_string(),
            payment_method: route.method(),
            payment_type,
            external_data: external_data.into(),
            external_id: (!route.is_deposit()).then(|| tag.clone()),
            is_paid: false,
            rate: 100_000.0,
            time_value: Some(if buys_time { MONTH } else { 0 }),
            metadata: None,
            tax: 0,
            processing_fee: 0,
            paid_at: None,
            tax_rate: None,
            tax_country_code: None,
            tax_treatment: None,
            tax_evidence: None,
            tax_breakdown: None,
            refunded_payment_id: None,
            renewal_source: None,
            status: Default::default(),
        };
        self.db.insert_subscription_payment(&payment).await?;
        let held = self.held(route);
        self.db
            .adjust_account_credit(user_id, route.currency(), held as i64, "topup", None)
            .await?;
        let hold = self
            .db
            .reserve_account_credit(&hold(user_id, route, held))
            .await?
            .expect("held");
        self.db
            .attach_account_credit_debit(hold, &payment.id, hold_expires)
            .await?;
        Ok(payment)
    }

    fn held(&self, route: Route) -> u64 {
        2_900 * route.unit()
    }

    async fn settle(&self, route: Route, payment: &SubscriptionPayment) -> Result<()> {
        let tag = hex::encode(&payment.id[..8]);
        match route {
            Route::LightningHash => self.lightning().mark_paid(&payment.id).await,
            Route::LightningExternalId => self.lightning().mark_paid_ext_id(&tag).await,
            Route::Revolut => {
                let config = PaymentMethodConfig::new_with_config(
                    1,
                    PaymentMethod::Revolut,
                    "r".to_string(),
                    true,
                    ProviderConfig::Revolut(RevolutProviderConfig {
                        url: self.revolut.uri(),
                        token: "t".to_string(),
                        api_version: "2024-09-01".to_string(),
                        public_key: "pk".to_string(),
                        webhook_secret: None,
                    }),
                );
                RevolutPaymentHandler::new(
                    &config,
                    "http://localhost",
                    self.db.clone(),
                    self.sub.clone(),
                )?
                .try_complete_payment(&tag)
                .await
            }
            #[cfg(feature = "stripe")]
            Route::Stripe => {
                let config = PaymentMethodConfig::new_with_config(
                    1,
                    PaymentMethod::Stripe,
                    "s".to_string(),
                    true,
                    ProviderConfig::Stripe(lnvps_db::StripeProviderConfig {
                        secret_key: "sk".to_string(),
                        publishable_key: "pk".to_string(),
                        webhook_secret: "wh".to_string(),
                    }),
                );
                super::stripe::StripePaymentHandler::new(
                    &config,
                    self.db.clone(),
                    self.sub.clone(),
                )?
                .try_complete_payment(&tag)
                .await
            }
            Route::Gateway => {
                let event = GatewayEvent {
                    event_id: "e".to_string(),
                    kind: "payment.paid".to_string(),
                    reference: hex::encode(&payment.id),
                    status: "paid".to_string(),
                    ..Default::default()
                };
                handle_gateway_event(&self.db, &self.sub, &event).await?;
                Ok(())
            }
            Route::OnChain | Route::FixedFloat | Route::Scruple => {
                OnChainPaymentHandler::for_settlement(self.db.clone(), self.sub.clone())
                    .handle_deposit(&tag, &tag, 0, 100 * route.unit())
                    .await
            }
        }
    }

    fn lightning(&self) -> NodeInvoiceHandler {
        NodeInvoiceHandler::new(
            Arc::new(MockNode::default()),
            self.db.clone(),
            self.sub.clone(),
        )
    }

    async fn credit(&self, payment: &SubscriptionPayment) -> Result<u64> {
        let credit = self
            .db
            .get_account_credit(payment.user_id, &payment.currency)
            .await?;
        let (events, _) = self
            .db
            .list_account_credit_events_in_currency(payment.user_id, &payment.currency, 100, 0)
            .await?;
        assert_eq!(
            events.iter().map(|e| e.amount).sum::<i64>(),
            credit.balance as i64
        );
        Ok(credit.balance)
    }

    async fn spent(&self, payment: &SubscriptionPayment) -> Result<u64> {
        Ok(self
            .db
            .list_account_credit_debits_by_payment(&payment.id)
            .await?
            .iter()
            .filter(|d| d.settled)
            .map(|d| d.payment_amount)
            .sum())
    }

    async fn paid_until(&self, payment: &SubscriptionPayment) -> Result<Option<DateTime<Utc>>> {
        Ok(self
            .db
            .get_subscription(payment.subscription_id)
            .await?
            .expires)
    }
}

fn hold(user_id: u64, route: Route, amount: u64) -> AccountCreditDebit {
    AccountCreditDebit {
        user_id,
        amount,
        currency: route.currency().to_string(),
        payment_amount: amount,
        expires: Utc::now() + TimeDelta::hours(1),
        ..Default::default()
    }
}

fn bill(p: &SubscriptionPayment) -> u64 {
    p.amount + p.tax + p.processing_fee
}

#[tokio::test]
async fn every_route_settles_a_live_hold_in_full() -> Result<()> {
    for lab in Lab::all("held_live").await? {
        for &route in ROUTES {
            for order in ORDERS {
                let payment = lab
                    .order(route, order, Utc::now() + TimeDelta::minutes(30))
                    .await?;
                for _ in 0..2 {
                    lab.settle(route, &payment).await?;
                }
                let case = format!("{route:?} {order:?}");
                let row = lab.db.get_subscription_payment(&payment.id).await?;
                assert!(row.is_paid, "{case}");
                assert_eq!(bill(&row), 3_000 * route.unit(), "{case}");
                assert_eq!(lab.spent(&payment).await?, lab.held(route), "{case}");
                assert_eq!(lab.credit(&payment).await?, 0, "{case}");
            }
        }
        lab.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn every_route_counts_only_what_a_lapsed_hold_still_covers() -> Result<()> {
    for lab in Lab::all("held_lapsed").await? {
        for &route in ROUTES {
            for order in ORDERS {
                let payment = lab
                    .order(route, order, Utc::now() - TimeDelta::seconds(5))
                    .await?;
                lab.db
                    .reserve_account_credit(&hold(payment.user_id, route, lab.held(route)))
                    .await?
                    .expect("free again");
                for _ in 0..2 {
                    lab.settle(route, &payment).await?;
                }
                let case = format!("{route:?} {order:?}");
                let (cash, held) = (100 * route.unit(), lab.held(route));
                let row = lab.db.get_subscription_payment(&payment.id).await?;
                let paid_until = lab.paid_until(&payment).await?;
                assert_eq!(lab.spent(&payment).await?, 0, "{case}");
                if order == SubscriptionPaymentType::Renewal {
                    assert!(row.is_paid, "{case}");
                    assert_eq!(bill(&row), cash, "{case}");
                    assert!(
                        paid_until.unwrap() < Utc::now() + TimeDelta::days(2),
                        "{case}"
                    );
                    assert_eq!(lab.credit(&payment).await?, held, "{case}");
                } else {
                    assert!(!row.is_paid, "{case}");
                    assert_eq!(row.status, PaymentStatus::Credited, "{case}");
                    assert_eq!(paid_until, None, "{case}");
                    assert_eq!(lab.credit(&payment).await?, held + cash, "{case}");
                }
            }
        }
        lab.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn orders_paid_beyond_the_prepay_limit_become_credit() -> Result<()> {
    for lab in Lab::all("held_prepay").await? {
        for &route in ROUTES {
            let payment = lab
                .order(
                    route,
                    SubscriptionPaymentType::Renewal,
                    Utc::now() + TimeDelta::minutes(30),
                )
                .await?;
            let mut subscription = lab.db.get_subscription(payment.subscription_id).await?;
            subscription.expires = Some(Utc::now() + TimeDelta::days(364));
            lab.db.update_subscription(&subscription).await?;
            let before = lab.paid_until(&payment).await?;

            for _ in 0..2 {
                lab.settle(route, &payment).await?;
            }

            let row = lab.db.get_subscription_payment(&payment.id).await?;
            assert!(!row.is_paid, "{route:?}");
            assert_eq!(lab.paid_until(&payment).await?, before, "{route:?}");
            assert_eq!(
                lab.credit(&payment).await?,
                lab.held(route) + 100 * route.unit(),
                "{route:?}"
            );
        }
        lab.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_refund_returns_only_what_was_collected() -> Result<()> {
    for lab in Lab::all("held_refund").await? {
        let payment = lab
            .order(
                Route::Revolut,
                SubscriptionPaymentType::Renewal,
                Utc::now() - TimeDelta::seconds(5),
            )
            .await?;
        lab.db
            .reserve_account_credit(&hold(payment.user_id, Route::Revolut, 2_900))
            .await?
            .expect("free again");
        lab.settle(Route::Revolut, &payment).await?;
        let vm = lab
            .db
            .get_vm_by_subscription(payment.subscription_id)
            .await?;
        let pricing = lnvps_api_common::PricingEngine::new(
            lab.db.clone(),
            lab.rates.clone(),
            VatClient::new(),
        );
        VmRefundHandler::new(lab.db.clone(), Arc::new(MockNode::default()), pricing)
            .refund_unused_to_credit(
                vm.id,
                payment.user_id,
                lab.paid_until(&payment).await?.unwrap(),
                Utc::now(),
            )
            .await?;
        let credit = lab.credit(&payment).await?;
        assert!((2_990..=3_000).contains(&credit), "credit {credit}");
        lab.close().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hold_running_out_during_settlement_is_never_counted_twice() -> Result<()> {
    let Some(lab) = Lab::mariadb("held_boundary").await? else {
        return Ok(());
    };
    let (mut kept, mut lost) = (0, 0);
    for i in 0..30u64 {
        let edge = DateTime::from_timestamp(Utc::now().timestamp() + 1, 0).unwrap();
        let payment = lab
            .order(Route::Gateway, SubscriptionPaymentType::Renewal, edge)
            .await?;
        let wait = (edge - Utc::now()).to_std().unwrap_or_default();
        let (sub, row) = (lab.sub.clone(), payment.clone());
        let settle = tokio::spawn(async move {
            tokio::time::sleep(wait.saturating_sub(Duration::from_micros(200 + i * 200))).await;
            sub.complete_payment(&row).await.map(|_| ())
        });
        let (db, other) = (lab.db.clone(), hold(payment.user_id, Route::Gateway, 2_900));
        let reserve = tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            db.reserve_account_credit(&other).await
        });
        settle.await??;
        let taken = reserve.await??.is_some();
        let row = lab.db.get_subscription_payment(&payment.id).await?;
        assert!(row.is_paid, "round {i}");
        let spent = lab.spent(&payment).await?;
        assert_eq!(bill(&row), 100 + spent, "round {i}");
        assert!(!(taken && spent > 0), "round {i}");
        if spent > 0 {
            kept += 1;
        } else {
            lost += 1;
        }
    }
    println!("hold kept {kept}, lapsed {lost}");
    lab.close().await
}

#[tokio::test(flavor = "multi_thread")]
async fn one_payment_settled_many_times_at_once_applies_once() -> Result<()> {
    let Some(lab) = Lab::mariadb("held_concurrent").await? else {
        return Ok(());
    };
    for order in ORDERS {
        let payment = lab
            .order(Route::Gateway, order, Utc::now() + TimeDelta::minutes(30))
            .await?;
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (db, payment) = (lab.db.clone(), payment.clone());
                tokio::spawn(async move { db.subscription_payment_paid(&payment).await })
            })
            .collect();
        let mut applied = 0;
        for task in tasks {
            applied += usize::from(task.await?? == Settlement::Applied);
        }
        assert_eq!(applied, 1, "{order:?}");
        assert_eq!(lab.credit(&payment).await?, 0, "{order:?}");
    }
    lab.close().await
}
