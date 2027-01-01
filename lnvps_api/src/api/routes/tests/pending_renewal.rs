use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use axum::http::StatusCode;
use futures::Stream;
use payments_rs::lightning::{
    AddInvoiceRequest, AddInvoiceResponse, InvoiceUpdate, LightningNode, PayInvoiceRequest,
    PayInvoiceResponse,
};
use tokio::time::{Instant, sleep, timeout};

use lnvps_api_common::{
    ApiError, ChannelWorkCommander, ExchangeRateService, FakeGateway, GatewayInvoice,
    GatewayInvoiceRequest, MockDb, MockExchangeRate, PaymentGateway, Ticker, VatClient,
    VmStateCache,
};
use lnvps_db::{
    IntervalType, LNVpsDbBase, LineItemType, PaymentMethod, Subscription, SubscriptionLineItem, Vm,
};

use crate::mocks::{MockNode, MockOnChainProvider};
use crate::subscription::{RenewMode, SubscriptionHandler};

/// A Lightning node that never answers an invoice request.
struct StalledNode;

#[async_trait]
impl LightningNode for StalledNode {
    async fn add_invoice(&self, _: AddInvoiceRequest) -> Result<AddInvoiceResponse> {
        std::future::pending().await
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

const GATEWAY_DELAY: Duration = Duration::from_secs(16);

/// A gateway that takes longer than a direct node call may.
struct SlowGateway;

#[async_trait]
impl PaymentGateway for SlowGateway {
    async fn create_lightning_invoice(
        &self,
        request: GatewayInvoiceRequest,
    ) -> Result<GatewayInvoice> {
        sleep(GATEWAY_DELAY).await;
        FakeGateway::default()
            .create_lightning_invoice(request)
            .await
    }

    async fn cancel(&self, _: Option<&str>, _: &[u8]) -> Result<()> {
        anyhow::bail!("Unexpected gateway cancellation")
    }
}

/// A handler and the subscription of a VM that was never paid for.
async fn setup(node: Arc<dyn LightningNode>) -> Result<(Arc<MockDb>, SubscriptionHandler, u64)> {
    let db = Arc::new(MockDb::default());
    let user_id = db.upsert_user(&[5; 32]).await?;
    let (id, line_items) = db
        .insert_subscription_with_line_items(
            &Subscription {
                id: 0,
                user_id,
                company_id: 1,
                name: "Test subscription".into(),
                description: None,
                created: Default::default(),
                expires: None,
                is_active: false,
                is_setup: false,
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
                subscription_type: LineItemType::Vps,
                name: "VM".into(),
                description: None,
                amount: 1_000,
                setup_amount: 0,
                configuration: None,
                deactivated_at: None,
                parent_line_item_id: None,
            }],
        )
        .await?;
    db.insert_vm(&Vm {
        host_id: 1,
        user_id,
        image_id: 1,
        template_id: Some(1),
        subscription_line_item_id: line_items[0],
        disk_id: 1,
        mac_address: "aa:bb:cc:dd:ee:ff".into(),
        ..Default::default()
    })
    .await?;
    let rates = Arc::new(MockExchangeRate::new());
    rates.set_rate(Ticker::btc_rate("EUR")?, 100_000.0).await;
    let handler = SubscriptionHandler::new(
        crate::settings::mock_settings(),
        db.clone(),
        node,
        Arc::new(MockOnChainProvider::default()),
        None,
        rates,
        VatClient::with_urls("http://127.0.0.1:1/rates", "http://127.0.0.1:1/validate"),
        Arc::new(ChannelWorkCommander::new()),
        VmStateCache::new(),
    )?;
    Ok((db, handler, id))
}

#[tokio::test(start_paused = true)]
async fn a_stalled_node_times_out_without_storing_a_payment() -> Result<()> {
    let (db, handler, id) = setup(Arc::new(StalledNode)).await?;
    let started = Instant::now();
    let request = handler.renew_subscription_with_discount(
        id,
        PaymentMethod::Lightning,
        1,
        RenewMode::default(),
        None,
    );
    let result = timeout(Duration::from_secs(60), request).await?;
    let waited = started.elapsed();
    let error = ApiError::from(result.expect_err("A stalled node issued a payment"));
    assert_eq!(error.code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error.error, "Payment provider timed out, please retry");
    let limit = Duration::from_secs(10);
    assert!((limit..limit + Duration::from_millis(100)).contains(&waited));
    assert!(db.list_subscription_payments(id).await?.is_empty());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_slow_gateway_invoice_still_stores_the_payment() -> Result<()> {
    let (db, handler, id) = setup(Arc::new(MockNode::default())).await?;
    let handler = handler.with_lightning_gateway(Arc::new(SlowGateway));
    let request = || {
        handler.renew_subscription_with_discount(
            id,
            PaymentMethod::Lightning,
            1,
            RenewMode::default(),
            None,
        )
    };
    let started = Instant::now();
    let payment = request().await?;
    assert!(started.elapsed() >= GATEWAY_DELAY);
    let stored = db.get_subscription_payment(&payment.id).await?;
    assert_eq!(stored.subscription_id, id);
    assert_eq!(stored.external_data, payment.external_data);

    // A repeat gets the same invoice without another gateway call.
    let started = Instant::now();
    assert_eq!(request().await?.id, payment.id);
    assert!(started.elapsed() < GATEWAY_DELAY);
    Ok(())
}
