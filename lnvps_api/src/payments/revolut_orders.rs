use anyhow::Result;
use payments_rs::currency::CurrencyAmount;
use payments_rs::fiat::{
    CreateOrderRequest, FiatPaymentInfo, FiatPaymentService, LineItem, PayOrderRequest, RevolutApi,
    RevolutConfig, RevolutCustomer, RevolutOrder, RevolutSavedPaymentMethodType,
    SavedPaymentMethodRef, SubscriptionPaymentInfo, chargeable_minor_units,
};
use payments_rs::json_api::{JsonApi, TokenGen};
use reqwest::{Method, RequestBuilder, Url};
use serde::Serialize;
use std::future::Future;
use std::pin::Pin;

type Pending<T> = Pin<Box<dyn Future<Output = Result<T>> + Send>>;

struct RevolutAuth {
    token: String,
    api_version: String,
}

impl TokenGen for RevolutAuth {
    fn generate_token(
        &self,
        _method: Method,
        _url: &Url,
        _body: Option<&str>,
        req: RequestBuilder,
    ) -> Result<RequestBuilder> {
        Ok(req
            .bearer_auth(&self.token)
            .header("Revolut-Api-Version", &self.api_version))
    }
}

#[derive(Serialize)]
struct ExpiringOrder {
    #[serde(flatten)]
    order: CreateOrderRequest,
    expire_pending_after: String,
}

#[derive(Clone)]
pub struct RevolutOrders {
    api: RevolutApi,
    http: JsonApi,
    expire_pending_after: String,
}

impl RevolutOrders {
    pub fn new(url: String, config: RevolutConfig, expires_in_secs: u32) -> Result<Self> {
        let http = JsonApi::token_gen(
            &url,
            false,
            RevolutAuth {
                token: config.token.clone(),
                api_version: config.api_version.clone(),
            },
        )?;
        Ok(Self {
            api: RevolutApi::new(RevolutConfig {
                url: Some(url),
                ..config
            })?,
            http,
            expire_pending_after: format!("PT{expires_in_secs}S"),
        })
    }

    async fn create(
        &self,
        description: String,
        amount: CurrencyAmount,
        customer: Option<RevolutCustomer>,
        save_payment_method_for: Option<String>,
    ) -> Result<RevolutOrder> {
        self.http
            .post(
                "/api/orders",
                ExpiringOrder {
                    order: CreateOrderRequest {
                        amount: chargeable_minor_units(amount)?,
                        currency: amount.currency().to_string(),
                        description: Some(description),
                        line_items: None,
                        customer,
                        save_payment_method_for,
                    },
                    expire_pending_after: self.expire_pending_after.clone(),
                },
            )
            .await
    }
}

impl FiatPaymentService for RevolutOrders {
    fn create_order(
        &self,
        description: &str,
        amount: CurrencyAmount,
        _line_items: Option<Vec<LineItem>>,
    ) -> Pending<FiatPaymentInfo> {
        let (s, description) = (self.clone(), description.to_string());
        Box::pin(async move {
            let order = s.create(description, amount, None, None).await?;
            Ok(FiatPaymentInfo {
                raw_data: serde_json::to_string(&order)?,
                external_id: order.id,
            })
        })
    }

    fn cancel_order(&self, id: &str) -> Pending<()> {
        FiatPaymentService::cancel_order(&self.api, id)
    }

    fn create_subscription(
        &self,
        description: &str,
        amount: CurrencyAmount,
        customer_email: Option<String>,
        _line_items: Option<Vec<LineItem>>,
    ) -> Pending<SubscriptionPaymentInfo> {
        let (s, description) = (self.clone(), description.to_string());
        Box::pin(async move {
            let customer = customer_email.map(|email| RevolutCustomer {
                email: Some(email),
                ..Default::default()
            });
            let order = s
                .create(description, amount, customer, Some("merchant".to_string()))
                .await?;
            Ok(SubscriptionPaymentInfo {
                customer_id: order.customer_id(),
                payment_method_id: None,
                checkout_url: order.checkout_url.clone(),
                raw_data: serde_json::to_string(&order)?,
                external_id: order.id,
            })
        })
    }

    fn charge_subscription(
        &self,
        customer_id: &str,
        payment_method_id: &str,
        amount: CurrencyAmount,
        description: &str,
    ) -> Pending<FiatPaymentInfo> {
        let (s, description) = (self.clone(), description.to_string());
        let customer = RevolutCustomer {
            id: Some(customer_id.to_string()),
            ..Default::default()
        };
        let saved_payment_method = SavedPaymentMethodRef {
            kind: RevolutSavedPaymentMethodType::Card.as_str().to_string(),
            id: payment_method_id.to_string(),
            initiator: "merchant".to_string(),
        };
        Box::pin(async move {
            let order = s.create(description, amount, Some(customer), None).await?;
            s.api
                .pay_order(
                    &order.id,
                    PayOrderRequest {
                        saved_payment_method,
                    },
                )
                .await?;
            let order = s.api.get_order(&order.id).await?;
            Ok(FiatPaymentInfo {
                raw_data: serde_json::to_string(&order)?,
                external_id: order.id,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use payments_rs::currency::Currency;
    use serde_json::{Value, json};
    use wiremock::matchers::{header, method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn every_order_expires_with_its_payment() -> Result<()> {
        let server = MockServer::start().await;
        let order = json!({
            "id": "o1", "token": "t", "state": "pending",
            "created_at": "2027-01-02T00:00:00Z", "updated_at": "2027-01-02T00:00:00Z",
            "amount": 500, "currency": "EUR", "outstanding_amount": 500
        });
        Mock::given(method("POST"))
            .and(path("/api/orders"))
            .and(header("Revolut-Api-Version", "2024-09-01"))
            .and(header("Authorization", "Bearer tok"))
            .respond_with(ResponseTemplate::new(201).set_body_json(&order))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/orders/o1/payments"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": "p1", "state": "pending", "amount": 500})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/orders/o1/cancel"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&order))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex("^/api/orders/.+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&order))
            .mount(&server)
            .await;
        let orders = RevolutOrders::new(
            server.uri(),
            RevolutConfig {
                url: None,
                token: "tok".into(),
                api_version: "2024-09-01".into(),
                public_key: "pk".into(),
            },
            3600,
        )?;
        let amount = CurrencyAmount::from_u64(Currency::EUR, 500);

        orders.create_order("d", amount, None).await?;
        orders
            .create_subscription("d", amount, Some("a@example.com".into()), None)
            .await?;
        orders
            .charge_subscription("cust", "pm", amount, "d")
            .await?;
        orders.cancel_order("o1").await?;

        let bodies: Vec<Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/api/orders")
            .map(|r| r.body_json().unwrap())
            .collect();
        assert_eq!(bodies.len(), 3);
        for body in &bodies {
            assert_eq!(body["expire_pending_after"], "PT3600S");
            assert_eq!(body["amount"], 500);
            assert_eq!(body["currency"], "EUR");
        }
        assert_eq!(bodies[1]["save_payment_method_for"], "merchant");
        assert_eq!(bodies[2]["customer"]["id"], "cust");
        Ok(())
    }
}
