use std::process::Command;
use std::sync::Arc;

use anyhow::Result;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use base64::Engine;
use chrono::Utc;
use nostr::{EventBuilder, JsonUtil, Keys, Kind, Tag};
use serde_json::Value;
use tower::ServiceExt;

use lnvps_api_common::{MockDb, set_verbose_internal_errors};
use lnvps_db::{IntervalType, LNVpsDbBase, LineItemType, Subscription, SubscriptionLineItem};

use super::mock_router_state;

async fn renew(line_items: Vec<SubscriptionLineItem>, query: &str) -> Result<(StatusCode, Value)> {
    let db = Arc::new(MockDb::default());
    let keys = Keys::generate();
    let user_id = db.upsert_user(&keys.public_key().to_bytes()).await?;
    let (id, _) = db
        .insert_subscription_with_line_items(
            &Subscription {
                id: 0,
                user_id,
                company_id: 1,
                name: "Test subscription".into(),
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
            line_items,
        )
        .await?;
    let path = format!("/api/v1/subscriptions/{id}/renew{query}");
    let event = EventBuilder::new(Kind::HttpAuth, "")
        .tag(Tag::parse([
            "u",
            &format!("https://example.invalid{path}"),
        ])?)
        .tag(Tag::parse(["method", "GET"])?)
        .sign_with_keys(&keys)?;
    let auth = base64::engine::general_purpose::STANDARD.encode(event.as_json());
    let request = Request::get(path)
        .header("authorization", format!("Nostr {auth}"))
        .body(Body::empty())?;
    let response = crate::api::subscriptions::router()
        .with_state(mock_router_state(db).await)
        .oneshot(request)
        .await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), 4096).await?;
    Ok((status, serde_json::from_slice(&body)?))
}

#[tokio::test]
async fn unusable_discount_keeps_its_reason() -> Result<()> {
    let (status, body) = renew(
        vec![SubscriptionLineItem {
            id: 0,
            subscription_id: 0,
            subscription_type: LineItemType::IpRange,
            name: "IP range".into(),
            description: None,
            amount: 1_000,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: None,
        }],
        "?code=unknown",
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "Discount code is not valid for this order");
    Ok(())
}

#[tokio::test]
async fn internal_failure_keeps_its_reason_in_verbose_mode() -> Result<()> {
    // Switch on verbose errors only in a subprocess running this test alone.
    const VERBOSE_CHILD: &str = "LNVPS_TEST_SUBSCRIPTION_RENEWAL_VERBOSE_CHILD";
    if std::env::var_os(VERBOSE_CHILD).is_some() {
        set_verbose_internal_errors(true);
        let (status, body) = renew(vec![], "").await?;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "Subscription has no active line items");
        return Ok(());
    }

    let (status, body) = renew(vec![], "").await?;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"], "An internal error occurred");

    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            concat!(
                module_path!(),
                "::internal_failure_keeps_its_reason_in_verbose_mode"
            )
            .strip_prefix(concat!(env!("CARGO_CRATE_NAME"), "::"))
            .unwrap(),
        ])
        .env(VERBOSE_CHILD, "1")
        .output()?;
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
