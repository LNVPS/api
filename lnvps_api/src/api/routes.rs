use anyhow::Result;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, Query, State, WebSocketUpgrade};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse};
use axum::routing::{any, delete, get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Datelike, Utc};
use futures::StreamExt;
use futures::future::join_all;
use isocountry::CountryCode;
use lnurl::pay::PayResponse;
use lnurl::{LnUrlResponse, Tag};
use log::{error, info, warn};
use nostr_sdk::{ToBech32, Url};
use payments_rs::currency::{Currency, CurrencyAmount};
use serde::Serialize;
use ssh_key::PublicKey;
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::str::FromStr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower_http::set_header::SetResponseHeaderLayer;
use uuid::Uuid;

use lnvps_api_common::{
    AccountAction, ApiCurrency, ApiData, ApiError, ApiResult, ApiUserSshKey, ApiVmOsImage,
    ApiVmTemplate, ClientInfo, ClientIp, JobFeedback, JobFeedbackStatus, Nip98Auth, PageQuery,
    SnapshotAction, TraderDetails, UpgradeConfig, UserRateLimiter, VatClient, WorkJob,
    apply_custom_pricing_limits, enforce_account_limit, vm_to_status_with_order,
};
use lnvps_db::{
    CpuArch, IntervalType, LNVpsDb, NewVmOrder, PaymentMethod, Region, Vm, VmCustomPricing,
    VmCustomPricingDisk, VmCustomTemplate, VmHost, VmOrderClaim, VmOrderIdentity,
    VmOrderStatusData,
};

use crate::api::model::{
    AccountPatchRequest, AccountPatchResult, AccountTaxInfo, AddNwcPaymentMethodRequest,
    ApiCompany, ApiCustomTemplateParams, ApiCustomVmOrder, ApiCustomVmPrice, ApiCustomVmRequest,
    ApiExchangeRates, ApiInvoiceItem, ApiPaymentInfo, ApiPaymentMethod, ApiRenewalQuote,
    ApiTemplatesResponse, ApiVmFirewallPolicy, ApiVmFirewallRule, ApiVmHistory, ApiVmPayment,
    ApiVmSnapshot, ApiVmStatus, ApiVmTraffic, ApiVmTrafficDay, ApiVmTrafficSummary,
    ApiVmUpgradeQuote, ApiVmUpgradeRequest, CreateSshKey, CreateVmFirewallRule, CreateVmRequest,
    CreateVmSnapshotRequest, PatchPaymentMethodRequest, PatchVmFirewallPolicy, PatchVmFirewallRule,
    PaymentMethodResponse, VMPatchRequest, VmOrderPayload, VmOrderRequest, VmTrafficQuery,
    quota_period, resolve_traffic_range, validate_firewall_cidr, validate_firewall_ports,
    vm_to_status,
};
use crate::api::{
    AmountQuery, AuthQuery, PaymentMethodQuery, RouterState, TicketRequest, TicketResponse,
};
use crate::host::{
    FullVmInfo, TimeSeries, TimeSeriesData, check_new_snapshot, get_host_client,
    validate_snapshot_name,
};
use crate::provisioner::{CustomOffer, HostCapacityService, PricingEngine, check_user_data_image};

/// Attach the live-chat support agent websocket.
///
/// A no-op unless the `agent` feature is compiled in; even then the handler
/// refuses connections until `agent` is present in the config.
///
/// The upgrade is taken as a `Result` so a plain `GET` — the availability probe
/// the web client makes before rendering a chat box — gets a useful answer
/// instead of axum's upgrade rejection.
#[cfg(feature = "agent")]
fn with_support_chat(router: Router<RouterState>) -> Router<RouterState> {
    use axum::extract::ws::rejection::WebSocketUpgradeRejection;
    use axum::response::{IntoResponse, Response};

    router.route(
        crate::api::support::CHAT_PATH,
        any(
            async move |ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
                        Query(q): Query<crate::api::support::ChatQuery>,
                        lnvps_api_common::ClientIp(ip): lnvps_api_common::ClientIp,
                        State(this): State<RouterState>| {
                let response: Response = match ws {
                    Ok(ws) => ws
                        .on_upgrade(async move |s| {
                            crate::api::support::v1_support_chat(q, ip, this, s).await
                        })
                        .into_response(),
                    Err(_) => crate::api::support::chat_availability(&this),
                };
                response
            },
        ),
    )
}

#[cfg(not(feature = "agent"))]
fn with_support_chat(router: Router<RouterState>) -> Router<RouterState> {
    router
}

pub fn routes() -> Router<RouterState> {
    with_support_chat(
        Router::new()
            .route(
                "/api/v1/account",
                get(v1_get_account).patch(v1_patch_account),
            )
            .route("/api/v1/account/verify-email", get(v1_verify_email))
            .route(
                "/api/v1/payment-methods",
                get(v1_list_payment_methods).post(v1_add_nwc_payment_method),
            )
            .route(
                "/api/v1/payment-methods/{id}",
                patch(v1_patch_payment_method).delete(v1_delete_payment_method),
            )
            .route(
                "/api/v1/account/telegram/link",
                post(v1_telegram_link).delete(v1_telegram_unlink),
            )
            .route("/api/v1/account/sessions", delete(v1_revoke_all_sessions))
            .route(
                "/api/v1/account/tokens",
                get(crate::api::tokens::v1_list_api_tokens)
                    .post(crate::api::tokens::v1_create_api_token),
            )
            .route(
                "/api/v1/account/tokens/{id}",
                delete(crate::api::tokens::v1_delete_api_token),
            )
            .route("/api/v1/auth/ticket", post(v1_issue_auth_ticket))
            .route(
                "/api/v1/account/whatsapp/verify",
                post(v1_whatsapp_verify).delete(v1_whatsapp_unlink),
            )
            .route(
                "/api/v1/account/whatsapp/confirm",
                post(v1_whatsapp_confirm),
            )
            .route(
                "/api/v1/notification/channels",
                get(v1_notification_channels),
            )
            // The catalogue advertises order IDs for both create handlers.
            .route(
                "/api/v1/vm/templates",
                get(v1_list_vm_templates).layer(SetResponseHeaderLayer::overriding(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("no-store"),
                )),
            )
            .route("/api/v1/vm", get(v1_list_vms).post(v1_submit_vm_order))
            .route(
                "/api/v1/vm/custom-template",
                post(v1_submit_custom_vm_order),
            )
            .route(
                "/api/v1/vm/{id}",
                get(v1_get_vm).patch(v1_patch_vm).delete(v1_delete_vm),
            )
            .route("/api/v1/image", get(v1_list_vm_images))
            .route("/api/v1/exchange-rate", get(v1_exchange_rate))
            .route(
                "/api/v1/vm/custom-template/price",
                post(v1_custom_template_calc),
            )
            .route(
                "/api/v1/ssh-key",
                get(v1_list_ssh_keys).post(v1_add_ssh_key),
            )
            .route("/api/v1/ssh-key/{id}", delete(v1_delete_ssh_key))
            .route("/api/v1/vm/{id}/renew", get(v1_renew_vm))
            .route("/api/v1/vm/{id}/renew/quote", get(v1_quote_vm_renewal))
            .route("/api/v1/vm/{id}/renew-lnurlp", get(v1_renew_vm_lnurlp))
            .route("/.well-known/lnurlp/{id}", get(v1_lnurlp))
            .route("/api/v1/vm/{id}/start", patch(v1_start_vm))
            .route("/api/v1/vm/{id}/stop", patch(v1_stop_vm))
            .route("/api/v1/vm/{id}/restart", patch(v1_restart_vm))
            .route("/api/v1/vm/{id}/re-install", patch(v1_reinstall_vm))
            .route(
                "/api/v1/vm/{id}/snapshots",
                get(v1_list_vm_snapshots).post(v1_create_vm_snapshot),
            )
            .route(
                "/api/v1/vm/{id}/snapshots/{name}",
                delete(v1_delete_vm_snapshot),
            )
            .route(
                "/api/v1/vm/{id}/snapshots/{name}/restore",
                patch(v1_restore_vm_snapshot),
            )
            .route("/api/v1/vm/{id}/time-series", get(v1_time_series))
            .route(
                "/api/v1/vm/{id}/console",
                any(
                    async move |ws: WebSocketUpgrade,
                                Path(id): Path<u64>,
                                Query(q): Query<AuthQuery>,
                                State(this): State<RouterState>| {
                        ws.on_upgrade(async move |s| {
                            if let Err(e) = v1_terminal_proxy(id, q, this, s).await {
                                error!("Failed to proxy terminal proxy: {}", e);
                            }
                        })
                    },
                ),
            )
            .route("/api/v1/payment/methods", get(v1_get_payment_methods))
            .route("/api/v1/payment/{id}", get(v1_get_payment))
            .route("/api/v1/payment/{id}/invoice", get(v1_get_payment_invoice))
            .route("/api/v1/vm/{id}/payments", get(v1_payment_history))
            .route("/api/v1/vm/{id}/history", get(v1_get_vm_history))
            .route("/api/v1/vm/{id}/traffic", get(v1_get_vm_traffic))
            .route(
                "/api/v1/vm/{id}/upgrade/options",
                get(v1_vm_upgrade_options),
            )
            .route("/api/v1/vm/{id}/upgrade/quote", post(v1_vm_upgrade_quote))
            .route("/api/v1/vm/{id}/upgrade", post(v1_vm_upgrade))
            .route(
                "/api/v1/vm/{id}/firewall",
                get(v1_list_firewall_rules).post(v1_create_firewall_rule),
            )
            .route(
                "/api/v1/vm/{id}/firewall/policy",
                get(v1_get_firewall_policy).patch(v1_patch_firewall_policy),
            )
            .route(
                "/api/v1/vm/{id}/firewall/{rule_id}",
                patch(v1_patch_firewall_rule).delete(v1_delete_firewall_rule),
            ),
    )
}

/// Capture IP-derived geolocation for a user as an independent place-of-supply
/// evidence signal for EU VAT. Best-effort: never blocks or fails the caller.
///
/// Invoked on every path where a user acts (account edits *and* VM orders) so
/// that a customer who never touches the account API still has a resolved
/// country recorded at purchase time.
async fn capture_client_geo(this: &RouterState, uid: u64, client_ip: ClientIp) {
    if let (Some(ip), Some(geoip)) = (client_ip.0, this.geoip.as_ref()) {
        let country = geoip.resolve(ip);
        if let Err(e) = this
            .db
            .set_user_geo(uid, country.as_deref(), &ip.to_string())
            .await
        {
            error!("Failed to store geolocation for user {}: {}", uid, e);
        }
    }
}

async fn flag_suspicious_order(
    this: &RouterState,
    user: &lnvps_db::User,
    vm_id: Option<u64>,
    cpu: u16,
    memory: u64,
) {
    let signals =
        lnvps_api_common::order_signals(user.created, Utc::now(), cpu, memory, user.email.as_str());
    if !lnvps_api_common::should_alert(&signals) {
        return;
    }
    lnvps_api_common::log_suspicious_order(user.id, vm_id, &signals);
    if let Err(e) = this
        .work_sender
        .send(WorkJob::SendAdminNotification {
            message: lnvps_api_common::alert_message(user.id, vm_id, &signals),
            title: Some("Suspicious order".to_string()),
        })
        .await
    {
        warn!("Failed to queue suspicious order alert: {}", e);
    }
}

fn trader_details(user: &lnvps_db::User) -> TraderDetails {
    TraderDetails {
        name: user.billing_name.as_ref().map(|v| v.as_str().to_string()),
        street: match (&user.billing_address_1, &user.billing_address_2) {
            (Some(a1), Some(a2)) if !a2.trim().is_empty() => {
                Some(format!("{} {}", a1.as_str(), a2.as_str()))
            }
            (Some(a1), _) => Some(a1.as_str().to_string()),
            (None, Some(a2)) => Some(a2.as_str().to_string()),
            _ => None,
        },
        postal_code: user
            .billing_postcode
            .as_ref()
            .map(|v| v.as_str().to_string()),
        city: user.billing_city.as_ref().map(|v| v.as_str().to_string()),
        company_type: None,
    }
}

/// Update user account
async fn v1_patch_account(
    auth: Nip98Auth,
    client_ip: ClientIp,
    client: ClientInfo,
    State(this): State<RouterState>,
    req: Json<AccountPatchRequest>,
) -> ApiResult<AccountPatchResult> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let mut user = this.db.get_user(uid).await?;

    capture_client_geo(&this, uid, client_ip).await;

    // validate and handle email change
    let mut pending_verification: Option<String> = None;
    if let Some(new_email_opt) = &req.email {
        if let Some(new_email) = new_email_opt {
            // Validate email format
            if new_email.trim().is_empty() {
                return ApiData::err("Email address cannot be empty");
            }
            if !new_email.contains('@') || !new_email.contains('.') {
                return ApiData::err("Invalid email address");
            }
            // Check if email is changing
            let old_email = user.email.as_str().to_string();
            let email_changed = old_email != new_email.as_str();
            user.email = new_email.clone().into();
            if email_changed {
                lnvps_api_common::audit_user_action(
                    this.db.as_ref(),
                    &client,
                    uid,
                    auth.auth_method(),
                    "user.email.change",
                    ("user", uid),
                    None,
                )
                .await?;
                // Mark email as unverified and generate a verification token.
                // Only the SHA-256 hash is stored; the raw token goes to the
                // user's inbox and is compared by hash on submission.
                let token = hex::encode(rand::random::<[u8; 32]>());
                user.email_verified = false;
                user.email_verify_token = lnvps_db::hash_verify_token(&token);
                // Stamped so the link can be aged out; see `is_verify_token_expired`.
                user.email_verify_sent = Some(Utc::now());
                pending_verification = Some(token);
            } else if !user.email_verified && user.email_verify_token.is_empty() {
                // Email is the same but was never verified and no token exists
                // Generate a new token and send verification email
                let token = hex::encode(rand::random::<[u8; 32]>());
                user.email_verify_token = lnvps_db::hash_verify_token(&token);
                user.email_verify_sent = Some(Utc::now());
                pending_verification = Some(token);
            }
        } else {
            return ApiData::err("Email address is required and cannot be removed");
        }
    }

    // If contact_email is enabled, email must be set
    if req.contact_email && user.email.is_empty() {
        return ApiData::err("An email address is required to enable email notifications");
    }

    // Telegram notifications require a linked chat
    if req.contact_telegram && user.telegram_chat_id.is_none() {
        return ApiData::err("Link your Telegram account before enabling Telegram notifications");
    }

    // WhatsApp notifications require a verified number
    if req.contact_whatsapp && !user.whatsapp_verified {
        return ApiData::err("Verify your WhatsApp number before enabling WhatsApp notifications");
    }

    // NIP-17 DMs require a real Nostr key; OAuth accounts have a synthetic pubkey.
    if req.contact_nip17 && user.account_type != lnvps_db::AccountType::Nostr {
        return ApiData::err("Nostr DM notifications are only available for Nostr accounts");
    }

    user.contact_nip17 = req.contact_nip17;
    user.contact_email = req.contact_email;
    user.contact_telegram = req.contact_telegram;
    user.contact_whatsapp = req.contact_whatsapp;
    if let Some(country_code) = &req.country_code {
        user.country_code = country_code
            .as_ref()
            .and_then(|c| CountryCode::for_alpha3(c).ok())
            .map(|c| c.alpha3().to_string());
    }
    if let Some(name) = &req.name {
        user.billing_name = name.clone().map(Into::into);
    }
    if let Some(address_1) = &req.address_1 {
        user.billing_address_1 = address_1.clone().map(Into::into);
    }
    if let Some(address_2) = &req.address_2 {
        user.billing_address_2 = address_2.clone().map(Into::into);
    }
    if let Some(city) = &req.city {
        user.billing_city = city.clone().map(Into::into);
    }
    if let Some(state) = &req.state {
        user.billing_state = state.clone().map(Into::into);
    }
    if let Some(postcode) = &req.postcode {
        user.billing_postcode = postcode.clone().map(Into::into);
    }
    if let Some(tax_id) = &req.tax_id {
        user.billing_tax_id = tax_id.clone().map(Into::into);
    }

    // Validate the tax ID (VAT number) against VIES when one is set, and ask
    // VIES to match the customer's billing name/address against the registered
    // values. An invalid VAT number is a hard error; name/address mismatches are
    // surfaced as non-fatal warnings so the account is still saved.
    let mut warnings: Vec<String> = Vec::new();
    if let Some(tax_id) = user
        .billing_tax_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let trader = trader_details(&user);
        let result = VatClient::new()
            .validate_vat_number_with_trader(tax_id, None, Some(&trader))
            .await
            .map_err(|e| ApiError::bad_request(format!("Failed to validate tax ID: {}", e)))?;
        if !result.valid {
            return ApiData::err("Invalid tax ID");
        }
        // Deliberately a boolean-level signal: naming which fields mismatched
        // would turn this endpoint into an oracle for probing other parties'
        // VAT registration details (name/street/postcode/city).
        let mismatches = result.mismatched_fields();
        if !mismatches.is_empty() {
            warnings.push(
                "Some billing details do not match the VAT registration, please check your name and address"
                    .to_string(),
            );
        }
    }

    let screen_needed = req.name.is_some()
        || req.tax_id.is_some()
        || req.country_code.is_some()
        || req.email.is_some();
    this.db.update_user(&user).await?;
    if screen_needed {
        crate::api::screen_customer(&this, uid).await;
    }

    // Queue verification email after successful save
    if let Some(token) = pending_verification {
        let verify_url = format!(
            "{}/api/v1/account/verify-email?token={}",
            this.settings.public_url, token
        );
        if let Err(e) = this
            .work_sender
            .send(WorkJob::SendEmailVerification {
                user_id: uid,
                verify_url,
            })
            .await
        {
            error!("Failed to queue email verification: {}", e);
        }
    }

    ApiData::ok(AccountPatchResult { warnings })
}

#[derive(serde::Serialize)]
struct VerifyEmailPage {
    title: String,
    message: String,
    color: String,
}

/// Verify email address using the token sent to the user's email
async fn v1_verify_email(
    State(this): State<RouterState>,
    Query(params): Query<VerifyEmailQuery>,
) -> impl IntoResponse {
    let make_page = |title: &str, message: &str, color: &str| {
        let template = mustache::compile_str(include_str!("../../verify-email.html"))
            .expect("valid verify-email template");
        let data = VerifyEmailPage {
            title: title.to_string(),
            message: message.to_string(),
            color: color.to_string(),
        };
        let rendered = template
            .render_to_string(&data)
            .unwrap_or_else(|_| format!("<h1>{title}</h1><p>{message}</p>"));
        Html(rendered)
    };

    if params.token.trim().is_empty() {
        return make_page(
            "Invalid Link",
            "The verification link is missing a token.",
            "#e74c3c",
        );
    }
    // The raw token arrives from the user's inbox; look up the account by its
    // SHA-256 hash, which is all that is stored.
    let token_hash = lnvps_db::hash_verify_token(params.token.trim());
    let mut user = match this.db.get_user_by_email_verify_token(&token_hash).await {
        Ok(u) => u,
        Err(_) => {
            return make_page(
                "Invalid or Expired Link",
                "This verification link is invalid or has already been used.",
                "#e74c3c",
            );
        }
    };

    // A verification link used to be valid forever, so one sitting in an old or
    // compromised inbox stayed usable indefinitely.
    if is_verify_token_expired(user.email_verify_sent, Utc::now()) {
        // Clear the stale token so the link is dead rather than merely refused.
        user.email_verify_token = String::new();
        user.email_verify_sent = None;
        if let Err(e) = this.db.update_user(&user).await {
            error!("Failed to clear expired email verify token: {}", e);
        }
        return make_page(
            "Link Expired",
            "This verification link has expired. Please request a new one from your account settings.",
            "#e74c3c",
        );
    }

    mark_email_verified(&mut user);
    if let Err(e) = this.db.update_user(&user).await {
        error!("Failed to mark email verified: {}", e);
        return make_page(
            "Error",
            "An error occurred. Please try again later.",
            "#e74c3c",
        );
    }
    make_page(
        "Email Verified",
        "Your email address has been successfully verified.",
        "#2ecc71",
    )
}

/// Apply the state change for a successfully verified email address.
///
/// Verifying the address is itself the opt-in to email, so notifications are
/// switched on here instead of leaving the user to find a second toggle.
fn mark_email_verified(user: &mut lnvps_db::User) {
    user.email_verified = true;
    user.email_verify_token = String::new();
    user.email_verify_sent = None;
    user.contact_email = true;
}

#[derive(serde::Deserialize)]
struct VerifyEmailQuery {
    token: String,
}

/// How long an email verification link stays usable.
const EMAIL_VERIFY_TTL: chrono::Duration = chrono::Duration::hours(24);

/// Whether a pending verification token issued at `sent` is too old to accept.
///
/// A `None` issue time means either a token minted before issue times were
/// recorded or a corrupted row; both are treated as expired rather than
/// valid-forever, which is the safe direction — the user can always request a
/// fresh link.
fn is_verify_token_expired(sent: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    match sent {
        Some(sent) => now.signed_duration_since(sent) > EMAIL_VERIFY_TTL,
        None => true,
    }
}

/// Paths a ticket may be minted for, as (prefix, suffix) pairs around the
/// resource id. Anything not listed is refused, so a ticket can never be
/// retargeted at an endpoint that was not designed for query-string auth.
const TICKETABLE_PATHS: &[(&str, &str)] = &[
    ("/api/v1/vm/", "/console"),
    ("/api/v1/payment/", "/invoice"),
];

/// Whether `path` is one this API will mint a ticket for.
fn is_ticketable_path(path: &str) -> bool {
    // The support chat websocket has no id segment.
    if path == "/api/v1/support/chat" {
        return true;
    }
    TICKETABLE_PATHS.iter().any(|(prefix, suffix)| {
        path.starts_with(prefix)
            && path.ends_with(suffix)
            && path.len() > prefix.len() + suffix.len()
            // The id segment must not contain further path separators, so
            // `/api/v1/vm/1/foo/../console` style inputs cannot slip through.
            && !path[prefix.len()..path.len() - suffix.len()].contains('/')
    })
}

/// Mint a short-lived, single-use, path-scoped ticket for an endpoint that
/// cannot take an `Authorization` header (WebSocket handshake, HTML page).
///
/// The caller authenticates normally (header-borne NIP-98 or Bearer) and names
/// the exact path they intend to open. The returned ticket is good for one use
/// within 30 seconds, so a copy of it captured from an access log, a proxy log
/// or browser history is inert.
///
/// This does **not** authorize the target: the endpoint still performs its own
/// ownership check against the identity the ticket resolves to.
async fn v1_issue_auth_ticket(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Json(req): Json<TicketRequest>,
) -> ApiResult<TicketResponse> {
    if !is_ticketable_path(&req.path) {
        return Err(ApiError::new("Tickets cannot be issued for that path"));
    }

    let pubkey = auth.pubkey();
    // Resolve the account so a ticket is never minted for an identity that has
    // no account (and so the usual upsert-on-first-action behaviour holds).
    let _uid = this.db.upsert_user(&pubkey).await?;

    let ticket = lnvps_api_common::issue_ticket(
        &pubkey,
        &req.path,
        lnvps_api_common::DEFAULT_TICKET_TTL_SECS,
    )
    .map_err(|e| ApiError::internal(format!("Failed to issue ticket: {}", e)))?;

    ApiData::ok(TicketResponse {
        ticket,
        expires_in: lnvps_api_common::DEFAULT_TICKET_TTL_SECS,
    })
}

/// Revoke every outstanding session (Bearer) token for the account.
///
/// Session tokens are stateless JWTs, so the only way to invalidate one before
/// it expires is to bump the account's `session_version`; the auth extractor
/// compares the token's stamped version against the stored one on every
/// request. This is the "log out everywhere" / "I think I've been compromised"
/// control.
///
/// Nostr (NIP-98) authentication is unaffected — it carries no server-issued
/// token to revoke.
async fn v1_revoke_all_sessions(auth: Nip98Auth, State(this): State<RouterState>) -> ApiResult<()> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let mut user = this.db.get_user(uid).await?;

    // Saturating: a wrap would resurrect old tokens that happen to carry the
    // wrapped-to value.
    user.session_version = user.session_version.saturating_add(1);
    this.db.update_user(&user).await?;

    ApiData::ok(())
}

/// Get user account detail
async fn v1_get_account(
    auth: Nip98Auth,
    State(this): State<RouterState>,
) -> ApiResult<AccountPatchRequest> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let user = this.db.get_user(uid).await?;
    let mut rsp: AccountPatchRequest = user.into();
    rsp.tax = Some(
        build_account_tax_info(this.db.as_ref(), &this.sub_handler.pricing_engine(), uid).await,
    );
    ApiData::ok(rsp)
}

/// Determine the tax (VAT) that would currently be charged to a user for each
/// seller company, so the frontend can show the expected tax rate up-front.
/// Companies whose determination fails are skipped (best effort).
async fn build_account_tax_info(
    db: &dyn LNVpsDb,
    pricing: &PricingEngine,
    uid: u64,
) -> Vec<AccountTaxInfo> {
    let companies = db.list_companies().await.unwrap_or_default();
    let mut out = Vec::with_capacity(companies.len());
    for company in companies {
        if let Ok(d) = pricing.determine_tax(uid, 0, company.id).await {
            out.push(AccountTaxInfo::from_determination(&company, &d));
        }
    }
    out
}

/// List the user's saved payment methods for automatic renewals.
async fn v1_list_payment_methods(
    auth: Nip98Auth,
    State(this): State<RouterState>,
) -> ApiResult<Vec<PaymentMethodResponse>> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let methods = this.db.list_user_payment_methods(uid, None).await?;
    ApiData::ok(methods.into_iter().map(Into::into).collect())
}

/// Add a Nostr Wallet Connect connection as a saved payment method.
async fn v1_add_nwc_payment_method(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    req: Json<AddNwcPaymentMethodRequest>,
) -> ApiResult<PaymentMethodResponse> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;

    let nwc = req.nwc_connection_string.trim().to_string();
    if nwc.is_empty() {
        return ApiData::err("NWC connection string cannot be empty");
    }

    // Validate the NWC connection and ensure it can pay invoices.
    #[cfg(feature = "nostr-nwc")]
    match nwc::prelude::NostrWalletConnectUri::parse(&nwc) {
        Ok(s) => {
            let client = nwc::NostrWalletConnect::new(s);
            let info = client
                .get_info()
                .await
                .map_err(|e| ApiError::bad_request(format!("Failed to connect to NWC: {}", e)))?;
            if !info.methods.contains(&nwc::prelude::Method::PayInvoice) {
                return ApiData::err("NWC connection must allow pay_invoice");
            }
        }
        Err(e) => return ApiData::err(&format!("Failed to parse NWC url: {}", e)),
    }

    // First method for the user becomes the default.
    let existing = this.db.list_user_payment_methods(uid, None).await?;
    let pm = lnvps_db::UserPaymentMethod {
        id: 0,
        user_id: uid,
        created: chrono::Utc::now(),
        provider: "nwc".to_string(),
        name: req
            .name
            .as_ref()
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty()),
        external_customer_id: None,
        external_id: nwc.into(),
        gateway_method_id: None,
        card_brand: None,
        card_last_four: None,
        exp_month: None,
        exp_year: None,
        is_default: existing.is_empty(),
        enabled: true,
    };
    let id = this.db.insert_user_payment_method(&pm).await?;
    let saved = this.db.get_user_payment_method(id).await?;
    ApiData::ok(saved.into())
}

/// Update a saved payment method: set it as default and/or enable-disable it.
async fn v1_patch_payment_method(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    req: Json<PatchPaymentMethodRequest>,
) -> ApiResult<PaymentMethodResponse> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;

    let mut method = this.db.get_user_payment_method(id).await?;
    if method.user_id != uid {
        return ApiData::err("Payment method not found");
    }

    if let Some(enabled) = req.enabled {
        method.enabled = enabled;
    }
    if let Some(name) = &req.name {
        method.name = name
            .clone()
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());
    }
    if req.is_default == Some(true) {
        // Only one default: clear the flag on the user's other methods.
        for mut other in this.db.list_user_payment_methods(uid, None).await? {
            if other.id != id && other.is_default {
                other.is_default = false;
                this.db.update_user_payment_method(&other).await?;
            }
        }
        method.is_default = true;
    } else if req.is_default == Some(false) {
        method.is_default = false;
    }
    this.db.update_user_payment_method(&method).await?;
    ApiData::ok(this.db.get_user_payment_method(id).await?.into())
}

/// Delete a saved payment method.
async fn v1_delete_payment_method(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<()> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let method = this.db.get_user_payment_method(id).await?;
    if method.user_id != uid {
        return ApiData::err("Payment method not found");
    }
    if let Some(gateway_id) = method.gateway_method_id {
        let gateway = match this.sub_handler.card_gateway().await {
            Ok(Some(g)) => g,
            Ok(None) => return ApiData::err("Payment gateway is not configured"),
            Err(e) => return Err(ApiError::internal(e)),
        };
        gateway
            .delete_saved_method(gateway_id)
            .await
            .map_err(ApiError::internal)?;
    }
    this.db.delete_user_payment_method(id).await?;
    ApiData::ok(())
}

/// Notification channels configured on this server. The UI can use this to
/// show/hide the relevant contact inputs since there's no point offering a
/// channel that isn't configured on the backend.
#[derive(serde::Serialize)]
struct NotificationChannels {
    /// Nostr NIP-17 direct messages
    nip17: bool,
    /// Email (SMTP) notifications
    email: bool,
    /// Telegram bot notifications
    telegram: bool,
    /// WhatsApp Cloud API notifications
    whatsapp: bool,
}

/// List which notification channels are configured on this server.
async fn v1_notification_channels(
    State(this): State<RouterState>,
) -> ApiResult<NotificationChannels> {
    ApiData::ok(NotificationChannels {
        nip17: this.settings.nostr.is_some(),
        email: this.settings.smtp.is_some(),
        telegram: this.settings.telegram.is_some(),
        whatsapp: this.settings.whatsapp.is_some(),
    })
}

#[derive(serde::Serialize)]
struct TelegramLinkResponse {
    /// Deep link the user should open to link their Telegram chat
    url: String,
    /// One-time token embedded in the deep link
    token: String,
}

/// Generate a Telegram account-linking deep link.
///
/// Stores a fresh one-time token on the user; the bot completes linking when
/// the user opens the returned URL and presses Start.
async fn v1_telegram_link(
    auth: Nip98Auth,
    State(this): State<RouterState>,
) -> ApiResult<TelegramLinkResponse> {
    let Some(tg) = this.settings.telegram.as_ref() else {
        return ApiData::err("Telegram notifications are not enabled on this server");
    };
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let mut user = this.db.get_user(uid).await?;

    let token = hex::encode(rand::random::<[u8; 16]>());
    user.telegram_link_token = Some(token.clone());
    this.db.update_user(&user).await?;

    ApiData::ok(TelegramLinkResponse {
        url: format!("https://t.me/{}?start={}", tg.username, token),
        token,
    })
}

/// Unlink the user's Telegram chat and disable Telegram notifications.
async fn v1_telegram_unlink(auth: Nip98Auth, State(this): State<RouterState>) -> ApiResult<()> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let mut user = this.db.get_user(uid).await?;

    user.telegram_chat_id = None;
    user.telegram_link_token = None;
    user.contact_telegram = false;
    this.db.update_user(&user).await?;

    ApiData::ok(())
}

#[derive(serde::Deserialize)]
struct WhatsappVerifyRequest {
    /// Phone number in E.164 format, e.g. `+15551234567`
    number: String,
}

#[derive(serde::Deserialize)]
struct WhatsappConfirmRequest {
    code: String,
}

/// Start WhatsApp verification: store the number, generate a code and send it
/// via the configured verification template.
async fn v1_whatsapp_verify(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Json(req): Json<WhatsappVerifyRequest>,
) -> ApiResult<()> {
    let Some(wa) = this.settings.whatsapp.as_ref() else {
        return ApiData::err("WhatsApp notifications are not enabled on this server");
    };
    let number = req.number.trim();
    if crate::notifications::normalize_number(number).len() < 6 {
        return ApiData::err("A valid phone number in international format is required");
    }

    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let mut user = this.db.get_user(uid).await?;

    // Cap sends per account, not just per IP. The IP bucket alone does not stop
    // an attacker spreading across addresses to pump WhatsApp messages at
    // arbitrary numbers on our bill.
    if let Err(retry_after) = WHATSAPP_SEND_LIMITER.check(uid) {
        return Err(ApiError::with_status(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            format!(
                "Too many verification codes requested. Try again in {} seconds.",
                retry_after
            ),
        ));
    }

    // 6-digit numeric code. Only the SHA-256 hash is stored (compared by hash
    // on confirm), and the attempt counter resets with each new code so a
    // fresh code always gets a fresh brute-force budget.
    let code = format!("{:06}", rand::random::<u32>() % 1_000_000);
    user.whatsapp_number = Some(number.to_string());
    user.whatsapp_verified = false;
    user.whatsapp_verify_code = Some(lnvps_db::hash_verify_token(&code));
    user.whatsapp_verify_attempts = 0;
    this.db.update_user(&user).await?;

    let client = crate::notifications::WhatsAppClient::new(wa, reqwest::Client::new());
    if let Err(e) = client
        .send_template(number, &wa.verify_template, &wa.verify_template_lang, &code)
        .await
    {
        error!("Failed to send WhatsApp verification to {}: {}", number, e);
        return ApiData::err("Failed to send verification code, please check the number");
    }

    ApiData::ok(())
}

/// Per-account cap on WhatsApp verification sends.
///
/// Each send costs money and lands a message on a number the caller chose, so
/// this is both a spend control and an anti-harassment control. The per-IP
/// strict bucket does not cover it: an attacker with many addresses would
/// otherwise get unlimited sends from one account.
static WHATSAPP_SEND_LIMITER: LazyLock<UserRateLimiter> =
    LazyLock::new(|| UserRateLimiter::new(5, Duration::from_secs(60 * 60)));

/// Maximum failed confirmation attempts before a pending WhatsApp code is
/// invalidated and a fresh one must be requested. A 6-digit code with no cap
/// is brute-forceable online (~500k requests); 10 failures leaves the chance
/// of a lucky guess negligible while never locking out a legitimate user who
/// fat-fingers the code.
const WHATSAPP_MAX_VERIFY_ATTEMPTS: u8 = 10;

/// Outcome of one WhatsApp confirmation attempt against the pending state.
enum WhatsappConfirmOutcome {
    /// Code matched — mark verified and enable WhatsApp contact.
    Verified,
    /// Code wrong but attempts remain — persist the incremented counter.
    WrongCode,
    /// Code wrong and the brute-force budget is exhausted — invalidate the
    /// pending code so a fresh one must be requested.
    LockedOut,
    /// No pending code at all.
    NoPendingCode,
}

/// Evaluate a submitted WhatsApp code against the pending (hashed) code and
/// attempt counter. Pure so the brute-force state machine is directly testable;
/// the handler persists the resulting mutation.
fn whatsapp_confirm_outcome(user: &lnvps_db::User, code: &str) -> WhatsappConfirmOutcome {
    let Some(expected) = &user.whatsapp_verify_code else {
        return WhatsappConfirmOutcome::NoPendingCode;
    };
    if !expected.is_empty() && *expected == lnvps_db::hash_verify_token(code) {
        return WhatsappConfirmOutcome::Verified;
    }
    if user.whatsapp_verify_attempts.saturating_add(1) >= WHATSAPP_MAX_VERIFY_ATTEMPTS {
        WhatsappConfirmOutcome::LockedOut
    } else {
        WhatsappConfirmOutcome::WrongCode
    }
}

/// Confirm WhatsApp verification by matching the code; enables the number.
async fn v1_whatsapp_confirm(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Json(req): Json<WhatsappConfirmRequest>,
) -> ApiResult<()> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let mut user = this.db.get_user(uid).await?;

    match whatsapp_confirm_outcome(&user, req.code.trim()) {
        WhatsappConfirmOutcome::Verified => {
            user.whatsapp_verified = true;
            user.whatsapp_verify_code = None;
            user.whatsapp_verify_attempts = 0;
            user.contact_whatsapp = true;
            this.db.update_user(&user).await?;
            ApiData::ok(())
        }
        WhatsappConfirmOutcome::WrongCode => {
            user.whatsapp_verify_attempts = user.whatsapp_verify_attempts.saturating_add(1);
            this.db.update_user(&user).await?;
            ApiData::err("Invalid or expired verification code")
        }
        WhatsappConfirmOutcome::LockedOut => {
            // Exhausting the budget invalidates the code: the user must
            // request a fresh one (which resets the counter) instead of
            // getting unlimited guesses.
            user.whatsapp_verify_code = None;
            user.whatsapp_verify_attempts = 0;
            this.db.update_user(&user).await?;
            ApiData::err("Invalid or expired verification code")
        }
        WhatsappConfirmOutcome::NoPendingCode => {
            ApiData::err("Invalid or expired verification code")
        }
    }
}

/// Remove the user's WhatsApp number and disable WhatsApp notifications.
async fn v1_whatsapp_unlink(auth: Nip98Auth, State(this): State<RouterState>) -> ApiResult<()> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let mut user = this.db.get_user(uid).await?;

    user.whatsapp_number = None;
    user.whatsapp_verified = false;
    user.whatsapp_verify_code = None;
    user.whatsapp_verify_attempts = 0;
    user.contact_whatsapp = false;
    this.db.update_user(&user).await?;

    ApiData::ok(())
}

/// Hosts indexed by id, for building VM status payloads in bulk.
///
/// Every host, disabled ones included: `list_hosts()` is the *placement*
/// listing, and a VM whose host is missing from this map loses its
/// `host_sunset_date` and `cpu_arch` (see [`vm_to_status`]). A disabled host is
/// usually one being decommissioned, so the warning users need most was the one
/// that disappeared — and only from the list, since `v1_get_vm` reads the host
/// with the unfiltered `get_host()` and still showed it.
async fn vm_status_hosts(db: &Arc<dyn LNVpsDb>) -> Result<HashMap<u64, VmHost>> {
    Ok(db
        .list_hosts_all()
        .await?
        .into_iter()
        .map(|h| (h.id, h))
        .collect())
}

/// List VMs belonging to user
async fn v1_list_vms(
    auth: Nip98Auth,
    State(this): State<RouterState>,
) -> ApiResult<Vec<ApiVmStatus>> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let vms = this.db.list_user_vms(uid).await?;
    // Bulk-load hosts once (there are few) and index by id, instead of a
    // per-VM host lookup inside vm_to_status.
    let hosts = vm_status_hosts(&this.db).await?;
    let mut ret = vec![];
    for vm in vms {
        let vm_id = vm.id;
        let host = hosts.get(&vm.host_id).cloned();
        ret.push(
            vm_to_status(
                &this.db,
                vm,
                host,
                this.state.get_state(vm_id).await,
                this.settings.delete_after,
                this.settings.max_prepay_days,
            )
            .await?,
        );
    }

    ApiData::ok(ret)
}

/// Get status of a VM
async fn v1_get_vm(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<ApiVmStatus> {
    let (_uid, vm) = get_user_vm(&auth, &this, id).await?;
    let host = this.db.get_host(vm.host_id).await.ok();
    ApiData::ok(
        vm_to_status(
            &this.db,
            vm,
            host,
            this.state.get_state(id).await,
            this.settings.delete_after,
            this.settings.max_prepay_days,
        )
        .await?,
    )
}

/// Update a VM config
async fn v1_patch_vm(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(data): Json<VMPatchRequest>,
) -> ApiResult<()> {
    let (uid, old_vm) = get_user_vm(&auth, &this, id).await?;

    let mut vm = old_vm.clone();
    let mut vm_config = false;
    let mut host_config = false;
    if let Some(k) = data.ssh_key_id {
        let ssh_key = this.db.get_user_ssh_key(k).await?;
        if ssh_key.user_id != uid {
            return Err(ApiError::forbidden("SSH key doesnt belong to you"));
        }
        vm.ssh_key_id = Some(ssh_key.id);
        vm_config = true;
        host_config = true;
    }

    if let Some(ptr) = &data.reverse_dns {
        let mut ips = this.db.list_vm_ip_assignments(vm.id).await?;
        for ip in ips.iter_mut() {
            ip.dns_reverse = Some(ptr.to_string());
            this.sub_handler
                .vm_provisioner()
                .network
                .update_reverse_ip_dns(ip)
                .await?;
            this.db.update_vm_ip_assignment(ip).await?;
        }
    }

    // Handle auto-renewal setting change — stored on the subscription, not the VM
    if let Some(auto_renewal) = data.auto_renewal_enabled {
        let mut sub = this
            .db
            .get_subscription_by_line_item_id(vm.subscription_line_item_id)
            .await?;
        sub.auto_renewal_enabled = auto_renewal;
        this.db.update_subscription(&sub).await?;
    }

    if vm_config {
        this.db.update_vm(&vm).await?;
    }
    if host_config {
        let info = FullVmInfo::load(vm.id, this.db.clone()).await?;
        let host = this.db.get_host(vm.host_id).await?;
        let client = get_host_client(&this.db, &host, &this.settings.provisioner).await?;
        client.configure_vm(&info).await?;

        // Log VM configuration change
        let _ = this
            .history
            .log_vm_configuration_changed(vm.id, Some(uid), &old_vm, &vm, None)
            .await;
    }

    ApiData::ok(())
}

/// List available VM OS images
/// Query parameters for the OS image listing.
#[derive(serde::Deserialize)]
struct ImageListQuery {
    /// Optional CPU architecture filter (e.g. `x86_64`, `amd64`, `arm64`,
    /// `aarch64`). When set, only images matching that architecture (plus
    /// architecture-agnostic images) are returned.
    arch: Option<String>,
}

/// Whether an image with `image_arch` should be included given an optional
/// requested-architecture `filter`.
///
/// `None` filter includes everything. Architecture-agnostic images
/// (`CpuArch::Unknown`) always match so they remain deployable on any host.
fn image_matches_arch(image_arch: CpuArch, filter: Option<CpuArch>) -> bool {
    match filter {
        Some(arch) => image_arch == arch || matches!(image_arch, CpuArch::Unknown),
        None => true,
    }
}

async fn v1_list_vm_images(
    State(this): State<RouterState>,
    Query(q): Query<ImageListQuery>,
) -> ApiResult<Vec<ApiVmOsImage>> {
    // Parse the optional architecture filter up-front so a bad value is a clear
    // 400 rather than silently returning everything.
    let arch_filter = match &q.arch {
        Some(s) => Some(
            s.parse::<CpuArch>()
                .map_err(|_| ApiError::bad_request(format!("Invalid cpu architecture: {}", s)))?,
        ),
        None => None,
    };

    let images = this.db.list_os_image().await?;

    // Compute popularity as the fraction of active VMs using each image
    let counts: HashMap<u64, u64> = this.db.count_vms_by_os_image().await?.into_iter().collect();
    let total: u64 = counts.values().sum();

    let ret = images
        .into_iter()
        .filter(|i| i.enabled)
        // Architecture filter: keep images matching the requested arch, plus
        // architecture-agnostic images (`Unknown` = any).
        .filter(|i| image_matches_arch(i.cpu_arch, arch_filter))
        .map(|i| {
            let count = counts.get(&i.id).copied().unwrap_or(0);
            let mut image: ApiVmOsImage = i.into();
            image.popularity = if total > 0 {
                count as f32 / total as f32
            } else {
                0.0
            };
            image
        })
        .collect();
    ApiData::ok(ret)
}

#[derive(serde::Deserialize)]
struct ExchangeRateQuery {
    /// Base currency to quote rates from (e.g. `EUR`). Defaults to `BTC`.
    base: Option<String>,
}

/// Public exchange-rate feed for cross-currency reconciliation (issue #230).
///
/// Returns the rates the pricing engine maintains, quoted from `base` (default
/// `BTC`): `1` unit of `base` = `rates[X]` units of `X`. Public and cacheable
/// (rates change slowly). Clients derive any pair as `rates[B] / rates[A]`.
async fn v1_exchange_rate(
    State(this): State<RouterState>,
    Query(q): Query<ExchangeRateQuery>,
) -> ApiResult<ApiExchangeRates> {
    let base = match q.base.as_deref() {
        Some(b) => match b.parse::<Currency>() {
            Ok(c) => c,
            Err(_) => return ApiData::err("Invalid base currency"),
        },
        None => Currency::BTC,
    };
    let rates = ApiExchangeRates::build(base, &this.rates).await?;
    ApiData::ok(rates)
}

/// List available VM templates (Offers)
fn sold_out_flag(result: anyhow::Result<bool>, kind: &str, id: u64) -> bool {
    match result {
        Ok(flag) => flag,
        Err(e) => {
            warn!("Failed to compute almost_sold_out for {kind} {id}: {e}");
            false
        }
    }
}

async fn v1_list_vm_templates(State(this): State<RouterState>) -> ApiResult<ApiTemplatesResponse> {
    let hc = HostCapacityService::new(this.db.clone());
    let templates = hc.list_available_vm_templates().await?;

    let cost_plans: HashSet<u64> = templates.iter().map(|t| t.cost_plan_id).collect();
    let regions: HashMap<u64, Region> = this
        .db
        .list_host_region()
        .await?
        .into_iter()
        .map(|h| (h.id, h))
        .collect();

    let cost_plans: Vec<_> = cost_plans
        .into_iter()
        .map(|i| this.db.get_cost_plan(i))
        .collect();

    let cost_plans: HashMap<u64, lnvps_db::VmCostPlan> = join_all(cost_plans)
        .await
        .into_iter()
        .filter_map(|c| {
            let c = c.ok()?;
            Some((c.id, c))
        })
        .collect();

    let host_capacities = hc.host_capacities().await?;
    let mut ret: Vec<ApiVmTemplate> = Vec::new();
    for i in &templates {
        let Some(cp) = cost_plans.get(&i.cost_plan_id) else {
            continue;
        };
        let Some(hr) = regions.get(&i.region_id) else {
            continue;
        };
        let Ok(mut t) = ApiVmTemplate::from_standard_data(i, cp, hr) else {
            continue;
        };
        t.almost_sold_out = sold_out_flag(
            hc.almost_sold_out(&host_capacities, i.region_id, i).await,
            "template",
            i.id,
        );
        ret.push(t);
    }
    let custom_templates: Vec<VmCustomPricing> =
        join_all(regions.keys().map(|k| this.db.list_custom_pricing(*k)))
            .await
            .into_iter()
            .filter_map(|r| r.ok())
            .flatten()
            .filter(|r| r.enabled)
            .collect();

    let custom_template_disks: Vec<VmCustomPricingDisk> = join_all(
        custom_templates
            .iter()
            .map(|t| this.db.list_custom_pricing_disk(t.id)),
    )
    .await
    .into_iter()
    .filter_map(|r| r.ok())
    .flatten()
    .collect();

    let mut rsp = ApiTemplatesResponse {
        templates: ret,
        honours_order_id: Some(true),
        custom_template: if custom_templates.is_empty() {
            None
        } else {
            let mut api_templates: Vec<ApiCustomTemplateParams> = Vec::new();
            for t in &custom_templates {
                let Some(region) = regions.get(&t.region_id) else {
                    continue;
                };
                let mut p = ApiCustomTemplateParams::from(t, &custom_template_disks, region);
                let offer = CustomOffer {
                    pricing: t,
                    disks: &custom_template_disks,
                };
                p.almost_sold_out = sold_out_flag(
                    hc.almost_sold_out(&host_capacities, t.region_id, &offer)
                        .await,
                    "custom template",
                    t.id,
                );
                api_templates.push(p);
            }

            Some(hc.apply_host_capacity_limits(&api_templates).await?)
        },
    };
    rsp.expand_pricing(&this.rates).await?;
    ApiData::ok(rsp)
}

/// Get a price for a custom order
async fn v1_custom_template_calc(
    State(this): State<RouterState>,
    Json(req): Json<ApiCustomVmRequest>,
) -> ApiResult<ApiCustomVmPrice> {
    // create a fake template from the request to generate the price
    let mut template: VmCustomTemplate = req.into();
    let pricing = this.db.get_custom_pricing(template.pricing_id).await?;
    apply_custom_pricing_limits(&mut template, &pricing);

    // Reject out-of-range specs so the order form surfaces the error early.
    PricingEngine::validate_custom_vm_spec(&this.db, &template).await?;

    let price = PricingEngine::get_custom_vm_cost_amount(&this.db, &template).await?;
    // Include conversions to the other supported currencies, like the template
    // listing's `other_price`.
    ApiData::ok(ApiCustomVmPrice::from_price(&price, &this.rates).await?)
}

const MAX_KEYED_VM_ORDERS_PER_ACCOUNT: usize = 3;
static KEYED_VM_ORDERS: LazyLock<Mutex<HashMap<u64, usize>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct VmOrderPermit(u64);

impl VmOrderPermit {
    fn acquire(user_id: u64) -> Result<Self, ApiError> {
        let mut orders = KEYED_VM_ORDERS.lock().unwrap();
        let count = orders.entry(user_id).or_default();
        if *count >= MAX_KEYED_VM_ORDERS_PER_ACCOUNT {
            return Err(ApiError::with_status(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many concurrent VM orders for this account. Try again shortly.",
            ));
        }
        *count += 1;
        Ok(Self(user_id))
    }
}

impl Drop for VmOrderPermit {
    fn drop(&mut self) {
        let mut orders = KEYED_VM_ORDERS.lock().unwrap();
        if let std::collections::hash_map::Entry::Occupied(mut entry) = orders.entry(self.0) {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

fn validate_user_data(user_data: Option<&str>) -> Result<(), ApiError> {
    let Some(script) = user_data else {
        return Ok(());
    };
    if script.len() > 16384 {
        return Err(ApiError::new("user_data must be at most 16384 bytes"));
    }
    if !script.starts_with("#!") {
        return Err(ApiError::new("user_data must start with #!"));
    }
    if script.contains('\0') {
        return Err(ApiError::new("user_data must not contain NUL bytes"));
    }
    Ok(())
}

/// Create a custom VM order.
async fn v1_submit_custom_vm_order(
    auth: Nip98Auth,
    client_ip: ClientIp,
    State(this): State<RouterState>,
    Json(req): Json<VmOrderRequest<ApiCustomVmOrder>>,
) -> ApiResult<ApiVmStatus> {
    submit_vm_order(
        auth,
        client_ip,
        &this,
        req.order_id,
        VmOrderPayload::Custom(req.order),
    )
    .await
}

/// Create a VM order from a published template.
async fn v1_submit_vm_order(
    auth: Nip98Auth,
    client_ip: ClientIp,
    State(this): State<RouterState>,
    Json(req): Json<VmOrderRequest<CreateVmRequest>>,
) -> ApiResult<ApiVmStatus> {
    submit_vm_order(
        auth,
        client_ip,
        &this,
        req.order_id,
        VmOrderPayload::Standard(req.order),
    )
    .await
}

async fn submit_vm_order(
    auth: Nip98Auth,
    client_ip: ClientIp,
    this: &RouterState,
    order_id: Option<Uuid>,
    payload: VmOrderPayload,
) -> ApiResult<ApiVmStatus> {
    if order_id.is_some()
        && let Some(event) = auth.event()
        && !event.tags.iter().any(|tag| {
            let fields = tag.as_slice();
            fields.first().is_some_and(|name| name == "payload") && fields.get(1).is_some()
        })
    {
        return Err(ApiError::unauthorized(
            "A signed payload is required for order_id",
        ));
    }

    validate_user_data(match &payload {
        VmOrderPayload::Standard(req) => req.user_data.as_deref(),
        VmOrderPayload::Custom(req) => req.user_data.as_deref(),
    })?;
    let pubkey = auth.pubkey();
    let uid = match this.db.find_order_user(&pubkey).await? {
        Some(uid) => uid,
        None => this.db.upsert_user(&pubkey).await?,
    };
    let keyed = if let Some(order_id) = order_id {
        let id = *order_id.as_bytes();
        let digest = payload.digest().map_err(ApiError::internal)?;
        let existing = this.db.find_vm_order(uid, id).await?;
        let permit = VmOrderPermit::acquire(uid)?;
        if let Some(identity) = existing {
            return replay_vm_order(this, uid, digest, identity).await;
        }
        Some((id, digest, permit))
    } else {
        None
    };

    enforce_account_limit(AccountAction::VmOrder, uid).await?;
    capture_client_geo(this, uid, client_ip).await;
    crate::api::screen_customer(this, uid).await;
    lnvps_api_common::sanctions::ensure_orders_allowed(this.db.as_ref(), uid).await?;
    let user = this.db.get_user(uid).await?;

    let claim = if let Some((id, digest, _permit)) = &keyed {
        match this.db.claim_vm_order(uid, *id, *digest).await? {
            VmOrderClaim::Existing(identity) => {
                return replay_vm_order(this, uid, *digest, identity).await;
            }
            VmOrderClaim::New(claim) => Some(claim),
        }
    } else {
        None
    };

    let provisioner = this.sub_handler.vm_provisioner();
    let (order, cpu, memory) = match payload {
        VmOrderPayload::Standard(req) => {
            let template = this.db.get_vm_template(req.template_id).await?;
            let order = provisioner
                .prepare_standard_order(
                    uid,
                    &template,
                    req.image_id,
                    req.ssh_key_id,
                    req.ref_code,
                    None,
                    req.user_data,
                )
                .await?;
            (order, template.cpu, template.memory)
        }
        VmOrderPayload::Custom(req) => {
            let (cpu, memory) = (req.spec.cpu, req.spec.memory);
            let order = provisioner
                .prepare_custom_order(
                    uid,
                    req.spec.into(),
                    req.image_id,
                    req.ssh_key_id,
                    req.ref_code,
                    req.user_data,
                )
                .await?;
            (order, cpu, memory)
        }
    };
    if let Err(error) = ensure_hourly_order_funded(this, &order).await {
        drop(claim);
        if error.code == StatusCode::BAD_REQUEST {
            flag_suspicious_order(this, &user, None, cpu, memory).await;
        }
        return Err(error);
    }

    let permit = keyed.map(|(_, _, permit)| permit);
    let state = this.clone();
    // Keep creation and its follow-ups running if the request is cancelled.
    let (vm, subscription_id, _permit) = tokio::spawn(async move {
        let (vm, subscription_id) = match claim {
            Some(claim) => {
                let (vm, subscription_id) = claim.commit(order).await?;
                (vm, Some(subscription_id))
            }
            None => (provisioner.save_vm_order(order).await?, None),
        };
        flag_suspicious_order(&state, &user, Some(vm.id), cpu, memory).await;
        state
            .history
            .log_vm_created(&vm, Some(uid), None)
            .await
            .ok();
        Ok::<_, ApiError>((vm, subscription_id, permit))
    })
    .await
    .map_err(ApiError::internal)??;

    match subscription_id {
        Some(id) => keyed_vm_order_status(this, uid, vm.id, id).await,
        None => ApiData::ok(ordered_vm_status(this, vm, None).await?),
    }
}

async fn replay_vm_order(
    this: &RouterState,
    user_id: u64,
    request_digest: [u8; 32],
    identity: VmOrderIdentity,
) -> ApiResult<ApiVmStatus> {
    if identity.request_digest.as_slice() != request_digest {
        return Err(ApiError::conflict("order_id has already been used"));
    }
    keyed_vm_order_status(this, user_id, identity.vm_id, identity.subscription_id).await
}

async fn keyed_vm_order_status(
    this: &RouterState,
    user_id: u64,
    vm_id: u64,
    subscription_id: u64,
) -> ApiResult<ApiVmStatus> {
    let order = this
        .db
        .get_vm_order_result(user_id, vm_id, subscription_id)
        .await?;
    let status = ordered_vm_status(this, order.vm, Some(&order.status)).await;
    this.db
        .get_vm_order_result(user_id, vm_id, subscription_id)
        .await?;
    ApiData::ok(status?)
}

async fn ordered_vm_status(
    this: &RouterState,
    vm: Vm,
    order: Option<&VmOrderStatusData>,
) -> Result<ApiVmStatus, ApiError> {
    let host = this.db.get_host(vm.host_id).await.ok();
    Ok(vm_to_status_with_order(
        &this.db,
        vm,
        host,
        None,
        this.settings.delete_after,
        this.settings.max_prepay_days,
        order,
    )
    .await?)
}

/// List user SSH keys
async fn v1_list_ssh_keys(
    auth: Nip98Auth,
    State(this): State<RouterState>,
) -> ApiResult<Vec<ApiUserSshKey>> {
    let uid = this.db.upsert_user(&auth.pubkey()).await?;
    let vms = this.db.list_user_vms(uid).await?;
    let ret = this
        .db
        .list_user_ssh_key(uid)
        .await?
        .into_iter()
        .map(|i| {
            let mut key: ApiUserSshKey = i.into();
            key.vms = vms
                .iter()
                .filter(|vm| !vm.deleted && vm.ssh_key_id == Some(key.id))
                .map(|vm| vm.id)
                .collect();
            key
        })
        .collect();
    ApiData::ok(ret)
}

/// Add new SSH key to account
async fn v1_add_ssh_key(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Json(req): Json<CreateSshKey>,
) -> ApiResult<ApiUserSshKey> {
    let uid = this.db.upsert_user(&auth.pubkey()).await?;

    let pk: PublicKey = req
        .key_data
        .parse()
        .map_err(|_| ApiError::bad_request("Invalid SSH public key format"))?;
    let key_name = if !req.name.is_empty() {
        &req.name
    } else {
        pk.comment()
    };
    let mut new_key = lnvps_db::UserSshKey {
        name: key_name.to_string(),
        user_id: uid,
        key_data: pk
            .to_openssh()
            .map_err(|e| ApiError::internal(format!("Failed to encode SSH key: {}", e)))?
            .into(),
        ..Default::default()
    };
    lnvps_api_common::record_audit(
        this.db.as_ref(),
        lnvps_api_common::with_client(
            lnvps_db::NewAuditEntry::new("user", Some(uid), "user.ssh_key.add")
                .auth(auth.auth_method(), None)
                .target("user", uid)
                .change(None, Some(new_key.name.clone())),
            &client,
        ),
    )
    .await?;
    let key_id = this.db.insert_user_ssh_key(&new_key).await?;
    new_key.id = key_id;

    ApiData::ok(new_key.into())
}

/// Delete an SSH key from account
async fn v1_delete_ssh_key(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<()> {
    let uid = this.db.upsert_user(&auth.pubkey()).await?;

    let ssh_key = this.db.get_user_ssh_key(id).await?;
    if ssh_key.user_id != uid {
        return ApiData::err("SSH key not found");
    }

    // Prevent deleting a key that is still in use by an active VM, otherwise the
    // database foreign key constraint (fk_vm_ssh_key_id) would fail with an
    // opaque internal error.
    let vms = this.db.list_user_vms(uid).await?;
    if vms.iter().any(|vm| vm.ssh_key_id == Some(id)) {
        return ApiData::err("SSH key is in use by one or more VMs and cannot be deleted");
    }

    this.db.delete_user_ssh_key(id).await?;
    ApiData::ok(())
}

async fn ensure_hourly_order_funded(
    this: &RouterState,
    order: &NewVmOrder,
) -> Result<(), ApiError> {
    if order.subscription.interval_type == IntervalType::Hour
        && !this.sub_handler.credit_covers_vm_order(order).await?
    {
        return Err(ApiError::new(
            "Hourly plans are paid from account credit. Top up your credit and turn on \
             'apply credit automatically' so it covers the first billing interval, including tax.",
        ));
    }
    Ok(())
}

/// Renew(Extend) a VM
///
/// **Deprecated** — VM billing is a subscription like any other. Use
/// `GET /api/v1/subscriptions/{id}/renew` with the VM's subscription id
/// (`ApiVmStatus.subscription_id`, `None` only for a VM that was never paid)
/// instead; it takes the same `method` / `intervals` query and resolves saved
/// payment methods identically. This
/// route is a thin wrapper that looks up the VM's subscription and calls the
/// same handler, so it stays for backward compatibility and will be removed in
/// a future release.
async fn v1_renew_vm(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<PaymentMethodQuery>,
) -> ApiResult<ApiVmPayment> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    enforce_account_limit(AccountAction::Payment, uid).await?;
    let intervals = q.validated_intervals()?;
    let vm_line = this
        .db
        .get_subscription_line_item(vm.subscription_line_item_id)
        .await?;

    let (method, mode) = crate::api::resolve_payment_mode(&this, uid, &q).await?;
    let payment = this
        .sub_handler
        .renew_subscription_with_discount(
            vm_line.subscription_id,
            method,
            intervals,
            mode,
            q.code.clone(),
        )
        .await?;
    crate::api::record_swap_client(
        &this,
        uid,
        payment.payment_method,
        &payment.id,
        payment.external_data.as_str(),
        &client,
    )
    .await;

    let discount = crate::api::discount_line(&this.db, &payment.id).await;
    let credit = crate::api::credit_line(&this.db, &payment).await;
    let mut out = ApiVmPayment::from_subscription_payment(payment, id)?;
    out.discount = discount;
    out.credit = credit;
    ApiData::ok(out)
}

/// Price a VM renewal without creating a payment
///
/// Returns exactly what `GET /api/v1/vm/{id}/renew` would charge for the same
/// `method` / `intervals` / `code`, and creates nothing: no payment row, no
/// Lightning invoice, no Revolut order. A discount code that cannot be used
/// fails with the same error as the renew endpoint. Quoting a code never
/// consumes its usage limit — that happens at settlement.
///
/// `method` also accepts the off-session values `saved` and `nwc`, priced as
/// `revolut` and `lightning` respectively.
async fn v1_quote_vm_renewal(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<PaymentMethodQuery>,
) -> ApiResult<ApiRenewalQuote> {
    let (_uid, vm) = get_user_vm(&auth, &this, id).await?;
    let intervals = q.validated_intervals()?;
    let vm_line = this
        .db
        .get_subscription_line_item(vm.subscription_line_item_id)
        .await?;

    let method = crate::api::resolve_quote_method(&q);
    let quote = this
        .sub_handler
        .quote_renewal(vm_line.subscription_id, method, intervals, q.code.clone())
        .await?;
    ApiData::ok(quote.into())
}

/// LNURL-pay callback response (LUD-06).
///
/// We define this locally instead of using `lnurl::pay::LnURLPayInvoice`
/// because that type always serializes a non-spec `hodl_invoice` field
/// (even as `null`), which trips up strict wallets such as LNbits.
/// See https://github.com/LNVPS/api/issues/197.
#[derive(Serialize)]
struct LnUrlPayCallbackResponse {
    /// Encoded BOLT11 invoice
    pr: String,
    /// Routing hints (unused, kept for LUD-06 compatibility)
    routes: Vec<serde_json::Value>,
}

impl LnUrlPayCallbackResponse {
    fn new(pr: String) -> Self {
        Self { pr, routes: vec![] }
    }
}

/// Extend a VM by LNURL payment
async fn v1_renew_vm_lnurlp(
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<AmountQuery>,
) -> Result<Json<LnUrlPayCallbackResponse>, Json<lnurl::Response>> {
    let vm = this.db.get_vm(id).await.map_err(|_| {
        Json(lnurl::Response::Error {
            reason: "VM not found".to_string(),
        })
    })?;
    if vm.deleted {
        return Err(lnurl::Response::Error {
            reason: "VM not found".to_string(),
        }
        .into());
    }
    if q.amount < 1000 {
        return Err(lnurl::Response::Error {
            reason: "Amount must be greater than 1000".to_string(),
        }
        .into());
    }
    let invoice_err = |_| {
        Json(lnurl::Response::Error {
            reason: "Error generating invoice".to_string(),
        })
    };

    // An hourly VM renews itself from account credit every hour, so a payment
    // to its LNURL tops the owner's credit up instead of buying time directly
    // (which the credit-only rule would refuse).
    let hourly = this
        .db
        .get_subscription_by_line_item_id(vm.subscription_line_item_id)
        .await
        .is_ok_and(|s| s.interval_type == lnvps_db::IntervalType::Hour);
    if hourly {
        let pr = crate::api::credit::new_lightning_topup(
            &this,
            vm.user_id,
            q.amount,
            format!("LNVPS credit top-up for VM {}", id),
        )
        .await
        .map_err(invoice_err)?;
        return Ok(Json(LnUrlPayCallbackResponse::new(pr)));
    }

    let rsp = this
        .sub_handler
        .renew_amount(
            id,
            CurrencyAmount::millisats(q.amount),
            PaymentMethod::Lightning,
        )
        .await
        .map_err(invoice_err)?;

    // external_data is pr for lightning payment method
    Ok(Json(LnUrlPayCallbackResponse::new(
        rsp.external_data.into(),
    )))
}

/// LNURL ad-hoc extend vm
async fn v1_lnurlp(
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> Result<Json<PayResponse>, &'static str> {
    let vm = this.db.get_vm(id).await.map_err(|_| "VM not found")?;
    if vm.deleted {
        return Err("VM not found");
    }

    let meta = vec![vec!["text/plain".to_string(), format!("Extend VM {}", id)]];
    let rsp = PayResponse {
        callback: Url::parse(&this.settings.public_url)
            .map_err(|_| "Invalid public url")?
            .join(&format!("/api/v1/vm/{}/renew-lnurlp", id))
            .map_err(|_| "Could not get callback url")?
            .to_string(),
        max_sendable: 1_000_000_000,
        min_sendable: 100_000, // TODO: calc min by using 1s extend time
        tag: Tag::PayRequest,
        metadata: serde_json::to_string(&meta).map_err(|_e| "Failed to serialize metadata")?,
        comment_allowed: None,
        allows_nostr: None,
        nostr_pubkey: None,
    };
    Ok(Json(rsp))
}

/// Start a VM
async fn v1_start_vm(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<()> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    let host = this.db.get_host(vm.host_id).await?;
    let client = get_host_client(&this.db, &host, &this.settings.provisioner).await?;
    client.start_vm(&vm).await?;
    lnvps_api_common::host::record_desired_running(&this.db, client.as_ref(), &vm, true).await?;

    // Log VM start
    this.history.log_vm_started(id, Some(uid), None).await.ok();

    this.work_sender
        .send(WorkJob::CheckVm { vm_id: id })
        .await?;
    ApiData::ok(())
}

/// Stop a VM
async fn v1_stop_vm(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<()> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    let host = this.db.get_host(vm.host_id).await?;
    let client = get_host_client(&this.db, &host, &this.settings.provisioner).await?;
    client.stop_vm(&vm).await?;
    lnvps_api_common::host::record_desired_running(&this.db, client.as_ref(), &vm, false).await?;

    // Log VM stop
    this.history.log_vm_stopped(id, Some(uid), None).await.ok();

    this.work_sender
        .send(WorkJob::CheckVm { vm_id: id })
        .await?;
    ApiData::ok(())
}

/// Refuse an owner's deletion of a VM that has an open abuse case against it.
///
/// Deleting would destroy the evidence and the means of acting on the report
/// (suspending, preserving, answering the reporter) before it is resolved.
async fn ensure_vm_deletable_by_owner(db: &Arc<dyn LNVpsDb>, vm_id: u64) -> Result<(), ApiError> {
    let (open_cases, _) = db
        .list_abuse_cases(1, 0, None, Some(vm_id), Some(true))
        .await?;
    if open_cases.is_empty() {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "This VM is the subject of an open abuse case and cannot be deleted",
        ))
    }
}

/// Delete a VM the caller no longer needs.
///
/// Stops billing: the subscription is deactivated and auto-renewal turned off
/// when the worker runs the deletion. For an hourly VM the time already paid
/// for but unused is returned to the caller's account credit. Queued rather
/// than done inline, because deleting touches the host, the network and the
/// database, and the worker is the one path that does all of it.
///
/// A VM the owner cannot delete yet is refused rather than queued: one already
/// deleted (404), or one that is the subject of an open abuse case, which must
/// stay available until it is resolved.
async fn v1_delete_vm(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<()> {
    let (uid, _vm) = get_user_vm(&auth, &this, id).await?;

    ensure_vm_deletable_by_owner(&this.db, id).await?;

    lnvps_api_common::record_audit(
        this.db.as_ref(),
        lnvps_api_common::with_client(
            lnvps_db::NewAuditEntry::new("user", Some(uid), "user.vm.delete")
                .auth(auth.auth_method(), None)
                .target("vm", id),
            &client,
        ),
    )
    .await?;

    this.work_sender
        .send(WorkJob::DeleteVm {
            vm_id: id,
            reason: Some("Deleted by its owner".to_string()),
            admin_user_id: None,
            purge: false,
            by_owner: true,
        })
        .await?;
    info!("VM {} deletion requested by its owner", id);
    ApiData::ok(())
}

/// Restart a VM
async fn v1_restart_vm(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<()> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    let host = this.db.get_host(vm.host_id).await?;
    let client = get_host_client(&this.db, &host, &this.settings.provisioner).await?;
    // Hard reset (restart) the VM — previously this only issued a stop, leaving
    // the VM powered off.
    client.reset_vm(&vm).await?;
    lnvps_api_common::host::record_desired_running(&this.db, client.as_ref(), &vm, true).await?;

    // Log VM restart
    this.history
        .log_vm_restarted(id, Some(uid), None)
        .await
        .ok();

    this.work_sender
        .send(WorkJob::CheckVm { vm_id: id })
        .await?;
    ApiData::ok(())
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ReinstallRequest {
    /// Optionally switch to a different OS image during the reinstall
    image_id: Option<u64>,
}

/// Re-install a VM
async fn v1_reinstall_vm(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    body: Option<Json<ReinstallRequest>>,
) -> ApiResult<()> {
    let (uid, mut vm) = get_user_vm(&auth, &this, id).await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    lnvps_api_common::audit_user_action(
        this.db.as_ref(),
        &client,
        uid,
        auth.auth_method(),
        "vm.reinstall",
        ("vm", id),
        req.image_id.map(|i| format!("image {i}")),
    )
    .await?;

    // Reject re-install only on a *genuinely* expired VM (a concrete expiry in
    // the past). Such a VM may already be stopped/removed on the host, so
    // running the reinstall pipeline would fail with a 500. A subscription with
    // no expiry yet (e.g. a freshly provisioned VM whose payment expiry hasn't
    // propagated) is treated as active — matching the client, which shows such
    // a VM as new — rather than blocked with a misleading "renew first" error.
    // A missing/failed subscription lookup surfaces as an error, not "expired".
    let subscription = this
        .db
        .get_subscription_by_line_item_id(vm.subscription_line_item_id)
        .await?;
    if is_vm_expired(subscription.expires, Utc::now()) {
        return Err(ApiError::payment_required(
            "Cannot re-install an expired VM, please renew it first",
        ));
    }

    let old_image_id = vm.image_id;
    let new_image_id = req.image_id.unwrap_or(old_image_id);
    let changing_image = new_image_id != old_image_id;

    // Optionally switch to a different OS image. Persist the change before
    // loading FullVmInfo so the reinstall pipeline provisions the new image.
    if changing_image || vm.user_data.is_some() {
        let image = this.db.get_os_image(new_image_id).await?;
        if changing_image && !image.enabled {
            return Err(ApiError::forbidden("OS image is not available"));
        }
        check_user_data_image(&image, vm.user_data.as_ref().map(|script| script.as_str()))?;
    }
    if changing_image {
        vm.image_id = new_image_id;
        this.db.update_vm(&vm).await?;
    }

    // Without a real job-feedback service (dev/tests without Redis) run the
    // reinstall pipeline inline so behaviour is unchanged. In production the
    // work is dispatched to the worker (below), which serialises it with spawn
    // and avoids a reinstall racing an in-flight spawn.
    let Some(feedback) = this.feedback.clone() else {
        this.sub_handler
            .vm_provisioner()
            .reinstall_vm(vm.id)
            .await?;
        this.history
            .log_vm_reinstalled(id, Some(uid), old_image_id, new_image_id, None)
            .await
            .ok();
        this.work_sender
            .send(WorkJob::CheckVm { vm_id: id })
            .await?;
        return ApiData::ok(());
    };

    // Temporary reply channel the worker publishes the reinstall result on.
    let reply_channel = format!("reinstall-{}-{:032x}", vm.id, rand::random::<u128>());
    let channel_name = JobFeedback::channel_name(&reply_channel);

    // Subscribe BEFORE dispatching so we can't miss the reply.
    let mut stream = feedback
        .subscribe(&channel_name)
        .await
        .map_err(|e| ApiError::new(format!("Failed to subscribe to reply channel: {e}")))?;

    this.work_sender
        .send(WorkJob::ReinstallVm {
            vm_id: vm.id,
            user_id: Some(uid),
            old_image_id,
            new_image_id,
            reply_channel,
        })
        .await?;

    // Wait for the worker to finish (bounded). A reinstall re-imports the primary
    // disk, which can take a while on large disks. If it exceeds the bound we
    // return success and let the job keep running (a CheckVm refreshes cached
    // state) rather than surfacing an error for an operation still in progress.
    match tokio::time::timeout(Duration::from_secs(180), stream.next()).await {
        Ok(Some(Ok(fb))) => match fb.status {
            JobFeedbackStatus::Completed { .. } => ApiData::ok(()),
            JobFeedbackStatus::Failed { error } => {
                Err(ApiError::new(format!("Reinstall failed: {error}")))
            }
            // Any interim status (shouldn't occur on this channel) — treat as
            // still-running and let the client poll VM state.
            _ => ApiData::ok(()),
        },
        Ok(Some(Err(e))) => Err(ApiError::new(format!("Reinstall reply error: {e}"))),
        Ok(None) => Err(ApiError::new("Reinstall reply channel closed")),
        Err(_) => {
            info!(
                "Reinstall of VM {} still in progress after 180s; returning to client",
                vm.id
            );
            ApiData::ok(())
        }
    }
}

async fn ensure_vm_active(this: &RouterState, vm: &Vm, what: &str) -> Result<(), ApiError> {
    let subscription = this
        .db
        .get_subscription_by_line_item_id(vm.subscription_line_item_id)
        .await?;
    if is_vm_expired(subscription.expires, Utc::now()) {
        return Err(ApiError::payment_required(format!(
            "Cannot {what} an expired VM, please renew it first"
        )));
    }
    Ok(())
}

async fn v1_list_vm_snapshots(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<Vec<ApiVmSnapshot>> {
    let (_, vm) = get_user_vm(&auth, &this, id).await?;
    let snapshots = this
        .sub_handler
        .vm_provisioner()
        .list_snapshots(vm.id)
        .await?;
    ApiData::ok(snapshots.into_iter().map(Into::into).collect())
}

async fn run_vm_snapshot(
    this: &RouterState,
    vm: &Vm,
    uid: u64,
    action: SnapshotAction,
) -> Result<(), ApiError> {
    let Some(feedback) = this.feedback.clone() else {
        let result = this
            .sub_handler
            .vm_provisioner()
            .run_snapshot_action(vm.id, Some(uid), &action, &this.history)
            .await;
        if !matches!(action, SnapshotAction::Delete { .. }) {
            this.work_sender
                .send(WorkJob::CheckVm { vm_id: vm.id })
                .await?;
        }
        return Ok(result?);
    };

    let reply_channel = format!("snapshot-{}-{:032x}", vm.id, rand::random::<u128>());
    let mut stream = feedback
        .subscribe(&JobFeedback::channel_name(&reply_channel))
        .await
        .map_err(|e| ApiError::new(format!("Failed to subscribe to reply channel: {e}")))?;
    this.work_sender
        .send(WorkJob::VmSnapshot {
            vm_id: vm.id,
            user_id: Some(uid),
            action,
            reply_channel,
        })
        .await?;

    match tokio::time::timeout(Duration::from_secs(180), stream.next()).await {
        Ok(Some(Ok(fb))) => match (fb.snapshot_rejection(), fb.status) {
            (Some(rejection), _) => Err(ApiError::from(lnvps_api_common::retry::OpError::from(
                rejection,
            ))),
            (None, JobFeedbackStatus::Failed { error }) => {
                Err(ApiError::new(format!("Snapshot failed: {error}")))
            }
            _ => Ok(()),
        },
        Ok(Some(Err(e))) => Err(ApiError::new(format!("Snapshot reply error: {e}"))),
        Ok(None) => Err(ApiError::new("Snapshot reply channel closed")),
        Err(_) => {
            info!(
                "Snapshot of VM {} still in progress after 180s; returning to client",
                vm.id
            );
            Ok(())
        }
    }
}

async fn v1_create_vm_snapshot(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<CreateVmSnapshotRequest>,
) -> ApiResult<ApiVmSnapshot> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    ensure_vm_active(&this, &vm, "snapshot").await?;
    let description = req.description.filter(|d| !d.is_empty());
    let slots = this
        .sub_handler
        .vm_provisioner()
        .snapshot_slots(vm.id)
        .await?;
    check_new_snapshot(&[], slots, &req.name, description.as_deref())
        .map_err(lnvps_api_common::retry::OpError::from)?;
    run_vm_snapshot(
        &this,
        &vm,
        uid,
        SnapshotAction::Create {
            name: req.name.clone(),
            description: description.clone(),
        },
    )
    .await?;
    let created = this
        .sub_handler
        .vm_provisioner()
        .list_snapshots(vm.id)
        .await?
        .into_iter()
        .find(|s| s.name == req.name)
        .unwrap_or(lnvps_api_common::host::VmSnapshot {
            name: req.name,
            description,
            created: None,
        });
    ApiData::ok(created.into())
}

async fn v1_restore_vm_snapshot(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path((id, name)): Path<(u64, String)>,
) -> ApiResult<()> {
    validate_snapshot_name(&name).map_err(lnvps_api_common::retry::OpError::from)?;
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    ensure_vm_active(&this, &vm, "restore").await?;
    run_vm_snapshot(&this, &vm, uid, SnapshotAction::Restore { name }).await?;
    ApiData::ok(())
}

async fn v1_delete_vm_snapshot(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path((id, name)): Path<(u64, String)>,
) -> ApiResult<()> {
    validate_snapshot_name(&name).map_err(lnvps_api_common::retry::OpError::from)?;
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    run_vm_snapshot(&this, &vm, uid, SnapshotAction::Delete { name }).await?;
    ApiData::ok(())
}

async fn v1_time_series(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<Vec<TimeSeriesData>> {
    let (_, vm) = get_user_vm(&auth, &this, id).await?;
    let host = this.db.get_host(vm.host_id).await?;
    let client = get_host_client(&this.db, &host, &this.settings.provisioner).await?;
    ApiData::ok(client.get_time_series_data(&vm, TimeSeries::Hourly).await?)
}

#[allow(unused)]
async fn v1_terminal_proxy(
    id: u64,
    auth: AuthQuery,
    this: RouterState,
    mut ws: WebSocket,
) -> Result<(), &'static str> {
    let pubkey = auth.resolve(&format!("/api/v1/vm/{id}/console"))?;
    let uid = this
        .db
        .upsert_user(&pubkey)
        .await
        .map_err(|_| "Insert failed")?;
    let vm = this.db.get_vm(id).await.map_err(|_| "VM not found")?;
    if uid != vm.user_id {
        return Err("VM does not belong to you");
    }

    let host = this
        .db
        .get_host(vm.host_id)
        .await
        .map_err(|_| "VM host not found")?;
    let client = get_host_client(&this.db, &host, &this.settings.provisioner)
        .await
        .map_err(|_| "Failed to get host client")?;

    let mut terminal = client.connect_terminal(&vm).await.map_err(|e| {
        error!("Failed to start terminal proxy: {}", e);
        "Failed to open terminal proxy"
    })?;

    // Bidirectional relay: WebSocket ↔ TerminalStream
    loop {
        tokio::select! {
            // Data arriving from the VM serial port → forward to WebSocket client
            msg = terminal.rx.recv() => {
                match msg {
                    Some(data) => {
                        if ws.send(Message::Binary(data.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break, // terminal channel closed
                }
            }
            // Data arriving from the WebSocket client → forward to VM serial port
            frame = ws.recv() => {
                match frame {
                    Some(Ok(Message::Binary(data))) => {
                        if terminal.tx.send(data.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if terminal.tx.send(text.as_bytes().to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {} // ping/pong handled by axum automatically
                    Some(Err(e)) => {
                        error!("WebSocket error: {}", e);
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn v1_get_payment_methods(State(this): State<RouterState>) -> ApiResult<Vec<ApiPaymentInfo>> {
    let configs = this.db.list_payment_method_configs().await?;
    ApiData::ok(build_payment_methods_response(configs))
}

fn build_payment_methods_response(
    configs: Vec<lnvps_db::PaymentMethodConfig>,
) -> Vec<ApiPaymentInfo> {
    let has_lightning = configs
        .iter()
        .any(|c| c.enabled && c.payment_method == PaymentMethod::Lightning);

    let mut ret: Vec<ApiPaymentInfo> = configs
        .into_iter()
        .filter(|c| c.enabled && c.payment_method != PaymentMethod::Gateway)
        .map(|config| {
            // Use supported_currencies from DB if set, otherwise fall back to defaults
            let currencies = if config.supported_currencies.is_empty() {
                default_currencies_for_method(config.payment_method)
            } else {
                parse_currencies(&config.supported_currencies)
            };
            ApiPaymentInfo {
                name: config.payment_method.into(),
                metadata: HashMap::new(),
                currencies,
                processing_fee_rate: config.processing_fee_rate,
                processing_fee_base: config.processing_fee_base,
                processing_fee_currency: config.processing_fee_currency,
                min_amount: config.min_amount,
                min_amount_currency: config.min_amount_currency,
            }
        })
        .collect();

    // NWC and LNURL are client-side payment methods available when Lightning is enabled
    if has_lightning {
        ret.push(ApiPaymentInfo {
            name: ApiPaymentMethod::NWC,
            metadata: HashMap::new(),
            currencies: vec![ApiCurrency::BTC],
            processing_fee_rate: None,
            processing_fee_base: None,
            processing_fee_currency: None,
            min_amount: None,
            min_amount_currency: None,
        });
        ret.push(ApiPaymentInfo {
            name: ApiPaymentMethod::LNURL,
            metadata: HashMap::new(),
            currencies: vec![ApiCurrency::BTC],
            processing_fee_rate: None,
            processing_fee_base: None,
            processing_fee_currency: None,
            min_amount: None,
            min_amount_currency: None,
        });
    }

    ret
}

/// Parse currency codes into ApiCurrency list, skipping invalid ones
fn parse_currencies(codes: &[String]) -> Vec<ApiCurrency> {
    use payments_rs::currency::Currency;
    codes
        .iter()
        .filter_map(|c| Currency::from_str(c).ok())
        .map(ApiCurrency::from)
        .collect()
}

/// Get default currencies for a payment method type
fn default_currencies_for_method(method: PaymentMethod) -> Vec<ApiCurrency> {
    match method {
        PaymentMethod::Lightning => vec![ApiCurrency::BTC],
        PaymentMethod::OnChain => vec![ApiCurrency::BTC],
        PaymentMethod::FixedFloat => vec![
            ApiCurrency::XMR,
            ApiCurrency::LTC,
            ApiCurrency::ETH,
            ApiCurrency::USDTTRC,
        ],
        PaymentMethod::Revolut => vec![ApiCurrency::EUR, ApiCurrency::USD],
        PaymentMethod::Paypal => vec![ApiCurrency::EUR, ApiCurrency::USD],
        PaymentMethod::Stripe => vec![ApiCurrency::EUR, ApiCurrency::USD],
        PaymentMethod::Gateway => vec![],
    }
}

/// Get payment status (for polling)
///
/// **Deprecated** — only resolves payments belonging to a VM subscription (it
/// looks the payer up via the VPS line item), so it cannot poll a payment for
/// any other subscription type. Use
/// `GET /api/v1/subscriptions/{id}/payments/{payment_id}`, which returns
/// `ApiSubscriptionPayment` for every subscription type (the subscription id is
/// on the payment object as `subscription_id`). Kept for backward
/// compatibility; will be removed in a future release.
async fn v1_get_payment(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<String>,
) -> ApiResult<ApiVmPayment> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let id = if let Ok(i) = hex::decode(&id) {
        i
    } else {
        return ApiData::err("Invalid payment id");
    };

    let payment = this.db.get_subscription_payment(&id).await?;
    // Ownership is asserted on the subscription (works for every subscription
    // type, not just VPS); the VM id embedded in the response is best-effort.
    let subscription = this.db.get_subscription(payment.subscription_id).await?;
    if subscription.user_id != uid {
        return Err(ApiError::forbidden("Payment does not belong to you"));
    }
    let vm_id = this
        .db
        .get_vm_by_subscription(payment.subscription_id)
        .await
        .map(|vm| vm.id)
        .unwrap_or_default();

    ApiData::ok(ApiVmPayment::from_subscription_payment(payment, vm_id)?)
}

/// Map a payment's stored tax fields to invoice display fields:
/// `(rate_label, is_reverse_charge, is_out_of_scope, note)`.
///
/// `rate_label` (e.g. `"23% (IRL)"`) is produced for lines that carried tax. The
/// reverse-charge and out-of-scope notes are EU-specific and only emitted when
/// the seller is established in the EU VAT area (`seller_in_eu`); a non-EU
/// seller shows no such note.
fn invoice_vat_display(
    treatment: Option<&str>,
    tax: u64,
    rate: Option<f32>,
    country: Option<&str>,
    seller_in_eu: bool,
) -> (Option<String>, bool, bool, Option<String>) {
    match treatment {
        Some("reverse_charge") if seller_in_eu => (
            None,
            true,
            false,
            Some(
                "VAT reverse charged — the recipient is liable to account for VAT \
                 (Article 196, Council Directive 2006/112/EC)."
                    .to_string(),
            ),
        ),
        Some("out_of_scope") if seller_in_eu => (
            None,
            false,
            true,
            Some("Outside the scope of EU VAT.".to_string()),
        ),
        // Any taxed line (domestic / oss_b2c / undetermined_default, or a mixed
        // payment whose summary is null but which carried tax): show the rate.
        _ => {
            let label = if tax > 0 {
                Some(match (rate, country) {
                    (Some(r), Some(cc)) => format!("{:.0}% ({})", r, cc),
                    (Some(r), None) => format!("{:.0}%", r),
                    _ => "VAT".to_string(),
                })
            } else {
                None
            };
            (label, false, false, None)
        }
    }
}

/// A single rendered line on an invoice, one per subscription line item.
#[derive(Serialize)]
struct InvoiceLine {
    /// What is being billed, e.g. `"VM Renewal #12 - vps-1 - debian 12"` for a
    /// VPS line or the line item name for anything else.
    description: String,
    /// Billing period covered, omitted for lines that do not extend time.
    #[serde(skip_serializing_if = "Option::is_none")]
    duration: Option<String>,
}

/// Human label for a subscription billing interval, e.g. `"1 month"`,
/// `"3 months"`. Used as the invoice period for line items that do not carry
/// their own `time_value` (everything that is not a VPS).
fn interval_label(amount: u64, interval: lnvps_db::IntervalType) -> String {
    let unit = match interval {
        lnvps_db::IntervalType::Hour => "hour",
        lnvps_db::IntervalType::Day => "day",
        lnvps_db::IntervalType::Month => "month",
        lnvps_db::IntervalType::Year => "year",
    };
    if amount == 1 {
        format!("1 {}", unit)
    } else {
        format!("{} {}s", amount, unit)
    }
}

/// Build the invoice line for one subscription line item.
///
/// VPS lines resolve the VM (plus template and OS image) for a descriptive
/// label matching the historic invoice output. Every other line item type
/// (IP range, ASN sponsoring, DNS hosting, managed app) uses the line item's
/// own name and description, so an invoice renders regardless of what the
/// lines are for. Resolution failures degrade to the line item name rather
/// than failing the whole invoice.
async fn invoice_line_for_item(
    db: &Arc<dyn LNVpsDb>,
    item: &lnvps_db::SubscriptionLineItem,
    is_upgrade: bool,
    duration: Option<&str>,
) -> InvoiceLine {
    let duration = duration.map(|d| d.to_string());
    match item.subscription_type {
        lnvps_db::LineItemType::Vps => {
            let Ok(vm) = db.get_vm_by_line_item(item.id).await else {
                return InvoiceLine {
                    description: item.name.clone(),
                    duration,
                };
            };
            let verb = if is_upgrade { "Upgrade" } else { "Renewal" };
            let mut description = format!("VM {} #{}", verb, vm.id);
            if let Some(template_id) = vm.template_id
                && let Ok(template) = db.get_vm_template(template_id).await
            {
                description.push_str(&format!(" - {}", template.name));
            }
            if let Ok(image) = db.get_os_image(vm.image_id).await {
                description.push_str(&format!(" - {} {}", image.distribution, image.version));
            }
            InvoiceLine {
                description,
                duration,
            }
        }
        _ => InvoiceLine {
            description: match item.description.as_deref() {
                Some(d) if !d.is_empty() => format!("{} - {}", item.name, d),
                _ => item.name.clone(),
            },
            duration,
        },
    }
}

/// VM id of the first VPS line item in the subscription, if any.
async fn first_vps_vm_id(
    db: &Arc<dyn LNVpsDb>,
    line_items: &[lnvps_db::SubscriptionLineItem],
) -> Option<u64> {
    for item in line_items {
        if item.subscription_type == lnvps_db::LineItemType::Vps
            && let Ok(vm) = db.get_vm_by_line_item(item.id).await
        {
            return Some(vm.id);
        }
    }
    None
}

async fn v1_get_payment_invoice(
    State(this): State<RouterState>,
    Path(id): Path<String>,
    Query(q): Query<AuthQuery>,
) -> Result<Html<String>, &'static str> {
    let pubkey = q.resolve(&format!("/api/v1/payment/{id}/invoice"))?;
    let uid = this
        .db
        .upsert_user(&pubkey)
        .await
        .map_err(|_| "Insert failed")?;
    let id = if let Ok(i) = hex::decode(id) {
        i
    } else {
        return Err("Invalid payment id");
    };

    let payment = this
        .db
        .get_subscription_payment(&id)
        .await
        .map_err(|_| "Payment not found")?;
    // Invoices are scoped to the subscription, not to a VM: a subscription may
    // bill for a VPS, an IP range, a managed app, etc. Ownership, the selling
    // company and the invoice lines are all resolved from the subscription so
    // every line item type renders (previously this looked up
    // `get_vm_by_subscription`, which only matches `LineItemType::Vps` and
    // so failed with "VM not found" for every other subscription).
    let subscription = this
        .db
        .get_subscription(payment.subscription_id)
        .await
        .map_err(|_| "Subscription not found")?;
    if subscription.user_id != uid {
        return Err("Payment does not belong to you");
    }

    if !payment.is_paid {
        return Err("Payment is not paid, can't generate invoice");
    }

    #[derive(Serialize)]
    struct PaymentInfo {
        year: i32,
        current_date: DateTime<Utc>,
        /// One entry per subscription line item, in line item order.
        lines: Vec<InvoiceLine>,
        payment: ApiVmPayment,
        invoice_item: ApiInvoiceItem,
        user: AccountPatchRequest,
        /// Billing email shown on the invoice (empty when the account has none).
        email: String,
        /// Whether an email is present, so the template can hide the line.
        has_email: bool,
        total: u64,
        total_formatted: String,
        company: Option<ApiCompany>,
        #[serde(skip_serializing_if = "Option::is_none")]
        upgrade_details: Option<UpgradeDetails>,
        vat: InvoiceVat,
    }

    /// VAT presentation derived from the payment's frozen determination.
    #[derive(Serialize, Default)]
    struct InvoiceVat {
        /// Human label for the applied rate line, e.g. "23% (IRL)". Present only
        /// when VAT was actually charged.
        #[serde(skip_serializing_if = "Option::is_none")]
        rate_label: Option<String>,
        /// True for an EU B2B reverse-charge supply (0%, recipient accounts).
        is_reverse_charge: bool,
        /// True for a supply outside the scope of EU VAT (non-EU customer).
        is_out_of_scope: bool,
        /// Legal note to print under the totals (reverse charge / out of scope).
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    }

    #[derive(Serialize)]
    struct UpgradeDetails {
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_upgrade: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_upgrade: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disk_upgrade: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transfer_upgrade: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network_upgrade: Option<u32>,
    }

    // The selling company comes from the subscription, which is also what the
    // tax determination was frozen against when the payment was created.
    let company = this.db.get_company(subscription.company_id).await.ok();
    let user = this.db.get_user(uid).await.map_err(|_| "User not found")?;
    #[cfg(debug_assertions)]
    let template =
        mustache::compile_path("lnvps_api/invoice.html").map_err(|_| "Invalid template")?;
    #[cfg(not(debug_assertions))]
    let template = mustache::compile_str(include_str!("../../invoice.html"))
        .map_err(|_| "Invalid template")?;

    // Parse upgrade details if this is an upgrade payment
    let upgrade_details = if payment.payment_type == lnvps_db::SubscriptionPaymentType::Upgrade {
        payment
            .metadata
            .as_ref()
            .and_then(|m| serde_json::from_value::<UpgradeConfig>(m.clone()).ok())
            .map(|c| UpgradeDetails {
                cpu_upgrade: c.new_cpu,
                memory_upgrade: c.new_memory.map(|m| m / crate::GB),
                disk_upgrade: c.new_disk.map(|m| m / crate::GB),
                transfer_upgrade: c.new_transfer_gb,
                network_upgrade: c.new_network_mbps,
            })
    } else {
        None
    };

    let now = Utc::now();
    let invoice_item = ApiInvoiceItem::from_subscription_payment(&payment)
        .map_err(|_| "Failed to create formatted invoice item")?;

    let line_items = this
        .db
        .list_subscription_line_items(subscription.id)
        .await
        .map_err(|_| "Failed to load subscription line items")?;
    let is_upgrade = payment.payment_type == lnvps_db::SubscriptionPaymentType::Upgrade;
    // An upgrade buys capacity, not time, so it carries no period. Otherwise use
    // the period the payment actually bought (`time_value`, set for VPS lines);
    // subscriptions whose lines don't extend expiry (apps, IP ranges) fall back
    // to the subscription's own billing interval.
    let duration = if is_upgrade {
        None
    } else if payment.time_value.unwrap_or(0) > 0 {
        Some(invoice_item.formatted_duration.clone())
    } else {
        Some(interval_label(
            subscription.interval_amount,
            subscription.interval_type,
        ))
    };
    let mut lines = Vec::with_capacity(line_items.len());
    for item in &line_items {
        lines.push(invoice_line_for_item(&this.db, item, is_upgrade, duration.as_deref()).await);
    }
    // A subscription with no line items still renders a valid invoice; fall back
    // to the subscription name so the Description cell is never blank.
    if lines.is_empty() {
        lines.push(InvoiceLine {
            description: subscription.name.clone(),
            duration,
        });
    }

    // `ApiVmPayment` carries a `vm_id`; use the first VPS line item's VM when the
    // subscription has one, else 0 (the invoice template does not render it).
    let vm_id_for_payment = first_vps_vm_id(&this.db, &line_items).await.unwrap_or(0);

    // Present the tax fields stored on the payment. EU-specific notes are only
    // shown for a seller established in the EU VAT area.
    let seller_in_eu = company
        .as_ref()
        .and_then(|c| c.country_code.as_deref())
        .map(lnvps_api_common::is_eu_vat_country)
        .unwrap_or(false);
    let (rate_label, is_reverse_charge, is_out_of_scope, note) = invoice_vat_display(
        payment.tax_treatment.as_deref(),
        payment.tax,
        payment.tax_rate,
        payment.tax_country_code.as_deref(),
        seller_in_eu,
    );
    let vat = InvoiceVat {
        rate_label,
        is_reverse_charge,
        is_out_of_scope,
        note,
    };

    let mut html = Cursor::new(Vec::new());
    template
        .render(
            &mut html,
            &PaymentInfo {
                year: now.year(),
                current_date: now,
                lines,
                total: payment.amount + payment.tax + payment.processing_fee,
                total_formatted: CurrencyAmount::from_u64(
                    payment.currency.parse().map_err(|_| "Invalid currency")?,
                    payment.amount + payment.tax + payment.processing_fee,
                )
                .to_string(),
                payment: ApiVmPayment::from_subscription_payment(payment, vm_id_for_payment)
                    .map_err(|_| "Failed to parse payment data")?,
                invoice_item,
                email: user.email.as_str().to_string(),
                has_email: !user.email.is_empty(),
                user: user.into(),
                company: company.map(|c| c.into()),
                upgrade_details,
                vat,
            },
        )
        .map_err(|_| "Failed to generate invoice")?;
    Ok(Html(String::from_utf8(html.into_inner()).unwrap()))
}

/// List payment history of a VM
///
/// **Deprecated** — use `GET /api/v1/subscriptions/{id}/payments` with the VM's
/// subscription id (`ApiVmStatus.subscription_id`, `None` only for a VM that
/// was never paid), which is paginated the same way and covers every
/// subscription type. Kept for backward compatibility; will be removed in a
/// future release.
async fn v1_payment_history(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<PageQuery>,
) -> ApiResult<Vec<ApiVmPayment>> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let vm = this.db.get_vm(id).await?;
    if vm.user_id != uid {
        return Err(ApiError::forbidden("VM does not belong to you"));
    }

    let payments = {
        let limit = q.limit.unwrap_or(50);
        let offset = q.offset.unwrap_or(0);
        this.db
            .list_vm_subscription_payments_paginated(id, limit, offset)
            .await?
    };
    ApiData::ok(
        payments
            .into_iter()
            .map(|p| ApiVmPayment::from_subscription_payment(p, id))
            .collect::<anyhow::Result<Vec<_>>>()?,
    )
}

/// List action history of a VM
async fn v1_get_vm_history(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<PageQuery>,
) -> ApiResult<Vec<ApiVmHistory>> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let vm = this.db.get_vm(id).await?;
    if vm.user_id != uid {
        return Err(ApiError::forbidden("VM does not belong to you"));
    }

    let history = match (q.limit, q.offset) {
        (Some(limit), Some(offset)) => this.db.list_vm_history_paginated(id, limit, offset).await?,
        _ => this.db.list_vm_history(id).await?,
    };

    ApiData::ok(
        history
            .into_iter()
            .map(|h| ApiVmHistory::from_with_owner(h, vm.user_id))
            .collect(),
    )
}

async fn v1_vm_upgrade_options(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<ApiCustomTemplateParams> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let vm = this.db.get_vm(id).await?;
    if vm.user_id != uid {
        return Err(ApiError::forbidden("VM does not belong to you"));
    }
    let pricing = this
        .sub_handler
        .pricing_engine()
        .upgrade_pricing(id)
        .await?;
    let disks = this.db.list_custom_pricing_disk(pricing.id).await?;
    let region = this.db.get_host_region(pricing.region_id).await?;
    ApiData::ok(ApiCustomTemplateParams::from(&pricing, &disks, &region))
}

/// Get a quote for upgrading a VM
async fn v1_vm_upgrade_quote(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<PaymentMethodQuery>,
    Json(req): Json<ApiVmUpgradeRequest>,
) -> ApiResult<ApiVmUpgradeQuote> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let vm = this.db.get_vm(id).await?;
    if vm.user_id != uid {
        return Err(ApiError::forbidden("VM does not belong to you"));
    }

    let cfg: UpgradeConfig = req.into();

    let method = q
        .method
        .and_then(|m| PaymentMethod::from_str(&m).ok())
        .unwrap_or(PaymentMethod::Lightning);
    let quote = match this
        .sub_handler
        .pricing_engine()
        .calculate_vm_upgrade_cost(id, &cfg, method)
        .await
    {
        Ok(quote) => quote,
        Err(e) => return ApiData::err(e.to_string().as_str()),
    };
    let currency = quote.upgrade.amount.currency();
    let (processing_fee, credit) = this
        .sub_handler
        .quote_vm_upgrade_credit(
            id,
            method,
            quote.upgrade.amount.value(),
            quote.tax.amount,
            quote.processing_fee,
            currency,
        )
        .await?;
    ApiData::ok(ApiVmUpgradeQuote {
        cost_difference: quote.upgrade.amount.into(),
        new_renewal_cost: quote.renewal.amount.into(),
        discount: quote.discount.amount.into(),
        tax: CurrencyAmount::from_u64(currency, quote.tax.amount).into(),
        processing_fee: CurrencyAmount::from_u64(currency, processing_fee).into(),
        credit: credit.map(|c| crate::api::model::ApiCredit {
            amount: c.amount,
            currency: c.currency.to_string(),
        }),
    })
}

/// Upgrade a VM (requires payment first)
async fn v1_vm_upgrade(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<PaymentMethodQuery>,
    Json(req): Json<ApiVmUpgradeRequest>,
) -> ApiResult<ApiVmPayment> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    enforce_account_limit(AccountAction::Payment, uid).await?;
    let vm = this.db.get_vm(id).await?;
    if vm.user_id != uid {
        return Err(ApiError::forbidden("VM does not belong to you"));
    }

    let cfg: UpgradeConfig = req.into();

    // Same payment resolution as renewals/purchases: interactive, saved NWC
    // wallet, or saved Revolut card — collected on the spot for saved methods.
    let (method, mode) = crate::api::resolve_payment_mode(&this, uid, &q).await?;
    let payment = this
        .sub_handler
        .create_vm_upgrade_payment(id, &cfg, method, mode)
        .await?;
    crate::api::record_swap_client(
        &this,
        uid,
        payment.payment_method,
        &payment.id,
        payment.external_data.as_str(),
        &client,
    )
    .await;

    // Note: The actual upgrade happens after payment is confirmed
    let credit = crate::api::credit_line(&this.db, &payment).await;
    let mut out = ApiVmPayment::from_subscription_payment(payment, id)?;
    out.credit = credit;
    ApiData::ok(out)
}

/// Resolve the monthly outbound transfer quota for a VM from its (custom)
/// template. `None` means the VM's plan is unmetered.
async fn vm_transfer_quota_gb(this: &RouterState, vm: &Vm) -> Result<Option<u32>, ApiError> {
    Ok(if let Some(t) = vm.template_id {
        this.db.get_vm_template(t).await?.transfer_gb
    } else if let Some(t) = vm.custom_template_id {
        this.db.get_custom_vm_template(t).await?.transfer_gb
    } else {
        None
    })
}

/// Get network transfer for a VM, by day, plus its use of the monthly quota.
async fn v1_get_vm_traffic(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Query(q): Query<VmTrafficQuery>,
) -> ApiResult<ApiVmTraffic> {
    let (_uid, vm) = get_user_vm(&auth, &this, id).await?;

    let today = Utc::now().date_naive();
    let (quota_start, quota_end) = quota_period(today);
    let (start, end) = match resolve_traffic_range(q.start, q.end, today) {
        Ok(r) => r,
        Err(e) => return ApiData::err(&e),
    };

    let days = this.db.list_vm_traffic(vm.id, start, end).await?;
    // Queried separately from the rows above: the requested range is arbitrary,
    // but the quota figure must always describe the current month.
    let (quota_bytes_in, quota_bytes_out) = this
        .db
        .get_vm_traffic_total(vm.id, quota_start, quota_end)
        .await?;

    ApiData::ok(ApiVmTraffic {
        summary: ApiVmTrafficSummary::new(
            vm_transfer_quota_gb(&this, &vm).await?,
            quota_start,
            quota_end,
            quota_bytes_out,
            quota_bytes_in,
        ),
        days: days
            .into_iter()
            .map(|d| ApiVmTrafficDay {
                day: d.day,
                bytes_in: d.bytes_in,
                bytes_out: d.bytes_out,
            })
            .collect(),
    })
}

/// Default maximum number of user firewall rules per VM when no template limit is set.
const DEFAULT_FIREWALL_RULE_LIMIT: u16 = 20;

/// Resolve the firewall rule limit for a VM from its (custom) template,
/// falling back to the global default.
async fn vm_firewall_rule_limit(this: &RouterState, vm: &Vm) -> Result<u16, ApiError> {
    let limit = if let Some(t) = vm.template_id {
        this.db.get_vm_template(t).await?.firewall_rule_limit
    } else if let Some(t) = vm.custom_template_id {
        this.db.get_custom_vm_template(t).await?.firewall_rule_limit
    } else {
        None
    };
    Ok(limit.unwrap_or(DEFAULT_FIREWALL_RULE_LIMIT))
}

/// List firewall rules for a VM
async fn v1_list_firewall_rules(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<Vec<ApiVmFirewallRule>> {
    let (_uid, vm) = get_user_vm(&auth, &this, id).await?;
    let rules = this.db.list_vm_firewall_rules(vm.id).await?;
    ApiData::ok(rules.into_iter().map(ApiVmFirewallRule::from).collect())
}

/// Get the per-VM default firewall policy
async fn v1_get_firewall_policy(
    auth: Nip98Auth,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
) -> ApiResult<ApiVmFirewallPolicy> {
    let (_uid, vm) = get_user_vm(&auth, &this, id).await?;
    ApiData::ok(ApiVmFirewallPolicy {
        policy_in: vm.fw_policy_in.map(Into::into),
        policy_out: vm.fw_policy_out.map(Into::into),
    })
}

/// Update the per-VM default firewall policy
async fn v1_patch_firewall_policy(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<PatchVmFirewallPolicy>,
) -> ApiResult<ApiVmFirewallPolicy> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    lnvps_api_common::audit_user_action(
        this.db.as_ref(),
        &client,
        uid,
        auth.auth_method(),
        "vm.firewall.policy.update",
        ("vm", vm.id),
        None,
    )
    .await?;

    let policy_in = match req.policy_in {
        Some(v) => v.map(Into::into),
        None => vm.fw_policy_in,
    };
    let policy_out = match req.policy_out {
        Some(v) => v.map(Into::into),
        None => vm.fw_policy_out,
    };

    this.db
        .update_vm_firewall_policy(vm.id, policy_in, policy_out)
        .await?;
    apply_firewall(&this, vm.id).await?;

    ApiData::ok(ApiVmFirewallPolicy {
        policy_in: policy_in.map(Into::into),
        policy_out: policy_out.map(Into::into),
    })
}

/// Create a firewall rule for a VM
async fn v1_create_firewall_rule(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path(id): Path<u64>,
    Json(req): Json<CreateVmFirewallRule>,
) -> ApiResult<ApiVmFirewallRule> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    lnvps_api_common::audit_user_action(
        this.db.as_ref(),
        &client,
        uid,
        auth.auth_method(),
        "vm.firewall.rule.create",
        ("vm", vm.id),
        None,
    )
    .await?;

    // Enforce the per-VM rule limit
    let limit = vm_firewall_rule_limit(&this, &vm).await?;
    let existing = this.db.list_vm_firewall_rules(vm.id).await?;
    if existing.len() as u16 >= limit {
        return ApiData::err(&format!("Firewall rule limit reached ({})", limit));
    }

    // Validate inputs
    if let Some(cidr) = &req.src_cidr {
        if let Err(e) = validate_firewall_cidr(cidr) {
            return ApiData::err(&e);
        }
    }
    let (dst_port_start, dst_port_end) =
        match validate_firewall_ports(req.dst_port_start, req.dst_port_end) {
            Ok(v) => v,
            Err(e) => return ApiData::err(&e),
        };

    let rule = lnvps_db::VmFirewallRule {
        id: 0,
        vm_id: vm.id,
        priority: req.priority,
        direction: req.direction.into(),
        protocol: req.protocol.into(),
        action: req.action.into(),
        src_cidr: req.src_cidr,
        dst_port_start,
        dst_port_end,
        enabled: req.enabled.unwrap_or(true),
        created: Utc::now(),
        updated: Utc::now(),
    };
    let rule_id = this.db.insert_vm_firewall_rule(&rule).await?;

    apply_firewall(&this, vm.id).await?;

    let created = this.db.get_vm_firewall_rule(rule_id).await?;
    ApiData::ok(ApiVmFirewallRule::from(created))
}

/// Update a firewall rule
async fn v1_patch_firewall_rule(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path((id, rule_id)): Path<(u64, u64)>,
    Json(req): Json<PatchVmFirewallRule>,
) -> ApiResult<ApiVmFirewallRule> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    lnvps_api_common::audit_user_action(
        this.db.as_ref(),
        &client,
        uid,
        auth.auth_method(),
        "vm.firewall.rule.update",
        ("vm", vm.id),
        None,
    )
    .await?;

    let mut rule = this.db.get_vm_firewall_rule(rule_id).await?;
    if rule.vm_id != vm.id {
        return Err(ApiError::not_found(
            "Firewall rule does not belong to this VM",
        ));
    }

    if let Some(p) = req.priority {
        rule.priority = p;
    }
    if let Some(d) = req.direction {
        rule.direction = d.into();
    }
    if let Some(p) = req.protocol {
        rule.protocol = p.into();
    }
    if let Some(a) = req.action {
        rule.action = a.into();
    }
    if let Some(c) = req.src_cidr {
        if let Some(cidr) = &c {
            if let Err(e) = validate_firewall_cidr(cidr) {
                return ApiData::err(&e);
            }
        }
        rule.src_cidr = c;
    }
    if let Some(s) = req.dst_port_start {
        rule.dst_port_start = s;
    }
    if let Some(e) = req.dst_port_end {
        rule.dst_port_end = e;
    }
    match validate_firewall_ports(rule.dst_port_start, rule.dst_port_end) {
        Ok((s, e)) => {
            rule.dst_port_start = s;
            rule.dst_port_end = e;
        }
        Err(e) => return ApiData::err(&e),
    }
    if let Some(en) = req.enabled {
        rule.enabled = en;
    }

    this.db.update_vm_firewall_rule(&rule).await?;
    apply_firewall(&this, vm.id).await?;

    let updated = this.db.get_vm_firewall_rule(rule_id).await?;
    ApiData::ok(ApiVmFirewallRule::from(updated))
}

/// Delete a firewall rule
async fn v1_delete_firewall_rule(
    auth: Nip98Auth,
    client: ClientInfo,
    State(this): State<RouterState>,
    Path((id, rule_id)): Path<(u64, u64)>,
) -> ApiResult<()> {
    let (uid, vm) = get_user_vm(&auth, &this, id).await?;
    lnvps_api_common::audit_user_action(
        this.db.as_ref(),
        &client,
        uid,
        auth.auth_method(),
        "vm.firewall.rule.delete",
        ("vm", vm.id),
        None,
    )
    .await?;

    let rule = this.db.get_vm_firewall_rule(rule_id).await?;
    if rule.vm_id != vm.id {
        return Err(ApiError::not_found(
            "Firewall rule does not belong to this VM",
        ));
    }

    this.db.delete_vm_firewall_rule(rule_id).await?;
    apply_firewall(&this, vm.id).await?;
    ApiData::ok(())
}

/// Queue a firewall re-apply job for the VM.
async fn apply_firewall(this: &RouterState, vm_id: u64) -> Result<(), ApiError> {
    this.work_sender
        .send(WorkJob::ApplyVmFirewall { vm_id })
        .await
        .map_err(|e| ApiError::internal(format!("Failed to queue firewall update: {}", e)))?;
    Ok(())
}

async fn get_user_vm(auth: &Nip98Auth, this: &RouterState, id: u64) -> Result<(u64, Vm), ApiError> {
    let pubkey = auth.pubkey();
    let uid = this.db.upsert_user(&pubkey).await?;
    let vm = this.db.get_vm(id).await?;
    if uid != vm.user_id {
        return Err(ApiError::forbidden("VM does not belong to you"));
    }
    if vm.deleted {
        return Err(ApiError::not_found("VM not found"));
    }
    Ok((uid, vm))
}

/// Determine whether a VM is expired based on its subscription expiry.
///
/// Only a concrete expiry at or before `now` counts as expired. A `None` expiry
/// means the subscription has not been given an expiry yet (e.g. a freshly
/// provisioned VM whose payment expiry hasn't propagated); it is treated as
/// *not* expired, matching how the client renders such a VM (new, not expired).
fn is_vm_expired(expires: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    expires.map(|e| e <= now).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn both_order_handlers_reject_invalid_scripts_before_writing() {
        use base64::Engine;
        use nostr_sdk::prelude::{EventBuilder, Keys, Kind};
        for custom in [false, true] {
            let db = Arc::new(lnvps_api_common::MockDb::default());
            let state = mock_router_state(db.clone()).await;
            let users = db.users.lock().await.len();
            let vms = db.vms.lock().await.len();
            let subscriptions = db.subscriptions.lock().await.len();
            let event = EventBuilder::new(Kind::HttpAuth, "")
                .sign_with_keys(&Keys::generate())
                .unwrap();
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(&event).unwrap());
            let auth = Nip98Auth::from_base64(&encoded).unwrap();
            let error = if custom {
                let req = serde_json::from_value(serde_json::json!({
                    "pricing_id": 1, "cpu": 2, "memory": 2147483648_u64, "disk": 21474836480_u64,
                    "disk_type": "ssd", "disk_interface": "pcie", "image_id": 1, "ssh_key_id": 1,
                    "user_data": ""
                }))
                .unwrap();
                v1_submit_custom_vm_order(auth, ClientIp(None), State(state), Json(req))
                    .await
                    .err()
                    .unwrap()
            } else {
                v1_submit_vm_order(
                    auth,
                    ClientIp(None),
                    State(state),
                    Json(VmOrderRequest {
                        order_id: None,
                        order: CreateVmRequest {
                            template_id: 1,
                            image_id: 1,
                            ssh_key_id: 1,
                            ref_code: None,
                            user_data: Some(String::new()),
                        },
                    }),
                )
                .await
                .err()
                .unwrap()
            };
            assert_eq!(error.code, axum::http::StatusCode::BAD_REQUEST);
            assert!(error.error.contains("#!"));
            assert_eq!(db.users.lock().await.len(), users);
            assert_eq!(db.vms.lock().await.len(), vms);
            assert_eq!(db.subscriptions.lock().await.len(), subscriptions);
        }
    }

    #[test]
    fn user_data_validation_checks_script_bytes() {
        assert!(validate_user_data(None).is_ok());
        assert!(validate_user_data(Some("#!/bin/sh\necho ok")).is_ok());
        let limit = format!("#!{}", "x".repeat(16382));
        assert!(validate_user_data(Some(&limit)).is_ok());
        for (script, message) in [
            (String::new(), "start with #!"),
            ("#cloud-config\n{}".into(), "start with #!"),
            ("Content-Type: multipart/mixed".into(), "start with #!"),
            ("#!/bin/sh\n\0".into(), "NUL"),
            (format!("#!{}", "é".repeat(8192)), "16384 bytes"),
            (format!("{limit}x"), "16384 bytes"),
        ] {
            let err = validate_user_data(Some(&script)).unwrap_err();
            assert_eq!(err.code, axum::http::StatusCode::BAD_REQUEST);
            assert!(err.error.contains(message));
        }
    }

    use lnvps_db::LNVpsDbBase;

    async fn mock_router_state(db: Arc<lnvps_api_common::MockDb>) -> RouterState {
        use crate::mocks::{MockNode, MockOnChainProvider};
        use lnvps_api_common::{ChannelWorkCommander, ExchangeRateService, MockExchangeRate};
        let rates = Arc::new(MockExchangeRate::new());
        rates
            .set_rate(
                lnvps_api_common::Ticker::btc_rate("EUR").unwrap(),
                100_000.0,
            )
            .await;
        let commander: Arc<dyn lnvps_api_common::WorkCommander> =
            Arc::new(ChannelWorkCommander::new());
        let sub_handler = crate::subscription::SubscriptionHandler::new(
            crate::settings::mock_settings(),
            db.clone(),
            Arc::new(MockNode::default()),
            Arc::new(MockOnChainProvider::default()),
            None,
            rates.clone(),
            VatClient::new(),
            commander.clone(),
            lnvps_api_common::VmStateCache::new(),
        )
        .unwrap();
        RouterState {
            db: db.clone(),
            state: lnvps_api_common::VmStateCache::new(),
            sub_handler,
            history: lnvps_api_common::VmHistoryLogger::new(db),
            settings: crate::settings::mock_settings(),
            rates,
            work_sender: commander,
            feedback: None,
            geoip: None,
            screener: None,
        }
    }

    /// An hourly order requires opted-in credit for the first billing interval,
    /// including tax. A monthly order can proceed without credit.
    #[tokio::test]
    async fn an_hourly_order_needs_credit_up_front() {
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        let uid = db.upsert_user(&[9u8; 32]).await.unwrap();
        let key = db
            .insert_user_ssh_key(&lnvps_db::UserSshKey {
                id: 0,
                name: "k".to_string(),
                user_id: uid,
                created: Default::default(),
                key_data: "ssh-rsa AAA==".into(),
            })
            .await
            .unwrap();
        let template = db.get_vm_template(1).await.unwrap();
        let mut order = state
            .sub_handler
            .vm_provisioner()
            .prepare_standard_order(uid, &template, 1, key, None, None, None)
            .await
            .unwrap();
        assert!(
            ensure_hourly_order_funded(&state, &order).await.is_ok(),
            "monthly"
        );

        order.subscription.interval_type = IntervalType::Hour;
        db.cost_plans
            .lock()
            .await
            .get_mut(&template.cost_plan_id)
            .unwrap()
            .interval_type = IntervalType::Hour;
        let err = ensure_hourly_order_funded(&state, &order)
            .await
            .unwrap_err();
        assert_eq!(
            err.error,
            "Hourly plans are paid from account credit. Top up your credit and turn on \
             'apply credit automatically' so it covers the first billing interval, including tax."
        );

        db.adjust_account_credit(uid, "BTC", 10_000_000_000, "topup", None)
            .await
            .unwrap();
        assert!(
            ensure_hourly_order_funded(&state, &order).await.is_err(),
            "credit must be opted in"
        );
        db.set_account_credit_auto_apply(uid, true).await.unwrap();
        assert!(ensure_hourly_order_funded(&state, &order).await.is_ok());

        db.cost_plans.lock().await.remove(&template.cost_plan_id);
        let error = ensure_hourly_order_funded(&state, &order)
            .await
            .unwrap_err();
        assert_eq!(error.code, StatusCode::INTERNAL_SERVER_ERROR);
    }

    async fn screened_state(db: Arc<lnvps_api_common::MockDb>) -> RouterState {
        use lnvps_api_common::sanctions::{encode_entries, fixtures};
        for list in [fixtures::ofac().unwrap(), fixtures::eu().unwrap()] {
            db.insert_sanctions_list(&lnvps_db::SanctionsList {
                source: list.source.clone(),
                version: "fixture".into(),
                sha256: "00".into(),
                entry_count: list.entries.len() as u32,
                entries: encode_entries(&list.entries).unwrap(),
                fetched: Utc::now(),
                checked: Utc::now(),
                ..Default::default()
            })
            .await
            .unwrap();
        }
        let mut state = mock_router_state(db.clone()).await;
        state.screener = crate::api::build_screener(&state.settings, db, state.work_sender.clone());
        state
    }

    async fn customer(
        db: &lnvps_api_common::MockDb,
        seed: u8,
        name: &str,
        country: &str,
        tax_id: Option<&str>,
    ) -> (u64, u64) {
        let uid = db.upsert_user(&[seed; 32]).await.unwrap();
        let mut user = db.get_user(uid).await.unwrap();
        user.billing_name = Some(name.into());
        user.country_code = Some(country.to_string());
        user.billing_tax_id = tax_id.map(Into::into);
        db.update_user(&user).await.unwrap();
        let key = db
            .insert_user_ssh_key(&lnvps_db::UserSshKey {
                id: 0,
                name: "k".to_string(),
                user_id: uid,
                created: Default::default(),
                key_data: "ssh-rsa AAA==".into(),
            })
            .await
            .unwrap();
        (uid, key)
    }

    async fn order(state: &RouterState, uid: u64, key: u64) -> Result<Vm, ApiError> {
        crate::api::screen_customer(state, uid).await;
        state
            .sub_handler
            .vm_provisioner()
            .provision(uid, 1, 1, key, None, None)
            .await
            .map_err(ApiError::from)
    }

    #[tokio::test]
    async fn a_russian_individual_can_order() {
        let db = Arc::new(lnvps_api_common::MockDb::default());
        let state = screened_state(db.clone()).await;
        let (uid, key) = customer(&db, 31, "Olga Fixture Example", "RUS", None).await;
        order(&state, uid, key).await.unwrap();
        assert!(db.sanctions_matches.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_russian_company_order_is_held() {
        let db = Arc::new(lnvps_api_common::MockDb::default());
        let state = screened_state(db.clone()).await;
        let (uid, key) = customer(&db, 32, "Fixture Widgets OOO", "RUS", Some("7700000000")).await;
        let err = order(&state, uid, key).await.unwrap_err();
        assert_eq!(err.code, axum::http::StatusCode::FORBIDDEN);
        assert!(err.error.contains("compliance review"), "{}", err.error);
        assert!(db.vms.lock().await.values().all(|v| v.user_id != uid));
        let matches = db.sanctions_matches.lock().await;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].status, lnvps_db::SanctionsMatchStatus::Held);
    }

    #[tokio::test]
    async fn a_near_match_customer_goes_to_review_and_can_still_order() {
        let db = Arc::new(lnvps_api_common::MockDb::default());
        let state = screened_state(db.clone()).await;
        let (uid, key) = customer(&db, 33, "Ivan Petrovitch Testov", "DEU", None).await;
        order(&state, uid, key).await.unwrap();
        let matches = db.sanctions_matches.lock().await;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].status, lnvps_db::SanctionsMatchStatus::Review);
    }

    #[tokio::test]
    async fn an_exact_listed_name_holds_orders_until_cleared() {
        let db = Arc::new(lnvps_api_common::MockDb::default());
        let state = screened_state(db.clone()).await;
        let (uid, key) = customer(&db, 34, "Ivan Petrovich Testov", "DEU", None).await;
        assert!(order(&state, uid, key).await.is_err());
        let id = db.sanctions_matches.lock().await[0].id;
        db.resolve_sanctions_match(id, lnvps_db::SanctionsMatchStatus::Cleared, 1, "fixture")
            .await
            .unwrap();
        order(&state, uid, key).await.unwrap();
    }

    /// The LNURL top-up helper books a Lightning top-up for the VM owner, so a
    /// payment to an hourly VM's LNURL lands in their credit once settled.
    #[tokio::test]
    async fn an_lnurl_topup_is_booked_for_the_owner() {
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        let uid = db.upsert_user(&[8u8; 32]).await.unwrap();

        let pr = crate::api::credit::new_lightning_topup(&state, uid, 21_500, "t".to_string())
            .await
            .unwrap();
        assert!(!pr.is_empty());
        let (topups, _) = db.list_account_credit_topups(uid, 10, 0).await.unwrap();
        assert_eq!(topups.len(), 1);
        assert_eq!(topups[0].amount, 22_000, "rounded up to whole sats");
        assert!(!topups[0].is_paid);

        assert!(
            crate::api::credit::new_lightning_topup(&state, uid, 0, "t".to_string())
                .await
                .is_err(),
            "nothing to top up"
        );
    }

    /// An owner cannot delete a VM while an abuse case against it is open, but
    /// can once it is closed, and a case on another VM is irrelevant.
    #[tokio::test]
    async fn owner_delete_is_refused_during_an_open_abuse_case() {
        use lnvps_api_common::MockDb;
        use lnvps_db::AbuseCase;
        let mock = Arc::new(MockDb::default());
        let db: Arc<dyn LNVpsDb> = mock.clone();

        assert!(ensure_vm_deletable_by_owner(&db, 7).await.is_ok());

        let case_id = db
            .insert_abuse_case(&AbuseCase {
                vm_id: Some(7),
                summary: "spam".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        db.insert_abuse_case(&AbuseCase {
            vm_id: Some(8),
            summary: "other".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();

        let err = ensure_vm_deletable_by_owner(&db, 7).await.unwrap_err();
        assert!(err.error.contains("open abuse case"), "{}", err.error);
        assert_eq!(err.code, axum::http::StatusCode::CONFLICT);
        assert!(ensure_vm_deletable_by_owner(&db, 9).await.is_ok());

        db.close_abuse_case(case_id).await.unwrap();
        assert!(ensure_vm_deletable_by_owner(&db, 7).await.is_ok());
    }
    use chrono::Utc;
    use lnvps_db::PaymentMethodConfig;

    /// Regression: `GET /api/v1/vm` must resolve a disabled host.
    ///
    /// The listing bulk-loaded hosts with `list_hosts()`, which hides disabled
    /// hosts, so `vm_to_status` was handed `None` and dropped `host_sunset_date`
    /// and `cpu_arch`. A disabled host is typically one being decommissioned —
    /// exactly when the sunset date is the field users must see — and the
    /// single-VM endpoint kept showing it, so the two disagreed.
    #[tokio::test]
    async fn test_vm_status_hosts_include_disabled_host() {
        use lnvps_api_common::MockDb;
        use lnvps_db::LNVpsDbBase;

        let db = MockDb::default();
        let mut host = db.get_host(1).await.unwrap();
        host.enabled = false;
        host.sunset_date = Some(Utc::now());
        db.update_host(&host).await.unwrap();

        let db: Arc<dyn LNVpsDb> = Arc::new(db);
        assert!(
            db.list_hosts().await.unwrap().iter().all(|h| h.id != 1),
            "precondition: list_hosts() hides disabled hosts"
        );

        let hosts = vm_status_hosts(&db).await.unwrap();
        let host = hosts
            .get(&1)
            .expect("a VM on a disabled host must still resolve its host");
        assert!(
            host.sunset_date.is_some(),
            "the sunset date must survive to the API payload"
        );
    }

    fn make_config(
        id: u64,
        method: PaymentMethod,
        enabled: bool,
        fee_rate: Option<f32>,
        fee_base: Option<u64>,
        fee_currency: Option<&str>,
    ) -> PaymentMethodConfig {
        make_config_with_currencies(
            id,
            method,
            enabled,
            fee_rate,
            fee_base,
            fee_currency,
            vec![],
        )
    }

    fn make_config_with_currencies(
        id: u64,
        method: PaymentMethod,
        enabled: bool,
        fee_rate: Option<f32>,
        fee_base: Option<u64>,
        fee_currency: Option<&str>,
        supported_currencies: Vec<&str>,
    ) -> PaymentMethodConfig {
        PaymentMethodConfig {
            id,
            company_id: 1,
            payment_method: method,
            name: format!("{:?}", method),
            enabled,
            provider_type: "test".to_string(),
            config: None,
            processing_fee_rate: fee_rate,
            processing_fee_base: fee_base,
            processing_fee_currency: fee_currency.map(String::from),
            min_amount: None,
            min_amount_currency: None,
            supported_currencies: lnvps_db::CommaSeparated::new(
                supported_currencies.into_iter().map(String::from).collect(),
            ),
            created: Utc::now(),
            modified: Utc::now(),
        }
    }

    #[tokio::test]
    async fn test_build_account_tax_info_eu_seller() {
        use lnvps_db::LNVpsDbBase;
        let mock = std::sync::Arc::new(lnvps_api_common::MockDb::default());
        {
            // Make the default company an EU (Irish) seller.
            let mut companies = mock.companies.lock().await;
            companies.get_mut(&1).unwrap().country_code = Some("IRL".to_string());
        }
        let uid = mock.upsert_user(&[1; 32]).await.unwrap();
        {
            // EU (Irish) customer with no VAT number -> domestic rate.
            let mut users = mock.users.lock().await;
            users.get_mut(&uid).unwrap().country_code = Some("IRL".to_string());
        }
        let db: std::sync::Arc<dyn LNVpsDb> = mock;
        let vat = VatClient::with_rates(HashMap::from([(CountryCode::IRL, 23.0)]));
        let pricing = PricingEngine::new(
            db.clone(),
            std::sync::Arc::new(lnvps_api_common::MockExchangeRate::new()),
            vat,
        );
        let info = build_account_tax_info(db.as_ref(), &pricing, uid).await;
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].company_id, 1);
        assert_eq!(info[0].company_name, "Default Company");
        assert_eq!(info[0].rate, 23.0);
        assert_eq!(info[0].country_code.as_deref(), Some("IRL"));
        assert_eq!(info[0].treatment, "domestic");
    }

    #[tokio::test]
    async fn test_build_account_tax_info_non_eu_seller() {
        // Default mock company has no country / VAT number -> out of scope, 0%.
        let db: std::sync::Arc<dyn LNVpsDb> =
            std::sync::Arc::new(lnvps_api_common::MockDb::default());
        let uid = db.upsert_user(&[1; 32]).await.unwrap();
        let pricing = PricingEngine::new(
            db.clone(),
            std::sync::Arc::new(lnvps_api_common::MockExchangeRate::new()),
            VatClient::default(),
        );
        let info = build_account_tax_info(db.as_ref(), &pricing, uid).await;
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].rate, 0.0);
        assert_eq!(info[0].treatment, "out_of_scope");
    }

    #[test]
    fn test_payment_methods_empty_configs() {
        let result = build_payment_methods_response(vec![]);
        assert!(result.is_empty());
    }

    #[test]
    fn test_payment_methods_lightning_includes_nwc_and_lnurl() {
        let configs = vec![make_config(
            1,
            PaymentMethod::Lightning,
            true,
            None,
            None,
            None,
        )];
        let result = build_payment_methods_response(configs);

        assert_eq!(result.len(), 3);
        assert!(matches!(result[0].name, ApiPaymentMethod::Lightning));
        assert!(matches!(result[1].name, ApiPaymentMethod::NWC));
        assert!(matches!(result[2].name, ApiPaymentMethod::LNURL));
        assert_eq!(result[0].currencies, vec![ApiCurrency::BTC]);
        assert_eq!(result[1].currencies, vec![ApiCurrency::BTC]);
        assert_eq!(result[2].currencies, vec![ApiCurrency::BTC]);
    }

    #[test]
    fn test_payment_methods_disabled_lightning_no_nwc() {
        let configs = vec![make_config(
            1,
            PaymentMethod::Lightning,
            false,
            None,
            None,
            None,
        )];
        let result = build_payment_methods_response(configs);

        assert!(result.is_empty());
    }

    #[test]
    fn test_payment_methods_fiat_only_no_nwc() {
        let configs = vec![make_config(
            1,
            PaymentMethod::Revolut,
            true,
            Some(2.5),
            Some(30),
            Some("EUR"),
        )];
        let result = build_payment_methods_response(configs);

        assert_eq!(result.len(), 1);
        assert!(matches!(result[0].name, ApiPaymentMethod::Revolut));
        assert_eq!(
            result[0].currencies,
            vec![ApiCurrency::EUR, ApiCurrency::USD]
        );
        // No NWC since no Lightning
    }

    #[test]
    fn test_payment_methods_processing_fees_included() {
        let configs = vec![make_config(
            1,
            PaymentMethod::Stripe,
            true,
            Some(2.9),
            Some(30),
            Some("USD"),
        )];
        let result = build_payment_methods_response(configs);

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].processing_fee_rate, Some(2.9));
        assert_eq!(result[0].processing_fee_base, Some(30));
        assert_eq!(result[0].processing_fee_currency, Some("USD".to_string()));
    }

    #[test]
    fn test_payment_methods_mixed_enabled_disabled() {
        let configs = vec![
            make_config(1, PaymentMethod::Lightning, true, None, None, None),
            make_config(2, PaymentMethod::Revolut, false, Some(1.5), None, None),
            make_config(
                3,
                PaymentMethod::Stripe,
                true,
                Some(2.9),
                Some(30),
                Some("EUR"),
            ),
        ];
        let result = build_payment_methods_response(configs);

        // Lightning + Stripe + NWC + LNURL (because Lightning is enabled)
        assert_eq!(result.len(), 4);

        let names: Vec<_> = result.iter().map(|p| p.name).collect();
        assert!(names.contains(&ApiPaymentMethod::Lightning));
        assert!(names.contains(&ApiPaymentMethod::Stripe));
        assert!(names.contains(&ApiPaymentMethod::NWC));
        assert!(names.contains(&ApiPaymentMethod::LNURL));
        assert!(!names.contains(&ApiPaymentMethod::Revolut)); // disabled
    }

    #[test]
    fn test_payment_methods_all_payment_types_currencies() {
        let configs = vec![
            make_config(1, PaymentMethod::Lightning, true, None, None, None),
            make_config(2, PaymentMethod::Revolut, true, None, None, None),
            make_config(3, PaymentMethod::Paypal, true, None, None, None),
            make_config(4, PaymentMethod::Stripe, true, None, None, None),
        ];
        let result = build_payment_methods_response(configs);

        // 4 methods + NWC + LNURL = 6
        assert_eq!(result.len(), 6);

        for info in &result {
            match info.name {
                ApiPaymentMethod::Lightning
                | ApiPaymentMethod::NWC
                | ApiPaymentMethod::LNURL
                | ApiPaymentMethod::OnChain => {
                    assert_eq!(info.currencies, vec![ApiCurrency::BTC]);
                }
                ApiPaymentMethod::FixedFloat => {
                    assert_eq!(
                        info.currencies,
                        vec![
                            ApiCurrency::XMR,
                            ApiCurrency::LTC,
                            ApiCurrency::ETH,
                            ApiCurrency::USDTTRC
                        ]
                    );
                }
                ApiPaymentMethod::Credit => unreachable!("credit is not a configurable method"),
                ApiPaymentMethod::Revolut | ApiPaymentMethod::Paypal | ApiPaymentMethod::Stripe => {
                    assert_eq!(info.currencies, vec![ApiCurrency::EUR, ApiCurrency::USD]);
                }
            }
        }
    }

    #[test]
    fn test_payment_methods_custom_currencies() {
        let configs = vec![make_config_with_currencies(
            1,
            PaymentMethod::Stripe,
            true,
            None,
            None,
            None,
            vec!["GBP", "CHF", "EUR"],
        )];
        let result = build_payment_methods_response(configs);

        assert_eq!(result.len(), 1);
        assert_eq!(
            result[0].currencies,
            vec![ApiCurrency::GBP, ApiCurrency::CHF, ApiCurrency::EUR]
        );
    }

    #[test]
    fn test_payment_methods_custom_currencies_invalid_ignored() {
        let configs = vec![make_config_with_currencies(
            1,
            PaymentMethod::Stripe,
            true,
            None,
            None,
            None,
            vec!["EUR", "INVALID", "USD"],
        )];
        let result = build_payment_methods_response(configs);

        assert_eq!(result.len(), 1);
        // INVALID should be skipped
        assert_eq!(
            result[0].currencies,
            vec![ApiCurrency::EUR, ApiCurrency::USD]
        );
    }

    // Regression test for issue #141: re-installing an expired VM must be
    // rejected up-front (mapped to 402 PaymentRequired) instead of running the
    // reinstall pipeline that fails with a 500.
    #[test]
    fn test_is_vm_expired() {
        let now = Utc::now();

        // No expiry set yet (e.g. freshly provisioned VM) -> NOT expired.
        // Matches the client, which treats a null expiry as a new VM, and keeps
        // reinstall available instead of blocking with a misleading "renew"
        // error (see api/mod.rs feedback + reinstall handling).
        assert!(!is_vm_expired(None, now));

        // Expired in the past -> expired
        assert!(is_vm_expired(Some(now - chrono::Duration::hours(1)), now));

        // Exactly now -> expired (boundary)
        assert!(is_vm_expired(Some(now), now));

        // Future expiry -> not expired
        assert!(!is_vm_expired(Some(now + chrono::Duration::hours(1)), now));
    }

    #[test]
    fn test_expired_vm_reinstall_error_is_payment_required() {
        let err = ApiError::payment_required("Cannot re-install an expired VM");
        assert_eq!(err.code, axum::http::StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn reinstall_with_user_data_refuses_an_incompatible_effective_image() {
        let seed = 37;
        let (db, state, uid, key) = smtp_state_with_user(seed, "", false).await;
        let vm = state
            .sub_handler
            .vm_provisioner()
            .provision(uid, 1, 1, key, None, None)
            .await
            .unwrap();
        db.vms.lock().await.get_mut(&vm.id).unwrap().user_data =
            Some("#!/bin/sh\necho boot".into());
        let mut image = db.get_os_image(vm.image_id).await.unwrap();
        image.distribution = lnvps_db::OsDistribution::FreeBSD;
        {
            let mut images = db.os_images.lock().await;
            images.insert(image.id, image.clone());
            image.id = 42;
            images.insert(image.id, image);
        }

        for request in [
            None,
            Some(Json(ReinstallRequest::default())),
            Some(Json(ReinstallRequest {
                image_id: Some(vm.image_id),
            })),
            Some(Json(ReinstallRequest { image_id: Some(42) })),
        ] {
            let err = v1_reinstall_vm(
                nostr_auth(seed),
                ClientInfo::default(),
                State(state.clone()),
                Path(vm.id),
                request,
            )
            .await
            .err()
            .expect("reinstall should refuse the incompatible image");
            assert_eq!(err.code, axum::http::StatusCode::BAD_REQUEST);
            assert!(err.error.contains("OS image"));
            assert_eq!(db.get_vm(vm.id).await.unwrap().image_id, vm.image_id);
        }
    }

    #[test]
    fn invoice_vat_display_domestic_shows_rate_line() {
        let (label, rc, oos, note) =
            invoice_vat_display(Some("domestic"), 230, Some(23.0), Some("IRL"), true);
        assert_eq!(label.as_deref(), Some("23% (IRL)"));
        assert!(!rc && !oos);
        assert!(note.is_none());
    }

    #[test]
    fn invoice_vat_display_oss_shows_destination_rate() {
        let (label, rc, oos, _note) =
            invoice_vat_display(Some("oss_b2c"), 1900, Some(19.0), Some("DEU"), true);
        assert_eq!(label.as_deref(), Some("19% (DEU)"));
        assert!(!rc && !oos);
    }

    #[test]
    fn invoice_vat_display_reverse_charge_has_note_no_rate() {
        let (label, rc, oos, note) =
            invoice_vat_display(Some("reverse_charge"), 0, None, Some("DEU"), true);
        assert!(label.is_none());
        assert!(rc && !oos);
        assert!(note.unwrap().contains("Article 196"));
    }

    #[test]
    fn invoice_vat_display_out_of_scope_note_only_for_eu_seller() {
        // EU seller selling to a non-EU customer: out-of-scope note shown.
        let (label, rc, oos, note) =
            invoice_vat_display(Some("out_of_scope"), 0, None, Some("USA"), true);
        assert!(label.is_none());
        assert!(!rc && oos);
        assert_eq!(note.as_deref(), Some("Outside the scope of EU VAT."));

        // Non-EU (e.g. US) seller: no EU note at all.
        let (label, rc, oos, note) =
            invoice_vat_display(Some("out_of_scope"), 0, None, Some("USA"), false);
        assert!(label.is_none());
        assert!(!rc && !oos);
        assert!(note.is_none());
    }

    #[test]
    fn invoice_vat_display_no_tax_no_line() {
        // No treatment recorded and no tax -> nothing shown.
        let (label, rc, oos, note) = invoice_vat_display(None, 0, None, None, true);
        assert!(label.is_none());
        assert!(!rc && !oos);
        assert!(note.is_none());
    }

    #[test]
    fn invoice_vat_display_mixed_summary_null_but_taxed() {
        // Mixed payment: summary rate/country are null but tax was charged.
        let (label, _rc, _oos, _note) = invoice_vat_display(None, 500, None, None, true);
        assert_eq!(label.as_deref(), Some("VAT"));
    }

    #[test]
    fn trader_details_reads_decrypted_billing_fields() {
        let user = lnvps_db::User {
            billing_name: Some("Alice Example".into()),
            billing_address_1: Some("1 Main St".into()),
            billing_address_2: Some("Suite 2".into()),
            billing_city: Some("Dublin".into()),
            billing_postcode: Some("D01".into()),
            ..Default::default()
        };
        let trader = trader_details(&user);
        assert_eq!(trader.name.as_deref(), Some("Alice Example"));
        assert_eq!(trader.street.as_deref(), Some("1 Main St Suite 2"));
        assert_eq!(trader.city.as_deref(), Some("Dublin"));
        assert_eq!(trader.postal_code.as_deref(), Some("D01"));
        let all = format!("{trader:?}");
        assert!(!all.contains("[ENCRYPTED]"), "placeholder leaked: {all}");
    }

    #[test]
    fn image_arch_filter_matches() {
        // No filter => everything matches
        assert!(image_matches_arch(CpuArch::X86_64, None));
        assert!(image_matches_arch(CpuArch::ARM64, None));
        assert!(image_matches_arch(CpuArch::Unknown, None));

        // Concrete filter => exact match or architecture-agnostic image
        assert!(image_matches_arch(CpuArch::X86_64, Some(CpuArch::X86_64)));
        assert!(image_matches_arch(CpuArch::Unknown, Some(CpuArch::X86_64)));
        assert!(!image_matches_arch(CpuArch::ARM64, Some(CpuArch::X86_64)));
        assert!(image_matches_arch(CpuArch::ARM64, Some(CpuArch::ARM64)));
        assert!(!image_matches_arch(CpuArch::X86_64, Some(CpuArch::ARM64)));
    }

    /// Insert a line item of the given type into the mock DB and return it.
    async fn insert_line_item(
        mock: &lnvps_api_common::MockDb,
        id: u64,
        subscription_type: lnvps_db::LineItemType,
        name: &str,
        description: Option<&str>,
    ) -> lnvps_db::SubscriptionLineItem {
        let item = lnvps_db::SubscriptionLineItem {
            id,
            subscription_id: 1,
            subscription_type,
            name: name.to_string(),
            description: description.map(String::from),
            amount: 1000,
            setup_amount: 0,
            configuration: None,
            deactivated_at: None,
            parent_line_item_id: None,
        };
        mock.subscription_line_items
            .lock()
            .await
            .insert(id, item.clone());
        item
    }

    #[tokio::test]
    async fn test_invoice_line_for_app_line_item_renders_without_vm() {
        // Regression: invoice generation resolved the payment's VM via
        // get_vm_by_subscription, which only matches LineItemType::Vps, so
        // every non-VPS subscription (managed app, IP range, ...) failed with
        // "VM not found". A non-VPS line must render from the line item itself.
        let mock = std::sync::Arc::new(lnvps_api_common::MockDb::default());
        let item = insert_line_item(
            &mock,
            77,
            lnvps_db::LineItemType::App,
            "Managed App",
            Some("nostr relay"),
        )
        .await;
        let db: Arc<dyn LNVpsDb> = mock;

        let line = invoice_line_for_item(&db, &item, false, Some("1 month")).await;
        assert_eq!(line.description, "Managed App - nostr relay");
        assert_eq!(line.duration.as_deref(), Some("1 month"));
    }

    #[tokio::test]
    async fn test_invoice_line_for_non_vps_without_description() {
        // No line item description => bare name, no trailing separator.
        let mock = std::sync::Arc::new(lnvps_api_common::MockDb::default());
        let item =
            insert_line_item(&mock, 78, lnvps_db::LineItemType::IpRange, "IP Range", None).await;
        let db: Arc<dyn LNVpsDb> = mock;

        let line = invoice_line_for_item(&db, &item, false, None).await;
        assert_eq!(line.description, "IP Range");
        assert!(line.duration.is_none());
    }

    #[tokio::test]
    async fn test_invoice_line_for_vps_line_item_describes_vm() {
        // VPS lines keep the historic descriptive label.
        let mock = std::sync::Arc::new(lnvps_api_common::MockDb::default());
        let uid = {
            use lnvps_db::LNVpsDbBase;
            mock.upsert_user(&[9; 32]).await.unwrap()
        };
        let item = insert_line_item(
            &mock,
            1,
            lnvps_db::LineItemType::Vps,
            "mock vm renewal",
            None,
        )
        .await;
        {
            let mut vms = mock.vms.lock().await;
            vms.insert(
                42,
                Vm {
                    id: 42,
                    host_id: 1,
                    user_id: uid,
                    image_id: 1,
                    template_id: Some(1),
                    custom_template_id: None,
                    subscription_line_item_id: item.id,
                    ssh_key_id: Some(1),
                    disk_id: 1,
                    mac_address: "ff:ff:ff:ff:ff:ff".to_string(),
                    ssh_host_keys: None,
                    user_data: None,
                    user_data_cleared: false,
                    deleted: false,
                    ref_code: None,
                    disabled: false,
                    fw_policy_in: None,
                    fw_policy_out: None,
                    admin_notes: None,
                    desired_running: false,
                },
            );
        }
        let db: Arc<dyn LNVpsDb> = mock;

        let renewal = invoice_line_for_item(&db, &item, false, Some("1month")).await;
        assert!(
            renewal.description.starts_with("VM Renewal #42"),
            "unexpected description: {}",
            renewal.description
        );
        assert!(renewal.description.contains("Debian 12"));
        assert_eq!(renewal.duration.as_deref(), Some("1month"));

        let upgrade = invoice_line_for_item(&db, &item, true, None).await;
        assert!(upgrade.description.starts_with("VM Upgrade #42"));

        assert_eq!(first_vps_vm_id(&db, &[item]).await, Some(42));
    }

    #[tokio::test]
    async fn test_invoice_line_for_vps_falls_back_when_vm_missing() {
        // A VPS line whose VM row is gone must still render (degrades to the
        // line item name) instead of failing the whole invoice.
        let mock = std::sync::Arc::new(lnvps_api_common::MockDb::default());
        let item =
            insert_line_item(&mock, 91, lnvps_db::LineItemType::Vps, "orphaned vps", None).await;
        let db: Arc<dyn LNVpsDb> = mock;

        let line = invoice_line_for_item(&db, &item, false, Some("1 month")).await;
        assert_eq!(line.description, "orphaned vps");
        assert_eq!(line.duration.as_deref(), Some("1 month"));
        // And no VM id is resolvable for the payment.
        assert_eq!(first_vps_vm_id(&db, &[item]).await, None);
    }

    fn nostr_auth(seed: u8) -> Nip98Auth {
        use base64::Engine;
        let keys = nostr::Keys::new(nostr::SecretKey::from_slice(&[seed; 32]).unwrap());
        let event = nostr::EventBuilder::new(nostr::Kind::HttpAuth, "")
            .sign_with_keys(&keys)
            .unwrap();
        Nip98Auth::from_base64(
            &base64::engine::general_purpose::STANDARD.encode(nostr::JsonUtil::as_json(&event)),
        )
        .unwrap()
    }

    async fn smtp_state_with_user(
        seed: u8,
        email: &str,
        verified: bool,
    ) -> (Arc<lnvps_api_common::MockDb>, RouterState, u64, u64) {
        let db = Arc::new(lnvps_api_common::MockDb::default());
        let mut state = mock_router_state(db.clone()).await;
        state.settings.smtp = Some(crate::settings::SmtpConfig {
            admin: None,
            server: "smtp.example.com:587".to_string(),
            from: None,
            username: "u".to_string(),
            password: "p".to_string(),
        });
        let uid = db.upsert_user(&nostr_auth(seed).pubkey()).await.unwrap();
        let mut user = db.get_user(uid).await.unwrap();
        user.email = email.to_string().into();
        user.email_verified = verified;
        db.update_user(&user).await.unwrap();
        let key = db
            .insert_user_ssh_key(&lnvps_db::UserSshKey {
                id: 0,
                name: "k".to_string(),
                user_id: uid,
                created: Default::default(),
                key_data: "ssh-rsa AAA==".into(),
            })
            .await
            .unwrap();
        (db, state, uid, key)
    }

    async fn order_template_vm(seed: u8, email: &str, verified: bool) {
        let (db, state, uid, key) = smtp_state_with_user(seed, email, verified).await;
        let rsp = v1_submit_vm_order(
            nostr_auth(seed),
            ClientIp(None),
            State(state),
            Json(VmOrderRequest {
                order_id: None,
                order: CreateVmRequest {
                    template_id: 1,
                    image_id: 1,
                    ssh_key_id: key,
                    ref_code: None,
                    user_data: None,
                },
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("order refused: {}", e.error));
        assert_eq!(db.get_vm(rsp.0.data.id).await.unwrap().user_id, uid);
    }

    #[tokio::test]
    async fn a_refused_hourly_order_still_sends_a_suspicious_order_alert() {
        let (db, state, uid, key) = smtp_state_with_user(37, "test@mail.tm", false).await;
        db.cost_plans
            .lock()
            .await
            .get_mut(&1)
            .unwrap()
            .interval_type = IntervalType::Hour;
        db.templates.lock().await.get_mut(&1).unwrap().memory = 16 * lnvps_api_common::GB;
        db.hosts.lock().await.get_mut(&1).unwrap().memory = 64 * lnvps_api_common::GB;
        let work_sender = state.work_sender.clone();
        let error = v1_submit_vm_order(
            nostr_auth(37),
            ClientIp(None),
            State(state),
            Json(VmOrderRequest {
                order_id: None,
                order: CreateVmRequest {
                    template_id: 1,
                    image_id: 1,
                    ssh_key_id: key,
                    ref_code: None,
                    user_data: None,
                },
            }),
        )
        .await
        .err()
        .expect("an unfunded hourly order should be refused");
        assert_eq!(error.code, StatusCode::BAD_REQUEST);
        assert!(db.list_user_vms(uid).await.unwrap().is_empty());
        let jobs = tokio::time::timeout(Duration::from_secs(1), work_sender.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            &jobs[0].job,
            WorkJob::SendAdminNotification { message, .. }
                if message.starts_with(&format!("Suspicious order: hourly VM order from user {uid} refused"))
        ));
    }

    async fn order_custom_vm(seed: u8, email: &str, verified: bool) {
        let (db, state, uid, key) = smtp_state_with_user(seed, email, verified).await;
        let pricing_id = 77;
        db.custom_pricing.lock().await.insert(
            pricing_id,
            lnvps_db::VmCustomPricing {
                id: pricing_id,
                name: "p".to_string(),
                enabled: true,
                region_id: 1,
                currency: "EUR".to_string(),
                cpu_cost: 100,
                memory_cost: 50,
                ip4_cost: 150,
                ip6_cost: 5,
                min_cpu: 1,
                max_cpu: 32,
                min_memory: 1024 * 1024 * 1024,
                max_memory: 128 * 1024 * 1024 * 1024,
                min_ip4: 1,
                max_ip4: 1,
                min_ip6: 1,
                max_ip6: 1,
                ..Default::default()
            },
        );
        db.custom_pricing_disk.lock().await.insert(
            pricing_id,
            lnvps_db::VmCustomPricingDisk {
                id: pricing_id,
                pricing_id,
                kind: lnvps_db::DiskType::SSD,
                interface: lnvps_db::DiskInterface::PCIe,
                cost: 5,
                min_disk_size: 1024 * 1024 * 1024,
                max_disk_size: 10 * 1024 * 1024 * 1024 * 1024,
            },
        );
        let rsp = v1_submit_custom_vm_order(
            nostr_auth(seed),
            ClientIp(None),
            State(state),
            Json(VmOrderRequest {
                order_id: None,
                order: ApiCustomVmOrder {
                    spec: ApiCustomVmRequest {
                        pricing_id,
                        cpu: 2,
                        memory: 4 * 1024 * 1024 * 1024,
                        disk: 50 * 1024 * 1024 * 1024,
                        disk_type: lnvps_api_common::ApiDiskType::SSD,
                        disk_interface: lnvps_api_common::ApiDiskInterface::PCIe,
                        cpu_mfg: None,
                        cpu_arch: None,
                        cpu_feature: vec![],
                        ip4_count: 1,
                        ip6_count: 1,
                        transfer_gb: None,
                        network_mbps: None,
                    },
                    image_id: 1,
                    ssh_key_id: key,
                    ref_code: None,
                    user_data: None,
                },
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("order refused: {}", e.error));
        assert_eq!(db.get_vm(rsp.0.data.id).await.unwrap().user_id, uid);
    }

    #[tokio::test]
    async fn an_unverified_email_does_not_block_a_vm_order() {
        order_template_vm(31, "a@example.com", false).await;
        order_custom_vm(32, "a@example.com", false).await;
    }

    #[tokio::test]
    async fn a_verified_email_can_order_a_vm() {
        order_template_vm(33, "b@example.com", true).await;
        order_custom_vm(34, "b@example.com", true).await;
    }

    #[tokio::test]
    async fn no_email_does_not_block_a_vm_order() {
        order_template_vm(35, "", false).await;
        order_custom_vm(36, "", false).await;
    }

    #[tokio::test]
    async fn deleting_a_gateway_saved_method_removes_it_at_the_gateway_first() {
        use lnvps_api_common::{FakeGateway, MockDb};
        let db = Arc::new(MockDb::default());
        let fake = Arc::new(FakeGateway::default());
        let mut state = mock_router_state(db.clone()).await;
        state.sub_handler = state.sub_handler.with_card_gateway(fake.clone());
        let auth = nostr_auth(11);
        let uid = db.upsert_user(&auth.pubkey()).await.unwrap();
        let id = db
            .insert_user_payment_method(&gateway_card(uid, 55))
            .await
            .unwrap();

        *fake.fail.lock().unwrap() = true;
        assert!(
            v1_delete_payment_method(nostr_auth(11), State(state.clone()), Path(id))
                .await
                .is_err()
        );
        assert!(db.get_user_payment_method(id).await.is_ok());

        *fake.fail.lock().unwrap() = false;
        v1_delete_payment_method(nostr_auth(11), State(state.clone()), Path(id))
            .await
            .unwrap();
        assert!(db.get_user_payment_method(id).await.is_err());
        assert_eq!(*fake.deleted_methods.lock().unwrap(), vec![55]);
    }

    #[tokio::test]
    async fn another_user_cannot_delete_or_list_a_gateway_saved_method() {
        use lnvps_api_common::{FakeGateway, MockDb};
        let db = Arc::new(MockDb::default());
        let fake = Arc::new(FakeGateway::default());
        let mut state = mock_router_state(db.clone()).await;
        state.sub_handler = state.sub_handler.with_card_gateway(fake.clone());
        let owner = db.upsert_user(&nostr_auth(11).pubkey()).await.unwrap();
        let id = db
            .insert_user_payment_method(&gateway_card(owner, 55))
            .await
            .unwrap();

        let other = nostr_auth(12);
        let _ = v1_delete_payment_method(other, State(state.clone()), Path(id)).await;
        assert!(db.get_user_payment_method(id).await.is_ok());
        assert!(fake.deleted_methods.lock().unwrap().is_empty());

        let listed = v1_list_payment_methods(nostr_auth(12), State(state.clone()))
            .await
            .unwrap();
        let body = serde_json::to_string(&listed.0).unwrap();
        assert!(!body.contains("pm_gw") && !body.contains("cus_gw"));
        assert!(!body.contains(&format!("\"id\":{id}")));

        let own = v1_list_payment_methods(nostr_auth(11), State(state))
            .await
            .unwrap();
        let body = serde_json::to_string(&own.0).unwrap();
        assert!(body.contains(&format!("\"id\":{id}")));
        assert!(!body.contains("pm_gw") && !body.contains("cus_gw"));
    }

    #[tokio::test]
    async fn deleting_a_gateway_method_without_a_gateway_is_refused() {
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        let uid = db.upsert_user(&nostr_auth(11).pubkey()).await.unwrap();
        let id = db
            .insert_user_payment_method(&gateway_card(uid, 55))
            .await
            .unwrap();
        let r = v1_delete_payment_method(nostr_auth(11), State(state), Path(id)).await;
        assert!(r.is_err());
        assert!(db.get_user_payment_method(id).await.is_ok());
    }

    fn gateway_card(user_id: u64, gateway_method_id: u64) -> lnvps_db::UserPaymentMethod {
        lnvps_db::UserPaymentMethod {
            user_id,
            provider: "stripe".into(),
            external_customer_id: Some("cus_gw".to_string().into()),
            external_id: "pm_gw".to_string().into(),
            gateway_method_id: Some(gateway_method_id),
            card_last_four: Some("4242".into()),
            enabled: true,
            ..Default::default()
        }
    }

    const TEST_SSH_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test";

    #[tokio::test]
    async fn firewall_changes_are_audited_and_blocked_when_the_log_fails() {
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        let auth = nostr_auth(5);
        let uid = db.upsert_user(&auth.pubkey()).await.unwrap();
        let vm_id = db
            .insert_vm(&lnvps_db::Vm {
                user_id: uid,
                ssh_key_id: None,
                ..MockDb::mock_vm()
            })
            .await
            .unwrap();
        db.fail_audit_writes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let blocked = v1_delete_firewall_rule(
            auth,
            ClientInfo::default(),
            State(state.clone()),
            Path((vm_id, 1)),
        )
        .await;
        assert!(blocked.is_err());
        db.fail_audit_writes
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let _ = v1_delete_firewall_rule(
            nostr_auth(5),
            ClientInfo::default(),
            State(state),
            Path((vm_id, 1)),
        )
        .await;
        let log = db.audit_log.lock().await;
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].action, "vm.firewall.rule.delete");
    }

    #[tokio::test]
    async fn creating_and_revoking_an_api_token_is_audited() {
        use crate::api::tokens::*;
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        let created = v1_create_api_token(
            nostr_auth(6),
            ClientInfo::default(),
            State(state.clone()),
            Json(CreateApiToken {
                name: "ci".into(),
                scope: "read".into(),
                expires_in_days: Some(30),
            }),
        )
        .await
        .unwrap();
        let id = created.data.info.id;
        assert!(created.data.token.starts_with("lnvps_"));
        let stored = db.api_tokens.lock().await.get(&id).cloned().unwrap();
        assert_ne!(stored.token_hash, created.data.token);
        v1_delete_api_token(nostr_auth(6), ClientInfo::default(), State(state), Path(id))
            .await
            .unwrap();
        assert!(db.api_tokens.lock().await.is_empty());
        let actions: Vec<_> = db
            .audit_log
            .lock()
            .await
            .iter()
            .map(|e| e.action.clone())
            .collect();
        assert_eq!(actions, vec!["auth.token.create", "auth.token.revoke"]);
    }

    #[tokio::test]
    async fn api_token_creation_rejects_bad_scope_and_lifetime() {
        use crate::api::tokens::*;
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        for (scope, days) in [("admin", 30u64), ("read", 0), ("read", 4000)] {
            let r = v1_create_api_token(
                nostr_auth(6),
                ClientInfo::default(),
                State(state.clone()),
                Json(CreateApiToken {
                    name: "x".into(),
                    scope: scope.into(),
                    expires_in_days: Some(days),
                }),
            )
            .await;
            assert!(r.is_err(), "{scope} {days}");
        }
        assert!(db.audit_log.lock().await.is_empty());
    }

    #[tokio::test]
    async fn adding_an_ssh_key_is_audited() {
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        let auth = nostr_auth(5);
        v1_add_ssh_key(
            auth,
            ClientInfo::default(),
            State(state),
            Json(CreateSshKey {
                name: "laptop".to_string(),
                key_data: TEST_SSH_KEY.to_string(),
            }),
        )
        .await
        .unwrap();
        let log = db.audit_log.lock().await;
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].action, "user.ssh_key.add");
        assert_eq!(log[0].actor_type, "user");
        assert_eq!(db.user_ssh_keys.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn a_failed_audit_write_blocks_adding_an_ssh_key() {
        use lnvps_api_common::MockDb;
        let db = Arc::new(MockDb::default());
        let state = mock_router_state(db.clone()).await;
        db.fail_audit_writes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let res = v1_add_ssh_key(
            nostr_auth(5),
            ClientInfo::default(),
            State(state),
            Json(CreateSshKey {
                name: "laptop".to_string(),
                key_data: TEST_SSH_KEY.to_string(),
            }),
        )
        .await;
        assert!(res.is_err());
        assert!(db.user_ssh_keys.lock().await.is_empty());
    }

    #[tokio::test]
    async fn test_first_vps_vm_id_none_for_non_vps_lines() {
        let mock = std::sync::Arc::new(lnvps_api_common::MockDb::default());
        let item = insert_line_item(&mock, 92, lnvps_db::LineItemType::App, "App", None).await;
        let db: Arc<dyn LNVpsDb> = mock;
        assert_eq!(first_vps_vm_id(&db, &[item]).await, None);
    }

    #[test]
    fn test_interval_label_singular_and_plural() {
        use lnvps_db::IntervalType;
        assert_eq!(interval_label(1, IntervalType::Month), "1 month");
        assert_eq!(interval_label(3, IntervalType::Month), "3 months");
        assert_eq!(interval_label(1, IntervalType::Hour), "1 hour");
        assert_eq!(interval_label(6, IntervalType::Hour), "6 hours");
        assert_eq!(interval_label(1, IntervalType::Day), "1 day");
        assert_eq!(interval_label(14, IntervalType::Day), "14 days");
        assert_eq!(interval_label(1, IntervalType::Year), "1 year");
        assert_eq!(interval_label(2, IntervalType::Year), "2 years");
    }

    #[test]
    fn lnurlp_callback_response_omits_hodl_invoice() {
        // Regression for #197: the LNURL-pay callback must not emit a
        // non-spec `hodl_invoice` field (LNbits rejects it).
        let rsp = LnUrlPayCallbackResponse::new("lnbc123".to_string());
        let json = serde_json::to_value(&rsp).unwrap();
        assert_eq!(json["pr"], "lnbc123");
        assert!(json.get("hodl_invoice").is_none());
        // LUD-06 routes field present and empty
        assert_eq!(json["routes"], serde_json::json!([]));
    }

    /// Regression (F-12): tickets exist so a credential in a query string is
    /// inert once used. They must only be mintable for the handful of endpoints
    /// that genuinely cannot take an `Authorization` header — otherwise a
    /// ticket becomes a general-purpose bearer credential in the URL.
    #[test]
    fn only_websocket_and_html_paths_are_ticketable() {
        assert!(is_ticketable_path("/api/v1/vm/7/console"));
        assert!(is_ticketable_path("/api/v1/payment/abc123/invoice"));
        assert!(is_ticketable_path("/api/v1/support/chat"));

        // Ordinary API endpoints are not ticketable.
        assert!(!is_ticketable_path("/api/v1/account"));
        assert!(!is_ticketable_path("/api/v1/vm"));
        assert!(!is_ticketable_path("/api/v1/vm/7"));
        assert!(!is_ticketable_path("/api/v1/vm/7/renew"));
        assert!(!is_ticketable_path("/api/admin/v1/users"));

        // A missing id segment is not a valid target.
        assert!(!is_ticketable_path("/api/v1/vm//console"));
        assert!(!is_ticketable_path("/api/v1/vm/console"));
    }

    /// The id segment must be a single path component, so a crafted path cannot
    /// smuggle extra segments past the prefix/suffix match.
    #[test]
    fn ticketable_path_rejects_extra_segments() {
        assert!(!is_ticketable_path("/api/v1/vm/1/../../admin/console"));
        assert!(!is_ticketable_path("/api/v1/vm/1/foo/console"));
        assert!(!is_ticketable_path("/api/v1/payment/a/b/invoice"));
    }

    /// Regression (F-18): email verification tokens had no expiry, so a link
    /// sitting in an old (or compromised) inbox stayed usable forever.
    #[test]
    fn email_verify_token_expires() {
        let now = Utc::now();

        // Fresh link is accepted.
        assert!(!is_verify_token_expired(
            Some(now - chrono::Duration::minutes(5)),
            now
        ));
        // Just inside the window.
        assert!(!is_verify_token_expired(
            Some(now - chrono::Duration::hours(23)),
            now
        ));
        // Past the window.
        assert!(is_verify_token_expired(
            Some(now - chrono::Duration::hours(25)),
            now
        ));
        assert!(is_verify_token_expired(
            Some(now - chrono::Duration::days(365)),
            now
        ));
    }

    /// Verifying an address enables email notifications and clears the pending
    /// token, so a used link cannot be replayed.
    #[test]
    fn verifying_email_enables_notifications() {
        let mut user = lnvps_db::User {
            email_verified: false,
            email_verify_token: lnvps_db::hash_verify_token("tok"),
            email_verify_sent: Some(Utc::now()),
            contact_email: false,
            ..Default::default()
        };

        mark_email_verified(&mut user);

        assert!(user.email_verified);
        assert!(user.contact_email);
        assert!(user.email_verify_token.is_empty());
        assert!(user.email_verify_sent.is_none());
    }

    /// A token with no recorded issue time (minted before issue times were
    /// tracked, or a corrupt row) must fail closed rather than being treated as
    /// valid forever.
    #[test]
    fn email_verify_token_without_issue_time_is_expired() {
        assert!(is_verify_token_expired(None, Utc::now()));
    }

    #[test]
    fn whatsapp_confirm_outcome_matches_hashed_code() {
        let mut user = lnvps_db::User {
            whatsapp_verify_code: Some(lnvps_db::hash_verify_token("123456")),
            ..Default::default()
        };
        // Correct code verifies, plaintext storage would fail this check.
        assert!(matches!(
            whatsapp_confirm_outcome(&user, "123456"),
            WhatsappConfirmOutcome::Verified
        ));
        // Wrong code with budget left -> counted, not locked out.
        assert!(matches!(
            whatsapp_confirm_outcome(&user, "000000"),
            WhatsappConfirmOutcome::WrongCode
        ));
        // At the attempt ceiling the next failure locks out.
        user.whatsapp_verify_attempts = WHATSAPP_MAX_VERIFY_ATTEMPTS - 1;
        assert!(matches!(
            whatsapp_confirm_outcome(&user, "000000"),
            WhatsappConfirmOutcome::LockedOut
        ));
        // A correct code at the ceiling still verifies (counter only gates
        // failures).
        assert!(matches!(
            whatsapp_confirm_outcome(&user, "123456"),
            WhatsappConfirmOutcome::Verified
        ));
        // No pending code at all.
        user.whatsapp_verify_code = None;
        assert!(matches!(
            whatsapp_confirm_outcome(&user, "123456"),
            WhatsappConfirmOutcome::NoPendingCode
        ));
    }

    #[test]
    fn email_verify_token_is_stored_hashed() {
        // The stored value must be the SHA-256 of the token sent by email, so
        // a DB read leak does not expose live verification links.
        let token = hex::encode(rand::random::<[u8; 32]>());
        let stored = lnvps_db::hash_verify_token(&token);
        assert_ne!(stored, token);
        assert_eq!(stored.len(), 64);
        // And the lookup path hashes the inbound token identically.
        assert_eq!(lnvps_db::hash_verify_token(token.trim()), stored);
    }
}
