use anyhow::Error;
use clap::{Parser, ValueEnum};
use config::{Config, File};
use lnvps_api::data_migration::run_data_migrations;
use lnvps_api::dvm::start_dvms;
use lnvps_api::payment_factory::PaymentMethodFactory;
use lnvps_api::payments::listen_all_payments;
use lnvps_api::settings::Settings;
use lnvps_api::worker::Worker;
use lnvps_api_common::{
    ChannelWorkCommander, CountryResolver, MaxmindCountryResolver, RedisWorkCommander,
    VmHistoryLogger, WorkCommander,
};
use lnvps_api_common::{VatClient, VmStateCache, WorkJob, handle_panic, make_exchange_service};
use std::fmt::{Display, Formatter};

use lnvps_db::{EncryptionContext, LNVpsDb, LNVpsDbBase, LNVpsDbMysql};
use log::{error, info, warn};
use nostr_sdk::{Client, Keys};

use axum::Router;
use lnvps_api::api::*;
use lnvps_api::subscription::SubscriptionHandler;
use payments_rs::lightning::setup_crypto_provider;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowHeaders, Any, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;

/// CORS layer for the public API.
///
/// Auth is carried in the `Authorization` header (NIP-98 / JWT), never cookies,
/// so credentials are NOT needed. We therefore return `Access-Control-Allow-
/// Origin: *` rather than reflecting the request origin. Reflecting the origin
/// (as `very_permissive` does) breaks Tor/Brave, which send `Origin: null` on
/// cross-site requests: a `null` allow-origin combined with allow-credentials
/// is rejected by browsers. A wildcard origin with no credentials works for
/// clearnet, `.onion`, and `null` origins alike.
///
/// Headers are MIRRORED rather than wildcarded because a literal `*` in
/// `Access-Control-Allow-Headers` does not cover `Authorization`.
fn cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(AllowHeaders::mirror_request())
        .expose_headers(Any)
}

#[derive(Parser)]
#[clap(about, version, author)]
struct Args {
    /// Path to one or more config files. Files are layered in order, so values
    /// in later files override earlier ones. Defaults to `config.yaml` when no
    /// paths are given.
    #[clap(short, long)]
    config: Vec<PathBuf>,

    /// Where to write the log file
    #[clap(long)]
    log: Option<PathBuf>,

    #[clap(long)]
    mode: Option<Vec<ExecMode>>,
}

#[derive(Clone, ValueEnum, PartialEq)]
enum ExecMode {
    /// Run the worker process
    Worker,

    /// Start the main user facing API
    Api,
}

impl Display for ExecMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecMode::Worker => write!(f, "Worker"),
            ExecMode::Api => write!(f, "Api"),
        }
    }
}

async fn log_gateway_source(db: &Arc<dyn lnvps_db::LNVpsDb>, yaml: bool) {
    let rows = db
        .list_payment_method_configs()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|c| c.provider_type == "gateway")
        .count();
    if rows > 0 {
        info!(
            "Payment gateway source: payment_method_config rows ({rows}), the YAML gateway section is ignored"
        );
    } else if yaml {
        info!("Payment gateway source: YAML gateway section (legacy)");
    } else {
        info!("Payment gateway source: none, payments are created in process");
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    env_logger::init();
    setup_crypto_provider();

    let args = Args::parse();
    let mut tasks = Vec::new();

    let settings: Settings = {
        let mut builder = Config::builder();
        if args.config.is_empty() {
            builder = builder.add_source(File::from(PathBuf::from("config.yaml")));
        } else {
            // Explicit files are layered in order; later files override earlier.
            for path in &args.config {
                builder = builder.add_source(File::from(path.clone()));
            }
        }
        let mut settings: Settings = builder.build()?.try_deserialize()?;
        settings.app_backups = settings.app_backups.map(|c| c.with_env_credentials());
        settings
    };

    // Email verification gates VM ordering, but it can only be delivered over
    // SMTP. When SMTP is unconfigured the verification requirement is skipped so
    // ordering still works — warn so the operator knows this is in effect.
    if settings.smtp.is_none() {
        warn!(
            "SMTP is not configured: email verification is disabled and VM ordering will not require a verified email"
        );
    }

    // Initialize encryption: prefer the environment variable, otherwise fall
    // back to the key file configured in settings.
    if let Ok(hex_key) = std::env::var(lnvps_api::settings::ENCRYPTION_KEY_ENV) {
        EncryptionContext::init_from_hex_with_previous(
            &hex_key,
            &lnvps_db::encryption::previous_keys_from_env(),
        )?;
        info!("Database encryption initialized from environment");
    } else if let Some(ref encryption_config) = settings.encryption {
        EncryptionContext::init_from_file(
            &encryption_config.key_file,
            encryption_config.auto_generate,
        )?;
        info!("Database encryption initialized from key file");
    }
    lnvps_api::settings::require_encryption_configured(EncryptionContext::get().is_ok())?;

    // Connect database and migrate
    let db = LNVpsDbMysql::new(&settings.db).await?;
    db.migrate().await?;
    #[cfg(debug_assertions)]
    if std::env::var("LNVPS_NO_DEV_SETUP").is_err() {
        let setup_script = include_str!("../../dev_setup.sql");
        db.execute(setup_script).await?;
        info!("Executed dev_setup.sql");
    }
    let db: Arc<dyn LNVpsDb> = Arc::new(db);

    // Enable session (Bearer JWT) auth, shared by OAuth and WebAuthn logins.
    if let Some(ref session) = settings.session {
        if lnvps_api_common::init_session_secret(session.secret.as_bytes().to_vec()) {
            info!(
                "Session (Bearer JWT) auth enabled (oauth={}, webauthn={})",
                settings.oauth.is_some(),
                settings.webauthn.is_some(),
            );
        } else {
            warn!("Session secret was empty or already set");
        }
    } else if settings.oauth.is_some() || settings.webauthn.is_some() {
        warn!(
            "oauth/webauthn configured but no [session] secret is set — Bearer login is disabled"
        );
    }

    let nostr_client = if let Some(ref c) = settings.nostr {
        let cx = Client::builder().signer(Keys::parse(&c.nsec)?).build();
        for r in &c.relays {
            cx.add_relay(r.clone()).await?;
        }
        cx.connect().await;
        Some(cx)
    } else {
        None
    };

    let exchange = make_exchange_service(&settings.redis);

    // Payment providers are sourced exclusively from the database
    // `payment_method_config` rows (per-company config). There is no YAML
    // fallback: providers must be configured in the database (via the admin
    // API), otherwise startup fails.
    //
    // NOTE: the runtime still uses a single *global* node/on-chain provider
    // selected from the default (first) company. True per-company provider
    // routing is tracked as future work (see issue #182); the data model
    // already carries `company_id` end-to-end, but the settlement handlers and
    // SubscriptionHandler resolve one provider set for the whole process.
    let factory = PaymentMethodFactory::new(db.clone());
    let default_company_id = db
        .list_companies()
        .await?
        .into_iter()
        .next()
        .map(|c| c.id)
        .ok_or_else(|| {
            Error::msg("No companies found in database; cannot resolve payment providers")
        })?;

    let node = factory
        .get_lightning_node_for_company(default_company_id)
        .await?
        .ok_or_else(|| {
            Error::msg(format!(
                "No enabled Lightning payment_method_config for company {default_company_id}; \
                 configure one via the admin API"
            ))
        })?;
    info!("Using Lightning node from payment_method_config (company {default_company_id})");

    #[cfg(feature = "onchain")]
    let onchain = factory
        .get_onchain_provider_for_company(default_company_id)
        .await?
        .ok_or_else(|| {
            Error::msg(format!(
                "No enabled on-chain payment_method_config for company {default_company_id}; \
                 configure one via the admin API"
            ))
        })?;
    #[cfg(feature = "onchain")]
    info!("Using on-chain provider from payment_method_config (company {default_company_id})");

    // The global Revolut service (if any) used by SubscriptionHandler for
    // saved-card / off-session charges. Absent when no company has an enabled
    // Revolut config.
    let revolut = factory
        .get_revolut_for_company(default_company_id)
        .await
        .unwrap_or(None);

    // Optional IP -> country geolocation for VAT place-of-supply evidence.
    let geoip: Option<Arc<dyn CountryResolver>> = match &settings.geoip_database {
        Some(path) => match MaxmindCountryResolver::open(path) {
            Ok(r) => {
                info!("Loaded GeoIP database from {}", path.display());
                Some(Arc::new(r))
            }
            Err(e) => {
                error!("Failed to load GeoIP database {}: {}", path.display(), e);
                None
            }
        },
        None => None,
    };

    if let Some(redis_config) = &settings.redis {
        lnvps_api_common::install_shared_seen_set(std::sync::Arc::new(
            lnvps_api_common::RedisSeenSet::new(&redis_config.url).await?,
        ));
    }
    {
        let store: std::sync::Arc<dyn lnvps_api_common::CounterStore> = match &settings.redis {
            Some(r) => std::sync::Arc::new(lnvps_api_common::RedisCounterStore::new(&r.url).await?),
            None => std::sync::Arc::new(lnvps_api_common::MemoryCounterStore::default()),
        };
        lnvps_api_common::install_account_limiter(lnvps_api_common::AccountLimiter::new(
            store,
            settings.rate_limit.enabled,
        ));
    }
    let status = if let Some(redis_config) = &settings.redis {
        VmStateCache::new_with_redis(redis_config.clone()).await?
    } else {
        VmStateCache::new()
    };
    let vm_history = VmHistoryLogger::new(db.clone());

    let work_commander: Arc<dyn WorkCommander> = if let Some(redis_config) = &settings.redis {
        Arc::new(RedisWorkCommander::new(&redis_config.url, "workers", "api-worker").await?)
    } else {
        Arc::new(ChannelWorkCommander::new())
    };

    // One shared VAT rate cache for the whole process. It is populated now and
    // refreshed periodically; the same instance is handed to the subscription
    // handler (and thus every PricingEngine clone) so rate updates are visible
    // everywhere without restarting. Until the first successful refresh no rates
    // are known and tax falls back to 0%.
    let vat = VatClient::new();
    match vat.refresh_rates().await {
        Ok(n) => info!("Loaded {} VAT rates", n),
        Err(e) => warn!(
            "Failed to load VAT rates (tax will be 0% until refreshed): {}",
            e
        ),
    }
    tasks.push(tokio::spawn({
        let vat = vat.clone();
        async move {
            loop {
                // Refresh once a day - standard rates change rarely.
                tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
                match vat.refresh_rates().await {
                    Ok(n) => info!("Refreshed {} VAT rates", n),
                    Err(e) => error!("Failed to refresh VAT rates: {}", e),
                }
            }
        }
    }));

    let sub_handler = SubscriptionHandler::new(
        settings.clone(),
        db.clone(),
        node.clone(),
        onchain.clone(),
        revolut.clone(),
        exchange.clone(),
        vat.clone(),
        work_commander.clone(),
        status.clone(),
    )?;
    let sub_handler = match settings.gateway.as_ref().filter(|g| g.handles("lightning")) {
        Some(g) => {
            info!("Lightning invoices are created through the payment gateway");
            sub_handler.with_lightning_gateway(Arc::new(lnvps_api_common::GatewayClient::new(g)))
        }
        None => sub_handler,
    };
    let sub_handler = match settings.gateway.as_ref().filter(|g| g.handles("onchain")) {
        Some(g) => {
            info!("On-chain addresses are created through the payment gateway");
            sub_handler.with_onchain_gateway(Arc::new(lnvps_api_common::GatewayClient::new(g)))
        }
        None => sub_handler,
    };
    let sub_handler = match settings
        .gateway
        .as_ref()
        .filter(|g| g.handles("fixedfloat"))
    {
        Some(g) => {
            info!("FixedFloat swaps are created through the payment gateway");
            sub_handler.with_swap_gateway(Arc::new(lnvps_api_common::GatewayClient::new(g)))
        }
        None => sub_handler,
    };
    let sub_handler = match settings
        .gateway
        .as_ref()
        .filter(|g| g.handles("stripe") || g.handles("revolut"))
    {
        Some(g) => {
            info!(
                "Saved card methods use the payment gateway (off-session renewals: {:?})",
                g.off_session_renewals
            );
            sub_handler
                .with_card_gateway(Arc::new(lnvps_api_common::GatewayClient::new(g)))
                .with_off_session_renewals(g.off_session_renewals)
        }
        None => sub_handler,
    };
    log_gateway_source(&db, settings.gateway.is_some()).await;
    sub_handler.vm_provisioner().init().await?;

    // On-chain provider for the worker's automated on-chain referral payouts.
    // Only available when the `onchain` feature is compiled in.
    #[cfg(feature = "onchain")]
    let worker_onchain: Option<Arc<dyn payments_rs::onchain::OnChainProvider>> =
        Some(onchain.clone());
    #[cfg(not(feature = "onchain"))]
    let worker_onchain: Option<Arc<dyn payments_rs::onchain::OnChainProvider>> = None;

    let worker = Worker::new(
        db.clone(),
        work_commander.clone(),
        sub_handler.clone(),
        node.clone(),
        worker_onchain,
        &settings,
        status.clone(),
        nostr_client.clone(),
    )
    .await?;
    let mode = args.mode.unwrap_or(vec![ExecMode::Worker, ExecMode::Api]);

    if mode.contains(&ExecMode::Worker) {
        // Data migrations touch hosts, ARP tables, DNS, etc. — worker concerns only.
        run_data_migrations(db.clone(), sub_handler.vm_provisioner(), &settings).await?;

        tasks.push(worker.spawn_job_interval(WorkJob::CheckVms, Duration::from_secs(30)));
        tasks.push(worker.spawn_job_interval(WorkJob::CheckSubscriptions, Duration::from_secs(30)));
        // Refresh cached router tunnel/BGP session/route state + traffic every 60s
        tasks.push(worker.spawn_job_interval(WorkJob::SyncRouterState, Duration::from_secs(60)));
        // Probe one marketplace node that is due one. Every five minutes, and
        // one node per run: the per-node cooldown decides how often any given
        // machine is touched, and this only decides how quickly a newly
        // approved node gets its first VM — which is what enables its host and
        // lets it start earning.
        tasks.push(
            worker.spawn_job_interval(WorkJob::ProbeMarketplaceNode, Duration::from_secs(300)),
        );
        // Catch VMs that changed host without going through this API (issue
        // #66). Every 10 minutes: it lists the VMs on every host, and a stale
        // host_id breaks that VM's lifecycle operations until it is corrected.
        tasks.push(worker.spawn_job_interval(WorkJob::ReconcileVmHosts, Duration::from_secs(600)));
        tasks.push(
            worker.spawn_job_interval(WorkJob::RefreshOsImageChecksums, Duration::from_secs(21600)),
        );
        // Automated referral payouts are opt-in (config-gated); run hourly.
        if settings.referral.is_some() {
            tasks.push(
                worker
                    .spawn_job_interval(WorkJob::ProcessReferralPayouts, Duration::from_secs(3600)),
            );
        }
        tasks.push(
            worker.spawn_job_interval(WorkJob::PurgeExpiredRecords, Duration::from_secs(86400)),
        );
        if settings.sanctions.enabled {
            tasks.push(
                worker.spawn_job_interval(
                    WorkJob::RefreshSanctionsLists,
                    lnvps_api_common::sanctions::REFRESH_PERIOD,
                ),
            );
            tasks.push(
                worker.spawn_job_interval(WorkJob::RescreenHeldDeposits, Duration::from_secs(600)),
            );
        }
        tasks.push(worker.spawn_job_interval(WorkJob::CheckIpOrders, Duration::from_secs(300)));
        tasks.push(worker.spawn_handler_loop());

        // check all nostr domains every 10 minutes for CNAME entries (enable/disable as needed)
        #[cfg(feature = "nostr-domain")]
        {
            tasks.push(
                worker.spawn_job_interval(WorkJob::CheckNostrDomains, Duration::from_secs(600)),
            );
        }

        // check vms now to get current state
        worker.send(WorkJob::CheckVms).await?;
    }

    // Payment settlement handlers run in API mode only.
    //
    // This is deliberate, not just to avoid double-processing when API and
    // worker are separate processes:
    //   * Revolut / Stripe settle via HTTP webhooks. The
    //     `/api/v1/webhook/*` endpoints hand messages to the payment handlers
    //     over an IN-PROCESS broadcast (`payments_rs::webhook::WEBHOOK_BRIDGE`),
    //     so the handler MUST live in the same process as the HTTP listener.
    //   * The LND invoice subscription is a direct node stream; running it in
    //     the single API process keeps settlement in one place.
    // Settlement itself only marks payments paid and enqueues jobs
    // (`SpawnVm`, `ProcessVmUpgrade`, ...); the worker performs the actual
    // provisioning. NOTE: if you scale the API tier to multiple replicas while
    // using LND, each replica opens its own invoice subscription — run a single
    // API replica (or move LND settlement to the worker) to avoid double work.
    if mode.contains(&ExecMode::Api) {
        tasks.extend(
            listen_all_payments(
                &settings,
                node.clone(),
                onchain.clone(),
                db.clone(),
                sub_handler.clone(),
            )
            .await?,
        );
    }

    // refresh rates every 1min
    let rates = exchange.clone();
    let rates_db = db.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            // BTC prices (mempool.space) for all supported fiat currencies
            match rates.fetch_rates().await {
                Ok(z) => {
                    for r in z {
                        rates.set_rate(r.ticker, r.rate).await;
                    }
                }
                Err(e) => error!("Failed to fetch rates: {}", e),
            }

            // Fiat FX rates between the distinct company billing currencies.
            // Only needed when companies bill in more than one fiat currency;
            // otherwise every conversion is fiat<->BTC (covered above).
            match rates_db.list_companies().await {
                Ok(companies) => {
                    let mut bases: Vec<payments_rs::currency::Currency> = companies
                        .iter()
                        .filter_map(|c| c.base_currency.parse().ok())
                        .filter(|c| *c != payments_rs::currency::Currency::BTC)
                        .collect();
                    bases.sort_by_key(|c| c.to_string());
                    bases.dedup();
                    if bases.len() > 1 {
                        for r in lnvps_api_common::fetch_fx_for_currencies(&bases).await {
                            rates.set_rate(r.ticker, r.rate).await;
                        }
                    }
                }
                Err(e) => error!("Failed to list companies for FX rates: {}", e),
            }

            tokio::time::sleep(Duration::from_secs(120)).await;
        }
    }));

    // DVMs subscribe to Nostr job requests to place VM orders — a single-consumer
    // background listener (like the Telegram poller), so run it in the singleton
    // worker to avoid duplicate order handling when the API tier is scaled out.
    #[cfg(feature = "nostr-dvm")]
    if mode.contains(&ExecMode::Worker) {
        if let Some(nostr_client) = &nostr_client {
            tasks.push(start_dvms(nostr_client.clone(), sub_handler.clone()));
        } else {
            warn!("nostr-dvm feature is enabled but no nostr config is set; skipping DVMs");
        }
    }

    // request for host info to be patched
    worker.send(WorkJob::PatchHosts).await?;

    // Telegram bot poller completes account linking. `getUpdates` allows only a
    // SINGLE consumer per bot token, so it must run in exactly one process.
    // It runs in the worker (the singleton tier, co-located with notification
    // SENDING via the SendNotification job) so the API tier can be scaled to
    // multiple replicas without every replica opening a conflicting poller.
    if mode.contains(&ExecMode::Worker)
        && let Some(tg) = &settings.telegram
    {
        let bot = lnvps_api::notifications::TelegramBot::new(
            tg.token.clone(),
            reqwest::Client::new(),
            db.clone(),
        );
        tasks.push(tokio::spawn(async move {
            if let Err(e) = bot.run().await {
                error!("Telegram bot poller exited: {}", e);
            }
        }));
    }

    if mode.contains(&ExecMode::Api) {
        let ip: SocketAddr = match &settings.listen {
            Some(i) => i.parse()?,
            None => SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 8000),
        };
        let listener = bind_address(ip).await?;
        info!("Listening on {}", ip);
        // Only expose a job-feedback handle to the API when a real (Redis) feedback
        // service is configured. Without Redis the feedback is a blackhole, so the
        // reinstall endpoint falls back to running its pipeline inline.
        let api_feedback = settings.redis.as_ref().map(|_| worker.feedback());
        let mut router = Router::new()
            .merge(docs_router())
            .merge(main_router())
            .merge(contacts_router())
            .merge(webhook_router())
            .merge(subscriptions_router())
            .merge(ip_space_router())
            .merge(referral_router())
            .merge(credit_router())
            .merge(pending_payments_router())
            .merge(abuse_router())
            .merge(marketplace_router())
            .merge(apps_router())
            .merge(vm_addons_router())
            .merge(app_backups_router())
            .merge(vpn_router())
            .merge(routeserver_router())
            .merge(legal_router())
            .merge(oauth_router())
            .merge(webauthn_router());

        #[cfg(feature = "openapi")]
        {
            mod openapi {
                include!(concat!(env!("OUT_DIR"), "/openapi.rs"));
            }

            router = router
                .route(
                    "/openapi.json",
                    axum::routing::get(async || {
                        (
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            openapi::OPENAPI_JSON,
                        )
                    }),
                )
                .route(
                    "/swagger",
                    axum::routing::get(async move || {
                        axum::response::Html(include_str!("../api/swagger.html"))
                    }),
                );
        }
        #[cfg(feature = "nostr-domain")]
        {
            router = router.merge(nostr_domain_router());
        }
        tasks.push(tokio::spawn(async move {
            // Layer order note: with `Router::layer` the LAST layer added is the
            // OUTERMOST, so requests travel bottom-to-top through this list.
            // Reading upwards, a request hits the security headers, then CORS,
            // then the panic guard, then rate limiting, then the handler.
            let app = router
                // Per-client-IP rate limiting: a strict bucket on auth-start /
                // verification endpoints and a general bucket on everything
                // else. Innermost of the cross-cutting layers so that a 429
                // still carries CORS and security headers.
                // Hash the body of NIP-98-authenticated requests so the auth
                // extractor can verify a `payload` tag and bind the body to the
                // signature. Innermost: it must run after rate limiting so a
                // flood is rejected before anything is buffered.
                .layer(axum::middleware::from_fn(
                    lnvps_api_common::nip98_payload_middleware,
                ))
                .layer(axum::middleware::from_fn_with_state(
                    lnvps_api_common::RateLimiter::default().with_config(&settings.rate_limit),
                    lnvps_api_common::rate_limit_middleware,
                ))
                // Turn a panic in any handler into a 500 for that one request.
                // Without this a panic unwinds out of the connection task and,
                // when the profile aborted on panic, took the whole process
                // down — several such panics were reachable from unauthenticated
                // input.
                .layer(CatchPanicLayer::custom(handle_panic))
                .layer(cors_layer())
                // Defense-in-depth headers on every response (the HTML pages
                // served here — invoices, email verification, agreements —
                // otherwise have no framing/XSS/MIME protection). Outermost so
                // error and rate-limit responses are covered too.
                .layer(SetResponseHeaderLayer::if_not_present(
                    axum::http::header::X_CONTENT_TYPE_OPTIONS,
                    axum::http::HeaderValue::from_static("nosniff"),
                ))
                .layer(SetResponseHeaderLayer::if_not_present(
                    axum::http::header::X_FRAME_OPTIONS,
                    axum::http::HeaderValue::from_static("DENY"),
                ))
                .layer(SetResponseHeaderLayer::if_not_present(
                    axum::http::header::REFERRER_POLICY,
                    axum::http::HeaderValue::from_static("no-referrer"),
                ))
                .layer(SetResponseHeaderLayer::if_not_present(
                    axum::http::header::CONTENT_SECURITY_POLICY,
                    axum::http::HeaderValue::from_static(
                        "default-src 'none'; style-src 'unsafe-inline'",
                    ),
                ))
                .with_state(RouterState {
                    screener: lnvps_api::api::build_screener(
                        &settings,
                        db.clone(),
                        worker.commander(),
                    ),
                    db,
                    state: status,
                    sub_handler,
                    history: vm_history,
                    settings,
                    rates: exchange,
                    work_sender: worker.commander(),
                    feedback: api_feedback,
                    geoip: geoip.clone(),
                });
            // `into_make_service_with_connect_info` (rather than a bare
            // `Router`) is what puts the peer address in the request
            // extensions. Without it the rate limiter has no fallback when a
            // request carries no forwarding headers, and simply let those
            // requests through unlimited — which is exactly what an attacker
            // reaching the API directly rather than via the proxy would send.
            let service = app.into_make_service_with_connect_info::<SocketAddr>();
            if let Err(e) = axum::serve(listener, service).await {
                error!("Error while running server: {}", e);
            }
        }));
    }

    for t in tasks {
        t.await?;
    }
    Ok(())
}

async fn bind_address(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(1024)
}

#[cfg(test)]
mod tests {
    #[test]
    fn sanctions_job_uses_the_shared_refresh_period() {
        let source = include_str!("api.rs");
        let wiring: Vec<&str> = source
            .lines()
            .skip_while(|l| !l.contains("WorkJob::RefreshSanctionsLists,"))
            .take(2)
            .collect();
        assert!(!wiring.is_empty());
        assert!(
            wiring
                .iter()
                .any(|l| l.contains("sanctions::REFRESH_PERIOD")),
            "{wiring:?}"
        );
        assert!(!wiring.iter().any(|l| l.contains("from_secs(86400)")));
    }
}
