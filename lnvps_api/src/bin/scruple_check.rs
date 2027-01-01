use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use config::{Config, File};
use futures::StreamExt;
use lnvps_api::settings::Settings;
use lnvps_api_common::{
    format_grains, scruple_addresses_left, scruple_available, scruple_client_config,
    scruple_config, scruple_provider,
};
use lnvps_db::{EncryptionContext, LNVpsDb, LNVpsDbMysql, PaymentMethod};
use payments_rs::onchain::{
    NewAddressRequest, OnChainProvider, ScrupleAddress, ScrupleAddressStore, ScrupleConfig,
    ScrupleOnChainProvider, WatchedScrupleAddress,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[clap(
    about = "Check Scruple (XSL) payments: the electrum server, price, address pool and deposits"
)]
struct Args {
    #[clap(
        short,
        long,
        help = "API config file(s). Checks every Scruple payment method in the database"
    )]
    config: Vec<PathBuf>,

    #[clap(
        long,
        requires = "network",
        conflicts_with = "config",
        help = "Check this server instead, without a config or database"
    )]
    url: Option<String>,

    #[clap(long, help = "mainnet, testnet or devnet, with --url")]
    network: Option<String>,

    #[clap(
        long,
        help = "Show the deposits on this address. Can be given more than once"
    )]
    address: Vec<String>,

    #[clap(
        long,
        help = "Print live deposits for this many seconds. They are not settled"
    )]
    watch: Option<u64>,

    #[clap(long, help = "Print one JSON document per line")]
    json: bool,
}

struct FixedAddresses(Vec<String>);

#[async_trait::async_trait]
impl ScrupleAddressStore for FixedAddresses {
    async fn allocate(&self, _req: &NewAddressRequest) -> Result<String> {
        bail!("the check command hands out no addresses")
    }

    async fn watched(&self) -> Result<Vec<WatchedScrupleAddress>> {
        Ok(self
            .0
            .iter()
            .map(|a| WatchedScrupleAddress {
                address: a.clone(),
                deposits: vec![],
            })
            .collect())
    }
}

impl Args {
    fn print(&self, kind: &str, value: Value) {
        if self.json {
            println!("{}", json!({ "kind": kind, "value": value }));
            return;
        }
        println!("{kind}:");
        match value {
            Value::Object(fields) => {
                for (k, v) in fields {
                    println!("  {k}: {}", v.as_str().unwrap_or(&v.to_string()));
                }
            }
            v => println!("  {v}"),
        }
    }

    async fn check_server(&self, provider: &ScrupleOnChainProvider) -> Result<()> {
        let c = provider.config();
        self.print(
            "settings",
            json!({
                "url": c.url,
                "network": c.network.to_string(),
                "min_confirmations": c.min_confirmations,
                "poll_secs": c.poll_interval.as_secs(),
                "timeout_secs": c.request_timeout.as_secs(),
            }),
        );
        let s = provider.status().await?;
        self.print(
            "server",
            json!({
                "version": s.server_version,
                "network": s.network,
                "height": s.height,
                "node_height": s.node_height,
                "synced": s.synced,
                "max_subscriptions": s.max_subscriptions,
            }),
        );
        for address in &self.address {
            let parsed: ScrupleAddress = address.parse()?;
            let deposits = provider.deposits(&parsed).await?;
            self.print(
                "address",
                json!({ "address": address, "deposits": deposits.len() }),
            );
            for d in deposits {
                self.print(
                    "deposit",
                    json!({
                        "outpoint": format!("{}:{}", d.txid, d.vout),
                        "amount": format_grains(d.amount_msat / 1000),
                        "confirmations": d.confirmations,
                    }),
                );
            }
        }
        if let Some(secs) = self.watch {
            let mut updates = provider.subscribe_payments(None).await?;
            let end = tokio::time::sleep(Duration::from_secs(secs));
            tokio::pin!(end);
            loop {
                tokio::select! {
                    _ = &mut end => break,
                    u = updates.next() => match u {
                        Some(u) => self.print("update", json!(format!("{u:?}"))),
                        None => bail!("the update stream ended"),
                    }
                }
            }
        }
        ensure!(s.synced, "the server is behind its node");
        Ok(())
    }

    async fn check_url(&self, url: &str) -> Result<()> {
        let network = self.network.as_deref().unwrap_or_default().parse()?;
        let provider = ScrupleOnChainProvider::new(
            ScrupleConfig {
                url: url.to_string(),
                network,
                min_confirmations: 1,
                poll_interval: Duration::from_secs(60),
                request_timeout: Duration::from_secs(15),
            },
            Arc::new(FixedAddresses(self.address.clone())),
        )?;
        self.check_server(&provider).await
    }

    async fn check_database(&self) -> Result<()> {
        let mut builder = Config::builder();
        if self.config.is_empty() {
            builder = builder.add_source(File::from(PathBuf::from("config.yaml")));
        }
        for path in &self.config {
            builder = builder.add_source(File::from(path.clone()));
        }
        let settings: Settings = builder.build()?.try_deserialize()?;
        if let Ok(key) = std::env::var(lnvps_api::settings::ENCRYPTION_KEY_ENV) {
            EncryptionContext::init_from_hex(&key)?;
        } else if let Some(e) = &settings.encryption {
            EncryptionContext::init_from_file(&e.key_file, false)?;
        }
        let db: Arc<dyn LNVpsDb> = Arc::new(LNVpsDbMysql::new(&settings.db).await?);
        let rows: Vec<_> = db
            .list_payment_method_configs()
            .await?
            .into_iter()
            .filter(|c| c.payment_method == PaymentMethod::Scruple)
            .collect();
        ensure!(!rows.is_empty(), "No Scruple payment method is configured");
        let mut failed = false;
        for row in rows {
            let config = scruple_config(&row).context("Invalid Scruple configuration")?;
            scruple_client_config(&config)?;
            let (_, used) = db
                .list_scruple_addresses(row.company_id, 1, 0)
                .await?;
            self.print(
                "payment_method",
                json!({
                    "id": row.id,
                    "company_id": row.company_id,
                    "enabled": row.enabled,
                    "offered_to_customers": scruple_available(db.as_ref(), &row).await,
                    "price_msat": config.price_msat,
                    "has_seed": db.get_scruple_wallet(row.company_id).await?.is_some(),
                    "addresses_left": scruple_addresses_left(db.as_ref(), row.company_id).await?,
                    "used_addresses": used,
                }),
            );
            for status in ["detected", "settled", "reverted", "ignored"] {
                let (_, count) = db
                    .list_scruple_deposits(
                        row.company_id,
                        Some(serde_json::from_value(json!(status))?),
                        1,
                        0,
                    )
                    .await?;
                self.print("deposits", json!({ "status": status, "count": count }));
            }
            let provider = scruple_provider(db.clone(), row.company_id, &config)?;
            if let Err(e) = self.check_server(&provider).await {
                self.print("error", json!(format!("{e:#}")));
                failed = true;
            }
        }
        ensure!(
            !failed,
            "at least one Scruple payment method failed its check"
        );
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    payments_rs::lightning::setup_crypto_provider();
    let args = Args::parse();
    match &args.url {
        Some(url) => args.check_url(url).await,
        None => args.check_database().await,
    }
}
