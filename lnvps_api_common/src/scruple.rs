use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use lnvps_db::{
    EncryptedString, LNVpsDb, PaymentMethod, PaymentMethodConfig, SCRUPLE_GAP_LIMIT,
    ScrupleAddress, ScrupleChoice, ScrupleDepositStatus, ScrupleProviderConfig, ScrupleQuote,
};
use payments_rs::currency::{Currency, CurrencyAmount};
use payments_rs::onchain::{
    KnownScrupleDeposit, NewAddressRequest, OnChainProvider, ScrupleAddressStore, ScrupleConfig,
    ScrupleNetwork, ScrupleOnChainProvider, ScrupleSeed, WatchedScrupleAddress,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const GRAINS_PER_XSL: u64 = 100_000_000;
pub const SCRUPLE_DUST_GRAINS: u64 = 5_000;
const MSAT_PER_SAT: u64 = 1_000;
const MILLIGRAINS_PER_GRAIN: u64 = 1_000;

pub fn is_swap_coin(c: Currency) -> bool {
    matches!(
        c,
        Currency::XMR | Currency::LTC | Currency::ETH | Currency::USDTTRC
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrupleData {
    pub address: String,
    pub grains: u64,
    pub price_msat: u64,
}

impl ScrupleData {
    pub fn parse(raw: &str) -> Result<Self> {
        Ok(serde_json::from_str(raw)?)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn amount(&self) -> String {
        format_grains(self.grains)
    }
}

pub fn format_grains(grains: u64) -> String {
    format!("{}.{:08}", grains / GRAINS_PER_XSL, grains % GRAINS_PER_XSL)
}

pub fn grains_from_milligrains(milligrains: u64) -> u64 {
    milligrains / MILLIGRAINS_PER_GRAIN
}

pub fn msat_to_grains(msat: u64, price_msat: u64) -> Result<u64> {
    ensure!(price_msat > 0, "The Scruple price is not set");
    let grains = (msat as u128 * GRAINS_PER_XSL as u128).div_ceil(price_msat as u128);
    Ok(u64::try_from(grains)
        .context("Amount is too large to pay in Scruple")?
        .max(SCRUPLE_DUST_GRAINS))
}

pub fn grains_to_msat(grains: u64, price_msat: u64) -> Result<u64> {
    let msat = grains as u128 * price_msat as u128 / GRAINS_PER_XSL as u128;
    let msat = u64::try_from(msat).context("Scruple deposit value is out of range")?;
    Ok(msat / MSAT_PER_SAT * MSAT_PER_SAT)
}

pub fn deposit_price_msat(
    address: &ScrupleAddress,
    current: Option<u64>,
    now: DateTime<Utc>,
) -> Option<u64> {
    let in_time = address.quote_expires.is_some_and(|e| now <= e);
    if in_time {
        address.price_msat.or(current)
    } else {
        current.or(address.price_msat)
    }
}

pub fn scruple_config(config: &PaymentMethodConfig) -> Option<ScrupleProviderConfig> {
    if config.payment_method != PaymentMethod::Scruple {
        return None;
    }
    config.get_provider_config()?.as_scruple().cloned()
}

pub async fn scruple_addresses_left(db: &dyn LNVpsDb, company_id: u64) -> Result<Option<u32>> {
    let Some(wallet) = db.get_scruple_wallet(company_id).await? else {
        return Ok(None);
    };
    let slots = db.list_scruple_slots(company_id).await?;
    Ok(Some(wallet.choices(&slots, Utc::now()).len() as u32))
}

pub async fn scruple_available(db: &dyn LNVpsDb, config: &PaymentMethodConfig) -> bool {
    config.enabled
        && scruple_config(config).is_some_and(|c| c.price_msat.is_some_and(|p| p > 0))
        && scruple_addresses_left(db, config.company_id)
            .await
            .is_ok_and(|n| n.is_some_and(|n| n > 0))
}

pub async fn ensure_scruple_wallet(db: &dyn LNVpsDb, company_id: u64) -> Result<bool> {
    if db.get_scruple_wallet(company_id).await?.is_some() {
        return Ok(false);
    }
    let words = ScrupleSeed::generate()?.words();
    Ok(db
        .create_scruple_wallet(company_id, &EncryptedString::from(words.as_str()), 0)
        .await?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ScrupleRestore {
    pub paid_index: u32,
    pub next_index: u32,
}

pub async fn restore_scruple_wallet(
    db: Arc<dyn LNVpsDb>,
    company_id: u64,
    config: &ScrupleProviderConfig,
    words: &str,
) -> Result<ScrupleRestore> {
    let seed = ScrupleSeed::from_words(words)?;
    ensure_same_seed(db.as_ref(), company_id, &seed).await?;
    let last = scruple_provider(db.clone(), company_id, config)?
        .last_used(&seed, SCRUPLE_GAP_LIMIT)
        .await?;
    adopt_scruple_seed(db.as_ref(), company_id, &seed, last).await
}

const OTHER: &str = "This company already has a different Scruple seed, it is never replaced";

async fn ensure_same_seed(db: &dyn LNVpsDb, company_id: u64, seed: &ScrupleSeed) -> Result<bool> {
    let existing = db.get_scruple_wallet(company_id).await?;
    ensure!(
        existing
            .as_ref()
            .is_none_or(|w| w.seed.as_str() == seed.words().as_str()),
        OTHER
    );
    Ok(existing.is_some())
}

async fn adopt_scruple_seed(
    db: &dyn LNVpsDb,
    company_id: u64,
    seed: &ScrupleSeed,
    last: Option<u32>,
) -> Result<ScrupleRestore> {
    let words = seed.words();
    let exists = ensure_same_seed(db, company_id, seed).await?;
    let paid_index = last.map_or(0, |i| i.saturating_add(1));
    if exists {
        db.advance_scruple_wallet(company_id, paid_index).await?;
    } else {
        ensure!(
            db.create_scruple_wallet(
                company_id,
                &EncryptedString::from(words.as_str()),
                paid_index
            )
            .await?,
            OTHER
        );
    }
    let wallet = db
        .get_scruple_wallet(company_id)
        .await?
        .context("The Scruple seed was not stored")?;
    Ok(ScrupleRestore {
        paid_index: wallet.paid_index,
        next_index: wallet.next_index,
    })
}

pub fn scruple_client_config(config: &ScrupleProviderConfig) -> Result<ScrupleConfig> {
    Ok(ScrupleConfig {
        url: config.url.trim().to_string(),
        network: config.network.parse()?,
        min_confirmations: config.min_confirmations,
        poll_interval: Duration::from_secs(config.poll_secs as u64),
        request_timeout: Duration::from_secs(config.timeout_secs as u64),
    })
}

pub fn validate_scruple_config(config: &PaymentMethodConfig, db: Arc<dyn LNVpsDb>) -> Result<()> {
    if config.payment_method != PaymentMethod::Scruple {
        return Ok(());
    }
    let cfg = scruple_config(config).context("Invalid Scruple configuration")?;
    scruple_provider(db, config.company_id, &cfg)?;
    ensure!(cfg.quote_secs > 0, "quote_secs must not be 0");
    ensure!(cfg.price_msat != Some(0), "price_msat must not be 0");
    ensure!(
        !config.enabled || cfg.price_msat.is_some(),
        "Set price_msat (the price of 1 XSL in msat) before enabling Scruple payments"
    );
    Ok(())
}

pub fn scruple_provider(
    db: Arc<dyn LNVpsDb>,
    company_id: u64,
    config: &ScrupleProviderConfig,
) -> Result<ScrupleOnChainProvider> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = scruple_client_config(config)?;
    let network = client.network;
    ScrupleOnChainProvider::new(
        client,
        Arc::new(ScrupleDbStore {
            db,
            company_id,
            network,
        }),
    )
}

pub struct ScrupleDbStore {
    db: Arc<dyn LNVpsDb>,
    company_id: u64,
    network: ScrupleNetwork,
}

#[async_trait]
impl ScrupleAddressStore for ScrupleDbStore {
    async fn allocate(&self, req: &NewAddressRequest) -> Result<String> {
        let reference = hex::decode(
            req.label
                .as_deref()
                .context("A Scruple address needs a payment reference")?,
        )?;
        let wallet = self
            .db
            .get_scruple_wallet(self.company_id)
            .await?
            .context("Scruple has no seed yet, enable the payment method first")?;
        let words = wallet.seed.clone();
        let slots = self.db.list_scruple_slots(self.company_id).await?;
        for choice in wallet.choices(&slots, Utc::now()) {
            match choice {
                ScrupleChoice::New(index) => {
                    let words = words.clone();
                    let network = self.network;
                    let address = tokio::task::spawn_blocking(move || {
                        ScrupleSeed::from_words(words.as_str())?.receive_address(network, index)
                    })
                    .await??
                    .to_string();
                    if self
                        .db
                        .insert_scruple_address(self.company_id, index, &address, &reference)
                        .await?
                    {
                        return Ok(address);
                    }
                }
                ScrupleChoice::Reuse(slot) => {
                    if self.db.reuse_scruple_address(slot, &reference).await? {
                        return Ok(slot.address.clone());
                    }
                }
            }
        }
        Err(anyhow!(
            "No unused Scruple address is left until one of them is paid or its quote expires"
        ))
    }

    async fn watched(&self) -> Result<Vec<WatchedScrupleAddress>> {
        let (addresses, _) = self
            .db
            .list_scruple_addresses(self.company_id, i64::MAX as u64, 0)
            .await?;
        let (deposits, _) = self
            .db
            .list_scruple_deposits(self.company_id, None, i64::MAX as u64, 0)
            .await?;
        let mut by_address: HashMap<u64, Vec<KnownScrupleDeposit>> = HashMap::new();
        for d in deposits {
            if d.status == ScrupleDepositStatus::Reverted {
                continue;
            }
            by_address
                .entry(d.scruple_address_id)
                .or_default()
                .push(KnownScrupleDeposit {
                    txid: d.txid,
                    vout: d.vout,
                    settled: d.status != ScrupleDepositStatus::Detected,
                });
        }
        Ok(addresses
            .into_iter()
            .map(|a| WatchedScrupleAddress {
                deposits: by_address.remove(&a.id).unwrap_or_default(),
                address: a.address,
            })
            .collect())
    }
}

#[derive(Clone, Debug)]
pub struct ScrupleOrder {
    pub data: ScrupleData,
    pub expires: DateTime<Utc>,
    pub addresses_left: u32,
    pub low_addresses: u32,
}

impl ScrupleOrder {
    pub fn pool_needs_attention(&self) -> bool {
        self.addresses_left == 0 || self.addresses_left + 1 == self.low_addresses
    }
}

type CachedProviders = HashMap<u64, (ScrupleConfig, ScrupleOnChainProvider)>;

#[derive(Clone)]
pub struct ScrupleProviders {
    db: Arc<dyn LNVpsDb>,
    cache: Arc<Mutex<CachedProviders>>,
}

impl ScrupleProviders {
    pub fn new(db: Arc<dyn LNVpsDb>) -> Self {
        Self {
            db,
            cache: Default::default(),
        }
    }

    pub fn provider(
        &self,
        company_id: u64,
        config: &ScrupleProviderConfig,
    ) -> Result<ScrupleOnChainProvider> {
        let wanted = scruple_client_config(config)?;
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Scruple provider cache is poisoned"))?;
        if let Some((have, provider)) = cache.get(&company_id)
            && *have == wanted
        {
            return Ok(provider.clone());
        }
        let provider = scruple_provider(self.db.clone(), company_id, config)?;
        cache.insert(company_id, (wanted, provider.clone()));
        Ok(provider)
    }

    pub async fn new_order(
        &self,
        company_id: u64,
        user_id: u64,
        reference: &[u8],
        amount_msat: u64,
    ) -> Result<ScrupleOrder> {
        let row = self
            .db
            .get_payment_method_config_for_company(company_id, PaymentMethod::Scruple)
            .await
            .context("Scruple payments are not configured")?;
        ensure!(row.enabled, "Scruple payments are not enabled");
        let config = scruple_config(&row).context("Scruple payments are not configured")?;
        let price_msat = config
            .price_msat
            .context("Scruple payments have no price set")?;
        let grains = msat_to_grains(amount_msat, price_msat)?;
        let address = self
            .provider(company_id, &config)?
            .new_address(NewAddressRequest {
                amount: CurrencyAmount::from_u64(Currency::XSL, grains * MILLIGRAINS_PER_GRAIN),
                memo: None,
                label: Some(hex::encode(reference)),
            })
            .await?
            .address;
        let expires = Utc::now() + TimeDelta::seconds(config.quote_secs as i64);
        self.db
            .set_scruple_quote(
                &address,
                &ScrupleQuote {
                    user_id,
                    price_msat,
                    grains,
                    expires,
                },
            )
            .await?;
        Ok(ScrupleOrder {
            data: ScrupleData {
                address,
                grains,
                price_msat,
            },
            expires,
            addresses_left: scruple_addresses_left(self.db.as_ref(), company_id)
                .await?
                .unwrap_or(0),
            low_addresses: config.low_addresses,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MockDb;
    use lnvps_db::{LNVpsDbBase, ProviderConfig, SCRUPLE_GAP_LIMIT, ScrupleDeposit};

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    const ADDRESS: &str = "txsl1pwzaqg8q7czlenjd22m38w5a8qd90wnuhzkl7udtfvrp9vj8820cq5mvr7f";
    const SECOND_ADDRESS: &str = "txsl1ppv8u2k820qezcj77ld3xyqh0rgrtclspgndfv3k4h5ax6z8cqz4swddfkc";
    const PRICE: u64 = 2_000_000;

    fn provider_config() -> ScrupleProviderConfig {
        serde_json::from_value(serde_json::json!({
            "url": "http://127.0.0.1:1",
            "network": "testnet",
            "min_confirmations": 2,
            "price_msat": PRICE,
        }))
        .unwrap()
    }

    fn row(enabled: bool, config: ScrupleProviderConfig) -> PaymentMethodConfig {
        PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::Scruple,
            "XSL".into(),
            enabled,
            ProviderConfig::Scruple(config),
        )
    }

    async fn db_with(row: &PaymentMethodConfig, wallet: bool) -> Arc<MockDb> {
        let db = Arc::new(MockDb::default());
        db.insert_payment_method_config(row).await.unwrap();
        if wallet {
            db.create_scruple_wallet(1, &PHRASE.into(), 0)
                .await
                .unwrap();
        }
        db
    }

    #[test]
    fn paying_the_quoted_grains_always_covers_the_amount() {
        for price in [1, 7, 999, 1_234_567, PRICE, 99_999_999_999, 250_000_000_000] {
            for sats in [1, 2, 333, 21_000, 5_000_001] {
                let msat = sats * 1000;
                let grains = msat_to_grains(msat, price).unwrap();
                let worth = grains_to_msat(grains, price).unwrap();
                assert!(worth >= msat, "{price} {sats}: {worth}");
                if grains > SCRUPLE_DUST_GRAINS {
                    assert!(grains_to_msat(grains - 1, price).unwrap() <= msat);
                }
            }
        }
        assert!(msat_to_grains(1000, 0).is_err());
        assert!(msat_to_grains(u64::MAX, 1).is_err());
        assert!(grains_to_msat(u64::MAX, u64::MAX).is_err());
        assert_eq!(grains_to_msat(1, PRICE).unwrap(), 0);
    }

    #[test]
    fn amounts_are_shown_with_eight_decimals() {
        assert_eq!(format_grains(1), "0.00000001");
        assert_eq!(format_grains(250_000_000), "2.50000000");
        assert_eq!(grains_from_milligrains(50_000_000_000), 50_000_000);
        let d = ScrupleData {
            address: ADDRESS.into(),
            grains: 150_000_000,
            price_msat: PRICE,
        };
        assert_eq!(ScrupleData::parse(&d.to_json().unwrap()).unwrap(), d);
        assert_eq!(d.amount(), "1.50000000");
        assert!(ScrupleData::parse("nope").is_err());
    }

    #[test]
    fn the_quoted_price_holds_until_the_quote_expires() {
        let now = Utc::now();
        let mut a = ScrupleAddress {
            price_msat: Some(10),
            quote_expires: Some(now + TimeDelta::seconds(1)),
            ..Default::default()
        };
        assert_eq!(deposit_price_msat(&a, Some(20), now), Some(10));
        a.quote_expires = Some(now - TimeDelta::seconds(1));
        assert_eq!(deposit_price_msat(&a, Some(20), now), Some(20));
        assert_eq!(deposit_price_msat(&a, None, now), Some(10));
        a.price_msat = None;
        assert_eq!(deposit_price_msat(&a, None, now), None);
    }

    #[test]
    fn xsl_is_not_a_swap_coin() {
        assert!(is_swap_coin(Currency::XMR));
        assert!(!is_swap_coin(Currency::XSL));
        assert!(!is_swap_coin(Currency::BTC));
    }

    #[test]
    fn unusable_configurations_are_refused() {
        let db: Arc<dyn LNVpsDb> = Arc::new(MockDb::default());
        let check = |enabled, edit: &dyn Fn(&mut ScrupleProviderConfig)| {
            let mut c = provider_config();
            edit(&mut c);
            validate_scruple_config(&row(enabled, c), db.clone())
        };
        assert!(check(true, &|_| {}).is_ok());
        assert!(check(false, &|c| c.price_msat = None).is_ok());
        assert!(check(true, &|c| c.price_msat = None).is_err());
        assert!(check(false, &|c| c.price_msat = Some(0)).is_err());
        assert!(check(false, &|c| c.network = "regtest".into()).is_err());
        assert!(check(false, &|c| c.url = "electrum:50001".into()).is_err());
        assert!(check(false, &|c| c.min_confirmations = 0).is_err());
        assert!(check(false, &|c| c.poll_secs = 0).is_err());
        assert!(check(false, &|c| c.timeout_secs = 0).is_err());
        assert!(check(false, &|c| c.quote_secs = 0).is_err());
    }

    #[tokio::test]
    async fn the_method_is_offered_only_when_enabled_priced_and_seeded() {
        let on = row(true, provider_config());
        let unpriced = row(
            true,
            ScrupleProviderConfig {
                price_msat: None,
                ..provider_config()
            },
        );
        let seeded = db_with(&on, true).await;
        let unseeded = db_with(&on, false).await;
        assert!(scruple_available(seeded.as_ref(), &on).await);
        assert!(!scruple_available(seeded.as_ref(), &unpriced).await);
        assert!(!scruple_available(seeded.as_ref(), &row(false, provider_config())).await);
        assert!(!scruple_available(unseeded.as_ref(), &on).await);
    }

    #[tokio::test]
    async fn every_order_gets_its_own_address() {
        let db = db_with(&row(true, provider_config()), true).await;
        let providers = ScrupleProviders::new(db.clone());
        let order = providers
            .new_order(1, 9, &[1; 32], 4_000_000)
            .await
            .unwrap();
        assert_eq!(order.data.address, ADDRESS);
        assert_eq!(order.data.grains, 2 * GRAINS_PER_XSL);
        assert_eq!(order.addresses_left, SCRUPLE_GAP_LIMIT - 1);
        assert!(!order.pool_needs_attention());
        let stored = db.get_scruple_address(ADDRESS).await.unwrap().unwrap();
        assert_eq!(stored.user_id, Some(9));
        assert_eq!(stored.reference, vec![1; 32]);
        assert_eq!(stored.quoted_grains, Some(2 * GRAINS_PER_XSL));
        let second = providers
            .new_order(1, 9, &[2; 32], 4_000_000)
            .await
            .unwrap();
        assert_eq!(second.data.address, SECOND_ADDRESS);
    }

    fn derived(n: u32) -> String {
        ScrupleSeed::from_words(PHRASE)
            .unwrap()
            .receive_address(ScrupleNetwork::Testnet, n)
            .unwrap()
            .to_string()
    }

    async fn order(providers: &ScrupleProviders, n: u8) -> Result<String> {
        Ok(providers
            .new_order(1, 9, &[n; 32], 1000)
            .await?
            .data
            .address)
    }

    async fn deposit(db: &MockDb, scruple_address_id: u64) {
        db.insert_scruple_deposit(&ScrupleDeposit {
            scruple_address_id,
            txid: format!("tx{scruple_address_id}"),
            ..Default::default()
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn orders_stay_within_the_wallet_gap_and_resume_when_paid_or_expired() {
        let db = db_with(&row(true, provider_config()), true).await;
        let providers = ScrupleProviders::new(db.clone());
        for n in 0..SCRUPLE_GAP_LIMIT {
            assert_eq!(order(&providers, n as u8).await.unwrap(), derived(n));
        }
        let e = order(&providers, 100).await.unwrap_err();
        assert!(e.to_string().contains("No unused"), "{e}");

        deposit(&db, 3).await;
        assert_eq!(order(&providers, 101).await.unwrap(), derived(20));

        for (id, minutes) in [(3, 30), (6, 2), (8, 5)] {
            db.scruple_addresses.lock().await[id - 1].quote_expires =
                Some(Utc::now() - TimeDelta::minutes(minutes));
        }
        for n in 21..23 {
            assert_eq!(order(&providers, 102 + n as u8).await.unwrap(), derived(n));
        }
        assert_eq!(order(&providers, 150).await.unwrap(), derived(7));
        assert_eq!(order(&providers, 151).await.unwrap(), derived(5));
        assert!(order(&providers, 152).await.is_err());
        let reused = db.get_scruple_address(&derived(7)).await.unwrap().unwrap();
        assert_eq!(reused.reference, vec![150; 32]);
        assert_eq!(db.scruple_addresses.lock().await.len(), 23);
    }

    #[tokio::test]
    async fn addresses_issued_far_ahead_do_not_move_new_orders_out_of_reach() {
        let db = db_with(&row(true, provider_config()), true).await;
        db.insert_scruple_address(1, 500, &derived(500), &[1; 32])
            .await
            .unwrap();
        deposit(&db, 1).await;
        let providers = ScrupleProviders::new(db.clone());
        assert_eq!(order(&providers, 2).await.unwrap(), derived(0));
        let watched = ScrupleDbStore {
            db,
            company_id: 1,
            network: ScrupleNetwork::Testnet,
        }
        .watched()
        .await
        .unwrap();
        assert!(watched.iter().any(|w| w.address == derived(500)));
    }

    #[tokio::test]
    async fn a_restored_used_seed_issues_after_the_last_used_number() {
        let db = db_with(&row(true, provider_config()), false).await;
        let seed = ScrupleSeed::from_words(PHRASE).unwrap();
        let restored = adopt_scruple_seed(db.as_ref(), 1, &seed, Some(4))
            .await
            .unwrap();
        assert_eq!((restored.paid_index, restored.next_index), (5, 5));
        let providers = ScrupleProviders::new(db);
        assert_eq!(order(&providers, 1).await.unwrap(), derived(5));
    }

    #[tokio::test]
    async fn a_seed_is_made_once_and_never_replaced() {
        let db = db_with(&row(true, provider_config()), false).await;
        assert!(ensure_scruple_wallet(db.as_ref(), 1).await.unwrap());
        let first = db.get_scruple_wallet(1).await.unwrap().unwrap();
        assert_eq!(first.seed.as_str().split(' ').count(), 24);
        assert!(!format!("{first:?}").contains(first.seed.as_str()));
        assert!(!ensure_scruple_wallet(db.as_ref(), 1).await.unwrap());
        assert!(
            !db.create_scruple_wallet(1, &PHRASE.into(), 0)
                .await
                .unwrap()
        );
        let other = ScrupleSeed::generate().unwrap().words();
        let e = restore_scruple_wallet(db.clone(), 1, &provider_config(), &other)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("never replaced"), "{e}");
        let kept = db.get_scruple_wallet(1).await.unwrap().unwrap();
        assert_eq!(kept.seed.as_str(), first.seed.as_str());
    }

    #[tokio::test]
    async fn an_address_issued_after_restoring_an_unused_seed_is_found_by_a_wallet_restore() {
        let db = db_with(&row(true, provider_config()), false).await;
        let seed = ScrupleSeed::from_words(PHRASE).unwrap();
        adopt_scruple_seed(db.as_ref(), 1, &seed, None)
            .await
            .unwrap();
        let order = ScrupleProviders::new(db.clone())
            .new_order(1, 9, &[1; 32], 1000)
            .await
            .unwrap();
        let scanned: Vec<String> = (0..20)
            .map(|n| {
                seed.receive_address(ScrupleNetwork::Testnet, n)
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert!(scanned.contains(&order.data.address));
    }

    #[tokio::test]
    async fn a_disabled_or_unpriced_method_uses_no_address() {
        for r in [
            row(false, provider_config()),
            row(
                true,
                ScrupleProviderConfig {
                    price_msat: None,
                    ..provider_config()
                },
            ),
        ] {
            let db = db_with(&r, true).await;
            let providers = ScrupleProviders::new(db.clone());
            assert!(providers.new_order(1, 9, &[1; 32], 1000).await.is_err());
            assert_eq!(
                db.get_scruple_wallet(1).await.unwrap().unwrap().next_index,
                0
            );
        }
    }

    #[tokio::test]
    async fn a_changed_configuration_replaces_the_provider() {
        let providers = ScrupleProviders::new(Arc::new(MockDb::default()));
        let a = provider_config();
        let b = ScrupleProviderConfig {
            url: "http://127.0.0.1:2".into(),
            ..a.clone()
        };
        let url =
            |c: &ScrupleProviderConfig| providers.provider(1, c).unwrap().config().url.clone();
        assert_eq!(url(&a), a.url);
        assert_eq!(url(&b), b.url);
    }

    #[tokio::test]
    async fn the_watch_list_leaves_out_reverted_deposits() {
        let db = db_with(&row(true, provider_config()), true).await;
        db.insert_scruple_address(1, 0, ADDRESS, &[1; 32])
            .await
            .unwrap();
        for (txid, status) in [
            ("a", ScrupleDepositStatus::Detected),
            ("b", ScrupleDepositStatus::Settled),
            ("c", ScrupleDepositStatus::Reverted),
            ("d", ScrupleDepositStatus::Ignored),
        ] {
            db.insert_scruple_deposit(&ScrupleDeposit {
                scruple_address_id: 1,
                txid: txid.into(),
                status,
                ..Default::default()
            })
            .await
            .unwrap();
        }
        let store = ScrupleDbStore {
            db,
            company_id: 1,
            network: ScrupleNetwork::Testnet,
        };
        let watched = store.watched().await.unwrap();
        assert_eq!(watched.len(), 1);
        let mut known: Vec<_> = watched[0]
            .deposits
            .iter()
            .map(|d| (d.txid.as_str(), d.settled))
            .collect();
        known.sort();
        assert_eq!(known, vec![("a", false), ("b", true), ("d", true)]);
    }
}
