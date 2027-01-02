//! Payment Method Factory
//!
//! Creates payment handlers from database-stored configurations.
//! This module bridges the gap between `PaymentMethodConfig` records in the database
//! and the concrete payment handler implementations (LightningNode, FiatPaymentService).

use anyhow::{Context, Result, bail};
use lnvps_db::{LNVpsDb, PaymentMethod, PaymentMethodConfig, ProviderConfig};
use payments_rs::fiat::FiatPaymentService;
use payments_rs::lightning::LightningNode;
use std::sync::Arc;

/// Factory for creating payment handlers from database configurations
pub struct PaymentMethodFactory {
    db: Arc<dyn LNVpsDb>,
}

impl PaymentMethodFactory {
    /// Create a new factory instance
    pub fn new(db: Arc<dyn LNVpsDb>) -> Self {
        Self { db }
    }

    /// Load all payment method configs from the database
    pub async fn load_configs(&self) -> Result<Vec<PaymentMethodConfig>> {
        self.db
            .list_payment_method_configs()
            .await
            .context("Failed to load payment method configs")
    }

    /// Load enabled payment method configs for a specific company
    pub async fn load_enabled_configs_for_company(
        &self,
        company_id: u64,
    ) -> Result<Vec<PaymentMethodConfig>> {
        self.db
            .list_enabled_payment_method_configs_for_company(company_id)
            .await
            .context("Failed to load enabled payment method configs for company")
    }

    /// Load all payment method configs for a specific company
    pub async fn load_configs_for_company(
        &self,
        company_id: u64,
    ) -> Result<Vec<PaymentMethodConfig>> {
        self.db
            .list_payment_method_configs_for_company(company_id)
            .await
            .context("Failed to load payment method configs for company")
    }

    /// Create a Lightning node handler from a PaymentMethodConfig
    ///
    /// Returns an error if the config is not for a Lightning payment method,
    /// is disabled, or the provider type is not supported.
    pub async fn create_lightning_node(
        &self,
        config: &PaymentMethodConfig,
    ) -> Result<Arc<dyn LightningNode>> {
        if config.payment_method != PaymentMethod::Lightning {
            bail!(
                "Cannot create Lightning node from {:?} config",
                config.payment_method
            );
        }

        if !config.enabled {
            bail!("Payment method config '{}' is disabled", config.name);
        }

        let provider_config = config
            .get_provider_config()
            .context("Failed to parse provider config")?;

        match provider_config {
            #[cfg(feature = "lnd")]
            ProviderConfig::Lnd(lnd_config) => {
                let node = payments_rs::lightning::LndNode::new(
                    &lnd_config.url,
                    &lnd_config.cert_path,
                    &lnd_config.macaroon_path,
                )
                .await
                .context("Failed to create LND node")?;
                Ok(Arc::new(node))
            }
            #[allow(unreachable_patterns)]
            other => {
                bail!(
                    "Unsupported Lightning provider type: {}",
                    other.provider_type()
                )
            }
        }
    }

    /// Create a Fiat payment service handler from a PaymentMethodConfig
    ///
    /// Returns an error if the config is for Lightning, is disabled,
    /// or the provider type is not supported.
    pub async fn create_fiat_service(
        &self,
        config: &PaymentMethodConfig,
    ) -> Result<Arc<dyn FiatPaymentService>> {
        if !config.enabled {
            bail!("Payment method config '{}' is disabled", config.name);
        }

        let provider_config = config
            .get_provider_config()
            .context("Failed to parse provider config")?;

        match provider_config {
            #[cfg(feature = "revolut")]
            ProviderConfig::Revolut(revolut_config) => {
                let api = payments_rs::fiat::RevolutApi::new(payments_rs::fiat::RevolutConfig {
                    url: Some(revolut_config.url.clone()),
                    token: revolut_config.token.clone(),
                    api_version: revolut_config.api_version.clone(),
                    public_key: revolut_config.public_key.clone(),
                })
                .and_then(|api| {
                    api.with_order_expiry(std::time::Duration::from_secs(
                        crate::subscription::CARD_EXPIRE_SECS.into(),
                    ))
                })
                .context("Failed to create Revolut API")?;
                Ok(Arc::new(api))
            }
            #[cfg(feature = "stripe")]
            ProviderConfig::Stripe(_stripe_config) => {
                // TODO: Implement Stripe factory when Stripe is fully supported
                bail!("Stripe payment integration not yet implemented")
            }
            ProviderConfig::Paypal(_) => {
                // TODO: Implement PayPal factory when PayPal is supported
                bail!("PayPal payment integration not yet implemented")
            }
            ProviderConfig::Lnd(_) => {
                bail!("Cannot create fiat service from Lightning config")
            }
            #[allow(unreachable_patterns)]
            other => {
                bail!("Unsupported fiat provider type: {}", other.provider_type())
            }
        }
    }

    /// Create an on-chain payment provider from a PaymentMethodConfig
    ///
    /// Returns an error if the config is not for the OnChain payment method,
    /// is disabled, or the provider type is not supported.
    #[cfg(feature = "onchain")]
    pub async fn create_onchain_provider(
        &self,
        config: &PaymentMethodConfig,
    ) -> Result<Arc<dyn payments_rs::onchain::OnChainProvider>> {
        use lnvps_db::OnChainAddressType;
        use payments_rs::onchain::{LndAddressType, LndOnChainConfig, LndOnChainProvider};

        if config.payment_method != PaymentMethod::OnChain {
            bail!(
                "Cannot create on-chain provider from {:?} config",
                config.payment_method
            );
        }
        if !config.enabled {
            bail!("Payment method config '{}' is disabled", config.name);
        }
        let provider_config = config
            .get_provider_config()
            .context("Failed to parse provider config")?;
        match provider_config {
            ProviderConfig::OnChain(cfg) => {
                let address_type = match cfg.address_type {
                    OnChainAddressType::WitnessPubkeyHash => LndAddressType::WitnessPubkeyHash,
                    OnChainAddressType::NestedPubkeyHash => LndAddressType::NestedPubkeyHash,
                    OnChainAddressType::TaprootPubkey => LndAddressType::TaprootPubkey,
                };
                let provider = LndOnChainProvider::new(
                    &cfg.url,
                    &cfg.cert_path,
                    &cfg.macaroon_path,
                    LndOnChainConfig {
                        address_type,
                        account: cfg.account.clone(),
                        min_confirmations: cfg.min_confirmations,
                    },
                )
                .await
                .context("Failed to create LND on-chain provider")?;
                Ok(Arc::new(provider))
            }
            other => bail!(
                "Unsupported on-chain provider type: {}",
                other.provider_type()
            ),
        }
    }

    /// Get the on-chain payment provider for a company
    #[cfg(feature = "onchain")]
    pub async fn get_onchain_provider_for_company(
        &self,
        company_id: u64,
    ) -> Result<Option<Arc<dyn payments_rs::onchain::OnChainProvider>>> {
        match self
            .db
            .get_payment_method_config_for_company(company_id, PaymentMethod::OnChain)
            .await
        {
            Ok(config) => {
                if config.enabled {
                    match self.create_onchain_provider(&config).await {
                        Ok(provider) => Ok(Some(provider)),
                        Err(e) => {
                            log::warn!(
                                "Failed to create on-chain provider from config '{}': {}",
                                config.name,
                                e
                            );
                            Ok(None)
                        }
                    }
                } else {
                    Ok(None)
                }
            }
            Err(_) => Ok(None), // No config found for company
        }
    }

    /// Get the Lightning node configuration for a company
    pub async fn get_lightning_node_for_company(
        &self,
        company_id: u64,
    ) -> Result<Option<Arc<dyn LightningNode>>> {
        match self
            .db
            .get_payment_method_config_for_company(company_id, PaymentMethod::Lightning)
            .await
        {
            Ok(config) => {
                if config.enabled {
                    match self.create_lightning_node(&config).await {
                        Ok(node) => Ok(Some(node)),
                        Err(e) => {
                            log::warn!(
                                "Failed to create Lightning node from config '{}': {}",
                                config.name,
                                e
                            );
                            Ok(None)
                        }
                    }
                } else {
                    Ok(None)
                }
            }
            Err(_) => Ok(None), // No config found for company
        }
    }

    /// Get a fiat payment service for a company and specific method
    pub async fn get_fiat_service_for_company(
        &self,
        company_id: u64,
        method: PaymentMethod,
    ) -> Result<Option<Arc<dyn FiatPaymentService>>> {
        if method == PaymentMethod::Lightning {
            bail!("Lightning is not a fiat payment method");
        }
        match self
            .db
            .get_payment_method_config_for_company(company_id, method)
            .await
        {
            Ok(config) => {
                if config.enabled {
                    match self.create_fiat_service(&config).await {
                        Ok(service) => Ok(Some(service)),
                        Err(e) => {
                            log::warn!(
                                "Failed to create fiat service from config '{}': {}",
                                config.name,
                                e
                            );
                            Ok(None)
                        }
                    }
                } else {
                    Ok(None)
                }
            }
            Err(_) => Ok(None), // No config found for company
        }
    }

    /// Get the Revolut payment service for a company
    pub async fn get_revolut_for_company(
        &self,
        company_id: u64,
    ) -> Result<Option<Arc<dyn FiatPaymentService>>> {
        self.get_fiat_service_for_company(company_id, PaymentMethod::Revolut)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lnvps_api_common::MockDb;
    use lnvps_db::{LndConfig, RevolutProviderConfig};
    use std::path::PathBuf;

    #[allow(dead_code)]
    fn make_lightning_config(
        provider: &str,
        enabled: bool,
        company_id: u64,
    ) -> PaymentMethodConfig {
        let provider_config = match provider {
            "lnd" => ProviderConfig::Lnd(LndConfig {
                url: "https://localhost:8080".to_string(),
                cert_path: PathBuf::from("/path/to/cert"),
                macaroon_path: PathBuf::from("/path/to/macaroon"),
            }),
            _ => panic!("Unknown provider: {}", provider),
        };

        PaymentMethodConfig::new_with_config(
            company_id,
            PaymentMethod::Lightning,
            format!("Test {}", provider),
            enabled,
            provider_config,
        )
    }

    fn make_revolut_config(enabled: bool, company_id: u64) -> PaymentMethodConfig {
        let mut config = PaymentMethodConfig::new_with_config(
            company_id,
            PaymentMethod::Revolut,
            "Test Revolut".to_string(),
            enabled,
            ProviderConfig::Revolut(RevolutProviderConfig {
                url: "https://api.revolut.com".to_string(),
                token: "test-token".to_string(),
                api_version: "2024-09-01".to_string(),
                public_key: "pk_test_123".to_string(),
                webhook_secret: None,
            }),
        );
        config.processing_fee_rate = Some(1.0);
        config.processing_fee_base = Some(20);
        config.processing_fee_currency = Some("EUR".to_string());
        config
    }

    #[cfg(feature = "revolut")]
    #[tokio::test]
    async fn revolut_orders_expire_with_the_payment() -> Result<()> {
        use payments_rs::currency::{Currency, CurrencyAmount};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/orders"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "o1", "token": "t", "state": "pending",
                "created_at": "2027-01-02T00:00:00Z", "updated_at": "2027-01-02T00:00:00Z",
                "amount": 500, "currency": "EUR", "outstanding_amount": 500
            })))
            .mount(&server)
            .await;
        let config = PaymentMethodConfig::new_with_config(
            1,
            PaymentMethod::Revolut,
            "Revolut".to_string(),
            true,
            ProviderConfig::Revolut(RevolutProviderConfig {
                url: server.uri(),
                token: "test-token".to_string(),
                api_version: "2024-09-01".to_string(),
                public_key: "pk_test_123".to_string(),
                webhook_secret: None,
            }),
        );
        PaymentMethodFactory::new(Arc::new(MockDb::default()))
            .create_fiat_service(&config)
            .await?
            .create_order("d", CurrencyAmount::from_u64(Currency::EUR, 500), None)
            .await?;

        let sent: serde_json::Value = server.received_requests().await.unwrap()[0].body_json()?;
        assert_eq!(
            sent["expire_pending_after"],
            format!("PT{}S", crate::subscription::CARD_EXPIRE_SECS)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_disabled_config_not_returned() -> Result<()> {
        let db = Arc::new(MockDb::default());

        // Add a disabled revolut config for company 1
        {
            let mut configs = db.payment_method_configs.lock().await;
            configs.insert(1, make_revolut_config(false, 1));
        }

        let factory = PaymentMethodFactory::new(db);
        let result = factory.get_revolut_for_company(1).await?;

        // Disabled configs should not be returned
        assert!(result.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_create_lightning_node_wrong_method_fails() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let factory = PaymentMethodFactory::new(db);

        // Try to create lightning node from revolut config - should fail
        let config = make_revolut_config(true, 1);
        let result = factory.create_lightning_node(&config).await;

        match result {
            Err(e) => assert!(
                e.to_string().contains("Cannot create Lightning node"),
                "Expected error message about Lightning node, got: {}",
                e
            ),
            Ok(_) => panic!("Expected error for wrong payment method"),
        }

        Ok(())
    }

    #[tokio::test]
    async fn test_create_fiat_service_from_lightning_fails() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let factory = PaymentMethodFactory::new(db);

        // Try to create fiat service from lightning config - should fail
        let config = make_lightning_config("lnd", true, 1);
        let result = factory.create_fiat_service(&config).await;

        match result {
            Err(e) => assert!(
                e.to_string().contains("Cannot create fiat service"),
                "Expected error message about fiat service, got: {}",
                e
            ),
            Ok(_) => panic!("Expected error for wrong payment method"),
        }

        Ok(())
    }

    #[cfg(feature = "onchain")]
    fn make_onchain_config(enabled: bool, company_id: u64) -> PaymentMethodConfig {
        use lnvps_db::{OnChainAddressType, OnChainProviderConfig};
        PaymentMethodConfig::new_with_config(
            company_id,
            PaymentMethod::OnChain,
            "Test OnChain".to_string(),
            enabled,
            ProviderConfig::OnChain(OnChainProviderConfig {
                url: "https://localhost:10009".to_string(),
                cert_path: PathBuf::from("/path/to/cert"),
                macaroon_path: PathBuf::from("/path/to/macaroon"),
                address_type: OnChainAddressType::WitnessPubkeyHash,
                account: None,
                min_confirmations: 3,
                unpaid_purge_grace_hours: 24,
            }),
        )
    }

    #[cfg(feature = "onchain")]
    #[tokio::test]
    async fn test_create_onchain_provider_wrong_method_fails() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let factory = PaymentMethodFactory::new(db);

        // Wrong method
        let config = make_revolut_config(true, 1);
        let result = factory.create_onchain_provider(&config).await;
        assert!(
            result
                .as_ref()
                .err()
                .map(|e| e.to_string().contains("Cannot create on-chain provider"))
                .unwrap_or(false),
            "expected wrong-method error, got {:?}",
            result.err()
        );

        // Disabled config
        let config = make_onchain_config(false, 1);
        let result = factory.create_onchain_provider(&config).await;
        assert!(
            result
                .as_ref()
                .err()
                .map(|e| e.to_string().contains("disabled"))
                .unwrap_or(false),
            "expected disabled error, got {:?}",
            result.err()
        );

        // Wrong provider type inside an OnChain method config
        let mut config = make_onchain_config(true, 1);
        config.set_provider_config(ProviderConfig::Lnd(LndConfig {
            url: "https://localhost:8080".to_string(),
            cert_path: PathBuf::from("/path/to/cert"),
            macaroon_path: PathBuf::from("/path/to/macaroon"),
        }));
        let result = factory.create_onchain_provider(&config).await;
        assert!(
            result
                .as_ref()
                .err()
                .map(|e| e.to_string().contains("Unsupported on-chain provider"))
                .unwrap_or(false),
            "expected unsupported-provider error, got {:?}",
            result.err()
        );

        Ok(())
    }

    #[cfg(feature = "onchain")]
    #[tokio::test]
    async fn test_get_onchain_provider_for_company() -> Result<()> {
        // LndOnChainProvider::new requires a process-level rustls provider
        payments_rs::lightning::setup_crypto_provider();
        let db = Arc::new(MockDb::default());

        // No config -> None
        let factory = PaymentMethodFactory::new(db.clone());
        assert!(factory.get_onchain_provider_for_company(1).await?.is_none());

        // Disabled config -> None
        {
            let mut configs = db.payment_method_configs.lock().await;
            configs.insert(1, make_onchain_config(false, 1));
        }
        assert!(factory.get_onchain_provider_for_company(1).await?.is_none());

        // Enabled config with unreachable node -> None (create fails, logged)
        {
            let mut configs = db.payment_method_configs.lock().await;
            configs.insert(1, make_onchain_config(true, 1));
        }
        assert!(factory.get_onchain_provider_for_company(1).await?.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn test_get_fiat_service_for_lightning_fails() -> Result<()> {
        let db = Arc::new(MockDb::default());
        let factory = PaymentMethodFactory::new(db);

        let result = factory
            .get_fiat_service_for_company(1, PaymentMethod::Lightning)
            .await;

        match result {
            Err(e) => assert!(
                e.to_string().contains("not a fiat payment method"),
                "Expected error message about non-fiat payment method, got: {}",
                e
            ),
            Ok(_) => panic!("Expected error for non-fiat payment method"),
        }

        Ok(())
    }
}
