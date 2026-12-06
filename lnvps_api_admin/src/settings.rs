use lnvps_api_common::RedisConfig;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Settings {
    /// Listen address for http server
    pub listen: Option<String>,

    /// MYSQL connection string
    pub db: String,

    /// Redis configuration for shared VM state cache
    pub redis: Option<RedisConfig>,

    /// Database encryption configuration (fallback when the
    /// `LNVPS_ENCRYPTION_KEY` environment variable is not set)
    pub encryption: Option<EncryptionConfig>,

    /// LNVPS's nostr identity, the same key the main API holds. Marketplace
    /// nodes are built to obey its public half, so the admin API needs it to
    /// call them. Absent in a deployment that runs no marketplace, where every
    /// node call is refused with that reason rather than a missing-key panic.
    pub nostr: Option<lnvps_api_common::node_control::NostrConfig>,

    /// Per-IP API rate limiting. Enabled unless explicitly turned off, which
    /// is only intended for the E2E suite (hundreds of requests a minute from
    /// one address).
    #[serde(default)]
    pub rate_limit: lnvps_api_common::RateLimitConfig,

    /// Shared session secret, the same value the public API signs with. Needed
    /// to verify the step-up tokens it issues after a fresh passkey assertion.
    pub session: Option<SessionConfig>,

    /// Require a fresh passkey step-up for refunds, purges, credit adjustment
    /// and role changes. Off by default so existing admin keys keep working
    /// until their owners have registered a passkey.
    #[serde(default)]
    pub require_step_up: bool,

    /// Hosts a NIP-98 `u` tag may name. An entry is a host, `host:port` or an
    /// origin; without a port any port matches.
    #[serde(default = "default_nip98_allowed_hosts")]
    pub nip98_allowed_hosts: Vec<String>,

    #[serde(default = "default_chain_explorer_url")]
    pub chain_explorer_url: Option<String>,
}

pub fn default_nip98_allowed_hosts() -> Vec<String> {
    [
        "https://admin-api.lnvps.net",
        "https://api.lnvps.net",
        "https://api-uat-admin.lnvps.net",
        "localhost",
        "127.0.0.1",
    ]
    .map(String::from)
    .to_vec()
}

fn default_chain_explorer_url() -> Option<String> {
    Some("https://mempool.space".to_string())
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct SessionConfig {
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct EncryptionConfig {
    /// Path to the encryption key file
    pub key_file: PathBuf,
    /// Automatically generate key if file doesn't exist
    pub auto_generate: bool,
}

/// Environment variable holding the hex-encoded database encryption key
pub const ENCRYPTION_KEY_ENV: &str = "LNVPS_ENCRYPTION_KEY";
