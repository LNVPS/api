#![allow(unused)]
use crate::host::dummy_host::DummyVmHost;
use crate::host::{
    FullVmInfo, TerminalStream, TimeSeries, TimeSeriesData, VmHostClient, VmHostInfo,
};
use crate::router::{
    ArpEntry, BgpPeer, BgpRoute, BgpRouter, BgpSession, ObservedInterface, Router, TunnelRouter,
    TunnelTraffic,
};
pub use lnvps_api_common::MockDnsServer;

/// Type alias so tests can refer to the in-memory VM host as `MockVmHost`.
pub type MockVmHost = DummyVmHost;
use anyhow::{Context, anyhow, bail, ensure};
use async_trait::async_trait;
use bitcoin::hashes::Hash;
use chrono::{DateTime, TimeDelta, Utc};
use futures::Stream;
use hex::ToHex;
use lightning_invoice::{
    Bolt11Invoice, Currency, InvoiceBuilder, PaymentSecret, PositiveTimestamp, RawBolt11Invoice,
    RawDataPart, RawHrp, SignedRawBolt11Invoice, TaggedField,
};
use lnvps_api_common::retry::{OpError, OpResult};
use lnvps_api_common::{ExchangeRateService, VmRunningState, VmRunningStates, op_fatal};
#[cfg(feature = "nostr-domain")]
use lnvps_db::nostr::LNVPSNostrDb;
use lnvps_db::{
    AccessPolicy, Company, DiskInterface, DiskType, IpRange, IpRangeAllocationMode, LNVpsDb,
    NostrDomain, NostrDomainHandle, OsDistribution, Region, User, UserSshKey, Vm, VmCostPlan,
    VmCustomPricing, VmCustomPricingDisk, VmCustomTemplate, VmHistory, VmHost, VmHostDisk,
    VmHostKind, VmIpAssignment, VmOsImage, VmTemplate,
};
use nostr_sdk::Timestamp;
use payments_rs::lightning::{
    AddInvoiceRequest, AddInvoiceResponse, InvoiceUpdate, LightningNode, PayInvoiceRequest,
    PayInvoiceResponse,
};
use payments_rs::onchain::{
    ChainPaymentUpdate, NewAddressRequest, NewAddressResponse, OnChainProvider, PaymentCursor,
    SendCoinsRequest, SendCoinsResponse,
};
use std::collections::HashMap;
use std::ops::Add;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct MockRouter {
    arp: Arc<Mutex<HashMap<u64, ArpEntry>>>,
    tunnels: Arc<Mutex<HashMap<String, ObservedInterface>>>,
    sessions: Arc<Mutex<HashMap<String, BgpSession>>>,
    default_route: Arc<Mutex<Option<BgpRoute>>>,
    /// Addresses configured per tunnel interface
    addresses: Arc<Mutex<HashMap<String, Vec<String>>>>,
    /// Routes pointing down each tunnel interface
    routes: Arc<Mutex<HashMap<String, Vec<String>>>>,
    isolated: Arc<Mutex<Option<Vec<String>>>>,
    mtus: Arc<Mutex<HashMap<String, u16>>>,
}

impl Default for MockRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl MockRouter {
    pub fn new() -> Self {
        // Per-test-thread state (NOT a process-global): every `MockRouter`
        // built on the same thread — the test's own handle and the one the
        // code-under-test gets from `get_router()` — shares one state, while
        // tests running in parallel on different libtest threads stay isolated.
        // `#[tokio::test]` uses a current-thread runtime, so all of a test's
        // async work (and thus every `MockRouter::new()`) runs on its thread.
        thread_local! {
            static TL_ARP: Arc<Mutex<HashMap<u64, ArpEntry>>> =
                Arc::new(Mutex::new(HashMap::new()));
            static TL_TUNNELS: Arc<Mutex<HashMap<String, ObservedInterface>>> =
                Arc::new(Mutex::new(HashMap::new()));
            static TL_SESSIONS: Arc<Mutex<HashMap<String, BgpSession>>> =
                Arc::new(Mutex::new(HashMap::new()));
            static TL_ADDRESSES: Arc<Mutex<HashMap<String, Vec<String>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            static TL_ROUTES: Arc<Mutex<HashMap<String, Vec<String>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            static TL_ISOLATED: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
            static TL_MTUS: Arc<Mutex<HashMap<String, u16>>> = Arc::new(Mutex::new(HashMap::new()));
            static TL_DEFAULT_ROUTE: Arc<Mutex<Option<BgpRoute>>> =
                Arc::new(Mutex::new(Some(BgpRoute {
                    prefix: "0.0.0.0/0".to_string(),
                    next_hop: Some("192.0.2.1".to_string()),
                })));
        }

        Self {
            arp: TL_ARP.with(|a| a.clone()),
            tunnels: TL_TUNNELS.with(|t| t.clone()),
            sessions: TL_SESSIONS.with(|s| s.clone()),
            default_route: TL_DEFAULT_ROUTE.with(|d| d.clone()),
            addresses: TL_ADDRESSES.with(|a| a.clone()),
            routes: TL_ROUTES.with(|r| r.clone()),
            isolated: TL_ISOLATED.with(|i| i.clone()),
            mtus: TL_MTUS.with(|m| m.clone()),
        }
    }

    /// Clear all ARP entries, tunnels and BGP sessions - useful for test isolation
    pub async fn clear(&self) {
        let mut arp = self.arp.lock().await;
        arp.clear();
        let mut tunnels = self.tunnels.lock().await;
        tunnels.clear();
        let mut sessions = self.sessions.lock().await;
        sessions.clear();
        let mut addresses = self.addresses.lock().await;
        addresses.clear();
        let mut routes = self.routes.lock().await;
        routes.clear();
        *self.isolated.lock().await = None;
        self.mtus.lock().await.clear();
    }

    pub async fn interface_mtu(&self, interface: &str) -> Option<u16> {
        self.mtus.lock().await.get(interface).copied()
    }

    pub async fn isolated_blocks(&self) -> Option<Vec<String>> {
        self.isolated.lock().await.clone()
    }

    /// Addresses configured on a tunnel interface
    pub async fn interface_addresses(&self, interface: &str) -> Vec<String> {
        let addresses = self.addresses.lock().await;
        addresses.get(interface).cloned().unwrap_or_default()
    }

    /// Routes pointing down a tunnel interface
    pub async fn interface_routes(&self, interface: &str) -> Vec<String> {
        let routes = self.routes.lock().await;
        routes.get(interface).cloned().unwrap_or_default()
    }

    /// Peers configured on a tunnel interface
    pub async fn peers(&self, interface: &str) -> Vec<crate::router::WireguardPeer> {
        let tunnels = self.tunnels.lock().await;
        match tunnels.get(interface).map(|t| &t.config) {
            Some(crate::router::TunnelConfig::Wireguard(c)) => c.peers.clone(),
            _ => vec![],
        }
    }

    /// Seed a BGP session for tests
    pub async fn add_session(&self, session: BgpSession) {
        let mut sessions = self.sessions.lock().await;
        sessions.insert(session.id.clone(), session);
    }
}

#[async_trait]
impl Router for MockRouter {
    async fn generate_mac(&self, ip: &str, comment: &str) -> anyhow::Result<Option<ArpEntry>> {
        // Generate a deterministic but distinct MAC from the IP so tests can verify
        // that vm.mac_address is set from ArpEntry.mac_address, not ArpEntry.address
        let bytes: Vec<u8> = ip.split('.').filter_map(|o| o.parse::<u8>().ok()).collect();
        let mac = format!(
            "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
            bytes.first().copied().unwrap_or(0),
            bytes.get(1).copied().unwrap_or(0),
            bytes.get(2).copied().unwrap_or(0),
            bytes.get(3).copied().unwrap_or(0),
        );
        let id = format!("{}={}", &mac, ip);
        let entry = ArpEntry {
            id: Some(id),
            address: ip.to_string(),
            mac_address: mac,
            interface: None,
            comment: Some(comment.to_string()),
        };
        // Store in the map so remove_arp_entry can find it later
        let mut arp = self.arp.lock().await;
        let max_id = *arp.keys().max().unwrap_or(&0);
        arp.insert(max_id + 1, entry.clone());
        Ok(Some(entry))
    }

    async fn list_arp_entry(&self) -> OpResult<Vec<ArpEntry>> {
        let arp = self.arp.lock().await;
        Ok(arp.values().cloned().collect())
    }

    async fn add_arp_entry(&self, entry: &ArpEntry) -> OpResult<ArpEntry> {
        let mut arp = self.arp.lock().await;
        if arp.iter().any(|(k, v)| v.address == entry.address) {
            return Err(OpError::Fatal(anyhow::anyhow!(
                "Address is already in use {:?}",
                entry
            )));
        }
        let max_id = *arp.keys().max().unwrap_or(&0);
        let e = ArpEntry {
            id: Some((max_id + 1).to_string()),
            ..entry.clone()
        };
        arp.insert(max_id + 1, e.clone());
        Ok(e)
    }

    async fn remove_arp_entry(&self, id: &str) -> OpResult<()> {
        let mut arp = self.arp.lock().await;
        // Try numeric key first (entries added via add_arp_entry), then fall back
        // to matching by the entry's own id field (entries added via generate_mac).
        if let Ok(numeric_id) = id.parse::<u64>() {
            arp.remove(&numeric_id);
        } else {
            arp.retain(|_, v| v.id.as_deref() != Some(id));
        }
        Ok(())
    }

    async fn update_arp_entry(&self, entry: &ArpEntry) -> OpResult<ArpEntry> {
        if entry.id.is_none() {
            return Err(OpError::Fatal(anyhow::anyhow!("id is missing")));
        }
        let id_str = entry.id.as_ref().unwrap();
        let mut arp = self.arp.lock().await;

        // Try numeric key first (entries stored by add_arp_entry), then fall back
        // to matching by the entry's own id field (entries stored by generate_mac).
        if let Ok(numeric_id) = id_str.parse::<u64>() {
            if let Some(a) = arp.get_mut(&numeric_id) {
                a.mac_address = entry.mac_address.clone();
                a.address = entry.address.clone();
                a.interface = entry.interface.clone();
                a.comment = entry.comment.clone();
            }
        } else {
            for a in arp.values_mut() {
                if a.id.as_deref() == Some(id_str) {
                    a.mac_address = entry.mac_address.clone();
                    a.address = entry.address.clone();
                    a.interface = entry.interface.clone();
                    a.comment = entry.comment.clone();
                    break;
                }
            }
        }
        Ok(entry.clone())
    }

    fn tunnel(&self) -> Option<&dyn TunnelRouter> {
        Some(self)
    }

    fn bgp(&self) -> Option<&dyn BgpRouter> {
        Some(self)
    }
}

#[async_trait]
impl TunnelRouter for MockRouter {
    async fn list_tunnels(&self) -> OpResult<Vec<ObservedInterface>> {
        let tunnels = self.tunnels.lock().await;
        Ok(tunnels.values().cloned().collect())
    }

    async fn add_tunnel(&self, tunnel: &ObservedInterface) -> OpResult<ObservedInterface> {
        let mut tunnels = self.tunnels.lock().await;
        if tunnels.contains_key(&tunnel.name) {
            return Err(OpError::Fatal(anyhow::anyhow!(
                "ObservedInterface already exists: {}",
                tunnel.name
            )));
        }
        let stored = ObservedInterface {
            id: Some(tunnel.name.clone()),
            enabled: true,
            ..tunnel.clone()
        };
        tunnels.insert(tunnel.name.clone(), stored.clone());
        Ok(stored)
    }

    async fn remove_tunnel(&self, id: &str) -> OpResult<()> {
        let mut tunnels = self.tunnels.lock().await;
        tunnels.remove(id);
        Ok(())
    }

    async fn update_tunnel(&self, tunnel: &ObservedInterface) -> OpResult<ObservedInterface> {
        let mut tunnels = self.tunnels.lock().await;
        let stored = ObservedInterface {
            id: Some(tunnel.name.clone()),
            ..tunnel.clone()
        };
        tunnels.insert(tunnel.name.clone(), stored.clone());
        Ok(stored)
    }

    async fn set_tunnel_enabled(&self, id: &str, enabled: bool) -> OpResult<()> {
        // The mock keys tunnels by name, which is also their backend id.
        let mut tunnels = self.tunnels.lock().await;
        if let Some(t) = tunnels.get_mut(id) {
            t.enabled = enabled;
        }
        Ok(())
    }

    async fn set_tunnel_peer(
        &self,
        interface: &str,
        peer: &crate::router::WireguardPeer,
    ) -> OpResult<()> {
        let mut tunnels = self.tunnels.lock().await;
        let Some(t) = tunnels.get_mut(interface) else {
            return Err(OpError::Fatal(anyhow::anyhow!(
                "No such tunnel interface: {interface}"
            )));
        };
        if let crate::router::TunnelConfig::Wireguard(c) = &mut t.config {
            // Keyed by public key, like the real thing: pushing the same peer
            // twice updates it rather than duplicating it.
            c.peers.retain(|p| p.public_key != peer.public_key);
            c.peers.push(peer.clone());
        }
        Ok(())
    }

    async fn remove_tunnel_peer(&self, interface: &str, public_key: &str) -> OpResult<()> {
        let mut tunnels = self.tunnels.lock().await;
        if let Some(t) = tunnels.get_mut(interface)
            && let crate::router::TunnelConfig::Wireguard(c) = &mut t.config
        {
            c.peers.retain(|p| p.public_key != public_key);
        }
        Ok(())
    }

    async fn sync_tunnel_addresses(&self, interface: &str, addresses: &[String]) -> OpResult<()> {
        let mut map = self.addresses.lock().await;
        map.insert(interface.to_string(), addresses.to_vec());
        Ok(())
    }

    async fn sync_tunnel_routes(&self, interface: &str, prefixes: &[String]) -> OpResult<()> {
        let mut map = self.routes.lock().await;
        map.insert(interface.to_string(), prefixes.to_vec());
        Ok(())
    }

    async fn sync_tunnel_mtu(&self, interface: &str, mtu: u16) -> OpResult<()> {
        self.mtus.lock().await.insert(interface.to_string(), mtu);
        Ok(())
    }

    async fn sync_peer_isolation(&self, blocks: &[String]) -> OpResult<()> {
        *self.isolated.lock().await = Some(blocks.to_vec());
        Ok(())
    }

    async fn tunnel_traffic(&self) -> OpResult<Vec<TunnelTraffic>> {
        let tunnels = self.tunnels.lock().await;
        Ok(tunnels
            .values()
            .map(|t| TunnelTraffic {
                name: t.name.clone(),
                rx_bytes: 0,
                tx_bytes: 0,
            })
            .collect())
    }
}

#[async_trait]
impl BgpRouter for MockRouter {
    async fn list_sessions(&self) -> OpResult<Vec<BgpSession>> {
        let sessions = self.sessions.lock().await;
        Ok(sessions.values().cloned().collect())
    }

    async fn originated_routes(&self, candidates: &[String]) -> OpResult<Vec<BgpRoute>> {
        let all = vec![BgpRoute {
            prefix: "203.0.113.0/24".to_string(),
            next_hop: None,
        }];
        if candidates.is_empty() {
            Ok(all)
        } else {
            Ok(all
                .into_iter()
                .filter(|r| candidates.contains(&r.prefix))
                .collect())
        }
    }

    async fn default_routes(&self) -> OpResult<Vec<BgpRoute>> {
        Ok(self
            .default_route
            .lock()
            .await
            .clone()
            .into_iter()
            .collect())
    }

    async fn set_default_route(&self, next_hop: &str) -> OpResult<()> {
        let is_v6 = next_hop.parse::<std::net::Ipv6Addr>().is_ok();
        let prefix = if is_v6 { "::/0" } else { "0.0.0.0/0" };
        *self.default_route.lock().await = Some(BgpRoute {
            prefix: prefix.to_string(),
            next_hop: Some(next_hop.to_string()),
        });
        Ok(())
    }

    async fn clear_default_route(&self) -> OpResult<()> {
        *self.default_route.lock().await = None;
        Ok(())
    }

    async fn discover_peers(&self) -> OpResult<Vec<BgpPeer>> {
        let sessions = self.sessions.lock().await;
        Ok(sessions
            .values()
            .map(|s| BgpPeer {
                peer_ip: s.peer_ip.clone(),
                asn: s.peer_asn,
                direction: s.direction,
            })
            .collect())
    }

    async fn set_session_enabled(&self, id: &str, enabled: bool) -> OpResult<()> {
        let mut sessions = self.sessions.lock().await;
        if let Some(s) = sessions.get_mut(id) {
            s.enabled = enabled;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct MockNode {
    pub invoices: Arc<Mutex<HashMap<String, MockInvoice>>>,
}

#[derive(Debug, Clone)]
pub struct MockInvoice {
    pub pr: String,
    pub amount: u64,
    pub expiry: DateTime<Utc>,
    pub is_paid: bool,
}

impl MockNode {
    pub fn new() -> Self {
        // Per-test-thread state (see `MockRouter::new`): isolates parallel
        // tests while sharing within a single test.
        thread_local! {
            static TL_INVOICES: Arc<Mutex<HashMap<String, MockInvoice>>> =
                Arc::new(Mutex::new(HashMap::new()));
        }
        Self {
            invoices: TL_INVOICES.with(|i| i.clone()),
        }
    }
}

#[async_trait]
impl LightningNode for MockNode {
    async fn add_invoice(&self, req: AddInvoiceRequest) -> anyhow::Result<AddInvoiceResponse> {
        const NODE_KEY: [u8; 32] = [0xcd; 32];

        let mut invoices = self.invoices.lock().await;
        let secret: [u8; 32] = rand::random();
        let pr = InvoiceBuilder::new(Currency::Regtest)
            .duration_since_epoch(Duration::from_secs(Timestamp::now().as_secs()))
            .payment_hash(bitcoin::hashes::sha256::Hash::from_slice(&secret).unwrap())
            .payment_secret(PaymentSecret(secret))
            .description("mock-invoice".to_string())
            .build_raw()
            .map_err(|e| anyhow!(e))?
            .sign::<_, anyhow::Error>(|s| {
                let sk = bitcoin::secp256k1::SecretKey::from_slice(&NODE_KEY)?;
                Ok(bitcoin::secp256k1::Secp256k1::signing_only().sign_ecdsa_recoverable(s, &sk))
            })?;
        let ph = hex::encode(&pr.payment_hash().unwrap().0);
        let pr = pr.to_string();
        invoices.insert(
            ph.clone(),
            MockInvoice {
                pr: pr.clone(),
                amount: req.amount,
                expiry: Utc::now().add(TimeDelta::seconds(req.expire.unwrap_or(3600) as i64)),
                is_paid: false,
            },
        );
        Ok(AddInvoiceResponse::from_invoice(&pr, None)?)
    }

    async fn cancel_invoice(&self, id: &[u8]) -> anyhow::Result<()> {
        todo!()
    }

    async fn pay_invoice(&self, req: PayInvoiceRequest) -> anyhow::Result<PayInvoiceResponse> {
        todo!()
    }

    async fn subscribe_invoices(
        &self,
        from_payment_hash: Option<Vec<u8>>,
    ) -> anyhow::Result<Pin<Box<dyn Stream<Item = InvoiceUpdate> + Send>>> {
        todo!()
    }
}

/// Mock chain explorer: scripted transaction inputs and outspends.
///
/// A txid with no scripted inputs is reported as unknown, i.e. evicted.
/// `fail` makes every lookup error, so tests can assert that an unreachable
/// explorer never clears a deposit.
#[derive(Clone, Debug, Default)]
pub struct MockChainExplorer {
    /// Inputs returned for a given deposit txid.
    pub inputs: Arc<Mutex<HashMap<String, Vec<crate::chain::OutPoint>>>>,
    /// Spender recorded against an outpoint (`{txid}:{vout}`).
    pub outspends: Arc<Mutex<HashMap<String, crate::chain::Outspend>>>,
    pub input_addresses: Arc<Mutex<HashMap<String, Vec<String>>>>,
    pub fail: Arc<Mutex<bool>>,
}

impl MockChainExplorer {
    pub async fn set_inputs(&self, txid: &str, inputs: &[&str]) {
        self.inputs.lock().await.insert(
            txid.to_string(),
            inputs
                .iter()
                .filter_map(|s| crate::chain::OutPoint::parse(s))
                .collect(),
        );
    }

    pub async fn set_outspend(&self, outpoint: &str, spent_by: Option<&str>, confirmed: bool) {
        self.outspends.lock().await.insert(
            outpoint.to_string(),
            crate::chain::Outspend {
                spent_by: spent_by.map(|s| s.to_string()),
                confirmed,
            },
        );
    }
}

#[async_trait]
impl crate::chain::ChainExplorer for MockChainExplorer {
    async fn tx_inputs(&self, txid: &str) -> anyhow::Result<Option<Vec<crate::chain::OutPoint>>> {
        ensure!(!*self.fail.lock().await, "explorer unavailable");
        Ok(self.inputs.lock().await.get(txid).cloned())
    }

    async fn outspend(
        &self,
        outpoint: &crate::chain::OutPoint,
    ) -> anyhow::Result<crate::chain::Outspend> {
        ensure!(!*self.fail.lock().await, "explorer unavailable");
        Ok(self
            .outspends
            .lock()
            .await
            .get(&outpoint.to_string())
            .cloned()
            .unwrap_or(crate::chain::Outspend {
                spent_by: None,
                confirmed: false,
            }))
    }

    async fn tx_input_addresses(&self, txid: &str) -> anyhow::Result<Option<Vec<String>>> {
        ensure!(!*self.fail.lock().await, "explorer unavailable");
        Ok(self.input_addresses.lock().await.get(txid).cloned())
    }
}

/// Mock on-chain provider, mirrors [`MockNode`] for on-chain payments.
///
/// Derives unique fake bech32-style addresses and records every request.
/// Chain updates can be pushed by tests via [`MockOnChainProvider::updates`].
#[derive(Clone, Debug, Default)]
pub struct MockOnChainProvider {
    /// Addresses handed out so far, in order.
    pub addresses: Arc<Mutex<Vec<String>>>,
    /// Scripted chain updates returned from `subscribe_payments`.
    pub updates: Arc<Mutex<Vec<ChainPaymentUpdate>>>,
    /// Every `send_coins` request received, in call order, for assertions.
    pub sends: Arc<Mutex<Vec<SendCoinsRequest>>>,
}

#[async_trait]
impl OnChainProvider for MockOnChainProvider {
    async fn new_address(&self, req: NewAddressRequest) -> anyhow::Result<NewAddressResponse> {
        let mut addresses = self.addresses.lock().await;
        let address = format!("bcrt1qmock{:08}", addresses.len());
        addresses.push(address.clone());
        Ok(NewAddressResponse {
            address,
            label: req.label,
        })
    }

    async fn subscribe_payments(
        &self,
        _from: Option<PaymentCursor>,
    ) -> anyhow::Result<Pin<Box<dyn Stream<Item = ChainPaymentUpdate> + Send>>> {
        let updates = self.updates.lock().await.clone();
        Ok(Box::pin(futures::stream::iter(updates)))
    }

    async fn send_coins(&self, req: SendCoinsRequest) -> anyhow::Result<SendCoinsResponse> {
        use std::str::FromStr;
        ensure!(!req.outputs.is_empty(), "send_coins requires an output");
        let total_msat = req.total_msat();
        // Build a real (input-less) transaction paying each output so the
        // returned raw_tx is decodable and the txid is its true id — this lets
        // callers exercise outpoint (txid:vout) extraction against the mock.
        let mut tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        for o in &req.outputs {
            let script = bitcoin::Address::from_str(o.address.trim())
                .map_err(|_| anyhow!("invalid address {}", o.address))?
                .assume_checked()
                .script_pubkey();
            tx.output.push(bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(o.amount.value() / 1000),
                script_pubkey: script,
            });
        }
        let txid = tx.compute_txid().to_string();
        let raw_tx = hex::encode(bitcoin::consensus::encode::serialize(&tx));
        let mut sends = self.sends.lock().await;
        sends.push(req);
        Ok(SendCoinsResponse {
            txid,
            total_amount: payments_rs::currency::CurrencyAmount::millisats(total_msat),
            fee: None,
            raw_tx: Some(raw_tx),
        })
    }
}

#[derive(Clone, Default)]
pub struct MockSwapProvider {
    pub requests: Arc<Mutex<Vec<crate::swap::SwapOrderRequest>>>,
}

#[async_trait]
impl crate::swap::SwapProvider for MockSwapProvider {
    async fn create_order(
        &self,
        req: crate::swap::SwapOrderRequest,
    ) -> anyhow::Result<crate::swap::SwapOrder> {
        let mut requests = self.requests.lock().await;
        let n = requests.len();
        requests.push(req.clone());
        Ok(crate::swap::SwapOrder {
            data: crate::swap::SwapData {
                coin: req.coin.clone(),
                order_id: format!("MOCK{n}"),
                order_token: format!("token{n}"),
                deposit_address: format!("4mockxmr{n:08}"),
                deposit_amount: "1.5".to_string(),
                receive_address: req.receive_address,
            },
            expires: Utc::now() + chrono::Duration::minutes(30),
            external_id: None,
        })
    }
}

type RefreshHook = dyn Fn(u64) -> futures::future::BoxFuture<'static, OpResult<()>> + Send + Sync;

#[derive(Clone)]
pub struct UserDataHost {
    pub inner: DummyVmHost,
    pub capability: u8,
    pub calls: Arc<std::sync::Mutex<Vec<&'static str>>>,
    pub attached_user_data: Arc<std::sync::Mutex<Option<String>>>,
    pub refresh_hook: Option<Arc<RefreshHook>>,
}

impl UserDataHost {
    pub fn new(capability: u8) -> Self {
        Self {
            inner: DummyVmHost::new(),
            capability,
            calls: Default::default(),
            attached_user_data: Default::default(),
            refresh_hook: None,
        }
    }
}

macro_rules! user_data_host {
    ($(fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)+) => {
        #[async_trait]
        impl VmHostClient for UserDataHost {
            async fn supports_user_data(&self) -> OpResult<bool> {
                self.calls.lock().unwrap().push("supports_user_data");
                match self.capability {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(OpError::Fatal(anyhow!("capability lookup failed"))),
                }
            }

            async fn configure_vm(&self, cfg: &FullVmInfo) -> OpResult<()> {
                self.calls.lock().unwrap().push("configure_vm");
                *self.attached_user_data.lock().unwrap() =
                    cfg.vm.user_data.as_ref().map(|script| script.as_str().to_owned());
                self.inner.configure_vm(cfg).await
            }

            async fn refresh_cloud_init(&self, cfg: &FullVmInfo) -> OpResult<()> {
                self.configure_vm(cfg).await?;
                if let Some(hook) = &self.refresh_hook {
                    hook(cfg.vm.id).await?;
                }
                Ok(())
            }

            $(async fn $name(&self, $($arg: $ty),*) -> $ret {
                self.calls.lock().unwrap().push(stringify!($name));
                self.inner.$name($($arg),*).await
            })+
        }
    };
}

user_data_host! {
    fn list_host_vms() -> OpResult<Vec<lnvps_api_common::HostVmSpec>>;
    fn get_info() -> OpResult<VmHostInfo>;
    fn list_snapshots(vm: &Vm) -> OpResult<Vec<crate::host::VmSnapshot>>;
    fn create_snapshot(vm: &Vm, name: &str, description: Option<&str>) -> OpResult<()>;
    fn rollback_snapshot(vm: &Vm, name: &str) -> OpResult<()>;
    fn delete_snapshot(vm: &Vm, name: &str) -> OpResult<()>;
    fn download_os_image(image: &VmOsImage) -> OpResult<()>;
    fn generate_mac(vm: &Vm) -> OpResult<String>;
    fn start_vm(vm: &Vm) -> OpResult<()>;
    fn stop_vm(vm: &Vm) -> OpResult<()>;
    fn reset_vm(vm: &Vm) -> OpResult<()>;
    fn create_vm(cfg: &FullVmInfo) -> OpResult<()>;
    fn delete_vm(vm: &Vm) -> OpResult<()>;
    fn unlink_primary_disk(vm: &Vm) -> OpResult<()>;
    fn remove_cleared_user_data(vm: &Vm) -> OpResult<()>;
    fn import_template_disk(cfg: &FullVmInfo) -> OpResult<()>;
    fn resize_disk(cfg: &FullVmInfo) -> OpResult<()>;
    fn get_vm_state(vm: &Vm) -> OpResult<VmRunningState>;
    fn get_all_vm_states() -> OpResult<Vec<(u64, VmRunningState)>>;
    fn patch_firewall(cfg: &FullVmInfo) -> OpResult<()>;
    fn get_time_series_data(vm: &Vm, series: TimeSeries) -> OpResult<Vec<TimeSeriesData>>;
    fn connect_terminal(vm: &Vm) -> OpResult<TerminalStream>;
    fn migrate_vm(vm: &Vm, req: &crate::host::MigrateVmRequest) -> OpResult<()>;
    fn export_primary_disk(vm: &Vm) -> OpResult<crate::host::DiskStream>;
    fn create_vm_from_disk(cfg: &FullVmInfo, disk: crate::host::DiskStream) -> OpResult<crate::host::ImportedDisk>;
    fn retire_vm(vm: &Vm) -> OpResult<()>;
}

#[cfg(test)]
mod user_data_host_tests {
    use super::*;

    #[tokio::test]
    async fn list_host_vms_matches_inner_dummy_host() -> anyhow::Result<()> {
        let host_id = 987654;
        let mut host = UserDataHost::new(1);
        host.inner = DummyVmHost::new().with_host_id(host_id);
        DummyVmHost::set_host_vms_for(
            host_id,
            vec![lnvps_api_common::HostVmSpec {
                host_vm_id: 142,
                mapped_vm_id: Some(42),
                name: Some("scripted-vm".into()),
                cpu: 2,
                memory: 4 * lnvps_api_common::GB,
                disk_size: 20 * lnvps_api_common::GB,
                disk_storage: Some("mock-disk".into()),
                mac_address: Some("02:00:00:00:00:42".into()),
                running: true,
            }],
        )
        .await;
        let expected = host.inner.list_host_vms().await?;
        let actual = host.list_host_vms().await?;
        assert_eq!(expected.len(), 1);
        assert_eq!(
            serde_json::to_value(actual)?,
            serde_json::to_value(expected)?
        );
        assert_eq!(*host.calls.lock().unwrap(), vec!["list_host_vms"]);
        DummyVmHost::set_host_vms_for(host_id, vec![]).await;
        Ok(())
    }
}
