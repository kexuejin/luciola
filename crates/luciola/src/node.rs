//! High-level unified connectivity facade ([`LuciolaNode`]).
//!
//! Consumers such as desktop relays, mobile apps, and sync tools should not
//! have to re-implement NIC classification, dual-channel address books,
//! LAN/Overlay/WAN failover, standby wakeup mailboxes, or session upgrade logic
//! across every platform shell.
//!
//! [`LuciolaNode`] wraps the engine primitives into one batteries-included node:
//! - **Identity & R8 local-only trust**: persisted in `data_dir`; untrusted
//!   connections and knocks are dropped before any data-plane work.
//! - **Dual-channel address book**: records `lan_addrs` and `overlay_addrs`
//!   separately per verified Ed25519 fingerprint and automatically exchanges
//!   ZeroTier/Tailscale/WireGuard overlay unicast IPs on every handshake.
//! - **Three-tier automatic routing**: `LAN → Overlay VPN → WAN (Mailbox Knock + STUN punch / encrypted relay)`, plus automatic seamless upgrade back to LAN when the peer returns to the local network.
//! - **O(1) standby wakeup**: maintains a single `/mailbox` WebSocket whenever
//!   WAN is enabled and at least one `Full`-trust peer exists (zero WAN traffic
//!   before any peer is paired).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, watch, RwLock};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::engine::{DiscoveryConfig, DiscoveryEngine};
use crate::link::bind_dual_stack_listener;
use crate::link::secure::{
    connect_secure_raced, secure_handshake_server_with_policy, SecureStream,
};
use crate::pairing::derive_rendezvous_room_id_flexible;
use crate::registry::PeerEvent;
use crate::trust::{
    fingerprint as trust_fingerprint, generate_identity, identity_from_seed, DeviceIdentity,
    TrustLevel, TrustStore, TrustedDevice,
};
use crate::wan::link::derive_wan_link_psk;
use crate::wan::mailbox::{send_knock, IncomingKnock, MailboxConfig, MailboxHandle};
use crate::wan::{connect_wan, current_epoch, WanConfig};
use luciola_proto::{ChannelType, RelayConfig};

/// Default built-in Cloudflare Worker signaling endpoint.
pub const DEFAULT_SIGNALING_ENDPOINT: &str = "wss://luciola-signaling.kexuejin.workers.dev/ws";

const TAG_APP_MESSAGE: u8 = 0x00;
const TAG_INTERNAL_HELLO: u8 = 0x01;
const LAN_DIAL_BUDGET: Duration = Duration::from_millis(1_500);
const OVERLAY_DIAL_BUDGET: Duration = Duration::from_millis(2_500);
const WAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const OUTBOUND_QUEUE_CAP: usize = 64;

/// Errors returned by [`LuciolaNode`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NodeError {
    /// Underlying filesystem or socket I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Discovery engine bind error.
    #[error("discovery error: {0}")]
    Discovery(#[from] crate::CoreError),
    /// Peer is not locally Full-trusted (R8).
    #[error("peer is not locally Full-trusted: {0}")]
    NotTrusted(String),
    /// Invalid public key or configuration argument.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// All enabled routes (LAN, Overlay, WAN) failed to reach the peer.
    #[error("peer unreachable over all enabled routes: {0}")]
    Unreachable(String),
    /// Sending a frame on the active channel failed.
    #[error("send failed: {0}")]
    SendFailed(String),
}

/// Active transport plane for a connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRoute {
    /// No active transport session.
    Offline,
    /// Direct TCP over physical LAN.
    LanDirect,
    /// Direct TCP over Overlay VPN (ZeroTier / Tailscale / WireGuard).
    OverlayDirect,
    /// Direct UDP hole-punched WAN channel.
    WanHolePunched,
    /// End-to-end encrypted relay fallback over WAN signaling.
    WanRelay,
}

impl NodeRoute {
    /// Route preference rank: higher wins when upgrading an existing session.
    pub fn rank(self) -> u8 {
        match self {
            Self::Offline => 0,
            Self::WanRelay => 1,
            Self::WanHolePunched => 2,
            Self::OverlayDirect => 3,
            Self::LanDirect => 4,
        }
    }

    /// Stable snake_case identifier for UI badges and FFI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::LanDirect => "lan_direct",
            Self::OverlayDirect => "overlay_direct",
            Self::WanHolePunched => "wan_hole_punched",
            Self::WanRelay => "wan_relay",
        }
    }
}

/// WAN policy inside [`NodeTransportPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeWanPolicy {
    /// Enable automatic WAN standby mailbox and off-LAN failover for Full-trust peers.
    pub enabled: bool,
    /// Signaling endpoint (`wss://.../ws`, or loopback `ws://.../ws` in tests).
    pub signaling_endpoint: String,
    /// Permit encrypted relay fallback when UDP hole punching cannot traverse NAT.
    pub allow_relay: bool,
    /// Attempt STUN + UDP hole punching before falling back to relay.
    pub enable_hole_punching: bool,
    /// Optional HTTP CONNECT proxy (`None` = honour env vars, `Some("")` = direct).
    pub proxy: Option<String>,
}

impl Default for NodeWanPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            signaling_endpoint: DEFAULT_SIGNALING_ENDPOINT.to_string(),
            allow_relay: true,
            enable_hole_punching: true,
            proxy: None,
        }
    }
}

/// Multi-path transport configuration for [`LuciolaNode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTransportPolicy {
    /// Enable physical LAN UDP discovery and TCP direct connections.
    pub enable_lan: bool,
    /// Enable Overlay VPN (ZeroTier / Tailscale / WireGuard) discovery and unicast IP exchange.
    pub enable_overlay: bool,
    /// Off-LAN WAN rendezvous and standby wakeup policy.
    pub wan: NodeWanPolicy,
}

impl Default for NodeTransportPolicy {
    fn default() -> Self {
        Self::seamless(DEFAULT_SIGNALING_ENDPOINT)
    }
}

impl NodeTransportPolicy {
    /// Seamless cross-network defaults: LAN + Overlay + Auto WAN.
    ///
    /// Note: zero WAN network activity happens until the local user approves at
    /// least one `Full`-trust peer (R8).
    pub fn seamless(signaling_endpoint: impl Into<String>) -> Self {
        Self {
            enable_lan: true,
            enable_overlay: true,
            wan: NodeWanPolicy {
                enabled: true,
                signaling_endpoint: signaling_endpoint.into(),
                allow_relay: true,
                enable_hole_punching: true,
                proxy: None,
            },
        }
    }

    /// Strict physical LAN-only policy (no Overlay, no WAN).
    pub fn lan_only() -> Self {
        Self {
            enable_lan: true,
            enable_overlay: false,
            wan: NodeWanPolicy {
                enabled: false,
                signaling_endpoint: String::new(),
                allow_relay: false,
                enable_hole_punching: false,
                proxy: None,
            },
        }
    }
}

/// Startup configuration for [`LuciolaNode::start`].
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Product namespace (e.g. `"Firefly"` or `"Tenon"`).
    pub product: String,
    /// Human-readable device display name.
    pub device_name: String,
    /// Persistent directory for `identity.seed`, `trust_store.json`, and `peer_addrs.json`.
    pub data_dir: PathBuf,
    /// UDP discovery port (`0` = OS ephemeral, recommended for tests).
    pub discovery_port: u16,
    /// TCP listener port (`0` = OS ephemeral).
    pub tcp_port: u16,
    /// Multi-path transport policy.
    pub transport: NodeTransportPolicy,
}

/// Read-only snapshot of one known (trusted or discovered) peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePeerSnapshot {
    /// Canonical `sha256:<hex>` fingerprint (empty only if discovered without a public key).
    pub fingerprint: String,
    /// Human-readable device name.
    pub name: String,
    /// Local trust level (`None` = unpaired).
    pub trust_level: Option<TrustLevel>,
    /// Current active transport route.
    pub route: NodeRoute,
    /// Whether an authenticated encrypted session is currently live.
    pub connected: bool,
    /// Known physical LAN addresses (`ip` literals).
    pub lan_addrs: Vec<String>,
    /// Known Overlay VPN addresses (`ip` literals, e.g. ZeroTier/Tailscale).
    pub overlay_addrs: Vec<String>,
    /// Last seen wall-clock timestamp (Unix ms).
    pub last_seen_ms: u64,
}

/// Events emitted by [`LuciolaNode`] to the embedding application.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// A peer's connectivity, route, or address snapshot changed.
    PeerChanged(NodePeerSnapshot),
    /// An authenticated, decrypted application payload arrived from a Full-trust peer.
    Message {
        /// Verified sender `sha256:<hex>` fingerprint.
        fingerprint: String,
        /// Transport route the message arrived over.
        route: NodeRoute,
        /// Application payload bytes.
        payload: Vec<u8>,
    },
    /// Honest connectivity/health signal (R7 fail-loud).
    HealthChanged {
        /// Machine-readable diagnostic code.
        code: String,
        /// Human-readable diagnostic detail.
        detail: String,
    },
}

/// Persisted dual-channel endpoints for one verified peer fingerprint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAddresses {
    /// Last known physical LAN IP addresses.
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    /// Last known Overlay VPN IP addresses (ZeroTier / Tailscale / WireGuard).
    #[serde(default)]
    pub overlay_addrs: Vec<String>,
    /// Peer's advertised TCP listener port.
    #[serde(default)]
    pub tcp_port: u16,
    /// Last update timestamp (Unix ms).
    #[serde(default)]
    pub updated_ms: u64,
}

/// Persistent per-peer address book (`data_dir/peer_addrs.json`).
///
/// Keeps `lan_addrs` and `overlay_addrs` strictly separate so physical LAN
/// connections never overwrite remembered ZeroTier/Tailscale unicast IPs.
#[derive(Debug, Clone, Default)]
pub struct PeerAddressBook {
    path: PathBuf,
    peers: BTreeMap<String, PeerAddresses>,
}

impl PeerAddressBook {
    /// Load address book from `data_dir/peer_addrs.json` (empty if absent).
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("peer_addrs.json");
        let peers = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, PeerAddresses>>(&b).ok())
            .unwrap_or_default();
        Self { path, peers }
    }

    /// Snapshot of known addresses for `fingerprint`.
    pub fn get(&self, fingerprint: &str) -> Option<&PeerAddresses> {
        self.peers.get(fingerprint)
    }

    /// Record a LAN IP address without touching `overlay_addrs`.
    pub fn record_lan(&mut self, fingerprint: &str, ip: &str, tcp_port: u16) {
        let entry = self.peers.entry(fingerprint.to_string()).or_default();
        if !ip.is_empty() && !entry.lan_addrs.iter().any(|a| a == ip) {
            entry.lan_addrs.insert(0, ip.to_string());
            entry.lan_addrs.truncate(4);
        }
        if tcp_port > 0 {
            entry.tcp_port = tcp_port;
        }
        entry.updated_ms = now_ms();
        self.save();
    }

    /// Record exchanged Overlay VPN IP addresses without touching `lan_addrs`.
    pub fn record_overlay(&mut self, fingerprint: &str, addrs: &[String], tcp_port: u16) {
        let entry = self.peers.entry(fingerprint.to_string()).or_default();
        let mut changed = false;
        for addr in addrs {
            if !addr.is_empty() && !entry.overlay_addrs.iter().any(|a| a == addr) {
                entry.overlay_addrs.insert(0, addr.clone());
                changed = true;
            }
        }
        entry.overlay_addrs.truncate(6);
        if tcp_port > 0 && entry.tcp_port != tcp_port {
            entry.tcp_port = tcp_port;
            changed = true;
        }
        if changed {
            entry.updated_ms = now_ms();
            self.save();
        }
    }

    /// Remove a revoked peer's remembered addresses.
    pub fn remove(&mut self, fingerprint: &str) {
        if self.peers.remove(fingerprint).is_some() {
            self.save();
        }
    }

    fn save(&self) {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&self.peers) {
            let tmp = self.path.with_extension("json.tmp");
            if fs::write(&tmp, &bytes).is_ok() {
                let _ = fs::rename(&tmp, &self.path);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodeHello {
    name: String,
    tcp_port: u16,
    #[serde(default)]
    overlay_addrs: Vec<String>,
}

struct ActivePeer {
    generation: u64,
    route: NodeRoute,
    is_outbound: bool,
    established_at: Instant,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    kick_tx: watch::Sender<bool>,
}

/// Unified, zero-boilerplate Luciola peer connectivity node.
pub struct LuciolaNode {
    config: NodeConfig,
    identity: DeviceIdentity,
    identity_seed: Zeroizing<[u8; 32]>,
    my_public_key: [u8; 32],
    tcp_port: u16,
    policy: RwLock<NodeTransportPolicy>,
    trust_store: Arc<Mutex<TrustStore>>,
    address_book: Arc<Mutex<PeerAddressBook>>,
    peers: Arc<Mutex<HashMap<String, ActivePeer>>>,
    dial_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    next_gen: Arc<Mutex<u64>>,
    discovery: RwLock<Option<Arc<DiscoveryEngine>>>,
    discovery_tasks: tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    mailbox: tokio::sync::Mutex<Option<MailboxHandle>>,
    mailbox_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    event_tx: mpsc::Sender<NodeEvent>,
    shutdown_tx: watch::Sender<bool>,
}

impl LuciolaNode {
    /// Start a unified [`LuciolaNode`] with automatic LAN, Overlay, and WAN
    /// connectivity.
    pub async fn start(
        config: NodeConfig,
    ) -> Result<(Arc<Self>, mpsc::Receiver<NodeEvent>), NodeError> {
        fs::create_dir_all(&config.data_dir)?;
        let identity = load_or_create_identity(&config.data_dir)?;
        let identity_seed: [u8; 32] = identity
            .seed
            .clone()
            .try_into()
            .map_err(|_| NodeError::InvalidArgument("identity seed must be 32 bytes".into()))?;
        let my_public_key: [u8; 32] = identity.public_key.clone().try_into().map_err(|_| {
            NodeError::InvalidArgument("identity public key must be 32 bytes".into())
        })?;

        let trust_store = Arc::new(Mutex::new(load_or_create_trust_store(&config.data_dir)));
        let address_book = Arc::new(Mutex::new(PeerAddressBook::load(&config.data_dir)));

        let listener = bind_dual_stack_listener(config.tcp_port).await?;
        let bound_tcp_port = listener.local_addr()?.port();

        let (event_tx, event_rx) = mpsc::channel(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let initial_policy = config.transport.clone();
        let node = Arc::new(Self {
            config,
            identity,
            identity_seed: Zeroizing::new(identity_seed),
            my_public_key,
            tcp_port: bound_tcp_port,
            policy: RwLock::new(initial_policy),
            trust_store,
            address_book,
            peers: Arc::new(Mutex::new(HashMap::new())),
            dial_locks: Mutex::new(HashMap::new()),
            next_gen: Arc::new(Mutex::new(0)),
            discovery: RwLock::new(None),
            discovery_tasks: tokio::sync::Mutex::new(Vec::new()),
            mailbox: tokio::sync::Mutex::new(None),
            mailbox_task: tokio::sync::Mutex::new(None),
            event_tx,
            shutdown_tx,
        });

        // 1. Spawn dual-stack authenticated TCP acceptor (handles both LAN and Overlay).
        let node_tcp = Arc::clone(&node);
        let mut tcp_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tcp_shutdown.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp_stream, remote_addr)) = accepted else { continue };
                        let n = Arc::clone(&node_tcp);
                        tokio::spawn(async move {
                            n.handle_inbound_tcp(tcp_stream, remote_addr).await;
                        });
                    }
                }
            }
        });

        // 2. Start discovery (LAN + optional Overlay broadcasts) if enabled.
        node.reload_discovery().await?;

        // 3. Start standby WAN mailbox if WAN is enabled and Full-trust peers exist.
        node.sync_mailbox_state().await;

        Ok((node, event_rx))
    }

    /// Local cryptographic identity (Ed25519).
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Local canonical `sha256:<hex>` fingerprint.
    pub fn fingerprint(&self) -> &str {
        &self.identity.fingerprint
    }

    /// Bound TCP listener port.
    pub fn tcp_port(&self) -> u16 {
        self.tcp_port
    }

    /// Grant or update trust for a peer (R8: LOCAL user decision only).
    ///
    /// Persists `trust_store.json`, starts the standby WAN mailbox if needed,
    /// and returns the canonical `sha256:<hex>` fingerprint.
    pub async fn set_trust(
        self: &Arc<Self>,
        name: &str,
        public_key: &[u8],
        level: TrustLevel,
    ) -> Result<String, NodeError> {
        if public_key.len() != 32 {
            return Err(NodeError::InvalidArgument(
                "peer public key must be 32 bytes".into(),
            ));
        }
        let fp = trust_fingerprint(public_key);
        let entry = TrustedDevice {
            device_id: format!("node_{}", &fp[7..15]),
            name: name.to_string(),
            public_key: public_key.to_vec(),
            fingerprint: fp.clone(),
            level,
            pinned_at_ms: now_ms(),
        };
        {
            let mut store = self.trust_store.lock().unwrap();
            store.trust_device(entry);
            save_trust_store(&self.config.data_dir, &store)?;
        }

        if level == TrustLevel::Full {
            self.sync_mailbox_state().await;
            let n = Arc::clone(self);
            let fp_bg = fp.clone();
            tokio::spawn(async move {
                let _ = n.connect_peer(&fp_bg).await;
            });
        } else {
            self.disconnect_peer(&fp);
            self.sync_mailbox_state().await;
        }
        self.emit_peer_snapshot(&fp).await;
        Ok(fp)
    }

    /// Revoke trust for `fingerprint` (R8: LOCAL user decision only).
    ///
    /// Immediately terminates any active session for that peer and removes
    /// stored addresses.
    pub async fn revoke_trust(self: &Arc<Self>, fingerprint: &str) -> Result<bool, NodeError> {
        let removed = {
            let mut store = self.trust_store.lock().unwrap();
            let r = store.remove(fingerprint);
            if r {
                save_trust_store(&self.config.data_dir, &store)?;
            }
            r
        };
        self.disconnect_peer(fingerprint);
        self.address_book.lock().unwrap().remove(fingerprint);
        self.sync_mailbox_state().await;
        self.emit_peer_snapshot(fingerprint).await;
        Ok(removed)
    }

    /// Record known LAN/Overlay addresses for a peer explicitly (e.g. from a
    /// scanned QR invite or static address override).
    pub fn add_peer_addresses(
        &self,
        fingerprint: &str,
        lan_addrs: &[String],
        overlay_addrs: &[String],
        tcp_port: u16,
    ) {
        let mut book = self.address_book.lock().unwrap();
        for lan in lan_addrs {
            book.record_lan(fingerprint, lan, tcp_port);
        }
        if !overlay_addrs.is_empty() {
            book.record_overlay(fingerprint, overlay_addrs, tcp_port);
        }
    }

    /// Update transport policy at runtime (takes effect immediately, no restart).
    pub async fn update_transport_policy(
        self: &Arc<Self>,
        policy: NodeTransportPolicy,
    ) -> Result<(), NodeError> {
        *self.policy.write().await = policy;
        self.reload_discovery().await?;
        self.sync_mailbox_state().await;
        Ok(())
    }

    /// Notify the node that OS network connectivity changed (Wi-Fi ↔ cellular,
    /// VPN toggled, or OS wake). Refreshes discovery, wakes the standby
    /// mailbox, and triggers automatic reconnection for disconnected Full-trust peers.
    pub async fn notify_network_changed(self: &Arc<Self>) {
        if let Some(mb) = self.mailbox.lock().await.as_ref() {
            mb.notify_network_changed();
        }
        if let Err(e) = self.reload_discovery().await {
            warn!("discovery reload after network change failed: {e}");
        }
        let full_peers = self.full_trust_fingerprints();
        for fp in full_peers {
            if !self.is_connected(&fp) {
                let n = Arc::clone(self);
                tokio::spawn(async move {
                    let _ = n.connect_peer(&fp).await;
                });
            }
        }
    }

    /// Establish a session with a locally Full-trusted peer across three tiers:
    /// **LAN → Overlay VPN → WAN (Mailbox Knock + STUN / Relay)**.
    pub async fn connect_peer(self: &Arc<Self>, fingerprint: &str) -> Result<NodeRoute, NodeError> {
        // Single-flight per peer: concurrent callers (e.g. discovery + send)
        // share one dial attempt instead of racing duplicate TCP handshakes.
        let dial_lock = {
            let mut map = self.dial_locks.lock().unwrap();
            Arc::clone(
                map.entry(fingerprint.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _dial_guard = dial_lock.lock().await;

        if let Some(route) = self.current_route(fingerprint) {
            if route != NodeRoute::Offline {
                return Ok(route);
            }
        }
        let peer_pk = self
            .full_trust_public_key(fingerprint)
            .ok_or_else(|| NodeError::NotTrusted(fingerprint.to_string()))?;
        let policy = self.policy.read().await.clone();
        let saved = self.address_book.lock().unwrap().get(fingerprint).cloned();
        let mut errors = Vec::new();

        // Tier 1: Physical LAN
        if policy.enable_lan {
            if let Some(ref addrs) = saved {
                if !addrs.lan_addrs.is_empty() && addrs.tcp_port > 0 {
                    match tokio::time::timeout(
                        LAN_DIAL_BUDGET,
                        connect_secure_raced(
                            addrs.lan_addrs.clone(),
                            addrs.tcp_port,
                            self.identity_seed.as_slice(),
                            &peer_pk,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => {
                            let route = self
                                .install_stream(fingerprint, stream, NodeRoute::LanDirect, true)
                                .await;
                            return Ok(route);
                        }
                        Ok(Err(e)) => errors.push(format!("lan: {e}")),
                        Err(_) => errors.push("lan: timed out".into()),
                    }
                }
            }
        }

        // Tier 2: Overlay VPN (ZeroTier / Tailscale / WireGuard unicast)
        if policy.enable_overlay {
            if let Some(ref addrs) = saved {
                if !addrs.overlay_addrs.is_empty() && addrs.tcp_port > 0 {
                    match tokio::time::timeout(
                        OVERLAY_DIAL_BUDGET,
                        connect_secure_raced(
                            addrs.overlay_addrs.clone(),
                            addrs.tcp_port,
                            self.identity_seed.as_slice(),
                            &peer_pk,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => {
                            let route = self
                                .install_stream(fingerprint, stream, NodeRoute::OverlayDirect, true)
                                .await;
                            return Ok(route);
                        }
                        Ok(Err(e)) => errors.push(format!("overlay: {e}")),
                        Err(_) => errors.push("overlay: timed out".into()),
                    }
                }
            }
        }

        // Tier 3: WAN auto-wakeup (Mailbox Knock -> Rendezvous Punch / Relay)
        if policy.wan.enabled && !policy.wan.signaling_endpoint.trim().is_empty() {
            match self
                .connect_wan_with_knock(fingerprint, &peer_pk, &policy.wan)
                .await
            {
                Ok(route) => return Ok(route),
                Err(e) => errors.push(format!("wan: {e}")),
            }
        }

        Err(NodeError::Unreachable(if errors.is_empty() {
            "no route addresses or WAN enabled".into()
        } else {
            errors.join("; ")
        }))
    }

    /// Send an application payload to a Full-trust peer.
    ///
    /// If the peer is currently disconnected, automatically attempts
    /// [`Self::connect_peer`] (LAN → Overlay → WAN) before sending.
    pub async fn send(
        self: &Arc<Self>,
        fingerprint: &str,
        payload: &[u8],
    ) -> Result<NodeRoute, NodeError> {
        let mut tx_and_route = self.outbound_channel(fingerprint);
        if tx_and_route.is_none() {
            self.connect_peer(fingerprint).await?;
            tx_and_route = self.outbound_channel(fingerprint);
        }
        let Some((tx, route)) = tx_and_route else {
            return Err(NodeError::SendFailed("peer session closed".into()));
        };
        let mut framed = Vec::with_capacity(1 + payload.len());
        framed.push(TAG_APP_MESSAGE);
        framed.extend_from_slice(payload);
        tx.send(framed)
            .await
            .map_err(|_| NodeError::SendFailed("peer outbound queue closed".into()))?;
        Ok(route)
    }

    /// Snapshot of all locally trusted peers and their live route status.
    pub async fn peers(&self) -> Vec<NodePeerSnapshot> {
        let entries = self.trust_store.lock().unwrap().entries().to_vec();
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            out.push(self.build_snapshot(&entry.fingerprint, Some(&entry)));
        }
        out
    }

    /// Gracefully shut down discovery, standby mailbox, and active peer sessions.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut tasks = self.discovery_tasks.lock().await;
        for h in tasks.drain(..) {
            h.abort();
            let _ = h.await;
        }
        *self.discovery.write().await = None;
        if let Some(mb) = self.mailbox.lock().await.take() {
            mb.shutdown().await;
        }
        if let Some(h) = self.mailbox_task.lock().await.take() {
            h.abort();
            let _ = h.await;
        }
        let active: Vec<watch::Sender<bool>> = self
            .peers
            .lock()
            .unwrap()
            .drain()
            .map(|(_, p)| p.kick_tx)
            .collect();
        for kick in active {
            let _ = kick.send(true);
        }
    }

    // ---- Internal orchestration ---------------------------------------------

    fn full_trust_fingerprints(&self) -> Vec<String> {
        self.trust_store
            .lock()
            .unwrap()
            .entries()
            .iter()
            .filter(|d| d.level == TrustLevel::Full)
            .map(|d| d.fingerprint.clone())
            .collect()
    }

    fn full_trust_public_key(&self, fingerprint: &str) -> Option<[u8; 32]> {
        self.trust_store
            .lock()
            .unwrap()
            .entries()
            .iter()
            .find(|d| d.fingerprint == fingerprint && d.level == TrustLevel::Full)
            .and_then(|d| d.public_key.as_slice().try_into().ok())
    }

    fn is_connected(&self, fingerprint: &str) -> bool {
        self.peers.lock().unwrap().contains_key(fingerprint)
    }

    fn current_route(&self, fingerprint: &str) -> Option<NodeRoute> {
        self.peers.lock().unwrap().get(fingerprint).map(|p| p.route)
    }

    fn outbound_channel(&self, fingerprint: &str) -> Option<(mpsc::Sender<Vec<u8>>, NodeRoute)> {
        self.peers
            .lock()
            .unwrap()
            .get(fingerprint)
            .map(|p| (p.outbound_tx.clone(), p.route))
    }

    fn disconnect_peer(&self, fingerprint: &str) {
        if let Some(old) = self.peers.lock().unwrap().remove(fingerprint) {
            let _ = old.kick_tx.send(true);
        }
    }

    async fn reload_discovery(self: &Arc<Self>) -> Result<(), NodeError> {
        let policy = self.policy.read().await.clone();
        let mut tasks = self.discovery_tasks.lock().await;
        for h in tasks.drain(..) {
            h.abort();
            let _ = h.await;
        }
        *self.discovery.write().await = None;

        if !policy.enable_lan && !policy.enable_overlay {
            return Ok(());
        }

        let mut dcfg = DiscoveryConfig {
            allow_ephemeral_fallback: true,
            listen_port: self.config.discovery_port,
            broadcast_port: self.config.discovery_port,
            product_filter: if self.config.product.is_empty() {
                None
            } else {
                Some(vec![self.config.product.clone()])
            },
            ..Default::default()
        };
        dcfg.self_profile.node_id = format!("node_{}", &self.identity.fingerprint[7..15]);
        dcfg.self_profile.name = self.config.device_name.clone();
        dcfg.self_profile.tcp_port = self.tcp_port;
        dcfg.self_profile.product = Some(self.config.product.clone());
        dcfg.self_profile.public_key = Some(self.my_public_key.to_vec());

        if policy.enable_overlay && self.config.discovery_port > 0 {
            if let Ok(bcasts) = luciola_net::overlay_broadcast_addresses() {
                for bcast in bcasts {
                    let target = (bcast, self.config.discovery_port);
                    if !dcfg.manual_peers.contains(&target) {
                        dcfg.manual_peers.push(target);
                    }
                }
            }
        }

        let engine = DiscoveryEngine::bind(dcfg).await?;
        *self.discovery.write().await = Some(Arc::clone(&engine));
        let mut handles = Arc::clone(&engine).spawn_tracked();
        let mut sub = engine.subscribe();
        let node = Arc::clone(self);
        handles.push(tokio::spawn(async move {
            while let Ok(ev) = sub.recv().await {
                if let PeerEvent::Found(peer) | PeerEvent::Updated(peer) = ev {
                    node.on_discovered_peer(peer).await;
                }
            }
        }));
        *tasks = handles;
        engine.announce().await;
        Ok(())
    }

    async fn on_discovered_peer(self: &Arc<Self>, peer: crate::registry::PeerRecord) {
        let Some(pk_bytes) = peer.public_key.as_deref() else {
            return;
        };
        if pk_bytes.len() != 32 {
            return;
        }
        let fp = trust_fingerprint(pk_bytes);
        let Some(peer_pk) = self.full_trust_public_key(&fp) else {
            return;
        };

        let is_overlay = luciola_ip::is_overlay_address(&peer.ip)
            || luciola_net::collect_overlay_addresses()
                .map(|locals| same_subnet_guess(&peer.ip, &locals))
                .unwrap_or(false);
        let route = if is_overlay {
            NodeRoute::OverlayDirect
        } else {
            NodeRoute::LanDirect
        };

        {
            let mut book = self.address_book.lock().unwrap();
            if is_overlay {
                book.record_overlay(&fp, std::slice::from_ref(&peer.ip), peer.tcp_port);
            } else {
                book.record_lan(&fp, &peer.ip, peer.tcp_port);
            }
        }

        // Only dial if we are not connected or can upgrade to a higher-priority route.
        let current_rank = self.current_route(&fp).map(NodeRoute::rank).unwrap_or(0);
        if current_rank >= route.rank() || peer.tcp_port == 0 {
            return;
        }
        // Deterministic tie-break for simultaneous discovery unless upgrading an active WAN link.
        if current_rank == 0 && self.my_public_key > peer_pk {
            return;
        }

        let n = Arc::clone(self);
        let ip = peer.ip.clone();
        let port = peer.tcp_port;
        tokio::spawn(async move {
            if let Ok(Ok(stream)) = tokio::time::timeout(
                LAN_DIAL_BUDGET,
                connect_secure_raced(vec![ip], port, n.identity_seed.as_slice(), &peer_pk),
            )
            .await
            {
                let _ = n.install_stream(&fp, stream, route, true).await;
            }
        });
    }

    async fn handle_inbound_tcp(
        self: &Arc<Self>,
        stream: tokio::net::TcpStream,
        remote_addr: SocketAddr,
    ) {
        let trust = Arc::clone(&self.trust_store);
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            secure_handshake_server_with_policy(
                stream,
                remote_addr,
                self.identity_seed.as_slice(),
                move |pk| trust.lock().unwrap().level_of(pk) == Some(TrustLevel::Full),
            ),
        )
        .await;

        let Ok(Ok(secure)) = res else {
            return;
        };
        if secure.peer_public_key.len() != 32 {
            return;
        }
        let fp = trust_fingerprint(&secure.peer_public_key);
        let ip_str = remote_addr.ip().to_string();
        let is_overlay = luciola_ip::is_overlay_address(&ip_str)
            || luciola_net::collect_overlay_addresses()
                .map(|locals| same_subnet_guess(&ip_str, &locals))
                .unwrap_or(false);
        let route = if is_overlay {
            NodeRoute::OverlayDirect
        } else {
            NodeRoute::LanDirect
        };
        let _ = self.install_stream(&fp, secure, route, false).await;
    }

    async fn sync_mailbox_state(self: &Arc<Self>) {
        let policy = self.policy.read().await.clone();
        let has_full_peers = !self.full_trust_fingerprints().is_empty();
        let should_run = policy.wan.enabled
            && !policy.wan.signaling_endpoint.trim().is_empty()
            && has_full_peers;

        let mut mb_slot = self.mailbox.lock().await;
        let mut task_slot = self.mailbox_task.lock().await;

        if !should_run {
            if let Some(mb) = mb_slot.take() {
                mb.shutdown().await;
            }
            if let Some(h) = task_slot.take() {
                h.abort();
                let _ = h.await;
            }
            return;
        }

        if mb_slot.is_some() {
            return;
        }

        let trust = Arc::clone(&self.trust_store);
        let (handle, mut knocks) = MailboxHandle::spawn(
            MailboxConfig {
                signaling_endpoint: policy.wan.signaling_endpoint.clone(),
                identity_seed: self.identity_seed.clone(),
                my_public_key: self.my_public_key,
                proxy: policy.wan.proxy.clone(),
            },
            move |pk| trust.lock().unwrap().level_of(pk) == Some(TrustLevel::Full),
        );
        let node = Arc::clone(self);
        let task = tokio::spawn(async move {
            while let Some(knock) = knocks.recv().await {
                let n = Arc::clone(&node);
                tokio::spawn(async move {
                    n.handle_incoming_knock(knock).await;
                });
            }
        });
        *mb_slot = Some(handle);
        *task_slot = Some(task);
    }

    async fn handle_incoming_knock(self: &Arc<Self>, knock: IncomingKnock) {
        let policy = self.policy.read().await.clone();
        if !policy.wan.enabled || policy.wan.signaling_endpoint.trim().is_empty() {
            return;
        }
        // Re-verify Full trust locally (R8) before touching any WAN room.
        if self
            .full_trust_public_key(&knock.from_fingerprint)
            .is_none()
        {
            return;
        }
        let Ok(psk) = derive_wan_link_psk(self.identity_seed.as_slice(), &knock.from_public_key)
        else {
            return;
        };
        let cfg = WanConfig {
            signaling_endpoint: policy.wan.signaling_endpoint,
            room: knock.room,
            epoch: knock.epoch,
            psk: Zeroizing::new(psk.to_vec()),
            identity_seed: *self.identity_seed,
            my_public_key: self.my_public_key,
            peer_public_key: knock.from_public_key,
            relay: RelayConfig {
                allow_wan_signaling: true,
                allow_relay: policy.wan.allow_relay,
                connection_timeout_ms: 15_000,
                ..Default::default()
            },
            punch_timeout: Duration::from_secs(8),
            enable_hole_punching: policy.wan.enable_hole_punching,
            tcp_port: self.tcp_port,
            progressive: false,
            proxy: policy.wan.proxy,
            ..Default::default()
        };
        match tokio::time::timeout(WAN_CONNECT_TIMEOUT, connect_wan(cfg)).await {
            Ok(Ok(stream)) => {
                let route = route_for_channel(stream.channel_type());
                info!(
                    peer = %knock.from_fingerprint,
                    route = route.as_str(),
                    "standby mailbox wakeup established automatic WAN session"
                );
                let _ = self
                    .install_stream(&knock.from_fingerprint, stream, route, false)
                    .await;
            }
            Ok(Err(e)) => {
                debug!(peer = %knock.from_fingerprint, error = %e, "mailbox wakeup connect_wan failed");
            }
            Err(_) => {
                debug!(peer = %knock.from_fingerprint, "mailbox wakeup connect_wan timed out");
            }
        }
    }

    async fn connect_wan_with_knock(
        self: &Arc<Self>,
        fingerprint: &str,
        peer_pk: &[u8; 32],
        wan: &NodeWanPolicy,
    ) -> Result<NodeRoute, String> {
        let psk = derive_wan_link_psk(self.identity_seed.as_slice(), peer_pk)
            .map_err(|e| e.to_string())?;
        let epoch = current_epoch();
        let room = derive_rendezvous_room_id_flexible(
            &self.my_public_key,
            peer_pk,
            Some(&psk),
            Some(epoch),
        );

        // Wake the peer's standby mailbox (best-effort: even if an older server
        // doesn't implement /knock yet, we still proceed to connect_wan).
        let effective_epoch = match send_knock(
            &wan.signaling_endpoint,
            &self.identity_seed,
            &self.my_public_key,
            peer_pk,
            &room,
            epoch,
            Duration::from_secs(6),
            wan.proxy.as_deref(),
        )
        .await
        {
            Ok(outcome) => outcome.server_epoch.unwrap_or(epoch),
            Err(e) => {
                debug!(peer = %fingerprint, error = %e, "mailbox knock did not complete; proceeding with direct rendezvous");
                epoch
            }
        };
        let effective_room = if effective_epoch == epoch {
            room
        } else {
            derive_rendezvous_room_id_flexible(
                &self.my_public_key,
                peer_pk,
                Some(&psk),
                Some(effective_epoch),
            )
        };

        let cfg = WanConfig {
            signaling_endpoint: wan.signaling_endpoint.clone(),
            room: effective_room,
            epoch: effective_epoch,
            psk: Zeroizing::new(psk.to_vec()),
            identity_seed: *self.identity_seed,
            my_public_key: self.my_public_key,
            peer_public_key: *peer_pk,
            relay: RelayConfig {
                allow_wan_signaling: true,
                allow_relay: wan.allow_relay,
                connection_timeout_ms: 15_000,
                ..Default::default()
            },
            punch_timeout: Duration::from_secs(8),
            enable_hole_punching: wan.enable_hole_punching,
            tcp_port: self.tcp_port,
            progressive: false,
            proxy: wan.proxy.clone(),
            ..Default::default()
        };

        let stream = tokio::time::timeout(WAN_CONNECT_TIMEOUT, connect_wan(cfg))
            .await
            .map_err(|_| "WAN rendezvous timed out".to_string())?
            .map_err(|e| e.to_string())?;
        let route = route_for_channel(stream.channel_type());
        Ok(self.install_stream(fingerprint, stream, route, true).await)
    }

    async fn install_stream(
        self: &Arc<Self>,
        fingerprint: &str,
        stream: SecureStream,
        route: NodeRoute,
        is_outbound: bool,
    ) -> NodeRoute {
        let gen = {
            let mut g = self.next_gen.lock().unwrap();
            *g = g.wrapping_add(1);
            *g
        };

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE_CAP);
        let (kick_tx, mut kick_rx) = watch::channel(false);

        // Replace an existing session only if the new route has strictly higher
        // priority, or on equal rank when not in a simultaneous-dial race.
        // During a simultaneous mutual dial (< 2s apart, opposite directions),
        // both sides apply the same deterministic tie-breaker (smaller
        // fingerprint keeps its outbound stream) so they never cross-kick.
        let now = Instant::now();
        let prefer_outbound = self.identity.fingerprint.as_str() < fingerprint;
        let previous_kick = {
            let mut peers = self.peers.lock().unwrap();
            if let Some(existing) = peers.get(fingerprint) {
                if existing.route.rank() > route.rank() {
                    let existing_route = existing.route;
                    drop(peers);
                    drop(stream);
                    return existing_route;
                }
                if existing.route.rank() == route.rank()
                    && existing.is_outbound != is_outbound
                    && now.duration_since(existing.established_at) < Duration::from_secs(2)
                    && existing.is_outbound == prefer_outbound
                {
                    let existing_route = existing.route;
                    drop(peers);
                    drop(stream);
                    return existing_route;
                }
            }
            peers
                .insert(
                    fingerprint.to_string(),
                    ActivePeer {
                        generation: gen,
                        route,
                        is_outbound,
                        established_at: now,
                        outbound_tx: outbound_tx.clone(),
                        kick_tx,
                    },
                )
                .map(|old| old.kick_tx)
        };
        if let Some(old_kick) = previous_kick {
            let _ = old_kick.send(true);
        }

        // Automatically exchange our Overlay VPN unicast IPs over the encrypted link.
        let hello = NodeHello {
            name: self.config.device_name.clone(),
            tcp_port: self.tcp_port,
            overlay_addrs: luciola_net::collect_overlay_addresses().unwrap_or_default(),
        };
        if let Ok(json) = serde_json::to_vec(&hello) {
            let mut frame = Vec::with_capacity(1 + json.len());
            frame.push(TAG_INTERNAL_HELLO);
            frame.extend_from_slice(&json);
            let _ = outbound_tx.try_send(frame);
        }

        let (mut recv_half, mut send_half) = stream.into_split();
        let node = Arc::clone(self);
        let fp = fingerprint.to_string();

        tokio::spawn(async move {
            let mut buf = Vec::new();
            loop {
                tokio::select! {
                    _ = kick_rx.changed() => break,
                    out = outbound_rx.recv() => {
                        let Some(frame) = out else { break };
                        if send_half.send(&frame).await.is_err() {
                            break;
                        }
                    }
                    inc = recv_half.recv(&mut buf) => {
                        match inc {
                            Ok(()) => {
                                if let Some((&tag, body)) = buf.split_first() {
                                    match tag {
                                        TAG_APP_MESSAGE => {
                                            let _ = node.event_tx.send(NodeEvent::Message {
                                                fingerprint: fp.clone(),
                                                route,
                                                payload: body.to_vec(),
                                            }).await;
                                        }
                                        TAG_INTERNAL_HELLO => {
                                            if let Ok(peer_hello) = serde_json::from_slice::<NodeHello>(body) {
                                                node.address_book.lock().unwrap().record_overlay(
                                                    &fp,
                                                    &peer_hello.overlay_addrs,
                                                    peer_hello.tcp_port,
                                                );
                                                node.emit_peer_snapshot(&fp).await;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            let _ = send_half.shutdown().await;
            let removed = {
                let mut peers = node.peers.lock().unwrap();
                if peers.get(&fp).is_some_and(|p| p.generation == gen) {
                    peers.remove(&fp);
                    true
                } else {
                    false
                }
            };
            if removed {
                node.emit_peer_snapshot(&fp).await;
            }
        });

        self.emit_peer_snapshot(fingerprint).await;
        route
    }

    fn build_snapshot(&self, fingerprint: &str, entry: Option<&TrustedDevice>) -> NodePeerSnapshot {
        let route = self
            .current_route(fingerprint)
            .unwrap_or(NodeRoute::Offline);
        let addrs = self
            .address_book
            .lock()
            .unwrap()
            .get(fingerprint)
            .cloned()
            .unwrap_or_default();
        NodePeerSnapshot {
            fingerprint: fingerprint.to_string(),
            name: entry.map(|e| e.name.clone()).unwrap_or_default(),
            trust_level: entry.map(|e| e.level),
            route,
            connected: route != NodeRoute::Offline,
            lan_addrs: addrs.lan_addrs,
            overlay_addrs: addrs.overlay_addrs,
            last_seen_ms: addrs.updated_ms,
        }
    }

    async fn emit_peer_snapshot(&self, fingerprint: &str) {
        let entry = self
            .trust_store
            .lock()
            .unwrap()
            .entries()
            .iter()
            .find(|d| d.fingerprint == fingerprint)
            .cloned();
        let snap = self.build_snapshot(fingerprint, entry.as_ref());
        let _ = self.event_tx.send(NodeEvent::PeerChanged(snap)).await;
    }
}

fn route_for_channel(ch: ChannelType) -> NodeRoute {
    match ch {
        ChannelType::LanDirect | ChannelType::UsbAdbDirect => NodeRoute::LanDirect,
        ChannelType::HolePunchedDirect => NodeRoute::WanHolePunched,
        ChannelType::RelayForwarded => NodeRoute::WanRelay,
    }
}

fn same_subnet_guess(peer_ip: &str, local_overlay_ips: &[String]) -> bool {
    let Ok(std::net::IpAddr::V4(p)) = peer_ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    let po = p.octets();
    local_overlay_ips.iter().any(|local| {
        if let Ok(std::net::IpAddr::V4(l)) = local.parse::<std::net::IpAddr>() {
            let lo = l.octets();
            po[0] == lo[0] && po[1] == lo[1]
        } else {
            false
        }
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn load_or_create_identity(data_dir: &Path) -> Result<DeviceIdentity, std::io::Error> {
    let path = data_dir.join("identity.seed");
    if path.exists() {
        let seed = fs::read(&path)?;
        if seed.len() == 32 {
            return Ok(identity_from_seed(&seed));
        }
    }
    let id = generate_identity();
    fs::write(&path, &id.seed)?;
    Ok(id)
}

fn load_or_create_trust_store(data_dir: &Path) -> TrustStore {
    let path = data_dir.join("trust_store.json");
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| TrustStore::from_json(&s).ok())
        .unwrap_or_default()
}

fn save_trust_store(data_dir: &Path, store: &TrustStore) -> Result<(), std::io::Error> {
    let path = data_dir.join("trust_store.json");
    let json = store
        .to_json()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json.as_bytes())?;
    fs::rename(&tmp, &path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_ranking_upgrades_wan_and_overlay_to_lan() {
        assert!(NodeRoute::LanDirect.rank() > NodeRoute::OverlayDirect.rank());
        assert!(NodeRoute::OverlayDirect.rank() > NodeRoute::WanHolePunched.rank());
        assert!(NodeRoute::WanHolePunched.rank() > NodeRoute::WanRelay.rank());
        assert!(NodeRoute::WanRelay.rank() > NodeRoute::Offline.rank());
    }

    #[test]
    fn peer_address_book_keeps_lan_and_overlay_separate_across_reload() {
        let dir = std::env::temp_dir().join(format!("luciola-addrbook-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fp = format!("sha256:{}", "ab".repeat(32));
        let mut book = PeerAddressBook::load(&dir);
        book.record_overlay(&fp, &["172.26.115.93".to_string()], 17889);
        book.record_lan(&fp, "192.168.1.24", 17889);

        let reloaded = PeerAddressBook::load(&dir);
        let entry = reloaded.get(&fp).expect("persisted peer");
        assert_eq!(entry.lan_addrs, vec!["192.168.1.24"]);
        assert_eq!(entry.overlay_addrs, vec!["172.26.115.93"]);
        assert_eq!(entry.tcp_port, 17889);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn two_nodes_connect_over_overlay_or_lan_and_exchange_messages() {
        let dir_a = std::env::temp_dir().join(format!("luciola-node-a-{}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("luciola-node-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);

        let (node_a, mut rx_a) = LuciolaNode::start(NodeConfig {
            product: "TestApp".into(),
            device_name: "HomeMac".into(),
            data_dir: dir_a.clone(),
            discovery_port: 0,
            tcp_port: 0,
            transport: NodeTransportPolicy::lan_only(),
        })
        .await
        .unwrap();

        let (node_b, mut rx_b) = LuciolaNode::start(NodeConfig {
            product: "TestApp".into(),
            device_name: "Phone".into(),
            data_dir: dir_b.clone(),
            discovery_port: 0,
            tcp_port: 0,
            transport: NodeTransportPolicy::lan_only(),
        })
        .await
        .unwrap();

        let fp_a = node_a.fingerprint().to_string();
        let fp_b = node_b.fingerprint().to_string();

        // Mutual Full trust (R8 local approval).
        node_a
            .set_trust("Phone", &node_b.identity().public_key, TrustLevel::Full)
            .await
            .unwrap();
        node_b
            .set_trust("HomeMac", &node_a.identity().public_key, TrustLevel::Full)
            .await
            .unwrap();

        // Seed loopback address as if discovered on LAN.
        node_b.add_peer_addresses(&fp_a, &["127.0.0.1".into()], &[], node_a.tcp_port());

        // Phone sends a message — node_b automatically dials, connects, and sends!
        let route = node_b.send(&fp_a, b"ping-from-phone").await.unwrap();
        assert_eq!(route, NodeRoute::LanDirect);

        let msg = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = rx_a.recv().await {
                if let NodeEvent::Message {
                    fingerprint,
                    payload,
                    ..
                } = ev
                {
                    return (fingerprint, payload);
                }
            }
            panic!("channel closed");
        })
        .await
        .expect("home must receive message");
        assert_eq!(msg.0, fp_b);
        assert_eq!(msg.1, b"ping-from-phone");

        // Reply in the opposite direction reuses the same established session.
        node_a.send(&fp_b, b"pong-from-home").await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = rx_b.recv().await {
                if let NodeEvent::Message { payload, .. } = ev {
                    return payload;
                }
            }
            panic!("channel closed");
        })
        .await
        .expect("phone must receive reply");
        assert_eq!(reply, b"pong-from-home");

        node_a.shutdown().await;
        node_b.shutdown().await;
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }
}
