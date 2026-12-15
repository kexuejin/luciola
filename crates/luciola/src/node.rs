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
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, watch, Notify, RwLock};
use tracing::{info, warn};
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
use crate::wan::wake::{SleepWakeDetector, WAKE_CHECK_INTERVAL, WAKE_PROBE_TIMEOUT};
use crate::wan::{connect_wan, current_epoch, WanConfig};
use luciola_proto::{ChannelType, RelayConfig};

/// Canonical production signaling endpoint (Cloudflare custom domain bound to the
/// luciola-signaling Worker). The workers.dev hostname is a legacy deployment
/// alias, not a fallback used by default.
pub const DEFAULT_SIGNALING_ENDPOINT: &str = "wss://relay.diyunc.cc/ws";

const TAG_APP_MESSAGE: u8 = 0x00;
const TAG_INTERNAL_HELLO: u8 = 0x01;
const TAG_STREAM_OPEN: u8 = 0x02;
const TAG_STREAM_DATA: u8 = 0x03;
const TAG_STREAM_FIN: u8 = 0x04;
const TAG_STREAM_RST: u8 = 0x05;
const TAG_STREAM_WINDOW: u8 = 0x06;
const TAG_INTERNAL_PING: u8 = 0x07;
const TAG_INTERNAL_PONG: u8 = 0x08;
const LAN_DIAL_BUDGET: Duration = Duration::from_millis(1_500);
const OVERLAY_DIAL_BUDGET: Duration = Duration::from_millis(2_500);
const WAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(35);
const SIMULTANEOUS_DIAL_WINDOW: Duration = Duration::from_secs(2);
const OUTBOUND_QUEUE_CAP: usize = 64;
const STREAM_MAX_CHUNK: usize = 256 * 1024;
const STREAM_INITIAL_WINDOW: usize = 4 * 1024 * 1024;
const STREAM_WINDOW_REFILL_THRESHOLD: usize = 1024 * 1024;
const STREAM_MAX_LABEL_BYTES: usize = 256;
const STREAM_MAX_CONCURRENT: usize = 64;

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
    /// Optional host-supplied 32-byte Ed25519 identity seed.
    ///
    /// When `Some`, the node adopts that identity without overwriting any
    /// `identity.seed` file in `data_dir` (allowing existing products to
    /// migrate to `LuciolaNode` while preserving every paired device's trust).
    /// When `None`, the node loads or creates `data_dir/identity.seed`.
    pub identity_seed: Option<Zeroizing<[u8; 32]>>,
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

/// A multiplexed, credit-flow-controlled full-duplex byte stream opened over a
/// [`LuciolaNode`] peer session (works identically over LAN, Overlay VPN, WAN
/// hole-punch, and WAN relay, with O(1) RAM for multi-GiB transfers).
pub struct NodeStream {
    peer_fingerprint: String,
    route: NodeRoute,
    label: String,
    stream_id: u32,
    is_initiator: bool,
    io: tokio::io::DuplexStream,
}

impl std::fmt::Debug for NodeStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeStream")
            .field("peer_fingerprint", &self.peer_fingerprint)
            .field("route", &self.route)
            .field("label", &self.label)
            .field("stream_id", &self.stream_id)
            .field("is_initiator", &self.is_initiator)
            .finish()
    }
}

impl NodeStream {
    /// Verified `sha256:<hex>` fingerprint of the remote peer.
    pub fn peer_fingerprint(&self) -> &str {
        &self.peer_fingerprint
    }

    /// Transport route the underlying session was established on.
    pub fn route(&self) -> NodeRoute {
        self.route
    }

    /// Application-defined stream label (e.g. `"wire"`, `"file"`, `"screen"`).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Multiplexed stream identifier unique within the peer session.
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// `true` for the side that called [`LuciolaNode::open_stream`]; `false`
    /// for the side that received [`NodeEvent::StreamOpened`].
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }
}

impl AsyncRead for NodeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for NodeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Events emitted by [`LuciolaNode`] to the embedding application.
#[derive(Debug)]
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
    /// A locally Full-trusted peer opened an inbound duplex byte stream.
    StreamOpened(NodeStream),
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
    #[serde(default)]
    supports_ping: bool,
}

struct StreamHandle {
    inbound_tx: Option<mpsc::Sender<Vec<u8>>>,
    inbound_bytes: Arc<AtomicUsize>,
    send_credit: Arc<AtomicUsize>,
    credit_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

struct ActivePeer {
    generation: u64,
    route: NodeRoute,
    is_outbound: bool,
    established_at: Instant,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    kick_tx: watch::Sender<bool>,
    streams: Arc<Mutex<HashMap<u32, StreamHandle>>>,
    next_stream_id: Arc<AtomicU32>,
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
    wake_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
}

impl LuciolaNode {
    /// Start a unified [`LuciolaNode`] with automatic LAN, Overlay, and WAN
    /// connectivity.
    pub async fn start(
        config: NodeConfig,
    ) -> Result<(Arc<Self>, mpsc::Receiver<NodeEvent>), NodeError> {
        fs::create_dir_all(&config.data_dir)?;
        let identity = match config.identity_seed.as_ref() {
            Some(seed) => identity_from_seed(seed.as_slice()),
            None => load_or_create_identity(&config.data_dir)?,
        };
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
        let (wake_tx, _) = watch::channel(0u64);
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
            wake_tx,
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

        // 4. Start OS sleep/wake clock-jump monitor so half-open LAN/Overlay/WAN
        //    sessions recover within WAKE_PROBE_TIMEOUT (~4s) after host resume.
        let node_wake = Arc::clone(&node);
        let mut wake_shutdown = shutdown_rx;
        tokio::spawn(async move {
            let mut detector = SleepWakeDetector::new();
            let mut tick = tokio::time::interval(WAKE_CHECK_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = wake_shutdown.changed() => break,
                    _ = tick.tick() => {
                        if let Some(gap) = detector.check(SystemTime::now(), Instant::now()) {
                            node_wake.handle_os_wake(gap).await;
                        }
                    }
                }
            }
        });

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
    /// VPN/ZeroTier toggled, or OS wake). Probes all active sessions with a
    /// short Ping/Pong deadline so half-open sockets tear down and reconnect
    /// quickly, refreshes discovery, wakes the standby mailbox, and triggers
    /// automatic reconnection (or higher-tier route upgrade) for Full-trust peers.
    pub async fn notify_network_changed(self: &Arc<Self>) {
        self.wake_tx.send_modify(|n| *n = n.wrapping_add(1));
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
            } else if let Some(cur) = self.current_route(&fp) {
                if cur.rank() < NodeRoute::LanDirect.rank() {
                    let n = Arc::clone(self);
                    tokio::spawn(async move {
                        n.try_upgrade_route(&fp).await;
                    });
                }
            }
        }
    }

    /// Best-effort non-disruptive upgrade from a lower-ranked active route
    /// (e.g. WAN Relay/HolePunch or Overlay) to LAN or Overlay using remembered
    /// addresses when the network changes.
    async fn try_upgrade_route(self: &Arc<Self>, fingerprint: &str) {
        let Some(current) = self.current_route(fingerprint) else {
            return;
        };
        let Some(peer_pk) = self.full_trust_public_key(fingerprint) else {
            return;
        };
        let policy = self.policy.read().await.clone();
        let Some(addrs) = self.address_book.lock().unwrap().get(fingerprint).cloned() else {
            return;
        };
        if addrs.tcp_port == 0 {
            return;
        }
        if policy.enable_lan
            && current.rank() < NodeRoute::LanDirect.rank()
            && !addrs.lan_addrs.is_empty()
        {
            if let Ok(Ok(stream)) = tokio::time::timeout(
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
                let _ = self
                    .install_stream(fingerprint, stream, NodeRoute::LanDirect, true)
                    .await;
                return;
            }
        }
        if policy.enable_overlay
            && current.rank() < NodeRoute::OverlayDirect.rank()
            && !addrs.overlay_addrs.is_empty()
        {
            if let Ok(Ok(stream)) = tokio::time::timeout(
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
                let _ = self
                    .install_stream(fingerprint, stream, NodeRoute::OverlayDirect, true)
                    .await;
            }
        }
    }

    /// Handle a detected OS sleep/wake clock jump: probe every live peer session
    /// with a 4-second Ping/Pong deadline, notify the embedding app, and refresh
    /// discovery, standby mailbox, and disconnected Full-trust peers.
    pub(crate) async fn handle_os_wake(self: &Arc<Self>, gap: Duration) {
        info!(
            sleep_gap_secs = gap.as_secs(),
            "OS sleep/wake detected on LuciolaNode; probing active sessions and refreshing network"
        );
        let _ = self
            .event_tx
            .send(NodeEvent::HealthChanged {
                code: "os_wake_detected".into(),
                detail: format!("host resumed after {}s sleep", gap.as_secs()),
            })
            .await;
        self.notify_network_changed().await;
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

    /// Open a multiplexed, credit-flow-controlled duplex byte stream to a
    /// locally Full-trusted peer.
    ///
    /// Automatically connects across **LAN → Overlay VPN → WAN (Mailbox Knock)**
    /// if the peer is currently offline.
    pub async fn open_stream(
        self: &Arc<Self>,
        fingerprint: &str,
        label: &str,
    ) -> Result<NodeStream, NodeError> {
        if label.len() > STREAM_MAX_LABEL_BYTES {
            return Err(NodeError::InvalidArgument(format!(
                "stream label exceeds {STREAM_MAX_LABEL_BYTES} bytes"
            )));
        }
        let mut peer_ctx = self.stream_peer_context(fingerprint);
        if peer_ctx.is_none() {
            self.connect_peer(fingerprint).await?;
            peer_ctx = self.stream_peer_context(fingerprint);
        }
        let Some((outbound_tx, route, streams, next_stream_id)) = peer_ctx else {
            return Err(NodeError::SendFailed("peer session closed".into()));
        };

        let stream_id = next_stream_id.fetch_add(2, Ordering::SeqCst);
        let stream = {
            let mut map = streams.lock().unwrap();
            if map.len() >= STREAM_MAX_CONCURRENT {
                return Err(NodeError::SendFailed(
                    "concurrent stream limit reached".into(),
                ));
            }
            let (node_stream, handle) = spawn_stream_pumps(
                fingerprint.to_string(),
                route,
                label.to_string(),
                stream_id,
                true,
                outbound_tx.clone(),
                Arc::clone(&streams),
            );
            map.insert(stream_id, handle);
            node_stream
        };

        let label_bytes = label.as_bytes();
        let mut open_frame = Vec::with_capacity(1 + 4 + 2 + label_bytes.len());
        open_frame.push(TAG_STREAM_OPEN);
        open_frame.extend_from_slice(&stream_id.to_be_bytes());
        open_frame.extend_from_slice(&(label_bytes.len() as u16).to_be_bytes());
        open_frame.extend_from_slice(label_bytes);
        if outbound_tx.send(open_frame).await.is_err() {
            if let Some(h) = streams.lock().unwrap().remove(&stream_id) {
                h.closed.store(true, Ordering::Release);
                h.credit_notify.notify_waiters();
            }
            return Err(NodeError::SendFailed("peer outbound queue closed".into()));
        }

        Ok(stream)
    }

    /// Current live route for a peer (`NodeRoute::Offline` when disconnected).
    pub fn peer_route(&self, fingerprint: &str) -> NodeRoute {
        self.current_route(fingerprint)
            .unwrap_or(NodeRoute::Offline)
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

    #[allow(clippy::type_complexity)]
    fn stream_peer_context(
        &self,
        fingerprint: &str,
    ) -> Option<(
        mpsc::Sender<Vec<u8>>,
        NodeRoute,
        Arc<Mutex<HashMap<u32, StreamHandle>>>,
        Arc<AtomicU32>,
    )> {
        self.peers.lock().unwrap().get(fingerprint).map(|p| {
            (
                p.outbound_tx.clone(),
                p.route,
                Arc::clone(&p.streams),
                Arc::clone(&p.next_stream_id),
            )
        })
    }

    fn disconnect_peer(&self, fingerprint: &str) {
        if let Some(old) = self.peers.lock().unwrap().remove(fingerprint) {
            let _ = old.kick_tx.send(true);
        }
    }

    fn spawn_reconnect(self: &Arc<Self>, fingerprint: String) {
        let n = Arc::clone(self);
        tokio::spawn(async move {
            let _ = n.connect_peer(&fingerprint).await;
        });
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
        info!(
            peer = %knock.from_fingerprint,
            epoch = knock.epoch,
            "received standby mailbox wakeup knock; dialing WAN rendezvous"
        );
        // Drop only a STALE WAN session (>= 2s old) before accepting a fresh
        // wakeup rendezvous. During a < 2s simultaneous mutual dial, keep the
        // freshly established WAN session alive and let `install_stream`'s
        // deterministic tie-breaker converge without kicking active streams.
        let drop_stale_wan = self
            .peers
            .lock()
            .unwrap()
            .get(&knock.from_fingerprint)
            .is_some_and(|p| should_drop_wan_on_knock(p.route, p.established_at.elapsed()));
        if drop_stale_wan {
            self.disconnect_peer(&knock.from_fingerprint);
        }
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
                connection_timeout_ms: 25_000,
                ..Default::default()
            },
            punch_timeout: Duration::from_secs(6),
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
                warn!(peer = %knock.from_fingerprint, error = %e, "mailbox wakeup connect_wan failed");
            }
            Err(_) => {
                warn!(peer = %knock.from_fingerprint, "mailbox wakeup connect_wan timed out");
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
        // Mint a fresh per-attempt 128-bit room id for knock-initiated WAN
        // rendezvous so rapid reconnects within the same 10-minute epoch never
        // collide with a half-open Durable Object socket (HTTP 409 Conflict).
        let mut room_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut room_bytes);
        let mut knock_room = String::with_capacity(32);
        for b in room_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut knock_room, "{b:02x}");
        }

        // Wake the peer's standby mailbox (best-effort: if an older server
        // doesn't implement /knock yet, fall back to the deterministic room).
        let (effective_room, effective_epoch) = match send_knock(
            &wan.signaling_endpoint,
            &self.identity_seed,
            &self.my_public_key,
            peer_pk,
            &knock_room,
            epoch,
            Duration::from_secs(8),
            wan.proxy.as_deref(),
        )
        .await
        {
            Ok(outcome) => {
                // Only switch epoch if send_knock retried past a ±1 skew;
                // otherwise keep the exact epoch sealed into KnockPayload.
                let sealed_epoch = match outcome.server_epoch {
                    Some(se) if se.abs_diff(epoch) > 1 => se,
                    _ => epoch,
                };
                (knock_room, sealed_epoch)
            }
            Err(e) => {
                warn!(peer = %fingerprint, error = %e, "mailbox knock did not complete; proceeding with direct rendezvous");
                let static_room = derive_rendezvous_room_id_flexible(
                    &self.my_public_key,
                    peer_pk,
                    Some(&psk),
                    Some(epoch),
                );
                (static_room, epoch)
            }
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
                connection_timeout_ms: 25_000,
                ..Default::default()
            },
            punch_timeout: Duration::from_secs(6),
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
        let streams: Arc<Mutex<HashMap<u32, StreamHandle>>> = Arc::new(Mutex::new(HashMap::new()));
        let first_stream_id = if self.identity.fingerprint.as_str() < fingerprint {
            2
        } else {
            1
        };
        let next_stream_id = Arc::new(AtomicU32::new(first_stream_id));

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
                    && now.duration_since(existing.established_at) < SIMULTANEOUS_DIAL_WINDOW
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
                        streams: Arc::clone(&streams),
                        next_stream_id,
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
            supports_ping: true,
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
        let outbound_for_streams = outbound_tx.clone();
        let mut wake_rx = self.wake_tx.subscribe();

        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut peer_supports_ping = false;
            let mut wake_probe_deadline: Option<tokio::time::Instant> = None;
            let mut wake_timed_out = false;
            loop {
                tokio::select! {
                    _ = kick_rx.changed() => break,
                    changed = wake_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        if peer_supports_ping {
                            match tokio::time::timeout(
                                WAKE_PROBE_TIMEOUT,
                                send_half.send(&[TAG_INTERNAL_PING]),
                            )
                            .await
                            {
                                Ok(Ok(())) => {
                                    wake_probe_deadline =
                                        Some(tokio::time::Instant::now() + WAKE_PROBE_TIMEOUT);
                                }
                                _ => {
                                    warn!(
                                        peer = %fp,
                                        route = route.as_str(),
                                        "peer session wake probe send failed; tearing down half-open session"
                                    );
                                    wake_timed_out = true;
                                    break;
                                }
                            }
                        }
                    }
                    _ = async {
                        if let Some(deadline) = wake_probe_deadline {
                            tokio::time::sleep_until(deadline).await;
                        }
                    }, if wake_probe_deadline.is_some() => {
                        warn!(
                            peer = %fp,
                            route = route.as_str(),
                            "peer session wake probe timed out; tearing down half-open session"
                        );
                        wake_timed_out = true;
                        break;
                    }
                    out = outbound_rx.recv() => {
                        let Some(frame) = out else { break };
                        if send_half.send(&frame).await.is_err() {
                            break;
                        }
                    }
                    inc = recv_half.recv(&mut buf) => {
                        match inc {
                            Ok(()) => {
                                wake_probe_deadline = None;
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
                                                peer_supports_ping = peer_hello.supports_ping;
                                                node.address_book.lock().unwrap().record_overlay(
                                                    &fp,
                                                    &peer_hello.overlay_addrs,
                                                    peer_hello.tcp_port,
                                                );
                                                node.emit_peer_snapshot(&fp).await;
                                            }
                                        }
                                        TAG_INTERNAL_PING => {
                                            let _ = outbound_for_streams.try_send(vec![TAG_INTERNAL_PONG]);
                                        }
                                        TAG_INTERNAL_PONG => {}
                                        TAG_STREAM_OPEN => {
                                            if body.len() >= 6 {
                                                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                                                let label_len = u16::from_be_bytes([body[4], body[5]]) as usize;
                                                if label_len <= STREAM_MAX_LABEL_BYTES && body.len() >= 6 + label_len {
                                                    let label = String::from_utf8_lossy(&body[6..6 + label_len]).into_owned();
                                                    let maybe_stream = {
                                                        let mut map = streams.lock().unwrap();
                                                        if map.len() < STREAM_MAX_CONCURRENT && !map.contains_key(&stream_id) {
                                                            let (ns, handle) = spawn_stream_pumps(
                                                                fp.clone(),
                                                                route,
                                                                label,
                                                                stream_id,
                                                                false,
                                                                outbound_for_streams.clone(),
                                                                Arc::clone(&streams),
                                                            );
                                                            map.insert(stream_id, handle);
                                                            Some(ns)
                                                        } else {
                                                            None
                                                        }
                                                    };
                                                    if let Some(ns) = maybe_stream {
                                                        let _ = node.event_tx.send(NodeEvent::StreamOpened(ns)).await;
                                                    } else {
                                                        let _ = outbound_for_streams.try_send(encode_stream_ctl(TAG_STREAM_RST, stream_id));
                                                    }
                                                }
                                            }
                                        }
                                        TAG_STREAM_DATA => {
                                            if body.len() >= 4 {
                                                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                                                let payload = &body[4..];
                                                let overflow = {
                                                    let mut map = streams.lock().unwrap();
                                                    if let Some(h) = map.get_mut(&stream_id) {
                                                        if let Some(ref tx) = h.inbound_tx {
                                                            let buffered = h
                                                                .inbound_bytes
                                                                .fetch_add(payload.len(), Ordering::AcqRel)
                                                                + payload.len();
                                                            if buffered > STREAM_INITIAL_WINDOW * 2 {
                                                                true
                                                            } else if tx.try_send(payload.to_vec()).is_err() {
                                                                h.inbound_bytes.fetch_sub(payload.len(), Ordering::AcqRel);
                                                                true
                                                            } else {
                                                                false
                                                            }
                                                        } else {
                                                            false
                                                        }
                                                    } else {
                                                        false
                                                    }
                                                };
                                                if overflow {
                                                    if let Some(h) = streams.lock().unwrap().remove(&stream_id) {
                                                        h.closed.store(true, Ordering::Release);
                                                        h.credit_notify.notify_waiters();
                                                    }
                                                    let _ = outbound_for_streams.try_send(encode_stream_ctl(TAG_STREAM_RST, stream_id));
                                                }
                                            }
                                        }
                                        TAG_STREAM_FIN => {
                                            if body.len() >= 4 {
                                                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                                                if let Some(h) = streams.lock().unwrap().get_mut(&stream_id) {
                                                    // Dropping inbound_tx closes the stream's read half with clean EOF
                                                    // while letting the local writer finish draining if still open.
                                                    h.inbound_tx = None;
                                                }
                                            }
                                        }
                                        TAG_STREAM_RST => {
                                            if body.len() >= 4 {
                                                let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                                                if let Some(h) = streams.lock().unwrap().remove(&stream_id) {
                                                    h.closed.store(true, Ordering::Release);
                                                    h.credit_notify.notify_waiters();
                                                }
                                            }
                                        }
                                        TAG_STREAM_WINDOW if body.len() >= 8 => {
                                            let stream_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                                            let credit = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) as usize;
                                            if let Some(h) = streams.lock().unwrap().get(&stream_id) {
                                                h.send_credit.fetch_add(credit, Ordering::AcqRel);
                                                h.credit_notify.notify_waiters();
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
            // Terminate every stream attached to this dead/superseded session.
            for (_, h) in streams.lock().unwrap().drain() {
                h.closed.store(true, Ordering::Release);
                h.credit_notify.notify_waiters();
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
                if wake_timed_out
                    && !*node.shutdown_tx.borrow()
                    && node.full_trust_public_key(&fp).is_some()
                {
                    node.spawn_reconnect(fp.clone());
                }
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

fn encode_stream_ctl(tag: u8, stream_id: u32) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5);
    frame.push(tag);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame
}

fn encode_stream_window(stream_id: u32, credit: u32) -> Vec<u8> {
    let mut frame = Vec::with_capacity(9);
    frame.push(TAG_STREAM_WINDOW);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&credit.to_be_bytes());
    frame
}

fn spawn_stream_pumps(
    peer_fingerprint: String,
    route: NodeRoute,
    label: String,
    stream_id: u32,
    is_initiator: bool,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    streams: Arc<Mutex<HashMap<u32, StreamHandle>>>,
) -> (NodeStream, StreamHandle) {
    let (user_io, internal_io) = tokio::io::duplex(STREAM_MAX_CHUNK * 4);
    let (mut internal_read, mut internal_write) = tokio::io::split(internal_io);
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(4096);
    let inbound_bytes = Arc::new(AtomicUsize::new(0));
    let send_credit = Arc::new(AtomicUsize::new(STREAM_INITIAL_WINDOW));
    let credit_notify = Arc::new(Notify::new());
    let closed = Arc::new(AtomicBool::new(false));
    let open_halves = Arc::new(AtomicU32::new(2));

    // Inbound pump: drains decrypted TAG_STREAM_DATA frames into `internal_write`
    // and issues TAG_STREAM_WINDOW credit refills as the caller reads bytes.
    {
        let outbound_tx = outbound_tx.clone();
        let streams = Arc::clone(&streams);
        let inbound_bytes = Arc::clone(&inbound_bytes);
        let closed = Arc::clone(&closed);
        let open_halves = Arc::clone(&open_halves);
        tokio::spawn(async move {
            let mut unrefilled: usize = 0;
            while let Some(chunk) = inbound_rx.recv().await {
                let len = chunk.len();
                inbound_bytes.fetch_sub(len, Ordering::AcqRel);
                if closed.load(Ordering::Acquire) {
                    break;
                }
                if internal_write.write_all(&chunk).await.is_err() {
                    closed.store(true, Ordering::Release);
                    let _ = outbound_tx
                        .send(encode_stream_ctl(TAG_STREAM_RST, stream_id))
                        .await;
                    if let Some(h) = streams.lock().unwrap().remove(&stream_id) {
                        h.credit_notify.notify_waiters();
                    }
                    break;
                }
                unrefilled = unrefilled.saturating_add(len);
                if unrefilled >= STREAM_WINDOW_REFILL_THRESHOLD {
                    let credit = u32::try_from(unrefilled).unwrap_or(u32::MAX);
                    unrefilled = 0;
                    if outbound_tx
                        .send(encode_stream_window(stream_id, credit))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            let _ = internal_write.shutdown().await;
            if open_halves.fetch_sub(1, Ordering::AcqRel) == 1 {
                streams.lock().unwrap().remove(&stream_id);
            }
        });
    }

    // Outbound pump: reads caller bytes from `internal_read`, respects remote
    // flow-control credit, and emits TAG_STREAM_DATA + TAG_STREAM_FIN.
    {
        let outbound_tx = outbound_tx.clone();
        let streams = Arc::clone(&streams);
        let send_credit = Arc::clone(&send_credit);
        let credit_notify = Arc::clone(&credit_notify);
        let closed = Arc::clone(&closed);
        let open_halves = Arc::clone(&open_halves);
        tokio::spawn(async move {
            let mut buf = vec![0u8; STREAM_MAX_CHUNK];
            loop {
                let n = match internal_read.read(&mut buf).await {
                    Ok(0) => {
                        if !closed.load(Ordering::Acquire) {
                            let _ = outbound_tx
                                .send(encode_stream_ctl(TAG_STREAM_FIN, stream_id))
                                .await;
                        }
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => {
                        closed.store(true, Ordering::Release);
                        let _ = outbound_tx
                            .send(encode_stream_ctl(TAG_STREAM_RST, stream_id))
                            .await;
                        streams.lock().unwrap().remove(&stream_id);
                        break;
                    }
                };

                let mut offset = 0usize;
                let mut aborted = false;
                while offset < n {
                    let remaining = n - offset;
                    let grant = loop {
                        // Register waiter BEFORE inspecting credit/closed to avoid lost wakeups.
                        let notified = credit_notify.notified();
                        if closed.load(Ordering::Acquire) {
                            break 0;
                        }
                        let cur = send_credit.load(Ordering::Acquire);
                        if cur > 0 {
                            let take = cur.min(remaining);
                            if send_credit
                                .compare_exchange(
                                    cur,
                                    cur - take,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                )
                                .is_ok()
                            {
                                break take;
                            }
                            continue;
                        }
                        notified.await;
                    };
                    if grant == 0 {
                        aborted = true;
                        break;
                    }

                    let mut frame = Vec::with_capacity(5 + grant);
                    frame.push(TAG_STREAM_DATA);
                    frame.extend_from_slice(&stream_id.to_be_bytes());
                    frame.extend_from_slice(&buf[offset..offset + grant]);
                    if outbound_tx.send(frame).await.is_err() {
                        aborted = true;
                        break;
                    }
                    offset += grant;
                }
                if aborted {
                    break;
                }
            }
            if open_halves.fetch_sub(1, Ordering::AcqRel) == 1 {
                streams.lock().unwrap().remove(&stream_id);
            }
        });
    }

    let node_stream = NodeStream {
        peer_fingerprint,
        route,
        label,
        stream_id,
        is_initiator,
        io: user_io,
    };
    let handle = StreamHandle {
        inbound_tx: Some(inbound_tx),
        inbound_bytes,
        send_credit,
        credit_notify,
        closed,
    };
    (node_stream, handle)
}

fn should_drop_wan_on_knock(route: NodeRoute, session_age: Duration) -> bool {
    matches!(route, NodeRoute::WanHolePunched | NodeRoute::WanRelay)
        && session_age >= SIMULTANEOUS_DIAL_WINDOW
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
    fn default_policies_use_canonical_production_signaling_domain() {
        assert_eq!(DEFAULT_SIGNALING_ENDPOINT, "wss://relay.diyunc.cc/ws");
        assert_eq!(
            NodeWanPolicy::default().signaling_endpoint,
            DEFAULT_SIGNALING_ENDPOINT
        );
        let transport = NodeTransportPolicy::default();
        assert_eq!(transport.wan.signaling_endpoint, DEFAULT_SIGNALING_ENDPOINT);
        assert!(transport.enable_lan && transport.enable_overlay && transport.wan.enabled);
        assert_ne!(
            DEFAULT_SIGNALING_ENDPOINT,
            "wss://luciola-signaling.kexuejin.workers.dev/ws"
        );
    }

    #[test]
    fn route_ranking_upgrades_wan_and_overlay_to_lan() {
        assert!(NodeRoute::LanDirect.rank() > NodeRoute::OverlayDirect.rank());
        assert!(NodeRoute::OverlayDirect.rank() > NodeRoute::WanHolePunched.rank());
        assert!(NodeRoute::WanHolePunched.rank() > NodeRoute::WanRelay.rank());
        assert!(NodeRoute::WanRelay.rank() > NodeRoute::Offline.rank());
    }

    #[test]
    fn incoming_knock_preserves_fresh_simultaneous_dial_wan_session() {
        assert!(!should_drop_wan_on_knock(
            NodeRoute::WanRelay,
            Duration::from_millis(500)
        ));
        assert!(!should_drop_wan_on_knock(
            NodeRoute::WanHolePunched,
            Duration::from_millis(1_999)
        ));
        assert!(should_drop_wan_on_knock(
            NodeRoute::WanRelay,
            Duration::from_secs(2)
        ));
        assert!(should_drop_wan_on_knock(
            NodeRoute::WanHolePunched,
            Duration::from_secs(10)
        ));
        assert!(!should_drop_wan_on_knock(
            NodeRoute::LanDirect,
            Duration::from_secs(60)
        ));
        assert!(!should_drop_wan_on_knock(
            NodeRoute::OverlayDirect,
            Duration::from_secs(60)
        ));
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
            identity_seed: None,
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
            identity_seed: None,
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

    #[tokio::test]
    async fn node_stream_transfers_6mib_with_window_refill_and_identity_seed() {
        let dir_a = std::env::temp_dir().join(format!("luciola-stream-a-{}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("luciola-stream-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);

        let fixed_seed = [0x42u8; 32];
        let expected_id = identity_from_seed(&fixed_seed);

        let (node_a, mut rx_a) = LuciolaNode::start(NodeConfig {
            product: "TestApp".into(),
            device_name: "HomeMac".into(),
            data_dir: dir_a.clone(),
            identity_seed: Some(Zeroizing::new(fixed_seed)),
            discovery_port: 0,
            tcp_port: 0,
            transport: NodeTransportPolicy::lan_only(),
        })
        .await
        .unwrap();
        assert_eq!(node_a.fingerprint(), expected_id.fingerprint);

        let (node_b, _rx_b) = LuciolaNode::start(NodeConfig {
            product: "TestApp".into(),
            device_name: "Phone".into(),
            data_dir: dir_b.clone(),
            identity_seed: None,
            discovery_port: 0,
            tcp_port: 0,
            transport: NodeTransportPolicy::lan_only(),
        })
        .await
        .unwrap();

        let fp_a = node_a.fingerprint().to_string();
        let fp_b = node_b.fingerprint().to_string();

        node_a
            .set_trust("Phone", &node_b.identity().public_key, TrustLevel::Full)
            .await
            .unwrap();
        node_b
            .set_trust("HomeMac", &node_a.identity().public_key, TrustLevel::Full)
            .await
            .unwrap();
        node_b.add_peer_addresses(&fp_a, &["127.0.0.1".into()], &[], node_a.tcp_port());

        // Open a duplex stream and push 6 MiB (> 4 MiB initial window).
        let client_stream = node_b.open_stream(&fp_a, "wire-v2").await.unwrap();
        assert_eq!(client_stream.peer_fingerprint(), fp_a);
        assert_eq!(client_stream.label(), "wire-v2");
        assert!(client_stream.is_initiator());
        assert_eq!(client_stream.route(), NodeRoute::LanDirect);
        assert_eq!(node_b.peer_route(&fp_a), NodeRoute::LanDirect);

        let payload_len = 6 * 1024 * 1024;
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let reply_payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 7) % 251) as u8).collect();

        // Concurrently verify regular send() still works while the stream is active.
        node_b.send(&fp_a, b"ctrl-ping").await.unwrap();

        let expected_reply = reply_payload.clone();
        let server_task = tokio::spawn(async move {
            let mut got_ctrl = false;
            let mut stream_opt = None;
            while stream_opt.is_none() || !got_ctrl {
                let ev = tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
                    .await
                    .expect("event timeout")
                    .expect("event channel closed");
                match ev {
                    NodeEvent::StreamOpened(s) => stream_opt = Some(s),
                    NodeEvent::Message { payload, .. } if payload == b"ctrl-ping" => {
                        got_ctrl = true;
                    }
                    _ => {}
                }
            }
            let mut server_stream = stream_opt.unwrap();
            assert_eq!(server_stream.peer_fingerprint(), fp_b);
            assert_eq!(server_stream.label(), "wire-v2");
            assert!(!server_stream.is_initiator());

            let mut received = Vec::with_capacity(payload_len);
            server_stream.read_to_end(&mut received).await.unwrap();
            server_stream.write_all(&expected_reply).await.unwrap();
            server_stream.shutdown().await.unwrap();
            received
        });

        let payload_to_send = payload.clone();
        let (mut client_read, mut client_write) = tokio::io::split(client_stream);
        let write_task = tokio::spawn(async move {
            client_write.write_all(&payload_to_send).await.unwrap();
            client_write.shutdown().await.unwrap();
        });

        let mut got_reply = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            client_read.read_to_end(&mut got_reply),
        )
        .await
        .expect("client read timeout")
        .unwrap();
        write_task.await.unwrap();
        let server_received = server_task.await.unwrap();

        assert_eq!(server_received.len(), payload.len());
        assert_eq!(server_received, payload);
        assert_eq!(got_reply, reply_payload);

        node_a.shutdown().await;
        node_b.shutdown().await;
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn os_wake_probe_keeps_healthy_session_alive() {
        let dir_a = std::env::temp_dir().join(format!("luciola-wake-ok-a-{}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("luciola-wake-ok-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);

        let (node_a, mut rx_a) = LuciolaNode::start(NodeConfig {
            product: "TestApp".into(),
            device_name: "HomeMac".into(),
            data_dir: dir_a.clone(),
            identity_seed: None,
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
            identity_seed: None,
            discovery_port: 0,
            tcp_port: 0,
            transport: NodeTransportPolicy::lan_only(),
        })
        .await
        .unwrap();

        let fp_a = node_a.fingerprint().to_string();
        node_a
            .set_trust("Phone", &node_b.identity().public_key, TrustLevel::Full)
            .await
            .unwrap();
        node_b
            .set_trust("HomeMac", &node_a.identity().public_key, TrustLevel::Full)
            .await
            .unwrap();
        node_b.add_peer_addresses(&fp_a, &["127.0.0.1".into()], &[], node_a.tcp_port());

        let route = node_b.connect_peer(&fp_a).await.unwrap();
        assert_eq!(route, NodeRoute::LanDirect);
        // Let NodeHello { supports_ping: true } exchange complete.
        tokio::time::sleep(Duration::from_millis(100)).await;

        node_b.handle_os_wake(Duration::from_secs(45)).await;

        let saw_health = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = rx_b.recv().await {
                if let NodeEvent::HealthChanged { code, .. } = ev {
                    if code == "os_wake_detected" {
                        return true;
                    }
                }
            }
            false
        })
        .await
        .expect("expected os_wake_detected health event");
        assert!(saw_health);

        // Healthy peer replies to TAG_INTERNAL_PING, so session stays up and delivers traffic.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(node_b.peer_route(&fp_a), NodeRoute::LanDirect);
        node_b.send(&fp_a, b"after-wake-ok").await.unwrap();

        let got = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = rx_a.recv().await {
                if let NodeEvent::Message { payload, .. } = ev {
                    return payload;
                }
            }
            panic!("channel closed");
        })
        .await
        .expect("peer must receive post-wake message");
        assert_eq!(got, b"after-wake-ok");

        node_a.shutdown().await;
        node_b.shutdown().await;
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn os_wake_probe_tears_down_blackholed_session_within_probe_timeout() {
        let dir = std::env::temp_dir().join(format!("luciola-wake-dead-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Simulated peer that completes handshake + NodeHello(supports_ping=true)
        // and then silently blackholes all traffic (modeling a half-open TCP socket
        // after laptop sleep/wake).
        let peer_id = generate_identity();
        let peer_seed: [u8; 32] = peer_id.seed.clone().try_into().unwrap();
        let peer_fp = peer_id.fingerprint.clone();
        let listener = bind_dual_stack_listener(0).await.unwrap();
        let peer_port = listener.local_addr().unwrap().port();

        let (hold_tx, mut hold_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            let Ok((tcp, remote)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) =
                secure_handshake_server_with_policy(tcp, remote, &peer_seed, |_| true).await
            else {
                return;
            };
            let hello = NodeHello {
                name: "BlackholePeer".into(),
                tcp_port: peer_port,
                overlay_addrs: Vec::new(),
                supports_ping: true,
            };
            let mut frame = vec![TAG_INTERNAL_HELLO];
            frame.extend_from_slice(&serde_json::to_vec(&hello).unwrap());
            let _ = stream.send(&frame).await;
            // Keep the socket open without reading or replying to TAG_INTERNAL_PING.
            let _ = hold_rx.changed().await;
            drop(stream);
        });

        let (node, mut rx) = LuciolaNode::start(NodeConfig {
            product: "TestApp".into(),
            device_name: "HomeMac".into(),
            data_dir: dir.clone(),
            identity_seed: None,
            discovery_port: 0,
            tcp_port: 0,
            transport: NodeTransportPolicy::lan_only(),
        })
        .await
        .unwrap();

        node.set_trust("BlackholePeer", &peer_id.public_key, TrustLevel::Full)
            .await
            .unwrap();
        node.add_peer_addresses(&peer_fp, &["127.0.0.1".into()], &[], peer_port);

        let route = node.connect_peer(&peer_fp).await.unwrap();
        assert_eq!(route, NodeRoute::LanDirect);
        // Wait for NodeHello { supports_ping: true } to be processed.
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Drain prior PeerChanged events (e.g. Offline emitted by set_trust before connect).
        while rx.try_recv().is_ok() {}

        let started = Instant::now();
        node.handle_os_wake(Duration::from_secs(60)).await;

        let went_offline =
            tokio::time::timeout(WAKE_PROBE_TIMEOUT + Duration::from_secs(2), async {
                while let Some(ev) = rx.recv().await {
                    if let NodeEvent::PeerChanged(snap) = ev {
                        if snap.fingerprint == peer_fp && snap.route == NodeRoute::Offline {
                            return true;
                        }
                    }
                }
                false
            })
            .await
            .expect("blackholed session must tear down within WAKE_PROBE_TIMEOUT");

        assert!(went_offline);
        assert!(
            started.elapsed() >= WAKE_PROBE_TIMEOUT - Duration::from_millis(200),
            "should wait for WAKE_PROBE_TIMEOUT before tearing down"
        );
        assert_eq!(node.peer_route(&peer_fp), NodeRoute::Offline);

        let _ = hold_tx.send(true);
        let _ = server_task.await;
        node.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn network_change_probe_tears_down_blackholed_session() {
        let dir = std::env::temp_dir().join(format!("luciola-netchg-dead-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let peer_id = generate_identity();
        let peer_seed: [u8; 32] = peer_id.seed.clone().try_into().unwrap();
        let peer_fp = peer_id.fingerprint.clone();
        let listener = bind_dual_stack_listener(0).await.unwrap();
        let peer_port = listener.local_addr().unwrap().port();

        let (hold_tx, mut hold_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            let Ok((tcp, remote)) = listener.accept().await else {
                return;
            };
            let Ok(mut stream) =
                secure_handshake_server_with_policy(tcp, remote, &peer_seed, |_| true).await
            else {
                return;
            };
            let hello = NodeHello {
                name: "BlackholePeer".into(),
                tcp_port: peer_port,
                overlay_addrs: Vec::new(),
                supports_ping: true,
            };
            let mut frame = vec![TAG_INTERNAL_HELLO];
            frame.extend_from_slice(&serde_json::to_vec(&hello).unwrap());
            let _ = stream.send(&frame).await;
            let _ = hold_rx.changed().await;
            drop(stream);
        });

        let (node, mut rx) = LuciolaNode::start(NodeConfig {
            product: "TestApp".into(),
            device_name: "Phone".into(),
            data_dir: dir.clone(),
            identity_seed: None,
            discovery_port: 0,
            tcp_port: 0,
            transport: NodeTransportPolicy::lan_only(),
        })
        .await
        .unwrap();

        node.set_trust("BlackholePeer", &peer_id.public_key, TrustLevel::Full)
            .await
            .unwrap();
        node.add_peer_addresses(&peer_fp, &["127.0.0.1".into()], &[], peer_port);

        let route = node.connect_peer(&peer_fp).await.unwrap();
        assert_eq!(route, NodeRoute::LanDirect);
        tokio::time::sleep(Duration::from_millis(150)).await;
        while rx.try_recv().is_ok() {}

        let started = Instant::now();
        node.notify_network_changed().await;

        let went_offline = tokio::time::timeout(
            WAKE_PROBE_TIMEOUT + Duration::from_secs(2),
            async {
                while let Some(ev) = rx.recv().await {
                    if let NodeEvent::PeerChanged(snap) = ev {
                        if snap.fingerprint == peer_fp && snap.route == NodeRoute::Offline {
                            return true;
                        }
                    }
                }
                false
            },
        )
        .await
        .expect(
            "notify_network_changed must tear down blackholed session within WAKE_PROBE_TIMEOUT",
        );

        assert!(went_offline);
        assert!(started.elapsed() >= WAKE_PROBE_TIMEOUT - Duration::from_millis(200));
        assert_eq!(node.peer_route(&peer_fp), NodeRoute::Offline);

        let _ = hold_tx.send(true);
        let _ = server_task.await;
        node.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }
}
