//! UniFFI surface for [`luciola::node::LuciolaNode`] and overlay NIC helpers.
//!
//! Exposes a single batteries-included peer connectivity node to Kotlin
//! (Android/JVM) and Swift (iOS/macOS) consumers so host apps do not duplicate
//! NIC classification, LAN/Overlay/WAN failover, standby wakeup mailboxes, or
//! automatic route upgrades.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use zeroize::Zeroizing;

use crate::{wan_runtime, CallbackDispatcher, TrustLevel};

/// Active transport plane for a connected peer.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRouteKind {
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

impl From<luciola::node::NodeRoute> for NodeRouteKind {
    fn from(route: luciola::node::NodeRoute) -> Self {
        match route {
            luciola::node::NodeRoute::Offline => Self::Offline,
            luciola::node::NodeRoute::LanDirect => Self::LanDirect,
            luciola::node::NodeRoute::OverlayDirect => Self::OverlayDirect,
            luciola::node::NodeRoute::WanHolePunched => Self::WanHolePunched,
            luciola::node::NodeRoute::WanRelay => Self::WanRelay,
        }
    }
}

/// WAN transport policy inside [`NodeTransportPolicyDto`].
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct NodeWanPolicyDto {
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

impl From<luciola::node::NodeWanPolicy> for NodeWanPolicyDto {
    fn from(p: luciola::node::NodeWanPolicy) -> Self {
        Self {
            enabled: p.enabled,
            signaling_endpoint: p.signaling_endpoint,
            allow_relay: p.allow_relay,
            enable_hole_punching: p.enable_hole_punching,
            proxy: p.proxy,
        }
    }
}

impl From<NodeWanPolicyDto> for luciola::node::NodeWanPolicy {
    fn from(p: NodeWanPolicyDto) -> Self {
        Self {
            enabled: p.enabled,
            signaling_endpoint: p.signaling_endpoint,
            allow_relay: p.allow_relay,
            enable_hole_punching: p.enable_hole_punching,
            proxy: p.proxy,
        }
    }
}

/// Unified transport policy for [`LuciolaNode`].
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct NodeTransportPolicyDto {
    /// Discover and connect directly over physical LAN.
    pub enable_lan: bool,
    /// Discover and connect directly over Overlay VPNs (ZeroTier / Tailscale / WireGuard).
    pub enable_overlay: bool,
    /// Automatic WAN wakeup and failover policy for locally Full-trusted peers.
    pub wan: NodeWanPolicyDto,
}

impl From<luciola::node::NodeTransportPolicy> for NodeTransportPolicyDto {
    fn from(p: luciola::node::NodeTransportPolicy) -> Self {
        Self {
            enable_lan: p.enable_lan,
            enable_overlay: p.enable_overlay,
            wan: p.wan.into(),
        }
    }
}

impl From<NodeTransportPolicyDto> for luciola::node::NodeTransportPolicy {
    fn from(p: NodeTransportPolicyDto) -> Self {
        Self {
            enable_lan: p.enable_lan,
            enable_overlay: p.enable_overlay,
            wan: p.wan.into(),
        }
    }
}

/// Startup configuration for [`LuciolaNode::start`].
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct NodeConfigDto {
    /// Application product label for isolating beacons on shared UDP ports.
    pub product: String,
    /// Human-readable name advertised to peers.
    pub device_name: String,
    /// Directory where `identity.seed`, `trust_store.json`, and `peer_addrs.json` live.
    pub data_dir: String,
    /// Optional existing 32-byte Ed25519 identity seed managed by the host app.
    /// When `None`, loads or generates `data_dir/identity.seed`.
    pub identity_seed: Option<Vec<u8>>,
    /// UDP discovery port (`0` = ephemeral, useful in tests).
    pub discovery_port: u16,
    /// TCP listener port (`0` = ephemeral).
    pub tcp_port: u16,
    /// Transport policy (use [`default_seamless_transport_policy`] for LAN + Overlay + WAN).
    pub transport: NodeTransportPolicyDto,
}

/// Observable snapshot of a peer managed by [`LuciolaNode`].
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct NodePeerSnapshotDto {
    /// Canonical `sha256:<hex>` fingerprint of the peer's Ed25519 key.
    pub fingerprint: String,
    /// Human-readable device name.
    pub name: String,
    /// Local trust level (`None` if revoked or unknown).
    pub trust_level: Option<TrustLevel>,
    /// Current active route (`Offline` when disconnected).
    pub route: NodeRouteKind,
    /// Convenience mirror of `route != Offline`.
    pub connected: bool,
    /// Recorded physical LAN addresses.
    pub lan_addrs: Vec<String>,
    /// Recorded Overlay VPN unicast addresses.
    pub overlay_addrs: Vec<String>,
    /// Last observation epoch milliseconds.
    pub last_seen_ms: u64,
}

impl From<luciola::node::NodePeerSnapshot> for NodePeerSnapshotDto {
    fn from(s: luciola::node::NodePeerSnapshot) -> Self {
        Self {
            fingerprint: s.fingerprint,
            name: s.name,
            trust_level: s.trust_level.map(|lvl| match lvl {
                luciola::trust::TrustLevel::Full => TrustLevel::Full,
                luciola::trust::TrustLevel::Partial => TrustLevel::Partial,
            }),
            route: s.route.into(),
            connected: s.connected,
            lan_addrs: s.lan_addrs,
            overlay_addrs: s.overlay_addrs,
            last_seen_ms: s.last_seen_ms,
        }
    }
}

/// Errors returned by [`LuciolaNode`] operations.
#[derive(uniffi::Error, Debug, thiserror::Error)]
pub enum NodeFfiError {
    /// Filesystem or socket I/O error.
    #[error("io error: {detail}")]
    Io {
        /// Underlying OS error message.
        detail: String,
    },
    /// UDP discovery bind error.
    #[error("discovery error: {detail}")]
    Discovery {
        /// Underlying discovery error message.
        detail: String,
    },
    /// Peer is not locally Full-trusted (R8).
    #[error("peer is not locally Full-trusted: {fingerprint}")]
    NotTrusted {
        /// Fingerprint of the untrusted peer.
        fingerprint: String,
    },
    /// Invalid key or configuration parameter.
    #[error("invalid argument: {detail}")]
    InvalidArgument {
        /// Explanation of the invalid parameter.
        detail: String,
    },
    /// All enabled routes (LAN, Overlay, WAN) failed to reach the peer.
    #[error("peer unreachable: {detail}")]
    Unreachable {
        /// Aggregated per-tier diagnostics.
        detail: String,
    },
    /// Sending a frame over the established channel failed.
    #[error("send failed: {detail}")]
    SendFailed {
        /// Underlying send error message.
        detail: String,
    },
    /// A blocking stream read or write timed out.
    #[error("operation timed out: {detail}")]
    Timeout {
        /// Context about the timed-out operation.
        detail: String,
    },
    /// The node has already been shut down.
    #[error("node has been shut down")]
    Closed,
}

impl From<luciola::node::NodeError> for NodeFfiError {
    fn from(err: luciola::node::NodeError) -> Self {
        match err {
            luciola::node::NodeError::Io(e) => Self::Io {
                detail: e.to_string(),
            },
            luciola::node::NodeError::Discovery(e) => Self::Discovery {
                detail: e.to_string(),
            },
            luciola::node::NodeError::NotTrusted(fingerprint) => Self::NotTrusted { fingerprint },
            luciola::node::NodeError::InvalidArgument(detail) => Self::InvalidArgument { detail },
            luciola::node::NodeError::Unreachable(detail) => Self::Unreachable { detail },
            luciola::node::NodeError::SendFailed(detail) => Self::SendFailed { detail },
            other => Self::Io {
                detail: other.to_string(),
            },
        }
    }
}

/// Multiplexed, flow-controlled full-duplex byte stream opened over a
/// [`LuciolaNode`] peer session.
///
/// Read and write halves are synchronized independently so callers may pump
/// inbound reads on one thread while writing outbound frames on another.
#[derive(uniffi::Object)]
pub struct NodeStream {
    peer_fingerprint: String,
    route: NodeRouteKind,
    label: String,
    stream_id: u32,
    is_initiator: bool,
    reader: tokio::sync::Mutex<ReadHalf<luciola::node::NodeStream>>,
    writer: tokio::sync::Mutex<Option<WriteHalf<luciola::node::NodeStream>>>,
}

impl NodeStream {
    fn from_core(stream: luciola::node::NodeStream) -> Self {
        let peer_fingerprint = stream.peer_fingerprint().to_string();
        let route = stream.route().into();
        let label = stream.label().to_string();
        let stream_id = stream.stream_id();
        let is_initiator = stream.is_initiator();
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            peer_fingerprint,
            route,
            label,
            stream_id,
            is_initiator,
            reader: tokio::sync::Mutex::new(read_half),
            writer: tokio::sync::Mutex::new(Some(write_half)),
        }
    }
}

#[uniffi::export]
impl NodeStream {
    /// Verified `sha256:<hex>` fingerprint of the remote peer.
    pub fn peer_fingerprint(&self) -> String {
        self.peer_fingerprint.clone()
    }

    /// Transport route the underlying session was established on.
    pub fn route(&self) -> NodeRouteKind {
        self.route
    }

    /// Application-defined stream label (e.g. `"wire"`, `"file"`, `"screen"`).
    pub fn label(&self) -> String {
        self.label.clone()
    }

    /// Multiplexed stream identifier unique within the peer session.
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// `true` if opened locally via [`LuciolaNode::open_stream`]; `false` if accepted remotely.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// Read up to `max_bytes` bytes (clamped to `[1, 1 MiB]`).
    ///
    /// Returns an empty `Vec` on clean EOF. Pass `timeout_ms == 0` to wait
    /// indefinitely until bytes arrive or the stream closes.
    pub fn read(&self, max_bytes: u32, timeout_ms: u64) -> Result<Vec<u8>, NodeFfiError> {
        let cap = (max_bytes as usize).clamp(1, 1024 * 1024);
        wan_runtime().block_on(async {
            let mut reader = self.reader.lock().await;
            let mut buf = vec![0u8; cap];
            let fut = reader.read(&mut buf);
            let res = if timeout_ms > 0 {
                match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
                    Ok(r) => r,
                    Err(_) => {
                        return Err(NodeFfiError::Timeout {
                            detail: format!("stream read timed out after {timeout_ms} ms"),
                        })
                    }
                }
            } else {
                fut.await
            };
            let n = res.map_err(|e| NodeFfiError::Io {
                detail: e.to_string(),
            })?;
            buf.truncate(n);
            Ok(buf)
        })
    }

    /// Write all bytes in `data` to the stream (respecting credit backpressure).
    ///
    /// Pass `deadline_ms == 0` to wait without a timeout.
    pub fn write(&self, data: Vec<u8>, deadline_ms: u64) -> Result<(), NodeFfiError> {
        if data.is_empty() {
            return Ok(());
        }
        wan_runtime().block_on(async {
            let mut guard = self.writer.lock().await;
            let Some(writer) = guard.as_mut() else {
                return Err(NodeFfiError::Closed);
            };
            let fut = writer.write_all(&data);
            let res = if deadline_ms > 0 {
                match tokio::time::timeout(Duration::from_millis(deadline_ms), fut).await {
                    Ok(r) => r,
                    Err(_) => {
                        return Err(NodeFfiError::Timeout {
                            detail: format!("stream write timed out after {deadline_ms} ms"),
                        })
                    }
                }
            } else {
                fut.await
            };
            res.map_err(|e| NodeFfiError::SendFailed {
                detail: e.to_string(),
            })
        })
    }

    /// Send clean EOF on the outbound half of this stream.
    pub fn shutdown(&self) {
        wan_runtime().block_on(async {
            let mut guard = self.writer.lock().await;
            if let Some(mut writer) = guard.take() {
                let _ = writer.shutdown().await;
            }
        });
    }
}

/// Callback listener invoked on a dedicated OS thread for [`LuciolaNode`] events.
#[uniffi::export(callback_interface)]
pub trait NodeEventListener: Send + Sync {
    /// A peer's route, connection status, trust level, or address book changed.
    fn on_peer_changed(&self, peer: NodePeerSnapshotDto);
    /// An authenticated, encrypted application payload arrived from `fingerprint`.
    fn on_message(&self, fingerprint: String, route: NodeRouteKind, payload: Vec<u8>);
    /// A locally Full-trusted peer opened a multiplexed duplex [`NodeStream`].
    fn on_stream_opened(&self, stream: Arc<NodeStream>);
    /// Diagnostic / health state transition (e.g. discovery bind recovery or mailbox state).
    fn on_health_changed(&self, code: String, detail: String);
}

/// Default seamless connectivity policy: LAN + Overlay VPN + automatic WAN enabled
/// using the built-in Cloudflare Worker signaling endpoint.
#[uniffi::export]
pub fn default_seamless_transport_policy() -> NodeTransportPolicyDto {
    luciola::node::NodeTransportPolicy::seamless(luciola::node::DEFAULT_SIGNALING_ENDPOINT).into()
}

/// Strictly local-network-only policy (Overlay and WAN disabled).
#[uniffi::export]
pub fn default_lan_only_transport_policy() -> NodeTransportPolicyDto {
    luciola::node::NodeTransportPolicy::lan_only().into()
}

/// Return active Overlay VPN unicast IPv4 addresses (ZeroTier / Tailscale / WireGuard),
/// excluding proxy fake-IP TUNs (`198.18.0.0/15`), loopback, link-local, and `/32` relays.
#[uniffi::export]
pub fn overlay_addresses() -> Vec<String> {
    luciola_net::collect_overlay_addresses().unwrap_or_default()
}

/// Return subnet-directed broadcast addresses for active Overlay VPN interfaces
/// (e.g. ZeroTier `/16` or `/24` subnets). Excludes point-to-point CGNAT (`100.64.0.0/10`)
/// and proxy TUNs (`198.18.0.0/15`).
#[uniffi::export]
pub fn overlay_broadcast_addresses() -> Vec<String> {
    luciola_net::overlay_broadcast_addresses().unwrap_or_default()
}

/// Return `true` if at least one active Overlay VPN interface (ZeroTier / Tailscale /
/// WireGuard) is present on this device.
#[uniffi::export]
pub fn has_active_overlay_nic() -> bool {
    luciola_net::has_active_overlay_interface()
}

/// Unified, zero-boilerplate Luciola peer connectivity node.
#[derive(uniffi::Object)]
pub struct LuciolaNode {
    inner: Mutex<Option<Arc<luciola::node::LuciolaNode>>>,
    fingerprint: String,
    public_key: Vec<u8>,
    tcp_port: u16,
}

impl LuciolaNode {
    fn core(&self) -> Result<Arc<luciola::node::LuciolaNode>, NodeFfiError> {
        self.inner
            .lock()
            .expect("node lock poisoned")
            .as_ref()
            .cloned()
            .ok_or(NodeFfiError::Closed)
    }
}

#[uniffi::export]
impl LuciolaNode {
    /// Start a unified [`LuciolaNode`] with automatic LAN, Overlay, and WAN
    /// connectivity.
    #[uniffi::constructor]
    pub fn start(
        config: NodeConfigDto,
        listener: Box<dyn NodeEventListener>,
    ) -> Result<Self, NodeFfiError> {
        let identity_seed = match config.identity_seed {
            Some(bytes) => {
                let arr: [u8; 32] =
                    bytes
                        .try_into()
                        .map_err(|_| NodeFfiError::InvalidArgument {
                            detail: "identity_seed must be exactly 32 bytes".into(),
                        })?;
                Some(Zeroizing::new(arr))
            }
            None => None,
        };
        let core_cfg = luciola::node::NodeConfig {
            product: config.product,
            device_name: config.device_name,
            data_dir: PathBuf::from(config.data_dir),
            identity_seed,
            discovery_port: config.discovery_port,
            tcp_port: config.tcp_port,
            transport: config.transport.into(),
        };

        let (node, mut event_rx) =
            wan_runtime().block_on(luciola::node::LuciolaNode::start(core_cfg))?;

        let fingerprint = node.fingerprint().to_string();
        let public_key = node.identity().public_key.clone();
        let tcp_port = node.tcp_port();

        let listener_arc: Arc<Box<dyn NodeEventListener>> = Arc::new(listener);
        let cb = CallbackDispatcher::spawn("luciola-node-cb");
        wan_runtime().spawn(async move {
            while let Some(ev) = event_rx.recv().await {
                let l = listener_arc.clone();
                match ev {
                    luciola::node::NodeEvent::PeerChanged(snap) => {
                        let dto: NodePeerSnapshotDto = snap.into();
                        cb.dispatch(move || l.on_peer_changed(dto));
                    }
                    luciola::node::NodeEvent::Message {
                        fingerprint,
                        route,
                        payload,
                    } => {
                        let route_kind: NodeRouteKind = route.into();
                        cb.dispatch(move || l.on_message(fingerprint, route_kind, payload));
                    }
                    luciola::node::NodeEvent::StreamOpened(stream) => {
                        let wrapped = Arc::new(NodeStream::from_core(stream));
                        cb.dispatch(move || l.on_stream_opened(wrapped));
                    }
                    luciola::node::NodeEvent::HealthChanged { code, detail } => {
                        cb.dispatch(move || l.on_health_changed(code, detail));
                    }
                }
            }
        });

        Ok(Self {
            inner: Mutex::new(Some(node)),
            fingerprint,
            public_key,
            tcp_port,
        })
    }

    /// Local canonical `sha256:<hex>` fingerprint.
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// Local 32-byte Ed25519 public key.
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// Bound dual-stack TCP port.
    pub fn tcp_port(&self) -> u16 {
        self.tcp_port
    }

    /// Grant or update local trust for a peer (R8: local user approval only).
    /// Returns the canonical `sha256:<hex>` fingerprint.
    pub fn set_trust(
        &self,
        name: String,
        public_key: Vec<u8>,
        level: TrustLevel,
    ) -> Result<String, NodeFfiError> {
        let node = self.core()?;
        let core_level = match level {
            TrustLevel::Full => luciola::trust::TrustLevel::Full,
            TrustLevel::Partial => luciola::trust::TrustLevel::Partial,
        };
        wan_runtime()
            .block_on(node.set_trust(&name, &public_key, core_level))
            .map_err(NodeFfiError::from)
    }

    /// Revoke local trust for `fingerprint` and drop any live session immediately.
    pub fn revoke_trust(&self, fingerprint: String) -> Result<bool, NodeFfiError> {
        let node = self.core()?;
        wan_runtime()
            .block_on(node.revoke_trust(&fingerprint))
            .map_err(NodeFfiError::from)
    }

    /// Record known LAN/Overlay addresses for a peer explicitly (e.g. from a
    /// scanned QR code or static peer config).
    pub fn add_peer_addresses(
        &self,
        fingerprint: String,
        lan_addrs: Vec<String>,
        overlay_addrs: Vec<String>,
        tcp_port: u16,
    ) {
        if let Ok(node) = self.core() {
            node.add_peer_addresses(&fingerprint, &lan_addrs, &overlay_addrs, tcp_port);
        }
    }

    /// Update transport policy at runtime without restarting the node.
    pub fn update_transport_policy(
        &self,
        policy: NodeTransportPolicyDto,
    ) -> Result<(), NodeFfiError> {
        let node = self.core()?;
        wan_runtime()
            .block_on(node.update_transport_policy(policy.into()))
            .map_err(NodeFfiError::from)
    }

    /// Notify the node that OS connectivity changed (Wi-Fi ↔ cellular, VPN
    /// toggled, or device wake). Immediately refreshes discovery, wakes the
    /// standby mailbox, and reconnects disconnected Full-trust peers.
    pub fn notify_network_changed(&self) {
        if let Ok(node) = self.core() {
            wan_runtime().block_on(node.notify_network_changed());
        }
    }

    /// Establish a session with a locally Full-trusted peer across
    /// **LAN → Overlay VPN → WAN (Mailbox Knock + STUN / Relay)**.
    pub fn connect_peer(&self, fingerprint: String) -> Result<NodeRouteKind, NodeFfiError> {
        let node = self.core()?;
        wan_runtime()
            .block_on(node.connect_peer(&fingerprint))
            .map(NodeRouteKind::from)
            .map_err(NodeFfiError::from)
    }

    /// Send an application payload to a Full-trust peer, automatically
    /// connecting over LAN, Overlay, or WAN if disconnected.
    pub fn send(
        &self,
        fingerprint: String,
        payload: Vec<u8>,
    ) -> Result<NodeRouteKind, NodeFfiError> {
        let node = self.core()?;
        wan_runtime()
            .block_on(node.send(&fingerprint, &payload))
            .map(NodeRouteKind::from)
            .map_err(NodeFfiError::from)
    }

    /// Open a multiplexed, flow-controlled full-duplex [`NodeStream`] to a
    /// locally Full-trusted peer (automatically connecting over LAN, Overlay,
    /// or WAN if disconnected).
    pub fn open_stream(
        &self,
        fingerprint: String,
        label: String,
    ) -> Result<Arc<NodeStream>, NodeFfiError> {
        let node = self.core()?;
        let core_stream = wan_runtime()
            .block_on(node.open_stream(&fingerprint, &label))
            .map_err(NodeFfiError::from)?;
        Ok(Arc::new(NodeStream::from_core(core_stream)))
    }

    /// Current active route for `fingerprint` (`Offline` when disconnected).
    pub fn peer_route(&self, fingerprint: String) -> NodeRouteKind {
        let Ok(node) = self.core() else {
            return NodeRouteKind::Offline;
        };
        node.peer_route(&fingerprint).into()
    }

    /// Snapshot of all locally trusted peers and their current route state.
    pub fn peers(&self) -> Vec<NodePeerSnapshotDto> {
        let Ok(node) = self.core() else {
            return Vec::new();
        };
        wan_runtime()
            .block_on(node.peers())
            .into_iter()
            .map(NodePeerSnapshotDto::from)
            .collect()
    }

    /// Gracefully shut down discovery, standby mailbox, and active peer sessions.
    pub fn shutdown(&self) {
        let node = self.inner.lock().expect("node lock poisoned").take();
        if let Some(node) = node {
            wan_runtime().block_on(node.shutdown());
        }
    }
}

impl Drop for LuciolaNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[derive(Default)]
    struct TestEvents {
        peers: Mutex<Vec<NodePeerSnapshotDto>>,
        messages: Mutex<Vec<(String, NodeRouteKind, Vec<u8>)>>,
        streams: Mutex<Vec<Arc<NodeStream>>>,
    }

    struct Sink(Arc<TestEvents>);
    impl NodeEventListener for Sink {
        fn on_peer_changed(&self, peer: NodePeerSnapshotDto) {
            self.0.peers.lock().unwrap().push(peer);
        }
        fn on_message(&self, fingerprint: String, route: NodeRouteKind, payload: Vec<u8>) {
            self.0
                .messages
                .lock()
                .unwrap()
                .push((fingerprint, route, payload));
        }
        fn on_stream_opened(&self, stream: Arc<NodeStream>) {
            self.0.streams.lock().unwrap().push(stream);
        }
        fn on_health_changed(&self, _code: String, _detail: String) {}
    }

    #[test]
    fn ffi_luciola_node_connects_and_delivers_callbacks() {
        let base = std::env::temp_dir().join(format!("luciola-uniffi-node-{}", std::process::id()));
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        let _ = std::fs::remove_dir_all(&base);

        let ev_a = Arc::new(TestEvents::default());
        let ev_b = Arc::new(TestEvents::default());

        let custom_seed = vec![0x77u8; 32];
        let expected_id = luciola::trust::identity_from_seed(&custom_seed);

        let node_a = LuciolaNode::start(
            NodeConfigDto {
                product: "FfiTest".into(),
                device_name: "HomeMac".into(),
                data_dir: dir_a.to_string_lossy().into_owned(),
                identity_seed: Some(custom_seed),
                discovery_port: 0,
                tcp_port: 0,
                transport: default_lan_only_transport_policy(),
            },
            Box::new(Sink(ev_a.clone())),
        )
        .expect("start node_a");
        assert_eq!(node_a.fingerprint(), expected_id.fingerprint);

        let node_b = LuciolaNode::start(
            NodeConfigDto {
                product: "FfiTest".into(),
                device_name: "Mobile".into(),
                data_dir: dir_b.to_string_lossy().into_owned(),
                identity_seed: None,
                discovery_port: 0,
                tcp_port: 0,
                transport: default_lan_only_transport_policy(),
            },
            Box::new(Sink(ev_b.clone())),
        )
        .expect("start node_b");

        let fp_a = node_a.fingerprint();
        let fp_b = node_b.fingerprint();

        node_a
            .set_trust("Mobile".into(), node_b.public_key(), TrustLevel::Full)
            .unwrap();
        node_b
            .set_trust("HomeMac".into(), node_a.public_key(), TrustLevel::Full)
            .unwrap();

        node_b.add_peer_addresses(
            fp_a.clone(),
            vec!["127.0.0.1".into()],
            vec![],
            node_a.tcp_port(),
        );

        let route = node_b
            .send(fp_a.clone(), b"hello-ffi-node".to_vec())
            .expect("send over FFI LuciolaNode");
        assert_eq!(route, NodeRouteKind::LanDirect);

        let deadline = Instant::now() + Duration::from_secs(3);
        while ev_a.messages.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "node_a must receive message");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            ev_a.messages.lock().unwrap()[0],
            (
                fp_b.clone(),
                NodeRouteKind::LanDirect,
                b"hello-ffi-node".to_vec()
            )
        );

        node_a
            .send(fp_b.clone(), b"reply-ffi-node".to_vec())
            .expect("reply over FFI LuciolaNode");
        let deadline = Instant::now() + Duration::from_secs(3);
        while ev_b.messages.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "node_b must receive reply");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            ev_b.messages.lock().unwrap()[0],
            (
                fp_a.clone(),
                NodeRouteKind::LanDirect,
                b"reply-ffi-node".to_vec()
            )
        );
        assert_eq!(node_b.peer_route(fp_a.clone()), NodeRouteKind::LanDirect);

        // Verify multiplexed NodeStream across FFI with 5 MiB (> 4 MiB window).
        let client_stream = node_b
            .open_stream(fp_a.clone(), "wire".into())
            .expect("open_stream");
        assert_eq!(client_stream.label(), "wire");
        assert!(client_stream.is_initiator());

        let deadline = Instant::now() + Duration::from_secs(3);
        let server_stream = loop {
            if let Some(s) = ev_a.streams.lock().unwrap().pop() {
                break s;
            }
            assert!(
                Instant::now() < deadline,
                "node_a must receive StreamOpened"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(server_stream.peer_fingerprint(), fp_b);
        assert_eq!(server_stream.label(), "wire");
        assert!(!server_stream.is_initiator());

        let big_len = 5 * 1024 * 1024;
        let big: Vec<u8> = (0..big_len).map(|i| (i % 251) as u8).collect();
        let writer_stream = Arc::clone(&client_stream);
        let big_send = big.clone();
        let write_handle = std::thread::spawn(move || {
            writer_stream.write(big_send, 10_000).expect("stream write");
            writer_stream.shutdown();
        });

        let mut received = Vec::with_capacity(big_len);
        loop {
            let chunk = server_stream.read(256 * 1024, 5_000).expect("stream read");
            if chunk.is_empty() {
                break;
            }
            received.extend_from_slice(&chunk);
        }
        write_handle.join().unwrap();
        assert_eq!(received, big);

        server_stream
            .write(b"ffi-stream-done".to_vec(), 5_000)
            .expect("server reply");
        server_stream.shutdown();
        let ack = client_stream.read(64, 5_000).expect("client ack read");
        assert_eq!(ack, b"ffi-stream-done");

        node_a.shutdown();
        node_b.shutdown();
        let _ = std::fs::remove_dir_all(&base);
    }
}
