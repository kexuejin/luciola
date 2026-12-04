//! The Rust uniffi surface consumed by the KMP and Swift bindings.
//!
//! Every exported item here is part of the mobile contract: changing a
//! signature requires regenerating both binding surfaces (see AGENTS.md §3).

#![deny(missing_docs)]

uniffi::setup_scaffolding!();

mod node;
mod wan_data_stream;

pub use node::{
    default_lan_only_transport_policy, default_seamless_transport_policy, has_active_overlay_nic,
    overlay_addresses, overlay_broadcast_addresses, LuciolaNode, NodeConfigDto, NodeEventListener,
    NodeFfiError, NodePeerSnapshotDto, NodeRouteKind, NodeStream, NodeTransportPolicyDto,
    NodeWanPolicyDto,
};
pub use wan_data_stream::{connect_wan_stream, WanDataStream};

use luciola_ip::{is_lan_address as ip_is_lan, is_proxy_tun_address};
use luciola_net::{is_physical_interface_name, is_virtual_interface_name, NetworkDetector};
use luciola_proto::{ErrorCode, ErrorInfo};
use qrcode::render::unicode;
use qrcode::QrCode;

/// Device form factor classification.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceType {
    /// Phone.
    Mobile,
    /// Tablet.
    Tablet,
    /// Portable computer.
    Laptop,
    /// Desktop computer.
    Desktop,
    /// Headless server.
    Server,
    /// Windows Subsystem for Linux guest.
    Wsl,
    /// Form factor could not be determined.
    Unknown,
}

/// A manually configured peer for cross-subnet / VPN / localhost setups.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ManualPeer {
    /// Peer host (IP literal or hostname).
    pub host: String,
    /// Peer UDP discovery port.
    pub port: u16,
}

/// Device hardware and OS metadata.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct DeviceMeta {
    /// Form factor of the device.
    pub device_type: DeviceType,
    /// Emoji icon for peer-list UIs.
    pub icon: String,
    /// Operating-system name, e.g. `macOS` or `Android`.
    pub os: String,
    /// CPU architecture, e.g. `aarch64`.
    pub arch: String,
    /// Hardware model string, when the platform exposes one.
    pub model: Option<String>,
    /// Stable per-device grouping id (display-grade, not a security identity).
    pub device_id: Option<String>,
}

/// A discovered peer node in the local network.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Stable node identity.
    pub node_id: String,
    /// Human-readable device name.
    pub name: String,
    /// Address the peer was last heard from.
    pub ip: String,
    /// Peer's UDP discovery port.
    pub udp_port: u16,
    /// Peer's secure-channel TCP port.
    pub tcp_port: u16,
    /// Optional hardware metadata.
    pub device: Option<DeviceMeta>,
    /// Stable per-device grouping id (display-grade).
    pub device_id: Option<String>,
    /// Product label running on the peer.
    pub product: Option<String>,
    /// Opaque application payload (mDNS-TXT style) — the host's richer
    /// profile rides here; the engine never parses it.
    pub extra: Option<String>,
}

/// Detect the current machine's hardware profile, OS, architecture, and form factor.
#[uniffi::export]
pub fn get_device_meta() -> DeviceMeta {
    let meta = luciola_net::DeviceDetector::detect();
    let device_id = meta.device_id.clone();
    let dtype = match meta.device_type {
        luciola_proto::DeviceType::Mobile => DeviceType::Mobile,
        luciola_proto::DeviceType::Tablet => DeviceType::Tablet,
        luciola_proto::DeviceType::Laptop => DeviceType::Laptop,
        luciola_proto::DeviceType::Desktop => DeviceType::Desktop,
        luciola_proto::DeviceType::Server => DeviceType::Server,
        luciola_proto::DeviceType::Wsl => DeviceType::Wsl,
        luciola_proto::DeviceType::Unknown => DeviceType::Unknown,
    };
    DeviceMeta {
        device_type: dtype,
        icon: meta.device_type.icon().to_string(),
        os: meta.os,
        arch: meta.arch,
        model: meta.model,
        device_id,
    }
}

/// A structured engine error, projected from `luciola_proto::ErrorInfo`.
///
/// Hosts receive loose strings from the long-standing callback interfaces
/// (`on_error(code, message)` and `on_state("error", detail)`). This record is
/// the typed companion: call [`classify_error`] once and branch on `code`
/// instead of parsing human prose. Additive — no existing callback changes.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ErrorInfoDto {
    /// Stable snake_case wire code; unknown codes are reported as `"unknown"`.
    pub code: String,
    /// The original human-readable detail, never localised or truncated.
    pub message: String,
    /// Whether the host should retry the operation.
    pub retryable: bool,
}

/// Every code in the error contract, in a stable order. Use this to validate
/// that a host handles the full set (and to detect a newer engine).
#[uniffi::export]
pub fn error_codes() -> Vec<String> {
    luciola_proto::ErrorCode::ALL
        .iter()
        .map(|c| c.as_str().to_string())
        .collect()
}

/// Normalise either callback shape into one [`ErrorInfoDto`]:
/// - `classify_error(code, Some(message))` for `on_error`;
/// - `classify_error(detail, None)` for `on_state("error", detail)`, where the
///   detail is a `"<code>: <message>"` wire string.
///
/// Legacy tunnel prefixes (`forward_bind_failed:`, `tunnel_*`) map to their
/// canonical codes; unrecognised text becomes `code = "unknown"` with the
/// full text preserved in `message`.
#[uniffi::export]
pub fn classify_error(code_or_detail: String, message: Option<String>) -> ErrorInfoDto {
    let info = match message {
        Some(m) => {
            luciola_proto::ErrorInfo::new(luciola_proto::ErrorCode::from_code(&code_or_detail), m)
        }
        None => luciola_proto::ErrorInfo::parse_detail(&code_or_detail),
    };
    let retryable = info.retryable();
    ErrorInfoDto {
        code: info.code_str().to_string(),
        message: info.message,
        retryable,
    }
}

/// Select the best local IPv4 address for QR code / LAN access.
#[uniffi::export]
pub fn select_lan_ip() -> Option<String> {
    NetworkDetector::local_candidate_addresses()
        .into_iter()
        .find(|ip| luciola_ip::is_ipv4(ip))
}

/// Retrieve clean local candidate IP addresses (high-scoring IPv4 and domestic IPv6 GUA/ULA).
#[uniffi::export]
pub fn local_candidate_addresses() -> Vec<String> {
    NetworkDetector::local_candidate_addresses()
}

/// Retrieve per-NIC subnet broadcast addresses (e.g. `192.168.2.255`).
///
/// These addresses bypass Clash / Sing-box TUN mode (0.0.0.0/1) route capture.
#[uniffi::export]
pub fn subnet_broadcast_addresses() -> Vec<String> {
    NetworkDetector::subnet_broadcast_addresses()
}

/// Retrieve all local addresses including VPN/tunnels (for unicast overlay sync).
#[uniffi::export]
pub fn advertised_addresses() -> Vec<String> {
    NetworkDetector::advertised_addresses()
}

/// Check if a peer address is in the same local network:
/// Returns true if either RFC private IPv4/IPv6 OR domestic broadband /64 GUA matching.
#[uniffi::export]
pub fn is_lan_peer(peer_address: String, local_addresses: Vec<String>) -> bool {
    let locals: Vec<&str> = local_addresses.iter().map(|s| s.as_str()).collect();
    ip_is_lan(&peer_address, &locals)
}

/// Check if an IP address belongs to a proxy software TUN virtual network (198.18.0.0/15).
#[uniffi::export]
pub fn is_tun_virtual_ip(address: String) -> bool {
    is_proxy_tun_address(&address)
}

/// Check if an interface name corresponds to a virtual adapter (utun, feth, tailscale, docker, etc.).
#[uniffi::export]
pub fn is_virtual_nic(name: String) -> bool {
    is_virtual_interface_name(&name)
}

/// Check if an interface name looks like a real physical network interface (Wi-Fi, Ethernet).
#[uniffi::export]
pub fn is_physical_nic(name: String) -> bool {
    is_physical_interface_name(&name)
}

/// Render a compact terminal QR code for a given URL or text content.
///
/// In dark terminals, swaps dark and light colors so that white background border
/// and black QR modules are rendered correctly for optical scanning.
#[uniffi::export]
pub fn render_qr_ascii(content: String) -> Option<String> {
    let code = QrCode::new(content.as_bytes()).ok()?;
    let string = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build();
    Some(string)
}

// ---------------------------------------------------------------------------
// Discovery engine exports
// ---------------------------------------------------------------------------

use luciola::{DiscoveryConfig, DiscoveryEngine, PeerEvent};
use std::sync::Mutex;
use tokio::sync::oneshot;

/// Callbacks from the discovery engine. Products must implement all four;
/// `on_peer_updated` fires on profile/address changes, `on_peer_lost` when a
/// peer exits or ages out (update your peer table), `on_error` reports
/// fatal setup problems (e.g. discovery port occupied by another product).
#[uniffi::export(callback_interface)]
pub trait OnPeerDiscovered: Send + Sync {
    /// A new peer appeared; add it to the host's peer table.
    fn on_peer_discovered(&self, peer: DiscoveredPeer);
    /// A known peer's profile or address changed; replace the entry.
    fn on_peer_updated(&self, peer: DiscoveredPeer);
    /// A peer exited or aged out; remove it from the host's peer table.
    fn on_peer_lost(&self, node_id: String);
    /// Fatal setup problem (e.g. discovery port occupied); `code` is a stable
    /// `snake_case` wire code (see `errorCodes()`).
    fn on_error(&self, code: String, message: String);
}

/// Active P2P discovery session backed by the Luciola UDP broadcast engine.
///
/// The engine announces this device's presence (`entry`), replies to probes
/// (`alive`), keeps a periodic heartbeat (`presence`), and reports every newly
/// discovered LAN peer through the `OnPeerDiscovered` callback.
///
/// Supervision is built in so hosts do not re-implement it per platform:
/// - `node_id` is stable for the session's lifetime — engine restarts keep the
///   same identity and remote registries do not see a "new" device.
/// - `start` retries the UDP bind so a restart racing the old socket's release
///   does not silently fall back to an ephemeral port.
/// - `restart()` rebuilds the engine with the same listener (hosts call this on
///   network changes); `seconds_since_idle()` feeds host-side watchdogs.
#[derive(uniffi::Object)]
pub struct DiscoverySession {
    name: Mutex<String>,
    port: Mutex<u16>,
    product: Mutex<Option<String>>,
    extra_field: Mutex<Option<String>>,
    node_id: Mutex<String>,
    tcp_port: Mutex<Option<u16>>,
    public_key: Mutex<Option<Vec<u8>>>,
    manual_peers: Mutex<Vec<ManualPeer>>,
    product_filter: Mutex<Option<Vec<String>>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    listener: Mutex<Option<std::sync::Arc<dyn OnPeerDiscovered>>>,
    last_activity: std::sync::Arc<Mutex<std::time::SystemTime>>,
    bound: std::sync::Arc<Mutex<bool>>,
}

fn map_device_meta(meta: luciola_proto::DeviceMeta) -> DeviceMeta {
    let device_type = match meta.device_type {
        luciola_proto::DeviceType::Mobile => DeviceType::Mobile,
        luciola_proto::DeviceType::Tablet => DeviceType::Tablet,
        luciola_proto::DeviceType::Laptop => DeviceType::Laptop,
        luciola_proto::DeviceType::Desktop => DeviceType::Desktop,
        luciola_proto::DeviceType::Server => DeviceType::Server,
        luciola_proto::DeviceType::Wsl => DeviceType::Wsl,
        luciola_proto::DeviceType::Unknown => DeviceType::Unknown,
    };
    DeviceMeta {
        device_type,
        icon: meta.device_type.icon().to_string(),
        os: meta.os,
        arch: meta.arch,
        model: meta.model,
        device_id: meta.device_id,
    }
}

#[uniffi::export]
impl DiscoverySession {
    /// Create a session announcing `name` on the given UDP discovery port.
    ///
    /// `manualPeers` are unicast-only targets (host:port is the UDP discovery
    /// port) for peers that broadcasts cannot reach: cross-subnet hosts, VPN
    /// overlays (Tailscale/ZeroTier), or localhost debugging.
    ///
    /// `node_id`, `tcp_port` and `public_key` let the host pin the beacon's
    /// identity to ITS OWN key material (zero-trust pairing wants the
    /// advertised Ed25519 key to match the one the secure channel presents);
    /// pass `None` to let the engine generate them.
    #[uniffi::constructor]
    // 构造参数即对外 FFI API，参数表由调用方约定（clippy 8/7）。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        port: u16,
        manual_peers: Option<Vec<ManualPeer>>,
        product: Option<String>,
        extra: Option<String>,
        node_id: Option<String>,
        tcp_port: Option<u16>,
        public_key: Option<Vec<u8>>,
    ) -> Self {
        let chosen_node_id =
            node_id.unwrap_or_else(|| format!("uniffi_{:x}", rand::random::<u32>()));
        Self {
            name: Mutex::new(name),
            port: Mutex::new(port),
            product: Mutex::new(product),
            extra_field: Mutex::new(extra),
            manual_peers: Mutex::new(manual_peers.unwrap_or_default()),
            product_filter: Mutex::new(None),
            node_id: Mutex::new(chosen_node_id),
            tcp_port: Mutex::new(tcp_port),
            public_key: Mutex::new(public_key),
            shutdown_tx: Mutex::new(None),
            listener: Mutex::new(None),
            last_activity: std::sync::Arc::new(Mutex::new(std::time::SystemTime::now())),
            bound: std::sync::Arc::new(Mutex::new(false)),
        }
    }

    /// Replace the manual peer list; takes effect on the next `restart()`.
    pub fn set_manual_peers(&self, peers: Vec<ManualPeer>) {
        *self.manual_peers.lock().unwrap() = peers;
    }

    /// Restrict discovery to these `Profile.product` labels.
    ///
    /// `None` or an empty list accepts every product (the historical open
    /// mesh). Takes effect on the next `start()` / `restart()`. Use it when
    /// several luciola products share one discovery port or one machine:
    /// without a filter each product sees the others as peers and dials the
    /// channel port advertised in their profiles (the 2026-11-02 cross-dial).
    pub fn set_product_filter(&self, products: Option<Vec<String>>) {
        *self.product_filter.lock().unwrap() = products;
    }

    /// This session's stable engine node id. Companion sockets (sweeps, unicast
    /// reconciliation on the host side) should present the SAME identity so
    /// remote devices see ONE node, not a duplicate peer.
    pub fn node_id(&self) -> String {
        self.node_id.lock().unwrap().clone()
    }

    /// Whether the last engine start actually bound the requested discovery
    /// port. False means the port was occupied and never freed within the
    /// retry window — the UI should not claim "online".
    pub fn is_bound(&self) -> bool {
        *self.bound.lock().unwrap()
    }

    /// Seconds since the last peer discovery (or session start). Host watchdogs
    /// treat a long idle on a networked device as "engine stalled".
    pub fn seconds_since_idle(&self) -> f64 {
        let last = *self.last_activity.lock().unwrap();
        match last.elapsed() {
            Ok(d) => d.as_secs_f64(),
            Err(_) => f64::MAX,
        }
    }

    /// Start the engine on a dedicated background thread.
    pub fn start(self: std::sync::Arc<Self>, listener: Box<dyn OnPeerDiscovered>) {
        let listener: std::sync::Arc<dyn OnPeerDiscovered> = listener.into();
        *self.listener.lock().unwrap() = Some(listener.clone());
        self.spawn_engine(listener);
    }

    /// Stop the engine (announcing `exit` to neighbors) and rebuild it with the
    /// same listener and identity. Hosts call this when the network set changes;
    /// the internal bind-retry tolerates the old socket still releasing.
    pub fn restart(self: std::sync::Arc<Self>) {
        self.stop();
        if let Some(listener) = self.listener.lock().unwrap().clone() {
            self.spawn_engine(listener);
        }
    }

    /// Stop the session and broadcast `exit` to neighbors.
    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

// Private engine plumbing — a plain impl block so the UniFFI macro never sees it.
impl DiscoverySession {
    fn spawn_engine(&self, listener: std::sync::Arc<dyn OnPeerDiscovered>) {
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        *self.shutdown_tx.lock().unwrap() = Some(shutdown_tx);

        let name = self.name.lock().unwrap().clone();
        let port = *self.port.lock().unwrap();
        let node_id = self.node_id.lock().unwrap().clone();
        let product = self.product.lock().unwrap().clone();
        let extra = self.extra_field.lock().unwrap().clone();
        let tcp_port = *self.tcp_port.lock().unwrap();
        let public_key = self.public_key.lock().unwrap().clone();
        let product_filter = self.product_filter.lock().unwrap().clone();
        let manual_peers: Vec<(String, u16)> = self
            .manual_peers
            .lock()
            .unwrap()
            .iter()
            .map(|p| (p.host.clone(), p.port))
            .collect();
        let last_activity = std::sync::Arc::clone(&self.last_activity);
        let bound = std::sync::Arc::clone(&self.bound);
        *bound.lock().unwrap() = false;

        std::thread::Builder::new()
            .name("luciola-uniffi-engine".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(_) => return,
                };
                rt.block_on(async move {
                    // Same reasoning as the node binding: detect() shells out;
                    // keep it off this runtime's only worker thread.
                    let detected = tokio::task::spawn_blocking(luciola_net::DeviceDetector::detect)
                        .await
                        .unwrap_or_else(|_| luciola_proto::DeviceMeta {
                            device_type: luciola_proto::DeviceType::Unknown,
                            os: std::env::consts::OS.to_string(),
                            arch: std::env::consts::ARCH.to_string(),
                            model: None,
                            hostname: None,
                            device_id: None,
                        });
                    let profile = luciola::proto::Profile {
                        node_id,
                        name,
                        profile_rev: 1,
                        addresses: NetworkDetector::local_candidate_addresses(),
                        udp_port: port,
                        tcp_port: tcp_port.unwrap_or_else(|| port.wrapping_add(1)),
                        device_id: detected.device_id.clone(),
                        product,
                        extra,
                        device: Some(detected),
                        public_key,
                    };
                    let config = DiscoveryConfig {
                        self_profile: profile,
                        listen_port: port,
                        broadcast_port: port,
                        manual_peers,
                        // An empty allow-list means "no filter": the FFI
                        // caller passes None to clear, and serde-free hosts
                        // commonly hand over an empty list.
                        product_filter: product_filter.filter(|list| !list.is_empty()),
                        ..Default::default()
                    };

                    // A restart may race the previous socket releasing the port;
                    // retry instead of silently falling back to an ephemeral
                    // port where broadcast discovery cannot work.
                    //
                    // `DiscoveryEngine::bind` itself refuses to fall back unless
                    // the config opts in, so an occupied port is a real error
                    // here. The requested==0 (system-assigned) case is the only
                    // one where the bound port may legitimately differ.
                    let mut engine = None;
                    // The last real bind error. This used to be discarded, and a
                    // failure then reported "occupied by another process" — a
                    // guess that hid every other cause (permissions, address
                    // family, a caller-requested port the engine refused).
                    let mut last_error: Option<String> = None;
                    // 5s total: a restart must out-wait the previous engine
                    // thread's socket teardown (exit announce + drop) or the
                    // session silently ends up on an ephemeral port.
                    for _ in 0..25 {
                        match DiscoveryEngine::bind(config.clone()).await {
                            Ok(candidate) => {
                                let actual = candidate.local_port().await.unwrap_or(0);
                                if port == 0 || actual == port {
                                    *bound.lock().unwrap() = true;
                                    engine = Some(candidate);
                                    break;
                                }
                                // Defensive: a caller opted into fallback and the
                                // engine landed elsewhere; this session promises
                                // the well-known port, so retry.
                                last_error =
                                    Some(format!("bound port {actual} instead of {port}"));
                                drop(candidate);
                            }
                            Err(err) => last_error = Some(err.to_string()),
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    let Some(engine) = engine else {
                        *bound.lock().unwrap() = false;
                        let detail = last_error
                            .unwrap_or_else(|| "no bind attempt completed".to_string());
                        let info = ErrorInfo::new(
                            ErrorCode::BindFailed,
                            format!("discovery port {port} could not be bound: {detail}"),
                        );
                        listener.on_error(info.code_str().to_string(), info.message);
                        return;
                    };
                    let mut events = engine.subscribe();
                    engine.clone().spawn();
                    engine.announce().await;

                    loop {
                        // Match on recv() result explicitly: a broadcast
                        // RecvError (Lagged/Closed) must NOT disable this
                        // select branch permanently, or the engine loop
                        // silently stops processing packets.
                        let event = tokio::select! {
                            _ = &mut shutdown_rx => {
                                engine.announce_exit().await;
                                break;
                            }
                            event = events.recv() => match event {
                                Ok(ev) => ev,
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(_) => break,
                            },
                        };
                        *last_activity.lock().unwrap() = std::time::SystemTime::now();
                        let record = |p: luciola::PeerRecord| DiscoveredPeer {
                            node_id: p.node_id,
                            name: p.name,
                            ip: p.ip,
                            udp_port: p.udp_port,
                            tcp_port: p.tcp_port,
                            device: p.device.map(map_device_meta),
                            device_id: p.device_id,
                            product: p.product,
                            extra: p.extra,
                        };
                        match event {
                            PeerEvent::Found(p) => listener.on_peer_discovered(record(p)),
                            PeerEvent::Updated(p) => listener.on_peer_updated(record(p)),
                            PeerEvent::Lost(id) => listener.on_peer_lost(id),
                        }
                    }
                });
            })
            .ok();
    }
}

// ---------------------------------------------------------------------------
// Link racing (Happy Eyeballs) exports
// ---------------------------------------------------------------------------

/// Per-channel dial outcome.
#[derive(uniffi::Record, Clone, Debug, PartialEq)]
pub struct DialChannel {
    /// Address this channel dialled.
    pub address: String,
    /// What happened to this channel.
    pub status: DialStatus,
    /// Connect latency in milliseconds, when the attempt succeeded.
    pub rtt_ms: Option<f64>,
}

/// Fate of one candidate in a Happy Eyeballs race.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialStatus {
    /// Connected first; the caller dials on this address.
    Won,
    /// A sibling channel won and this attempt was cancelled.
    Cancelled,
    /// The attempt exceeded its connect timeout.
    Timeout,
}

/// Overall race outcome: winning address plus per-channel detail.
#[derive(uniffi::Record, Clone, Debug, PartialEq)]
pub struct RaceOutcome {
    /// Address that won the race, if any.
    pub winner: Option<String>,
    /// Connect latency of the winner, in milliseconds.
    pub rtt_ms: Option<f64>,
    /// Per-candidate outcome, in input order.
    pub channels: Vec<DialChannel>,
}

fn map_race_outcome(o: luciola::link::RaceOutcome) -> RaceOutcome {
    RaceOutcome {
        winner: o.winner,
        rtt_ms: o.rtt_ms,
        channels: o
            .channels
            .into_iter()
            .map(|c| DialChannel {
                address: c.address,
                status: match c.status {
                    luciola::link::DialStatus::Won => DialStatus::Won,
                    luciola::link::DialStatus::Cancelled => DialStatus::Cancelled,
                    luciola::link::DialStatus::Timeout => DialStatus::Timeout,
                },
                rtt_ms: c.rtt_ms,
            })
            .collect(),
    }
}

/// Selection policy shared with the demos: first 3 IPv4 candidates plus the
/// first IPv6 GUA. Feed the result into [race_connect].
#[uniffi::export]
pub fn default_race_candidates(addresses: Vec<String>) -> Vec<String> {
    luciola::link::default_candidates(&addresses)
}

/// Race TCP dials across `addresses` on `port` (Happy Eyeballs): the first
/// connect wins, the rest are cancelled. Blocking; call off the UI thread.
#[uniffi::export]
pub fn race_connect(
    addresses: Vec<String>,
    port: u16,
    attempt_timeout_ms: Option<u64>,
    stagger_ms: Option<u64>,
) -> RaceOutcome {
    let mut config = luciola::link::RaceConfig::default();
    if let Some(t) = attempt_timeout_ms {
        config.attempt_timeout = std::time::Duration::from_millis(t);
    }
    if let Some(t) = stagger_ms {
        config.stagger = std::time::Duration::from_millis(t);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build race runtime");
    rt.block_on(luciola::link::race_connect(addresses, port, config))
        .pipe(map_race_outcome)
}

trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}
impl<T> Pipe for T {}

// ---------------------------------------------------------------------------
// Trust & pairing exports
// ---------------------------------------------------------------------------

/// How much a paired device may do without per-action confirmation.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustLevel {
    /// Own devices: silent/background push allowed.
    Full,
    /// Paired but restricted: per-action confirmation required.
    Partial,
}

/// A paired device entry.
#[derive(uniffi::Record, Clone, Debug, PartialEq)]
pub struct TrustedDeviceInfo {
    /// Stable per-device grouping id.
    pub device_id: String,
    /// Human-readable name at pairing time.
    pub name: String,
    /// Ed25519 public key (32 bytes) — the security identity.
    pub public_key: Vec<u8>,
    /// Cached `sha256:<hex>` fingerprint of `public_key`.
    pub fingerprint: String,
    /// Current trust level.
    pub level: TrustLevel,
    /// When the device was pinned (epoch milliseconds).
    pub pinned_at_ms: u64,
}

/// A generated or restored device identity. Keep `seed` secret.
#[derive(uniffi::Record, Clone, Debug, PartialEq)]
pub struct DeviceIdentityInfo {
    /// 32-byte Ed25519 seed — persist it in secret storage, never log it.
    pub seed: Vec<u8>,
    /// Ed25519 public key derived from `seed`.
    pub public_key: Vec<u8>,
    /// `sha256:<hex>` fingerprint of `public_key`.
    pub fingerprint: String,
    /// 6-digit on-screen comparison pin.
    pub short_pin: String,
}

/// Persisted trust list. Serialize with [TrustStore::to_json] and store the
/// bytes in the product's secret storage; unpaired peers are simply absent
/// (default posture: deny).
#[derive(uniffi::Object)]
pub struct TrustStore {
    inner: std::sync::Mutex<luciola::trust::TrustStore>,
}

#[uniffi::export]
impl TrustStore {
    #[uniffi::constructor]
    /// Restore a trust store from its JSON form, or start empty.
    pub fn new(from_json: Option<String>) -> Self {
        let inner = from_json
            .and_then(|j| luciola::trust::TrustStore::from_json(&j).ok())
            .unwrap_or_default();
        Self {
            inner: std::sync::Mutex::new(inner),
        }
    }

    /// Pair or re-pair a device (replaces the entry with the same public key).
    pub fn trust_device(&self, device: TrustedDeviceInfo) {
        self.inner
            .lock()
            .unwrap()
            .trust_device(luciola::trust::TrustedDevice {
                device_id: device.device_id,
                name: device.name,
                public_key: device.public_key,
                fingerprint: device.fingerprint,
                level: match device.level {
                    TrustLevel::Full => luciola::trust::TrustLevel::Full,
                    TrustLevel::Partial => luciola::trust::TrustLevel::Partial,
                },
                pinned_at_ms: device.pinned_at_ms,
            });
    }

    /// Trust level for a public key; absent = unpaired.
    pub fn level_of(&self, public_key: Vec<u8>) -> Option<TrustLevel> {
        self.inner
            .lock()
            .unwrap()
            .level_of(&public_key)
            .map(|l| match l {
                luciola::trust::TrustLevel::Full => TrustLevel::Full,
                luciola::trust::TrustLevel::Partial => TrustLevel::Partial,
            })
    }

    /// Remove a paired device by fingerprint.
    pub fn remove(&self, fingerprint: String) -> bool {
        self.inner.lock().unwrap().remove(&fingerprint)
    }

    /// Every paired device, in insertion order.
    pub fn entries(&self) -> Vec<TrustedDeviceInfo> {
        self.inner
            .lock()
            .unwrap()
            .entries()
            .iter()
            .map(|d| TrustedDeviceInfo {
                device_id: d.device_id.clone(),
                name: d.name.clone(),
                public_key: d.public_key.clone(),
                fingerprint: d.fingerprint.clone(),
                level: match d.level {
                    luciola::trust::TrustLevel::Full => TrustLevel::Full,
                    luciola::trust::TrustLevel::Partial => TrustLevel::Partial,
                },
                pinned_at_ms: d.pinned_at_ms,
            })
            .collect()
    }

    /// JSON serialization for persistence.
    pub fn to_json(&self) -> String {
        self.inner.lock().unwrap().to_json().unwrap_or_default()
    }
}

/// Generate a fresh device identity (Ed25519). Keep the seed secret.
#[uniffi::export]
pub fn generate_device_identity() -> DeviceIdentityInfo {
    let id = luciola::trust::generate_identity();
    DeviceIdentityInfo {
        seed: id.seed,
        public_key: id.public_key,
        fingerprint: id.fingerprint,
        short_pin: id.short_pin,
    }
}

/// Restore an identity from a persisted 32-byte seed.
#[uniffi::export]
pub fn identity_from_seed(seed: Vec<u8>) -> DeviceIdentityInfo {
    let id = luciola::trust::identity_from_seed(&seed);
    DeviceIdentityInfo {
        seed: id.seed,
        public_key: id.public_key,
        fingerprint: id.fingerprint,
        short_pin: id.short_pin,
    }
}

/// `sha256:<hex>` fingerprint of an Ed25519 public key.
#[uniffi::export]
pub fn identity_fingerprint(public_key: Vec<u8>) -> String {
    luciola::trust::fingerprint(&public_key)
}

/// Failure to derive a static (identity-derived) WAN link secret.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum WanLinkFfiError {
    /// The seed or the peer key is unusable (wrong length, not a curve point,
    /// or a small-order point that yields an all-zero shared secret).
    #[error("wan link: {detail}")]
    BadInput {
        /// Engine detail, safe to log: it names the shape, never the bytes.
        detail: String,
    },
}

/// Derive the static WAN rendezvous PSK shared with `peer_public_key`.
///
/// Any pair of devices that hold each other's Ed25519 public keys (i.e. that
/// are paired) derives the same 32 bytes without exchanging anything, so a
/// trusted peer can meet across networks without a fresh invite. The secret is
/// key material: keep it in memory, never log it.
#[uniffi::export]
pub fn derive_wan_link_psk(
    identity_seed: Vec<u8>,
    peer_public_key: Vec<u8>,
) -> Result<Vec<u8>, WanLinkFfiError> {
    luciola::wan::link::derive_wan_link_psk(&identity_seed, &peer_public_key)
        .map(|psk| psk.to_vec())
        .map_err(|e| WanLinkFfiError::BadInput {
            detail: e.to_string(),
        })
}

/// 6-digit on-screen comparison pin for pairing.
#[uniffi::export]
pub fn identity_short_pin(public_key: Vec<u8>) -> String {
    luciola::trust::short_pin(&public_key)
}

/// Symmetrical 6-digit on-screen comparison pin between two devices during pairing.
#[uniffi::export]
pub fn comparison_pin(local_pk: Vec<u8>, remote_pk: Vec<u8>) -> String {
    luciola::trust::comparison_pin(&local_pk, &remote_pk)
}

/// Sign a message with a persisted seed.
#[uniffi::export]
pub fn sign_message(seed: Vec<u8>, message: Vec<u8>) -> Vec<u8> {
    luciola::trust::sign(&seed, &message)
}

/// Verify a signature against an Ed25519 public key.
#[uniffi::export]
pub fn verify_message(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    luciola::trust::verify(&public_key, &message, &signature)
}

// ---------------------------------------------------------------------------
// Relay session crypto exports (luciola-relay "frame_aead_v3")
// ---------------------------------------------------------------------------
//
// The relay wire protocol negotiates per-frame AES-256-GCM with X25519
// ephemeral keys inside its own JSON handshake. Android shares the canonical
// Rust implementation through these exports; iOS re-implements the same
// steps on CryptoKit and `core/tests/fixtures/wire/cases.json` pins both to
// identical vectors. See luciola::relay_crypto for the protocol details.

/// X25519 ephemeral key pair for one relay session.
#[derive(uniffi::Record)]
pub struct RelayEphemeralKeyPair {
    /// X25519 secret key (32 bytes) — never send this on the wire.
    pub secret: Vec<u8>,
    /// X25519 public key (32 bytes) to send to the peer.
    pub public: Vec<u8>,
}

/// Per-direction AEAD keys derived for one relay session.
#[derive(uniffi::Record)]
pub struct RelaySessionKeys {
    /// Key for frames THIS device sends.
    pub send_key: Vec<u8>,
    /// Key for frames the peer sends.
    pub recv_key: Vec<u8>,
}

/// Fresh X25519 ephemeral key pair for one relay session.
#[uniffi::export]
pub fn relay_ephemeral_keypair() -> RelayEphemeralKeyPair {
    let (secret, public) = luciola::relay_crypto::ephemeral_keypair();
    RelayEphemeralKeyPair {
        secret: secret.to_vec(),
        public: public.to_vec(),
    }
}

/// Public key for a (serialized) ephemeral secret.
#[uniffi::export]
pub fn relay_ephemeral_public(secret: Vec<u8>) -> Vec<u8> {
    let secret: [u8; 32] = secret
        .try_into()
        .expect("ephemeral secret must be 32 bytes");
    luciola::relay_crypto::ephemeral_public(&secret).to_vec()
}

/// The byte string the Ed25519 handshake signature covers.
///
/// Pass `ephemeral_public` only when the handshake carries the X25519
/// ephemeral key; legacy peers sign `"{timestamp_ms}:{node_id}"`.
#[uniffi::export]
pub fn relay_signed_handshake_payload(
    timestamp_ms: u64,
    node_id: String,
    ephemeral_public: Option<Vec<u8>>,
) -> String {
    let eph: Option<[u8; 32]> =
        ephemeral_public.map(|v| v.try_into().expect("ephemeral public key must be 32 bytes"));
    luciola::relay_crypto::signed_handshake_payload(timestamp_ms, &node_id, eph.as_ref())
}

/// SHA-256 over both raw handshake byte strings, initiator first.
#[uniffi::export]
pub fn relay_transcript_hash(
    initiator_handshake: Vec<u8>,
    responder_handshake: Vec<u8>,
) -> Vec<u8> {
    luciola::relay_crypto::transcript_hash(&initiator_handshake, &responder_handshake).to_vec()
}

/// Derive the two directional traffic keys for one relay session.
#[uniffi::export]
pub fn relay_session_keys(
    ephemeral_secret: Vec<u8>,
    peer_ephemeral_public: Vec<u8>,
    transcript: Vec<u8>,
    initiator_fingerprint: String,
    responder_fingerprint: String,
    is_initiator: bool,
) -> RelaySessionKeys {
    let keys = luciola::relay_crypto::session_keys(
        (&ephemeral_secret[..])
            .try_into()
            .expect("ephemeral secret must be 32 bytes"),
        (&peer_ephemeral_public[..])
            .try_into()
            .expect("peer ephemeral public key must be 32 bytes"),
        (&transcript[..])
            .try_into()
            .expect("transcript hash must be 32 bytes"),
        &initiator_fingerprint,
        &responder_fingerprint,
        is_initiator,
    )
    .expect("session key derivation failed");
    RelaySessionKeys {
        send_key: keys.0.to_vec(),
        recv_key: keys.1.to_vec(),
    }
}

/// Seal one relay frame payload (AES-256-GCM, AAD = the 12-byte frame header).
#[uniffi::export]
pub fn relay_aead_seal(key: Vec<u8>, seq: u64, aad: Vec<u8>, plaintext: Vec<u8>) -> Vec<u8> {
    luciola::relay_crypto::aead_seal(
        (&key[..]).try_into().expect("AEAD key must be 32 bytes"),
        seq,
        &aad,
        &plaintext,
    )
}

/// Errors surfaced by the relay crypto exports.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RelayCryptoError {
    /// AEAD open failed: tampering or a wrong key/sequence.
    #[error("AEAD open failed: frame tampered with, or the wrong key/seq")]
    AeadOpenFailed,
    /// The supplied AEAD key was not 32 bytes.
    #[error("AEAD key must be 32 bytes")]
    BadKeyLength,
}

/// Open one relay frame payload. Throws on tampering or a key/seq mismatch.
#[uniffi::export]
pub fn relay_aead_open(
    key: Vec<u8>,
    seq: u64,
    aad: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, RelayCryptoError> {
    let key: [u8; 32] = key.try_into().map_err(|_| RelayCryptoError::BadKeyLength)?;
    luciola::relay_crypto::aead_open(&key, seq, &aad, &ciphertext)
        .map_err(|_| RelayCryptoError::AeadOpenFailed)
}

/// Raw HKDF-SHA256, exported for the cross-language wire vectors.
#[uniffi::export]
pub fn relay_hkdf_sha256(ikm: Vec<u8>, salt: Vec<u8>, info: Vec<u8>, out_len: u32) -> Vec<u8> {
    luciola::relay_crypto::hkdf_sha256(&ikm, &salt, &info, out_len as usize)
}

// ---------------------------------------------------------------------------
// Secure link session exports
// ---------------------------------------------------------------------------

use luciola::link::secure::{accept_secure, connect_secure_raced, connect_secure_raced_tofu};
use luciola_tunnel::tunnel_link::{TunnelBase, TunnelLink, TunnelReporter};
use luciola_tunnel::{ForwardRule, TunnelError};
use tokio::sync::mpsc;

/// Events from a [SecureSession]: state transitions and decrypted messages.
#[uniffi::export(callback_interface)]
pub trait SecureSessionListener: Send + Sync {
    /// `state`: "connected" | "closed" | "error"; `detail` carries the peer
    /// fingerprint on connect and the error message on failure.
    fn on_state(&self, state: String, detail: Option<String>);
    /// `peer_fingerprint` is the authenticated identity of the sender (the
    /// engine verified it during the handshake); `remote_addr` is the socket
    /// endpoint the frame physically arrived from. Hosts use them to route
    /// the datagram without reverse-engineering session state.
    fn on_message(&self, message: Vec<u8>, peer_fingerprint: String, remote_addr: Option<String>);
}

#[derive(Clone)]
enum LinkRole {
    /// `pinned = None` → 发起侧 TOFU（学习对端公钥，`connect_secure_raced_tofu`）。
    Dial(Vec<String>, u16, Option<Vec<u8>>, bool),
    Listen(u16, Option<Vec<u8>>),
}

/// Link health counters for UI/diagnostics.
#[derive(uniffi::Record, Clone, Debug, PartialEq)]
pub struct LinkStats {
    /// Frames written to the socket.
    pub frames_sent: u64,
    /// Frames read from the socket.
    pub frames_received: u64,
    /// Successful connections established (including reconnects).
    pub connections_established: u64,
    /// Reconnect attempts started after a drop.
    pub reconnect_attempts: u64,
    /// `send()` 被调用且 **try_send 成功**（= 入队成功）的次数。
    ///
    /// 与 [Self::frames_dequeued]、[Self::frames_sent] 三个数放在一起才能定位
    /// 「入队成功但没发出去」到底发生在哪一步：
    /// - enqueued > dequeued ⇒ 帧还在队列里或队列被丢（会话被替换/孤儿化）
    /// - dequeued > sent      ⇒ 帧在链路循环里被丢（写失败 / select! 分支）
    pub frames_enqueued: u64,
    /// 链路循环从出站队列**取走**的帧数。
    pub frames_dequeued: u64,
}

/// 转发规则（T3 `enable_forward_endpoint` / v2 `enable_remote_endpoint`）：
/// 单主机（IP 字面量或主机名）上的端口区间，含端点；`udp` 同时放行 DOPEN。
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ForwardRuleDto {
    /// IP literal or hostname (normalised to lowercase).
    pub host: String,
    /// Inclusive lower port bound.
    pub port_from: u16,
    /// Inclusive upper port bound.
    pub port_to: u16,
    /// v2：true = 本规则同时放行 UDP 数据报拨号；false 仅 TCP（v1 语义）。
    pub udp: bool,
}

/// 一条转发状态（T3 `forward_stats`）：历史折叠累计 + 实际监听端口 + 类别。
/// `kind` ∈ {"local", "udp_local", "remote_endpoint", "endpoint", "remote"}。
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ForwardStatusDto {
    /// Whether the forward / endpoint is currently bound.
    pub active: bool,
    /// Port actually bound (system-assigned when 0 was requested).
    pub listen_port: u16,
    /// Channels currently relaying bytes.
    pub channels_open: u64,
    /// Channels granted since registration.
    pub channels_total: u64,
    /// OPEN / DOPEN rejected by the ACL.
    pub dial_denied: u64,
    /// Allowed dials that failed or timed out.
    pub dial_failed: u64,
    /// Row kind: local / udp_local / remote_endpoint / endpoint / remote.
    pub kind: String,
}

/// One authenticated encrypted channel (see `luciola::link::secure`).
/// Message-oriented for FFI friendliness: `send` queues an encrypted frame;
/// received frames are decrypted and delivered through the listener.
#[derive(uniffi::Object)]
pub struct SecureSession {
    identity_seed: Vec<u8>,
    outbound_tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    connected: std::sync::Arc<std::sync::atomic::AtomicBool>,
    stats: std::sync::Arc<LinkStatsCounters>,
    timings: std::sync::Arc<LinkTimings>,
    /// T3 隧道链路控制面（独立 cmd + supervisor 线程对；一条链路复用）。
    tunnel: std::sync::Arc<TunnelLink>,
    /// 最近一次 spawn 的 listener —— 隧道事件（error/retrying）转发到它。
    tunnel_listener: Mutex<Option<std::sync::Arc<dyn SecureSessionListener>>>,
    /// 最近一次连接学到的对端身份公钥。发起侧 TOFU（`pinned = None`）时这是
    /// **从握手里学来的**原始 key —— 调用方（如「手填地址」配对）拿它落盘钉存，
    /// 之后才能用 pinned 模式拨号。`None` = 尚未连上过。
    peer_public_key: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    /// 「只断**当前这条连接**」的信号槽。Listen 角色的关键区分：[`Self::disconnect`]
    /// 拆的是**整条链路**（含 accept 循环与监听端口），而入站清理（陌生会话超时、
    /// 拒绝、等批准超时）只想丢掉**这一条**连接、让 accept 循环继续接下一个 ——
    /// 否则第一条陌生连接的清理会把宿主的监听器整个带死（真机实测：一条超期的
    /// 配对申请让桌面从此 TCP 连不上，直到重启）。
    drop_channel_tx: std::sync::Arc<std::sync::Mutex<Option<mpsc::Sender<()>>>>,
    /// Monotonic session generation counter so an exiting old link/WAN pump
    /// cannot clobber `connected` or emit a stale `"closed"` after a newer
    /// link or `attach_wan_channel` has taken over.
    generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Serializes `disconnect()`, `spawn_link()`, and `attach_wan_channel()` so
    /// concurrent lifecycle transitions cannot install a live pump after
    /// `disconnect()` has already returned.
    lifecycle: Mutex<()>,
}

/// Upper bound (24 h) on keepalive/retry timers so `Instant::now() + period`
/// can never overflow platform instant arithmetic.
const MAX_LINK_TIMER_MS: u64 = 86_400_000;

/// Ordered OS-thread callback dispatcher used by `attach_wan_channel` so
/// foreign `SecureSessionListener` callbacks never execute on `wan_runtime()`'s
/// 2 Tokio worker threads (preventing both nested `block_on` panics and worker
/// starvation). Exits cleanly once its sender is dropped.
pub(crate) struct CallbackDispatcher {
    tx: std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>,
}

impl CallbackDispatcher {
    pub(crate) fn spawn(thread_name: &'static str) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let _ = std::thread::Builder::new()
            .name(thread_name.to_string())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job();
                }
            });
        Self { tx }
    }

    pub(crate) fn dispatch<F: FnOnce() + Send + 'static>(&self, f: F) {
        let _ = self.tx.send(Box::new(f));
    }
}

/// Retry/keepalive timings, adjustable before/after connect.
struct LinkTimings {
    reconnect_min_ms: std::sync::atomic::AtomicU64,
    reconnect_max_ms: std::sync::atomic::AtomicU64,
    jitter_pct: std::sync::atomic::AtomicU64,
    keepalive_ms: std::sync::atomic::AtomicU64,
    dead_after_ms: std::sync::atomic::AtomicU64,
}

impl Default for LinkTimings {
    fn default() -> Self {
        let v = |x: u64| std::sync::atomic::AtomicU64::new(x);
        Self {
            reconnect_min_ms: v(1_000),
            reconnect_max_ms: v(60_000),
            jitter_pct: v(20),
            keepalive_ms: v(15_000),
            dead_after_ms: v(30_000),
        }
    }
}

impl LinkTimings {
    fn backoff(&self, base: std::time::Duration) -> std::time::Duration {
        let jitter = self.jitter_pct.load(std::sync::atomic::Ordering::Relaxed) as f64 / 100.0;
        let factor = 1.0 + jitter * (2.0 * (rand::random::<f64>() - 0.5));
        let max = self
            .reconnect_max_ms
            .load(std::sync::atomic::Ordering::Relaxed) as f64;
        std::time::Duration::from_millis(((base.as_millis() as f64 * factor).min(max)) as u64)
    }
}

#[derive(Default)]
struct LinkStatsCounters {
    frames_sent: std::sync::atomic::AtomicU64,
    frames_received: std::sync::atomic::AtomicU64,
    connections: std::sync::atomic::AtomicU64,
    reconnects: std::sync::atomic::AtomicU64,
    frames_enqueued: std::sync::atomic::AtomicU64,
    frames_dequeued: std::sync::atomic::AtomicU64,
}

#[uniffi::export]
impl SecureSession {
    #[uniffi::constructor]
    /// Create a channel bound to a 32-byte Ed25519 identity seed.
    pub fn new(identity_seed: Vec<u8>) -> Self {
        let tunnel = TunnelLink::new(identity_seed.clone());
        Self {
            identity_seed,
            outbound_tx: Mutex::new(None),
            shutdown_tx: Mutex::new(None),
            connected: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            peer_public_key: std::sync::Arc::new(std::sync::Mutex::new(None)),
            drop_channel_tx: std::sync::Arc::new(std::sync::Mutex::new(None)),
            generation: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            lifecycle: Mutex::new(()),
            stats: std::sync::Arc::new(LinkStatsCounters::default()),
            timings: std::sync::Arc::new(LinkTimings::default()),
            tunnel,
            tunnel_listener: Mutex::new(None),
        }
    }

    /// Retry policy for auto-reconnect: exponential 2x from `min_ms` to
    /// `max_ms`, each delay jittered by +-`jitter_pct` percent (anti-thundering-herd).
    pub fn set_retry_policy(&self, min_ms: u64, max_ms: u64, jitter_pct: u64) {
        let t = &self.timings;
        let min_c = min_ms.min(MAX_LINK_TIMER_MS);
        let max_c = max_ms.min(MAX_LINK_TIMER_MS).max(min_c);
        t.reconnect_min_ms
            .store(min_c, std::sync::atomic::Ordering::Relaxed);
        t.reconnect_max_ms
            .store(max_c, std::sync::atomic::Ordering::Relaxed);
        t.jitter_pct
            .store(jitter_pct.min(90), std::sync::atomic::Ordering::Relaxed);
    }

    /// Keepalive cadence: ping after `interval_ms` idle, peer considered dead
    /// after `dead_after_ms` of silence. Hosts raise both under Android Doze.
    pub fn set_keepalive(&self, interval_ms: u64, dead_after_ms: u64) {
        let t = &self.timings;
        let interval_c = interval_ms.min(MAX_LINK_TIMER_MS);
        let dead_c = dead_after_ms.min(MAX_LINK_TIMER_MS).max(interval_c);
        t.keepalive_ms
            .store(interval_c, std::sync::atomic::Ordering::Relaxed);
        t.dead_after_ms
            .store(dead_c, std::sync::atomic::Ordering::Relaxed);
    }

    /// Link health counters (sent/received frames, connections, retries).
    pub fn stats(&self) -> LinkStats {
        let s = &self.stats;
        LinkStats {
            frames_sent: s.frames_sent.load(std::sync::atomic::Ordering::Relaxed),
            frames_received: s.frames_received.load(std::sync::atomic::Ordering::Relaxed),
            connections_established: s.connections.load(std::sync::atomic::Ordering::Relaxed),
            reconnect_attempts: s.reconnects.load(std::sync::atomic::Ordering::Relaxed),
            frames_enqueued: s.frames_enqueued.load(std::sync::atomic::Ordering::Relaxed),
            frames_dequeued: s.frames_dequeued.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Race-dial every candidate address (Happy Eyeballs) and run the
    /// authenticated handshake on the winning socket, with a PINNED peer key.
    ///
    /// With `auto_reconnect` the session re-dials with exponential backoff
    /// (1s..30s) whenever the channel drops, until `disconnect()`.
    pub fn connect(
        self: std::sync::Arc<Self>,
        addresses: Vec<String>,
        port: u16,
        pinned_peer_public_key: Option<Vec<u8>>,
        auto_reconnect: bool,
        listener: Box<dyn SecureSessionListener>,
    ) {
        self.spawn_link(
            LinkRole::Dial(addresses, port, pinned_peer_public_key, auto_reconnect),
            listener,
        );
    }

    /// Accept connections in a LOOP (one at a time). `expected_peer`: pin the
    /// peer key, or None to accept any identity (TOFU — check the reported
    /// fingerprint). The listener re-arms after each channel closes.
    pub fn listen(
        self: std::sync::Arc<Self>,
        port: u16,
        expected_peer: Option<Vec<u8>>,
        listener: Box<dyn SecureSessionListener>,
    ) {
        self.spawn_link(LinkRole::Listen(port, expected_peer), listener);
    }

    /// Take ownership of an established [`WanChannel`] and drive its
    /// authenticated [`luciola::link::secure::SecureStream`] through this
    /// session's existing `send` / `on_message` / `stats` / `disconnect` surface.
    ///
    /// Stops any prior LAN link and pauses the LAN dual-port tunnel (`TunnelLink`).
    /// WAN sessions do not auto-reconnect (see `docs/DECISIONS.md`); on drop,
    /// `on_state("closed", None)` is emitted and the caller decides whether to redial.
    pub fn attach_wan_channel(
        self: std::sync::Arc<Self>,
        channel: Arc<WanChannel>,
        listener: Box<dyn SecureSessionListener>,
    ) -> Result<(), WanFfiError> {
        let mut stream = channel
            .take_stream()?
            .ok_or_else(|| WanFfiError::InvalidConfig {
                detail: "WanChannel already attached or shut down".into(),
            })?;

        let listener: std::sync::Arc<dyn SecureSessionListener> = listener.into();
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (drop_tx, mut drop_rx) = mpsc::channel::<()>(1);
        let peer_fp = stream.peer_fingerprint();

        let my_gen = {
            let _life = self.lifecycle.lock().unwrap();
            self.disconnect_locked();
            let g = self
                .generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            *self.shutdown_tx.lock().unwrap() = Some(shutdown_tx);
            *self.outbound_tx.lock().unwrap() = Some(out_tx);
            self.stats
                .connections
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.connected
                .store(true, std::sync::atomic::Ordering::SeqCst);
            *self.peer_public_key.lock().unwrap() = Some(stream.peer_public_key.clone());
            *self.drop_channel_tx.lock().unwrap() = Some(drop_tx);
            g
        };

        let connected = self.connected.clone();
        let stats = self.stats.clone();
        let timings = self.timings.clone();
        let generation = self.generation.clone();
        let cb_dispatcher = CallbackDispatcher::spawn("luciola-wan-cb");
        {
            let l = listener.clone();
            let fp = peer_fp;
            cb_dispatcher.dispatch(move || l.on_state("connected".into(), Some(fp)));
        }

        wan_runtime().spawn(async move {
            let ka_ms = timings
                .keepalive_ms
                .load(std::sync::atomic::Ordering::Relaxed);
            let mut keepalive = (ka_ms > 0).then(|| {
                let mut iv = tokio::time::interval(std::time::Duration::from_millis(ka_ms));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                iv.reset();
                iv
            });
            let mut awaiting_pong = false;
            /// Drain frames already accepted by `send()` before closing the
            /// socket. Uses a per-frame stall timeout so slow WAN links making
            /// forward progress finish flushing, while a half-open or stalled
            /// peer cannot pin `wan_runtime()` indefinitely.
            async fn drain_outbound(
                out_rx: &mut mpsc::Receiver<Vec<u8>>,
                stream: &mut luciola::link::secure::SecureStream,
                stats: &LinkStatsCounters,
            ) {
                const PER_FRAME_STALL_TIMEOUT: std::time::Duration =
                    std::time::Duration::from_secs(3);
                while let Ok(m) = out_rx.try_recv() {
                    stats
                        .frames_dequeued
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    match tokio::time::timeout(PER_FRAME_STALL_TIMEOUT, stream.send(&m)).await {
                        Ok(Ok(())) => {
                            stats
                                .frames_sent
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
            }
            loop {
                let mut buf = Vec::new();
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        drain_outbound(&mut out_rx, &mut stream, &stats).await;
                        let _ = stream.shutdown().await;
                        break;
                    }
                    _ = drop_rx.recv() => {
                        drain_outbound(&mut out_rx, &mut stream, &stats).await;
                        let _ = stream.shutdown().await;
                        break;
                    }
                    _ = async {
                        if let Some(ref mut iv) = keepalive {
                            iv.tick().await;
                        }
                    }, if keepalive.is_some() => {
                        if awaiting_pong {
                            break;
                        }
                        if stream.send(&[]).await.is_err() {
                            break;
                        }
                        awaiting_pong = true;
                    }
                    msg = out_rx.recv() => match msg {
                        Some(m) => {
                            stats.frames_dequeued.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if let Some(ref mut iv) = keepalive {
                                iv.reset();
                            }
                            awaiting_pong = false;
                            if stream.send(&m).await.is_ok() {
                                stats.frames_sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            } else {
                                break;
                            }
                        }
                        None => break,
                    },
                    frame = stream.recv(&mut buf) => {
                        if let Some(ref mut iv) = keepalive {
                            iv.reset();
                        }
                        awaiting_pong = false;
                        if frame.is_err() {
                            break;
                        }
                        if !buf.is_empty() {
                            stats.frames_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let remote_addr = stream.remote_addr().map(|a| a.to_string());
                            let fp = stream.peer_fingerprint();
                            let l = listener.clone();
                            cb_dispatcher.dispatch(move || l.on_message(buf, fp, remote_addr));
                        }
                    }
                }
            }
            if generation.load(std::sync::atomic::Ordering::SeqCst) == my_gen {
                connected.store(false, std::sync::atomic::Ordering::SeqCst);
                let l = listener.clone();
                cb_dispatcher.dispatch(move || l.on_state("closed".into(), None));
            }
        });

        Ok(())
    }

    /// 对端的 Ed25519 身份公钥（最近一次连接的）。发起侧 TOFU 时这把 key 是
    /// **学来的**：调用方必须在首次连接后取走并钉存，否则重连走不了 pinned 模式。
    // The camelCase name is the FFI symbol the consumers already bind to.
    #[allow(non_snake_case)]
    pub fn peerPublicKey(&self) -> Option<Vec<u8>> {
        self.peer_public_key.lock().unwrap().clone()
    }

    /// 只断**当前这条连接**（Listen 角色的 accept 循环继续接下一个；Dial+auto 重拨）。
    ///
    /// 与 [`Self::disconnect`] 的语义差异是故意的也是关键的：入站会话清理（陌生连接
    /// 超时、拒绝配对、等批准超时）必须用这里 —— 用 [`Self::disconnect`] 会把监听
    /// 端口一起拆掉，宿主从此 TCP 连不上（真机实测过，见字段注释）。
    // The camelCase name is the FFI symbol the consumers already bind to.
    #[allow(non_snake_case)]
    pub fn closeCurrentChannel(&self) {
        if let Some(tx) = self.drop_channel_tx.lock().unwrap().take() {
            // `send()` is async; dropping its future would never signal the pump.
            let _ = tx.try_send(());
        }
    }

    /// Queue an encrypted frame. False when not connected OR the outbound
    /// queue is full (peer stalled) — back off and retry.
    pub fn send(&self, message: Vec<u8>) -> bool {
        if !self.connected.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        match self.outbound_tx.lock().unwrap().as_ref() {
            Some(tx) => {
                let ok = tx.try_send(message).is_ok();
                if ok {
                    self.stats
                        .frames_enqueued
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                ok
            }
            None => false,
        }
    }

    /// Whether the channel currently holds an authenticated connection.
    pub fn is_connected(&self) -> bool {
        self.connected.load(std::sync::atomic::Ordering::SeqCst)
    }

    // ---------------- T3/T4：隧道链路转发（数据面不跨 FFI，D7） ----------------

    /// 注册本地监听端口，经隧道转发到对端 `host:port`（仅 connect()/Dial 角色）。
    /// `host` 为 IP 字面量或主机名（v2：主机名由对端解析并按会话钉扎）。
    /// `listen_port=0` → 系统分配，实端口见 [`Self::forward_stats`]。
    /// 同步完成目标校验与端口冲突探测：失败返回 false 并 on_state(
    /// "error", "forward_bind_failed: …" / 校验信息)。懒建立：首个注册后才建隧道。
    pub fn start_local_forward(&self, listen_port: u16, host: String, port: u16) -> bool {
        self.tunnel_result(self.tunnel.start_local_forward(listen_port, host, port))
    }

    /// 注销本地转发（停止 Guard + 折叠计数）。未注册返回 false。
    pub fn stop_local_forward(&self, listen_port: u16) -> bool {
        self.tunnel_result(self.tunnel.stop_local_forward(listen_port))
    }

    /// 注册 UDP 转发（v2 NAT 式会话映射；仅 connect()/Dial 角色）：
    /// 本机 127.0.0.1:listen_port 的每个源地址映射一条数据报通道到对端
    /// host:port；对端 endpoint 的 ACL 规则须 `udp=true` 放行。
    /// 映射空闲超时自动回收（默认 60s）。
    pub fn start_udp_forward(&self, listen_port: u16, host: String, port: u16) -> bool {
        self.tunnel_result(self.tunnel.start_udp_forward(listen_port, host, port))
    }

    /// 注销 UDP 转发。未注册返回 false。
    pub fn stop_udp_forward(&self, listen_port: u16) -> bool {
        self.tunnel_result(self.tunnel.stop_udp_forward(listen_port))
    }

    /// 启用/替换服务端转发端点（仅 listen()/Responder 角色）：规则非空、
    /// `port_from <= port_to`、tunnel_port 双栈冲突探测；规则主机为 IP 字面量
    /// 或主机名；`udp=true` 的规则同时放行 DOPEN（UDP 拨号）。失败同上走 on_state。
    pub fn enable_forward_endpoint(&self, rules: Vec<ForwardRuleDto>) -> bool {
        match parse_rule_dtos(rules) {
            Ok(parsed) => self.tunnel_result(self.tunnel.enable_forward_endpoint(parsed)),
            Err(e) => self.tunnel_result(Err(e)),
        }
    }

    /// 关闭转发端点（幂等）。
    pub fn disable_forward_endpoint(&self) -> bool {
        self.tunnel_result(self.tunnel.disable_forward_endpoint())
    }

    /// 注册 remote forward（v2 `-R`；仅 listen()/Responder 角色）：本机
    /// 127.0.0.1:listen_port 的每条入站连接经隧道（偶数通道）转发到**对端机**
    /// 上的 host:port。对端须 enable_remote_endpoint 放行该目标；对端为 v1 时
    /// 通道建立失败（对端 mux 按违规终止，勿对旧版本启用）。
    pub fn start_remote_forward(&self, listen_port: u16, host: String, port: u16) -> bool {
        self.tunnel_result(self.tunnel.start_remote_forward(listen_port, host, port))
    }

    /// 注销 remote forward。未注册返回 false。
    pub fn stop_remote_forward(&self, listen_port: u16) -> bool {
        self.tunnel_result(self.tunnel.stop_remote_forward(listen_port))
    }

    /// 启用/替换 remote endpoint ACL（v2；仅 connect()/Dial 角色）：放行
    /// Responder 发起的通道并拨本机目标。规则同 enable_forward_endpoint；
    /// 未启用 = 默认拒绝一切 remote forward 拨入。
    pub fn enable_remote_endpoint(&self, rules: Vec<ForwardRuleDto>) -> bool {
        match parse_rule_dtos(rules) {
            Ok(parsed) => self.tunnel_result(self.tunnel.enable_remote_endpoint(parsed)),
            Err(e) => self.tunnel_result(Err(e)),
        }
    }

    /// 关闭 remote endpoint（幂等）。
    pub fn disable_remote_endpoint(&self) -> bool {
        self.tunnel_result(self.tunnel.disable_remote_endpoint())
    }

    /// 覆盖隧道端口（默认 = secure 端口 + 1；0 = 恢复默认）。改动触发链路重建。
    pub fn set_tunnel_port(&self, port: u16) -> bool {
        self.tunnel_result(self.tunnel.set_tunnel_port(port))
    }

    /// 隧道 mux keepalive（v2）：`interval_ms=0` 关闭；dead_after_ms 会被
    /// clamp 到 ≥ interval_ms。仅对证明过 v2 的对端执行判死（v1 对端永不误杀）。
    /// 改动随下一次隧道链路重建生效。
    pub fn set_tunnel_keepalive(&self, interval_ms: u64, dead_after_ms: u64) {
        self.tunnel.set_keepalive(interval_ms, dead_after_ms);
    }

    /// 快照全部转发状态：active（隧道已建立且 Guard 存活）、实际监听端口、
    /// 历史折叠计数、类别（local / udp_local / remote_endpoint / endpoint / remote）。
    /// 注册过任何转发/端点后即有行，重建期间 active=false。
    pub fn forward_stats(&self) -> Vec<ForwardStatusDto> {
        self.tunnel
            .stats()
            .into_iter()
            .map(|s| ForwardStatusDto {
                active: s.active,
                listen_port: s.listen_port,
                channels_open: s.status.channels_open,
                channels_total: s.status.channels_total,
                dial_denied: s.status.dial_denied,
                dial_failed: s.status.dial_failed,
                kind: s.kind.as_str().to_string(),
            })
            .collect()
    }

    /// Close the channel; the peer sees the socket close. (Named
    /// `disconnect` because the generated Disposable interface already owns
    /// `close`.)
    pub fn disconnect(&self) {
        let _life = self.lifecycle.lock().unwrap();
        self.disconnect_locked();
    }
}

/// 隧道事件 → 消息链路 listener（kind 与 on_state 同构：error / retrying）。
struct TunnelToListener(std::sync::Arc<dyn SecureSessionListener>);

impl TunnelReporter for TunnelToListener {
    fn report(&self, kind: &str, detail: String) {
        self.0.on_state(kind.to_string(), Some(detail));
    }
}

/// DTO → 核心规则：主机为 IP 字面量或合法主机名（v2），端口区间正序。
/// 校验失败返回 InvalidRule（调用方走 on_state 上报）。
fn parse_rule_dtos(dtos: Vec<ForwardRuleDto>) -> Result<Vec<ForwardRule>, TunnelError> {
    let mut parsed = Vec::with_capacity(dtos.len());
    for r in dtos {
        if r.port_from == 0 || r.port_from > r.port_to {
            return Err(TunnelError::InvalidRule(format!(
                "非法端口区间：{}:{}-{}",
                r.host, r.port_from, r.port_to
            )));
        }
        let host = luciola_tunnel::forward::normalize_rule_host_text(&r.host).ok_or_else(|| {
            TunnelError::InvalidRule(format!(
                "规则主机既不是合法 IP 也不是合法主机名：{}:{}-{}",
                r.host, r.port_from, r.port_to
            ))
        })?;
        parsed.push(ForwardRule {
            host,
            port_from: r.port_from,
            port_to: r.port_to,
            udp: r.udp,
        });
    }
    Ok(parsed)
}

impl SecureSession {
    fn disconnect_locked(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Mark disconnected and drop `outbound_tx` BEFORE signalling
        // `shutdown_tx`. Because `send()` acquires `outbound_tx.lock()` to
        // call `try_send`, this barrier guarantees every accepted frame is
        // already in `out_rx` before the pump's `drain_outbound` runs, and any
        // concurrent `send()` racing after this point fails closed (`false`)
        // instead of enqueuing into an abandoned channel.
        self.connected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        *self.outbound_tx.lock().unwrap() = None;
        *self.drop_channel_tx.lock().unwrap() = None;
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        // T3：消息链路断开 → 暂停隧道（拆除活跃转发；注册表/基址保留待恢复）。
        self.tunnel.pause();
    }
    /// T3 统一同步结果：Ok → true；Err → on_state(kind, to_state()) → false。
    fn tunnel_result(&self, r: Result<(), TunnelError>) -> bool {
        match r {
            Ok(()) => true,
            Err(e) => {
                let l = self.tunnel_listener.lock().unwrap().clone();
                if let Some(l) = l {
                    let (kind, detail) = e.to_state();
                    l.on_state(kind.into(), Some(detail));
                }
                false
            }
        }
    }

    fn spawn_link(&self, role: LinkRole, listener: Box<dyn SecureSessionListener>) {
        use luciola::link::secure::SecureStream;

        let listener: std::sync::Arc<dyn SecureSessionListener> = listener.into();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        // Bounded outbound queue: a stalled peer must not grow our memory.
        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(64);
        let my_gen = {
            let _life = self.lifecycle.lock().unwrap();
            self.disconnect_locked();
            let g = self
                .generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            // T3：把隧道事件流接给本 listener，并注入隧道基址（角色镜像本链路）。
            // 顺序保证：上一行 disconnect_locked() 已先发 pause，set_base 后到 → 解除暂停。
            *self.tunnel_listener.lock().unwrap() = Some(listener.clone());
            let tunnel_base = match &role {
                LinkRole::Dial(addresses, port, pinned, _) => TunnelBase::Dial {
                    addresses: addresses.clone(),
                    secure_port: *port,
                    pinned_peer_public_key: pinned.clone(),
                },
                LinkRole::Listen(port, expected) => TunnelBase::Listen {
                    secure_port: *port,
                    expected_peer: expected.clone(),
                },
            };
            let reporter: std::sync::Arc<dyn TunnelReporter> =
                std::sync::Arc::new(TunnelToListener(listener.clone()));
            self.tunnel.set_base(tunnel_base, reporter);
            *self.shutdown_tx.lock().unwrap() = Some(shutdown_tx);
            *self.outbound_tx.lock().unwrap() = Some(out_tx);
            g
        };
        let connected = self.connected.clone();
        let seed = self.identity_seed.clone();
        let stats = self.stats.clone();
        let timings = self.timings.clone();
        let peer_public_key = self.peer_public_key.clone();
        let drop_slot = self.drop_channel_tx.clone();
        let generation = self.generation.clone();

        std::thread::Builder::new()
            .name("luciola-secure-link".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(_) => return,
                };
                let mut shutdown = shutdown_rx;

                rt.block_on(async move {
                    let mut out_rx = out_rx;
                    // **写失败的帧绝不静默丢弃**：留在 pending 里，重连后第一件事就是补发。
                    //
                    // 原来 stream.send(&m) 失败时直接 break，m 被丢掉，而应用层的
                    // `send()` 早就因为 try_send 成功返回了 true —— 于是出现
                    // 「JVM 侧 send() 成功 11776 次，Rust 真正发出只有 941 帧」。
                    // pending 声明在 'outer 循环**外面**，所以它跨重连存活。
                    let mut pending: Option<Vec<u8>> = None;
                    let min = std::time::Duration::from_millis(
                        timings.reconnect_min_ms.load(std::sync::atomic::Ordering::Relaxed));
                    let mut backoff = min;

                    // Listen 角色：**整个会话周期只绑一次**，accept 循环复用同一个
                    // listener。原实现每接受一条连接就把 listener drop 掉、信道关闭后
                    // 重新 bind —— 信道活着期间对端**拨不进来**（TCP 层被拒），
                    // 任何一次对端重启/第二条会话都会把双方永久楔死（2026-11-02 真机：
                    // 两端互发全部 no-ack，lsof 里 17878 监听器在 accept 后 1 秒内消失）。
                    // 现在监听器常驻：信道活着时新拨入排在 backlog 里，当前信道一关
                    // （对端重启的旧信道会因写失败/RST 收掉）立刻接受排队的重拨。
                    let bound_listener: Option<tokio::net::TcpListener> = match &role {
                        LinkRole::Listen(port, _) => match luciola::link::bind_dual_stack_listener(*port).await {
                            Ok(l) => Some(l),
                            Err(e) => {
                                if generation.load(std::sync::atomic::Ordering::SeqCst) == my_gen {
                                    let info = ErrorInfo::new(ErrorCode::BindFailed, e.to_string());
                                    listener.on_state("error".into(), Some(info.wire_detail()));
                                }
                                return;
                            }
                        },
                        _ => None,
                    };

                    'outer: loop {
                        if generation.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
                            break 'outer;
                        }
                        // Establish the channel.
                        let stream: SecureStream = match role.clone() {
                            LinkRole::Dial(addresses, port, pinned, auto) => {
                                let attempt = tokio::select! {
                                    _ = &mut shutdown => break 'outer,
                                    r = async {
                                        match pinned.as_deref() {
                                            Some(k) => connect_secure_raced(addresses.clone(), port, &seed, k).await,
                                            None => connect_secure_raced_tofu(addresses.clone(), port, &seed).await,
                                        }
                                    } => r,
                                };
                                if generation.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
                                    if let Ok(mut s) = attempt {
                                        let _ = s.shutdown().await;
                                    }
                                    break 'outer;
                                }
                                match attempt {
                                    Ok(s) => {
                                        backoff = min;
                                        s
                                    }
                                    Err(e) => {
                                        connected.store(false, std::sync::atomic::Ordering::SeqCst);
                                        if !auto {
                                            let info = ErrorInfo::from(&e);
                                            listener
                                                .on_state("error".into(), Some(info.wire_detail()));
                                            return;
                                        }
                                        stats.reconnects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        let jittered = timings.backoff(backoff);
                                        let info = ErrorInfo::from(&e);
                                        listener.on_state("retrying".into(), Some(format!(
                                            "{}; next attempt in {:?}",
                                            info.wire_detail(), jittered
                                        )));
                                        tokio::select! {
                                            _ = tokio::time::sleep(jittered) => {}
                                            _ = &mut shutdown => break 'outer,
                                        }
                                        backoff = std::cmp::min(backoff.saturating_mul(2), min.max(std::time::Duration::from_millis(
                                            timings.reconnect_max_ms.load(std::sync::atomic::Ordering::Relaxed))));
                                        continue 'outer;
                                    }
                                }
                            }
                            LinkRole::Listen(_, expected) => {
                                // bind 与 accept 都必须可被 shutdown 打断:disconnect()
                                // 到达时引擎多半正阻塞在 accept_secure 里,而 shutdown
                                // 只在 pump 循环的 select! 里被轮询 —— 不在这里接管,
                                // stop() 之后会留下一个攥着端口的僵尸 accept 循环。
                                let l = bound_listener
                                    .as_ref()
                                    .expect("listen role always has a bound listener");
                                let accepted = tokio::select! {
                                    r = accept_secure(l, &seed, expected.as_deref()) => match r {
                                        Ok(s) => s,
                                        Err(e) => {
                                            if generation.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
                                                break 'outer;
                                            }
                                            // A failed handshake (wrong initiator)
                                            // must not kill the listener; keep accepting.
                                            let info = ErrorInfo::from(&e);
                                            listener.on_state(
                                                "retrying".into(),
                                                Some(info.wire_detail()),
                                            );
                                            continue 'outer;
                                        }
                                    },
                                    _ = &mut shutdown => break 'outer,
                                };
                                accepted
                            }
                        };
                        let mut stream = stream;
                        if generation.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
                            let _ = stream.shutdown().await;
                            break 'outer;
                        }
                        stats.connections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        connected.store(true, std::sync::atomic::Ordering::SeqCst);
                        *peer_public_key.lock().unwrap() = Some(stream.peer_public_key.clone());
                        // 本轮连接的「只断这条」信号：closeCurrentChannel() 触发 pump
                        // break，外循环重臂（Listen 继续接、Dial+auto 重拨）。
                        let (drop_tx, mut drop_rx) = mpsc::channel::<()>(1);
                        *drop_slot.lock().unwrap() = Some(drop_tx);
                        listener.on_state("connected".into(), Some(stream.peer_fingerprint()));

                        // Pump both directions; keepalive pings when idle.
                        let ka_ms = timings
                            .keepalive_ms
                            .load(std::sync::atomic::Ordering::Relaxed);
                        let mut keepalive = (ka_ms > 0).then(|| {
                            let mut iv = tokio::time::interval(std::time::Duration::from_millis(ka_ms));
                            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                            iv.reset();
                            iv
                        });
                        let mut awaiting_pong = false;
                        let dead_after = std::time::Duration::from_millis(
                            timings.dead_after_ms.load(std::sync::atomic::Ordering::Relaxed));
                        let _ = dead_after;
                        loop {
                            // 先补发上次写失败的那一帧（await 在这里是安全的，不在 select 里）。
                            if let Some(p) = pending.take() {
                                match stream.send(&p).await {
                                    Ok(()) => {
                                        stats.frames_sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        continue;
                                    }
                                    Err(_) => {
                                        pending = Some(p);
                                        break;
                                    }
                                }
                            }
                            let mut buf: Vec<u8> = Vec::new();
                            tokio::select! {
                                _ = &mut shutdown => {
                                    let _ = stream.shutdown().await;
                                    break 'outer;
                                }
                                _ = drop_rx.recv() => {
                                    // 只断这条连接：外循环按角色重臂（accept 下一个 /
                                    // 重拨），监听端口与 accept 循环原样保留。
                                    let _ = stream.shutdown().await;
                                    break;
                                }
                                _ = async {
                                    if let Some(ref mut iv) = keepalive {
                                        iv.tick().await;
                                    }
                                }, if keepalive.is_some() => {
                                    if awaiting_pong {
                                        // Peer silent for 2 intervals: dead.
                                        break;
                                    }
                                    if stream.send(&[]).await.is_err() {
                                        break;
                                    }
                                    awaiting_pong = true;
                                }
                                msg = out_rx.recv() => match msg {
                                    Some(m) => {
                                        stats.frames_dequeued.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        if let Some(ref mut iv) = keepalive {
                                            iv.reset();
                                        }
                                        awaiting_pong = false;
                                        if stream.send(&m).await.is_ok() {
                                            stats.frames_sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        } else {
                                            // 写失败：留着，重连后补发；不许丢。
                                            pending = Some(m);
                                            break;
                                        }
                                    }
                                    None => break 'outer,
                                },
                                frame = stream.recv(&mut buf) => {
                                    if let Some(ref mut iv) = keepalive {
                                        iv.reset();
                                    }
                                    awaiting_pong = false;
                                    if frame.is_err() {
                                        break;
                                    }
                                    if !buf.is_empty() {
                                        stats.frames_received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                        let remote_addr =
                                            stream.remote_addr().map(|a| a.to_string());
                                        let fp = stream.peer_fingerprint();
                                        listener.on_message(buf.clone(), fp, remote_addr);
                                    }
                                }
                            }
                        }
                        if generation.load(std::sync::atomic::Ordering::SeqCst) == my_gen {
                            connected.store(false, std::sync::atomic::Ordering::SeqCst);
                            listener.on_state("closed".into(), None);
                        } else {
                            break 'outer;
                        }
                        // Loop back: dial again (if auto) / accept next (listener).
                        if let LinkRole::Dial(_, _, _, false) = role {
                            break 'outer;
                        }
                    }
                });
            })
            .ok();
    }
}

// ---------------------------------------------------------------------------
// Pairing payload exports (luciola://pair v2)
// ---------------------------------------------------------------------------

/// The network transport channel currently backing a session.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelType {
    /// Local network direct link.
    LanDirect,
    /// Direct P2P connection established across WAN.
    HolePunchedDirect,
    /// End-to-end encrypted link relayed through an external relay server.
    RelayForwarded,
    /// Physical direct link via Android Debug Bridge over USB bus.
    UsbAdbDirect,
}

/// Canonical pairing payload. `fingerprint` is the host's identity
/// fingerprint — bind trust on it; `pin` is the optional 6-digit compare.
#[derive(uniffi::Record, Clone, Debug, PartialEq)]
pub struct PairingInfo {
    /// Display name of the host device.
    pub name: String,
    /// Product label, when the host advertises one.
    pub product: Option<String>,
    /// TCP service port to dial.
    pub port: u16,
    /// Candidate addresses for the host, best first.
    pub addrs: Vec<String>,
    /// Host identity fingerprint (`sha256:<hex>`) — bind trust on it.
    pub fingerprint: Option<String>,
    /// Host Ed25519 public key (base64) — the pin target.
    pub public_key: Option<String>,
    /// Optional 6-digit on-screen comparison pin.
    pub pin: Option<String>,
    /// Optional pre-shared key for WAN rendezvous room derivation.
    pub psk: Option<String>,
}

/// Build the canonical `luciola://pair` URI (URL-encoded).
#[uniffi::export]
pub fn build_pairing_uri(
    name: String,
    product: Option<String>,
    port: u16,
    addrs: Vec<String>,
    fingerprint: Option<String>,
    public_key: Option<String>,
    pin: Option<String>,
) -> String {
    luciola::pairing::build_pairing_uri(
        &name,
        product.as_deref(),
        port,
        &addrs,
        fingerprint.as_deref(),
        public_key.as_deref(),
        pin.as_deref(),
    )
}

/// Build a v3 `luciola://pair` URI (carrying optional PSK for WAN rendezvous).
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn build_pairing_uri_v3(
    name: String,
    product: Option<String>,
    port: u16,
    addrs: Vec<String>,
    fingerprint: Option<String>,
    public_key: Option<String>,
    pin: Option<String>,
    psk: Option<String>,
) -> String {
    luciola::pairing::build_pairing_uri_v3(
        &name,
        product.as_deref(),
        port,
        &addrs,
        fingerprint.as_deref(),
        public_key.as_deref(),
        pin.as_deref(),
        psk.as_deref(),
    )
}

/// Parse a pairing URI (`luciola://pair` v1/v2/v3 or plain `http://host:port`).
#[uniffi::export]
pub fn parse_pairing_uri(uri: String) -> Option<PairingInfo> {
    luciola::pairing::parse_pairing_uri(&uri).map(|p| PairingInfo {
        name: p.name,
        product: p.product,
        port: p.port,
        addrs: p.addrs,
        fingerprint: p.fingerprint,
        public_key: p.public_key,
        pin: p.pin,
        psk: p.psk,
    })
}

/// Derive a deterministic Cloudflare Worker rendezvous room ID from two public keys and an optional PSK.
#[uniffi::export]
pub fn derive_rendezvous_room_id(
    my_pk: String,
    peer_pk: String,
    psk: Option<String>,
    epoch: Option<u64>,
) -> String {
    luciola::pairing::derive_rendezvous_room_id_flexible(
        my_pk.as_bytes(),
        peer_pk.as_bytes(),
        psk.as_deref().map(|s| s.as_bytes()),
        epoch,
    )
}

/// 平台日志出口（可选）：宿主实现 [`LogSink`] 后调 [`set_log_sink`]，引擎内
/// 的 tracing 日志以 (level, message) 文本送达 FFI。
///
/// 进程内全局 tracing subscriber 只能安装一次：首次调用会尝试安装桥接
/// subscriber；宿主应用若已自带 subscriber（如 Android Logcat 桥），安装会
/// 失败并被忽略——此时日志归宿主自己的 subscriber 处理，这是有意的让位。
/// 回调内不要再调用会打日志的引擎 API（无重入防护）。
#[uniffi::export(callback_interface)]
pub trait LogSink: Send + Sync + 'static {
    /// Receive one engine log line. Do not call logging engine APIs here.
    fn log(&self, level: String, message: String);
}

static LOG_SINK: std::sync::Mutex<Option<std::sync::Arc<dyn LogSink>>> =
    std::sync::Mutex::new(None);
static LOG_SUBSCRIBER: std::sync::Once = std::sync::Once::new();

struct SinkBridge;

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        let _ = write!(self.0, "{}={:?}", field.name(), value);
    }
}

impl<S> tracing_subscriber::Layer<S> for SinkBridge
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let level = event.metadata().level().to_string();
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        let sink = LOG_SINK.lock().unwrap().as_ref().map(std::sync::Arc::clone);
        if let Some(sink) = sink {
            sink.log(level, visitor.0);
        }
    }
}

/// 安装（或替换）平台日志出口。传 `None` 仅清空出口，不卸载 subscriber
/// （全局 subscriber 无法卸载）。
#[uniffi::export]
pub fn set_log_sink(sink: Option<Box<dyn LogSink>>) {
    *LOG_SINK.lock().unwrap() = sink.map(std::sync::Arc::from);
    LOG_SUBSCRIBER.call_once(|| {
        use tracing_subscriber::prelude::*;
        let _ = tracing_subscriber::registry().with(SinkBridge).try_init();
    });
}

// ---------------------------------------------------------------------------
// WAN traversal exports
// ---------------------------------------------------------------------------

use luciola::wan::{WanConfig as CoreWanConfig, WanError as CoreWanError};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use zeroize::Zeroizing;

/// Relay and signalling policy for one WAN channel. Both flags are `false` by
/// default, so a host must opt in to third-party signalling explicitly.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct WanRelayConfig {
    /// Permit an end-to-end encrypted relay when a direct path fails.
    pub allow_relay: bool,
    /// Permit third-party signalling (public keys, public IPs and online times
    /// leave the LAN).
    pub allow_wan_signaling: bool,
    /// Reserved for dedicated relay endpoints. The current engine reuses the
    /// already-authenticated signalling WebSocket and does not read this list.
    pub relay_endpoints: Vec<String>,
    /// WebSocket connect timeout in milliseconds (the engine clamps it to a
    /// 500 ms floor).
    pub connection_timeout_ms: u64,
}

/// Everything a host supplies to establish one WAN channel.
///
/// The identity fields are the same pinned Ed25519 material the LAN
/// `SecureStream` uses; `psk` is the high-entropy secret from the v3 pairing
/// URI. Byte arrays are length-checked at this boundary, so a malformed
/// identity is reported as `InvalidConfig` instead of reaching the engine.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct WanConfig {
    /// `wss://` rendezvous endpoint (`ws://` is accepted for loopback tests).
    pub signaling_endpoint: String,
    /// 32-character hex room id from [`wan_derive_room_id`].
    pub room: String,
    /// Rendezvous epoch; `0` means "use the current epoch".
    pub epoch: u64,
    /// Pairing PSK (secret; zeroized inside the engine).
    pub psk: Vec<u8>,
    /// Local 32-byte Ed25519 identity seed.
    pub identity_seed: Vec<u8>,
    /// Local 32-byte Ed25519 public key.
    pub my_public_key: Vec<u8>,
    /// Pinned peer 32-byte Ed25519 public key (never TOFU).
    pub peer_public_key: Vec<u8>,
    /// Relay and signalling policy.
    pub relay: WanRelayConfig,
    /// Optional single STUN server override.
    pub stun_server: Option<String>,
    /// Candidate-gathering and punching budget in milliseconds; `0` uses the
    /// engine default of 5000 ms.
    pub punch_timeout_ms: u64,
    /// Skip UDP punching (and the public STUN query) entirely.
    pub enable_hole_punching: bool,
    /// Local LAN TCP port advertised in candidates (diagnostic metadata).
    pub tcp_port: u16,
    /// Start streaming over the relay immediately and migrate to direct later.
    pub progressive: bool,
    /// Optional HTTP `CONNECT` proxy for the signalling connection.
    ///
    /// `None` honours process environment (`HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`);
    /// `Some("")` disables proxying; `Some("http://...")` forces that proxy.
    #[uniffi(default = None)]
    pub proxy: Option<String>,
}

impl WanConfig {
    fn into_core(self) -> Result<CoreWanConfig, WanFfiError> {
        if self.signaling_endpoint.is_empty() {
            return Err(WanFfiError::InvalidConfig {
                detail: "signaling_endpoint must not be empty".into(),
            });
        }
        if self.room.is_empty() {
            return Err(WanFfiError::InvalidConfig {
                detail: "room must not be empty; derive it with wan_derive_room_id".into(),
            });
        }
        if self.psk.is_empty() {
            return Err(WanFfiError::InvalidConfig {
                detail: "psk must not be empty".into(),
            });
        }
        let identity_seed = require_key(&self.identity_seed, "identity_seed")?;
        let my_public_key = require_key(&self.my_public_key, "my_public_key")?;
        let peer_public_key = require_key(&self.peer_public_key, "peer_public_key")?;
        Ok(CoreWanConfig {
            signaling_endpoint: self.signaling_endpoint,
            room: self.room,
            epoch: self.epoch,
            psk: Zeroizing::new(self.psk),
            identity_seed,
            my_public_key,
            peer_public_key,
            relay: luciola_proto::RelayConfig {
                allow_relay: self.relay.allow_relay,
                allow_wan_signaling: self.relay.allow_wan_signaling,
                relay_endpoints: self.relay.relay_endpoints,
                connection_timeout_ms: self.relay.connection_timeout_ms,
            },
            stun_server: self.stun_server,
            punch_timeout: Duration::from_millis(if self.punch_timeout_ms == 0 {
                5_000
            } else {
                self.punch_timeout_ms
            }),
            enable_hole_punching: self.enable_hole_punching,
            tcp_port: self.tcp_port,
            progressive: self.progressive,
            proxy: self.proxy,
        })
    }
}

/// The data plane a [`WanChannel`] actually uses.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum WanChannelKind {
    /// Local network direct link.
    LanDirect,
    /// Direct WAN path (IPv6 GUA or a UDP hole punch).
    HolePunchedDirect,
    /// End-to-end encrypted relay.
    RelayForwarded,
    /// Physical USB link through ADB.
    UsbAdbDirect,
    /// The channel is closed, or reported a code this build does not know.
    Unknown,
}

impl From<luciola_proto::ChannelType> for WanChannelKind {
    fn from(channel: luciola_proto::ChannelType) -> Self {
        match channel {
            luciola_proto::ChannelType::LanDirect => Self::LanDirect,
            luciola_proto::ChannelType::HolePunchedDirect => Self::HolePunchedDirect,
            luciola_proto::ChannelType::RelayForwarded => Self::RelayForwarded,
            luciola_proto::ChannelType::UsbAdbDirect => Self::UsbAdbDirect,
        }
    }
}

/// Errors surfaced by the WAN exports.
///
/// The variants mirror [`luciola::wan::WanError`], so a host can distinguish a
/// policy refusal from a signalling failure, a missing route and a failed
/// handshake without parsing strings.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum WanFfiError {
    /// Third-party signalling or relay was not enabled by policy.
    #[error("wan policy denied: {detail}")]
    PolicyDenied {
        /// Engine detail.
        detail: String,
    },
    /// Operating-system I/O failure.
    #[error("wan io error: {detail}")]
    Io {
        /// Engine detail.
        detail: String,
    },
    /// Signalling transport, authentication or framing failure.
    #[error("wan signalling error: {detail}")]
    Signaling {
        /// Engine detail.
        detail: String,
    },
    /// No direct path and no permitted relay.
    #[error("wan has no route: {detail}")]
    NoRoute {
        /// Engine detail.
        detail: String,
    },
    /// The authenticated handshake failed on the chosen transport.
    #[error("wan handshake failed: {detail}")]
    Handshake {
        /// Engine detail.
        detail: String,
    },
    /// The supplied configuration was missing or inconsistent.
    #[error("wan invalid configuration: {detail}")]
    InvalidConfig {
        /// Which field was rejected and why.
        detail: String,
    },
    /// A blocking read or write exceeded its caller-supplied deadline.
    #[error("wan stream timeout: {detail}")]
    Timeout {
        /// Which operation timed out.
        detail: String,
    },
}

impl From<CoreWanError> for WanFfiError {
    fn from(error: CoreWanError) -> Self {
        match error {
            CoreWanError::PolicyDenied(detail) => Self::PolicyDenied { detail },
            CoreWanError::Io(err) => Self::Io {
                detail: err.to_string(),
            },
            CoreWanError::Signaling(detail) => Self::Signaling { detail },
            CoreWanError::NoRoute(detail) => Self::NoRoute { detail },
            CoreWanError::Handshake(detail) => Self::Handshake { detail },
            CoreWanError::InvalidConfig(detail) => Self::InvalidConfig { detail },
            other => Self::Signaling {
                detail: other.to_string(),
            },
        }
    }
}

fn require_key(bytes: &[u8], field: &str) -> Result<[u8; 32], WanFfiError> {
    bytes.try_into().map_err(|_| WanFfiError::InvalidConfig {
        detail: format!("{field} must be exactly 32 bytes"),
    })
}

pub(crate) fn wan_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("luciola-wan")
            .enable_all()
            .build()
            .expect("failed to build the WAN runtime")
    })
}

/// An established WAN channel.
///
/// `connect_wan` blocks the calling thread while it exchanges candidates,
/// punches and runs the authenticated handshake, bounded by
/// `punch_timeout_ms` and the signalling timeout. On mobile platforms call it
/// from a worker thread, never from the UI thread.
#[derive(uniffi::Object)]
pub struct WanChannel {
    inner: Mutex<Option<luciola::link::secure::SecureStream>>,
}

impl WanChannel {
    fn take_stream(&self) -> Result<Option<luciola::link::secure::SecureStream>, WanFfiError> {
        let mut guard = self.inner.lock().map_err(|_| WanFfiError::Io {
            detail: "WAN channel lock poisoned".into(),
        })?;
        Ok(guard.take())
    }

    /// Authenticated peer fingerprint of the underlying stream, captured
    /// synchronously before `attach_wan_channel` consumes it.
    pub(crate) fn peer_fingerprint(&self) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|stream| stream.peer_fingerprint()))
    }
}

#[uniffi::export]
impl WanChannel {
    /// The data plane this channel actually uses.
    ///
    /// Returns `Unknown` after [`WanChannel::shutdown`] or when the engine
    /// reports a code this build does not know.
    pub fn channel_type(&self) -> WanChannelKind {
        self.inner
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|stream| stream.channel_type().into()))
            .unwrap_or(WanChannelKind::Unknown)
    }

    /// The peer's socket endpoint, when the transport exposes one.
    pub fn remote_addr(&self) -> Option<String> {
        self.inner.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .and_then(|stream| stream.remote_addr())
                .map(|addr| addr.to_string())
        })
    }

    /// Close the channel. Idempotent; a second call is a no-op.
    pub fn shutdown(&self) -> Result<(), WanFfiError> {
        let stream = {
            let mut guard = self.inner.lock().map_err(|_| WanFfiError::Io {
                detail: "WAN channel lock poisoned".into(),
            })?;
            guard.take()
        };
        if let Some(mut stream) = stream {
            wan_runtime()
                .block_on(stream.shutdown())
                .map_err(|err| WanFfiError::Io {
                    detail: err.to_string(),
                })?;
        }
        Ok(())
    }
}

/// Establish a WAN secure channel.
///
/// Order of attempts: encrypted candidate exchange over WSS, simultaneous UDP
/// hole punching on the same socket, then an end-to-end encrypted relay over
/// the signalling WebSocket only when both peers allow it and agree on the
/// route. The returned channel reports the plane it actually uses.
#[uniffi::export]
pub fn connect_wan(config: WanConfig) -> Result<Arc<WanChannel>, WanFfiError> {
    let core = config.into_core()?;
    let stream = wan_runtime().block_on(luciola::wan::connect_wan(core))?;
    Ok(Arc::new(WanChannel {
        inner: Mutex::new(Some(stream)),
    }))
}

/// The current 10-minute rendezvous epoch (`unix_seconds / 600`).
#[uniffi::export]
pub fn wan_current_epoch() -> u64 {
    luciola::wan::current_epoch()
}

/// Derive the room id both peers must use for `epoch`.
///
/// The PSK is required: without one the engine returns an empty room id rather
/// than deriving a room any third party could predict from the two public keys.
#[uniffi::export]
pub fn wan_derive_room_id(
    my_public_key: Vec<u8>,
    peer_public_key: Vec<u8>,
    psk: Vec<u8>,
    epoch: u64,
) -> Result<String, WanFfiError> {
    let my = require_key(&my_public_key, "my_public_key")?;
    let peer = require_key(&peer_public_key, "peer_public_key")?;
    if psk.is_empty() {
        return Err(WanFfiError::InvalidConfig {
            detail: "psk must not be empty".into(),
        });
    }
    let room = luciola::pairing::derive_rendezvous_room_id_flexible(
        &my,
        &peer,
        Some(psk.as_slice()),
        Some(epoch),
    );
    if room.is_empty() {
        return Err(WanFfiError::InvalidConfig {
            detail: "room derivation failed; check the PSK".into(),
        });
    }
    Ok(room)
}

/// Route selection strategy for [`connect_with_policy`].
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutePolicyKind {
    /// Dial LAN candidates only; never contact signalling or relay.
    LanOnly,
    /// Race LAN candidates up to `lan_budget_ms`, falling back to WAN on connectivity failure.
    /// Security failures (pin mismatch / tamper) fail immediately without WAN fallback.
    LanThenWan,
    /// Skip LAN and dial WAN directly.
    WanOnly,
}

/// LAN dial parameters for [`connect_with_policy`] (pinned peer identity required; no TOFU).
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct LanDialConfigDto {
    /// Candidate LAN IPv4 / IPv6 addresses.
    pub addresses: Vec<String>,
    /// Peer's secure TCP port.
    pub port: u16,
    /// Local 32-byte Ed25519 identity seed (zeroized after validation).
    pub identity_seed: Vec<u8>,
    /// Pinned 32-byte Ed25519 peer public key (mandatory; no TOFU).
    pub peer_public_key: Vec<u8>,
}

impl LanDialConfigDto {
    fn into_core(mut self) -> Result<luciola::wan::route::LanDialConfig, WanFfiError> {
        let seed_res = require_key(&self.identity_seed, "lan.identity_seed");
        zeroize::Zeroize::zeroize(&mut self.identity_seed);
        let identity_seed = zeroize::Zeroizing::new(seed_res?);
        let peer_public_key = require_key(&self.peer_public_key, "lan.peer_public_key")?;
        Ok(luciola::wan::route::LanDialConfig {
            addresses: self.addresses,
            port: self.port,
            identity_seed,
            peer_public_key,
        })
    }
}

impl From<luciola::wan::route::ConnectPolicyError> for WanFfiError {
    fn from(error: luciola::wan::route::ConnectPolicyError) -> Self {
        use luciola::wan::route::ConnectPolicyError;
        match error {
            ConnectPolicyError::MissingConfig(field) => Self::InvalidConfig {
                detail: format!("missing route configuration: {field}"),
            },
            ConnectPolicyError::Lan(detail) => {
                if detail.contains("untrusted")
                    || detail.contains("tamper")
                    || detail.contains("handshake")
                {
                    Self::Handshake { detail }
                } else {
                    Self::NoRoute {
                        detail: format!("lan connect failed: {detail}"),
                    }
                }
            }
            ConnectPolicyError::Wan(err) => Self::from(err),
            ConnectPolicyError::BothFailed { lan, wan } => match Self::from(wan) {
                Self::PolicyDenied { detail } => Self::PolicyDenied {
                    detail: format!("lan failed ({lan}); {detail}"),
                },
                Self::Handshake { detail } => Self::Handshake {
                    detail: format!("lan failed ({lan}); {detail}"),
                },
                Self::InvalidConfig { detail } => Self::InvalidConfig { detail },
                other => Self::NoRoute {
                    detail: format!("lan failed ({lan}); {other}"),
                },
            },
            other => Self::NoRoute {
                detail: other.to_string(),
            },
        }
    }
}

/// Establish an authenticated channel according to `policy` (`LanOnly`, `LanThenWan`, or `WanOnly`).
///
/// When `policy` is [`RoutePolicyKind::LanThenWan`], `lan_budget_ms == 0` uses a 1500 ms default
/// budget. The returned [`WanChannel`] always reports the honest transport plane (`LanDirect`,
/// `HolePunchedDirect`, or `RelayForwarded`). Call from a worker thread, never from the UI thread.
#[uniffi::export]
pub fn connect_with_policy(
    policy: RoutePolicyKind,
    lan_budget_ms: u64,
    lan: Option<LanDialConfigDto>,
    wan: Option<WanConfig>,
) -> Result<Arc<WanChannel>, WanFfiError> {
    let lan_core = match policy {
        RoutePolicyKind::WanOnly => {
            if let Some(mut unused) = lan {
                zeroize::Zeroize::zeroize(&mut unused.identity_seed);
            }
            None
        }
        RoutePolicyKind::LanOnly | RoutePolicyKind::LanThenWan => {
            lan.map(LanDialConfigDto::into_core).transpose()?
        }
    };
    let wan_core = match policy {
        RoutePolicyKind::LanOnly => {
            if let Some(mut unused) = wan {
                zeroize::Zeroize::zeroize(&mut unused.psk);
                zeroize::Zeroize::zeroize(&mut unused.identity_seed);
            }
            None
        }
        RoutePolicyKind::WanOnly | RoutePolicyKind::LanThenWan => {
            wan.map(WanConfig::into_core).transpose()?
        }
    };
    let core_policy = match policy {
        RoutePolicyKind::LanOnly => luciola::wan::route::RoutePolicy::LanOnly,
        RoutePolicyKind::LanThenWan => luciola::wan::route::RoutePolicy::LanThenWan {
            lan_budget: Duration::from_millis(if lan_budget_ms == 0 {
                1_500
            } else {
                lan_budget_ms
            }),
        },
        RoutePolicyKind::WanOnly => luciola::wan::route::RoutePolicy::WanOnly,
    };
    let stream = wan_runtime().block_on(luciola::wan::route::connect_with_policy(
        core_policy,
        lan_core,
        wan_core,
    ))?;
    Ok(Arc::new(WanChannel {
        inner: Mutex::new(Some(stream)),
    }))
}

// ---------------------------------------------------------------------------
// File transfer data plane exports (WP1.2 — pinned peers only, no TOFU)
// ---------------------------------------------------------------------------

/// Progress event delivered by [`transfer_send_lan`], [`transfer_recv_lan`],
/// [`transfer_send_wan`], and [`transfer_recv_wan`].
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct TransferProgressDto {
    /// Stable transfer identifier used for checkpoint matching.
    pub transfer_id: String,
    /// Contiguous acknowledged bytes so far.
    pub bytes_done: u64,
    /// Total expected bytes.
    pub total_bytes: u64,
    /// Active transport plane carrying the transfer.
    pub channel_type: WanChannelKind,
    /// True when this update reports a resumed checkpoint skip.
    pub resumed: bool,
}

/// Verified final receipt returned when a file transfer completes.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct TransferReceiptDto {
    /// Stable transfer identifier.
    pub transfer_id: String,
    /// Sanitized basename of the file.
    pub file_name: String,
    /// Total bytes transferred.
    pub total_bytes: u64,
    /// Lowercase hex SHA-256 checksum of the complete file.
    pub sha256_hex: String,
    /// Saved destination path on disk (receiver side only).
    pub saved_path: Option<String>,
    /// Final transport plane active on completion.
    pub channel_type: WanChannelKind,
}

/// Errors returned by the FFI file transfer helpers.
#[derive(uniffi::Error, Debug, thiserror::Error)]
pub enum TransferFfiError {
    /// Invalid key, path, or already-consumed channel.
    #[error("invalid transfer configuration: {detail}")]
    InvalidConfig {
        /// Diagnostic description.
        detail: String,
    },
    /// Transfer size exceeds the active channel quota (for example over relay).
    #[error("transfer quota exceeded: {detail}")]
    QuotaExceeded {
        /// Diagnostic description.
        detail: String,
    },
    /// Transfer was cancelled by the caller via [`TransferCancelHandle`].
    #[error("transfer cancelled")]
    Cancelled,
    /// Network, handshake, or I/O failure during transfer.
    #[error("transfer failed: {detail}")]
    TransferFailed {
        /// Diagnostic description.
        detail: String,
    },
}

impl From<luciola_transfer::TransferError> for TransferFfiError {
    fn from(err: luciola_transfer::TransferError) -> Self {
        match err {
            luciola_transfer::TransferError::Cancelled => TransferFfiError::Cancelled,
            luciola_transfer::TransferError::ChannelLimitExceeded { .. } => {
                TransferFfiError::QuotaExceeded {
                    detail: err.to_string(),
                }
            }
            other => TransferFfiError::TransferFailed {
                detail: other.to_string(),
            },
        }
    }
}

/// Callback receiving transfer progress updates.
#[uniffi::export(callback_interface)]
pub trait TransferListener: Send + Sync {
    /// Called as contiguous acknowledged bytes advance.
    fn on_progress(&self, progress: TransferProgressDto);
}

/// Cooperative cancellation handle shared with any `transfer_*` call.
#[derive(uniffi::Object)]
pub struct TransferCancelHandle {
    tx: Mutex<tokio::sync::watch::Sender<bool>>,
    rx: tokio::sync::watch::Receiver<bool>,
}

impl TransferCancelHandle {
    fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.rx.clone()
    }
}

#[uniffi::export]
impl TransferCancelHandle {
    /// Create a fresh non-cancelled handle.
    #[uniffi::constructor]
    pub fn new() -> Self {
        let (tx, rx) = tokio::sync::watch::channel(false);
        Self {
            tx: Mutex::new(tx),
            rx,
        }
    }

    /// Signal cancellation to any transfer observing this handle.
    pub fn cancel(&self) {
        if let Ok(guard) = self.tx.lock() {
            let _ = guard.send(true);
        }
    }

    /// Whether [`Self::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }
}

impl Default for TransferCancelHandle {
    fn default() -> Self {
        Self::new()
    }
}

fn to_receipt_dto(r: luciola_transfer::TransferReceipt) -> TransferReceiptDto {
    TransferReceiptDto {
        transfer_id: r.transfer_id,
        file_name: r.file_name,
        total_bytes: r.total_bytes,
        sha256_hex: r.sha256_hex,
        saved_path: r.saved_path.map(|p| p.to_string_lossy().into_owned()),
        channel_type: r.channel_type.into(),
    }
}

fn to_progress_dto(p: luciola_transfer::TransferProgress) -> TransferProgressDto {
    TransferProgressDto {
        transfer_id: p.transfer_id,
        bytes_done: p.bytes_done,
        total_bytes: p.total_bytes,
        channel_type: p.channel_type.into(),
        resumed: p.resumed,
    }
}

/// Send one file over a pin-verified LAN connection (no TOFU).
/// Call from a background worker thread.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn transfer_send_lan(
    identity_seed: Vec<u8>,
    addresses: Vec<String>,
    port: u16,
    pinned_peer_public_key: Vec<u8>,
    file_path: String,
    listener: Option<Box<dyn TransferListener>>,
    cancel: Option<Arc<TransferCancelHandle>>,
) -> Result<TransferReceiptDto, TransferFfiError> {
    let seed = require_key(&identity_seed, "identity_seed").map_err(|e| {
        TransferFfiError::InvalidConfig {
            detail: e.to_string(),
        }
    })?;
    let peer_pk = require_key(&pinned_peer_public_key, "pinned_peer_public_key").map_err(|e| {
        TransferFfiError::InvalidConfig {
            detail: e.to_string(),
        }
    })?;
    if addresses.is_empty() {
        return Err(TransferFfiError::InvalidConfig {
            detail: "addresses must not be empty".into(),
        });
    }
    let cancel_rx = cancel
        .map(|h| h.subscribe())
        .unwrap_or_else(|| tokio::sync::watch::channel(false).1);

    let receipt = wan_runtime().block_on(async move {
        let mut dial_cancel = cancel_rx.clone();
        let stream = tokio::select! {
            _ = async {
                loop {
                    if *dial_cancel.borrow() {
                        break;
                    }
                    if dial_cancel.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                return Err(TransferFfiError::Cancelled);
            }
            res = connect_secure_raced(addresses, port, &seed, &peer_pk) => {
                res.map_err(|e| TransferFfiError::TransferFailed {
                    detail: e.to_string(),
                })?
            }
        };
        luciola::transfer_driver::send_file_over_stream(
            stream,
            std::path::Path::new(&file_path),
            None,
            None,
            luciola_transfer::SenderConfig::default(),
            cancel_rx,
            |p| {
                if let Some(ref l) = listener {
                    l.on_progress(to_progress_dto(p));
                }
            },
        )
        .await
        .map_err(TransferFfiError::from)
    })?;
    Ok(to_receipt_dto(receipt))
}

/// Accept one pin-verified LAN file transfer into `dest_dir` (no TOFU).
/// Call from a background worker thread.
#[uniffi::export]
pub fn transfer_recv_lan(
    identity_seed: Vec<u8>,
    listen_port: u16,
    accept_peer_public_key: Vec<u8>,
    dest_dir: String,
    listener: Option<Box<dyn TransferListener>>,
    cancel: Option<Arc<TransferCancelHandle>>,
) -> Result<TransferReceiptDto, TransferFfiError> {
    let seed = require_key(&identity_seed, "identity_seed").map_err(|e| {
        TransferFfiError::InvalidConfig {
            detail: e.to_string(),
        }
    })?;
    let peer_pk = require_key(&accept_peer_public_key, "accept_peer_public_key").map_err(|e| {
        TransferFfiError::InvalidConfig {
            detail: e.to_string(),
        }
    })?;
    let cancel_rx = cancel
        .map(|h| h.subscribe())
        .unwrap_or_else(|| tokio::sync::watch::channel(false).1);

    let receipt = wan_runtime().block_on(async move {
        let tcp_listener = luciola::link::bind_dual_stack_listener(listen_port)
            .await
            .map_err(|e| TransferFfiError::TransferFailed {
                detail: e.to_string(),
            })?;
        let mut accept_cancel = cancel_rx.clone();
        let stream = tokio::select! {
            _ = async {
                loop {
                    if *accept_cancel.borrow() {
                        break;
                    }
                    if accept_cancel.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                return Err(TransferFfiError::Cancelled);
            }
            res = accept_secure(&tcp_listener, &seed, Some(&peer_pk)) => {
                res.map_err(|e| TransferFfiError::TransferFailed {
                    detail: e.to_string(),
                })?
            }
        };
        luciola::transfer_driver::recv_file_over_stream(
            stream,
            std::path::Path::new(&dest_dir),
            luciola_transfer::ReceiverConfig::default(),
            Duration::from_millis(500),
            cancel_rx,
            |p| {
                if let Some(ref l) = listener {
                    l.on_progress(to_progress_dto(p));
                }
            },
        )
        .await
        .map_err(TransferFfiError::from)
    })?;
    Ok(to_receipt_dto(receipt))
}

/// Send one file over an already-established [`WanChannel`] (consumes the channel).
#[uniffi::export]
pub fn transfer_send_wan(
    channel: Arc<WanChannel>,
    file_path: String,
    max_relay_bytes: Option<u64>,
    listener: Option<Box<dyn TransferListener>>,
    cancel: Option<Arc<TransferCancelHandle>>,
) -> Result<TransferReceiptDto, TransferFfiError> {
    let stream = channel
        .take_stream()
        .map_err(|e| TransferFfiError::TransferFailed {
            detail: e.to_string(),
        })?
        .ok_or_else(|| TransferFfiError::InvalidConfig {
            detail: "WanChannel already consumed or shut down".into(),
        })?;
    let cancel_rx = cancel
        .map(|h| h.subscribe())
        .unwrap_or_else(|| tokio::sync::watch::channel(false).1);
    let mut cfg = luciola_transfer::SenderConfig::default();
    if let Some(limit) = max_relay_bytes {
        cfg.relay_max_bytes = Some(limit);
    }

    let receipt = wan_runtime().block_on(async move {
        luciola::transfer_driver::send_file_over_stream(
            stream,
            std::path::Path::new(&file_path),
            None,
            None,
            cfg,
            cancel_rx,
            |p| {
                if let Some(ref l) = listener {
                    l.on_progress(to_progress_dto(p));
                }
            },
        )
        .await
        .map_err(TransferFfiError::from)
    })?;
    Ok(to_receipt_dto(receipt))
}

/// Receive one file over an already-established [`WanChannel`] (consumes the channel).
#[uniffi::export]
pub fn transfer_recv_wan(
    channel: Arc<WanChannel>,
    dest_dir: String,
    listener: Option<Box<dyn TransferListener>>,
    cancel: Option<Arc<TransferCancelHandle>>,
) -> Result<TransferReceiptDto, TransferFfiError> {
    let stream = channel
        .take_stream()
        .map_err(|e| TransferFfiError::TransferFailed {
            detail: e.to_string(),
        })?
        .ok_or_else(|| TransferFfiError::InvalidConfig {
            detail: "WanChannel already consumed or shut down".into(),
        })?;
    let cancel_rx = cancel
        .map(|h| h.subscribe())
        .unwrap_or_else(|| tokio::sync::watch::channel(false).1);

    let receipt = wan_runtime().block_on(async move {
        luciola::transfer_driver::recv_file_over_stream(
            stream,
            std::path::Path::new(&dest_dir),
            luciola_transfer::ReceiverConfig::default(),
            Duration::from_millis(500),
            cancel_rx,
            |p| {
                if let Some(ref l) = listener {
                    l.on_progress(to_progress_dto(p));
                }
            },
        )
        .await
        .map_err(TransferFfiError::from)
    })?;
    Ok(to_receipt_dto(receipt))
}

// ---------------------------------------------------------------------------
// Standalone WAN tunnel session (WP1.3 — DirectTunnelSession over WanChannel)
// ---------------------------------------------------------------------------

/// Multiplexed TCP/UDP port-forwarding session running over one [`WanChannel`].
/// Does not alter the LAN dual-port `SecureSession` tunnel contract.
#[derive(uniffi::Object)]
pub struct WanTunnelSession {
    inner: Mutex<Option<Arc<luciola_tunnel::DirectTunnelSession>>>,
}

impl WanTunnelSession {
    fn active_session(&self) -> Result<Arc<luciola_tunnel::DirectTunnelSession>, WanFfiError> {
        let guard = self.inner.lock().map_err(|_| WanFfiError::Io {
            detail: "WAN tunnel lock poisoned".into(),
        })?;
        guard.clone().ok_or_else(|| WanFfiError::InvalidConfig {
            detail: "WanTunnelSession has been shut down".into(),
        })
    }
}

#[uniffi::export]
impl WanTunnelSession {
    /// Consume `channel` and start a [`luciola_tunnel::DirectTunnelSession`] on `wan_runtime()`.
    #[uniffi::constructor]
    pub fn from_wan_channel(
        channel: Arc<WanChannel>,
        is_initiator: bool,
    ) -> Result<Self, WanFfiError> {
        let stream = channel
            .take_stream()?
            .ok_or_else(|| WanFfiError::InvalidConfig {
                detail: "WanChannel already consumed or shut down".into(),
            })?;
        let role = if is_initiator {
            luciola_tunnel::Role::Initiator
        } else {
            luciola_tunnel::Role::Responder
        };
        let session = Arc::new(wan_runtime().block_on(async move {
            luciola_tunnel::DirectTunnelSession::start(
                stream,
                role,
                luciola_tunnel::MuxConfig::default(),
            )
        }));
        Ok(Self {
            inner: Mutex::new(Some(session)),
        })
    }

    /// Start a local TCP forward (`127.0.0.1:listen_port` → peer `host:port`).
    /// Returns the actual bound local port (helpful when `listen_port == 0`).
    pub fn start_local_forward(
        &self,
        listen_port: u16,
        host: String,
        port: u16,
    ) -> Result<u16, WanFfiError> {
        let target = luciola_tunnel::DialTarget::new(&host, port);
        if !target.validate() {
            return Err(WanFfiError::InvalidConfig {
                detail: format!("invalid forward target: {host}:{port}"),
            });
        }
        let session = self.active_session()?;
        wan_runtime()
            .block_on(async move { session.start_local_forward(listen_port, target) })
            .map_err(|e| WanFfiError::Io {
                detail: e.to_string(),
            })
    }

    /// Stop a local TCP forward on `listen_port`.
    pub fn stop_local_forward(&self, listen_port: u16) -> bool {
        let session = self.inner.lock().ok().and_then(|g| g.clone());
        match session {
            Some(s) => wan_runtime().block_on(s.stop_local_forward(listen_port)),
            None => false,
        }
    }

    /// Start a local UDP forward (`127.0.0.1:listen_port` → peer `host:port`).
    pub fn start_udp_forward(
        &self,
        listen_port: u16,
        host: String,
        port: u16,
    ) -> Result<u16, WanFfiError> {
        let target = luciola_tunnel::DialTarget::new(&host, port);
        if !target.validate() {
            return Err(WanFfiError::InvalidConfig {
                detail: format!("invalid forward target: {host}:{port}"),
            });
        }
        let session = self.active_session()?;
        wan_runtime()
            .block_on(async move { session.start_udp_forward(listen_port, target) })
            .map_err(|e| WanFfiError::Io {
                detail: e.to_string(),
            })
    }

    /// Stop a local UDP forward on `listen_port`.
    pub fn stop_udp_forward(&self, listen_port: u16) -> bool {
        let session = self.inner.lock().ok().and_then(|g| g.clone());
        match session {
            Some(s) => wan_runtime().block_on(s.stop_udp_forward(listen_port)),
            None => false,
        }
    }

    /// Enable or replace the inbound ACL forward endpoint (`--allow`).
    pub fn enable_forward_endpoint(&self, rules: Vec<ForwardRuleDto>) -> Result<(), WanFfiError> {
        let parsed = parse_rule_dtos(rules).map_err(|e| WanFfiError::InvalidConfig {
            detail: e.to_string(),
        })?;
        let session = self.active_session()?;
        wan_runtime()
            .block_on(session.enable_forward_endpoint(parsed))
            .map_err(|e| WanFfiError::Io {
                detail: e.to_string(),
            })
    }

    /// Disable the inbound ACL forward endpoint.
    pub fn disable_forward_endpoint(&self) {
        let session = self.inner.lock().ok().and_then(|g| g.clone());
        if let Some(s) = session {
            wan_runtime().block_on(s.disable_forward_endpoint());
        }
    }

    /// Whether the underlying mux session is still alive.
    pub fn is_alive(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.is_alive()))
            .unwrap_or(false)
    }

    /// Transport plane of the underlying channel.
    pub fn channel_type(&self) -> WanChannelKind {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.channel_type().into()))
            .unwrap_or(WanChannelKind::Unknown)
    }

    /// Snapshot active forward stats.
    pub fn stats(&self) -> Vec<ForwardStatusDto> {
        let Some(session) = self.inner.lock().ok().and_then(|g| g.clone()) else {
            return Vec::new();
        };
        session
            .stats()
            .into_iter()
            .map(|row| ForwardStatusDto {
                kind: row.kind.as_str().to_string(),
                listen_port: row.listen_port,
                active: row.active,
                channels_open: row.status.channels_open,
                channels_total: row.status.channels_total,
                dial_denied: row.status.dial_denied,
                dial_failed: row.status.dial_failed,
            })
            .collect()
    }

    /// Stop all forwards and shut down the tunnel. Idempotent.
    pub fn shutdown(&self) {
        let session = self.inner.lock().ok().and_then(|mut g| g.take());
        if let Some(s) = session {
            wan_runtime().block_on(s.shutdown());
        }
    }
}

// ---------------------------------------------------------------------------
// Single-port multi-peer authenticated server (`SecureHub`)
// ---------------------------------------------------------------------------

/// Metadata for a peer currently authenticated with [`SecureHub`].
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct HubPeerInfoDto {
    /// Verified `sha256:<hex>` fingerprint of the peer's Ed25519 identity key.
    pub fingerprint: String,
    /// Raw 32-byte Ed25519 public key of the peer.
    pub public_key: Vec<u8>,
    /// Peer's TCP socket address (`ip:port`).
    pub remote_addr: String,
}

/// Callback interface receiving lifecycle and message events from [`SecureHub`].
#[uniffi::export(callback_interface)]
pub trait HubEventListener: Send + Sync {
    /// A peer completed the authenticated handshake and passed the pre-sign allowlist check.
    fn on_peer_connected(&self, peer: HubPeerInfoDto);
    /// A decrypted application frame arrived from an authenticated peer.
    fn on_message(&self, fingerprint: String, remote_addr: String, payload: Vec<u8>);
    /// A connected peer disconnected or was kicked.
    fn on_peer_disconnected(&self, fingerprint: String);
    /// An inbound connection was rejected by the allowlist or failed handshake.
    fn on_peer_rejected(&self, remote_addr: String, reason: String);
}

/// Concurrent multi-peer authenticated TCP server on a single dual-stack port.
///
/// Peer keys are checked against an explicit allowlist **before** the server signs
/// handshake message 2 (deny by default; untrusted initiators learn neither the hub's
/// public key nor any signature).
#[derive(uniffi::Object)]
pub struct SecureHub {
    inner: Mutex<Option<luciola::link::hub::SecureHub>>,
    local_addr: std::net::SocketAddr,
    allowlist: Arc<std::sync::RwLock<std::collections::HashSet<[u8; 32]>>>,
}

#[uniffi::export]
impl SecureHub {
    /// Bind `port` (`0` = OS ephemeral) and start accepting concurrent peers.
    ///
    /// `allowed_peer_public_keys` seeds the pre-sign allowlist (each entry must be 32 bytes;
    /// an empty list starts in deny-all mode until [`Self::add_allowed_peer`] is called).
    #[uniffi::constructor]
    pub fn start(
        port: u16,
        mut identity_seed: Vec<u8>,
        allowed_peer_public_keys: Vec<Vec<u8>>,
        listener: Box<dyn HubEventListener>,
    ) -> Result<Self, WanFfiError> {
        if let Err(err) = require_key(&identity_seed, "identity_seed") {
            zeroize::Zeroize::zeroize(&mut identity_seed);
            return Err(err);
        }
        let mut set = std::collections::HashSet::with_capacity(allowed_peer_public_keys.len());
        for (idx, pk) in allowed_peer_public_keys.iter().enumerate() {
            match require_key(pk, &format!("allowed_peer_public_keys[{idx}]")) {
                Ok(arr) => {
                    set.insert(arr);
                }
                Err(err) => {
                    zeroize::Zeroize::zeroize(&mut identity_seed);
                    return Err(err);
                }
            }
        }
        let allowlist = Arc::new(std::sync::RwLock::new(set));
        let allow_for_hub = allowlist.clone();
        let seed_for_hub = std::mem::take(&mut identity_seed);

        let (hub, mut event_rx) = wan_runtime()
            .block_on(luciola::link::hub::SecureHub::start(
                port,
                seed_for_hub,
                move |pk| {
                    let Ok(arr): Result<[u8; 32], _> = pk.try_into() else {
                        return false;
                    };
                    allow_for_hub
                        .read()
                        .map(|peers| peers.contains(&arr))
                        .unwrap_or(false)
                },
            ))
            .map_err(|e| WanFfiError::Io {
                detail: e.to_string(),
            })?;

        let local_addr = hub.local_addr();
        let listener_arc: Arc<Box<dyn HubEventListener>> = Arc::new(listener);
        let cb = CallbackDispatcher::spawn("luciola-hub-cb");
        wan_runtime().spawn(async move {
            while let Some(ev) = event_rx.recv().await {
                let l = listener_arc.clone();
                match ev {
                    luciola::link::hub::HubEvent::PeerConnected(info) => {
                        let dto = HubPeerInfoDto {
                            fingerprint: info.fingerprint,
                            public_key: info.public_key,
                            remote_addr: info.remote_addr.to_string(),
                        };
                        cb.dispatch(move || l.on_peer_connected(dto));
                    }
                    luciola::link::hub::HubEvent::Message {
                        fingerprint,
                        remote_addr,
                        payload,
                    } => {
                        let addr = remote_addr.to_string();
                        cb.dispatch(move || l.on_message(fingerprint, addr, payload));
                    }
                    luciola::link::hub::HubEvent::PeerDisconnected { fingerprint } => {
                        cb.dispatch(move || l.on_peer_disconnected(fingerprint));
                    }
                    luciola::link::hub::HubEvent::PeerRejected {
                        remote_addr,
                        reason,
                    } => {
                        let addr = remote_addr.to_string();
                        cb.dispatch(move || l.on_peer_rejected(addr, reason));
                    }
                }
            }
        });

        Ok(Self {
            inner: Mutex::new(Some(hub)),
            local_addr,
            allowlist,
        })
    }

    /// Actual listening TCP port (useful when started with `port == 0`).
    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Actual listening socket address (`ip:port`).
    pub fn local_addr(&self) -> String {
        self.local_addr.to_string()
    }

    /// Add a 32-byte Ed25519 peer public key to the pre-sign allowlist.
    /// Returns `true` if newly added, `false` if already present.
    pub fn add_allowed_peer(&self, public_key: Vec<u8>) -> Result<bool, WanFfiError> {
        let arr = require_key(&public_key, "public_key")?;
        let mut guard = self.allowlist.write().map_err(|_| WanFfiError::Io {
            detail: "hub allowlist lock poisoned".into(),
        })?;
        Ok(guard.insert(arr))
    }

    /// Remove a 32-byte Ed25519 peer public key from the pre-sign allowlist.
    /// Does not disconnect an already-connected session; call [`Self::kick`] to drop an active peer.
    pub fn remove_allowed_peer(&self, public_key: Vec<u8>) -> Result<bool, WanFfiError> {
        let arr = require_key(&public_key, "public_key")?;
        let mut guard = self.allowlist.write().map_err(|_| WanFfiError::Io {
            detail: "hub allowlist lock poisoned".into(),
        })?;
        Ok(guard.remove(&arr))
    }

    /// Snapshot of currently connected peers.
    pub fn connected_peers(&self) -> Vec<HubPeerInfoDto> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let Some(ref hub) = *guard else {
            return Vec::new();
        };
        hub.connected_peers()
            .into_iter()
            .map(|p| HubPeerInfoDto {
                fingerprint: p.fingerprint,
                public_key: p.public_key,
                remote_addr: p.remote_addr.to_string(),
            })
            .collect()
    }

    /// Queue an encrypted frame for one connected peer (`false` if disconnected or backpressured).
    pub fn send_to(&self, fingerprint: String, payload: Vec<u8>) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        guard
            .as_ref()
            .is_some_and(|hub| hub.send_to(&fingerprint, payload))
    }

    /// Broadcast an encrypted frame to every connected peer.
    /// Returns fingerprints whose outbound queue rejected the frame.
    pub fn broadcast(&self, payload: Vec<u8>) -> Vec<String> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        match guard.as_ref() {
            Some(hub) => hub.broadcast(&payload),
            None => Vec::new(),
        }
    }

    /// Disconnect one connected peer by fingerprint and emit `on_peer_disconnected`.
    pub fn kick(&self, fingerprint: String) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        guard.as_ref().is_some_and(|hub| hub.kick(&fingerprint))
    }

    /// Stop accepting new peers and disconnect every active peer. Idempotent.
    pub fn stop(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(hub) = guard.take() {
                hub.stop();
            }
        }
    }
}

impl Drop for SecureHub {
    fn drop(&mut self) {
        self.stop();
    }
}

// =========================================================================
// 0.14+ Security & Pairing Primitives (ConfirmationCodeChallenge, ReplayGuard)
// =========================================================================

/// Outcome of verifying a 6-character pairing confirmation code.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationCodeStatus {
    /// Code matched (challenge is now consumed).
    Accepted,
    /// Code did not match; `remaining_attempts` tries remain before lockout.
    Mismatch {
        /// Remaining verification attempts before lockout.
        remaining_attempts: u32,
    },
    /// Challenge TTL elapsed.
    Expired,
    /// Challenge was already accepted or locked out after max attempts.
    LockedOrConsumed,
}

/// Six-character confirmation code challenge with TTL and retry limit.
#[derive(uniffi::Object)]
pub struct ConfirmationCodeChallenge {
    inner: Mutex<luciola::pairing::ConfirmationCodeChallenge>,
}

#[uniffi::export]
impl ConfirmationCodeChallenge {
    /// Generate a fresh random 6-character confirmation code (120 s TTL, 3 max attempts).
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(luciola::pairing::ConfirmationCodeChallenge::generate()),
        })
    }

    /// Construct a challenge with explicit code, TTL in milliseconds, and retry budget.
    #[uniffi::constructor]
    pub fn with_code(code: String, ttl_ms: u64, max_attempts: u32) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(luciola::pairing::ConfirmationCodeChallenge::with_code(
                code,
                std::time::Instant::now(),
                Duration::from_millis(ttl_ms),
                max_attempts,
            )),
        })
    }

    /// Human-readable code formatted with a middle space (e.g. `"A7K 9P2"`).
    pub fn display_code(&self) -> String {
        self.inner
            .lock()
            .map(|c| c.display_code())
            .unwrap_or_default()
    }

    /// Verify a candidate code in constant time.
    pub fn verify(&self, candidate: String) -> ConfirmationCodeStatus {
        let Ok(mut guard) = self.inner.lock() else {
            return ConfirmationCodeStatus::LockedOrConsumed;
        };
        match guard.verify(&candidate) {
            luciola::pairing::ConfirmationResult::Accepted => ConfirmationCodeStatus::Accepted,
            luciola::pairing::ConfirmationResult::Mismatch { remaining_attempts } => {
                ConfirmationCodeStatus::Mismatch { remaining_attempts }
            }
            luciola::pairing::ConfirmationResult::Expired => ConfirmationCodeStatus::Expired,
            luciola::pairing::ConfirmationResult::LockedOrConsumed => {
                ConfirmationCodeStatus::LockedOrConsumed
            }
        }
    }
}

/// Reason a stateless control or pairing frame was rejected by [`ReplayGuard`].
#[derive(Debug, thiserror::Error, uniffi::Error, PartialEq, Eq)]
pub enum ReplayGuardError {
    /// Request identifier length is outside `[8, 128]` characters.
    #[error("invalid request id length")]
    InvalidId,
    /// Timestamp is zero/negative or outside the allowed clock-skew window.
    #[error("timestamp outside allowed clock-skew window")]
    ClockSkew,
    /// `(peer_id, req_id)` was already seen within the active TTL window.
    #[error("replayed request id")]
    Replayed,
    /// Internal mutex was poisoned.
    #[error("replay guard lock poisoned")]
    Internal,
}

impl From<luciola::replay::ReplayReject> for ReplayGuardError {
    fn from(reject: luciola::replay::ReplayReject) -> Self {
        match reject {
            luciola::replay::ReplayReject::InvalidId => Self::InvalidId,
            luciola::replay::ReplayReject::ClockSkew => Self::ClockSkew,
            luciola::replay::ReplayReject::Replayed => Self::Replayed,
        }
    }
}

/// Bounded sliding-window FIFO replay guard for stateless control and pairing frames.
#[derive(uniffi::Object)]
pub struct ReplayGuard {
    inner: Mutex<luciola::replay::ReplayGuard>,
}

#[uniffi::export]
impl ReplayGuard {
    /// Create a guard with defaults (±5 min window, 16,384 max entries).
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(luciola::replay::ReplayGuard::new()),
        })
    }

    /// Create a guard with explicit clock-skew window (ms) and max entry cap.
    #[uniffi::constructor]
    pub fn with_options(window_ms: u64, max_entries: u32) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(luciola::replay::ReplayGuard::with_options(
                Duration::from_millis(window_ms),
                max_entries as usize,
            )),
        })
    }

    /// Validate `(peer_id, req_id, ts_ms)` against the current wall clock.
    pub fn check(
        &self,
        peer_id: String,
        req_id: String,
        ts_ms: i64,
    ) -> Result<i64, ReplayGuardError> {
        let mut guard = self.inner.lock().map_err(|_| ReplayGuardError::Internal)?;
        guard
            .check(&peer_id, &req_id, ts_ms)
            .map_err(ReplayGuardError::from)
    }

    /// Deterministic validation at an explicit `now_ms` (Unix milliseconds).
    pub fn check_at(
        &self,
        peer_id: String,
        req_id: String,
        ts_ms: i64,
        now_ms: i64,
    ) -> Result<i64, ReplayGuardError> {
        let mut guard = self.inner.lock().map_err(|_| ReplayGuardError::Internal)?;
        guard
            .check_at(&peer_id, &req_id, ts_ms, now_ms)
            .map_err(ReplayGuardError::from)
    }
}

#[cfg(test)]
mod wan_ffi_tests {
    use super::*;

    fn config() -> WanConfig {
        WanConfig {
            signaling_endpoint: "wss://example.invalid/ws".into(),
            room: "room".into(),
            epoch: 0,
            psk: vec![7; 32],
            identity_seed: vec![1; 32],
            my_public_key: vec![2; 32],
            peer_public_key: vec![3; 32],
            relay: WanRelayConfig {
                allow_relay: false,
                allow_wan_signaling: true,
                relay_endpoints: Vec::new(),
                connection_timeout_ms: 0,
            },
            stun_server: None,
            punch_timeout_ms: 0,
            enable_hole_punching: true,
            tcp_port: 0,
            progressive: false,
            proxy: None,
        }
    }

    #[test]
    fn confirmation_code_and_replay_guard_ffi_wrappers_behave_deterministically() {
        let challenge = ConfirmationCodeChallenge::with_code("A7K9P2".into(), 60_000, 2);
        assert_eq!(challenge.display_code(), "A7K 9P2");
        assert_eq!(
            challenge.verify("000000".into()),
            ConfirmationCodeStatus::Mismatch {
                remaining_attempts: 1
            }
        );
        assert_eq!(
            challenge.verify("a7k-9p2".into()),
            ConfirmationCodeStatus::Accepted
        );
        assert_eq!(
            challenge.verify("A7K 9P2".into()),
            ConfirmationCodeStatus::LockedOrConsumed
        );

        let guard = ReplayGuard::with_options(60_000, 128);
        assert_eq!(
            guard.check_at("peer-a".into(), "req-12345678".into(), 1_000_000, 1_000_000),
            Ok(1_000_000)
        );
        assert_eq!(
            guard.check_at("peer-a".into(), "req-12345678".into(), 1_000_000, 1_000_000),
            Err(ReplayGuardError::Replayed)
        );
        assert_eq!(
            guard.check_at("peer-a".into(), "short".into(), 1_000_000, 1_000_000),
            Err(ReplayGuardError::InvalidId)
        );
        assert_eq!(
            guard.check_at("peer-a".into(), "req-99999999".into(), 1_000_000, 2_000_000),
            Err(ReplayGuardError::ClockSkew)
        );

        let mut cfg = config();
        cfg.proxy = Some("http://127.0.0.1:7890".into());
        let core = cfg.into_core().unwrap();
        assert_eq!(core.proxy.as_deref(), Some("http://127.0.0.1:7890"));
    }

    #[test]
    fn rejects_identity_that_is_not_32_bytes() {
        let mut cfg = config();
        cfg.identity_seed.pop();
        assert!(matches!(
            cfg.into_core(),
            Err(WanFfiError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn rejects_empty_psk_and_room() {
        let mut no_psk = config();
        no_psk.psk.clear();
        assert!(matches!(
            no_psk.into_core(),
            Err(WanFfiError::InvalidConfig { .. })
        ));

        let mut no_room = config();
        no_room.room.clear();
        assert!(matches!(
            no_room.into_core(),
            Err(WanFfiError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn zero_punch_timeout_uses_the_engine_default() {
        let core = config().into_core().expect("valid config");
        assert_eq!(core.punch_timeout, Duration::from_millis(5_000));
    }

    #[test]
    fn room_derivation_is_deterministic_and_epoch_sensitive() {
        let my = vec![1u8; 32];
        let peer = vec![2u8; 32];
        let psk = vec![3u8; 32];
        let first = wan_derive_room_id(my.clone(), peer.clone(), psk.clone(), 100).expect("room");
        let again = wan_derive_room_id(my.clone(), peer.clone(), psk.clone(), 100).expect("room");
        let next = wan_derive_room_id(my, peer, psk, 101).expect("room");
        assert_eq!(first, again);
        assert_ne!(first, next);
        assert_eq!(first.len(), 32);
    }

    #[test]
    fn room_derivation_requires_a_psk() {
        assert!(matches!(
            wan_derive_room_id(vec![1; 32], vec![2; 32], Vec::new(), 1),
            Err(WanFfiError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn attach_wan_channel_drives_messages_and_rejects_double_attach() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Mutex as StdMutex;

        let a = luciola::trust::generate_identity();
        let b = luciola::trust::generate_identity();

        let (client_stream, server_stream) = wan_runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let sb = b.seed.clone();
            let pka = a.public_key.clone();
            let srv = tokio::spawn(async move {
                luciola::link::secure::accept_secure(&listener, &sb, Some(&pka))
                    .await
                    .unwrap()
            });
            let cli =
                luciola::link::secure::connect_secure("127.0.0.1", port, &a.seed, &b.public_key)
                    .await
                    .unwrap();
            (cli, srv.await.unwrap())
        });

        struct CaptureListener {
            connected: AtomicBool,
            messages: StdMutex<Vec<Vec<u8>>>,
        }
        impl SecureSessionListener for CaptureListener {
            fn on_state(&self, state: String, _detail: Option<String>) {
                if state == "connected" {
                    self.connected.store(true, Ordering::SeqCst);
                }
            }
            fn on_message(
                &self,
                message: Vec<u8>,
                _peer_fingerprint: String,
                _remote_addr: Option<String>,
            ) {
                self.messages.lock().unwrap().push(message);
            }
        }

        let wan_a = Arc::new(WanChannel {
            inner: Mutex::new(Some(client_stream)),
        });
        let wan_b = Arc::new(WanChannel {
            inner: Mutex::new(Some(server_stream)),
        });

        let sess_a = Arc::new(SecureSession::new(a.seed.clone()));
        let sess_b = Arc::new(SecureSession::new(b.seed.clone()));

        let cap_a = Arc::new(CaptureListener {
            connected: AtomicBool::new(false),
            messages: StdMutex::new(Vec::new()),
        });
        let cap_b = Arc::new(CaptureListener {
            connected: AtomicBool::new(false),
            messages: StdMutex::new(Vec::new()),
        });
        struct ArcForward(Arc<CaptureListener>);
        impl SecureSessionListener for ArcForward {
            fn on_state(&self, state: String, detail: Option<String>) {
                self.0.on_state(state, detail);
            }
            fn on_message(&self, message: Vec<u8>, fp: String, remote: Option<String>) {
                self.0.on_message(message, fp, remote);
            }
        }

        sess_a
            .clone()
            .attach_wan_channel(wan_a.clone(), Box::new(ArcForward(cap_a.clone())))
            .expect("first attach succeeds");
        // Second attach on an already-consumed WanChannel must fail cleanly.
        assert!(matches!(
            sess_a
                .clone()
                .attach_wan_channel(wan_a.clone(), Box::new(ArcForward(cap_a.clone()))),
            Err(WanFfiError::InvalidConfig { .. })
        ));
        sess_b
            .clone()
            .attach_wan_channel(wan_b, Box::new(ArcForward(cap_b.clone())))
            .expect("peer attach succeeds");

        assert!(sess_a.is_connected());
        assert_eq!(sess_a.peerPublicKey(), Some(b.public_key.clone()));
        assert!(sess_a.send(b"hello-over-wan-attach".to_vec()));

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while cap_b.messages.lock().unwrap().is_empty() {
            assert!(std::time::Instant::now() < deadline, "message not received");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(cap_b.messages.lock().unwrap()[0], b"hello-over-wan-attach");

        sess_a.disconnect();
        sess_b.disconnect();
    }

    #[test]
    fn wan_transfer_and_tunnel_sessions_roundtrip() {
        let a = luciola::trust::generate_identity();
        let b = luciola::trust::generate_identity();

        let make_pair = || {
            wan_runtime().block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let sb = b.seed.clone();
                let pka = a.public_key.clone();
                let srv = tokio::spawn(async move {
                    luciola::link::secure::accept_secure(&listener, &sb, Some(&pka))
                        .await
                        .unwrap()
                });
                let cli = luciola::link::secure::connect_secure(
                    "127.0.0.1",
                    port,
                    &a.seed,
                    &b.public_key,
                )
                .await
                .unwrap();
                (
                    Arc::new(WanChannel {
                        inner: Mutex::new(Some(cli)),
                    }),
                    Arc::new(WanChannel {
                        inner: Mutex::new(Some(srv.await.unwrap())),
                    }),
                )
            })
        };

        // 1. File transfer over WanChannel with receipt verification.
        let dir = std::env::temp_dir().join(format!(
            "luciola_uniffi_xfer_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src_dir = dir.join("src");
        let dst_dir = dir.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        let src = src_dir.join("payload.bin");
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 199) as u8).collect();
        std::fs::write(&src, &payload).unwrap();

        let (wa, wb) = make_pair();
        let dst_str = dst_dir.to_string_lossy().into_owned();
        let recv_handle =
            std::thread::spawn(move || transfer_recv_wan(wb, dst_str, None, None).unwrap());
        let send_receipt =
            transfer_send_wan(wa, src.to_string_lossy().into_owned(), None, None, None).unwrap();
        let recv_receipt = recv_handle.join().unwrap();
        assert_eq!(send_receipt.sha256_hex, recv_receipt.sha256_hex);
        assert_eq!(recv_receipt.total_bytes, payload.len() as u64);

        // Cancel handle rejects immediately when pre-cancelled.
        let (wc, _wd) = make_pair();
        let cancel = Arc::new(TransferCancelHandle::new());
        cancel.cancel();
        assert!(cancel.is_cancelled());
        assert!(matches!(
            transfer_send_wan(
                wc,
                src.to_string_lossy().into_owned(),
                None,
                None,
                Some(cancel),
            ),
            Err(TransferFfiError::Cancelled)
        ));

        // 2. Standalone WanTunnelSession forwards TCP over WanChannel.
        let (ta, tb) = make_pair();
        let echo_port = wan_runtime().block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                if let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 32];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                }
            });
            p
        });

        let tun_init = WanTunnelSession::from_wan_channel(ta, true).unwrap();
        let tun_resp = WanTunnelSession::from_wan_channel(tb, false).unwrap();
        tun_resp
            .enable_forward_endpoint(vec![ForwardRuleDto {
                host: "127.0.0.1".into(),
                port_from: echo_port,
                port_to: echo_port,
                udp: false,
            }])
            .unwrap();
        let local_port = tun_init
            .start_local_forward(0, "127.0.0.1".into(), echo_port)
            .unwrap();
        wan_runtime().block_on(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
                .await
                .unwrap();
            s.write_all(b"ffi-tunnel-ok").await.unwrap();
            let mut got = [0u8; 13];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ffi-tunnel-ok");
        });
        assert!(tun_init.is_alive());
        assert!(!tun_init.stats().is_empty());
        tun_init.shutdown();
        tun_resp.shutdown();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn secure_hub_and_route_policy_ffi_roundtrip() {
        use std::sync::Mutex as StdMutex;

        let hub_id = luciola::trust::generate_identity();
        let alice = luciola::trust::generate_identity();
        let bob = luciola::trust::generate_identity();
        let wrong_peer = luciola::trust::generate_identity();

        #[derive(Default)]
        struct HubEvents {
            connected: StdMutex<Vec<String>>,
            messages: StdMutex<Vec<(String, Vec<u8>)>>,
            disconnected: StdMutex<Vec<String>>,
            rejected: StdMutex<Vec<String>>,
        }
        struct ArcHubListener(Arc<HubEvents>);
        impl HubEventListener for ArcHubListener {
            fn on_peer_connected(&self, peer: HubPeerInfoDto) {
                self.0.connected.lock().unwrap().push(peer.fingerprint);
            }
            fn on_message(&self, fingerprint: String, _remote_addr: String, payload: Vec<u8>) {
                self.0.messages.lock().unwrap().push((fingerprint, payload));
            }
            fn on_peer_disconnected(&self, fingerprint: String) {
                self.0.disconnected.lock().unwrap().push(fingerprint);
            }
            fn on_peer_rejected(&self, _remote_addr: String, reason: String) {
                self.0.rejected.lock().unwrap().push(reason);
            }
        }

        let events = Arc::new(HubEvents::default());
        let hub = SecureHub::start(
            0,
            hub_id.seed.clone(),
            vec![alice.public_key.clone()],
            Box::new(ArcHubListener(events.clone())),
        )
        .expect("hub starts on ephemeral port");
        let port = hub.local_port();
        assert!(port > 0);

        // 1. Unallowed peer (bob) is rejected pre-sign.
        let bob_unallowed = connect_with_policy(
            RoutePolicyKind::LanOnly,
            0,
            Some(LanDialConfigDto {
                addresses: vec!["127.0.0.1".into()],
                port,
                identity_seed: bob.seed.clone(),
                peer_public_key: hub_id.public_key.clone(),
            }),
            None,
        );
        assert!(bob_unallowed.is_err());

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while events.rejected.lock().unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "expected rejection event"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        // 2. Pin mismatch under LanThenWan must NOT fall back to WAN (returns Handshake, not PolicyDenied).
        let mut deny_wan = config();
        deny_wan.relay.allow_wan_signaling = false;
        let pin_mismatch = connect_with_policy(
            RoutePolicyKind::LanThenWan,
            1_000,
            Some(LanDialConfigDto {
                addresses: vec!["127.0.0.1".into()],
                port,
                identity_seed: alice.seed.clone(),
                peer_public_key: wrong_peer.public_key.clone(),
            }),
            Some(deny_wan),
        );
        assert!(
            matches!(pin_mismatch, Err(WanFfiError::Handshake { .. })),
            "expected Handshake error on pin mismatch without WAN fallback"
        );

        // 3. Dynamically allow bob, then connect both alice (LanThenWan) and bob (LanOnly).
        assert!(hub.add_allowed_peer(bob.public_key.clone()).unwrap());
        assert!(!hub.add_allowed_peer(bob.public_key.clone()).unwrap());

        let ch_alice = connect_with_policy(
            RoutePolicyKind::LanThenWan,
            1_500,
            Some(LanDialConfigDto {
                addresses: vec!["127.0.0.1".into()],
                port,
                identity_seed: alice.seed.clone(),
                peer_public_key: hub_id.public_key.clone(),
            }),
            None,
        )
        .expect("alice connects via LanThenWan");
        assert_eq!(ch_alice.channel_type(), WanChannelKind::LanDirect);

        let ch_bob = connect_with_policy(
            RoutePolicyKind::LanOnly,
            0,
            Some(LanDialConfigDto {
                addresses: vec!["127.0.0.1".into()],
                port,
                identity_seed: bob.seed.clone(),
                peer_public_key: hub_id.public_key.clone(),
            }),
            None,
        )
        .expect("bob connects via LanOnly");
        assert_eq!(ch_bob.channel_type(), WanChannelKind::LanDirect);

        struct MsgSink(Arc<StdMutex<Vec<Vec<u8>>>>);
        impl SecureSessionListener for MsgSink {
            fn on_state(&self, _state: String, _detail: Option<String>) {}
            fn on_message(&self, message: Vec<u8>, _fp: String, _remote: Option<String>) {
                self.0.lock().unwrap().push(message);
            }
        }

        let inbox_alice = Arc::new(StdMutex::new(Vec::new()));
        let inbox_bob = Arc::new(StdMutex::new(Vec::new()));
        let sess_alice = Arc::new(SecureSession::new(alice.seed.clone()));
        let sess_bob = Arc::new(SecureSession::new(bob.seed.clone()));
        sess_alice
            .clone()
            .attach_wan_channel(ch_alice, Box::new(MsgSink(inbox_alice.clone())))
            .unwrap();
        sess_bob
            .clone()
            .attach_wan_channel(ch_bob, Box::new(MsgSink(inbox_bob.clone())))
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while hub.connected_peers().len() < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "both peers should connect"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        // Alice -> Hub
        assert!(sess_alice.send(b"ping-from-alice".to_vec()));
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while events.messages.lock().unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "hub did not receive alice msg"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            events.messages.lock().unwrap()[0],
            (alice.fingerprint.clone(), b"ping-from-alice".to_vec())
        );

        // Hub -> Alice unicast + Hub -> all broadcast
        assert!(hub.send_to(alice.fingerprint.clone(), b"pong-to-alice".to_vec()));
        assert!(hub.broadcast(b"broadcast-all".to_vec()).is_empty());

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while inbox_alice.lock().unwrap().len() < 2 || inbox_bob.lock().unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "peers did not receive hub frames"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(inbox_alice.lock().unwrap()[0], b"pong-to-alice");
        assert_eq!(inbox_alice.lock().unwrap()[1], b"broadcast-all");
        assert_eq!(inbox_bob.lock().unwrap()[0], b"broadcast-all");

        // Kick Bob and verify disconnect event.
        assert!(hub.remove_allowed_peer(bob.public_key.clone()).unwrap());
        assert!(hub.kick(bob.fingerprint.clone()));
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !events
            .disconnected
            .lock()
            .unwrap()
            .contains(&bob.fingerprint)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "bob disconnect event missing"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        sess_alice.disconnect();
        sess_bob.disconnect();
        hub.stop();
    }
}

#[cfg(test)]
mod error_taxonomy_tests {
    use super::*;

    #[test]
    fn error_codes_are_the_shared_table() {
        let codes = error_codes();
        assert_eq!(codes.len(), luciola_proto::ErrorCode::ALL.len());
        assert!(codes.contains(&"untrusted_peer".to_string()));
        assert!(codes.contains(&"bind_failed".to_string()));
        assert!(!codes.contains(&"forward_bind_failed".to_string()));
    }

    #[test]
    fn classify_error_accepts_both_callback_shapes() {
        let pair = classify_error("untrusted_peer".into(), Some("wrong key".into()));
        assert_eq!(pair.code, "untrusted_peer");
        assert_eq!(pair.message, "wrong key");
        assert!(!pair.retryable);

        let detail = classify_error("forward_bind_failed: port in use".into(), None);
        assert_eq!(detail.code, "bind_failed");
        assert_eq!(detail.message, "port in use");
        assert!(detail.retryable);
    }

    #[test]
    fn classify_error_preserves_unrecognised_text() {
        let e = classify_error("a free-form message from an older peer".into(), None);
        assert_eq!(e.code, "unknown");
        assert_eq!(e.message, "a free-form message from an older peer");
    }
}
