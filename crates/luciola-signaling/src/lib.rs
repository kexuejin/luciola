//! Self-hostable WAN rendezvous signaling and blind encrypted relay server for Luciola.
//!
//! Wire-compatible with `deploy/cloudflare-signaling`:
//! - `GET /health` returns JSON liveness + current 10-minute epoch metadata.
//! - `GET /ws?room=<32hex>&peer=<64hex>&nonce=<32hex>&epoch=<u64>&sig=<128hex>`
//!   verifies Ed25519 signatures over `LUCIOLA_WAN_AUTH:<room>:<epoch>:<nonce>:<peer>`,
//!   enforces `epoch ± 1`, per-room nonce replay protection, 20 joins/min rate limit,
//!   2-peer cap, 32-frame pre-join buffer, 32 KiB max frame size, and 256 msg/s per peer.
//! - Blindly forwards both Text (v1 JSON) and Binary (v2 compact) WebSocket frames
//!   without ever inspecting plaintext or holding PSKs.

#![deny(missing_docs)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

/// Prefix signed by clients for rendezvous authentication.
pub const AUTH_PREFIX: &str = "LUCIOLA_WAN_AUTH";
/// Duration of one rendezvous epoch window in seconds (10 minutes).
pub const EPOCH_SECONDS: u64 = 600;
/// Maximum allowed WebSocket frame payload in bytes (32 KiB).
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024;
/// Maximum room joins per minute per `(room, epoch)`.
pub const MAX_JOINS_PER_MINUTE: u32 = 20;
/// Maximum inbound WebSocket frames per second per peer.
pub const MAX_MESSAGES_PER_SECOND: u32 = 256;
/// Maximum frames buffered before the second peer joins.
pub const PENDING_MAX: usize = 32;
/// Maximum concurrent rooms tracked in memory to bound abuse surface.
pub const MAX_ROOMS: usize = 65_536;
/// Room inactivity TTL (35 minutes > 3 * 10 min `epoch ± 1` window).
pub const ROOM_TTL: Duration = Duration::from_secs(35 * 60);

/// Current 10-minute rendezvous epoch (`unix_seconds / 600`).
pub fn current_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / EPOCH_SECONDS
}

/// Validated query parameters for `/ws`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedParams {
    /// 32-char lowercase hex room id.
    pub room: String,
    /// 64-char lowercase hex Ed25519 public key.
    pub peer: String,
    /// 32-char lowercase hex nonce.
    pub nonce: String,
    /// Rendezvous epoch within `current_epoch ± 1`.
    pub epoch: u64,
    /// 128-char lowercase hex Ed25519 signature.
    pub sig: String,
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[allow(clippy::chunks_exact_to_as_chunks)]
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for chunk in bytes.chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Parse and validate query string parameters against `now_epoch`.
pub fn validate_query(
    query: &str,
    now_epoch: u64,
) -> Result<ValidatedParams, (StatusCode, String)> {
    let mut map: HashMap<&str, &str> = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k, v);
        }
    }

    let bad = |msg: &str| Err((StatusCode::BAD_REQUEST, msg.to_string()));
    let room = match map.get("room") {
        Some(v) if !v.is_empty() => *v,
        _ => return bad("missing required query parameters: room, peer, nonce, epoch, sig"),
    };
    let peer = match map.get("peer") {
        Some(v) if !v.is_empty() => *v,
        _ => return bad("missing required query parameters: room, peer, nonce, epoch, sig"),
    };
    let nonce = match map.get("nonce") {
        Some(v) if !v.is_empty() => *v,
        _ => return bad("missing required query parameters: room, peer, nonce, epoch, sig"),
    };
    let epoch_str = match map.get("epoch") {
        Some(v) if !v.is_empty() => *v,
        _ => return bad("missing required query parameters: room, peer, nonce, epoch, sig"),
    };
    let sig = match map.get("sig") {
        Some(v) if !v.is_empty() => *v,
        _ => return bad("missing required query parameters: room, peer, nonce, epoch, sig"),
    };

    if !is_lower_hex(room, 32) {
        return bad("room must be 32 lowercase hex chars");
    }
    if !is_lower_hex(peer, 64) {
        return bad("peer must be 64 lowercase hex chars (32-byte Ed25519 key)");
    }
    if !is_lower_hex(nonce, 32) {
        return bad("nonce must be 32 lowercase hex chars (16 random bytes)");
    }
    if !is_lower_hex(sig, 128) {
        return bad("sig must be 128 lowercase hex chars (64-byte Ed25519 signature)");
    }
    let epoch: u64 = epoch_str.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "epoch must be a decimal integer".to_string(),
        )
    })?;

    if epoch.abs_diff(now_epoch) > 1 {
        return bad("epoch outside the accepted window");
    }

    Ok(ValidatedParams {
        room: room.to_string(),
        peer: peer.to_string(),
        nonce: nonce.to_string(),
        epoch,
        sig: sig.to_string(),
    })
}

/// Verify the Ed25519 signature over `LUCIOLA_WAN_AUTH:<room>:<epoch>:<nonce>:<peer>`.
pub fn verify_params_signature(p: &ValidatedParams) -> bool {
    let Some(pk_bytes) = decode_hex(&p.peer) else {
        return false;
    };
    let Some(sig_bytes) = decode_hex(&p.sig) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_arr);
    let payload = format!(
        "{AUTH_PREFIX}:{}:{}:{}:{}",
        p.room, p.epoch, p.nonce, p.peer
    );
    vk.verify_strict(payload.as_bytes(), &signature).is_ok()
}

struct PeerHandle {
    peer_id: String,
    tx: mpsc::Sender<Message>,
}

struct RoomState {
    peers: Vec<PeerHandle>,
    pending: VecDeque<Message>,
    used_nonces: HashSet<(String, String)>,
    join_minute: u64,
    join_count: u32,
    last_activity: Instant,
}

impl RoomState {
    fn new(now: Instant) -> Self {
        Self {
            peers: Vec::with_capacity(2),
            pending: VecDeque::new(),
            used_nonces: HashSet::new(),
            join_minute: 0,
            join_count: 0,
            last_activity: now,
        }
    }
}

/// Shared in-memory hub state for all active rendezvous rooms.
#[derive(Default)]
pub struct SignalingHub {
    rooms: Mutex<HashMap<(String, u64), RoomState>>,
}

impl SignalingHub {
    /// Create a new empty hub.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Remove rooms whose inactivity exceeds [`ROOM_TTL`].
    pub fn sweep_expired(&self) {
        let now = Instant::now();
        if let Ok(mut rooms) = self.rooms.lock() {
            rooms.retain(|_, room| {
                !room.peers.is_empty() || now.duration_since(room.last_activity) < ROOM_TTL
            });
        }
    }

    #[allow(clippy::type_complexity)]
    fn admit_peer(
        &self,
        params: &ValidatedParams,
    ) -> Result<(mpsc::Receiver<Message>, Vec<Message>), (StatusCode, &'static str)> {
        let now = Instant::now();
        let minute = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 60;

        let mut rooms = self
            .rooms
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Hub lock poisoned"))?;
        let key = (params.room.clone(), params.epoch);
        if !rooms.contains_key(&key) && rooms.len() >= MAX_ROOMS {
            rooms.retain(|_, room| {
                !room.peers.is_empty() || now.duration_since(room.last_activity) < ROOM_TTL
            });
            if rooms.len() >= MAX_ROOMS {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Server room capacity reached",
                ));
            }
        }
        let room = rooms.entry(key).or_insert_with(|| RoomState::new(now));
        room.last_activity = now;

        // Per-room join rate limit (20 joins / min).
        if room.join_minute == minute {
            if room.join_count >= MAX_JOINS_PER_MINUTE {
                return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limited"));
            }
            room.join_count += 1;
        } else {
            room.join_minute = minute;
            room.join_count = 1;
        }

        // Nonce replay protection.
        let nonce_key = (params.peer.clone(), params.nonce.clone());
        if !room.used_nonces.insert(nonce_key) {
            return Err((StatusCode::UNAUTHORIZED, "Unauthorized: nonce already used"));
        }

        // Capacity and duplicate-peer checks.
        if room.peers.len() >= 2 {
            return Err((StatusCode::CONFLICT, "Room is full (max 2 peers)"));
        }
        if room.peers.iter().any(|p| p.peer_id == params.peer) {
            return Err((StatusCode::CONFLICT, "Duplicate peer connection rejected"));
        }

        let (tx, rx) = mpsc::channel::<Message>(128);
        let replayed: Vec<Message> = room.pending.drain(..).collect();

        // Notify existing peer (if present) and queue peer_online for this peer.
        let mut notify_self: Option<Message> = None;
        if let Some(existing) = room.peers.first() {
            let notice_to_existing =
                serde_json::json!({ "type": "peer_online", "peer": params.peer }).to_string();
            let _ = existing
                .tx
                .try_send(Message::Text(notice_to_existing.into()));

            let notice_to_new =
                serde_json::json!({ "type": "peer_online", "peer": existing.peer_id }).to_string();
            notify_self = Some(Message::Text(notice_to_new.into()));
        }

        room.peers.push(PeerHandle {
            peer_id: params.peer.clone(),
            tx,
        });

        let mut initial = replayed;
        if let Some(m) = notify_self {
            initial.push(m);
        }
        Ok((rx, initial))
    }

    fn forward_frame(
        &self,
        room_key: &(String, u64),
        sender_peer: &str,
        msg: Message,
    ) -> Result<(), (CloseCode, &'static str)> {
        let Ok(mut rooms) = self.rooms.lock() else {
            return Ok(());
        };
        let Some(room) = rooms.get_mut(room_key) else {
            return Ok(());
        };
        room.last_activity = Instant::now();

        if room.peers.len() < 2 {
            if room.pending.len() >= PENDING_MAX {
                return Err((CloseCode::Again, "too many frames before the peer joined"));
            }
            room.pending.push_back(msg);
            return Ok(());
        }

        for peer in &room.peers {
            if peer.peer_id != sender_peer {
                let _ = peer.tx.try_send(msg.clone());
            }
        }
        Ok(())
    }

    fn remove_peer(&self, room_key: &(String, u64), peer_id: &str) {
        let Ok(mut rooms) = self.rooms.lock() else {
            return;
        };
        let Some(room) = rooms.get_mut(room_key) else {
            return;
        };
        room.last_activity = Instant::now();
        room.peers.retain(|p| p.peer_id != peer_id);

        if room.peers.is_empty() {
            room.pending.clear();
        } else {
            let notice = serde_json::json!({ "type": "peer_offline", "peer": peer_id }).to_string();
            for other in &room.peers {
                let _ = other.tx.try_send(Message::Text(notice.clone().into()));
            }
        }
    }
}

/// Handle to a running standalone signaling server.
pub struct RunningServer {
    local_addr: SocketAddr,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl RunningServer {
    /// Bound socket address (useful when binding port `0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully stop the accept loop and wait for shutdown.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }
}

/// Bind and run the standalone signaling server on `bind_addr`.
pub async fn start_server(bind_addr: SocketAddr) -> std::io::Result<RunningServer> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let hub = SignalingHub::new();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();

    let sweep_hub = Arc::clone(&hub);
    let sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            sweep_hub.sweep_expired();
        }
    });

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer_addr)) = accepted else {
                        continue;
                    };
                    let hub = Arc::clone(&hub);
                    tokio::spawn(async move {
                        handle_connection(stream, hub).await;
                    });
                }
            }
        }
        sweeper.abort();
    });

    Ok(RunningServer {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}

async fn handle_connection(mut stream: TcpStream, hub: Arc<SignalingHub>) {
    // Peek the HTTP request line so non-WebSocket endpoints (`/health`, `/`)
    // can be answered with plain HTTP without invoking tungstenite's WS upgrade.
    let mut peek_buf = [0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut peek_buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let head = String::from_utf8_lossy(&peek_buf[..n]);
    let first_line = head.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");

    if path == "/health" {
        let mut drain = [0u8; 4096];
        let _ = stream.read(&mut drain).await;
        let epoch = current_epoch();
        let body = serde_json::json!({
            "ok": true,
            "service": "luciola-signaling",
            "epoch": epoch,
            "epoch_seconds": EPOCH_SECONDS,
            "version": env!("CARGO_PKG_VERSION"),
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nx-luciola-epoch: {epoch}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    if path != "/ws" {
        let mut drain = [0u8; 4096];
        let _ = stream.read(&mut drain).await;
        let body = "Luciola WAN Rendezvous Hub Active\n";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    // Validate query params, Ed25519 signature, rate limit, nonce replay, and room
    // capacity inside the WS handshake callback so rejections return proper HTTP
    // 400 / 401 / 409 / 429 before upgrading, and attach `x-luciola-epoch` to 101.
    #[allow(clippy::type_complexity)]
    let admitted_slot: Arc<
        Mutex<Option<(ValidatedParams, mpsc::Receiver<Message>, Vec<Message>)>>,
    > = Arc::new(Mutex::new(None));
    let slot_cb = Arc::clone(&admitted_slot);
    let hub_cb = Arc::clone(&hub);

    #[allow(clippy::result_large_err)]
    let callback = move |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
        let query = req.uri().query().unwrap_or("");
        let now_epoch = current_epoch();
        let params = match validate_query(query, now_epoch) {
            Ok(p) => p,
            Err((status, msg)) => {
                let mut err_resp = ErrorResponse::new(Some(msg));
                *err_resp.status_mut() = status;
                return Err(err_resp);
            }
        };
        if !verify_params_signature(&params) {
            let mut err_resp =
                ErrorResponse::new(Some("Unauthorized: invalid Ed25519 signature".to_string()));
            *err_resp.status_mut() = StatusCode::UNAUTHORIZED;
            return Err(err_resp);
        }
        let (rx, initial) = match hub_cb.admit_peer(&params) {
            Ok(v) => v,
            Err((status, reason)) => {
                let mut err_resp = ErrorResponse::new(Some(reason.to_string()));
                *err_resp.status_mut() = status;
                return Err(err_resp);
            }
        };
        if let Ok(mut guard) = slot_cb.lock() {
            *guard = Some((params, rx, initial));
        }
        if let Ok(val) = now_epoch.to_string().parse() {
            resp.headers_mut().insert("x-luciola-epoch", val);
        }
        Ok(resp)
    };

    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));

    let ws_stream =
        match tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config))
            .await
        {
            Ok(ws) => ws,
            Err(_) => {
                if let Some((params, _, _)) = admitted_slot.lock().ok().and_then(|mut g| g.take()) {
                    hub.remove_peer(&(params.room, params.epoch), &params.peer);
                }
                return;
            }
        };

    let Some((params, mut outbound_rx, initial_frames)) =
        admitted_slot.lock().ok().and_then(|mut g| g.take())
    else {
        return;
    };

    let room_key = (params.room.clone(), params.epoch);
    let (mut ws_sink, mut ws_recv) = ws_stream.split();

    for frame in initial_frames {
        if ws_sink.send(frame).await.is_err() {
            hub.remove_peer(&room_key, &params.peer);
            return;
        }
    }

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = outbound_rx.recv().await {
            if ws_sink.send(msg).await.is_err() {
                break;
            }
        }
        let _ = ws_sink.close().await;
    });

    let mut window_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut window_count = 0u32;

    while let Some(next) = ws_recv.next().await {
        let Ok(msg) = next else {
            break;
        };
        match msg {
            Message::Text(_) | Message::Binary(_) => {
                let len = match &msg {
                    Message::Text(t) => t.len(),
                    Message::Binary(b) => b.len(),
                    _ => 0,
                };
                if len > MAX_MESSAGE_BYTES {
                    break;
                }
                let now_sec = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if now_sec == window_sec {
                    window_count += 1;
                    if window_count > MAX_MESSAGES_PER_SECOND {
                        break;
                    }
                } else {
                    window_sec = now_sec;
                    window_count = 1;
                }

                if hub.forward_frame(&room_key, &params.peer, msg).is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }

    writer_task.abort();
    hub.remove_peer(&room_key, &params.peer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use luciola::pairing::derive_rendezvous_room_id_flexible;
    use luciola::trust::generate_identity;
    use luciola::wan::{connect_wan, WanConfig};
    use luciola_proto::RelayConfig;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn health_endpoint_reports_ok_and_epoch() {
        let server = start_server("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = server.local_addr();

        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        sock.read_to_string(&mut resp).await.unwrap();

        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("x-luciola-epoch:"));
        assert!(resp.contains("\"service\":\"luciola-signaling\""));
        server.shutdown().await;
    }

    #[tokio::test]
    async fn two_luciola_peers_relay_bytes_through_standalone_server() {
        let server = start_server("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let endpoint = format!("ws://{}/ws", server.local_addr());

        let id_a = generate_identity();
        let id_b = generate_identity();
        let psk = vec![0xABu8; 32];
        let epoch = current_epoch();
        let room = derive_rendezvous_room_id_flexible(
            &id_a.public_key,
            &id_b.public_key,
            Some(&psk),
            Some(epoch),
        );

        let relay = RelayConfig {
            allow_relay: true,
            allow_wan_signaling: true,
            relay_endpoints: Vec::new(),
            connection_timeout_ms: 5_000,
        };

        let seed_a: [u8; 32] = id_a.seed.clone().try_into().unwrap();
        let pub_a: [u8; 32] = id_a.public_key.clone().try_into().unwrap();
        let seed_b: [u8; 32] = id_b.seed.clone().try_into().unwrap();
        let pub_b: [u8; 32] = id_b.public_key.clone().try_into().unwrap();

        let cfg_a = WanConfig {
            signaling_endpoint: endpoint.clone(),
            room: room.clone(),
            epoch: 0,
            psk: Zeroizing::new(psk.clone()),
            identity_seed: seed_a,
            my_public_key: pub_a,
            peer_public_key: pub_b,
            relay: relay.clone(),
            enable_hole_punching: false,
            punch_timeout: Duration::from_secs(5),
            proxy: Some(String::new()),
            ..WanConfig::default()
        };
        let cfg_b = WanConfig {
            signaling_endpoint: endpoint,
            room,
            epoch: 0,
            psk: Zeroizing::new(psk),
            identity_seed: seed_b,
            my_public_key: pub_b,
            peer_public_key: pub_a,
            relay,
            enable_hole_punching: false,
            punch_timeout: Duration::from_secs(5),
            proxy: Some(String::new()),
            ..WanConfig::default()
        };

        let (res_a, res_b) = tokio::join!(connect_wan(cfg_a), connect_wan(cfg_b));
        let mut stream_a = res_a.expect("peer A connect_wan failed");
        let mut stream_b = res_b.expect("peer B connect_wan failed");

        stream_a.send(b"hello standalone signaling").await.unwrap();
        let mut buf = Vec::new();
        stream_b.recv(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello standalone signaling");

        stream_a.shutdown().await.unwrap();
        stream_b.shutdown().await.unwrap();
        server.shutdown().await;
    }

    #[tokio::test]
    async fn rejects_replayed_nonce_and_third_peer_before_upgrade() {
        use ed25519_dalek::{Signer, SigningKey};

        let server = start_server("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = server.local_addr();
        let epoch = current_epoch();
        let room = "0123456789abcdef0123456789abcdef";

        let make_url = |seed: [u8; 32], nonce: &str| {
            let sk = SigningKey::from_bytes(&seed);
            let pk_hex: String = sk
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let payload = format!("{AUTH_PREFIX}:{room}:{epoch}:{nonce}:{pk_hex}");
            let sig = sk.sign(payload.as_bytes());
            let sig_hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            format!(
                "ws://{addr}/ws?room={room}&peer={pk_hex}&nonce={nonce}&epoch={epoch}&sig={sig_hex}"
            )
        };

        let url_a = make_url([1u8; 32], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let (ws_a, resp_a) = tokio_tungstenite::connect_async(&url_a).await.unwrap();
        assert_eq!(resp_a.status(), StatusCode::SWITCHING_PROTOCOLS);

        // Replaying the exact same signed URL must be rejected with HTTP 401 before upgrade.
        let err_replay = tokio_tungstenite::connect_async(&url_a).await.unwrap_err();
        match err_replay {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            }
            other => panic!("expected HTTP 401 on nonce replay, got {other:?}"),
        }

        // Second distinct peer succeeds.
        let url_b = make_url([2u8; 32], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let (ws_b, resp_b) = tokio_tungstenite::connect_async(&url_b).await.unwrap();
        assert_eq!(resp_b.status(), StatusCode::SWITCHING_PROTOCOLS);

        // Third distinct peer must be rejected with HTTP 409 before upgrade.
        let url_c = make_url([3u8; 32], "cccccccccccccccccccccccccccccccc");
        let err_full = tokio_tungstenite::connect_async(&url_c).await.unwrap_err();
        match err_full {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::CONFLICT);
            }
            other => panic!("expected HTTP 409 on full room, got {other:?}"),
        }

        drop(ws_a);
        drop(ws_b);
        server.shutdown().await;
    }
}
