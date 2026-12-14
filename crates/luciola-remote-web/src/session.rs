use crate::auth::{b64url_encode, WebAuthStore};
use crate::lan_dns::is_private_lan_ipv4;
use crate::protocol::{
    encode_pty_packet, AuthMessage, DropOldestVideoSlot, TextEnvelope, BIN_TAG_PTY,
};
use futures_util::{SinkExt, StreamExt};
use luciola_remote_proto::{ControlMessage, HidEvent, PtyMessage};
use rand::RngCore;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

const PAIRING_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const EMPTY_TOKEN_COOLDOWN_SECS: Duration = Duration::from_secs(15);

fn pairing_approval_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn empty_token_cooldown_map() -> &'static Mutex<HashMap<IpAddr, Instant>> {
    static MAP: OnceLock<Mutex<HashMap<IpAddr, Instant>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn parse_remote_ip(remote_addr: &str) -> Option<IpAddr> {
    remote_addr
        .parse::<SocketAddr>()
        .map(|s| s.ip())
        .ok()
        .or_else(|| remote_addr.parse::<IpAddr>().ok())
}

fn is_allowed_lan_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || is_private_lan_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || is_private_lan_ipv4(v4);
            }
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 or link-local fe80::/10
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn check_and_record_empty_token_rate_limit(remote_addr: &str) -> Result<(), &'static str> {
    let Some(ip) = parse_remote_ip(remote_addr) else {
        return Err("pair_token_required");
    };
    if !is_allowed_lan_peer(ip) {
        return Err("pair_token_required");
    }
    let now = Instant::now();
    if let Ok(mut map) = empty_token_cooldown_map().lock() {
        // Prune stale entries opportunistically.
        map.retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(300));
        if let Some(last) = map.get(&ip) {
            if now.saturating_duration_since(*last) < EMPTY_TOKEN_COOLDOWN_SECS {
                return Err("pairing_rate_limited");
            }
        }
        map.insert(ip, now);
    }
    Ok(())
}

/// Host-side callbacks implemented by Firefly or Tenon desktop hosts.
pub trait WebSessionHooks: Send + Sync + 'static {
    /// Prompt the local desktop user to approve a first-time QR pairing request.
    fn approve_pairing(&self, browser_label: &str, remote_addr: &str) -> bool;
    /// Handle an inbound P0 [`ControlMessage`].
    fn on_control(&self, msg: ControlMessage);
    /// Handle an inbound P0 [`HidEvent`].
    fn on_hid(&self, evt: HidEvent);
    /// Handle inbound P1 raw PTY stdin bytes.
    fn on_pty_input(&self, session_id: u32, bytes: Vec<u8>);
    /// Handle inbound P1 PTY control (`Resize` / `Signal`).
    fn on_pty_ctrl(&self, msg: PtyMessage);
    /// Called when an authenticated browser WebSocket disconnects or terminates.
    /// `session_id` matches [`WebSessionChannels::session_id`] so hosts can ignore stale disconnects.
    fn on_session_disconnected(&self, _session_id: u64) {}
}

/// Outbound channels for pushing host control, PTY output, and video frames to a browser session.
pub struct WebSessionChannels {
    /// Monotonically increasing identifier unique to this authenticated WebSocket session.
    pub session_id: u64,
    /// P0 highest-priority control channel.
    pub p0_control_tx: mpsc::Sender<ControlMessage>,
    /// P1 interactive PTY stdout channel (`(session_id, bytes)`).
    pub p1_pty_tx: mpsc::Sender<(u32, Vec<u8>)>,
    /// P2 Drop-Oldest video slot.
    pub p2_video_slot: DropOldestVideoSlot,
}

async fn process_pair_request(
    auth: &Arc<WebAuthStore>,
    hooks: &Arc<dyn WebSessionHooks>,
    remote_addr: &str,
    token: String,
    browser_key_id: String,
    browser_pub_jwk: serde_json::Value,
    user_agent_label: String,
) -> Result<(), &'static str> {
    let trimmed = token.trim().to_string();
    let approval_label = if trimmed.is_empty() {
        check_and_record_empty_token_rate_limit(remote_addr)?;
        format!("[免码申请] {user_agent_label}")
    } else {
        if !auth.verify_pair_token(&trimmed) {
            return Err("pair_token_invalid_or_expired");
        }
        user_agent_label.clone()
    };

    // Single-flight approval gate + spawn_blocking so synchronous CLI/GUI prompts
    // never block Tokio async worker threads or overlap concurrently.
    let _gate_guard = pairing_approval_gate().lock().await;
    let hooks_bg = hooks.clone();
    let label_bg = approval_label;
    let addr_bg = remote_addr.to_string();
    let approved = match tokio::time::timeout(
        PAIRING_APPROVAL_TIMEOUT,
        tokio::task::spawn_blocking(move || hooks_bg.approve_pairing(&label_bg, &addr_bg)),
    )
    .await
    {
        Ok(Ok(ok)) => ok,
        Ok(Err(_)) => false,
        Err(_) => return Err("pairing_approval_timeout"),
    };

    if !approved {
        return Err("host_rejected_pairing");
    }
    if !trimmed.is_empty() && !auth.consume_pair_token(&trimmed) {
        return Err("pair_token_invalid_or_expired");
    }
    auth.trust_browser_jwk(browser_key_id, &browser_pub_jwk, user_agent_label)
        .map_err(|_| "invalid_browser_jwk")
}

/// Run fail-closed authentication and the `P0 > P1 > P2` multiplexed WebSocket loop.
pub async fn serve_ws_session<S, F>(
    ws: WebSocketStream<S>,
    remote_addr: String,
    auth: Arc<WebAuthStore>,
    hooks: Arc<dyn WebSessionHooks>,
    on_ready: F,
) -> Result<tokio::task::JoinHandle<()>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(WebSessionChannels),
{
    let (mut sink, mut stream) = ws.split();

    let mut nonce_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce_raw);
    let nonce = b64url_encode(&nonce_raw);

    let first_msg = tokio::time::timeout(Duration::from_millis(300), stream.next()).await;
    let auth_result: Result<(), &'static str> = match first_msg {
        Ok(Some(Ok(Message::Text(txt)))) => match serde_json::from_str::<TextEnvelope>(&txt) {
            Ok(TextEnvelope::Auth(AuthMessage::PairRequest {
                token,
                browser_key_id,
                browser_pub_jwk,
                user_agent_label,
            })) => {
                process_pair_request(
                    &auth,
                    &hooks,
                    &remote_addr,
                    token,
                    browser_key_id,
                    browser_pub_jwk,
                    user_agent_label,
                )
                .await
            }
            _ => Err("unexpected_auth_message"),
        },
        _ => {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let chal = serde_json::to_string(&TextEnvelope::Auth(AuthMessage::AuthChallenge {
                nonce: nonce.clone(),
                server_ts_ms: ts,
            }))
            .unwrap_or_default();
            let _ = sink.send(Message::Text(chal.into())).await;

            match tokio::time::timeout(Duration::from_secs(15), stream.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => match serde_json::from_str::<TextEnvelope>(&txt)
                {
                    Ok(TextEnvelope::Auth(AuthMessage::AuthResponse {
                        browser_key_id,
                        signature,
                    })) => {
                        if auth.verify_challenge(&browser_key_id, &nonce, &signature) {
                            Ok(())
                        } else {
                            Err("browser_not_paired_or_invalid_signature")
                        }
                    }
                    // Also accept a late PairRequest (e.g. mobile Wi-Fi > 300ms RTT).
                    Ok(TextEnvelope::Auth(AuthMessage::PairRequest {
                        token,
                        browser_key_id,
                        browser_pub_jwk,
                        user_agent_label,
                    })) => {
                        process_pair_request(
                            &auth,
                            &hooks,
                            &remote_addr,
                            token,
                            browser_key_id,
                            browser_pub_jwk,
                            user_agent_label,
                        )
                        .await
                    }
                    _ => Err("unexpected_auth_message"),
                },
                _ => Err("auth_timeout"),
            }
        }
    };

    if let Err(reason) = auth_result {
        let denied = serde_json::to_string(&TextEnvelope::Auth(AuthMessage::AuthDenied {
            reason: reason.into(),
        }))
        .unwrap_or_default();
        let _ = sink.send(Message::Text(denied.into())).await;
        let _ = sink.close().await;
        return Err(format!("browser authentication failed: {reason}"));
    }

    static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::SeqCst);
    let (p0_tx, mut p0_rx) = mpsc::channel::<ControlMessage>(128);
    let (p1_tx, mut p1_rx) = mpsc::channel::<(u32, Vec<u8>)>(256);
    let video_slot = DropOldestVideoSlot::new();
    let video_slot_writer = video_slot.clone();

    // Register host channels BEFORE sending AuthOk so fast clients (e.g. bookmark reconnect)
    // can never send Hello before active_p0 is wired to this session.
    on_ready(WebSessionChannels {
        session_id,
        p0_control_tx: p0_tx,
        p1_pty_tx: p1_tx,
        p2_video_slot: video_slot,
    });

    let ok_msg = serde_json::to_string(&TextEnvelope::Auth(AuthMessage::AuthOk)).unwrap_or_default();
    sink.send(Message::Text(ok_msg.into()))
        .await
        .map_err(|e| e.to_string())?;

    let handle = tokio::spawn(async move {
        let write_task = tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    biased;
                    Some(ctrl) = p0_rx.recv() => {
                        let json = serde_json::to_string(&TextEnvelope::Control(ctrl)).unwrap_or_default();
                        Message::Text(json.into())
                    }
                    Some((sid, data)) = p1_rx.recv() => {
                        Message::Binary(encode_pty_packet(sid, &data).into())
                    }
                    video_pkt = video_slot_writer.take_next() => {
                        Message::Binary(video_pkt.into())
                    }
                    else => break,
                };
                if sink.send(frame).await.is_err() {
                    break;
                }
            }
        });

        while let Some(Ok(msg)) = stream.next().await {
            match msg {
                Message::Text(txt) => {
                    if let Ok(env) = serde_json::from_str::<TextEnvelope>(&txt) {
                        match env {
                            TextEnvelope::Control(c) => hooks.on_control(c),
                            TextEnvelope::Hid(h) => hooks.on_hid(h),
                            TextEnvelope::PtyCtrl(p) => hooks.on_pty_ctrl(p),
                            TextEnvelope::Auth(_) => {}
                        }
                    }
                }
                Message::Binary(bin) if bin.len() > 5 && bin[0] == BIN_TAG_PTY => {
                    let sid = u32::from_be_bytes([bin[1], bin[2], bin[3], bin[4]]);
                    hooks.on_pty_input(sid, bin[5..].to_vec());
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        write_task.abort();
        hooks.on_session_disconnected(session_id);
    });

    Ok(handle)
}
