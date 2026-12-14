use crate::auth::{b64url_encode, WebAuthStore};
use crate::protocol::{
    encode_pty_packet, AuthMessage, DropOldestVideoSlot, TextEnvelope, BIN_TAG_PTY,
};
use futures_util::{SinkExt, StreamExt};
use luciola_remote_proto::{ControlMessage, HidEvent, PtyMessage};
use rand::RngCore;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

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
}

/// Outbound channels for pushing host control, PTY output, and video frames to a browser session.
pub struct WebSessionChannels {
    /// P0 highest-priority control channel.
    pub p0_control_tx: mpsc::Sender<ControlMessage>,
    /// P1 interactive PTY stdout channel (`(session_id, bytes)`).
    pub p1_pty_tx: mpsc::Sender<(u32, Vec<u8>)>,
    /// P2 Drop-Oldest video slot.
    pub p2_video_slot: DropOldestVideoSlot,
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
    let authed = match first_msg {
        Ok(Some(Ok(Message::Text(txt)))) => match serde_json::from_str::<TextEnvelope>(&txt) {
            Ok(TextEnvelope::Auth(AuthMessage::PairRequest {
                token,
                browser_key_id,
                browser_pub_jwk,
                user_agent_label,
            })) if auth.consume_pair_token(&token)
                && hooks.approve_pairing(&user_agent_label, &remote_addr) =>
            {
                auth.trust_browser_jwk(browser_key_id, &browser_pub_jwk, user_agent_label)
                    .is_ok()
            }
            _ => false,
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

            match tokio::time::timeout(Duration::from_secs(10), stream.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => match serde_json::from_str::<TextEnvelope>(&txt)
                {
                    Ok(TextEnvelope::Auth(AuthMessage::AuthResponse {
                        browser_key_id,
                        signature,
                    })) => auth.verify_challenge(&browser_key_id, &nonce, &signature),
                    _ => false,
                },
                _ => false,
            }
        }
    };

    if !authed {
        let denied = serde_json::to_string(&TextEnvelope::Auth(AuthMessage::AuthDenied {
            reason: "authentication failed or rejected by host".into(),
        }))
        .unwrap_or_default();
        let _ = sink.send(Message::Text(denied.into())).await;
        let _ = sink.close().await;
        return Err("browser authentication failed".into());
    }

    let (p0_tx, mut p0_rx) = mpsc::channel::<ControlMessage>(128);
    let (p1_tx, mut p1_rx) = mpsc::channel::<(u32, Vec<u8>)>(256);
    let video_slot = DropOldestVideoSlot::new();
    let video_slot_writer = video_slot.clone();

    // Register host channels BEFORE sending AuthOk so fast clients (e.g. bookmark reconnect)
    // can never send Hello before active_p0 is wired to this session.
    on_ready(WebSessionChannels {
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
    });

    Ok(handle)
}
