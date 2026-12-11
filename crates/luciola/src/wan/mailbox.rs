//! Standby wakeup mailbox (`GET /mailbox`) and blind knock (`POST /knock`).
//!
//! Solves the asymmetric WAN reachability problem: an always-on host (such as a
//! home desktop) maintains **one** lightweight hibernatable WebSocket to
//! `/mailbox` regardless of how many peers it is paired with. When a roaming
//! peer leaves the LAN, it posts an Ed25519-signed, AEAD-sealed knock to
//! `/knock` carrying `{room, epoch}`. The signaling service remains a blind
//! forwarder — it verifies the sender's Ed25519 signature at the edge to prevent
//! spam, but never sees the room id or any plaintext. The receiving host checks
//! its local `TrustStore` (Full trust, R8) before decrypting and joining the
//! rendezvous room.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::client_async_tls_with_config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use super::link::derive_wan_link_psk;
use super::proxy;
use super::signaling::{ensure_tls_provider, to_hex};
use super::wake::{SleepWakeDetector, WAKE_CHECK_INTERVAL, WAKE_PROBE_TIMEOUT, WS_PING_INTERVAL};
use super::{current_epoch, WanError};
use crate::relay_crypto::{aead_open_raw, aead_seal_raw, hkdf_sha256, AEAD_KEY_LEN};
use crate::trust::fingerprint as trust_fingerprint;

const MAILBOX_AUTH_PREFIX: &str = "LUCIOLA_WAN_MAILBOX";
const KNOCK_AUTH_PREFIX: &str = "LUCIOLA_WAN_KNOCK";
const KNOCK_AEAD_INFO: &[u8] = b"LUCIOLA_WAN_KNOCK_V1";
const KNOCK_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024;

/// Decrypted rendezvous coordinates inside a wakeup knock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnockPayload {
    /// 32-char lowercase hex rendezvous room id.
    pub room: String,
    /// Rendezvous 10-minute epoch window to join.
    pub epoch: u64,
}

/// Verified and decrypted incoming wakeup knock from a trusted peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingKnock {
    /// Authenticated 32-byte Ed25519 public key of the knocking peer.
    pub from_public_key: [u8; 32],
    /// Canonical `sha256:<hex>` fingerprint of `from_public_key`.
    pub from_fingerprint: String,
    /// 32-char lowercase hex rendezvous room id to join immediately.
    pub room: String,
    /// Rendezvous epoch window requested by the caller.
    pub epoch: u64,
}

/// Result of posting one wakeup knock to `POST /knock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnockOutcome {
    /// `true` when the target host had a live standby mailbox and received the
    /// knock immediately.
    pub delivered: bool,
    /// `true` when the target host was temporarily offline and the knock was
    /// queued (60s TTL) for immediate delivery upon reconnect.
    pub queued: bool,
    /// Server's current 10-minute rendezvous epoch if reported.
    pub server_epoch: Option<u64>,
}

/// Derive the `/mailbox` WebSocket base URL from a signaling `/ws` endpoint.
pub fn mailbox_ws_url(signaling_endpoint: &str) -> String {
    rewrite_endpoint_path(signaling_endpoint.trim(), "/mailbox", false)
}

/// Derive the `/knock` HTTP(S) base URL from a signaling `/ws` endpoint.
pub fn knock_http_url(signaling_endpoint: &str) -> String {
    rewrite_endpoint_path(signaling_endpoint.trim(), "/knock", true)
}

fn rewrite_endpoint_path(endpoint: &str, new_path: &str, to_http: bool) -> String {
    let base = if to_http {
        if let Some(rest) = endpoint.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = endpoint.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            endpoint.to_string()
        }
    } else {
        endpoint.to_string()
    };

    let without_query = base.split('?').next().unwrap_or(&base);
    let trimmed = without_query.trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/ws") {
        format!("{prefix}{new_path}")
    } else if let Some(prefix) = trimmed.strip_suffix("/mailbox") {
        format!("{prefix}{new_path}")
    } else if let Some(prefix) = trimmed.strip_suffix("/knock") {
        format!("{prefix}{new_path}")
    } else {
        format!("{trimmed}{new_path}")
    }
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn knock_aead_key(
    identity_seed: &[u8; 32],
    my_pk: &[u8; 32],
    peer_pk: &[u8; 32],
) -> Result<[u8; AEAD_KEY_LEN], WanError> {
    let psk = Zeroizing::new(
        derive_wan_link_psk(identity_seed, peer_pk)
            .map_err(|e| WanError::InvalidConfig(e.to_string()))?,
    );
    let (first, second) = if my_pk <= peer_pk {
        (my_pk.as_slice(), peer_pk.as_slice())
    } else {
        (peer_pk.as_slice(), my_pk.as_slice())
    };
    let mut info = KNOCK_AEAD_INFO.to_vec();
    info.extend_from_slice(first);
    info.extend_from_slice(second);
    let okm = Zeroizing::new(hkdf_sha256(
        psk.as_slice(),
        KNOCK_AEAD_INFO,
        &info,
        AEAD_KEY_LEN,
    ));
    let mut key = [0u8; AEAD_KEY_LEN];
    key.copy_from_slice(&okm);
    Ok(key)
}

fn knock_aad(to_hex: &str, from_hex: &str, epoch: u64, nonce_hex: &str) -> Vec<u8> {
    format!("LUCIOLA_WAN_KNOCK_V1:{to_hex}:{from_hex}:{epoch}:{nonce_hex}").into_bytes()
}

/// Seal a [`KnockPayload`] into lowercase hex ciphertext using the pair's
/// identity-derived PSK.
pub fn seal_knock_payload(
    identity_seed: &[u8; 32],
    my_pk: &[u8; 32],
    peer_pk: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 16],
    payload: &KnockPayload,
) -> Result<String, WanError> {
    let key = knock_aead_key(identity_seed, my_pk, peer_pk)?;
    let to_hex_str = to_hex(peer_pk);
    let from_hex_str = to_hex(my_pk);
    let nonce_hex = to_hex(nonce);
    let mut aead_nonce = [0u8; 12];
    aead_nonce.copy_from_slice(&nonce[..12]);
    let plaintext = serde_json::to_vec(payload)
        .map_err(|e| WanError::Signaling(format!("knock encode: {e}")))?;
    let ct = aead_seal_raw(
        &key,
        &aead_nonce,
        &knock_aad(&to_hex_str, &from_hex_str, epoch, &nonce_hex),
        &plaintext,
    );
    Ok(to_hex(&ct))
}

/// Decrypt and authenticate a knock ciphertext received over `/mailbox`.
pub fn open_knock_payload(
    identity_seed: &[u8; 32],
    my_pk: &[u8; 32],
    peer_pk: &[u8; 32],
    epoch: u64,
    nonce_hex: &str,
    ciphertext_hex: &str,
) -> Result<KnockPayload, WanError> {
    let nonce_bytes = from_hex(nonce_hex)
        .filter(|b| b.len() == 16)
        .ok_or_else(|| WanError::Signaling("invalid knock nonce".into()))?;
    let ct = from_hex(ciphertext_hex)
        .ok_or_else(|| WanError::Signaling("invalid knock ciphertext hex".into()))?;
    let key = knock_aead_key(identity_seed, my_pk, peer_pk)?;
    let to_hex_str = to_hex(my_pk);
    let from_hex_str = to_hex(peer_pk);
    let mut aead_nonce = [0u8; 12];
    aead_nonce.copy_from_slice(&nonce_bytes[..12]);
    let plaintext = aead_open_raw(
        &key,
        &aead_nonce,
        &knock_aad(&to_hex_str, &from_hex_str, epoch, nonce_hex),
        &ct,
    )
    .map_err(|_| WanError::Signaling("knock AEAD authentication failed".into()))?;
    let parsed: KnockPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| WanError::Signaling(format!("knock decode: {e}")))?;
    let valid_room = parsed.room.len() == 32
        && parsed
            .room
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid_room {
        return Err(WanError::Signaling("knock contains invalid room id".into()));
    }
    Ok(parsed)
}

fn validate_endpoint_security(
    endpoint: &str,
) -> Result<tokio_tungstenite::tungstenite::http::Uri, WanError> {
    let uri: tokio_tungstenite::tungstenite::http::Uri = endpoint
        .parse()
        .map_err(|e| WanError::InvalidConfig(format!("invalid signalling endpoint: {e}")))?;
    let scheme = uri.scheme_str().unwrap_or("");
    let (host, _) =
        proxy::uri_authority(&uri).map_err(|e| WanError::InvalidConfig(e.to_string()))?;
    let has_userinfo = uri.authority().is_some_and(|a| a.as_str().contains('@'));
    let is_loopback =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    let allowed = !has_userinfo
        && (matches!(scheme, "wss" | "https") || (matches!(scheme, "ws" | "http") && is_loopback));
    if !allowed {
        return Err(WanError::InvalidConfig(
            "signalling endpoint must use wss:// (plain ws/http is loopback-only)".into(),
        ));
    }
    Ok(uri)
}

fn build_tls_connector() -> Result<TlsConnector, WanError> {
    ensure_tls_provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

struct KnockHttpRequest<'a> {
    knock_base: &'a str,
    to_hex_str: &'a str,
    from_hex_str: &'a str,
    epoch: u64,
    nonce_hex: &'a str,
    sig_hex: &'a str,
    body: &'a str,
    timeout: Duration,
    proxy_override: Option<&'a str>,
}

async fn post_knock_once(
    req: &KnockHttpRequest<'_>,
) -> Result<(u16, Option<u64>, String), WanError> {
    let url = format!(
        "{}?to={}&from={}&nonce={}&epoch={}&sig={}",
        req.knock_base, req.to_hex_str, req.from_hex_str, req.nonce_hex, req.epoch, req.sig_hex
    );
    let uri = validate_endpoint_security(&url)?;
    let (host, port) = proxy::uri_authority(&uri)?;
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/knock");
    let use_tls = uri.scheme_str() == Some("https");
    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        host.clone()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let req_bytes = format!(
        "POST {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        req.body.len(),
        req.body
    );
    let plan = proxy::resolve_runtime_proxy_plan(&uri, req.proxy_override)?;

    let raw_resp = proxy::connect_with_plan(
        &plan,
        &host,
        port,
        req.timeout,
        "knock request timed out",
        |tcp| {
            let host = host.clone();
            let req_bytes = req_bytes.clone();
            async move {
                let mut resp = Vec::with_capacity(1024);
                if use_tls {
                    let connector = build_tls_connector()?;
                    let server_name = ServerName::try_from(host.clone()).map_err(|_| {
                        WanError::InvalidConfig(format!("invalid TLS host: {host}"))
                    })?;
                    let mut tls = connector.connect(server_name, tcp).await.map_err(|e| {
                        WanError::Signaling(format!("knock TLS handshake failed: {e}"))
                    })?;
                    tls.write_all(req_bytes.as_bytes()).await?;
                    tls.flush().await?;
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = tls.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        resp.extend_from_slice(&buf[..n]);
                        if resp.len() > MAX_HTTP_RESPONSE_BYTES {
                            break;
                        }
                    }
                } else {
                    let mut tcp = tcp;
                    tcp.write_all(req_bytes.as_bytes()).await?;
                    tcp.flush().await?;
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = tcp.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        resp.extend_from_slice(&buf[..n]);
                        if resp.len() > MAX_HTTP_RESPONSE_BYTES {
                            break;
                        }
                    }
                }
                Ok::<Vec<u8>, WanError>(resp)
            }
        },
    )
    .await?;

    let text = String::from_utf8_lossy(&raw_resp);
    let (headers_part, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = headers_part
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| WanError::Signaling("malformed HTTP response from /knock".into()))?;
    let server_epoch = headers_part.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("x-luciola-epoch") {
            v.trim().parse::<u64>().ok()
        } else {
            None
        }
    });
    Ok((status, server_epoch, body_part.trim().to_string()))
}

/// Post an authenticated, end-to-end encrypted wakeup knock to `peer_pk`'s
/// standby mailbox.
///
/// If the server rejects due to clock drift and includes `x-luciola-epoch`, this
/// re-signs once with the server epoch and re-derives the knock payload cleanly.
#[allow(clippy::too_many_arguments)]
pub async fn send_knock(
    signaling_endpoint: &str,
    identity_seed: &[u8; 32],
    my_pk: &[u8; 32],
    peer_pk: &[u8; 32],
    room: &str,
    epoch: u64,
    timeout: Duration,
    proxy_override: Option<&str>,
) -> Result<KnockOutcome, WanError> {
    let knock_base = knock_http_url(signaling_endpoint);
    let to_hex_str = to_hex(peer_pk);
    let from_hex_str = to_hex(my_pk);
    let signing = SigningKey::from_bytes(identity_seed);

    let mut attempt_epoch = if epoch == 0 { current_epoch() } else { epoch };
    for attempt in 0..2 {
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let nonce_hex = to_hex(&nonce);
        let auth =
            format!("{KNOCK_AUTH_PREFIX}:{to_hex_str}:{from_hex_str}:{attempt_epoch}:{nonce_hex}");
        let sig_hex = to_hex(&signing.sign(auth.as_bytes()).to_bytes());
        let body = seal_knock_payload(
            identity_seed,
            my_pk,
            peer_pk,
            attempt_epoch,
            &nonce,
            &KnockPayload {
                room: room.to_string(),
                epoch: attempt_epoch,
            },
        )?;

        let (status, server_epoch, resp_body) = post_knock_once(&KnockHttpRequest {
            knock_base: &knock_base,
            to_hex_str: &to_hex_str,
            from_hex_str: &from_hex_str,
            epoch: attempt_epoch,
            nonce_hex: &nonce_hex,
            sig_hex: &sig_hex,
            body: &body,
            timeout,
            proxy_override,
        })
        .await?;

        if status == 200 || status == 202 {
            let parsed: serde_json::Value = serde_json::from_str(&resp_body).unwrap_or_default();
            let delivered = parsed
                .get("delivered")
                .and_then(|v| v.as_bool())
                .unwrap_or(status == 200);
            let queued = parsed
                .get("queued")
                .and_then(|v| v.as_bool())
                .unwrap_or(status == 202);
            let body_epoch = parsed.get("epoch").and_then(|v| v.as_u64());
            return Ok(KnockOutcome {
                delivered,
                queued,
                server_epoch: server_epoch.or(body_epoch),
            });
        }

        if attempt == 0 && status == 400 {
            if let Some(se) = server_epoch {
                if se != attempt_epoch {
                    attempt_epoch = se;
                    continue;
                }
            }
        }
        return Err(WanError::Signaling(format!(
            "knock rejected with HTTP {status}: {resp_body}"
        )));
    }

    Err(WanError::Signaling(
        "knock failed after epoch realignment".into(),
    ))
}

/// Configuration for [`MailboxHandle::spawn`].
#[derive(Clone)]
pub struct MailboxConfig {
    /// Signaling endpoint (`wss://.../ws` or loopback `ws://.../ws`).
    pub signaling_endpoint: String,
    /// Local 32-byte Ed25519 identity seed.
    pub identity_seed: Zeroizing<[u8; 32]>,
    /// Local 32-byte Ed25519 public key.
    pub my_public_key: [u8; 32],
    /// Optional HTTP `CONNECT` proxy override (`None` honours env vars).
    pub proxy: Option<String>,
}

/// Background standby subscriber holding **one** WebSocket on `/mailbox` and
/// emitting verified, decrypted [`IncomingKnock`]s for locally Full-trusted peers.
pub struct MailboxHandle {
    wake_notify: Arc<Notify>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl MailboxHandle {
    /// Start the standby mailbox background loop.
    ///
    /// `is_trusted_peer` is evaluated **before** any X25519/AEAD decryption so
    /// untrusted senders are rejected immediately (R8 local trust authority).
    pub fn spawn<F>(
        config: MailboxConfig,
        is_trusted_peer: F,
    ) -> (Self, mpsc::Receiver<IncomingKnock>)
    where
        F: Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
    {
        let (knock_tx, knock_rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let wake_notify = Arc::new(Notify::new());
        let wake_clone = Arc::clone(&wake_notify);
        let trust_fn = Arc::new(is_trusted_peer);

        let join = tokio::spawn(async move {
            run_mailbox_loop(config, trust_fn, knock_tx, wake_clone, shutdown_rx).await;
        });

        (
            Self {
                wake_notify,
                shutdown_tx: Some(shutdown_tx),
                join: Some(join),
            },
            knock_rx,
        )
    }

    /// Wake the subscriber immediately after a network transition or OS resume.
    pub fn notify_network_changed(&self) {
        self.wake_notify.notify_one();
    }

    /// Stop the standby mailbox subscriber cleanly.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.wake_notify.notify_one();
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
    }
}

impl Drop for MailboxHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.wake_notify.notify_one();
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

#[derive(Deserialize)]
struct RawKnockEnvelope {
    #[serde(rename = "type")]
    kind: String,
    from: String,
    epoch: u64,
    nonce: String,
    payload: String,
}

type TrustChecker = Arc<dyn Fn(&[u8; 32]) -> bool + Send + Sync>;

async fn run_mailbox_loop(
    config: MailboxConfig,
    is_trusted_peer: TrustChecker,
    knock_tx: mpsc::Sender<IncomingKnock>,
    wake_notify: Arc<Notify>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let base_url = mailbox_ws_url(&config.signaling_endpoint);
    let owner_hex = to_hex(&config.my_public_key);
    let mut backoff = Duration::from_secs(2);
    let mut server_epoch_hint: Option<u64> = None;

    while !*shutdown_rx.borrow() {
        let epoch = server_epoch_hint.take().unwrap_or_else(current_epoch);
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let nonce_hex = to_hex(&nonce);
        let signing = SigningKey::from_bytes(&config.identity_seed);
        let auth = format!("{MAILBOX_AUTH_PREFIX}:{owner_hex}:{epoch}:{nonce_hex}");
        let sig_hex = to_hex(&signing.sign(auth.as_bytes()).to_bytes());
        let url =
            format!("{base_url}?owner={owner_hex}&nonce={nonce_hex}&epoch={epoch}&sig={sig_hex}");

        let connected = connect_mailbox_ws(&url, config.proxy.as_deref()).await;
        match connected {
            Ok((ws, reported_epoch)) => {
                backoff = Duration::from_secs(2);
                if let Some(se) = reported_epoch {
                    server_epoch_hint = Some(se);
                }
                tracing::info!(owner = %owner_hex, "standby WAN mailbox connected");

                let (mut sink, mut stream) = ws.split();
                let mut wake_det = SleepWakeDetector::new();
                let mut wake_tick = tokio::time::interval(WAKE_CHECK_INTERVAL);
                wake_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut ping_tick = tokio::time::interval(WS_PING_INTERVAL);
                ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                wake_tick.tick().await;
                ping_tick.tick().await;
                let mut wake_probe_deadline: Option<tokio::time::Instant> = None;

                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            let _ = sink.close().await;
                            return;
                        }
                        _ = wake_notify.notified() => {
                            // Network changed: reconnect immediately on the fresh route.
                            let _ = sink.close().await;
                            break;
                        }
                        _ = wake_tick.tick() => {
                            if let Some(gap) = wake_det.check(SystemTime::now(), Instant::now()) {
                                tracing::info!(
                                    sleep_gap_secs = gap.as_secs(),
                                    "OS sleep/wake detected on standby mailbox; probing"
                                );
                                match tokio::time::timeout(
                                    WAKE_PROBE_TIMEOUT,
                                    sink.send(Message::Ping(Vec::new().into())),
                                )
                                .await
                                {
                                    Ok(Ok(())) => {
                                        wake_probe_deadline =
                                            Some(tokio::time::Instant::now() + WAKE_PROBE_TIMEOUT);
                                    }
                                    _ => {
                                        tracing::warn!("standby mailbox wake probe send failed; reconnecting");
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
                            tracing::warn!("standby mailbox wake probe timed out; reconnecting");
                            break;
                        }
                        _ = ping_tick.tick() => {
                            match tokio::time::timeout(
                                WAKE_PROBE_TIMEOUT,
                                sink.send(Message::Ping(Vec::new().into())),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                _ => break,
                            }
                        }
                        incoming = stream.next() => {
                            match incoming {
                                Some(Ok(Message::Text(text))) => {
                                    wake_probe_deadline = None;
                                    if let Ok(env) = serde_json::from_str::<RawKnockEnvelope>(&text) {
                                        if env.kind != "knock" {
                                            continue;
                                        }
                                        let Some(pk_vec) = from_hex(&env.from) else {
                                            continue;
                                        };
                                        let Ok(peer_pk): Result<[u8; 32], _> = pk_vec.try_into() else {
                                            continue;
                                        };
                                        // R8 gate: untrusted senders are dropped BEFORE decryption.
                                        if !is_trusted_peer(&peer_pk) {
                                            tracing::debug!(from = %env.from, "dropping knock from untrusted peer");
                                            continue;
                                        }
                                        match open_knock_payload(
                                            &config.identity_seed,
                                            &config.my_public_key,
                                            &peer_pk,
                                            env.epoch,
                                            &env.nonce,
                                            &env.payload,
                                        ) {
                                            Ok(decoded) => {
                                                let knock = IncomingKnock {
                                                    from_public_key: peer_pk,
                                                    from_fingerprint: trust_fingerprint(&peer_pk),
                                                    room: decoded.room,
                                                    epoch: decoded.epoch,
                                                };
                                                if knock_tx.send(knock).await.is_err() {
                                                    return;
                                                }
                                            }
                                            Err(e) => {
                                                tracing::warn!(from = %env.from, error = %e, "ignoring unauthenticated knock");
                                            }
                                        }
                                    }
                                }
                                Some(Ok(Message::Pong(_))) => {
                                    wake_probe_deadline = None;
                                }
                                Some(Ok(Message::Ping(p))) => {
                                    wake_probe_deadline = None;
                                    let _ = sink.send(Message::Pong(p)).await;
                                }
                                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, backoff_secs = backoff.as_secs(), "standby mailbox connect failed");
            }
        }

        tokio::select! {
            _ = shutdown_rx.changed() => return,
            _ = wake_notify.notified() => {
                backoff = Duration::from_secs(2);
            }
            _ = tokio::time::sleep(backoff) => {
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

type MailboxWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_mailbox_ws(
    url: &str,
    proxy_override: Option<&str>,
) -> Result<(MailboxWs, Option<u64>), WanError> {
    let uri = validate_endpoint_security(url)?;
    let _ = url
        .into_client_request()
        .map_err(|e| WanError::Signaling(format!("mailbox url: {e}")))?;
    let (host, port) = proxy::uri_authority(&uri)?;
    let plan = proxy::resolve_runtime_proxy_plan(&uri, proxy_override)?;
    if uri.scheme_str() == Some("wss") {
        ensure_tls_provider();
    }
    let (ws, response) = proxy::connect_with_plan(
        &plan,
        &host,
        port,
        KNOCK_CONNECT_TIMEOUT,
        "mailbox connect timed out",
        |socket| {
            let url = url.to_string();
            async move {
                let request = url
                    .into_client_request()
                    .map_err(|e| WanError::Signaling(format!("mailbox url: {e}")))?;
                client_async_tls_with_config(request, socket, None, None)
                    .await
                    .map_err(|e| WanError::Signaling(format!("mailbox handshake: {e}")))
            }
        },
    )
    .await?;

    let server_epoch = response
        .headers()
        .get("x-luciola-epoch")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    Ok((ws, server_epoch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::generate_identity;

    #[test]
    fn derives_mailbox_and_knock_urls_from_signaling_endpoint() {
        assert_eq!(
            mailbox_ws_url("wss://luciola-signaling.kexuejin.workers.dev/ws"),
            "wss://luciola-signaling.kexuejin.workers.dev/mailbox"
        );
        assert_eq!(
            knock_http_url("wss://luciola-signaling.kexuejin.workers.dev/ws"),
            "https://luciola-signaling.kexuejin.workers.dev/knock"
        );
        assert_eq!(
            knock_http_url("ws://127.0.0.1:8787/ws"),
            "http://127.0.0.1:8787/knock"
        );
    }

    #[test]
    fn knock_payload_seals_and_opens_between_paired_identities_only() {
        let a = generate_identity();
        let b = generate_identity();
        let c = generate_identity();
        let seed_a: [u8; 32] = a.seed.try_into().unwrap();
        let pk_a: [u8; 32] = a.public_key.try_into().unwrap();
        let seed_b: [u8; 32] = b.seed.try_into().unwrap();
        let pk_b: [u8; 32] = b.public_key.try_into().unwrap();
        let seed_c: [u8; 32] = c.seed.try_into().unwrap();
        let pk_c: [u8; 32] = c.public_key.try_into().unwrap();

        let nonce = [0x42u8; 16];
        let payload = KnockPayload {
            room: "ab".repeat(16),
            epoch: 12345,
        };
        let ct = seal_knock_payload(&seed_a, &pk_a, &pk_b, 12345, &nonce, &payload).unwrap();
        let opened =
            open_knock_payload(&seed_b, &pk_b, &pk_a, 12345, &to_hex(&nonce), &ct).unwrap();
        assert_eq!(opened, payload);

        // Wrong receiver cannot decrypt.
        assert!(open_knock_payload(&seed_c, &pk_c, &pk_a, 12345, &to_hex(&nonce), &ct).is_err());
        // Tampered epoch fails AAD check.
        assert!(open_knock_payload(&seed_b, &pk_b, &pk_a, 12346, &to_hex(&nonce), &ct).is_err());
    }
}
