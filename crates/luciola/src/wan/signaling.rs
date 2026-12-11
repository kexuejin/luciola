//! Encrypted rendezvous signalling over WSS.
//!
//! The Worker is a **blind forwarder**: it validates the room shape and the
//! Ed25519 handshake signature, then relays opaque frames between at most two
//! peers. Candidate and relay payloads are sealed *before* they leave the
//! device with AES-256-GCM under a key derived from the pairing PSK, so the
//! signalling service never sees endpoint addresses, file names or any
//! transfer data — only the room id, the public keys and online times it needs
//! for routing.
//!
//! Frame envelopes (both opaque to the Worker):
//! - v1 JSON+hex: `{"v":1,"t":"candidate|route|relay","s":<seq>,"ct":"<hex ciphertext>"}`
//! - v2 binary: `[0x02][kind_code: 1B][seq: 8B BE][raw ciphertext]` (negotiated
//!   via `RouteDecision::bin_v2` or progressive `cap_v2`, halving wire overhead).
//!
//! `candidate` carries endpoint addresses, `route` carries the agreed data
//! plane, and `relay` carries the fallback byte stream. All kinds are sealed
//! with the same key, so the Worker sees none of their contents.
//!
//! AAD binds room, epoch, sequence and frame kind; the sequence is strictly
//! increasing per direction, which gives replay protection for free. An empty
//! `relay` payload is the ordered EOF marker, not an empty data frame.

use super::bridge::{bridge_pair, BridgeEnds, StreamBridge};
use super::proxy;
use super::WanError;
use crate::relay_crypto::{aead_open_raw, aead_seal_raw, frame_nonce, hkdf_sha256, AEAD_KEY_LEN};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_tls_with_config, MaybeTlsStream, WebSocketStream};
use zeroize::Zeroizing;

/// Domain-separation context for the signalling traffic key.
const SIGNAL_INFO: &[u8] = b"LUCIOLA_WAN_SIGNAL_V1";
/// Prefix of the string the Worker verifies with our Ed25519 identity key.
pub(crate) const AUTH_PREFIX: &str = "LUCIOLA_WAN_AUTH";
/// Largest encrypted plaintext accepted in a v1 JSON+hex signalling frame.
pub(crate) const MAX_SIGNAL_FRAME: usize = 16 * 1024;
/// Relay writes in v1 JSON+hex mode are chunked so that hex-encoded ciphertext
/// plus the JSON envelope stays under the 32 KiB receive cap.
pub(crate) const RELAY_CHUNK: usize = MAX_SIGNAL_FRAME - 512;
/// Wire version byte for compact binary v2 frames (never collides with JSON `{` = 0x7b).
pub(crate) const BINARY_FRAME_VERSION: u8 = 0x02;
/// Fixed header size of a v2 binary frame: `[version: 1B][kind: 1B][seq: 8B BE]`.
pub(crate) const BINARY_HEADER_LEN: usize = 10;
/// Maximum wire size of a single signalling/relay frame (matches Worker `MAX_MESSAGE_BYTES`).
pub(crate) const MAX_WIRE_FRAME: usize = 32 * 1024;
/// Relay chunk size in v2 binary mode: ~2× v1 because raw ciphertext replaces hex+JSON.
pub(crate) const BINARY_RELAY_CHUNK: usize = MAX_WIRE_FRAME - BINARY_HEADER_LEN - 64;
/// AES-256-GCM authentication tag size in bytes.
const AEAD_TAG_LEN: usize = 16;

fn encode_binary_kind(kind: &str) -> Option<u8> {
    match kind {
        "candidate" => Some(0x01),
        "route" => Some(0x02),
        "relay" => Some(0x03),
        "migrate_propose" => Some(0x04),
        "migrate_ack" => Some(0x05),
        "migrate_reject" => Some(0x06),
        _ => None,
    }
}

fn decode_binary_kind(code: u8) -> Option<&'static str> {
    match code {
        0x01 => Some("candidate"),
        0x02 => Some("route"),
        0x03 => Some("relay"),
        0x04 => Some("migrate_propose"),
        0x05 => Some("migrate_ack"),
        0x06 => Some("migrate_reject"),
        _ => None,
    }
}

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Serialize, Deserialize)]
struct WireFrame {
    v: u8,
    t: String,
    s: u64,
    ct: String,
}

/// Lowercase hex, no allocation per byte.
///
/// This sits on the relay data path: a 16 KiB frame is 32 thousand bytes, and
/// `format!` per byte meant 32 thousand allocations per frame.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

/// Derive the 32-byte signalling traffic key from the pairing PSK.
///
/// Both peers compute the same key: public keys are sorted before being mixed
/// into HKDF `info`, so the derivation is commutative.
pub(crate) fn signaling_key(
    psk: &[u8],
    room: &str,
    my_pk: &[u8],
    peer_pk: &[u8],
) -> [u8; AEAD_KEY_LEN] {
    let (first, second) = if my_pk <= peer_pk {
        (my_pk, peer_pk)
    } else {
        (peer_pk, my_pk)
    };
    let mut info = SIGNAL_INFO.to_vec();
    info.extend_from_slice(first);
    info.extend_from_slice(second);
    let okm = Zeroizing::new(hkdf_sha256(psk, room.as_bytes(), &info, AEAD_KEY_LEN));
    let mut key = [0u8; AEAD_KEY_LEN];
    key.copy_from_slice(&okm);
    key
}

fn aad(room: &str, epoch: u64, seq: u64, kind: &str) -> Vec<u8> {
    format!("{room}:{epoch}:{seq}:{kind}").into_bytes()
}

/// The exact string the Worker verifies with our Ed25519 key. Keep this in
/// sync with `deploy/cloudflare-signaling/src/auth.js::authPayload`; a test
/// below pins the format so the two sides cannot drift silently.
fn auth_payload(room: &str, epoch: u64, nonce_hex: &str, peer_hex: &str) -> String {
    format!("{AUTH_PREFIX}:{room}:{epoch}:{nonce_hex}:{peer_hex}")
}

/// Build the authenticated WebSocket URL.
///
/// The request target must be origin-form (`GET /ws?room=...`). An endpoint
/// without a path (`ws://host:8787`) would otherwise produce `GET ?room=...`,
/// which is not a valid request target: real servers reject it before any
/// Worker code runs, as an opaque 400/500 with nothing in the server log.
fn auth_url(
    endpoint: &str,
    room: &str,
    peer_hex: &str,
    nonce_hex: &str,
    epoch: u64,
    sig_hex: &str,
) -> String {
    let base = match endpoint.find("://") {
        Some(scheme) if !endpoint[scheme + 3..].contains('/') => format!("{endpoint}/"),
        None if !endpoint.contains('/') => format!("{endpoint}/"),
        _ => endpoint.to_string(),
    };
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}room={room}&peer={peer_hex}&nonce={nonce_hex}&epoch={epoch}&sig={sig_hex}")
}

pub(crate) fn seal(
    key: &[u8; AEAD_KEY_LEN],
    room: &str,
    epoch: u64,
    seq: u64,
    kind: &str,
    plaintext: &[u8],
) -> Result<String, WanError> {
    if plaintext.len() > MAX_SIGNAL_FRAME {
        return Err(WanError::Signaling("candidate frame too large".into()));
    }
    let ct = aead_seal_raw(
        key,
        &frame_nonce(seq),
        &aad(room, epoch, seq, kind),
        plaintext,
    );
    serde_json::to_string(&WireFrame {
        v: 1,
        t: kind.to_string(),
        s: seq,
        ct: to_hex(&ct),
    })
    .map_err(|e| WanError::Signaling(format!("frame encode: {e}")))
}

/// Seal a frame into the compact v2 binary envelope:
/// `[0x02][kind_code: u8][seq: u64 BE][aead_ciphertext]`.
///
/// Uses the exact same AES-256-GCM key, counter nonce, and AAD binding as v1
/// (`{room}:{epoch}:{seq}:{kind}`), eliminating the 2× hex+JSON inflation.
pub(crate) fn seal_binary(
    key: &[u8; AEAD_KEY_LEN],
    room: &str,
    epoch: u64,
    seq: u64,
    kind: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, WanError> {
    let kind_code = encode_binary_kind(kind)
        .ok_or_else(|| WanError::Signaling(format!("unsupported binary frame kind: {kind}")))?;
    if BINARY_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN > MAX_WIRE_FRAME {
        return Err(WanError::Signaling("binary frame too large".into()));
    }
    let ct = aead_seal_raw(
        key,
        &frame_nonce(seq),
        &aad(room, epoch, seq, kind),
        plaintext,
    );
    let mut out = Vec::with_capacity(BINARY_HEADER_LEN + ct.len());
    out.push(BINARY_FRAME_VERSION);
    out.push(kind_code);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn open(
    key: &[u8; AEAD_KEY_LEN],
    room: &str,
    epoch: u64,
    last_seq: &mut u64,
    wire: &[u8],
) -> Result<Option<(String, Vec<u8>)>, WanError> {
    if wire.len() > MAX_WIRE_FRAME {
        return Err(WanError::Signaling("signalling frame too large".into()));
    }
    // Compact binary v2 frame: first byte 0x02 never collides with JSON `{` (0x7b).
    if wire.first() == Some(&BINARY_FRAME_VERSION) {
        if wire.len() < BINARY_HEADER_LEN + AEAD_TAG_LEN {
            return Err(WanError::Signaling(
                "truncated binary signalling frame".into(),
            ));
        }
        let kind = decode_binary_kind(wire[1])
            .ok_or_else(|| WanError::Signaling("unsupported binary frame kind".into()))?;
        let seq = u64::from_be_bytes(wire[2..10].try_into().expect("8-byte seq slice"));
        if seq <= *last_seq {
            return Err(WanError::Signaling("replayed signalling frame".into()));
        }
        let plaintext = aead_open_raw(
            key,
            &frame_nonce(seq),
            &aad(room, epoch, seq, kind),
            &wire[BINARY_HEADER_LEN..],
        )
        .map_err(|_| WanError::Signaling("candidate frame failed authentication".into()))?;
        *last_seq = seq;
        return Ok(Some((kind.to_string(), plaintext)));
    }
    let frame: WireFrame = match serde_json::from_slice(wire) {
        Ok(f) => f,
        // The Durable Object sends unencrypted control notices; they carry no
        // secret and are not part of the encrypted sequence space.
        Err(_) => return Ok(None),
    };
    if frame.v != 1 {
        return Err(WanError::Signaling("unsupported frame version".into()));
    }
    // Strictly increasing per direction = replay rejection.
    if frame.s <= *last_seq {
        return Err(WanError::Signaling("replayed signalling frame".into()));
    }
    let ct =
        from_hex(&frame.ct).ok_or_else(|| WanError::Signaling("bad ciphertext encoding".into()))?;
    let plaintext = aead_open_raw(
        key,
        &frame_nonce(frame.s),
        &aad(room, epoch, frame.s, &frame.t),
        &ct,
    )
    .map_err(|_| WanError::Signaling("candidate frame failed authentication".into()))?;
    *last_seq = frame.s;
    Ok(Some((frame.t, plaintext)))
}

/// Authenticated, encrypted rendezvous connection.
pub(crate) struct SignalingClient {
    pub(crate) sink: SplitSink<WsStream, Message>,
    pub(crate) stream: SplitStream<WsStream>,
    pub(crate) key: Zeroizing<[u8; AEAD_KEY_LEN]>,
    pub(crate) room: String,
    pub(crate) epoch: u64,
    pub(crate) send_seq: u64,
    pub(crate) recv_seq: u64,
    /// Epoch reported by the Worker in the WebSocket handshake response.
    ///
    /// Room ids are derived from the epoch, so a peer whose local clock sits on
    /// the other side of a boundary would otherwise wait in a different room
    /// forever. `connect_wan` realigns to this value when the caller did not
    /// pin an epoch. `None` for an older Worker that does not send the header.
    pub(crate) server_epoch: Option<u64>,
}

/// Parameters for opening a rendezvous connection.
pub(crate) struct SignalParams<'a> {
    /// `wss://` endpoint (plain `ws://` is allowed for loopback tests only).
    pub(crate) endpoint: &'a str,
    /// 32-character hex room id derived from the pairing PSK.
    pub(crate) room: &'a str,
    /// 10-minute epoch window shared with the Worker's replay window.
    pub(crate) epoch: u64,
    /// 32-byte local Ed25519 identity seed.
    pub(crate) identity_seed: &'a [u8; 32],
    /// Our 32-byte Ed25519 public key.
    pub(crate) my_pk: &'a [u8],
    /// The pinned peer's 32-byte Ed25519 public key.
    pub(crate) peer_pk: &'a [u8],
    /// Pairing PSK (never sent to the Worker).
    pub(crate) psk: &'a [u8],
    /// Connection timeout.
    pub(crate) timeout: Duration,
    /// Explicit proxy override (`None` = resolve from the environment).
    pub(crate) proxy: Option<&'a str>,
}

/// Install the rustls crypto provider needed by `wss://`.
///
/// `tokio-tungstenite` pulls in rustls with `default-features = false` and no
/// provider feature, so its default `ClientConfig::builder()` panics on the
/// first TLS handshake. Every earlier WAN test used plain `ws://` loopback (or
/// terminated TLS in the Python bridge), so this only showed up once the
/// client itself could reach a deployed `wss://` Worker. If the embedding
/// application already installed a provider, we keep theirs.
pub(crate) fn ensure_tls_provider() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

impl SignalingClient {
    /// Connect to the rendezvous Worker and authenticate with Ed25519.
    pub(crate) async fn connect(p: SignalParams<'_>) -> Result<Self, WanError> {
        // The Worker accepts canonical lowercase hex only; reject anything
        // else here so a caller never gets a confusing 400 from the edge.
        let canonical_room = p.room.len() == 32
            && p.room
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !canonical_room {
            return Err(WanError::InvalidConfig(
                "room must be 32 lowercase hex characters".into(),
            ));
        }
        if p.psk.is_empty() {
            return Err(WanError::InvalidConfig("pairing PSK is required".into()));
        }
        if p.my_pk.len() != 32 || p.peer_pk.len() != 32 {
            return Err(WanError::InvalidConfig(
                "public keys must be 32 bytes".into(),
            ));
        }
        // Validate scheme and exact host (not a string prefix, which could be
        // bypassed by `ws://localhost.attacker.com/ws` or `ws://localhost@evil`).
        let endpoint_uri: tokio_tungstenite::tungstenite::http::Uri = p
            .endpoint
            .parse()
            .map_err(|e| WanError::InvalidConfig(format!("invalid signalling endpoint: {e}")))?;
        let scheme = endpoint_uri.scheme_str().unwrap_or("");
        let (endpoint_host, _) = proxy::uri_authority(&endpoint_uri)
            .map_err(|e| WanError::InvalidConfig(e.to_string()))?;
        let has_userinfo = endpoint_uri
            .authority()
            .is_some_and(|a| a.as_str().contains('@'));
        let is_loopback_host = endpoint_host.eq_ignore_ascii_case("localhost")
            || endpoint_host == "127.0.0.1"
            || endpoint_host == "::1";
        let endpoint_allowed =
            !has_userinfo && (scheme == "wss" || (scheme == "ws" && is_loopback_host));
        if !endpoint_allowed {
            return Err(WanError::InvalidConfig(
                "signalling endpoint must use wss:// (plain ws is loopback-only)".into(),
            ));
        }

        let signing = SigningKey::from_bytes(p.identity_seed);
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let my_hex = to_hex(p.my_pk);
        // The signature is bound to the same public key we present in `peer`,
        // so a captured signature cannot be replayed under a different key.
        let nonce_hex = to_hex(&nonce);
        let payload = auth_payload(p.room, p.epoch, &nonce_hex, &my_hex);
        let signature = signing.sign(payload.as_bytes());
        let url = auth_url(
            p.endpoint,
            p.room,
            &my_hex,
            &nonce_hex,
            p.epoch,
            &to_hex(&signature.to_bytes()),
        );

        // `connect_async()` opens its own TcpStream with
        // `TcpStream::connect("{host}:{port}")`, leaving nowhere to insert a
        // CONNECT tunnel. Build the request once, derive the target authority
        // from that same request, and pass a caller-created stream to the
        // lower-level handshake helper. TLS, SNI, the origin-form request
        // target and the Host header are byte-for-byte what connect_async()
        // would have produced.
        let initial_request: Request = url
            .as_str()
            .into_client_request()
            .map_err(|e| WanError::Signaling(format!("signalling url: {e}")))?;
        let (host, port) = proxy::uri_authority(initial_request.uri())?;
        let plan = proxy::resolve_runtime_proxy_plan(initial_request.uri(), p.proxy)?;
        // Must happen before the TLS handshake starts, not when the endpoint
        // is validated: a plain ws:// loopback connection never needs it.
        if initial_request.uri().scheme_str() == Some("wss") {
            ensure_tls_provider();
        }
        drop(initial_request);
        // One deadline covers TCP connect, CONNECT, TLS and the upgrade; when
        // a proxy was auto-detected from env/macOS settings, direct is tried
        // first and falls back to the proxy on DNS/TCP/TLS/upgrade failure.
        let (ws, response) = proxy::connect_with_plan(
            &plan,
            &host,
            port,
            p.timeout,
            "rendezvous connect timed out",
            |socket| {
                let url = url.clone();
                async move {
                    let request: Request = url
                        .into_client_request()
                        .map_err(|e| WanError::Signaling(format!("signalling url: {e}")))?;
                    client_async_tls_with_config(request, socket, None, None)
                        .await
                        .map_err(|e| WanError::Signaling(format!("websocket handshake: {e}")))
                }
            },
        )
        .await?;
        // The Worker reports the epoch it is actually serving. The header is
        // advisory: an older Worker omits it and the caller keeps the local
        // epoch, which is the pre-alignment behaviour.
        let server_epoch = response
            .headers()
            .get("x-luciola-epoch")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        let (sink, stream) = ws.split();
        Ok(Self {
            sink,
            stream,
            key: Zeroizing::new(signaling_key(p.psk, p.room, p.my_pk, p.peer_pk)),
            room: p.room.to_string(),
            epoch: p.epoch,
            send_seq: 0,
            recv_seq: 0,
            server_epoch,
        })
    }

    /// Send one encrypted application frame.
    pub(crate) async fn send(&mut self, kind: &str, plaintext: &[u8]) -> Result<(), WanError> {
        self.send_seq += 1;
        let wire = seal(
            &self.key,
            &self.room,
            self.epoch,
            self.send_seq,
            kind,
            plaintext,
        )?;
        self.sink
            .send(Message::Binary(wire.into_bytes().into()))
            .await
            .map_err(|e| WanError::Signaling(format!("websocket send: {e}")))
    }

    /// Receive the next encrypted frame. Plaintext control notices from the
    /// Durable Object are consumed internally.
    pub(crate) async fn recv(&mut self) -> Result<Option<(String, Vec<u8>)>, WanError> {
        loop {
            match self.stream.next().await {
                None => return Ok(None),
                Some(Err(e)) => {
                    return Err(WanError::Signaling(format!("websocket receive: {e}")));
                }
                Some(Ok(Message::Binary(bytes))) => {
                    if let Some(frame) = open(
                        &self.key,
                        &self.room,
                        self.epoch,
                        &mut self.recv_seq,
                        &bytes,
                    )? {
                        return Ok(Some(frame));
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    if let Some(frame) = open(
                        &self.key,
                        &self.room,
                        self.epoch,
                        &mut self.recv_seq,
                        text.as_bytes(),
                    )? {
                        return Ok(Some(frame));
                    }
                }
                Some(Ok(_)) => {} // ping/pong/close handled by tungstenite
            }
        }
    }

    /// Turn the WSS connection into an ordered byte stream for relay fallback
    /// using the legacy v1 JSON+hex framing.
    #[cfg(test)]
    pub(crate) fn into_relay(self) -> StreamBridge {
        self.into_relay_with_binary(false)
    }

    /// Turn the WSS connection into an ordered byte stream for relay fallback.
    ///
    /// When `use_binary_v2` is `true`, outbound relay frames use the compact
    /// v2 binary envelope (`BINARY_RELAY_CHUNK`, ~2× throughput under the same
    /// message rate cap). Inbound always accepts both v1 JSON+hex and v2 binary.
    pub(crate) fn into_relay_with_binary(self, use_binary_v2: bool) -> StreamBridge {
        let (bridge, ends) = bridge_pair();
        let Self {
            mut sink,
            mut stream,
            key,
            room,
            epoch,
            mut send_seq,
            mut recv_seq,
            server_epoch: _,
        } = self;
        let chunk_size = if use_binary_v2 {
            BINARY_RELAY_CHUNK
        } else {
            RELAY_CHUNK
        };
        // Pulled apart so the inbound sender can be dropped on its own: that
        // drop *is* the EOF the reader sees, and it must not take the write
        // half with it.
        let BridgeEnds {
            mut outbound_rx,
            inbound_tx,
            flow,
        } = ends;
        tokio::spawn(async move {
            let seal_relay = |seq: u64, payload: &[u8]| -> Result<Vec<u8>, WanError> {
                if use_binary_v2 {
                    seal_binary(&key, &room, epoch, seq, "relay", payload)
                } else {
                    seal(&key, &room, epoch, seq, "relay", payload).map(String::into_bytes)
                }
            };
            let mut inbound = Some(inbound_tx);
            let mut outbound_done = false;
            let mut read_done = false;
            let mut wake_detector = super::wake::SleepWakeDetector::new();
            let mut wake_tick = tokio::time::interval(super::wake::WAKE_CHECK_INTERVAL);
            wake_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            wake_tick.tick().await; // consume immediate first tick
            let mut last_ping_at = std::time::Instant::now();
            let mut wake_probe_deadline: Option<tokio::time::Instant> = None;

            loop {
                if outbound_done && read_done {
                    break;
                }
                tokio::select! {
                    // A dropped or shut-down writer must not spin on `None`,
                    // and must not kill the read half before the peer's EOF.
                    outbound = outbound_rx.recv(), if !outbound_done => {
                        match outbound {
                            None => {
                                outbound_done = true;
                                send_seq += 1;
                                let wire = match seal_relay(send_seq, &[]) {
                                    Ok(w) => w,
                                    Err(_) => break,
                                };
                                if sink.send(Message::Binary(wire.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(bytes) if bytes.is_empty() => {
                                outbound_done = true;
                                send_seq += 1;
                                let wire = match seal_relay(send_seq, &[]) {
                                    Ok(w) => w,
                                    Err(_) => break,
                                };
                                if sink.send(Message::Binary(wire.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(bytes) => {
                                let mut sent_all = true;
                                for chunk in bytes.chunks(chunk_size) {
                                    send_seq += 1;
                                    let wire = match seal_relay(send_seq, chunk) {
                                        Ok(w) => w,
                                        Err(_) => { sent_all = false; break; }
                                    };
                                    if sink.send(Message::Binary(wire.into())).await.is_err() {
                                        sent_all = false;
                                        break;
                                    }
                                }
                                if !sent_all {
                                    break;
                                }
                                flow.release(bytes.len());
                            }
                        }
                    }
                    incoming = stream.next(), if !read_done => {
                        wake_probe_deadline = None;
                        let (kind, pt) = match incoming {
                            Some(Ok(Message::Binary(bytes))) => {
                                match open(&key, &room, epoch, &mut recv_seq, &bytes) {
                                    Ok(Some(frame)) => frame,
                                    Ok(None) => continue,
                                    Err(_) => {
                                        read_done = true;
                                        inbound = None;
                                        continue;
                                    }
                                }
                            }
                            Some(Ok(Message::Text(text))) => {
                                match open(&key, &room, epoch, &mut recv_seq, text.as_bytes()) {
                                    Ok(Some(frame)) => frame,
                                    Ok(None) => continue,
                                    Err(_) => {
                                        read_done = true;
                                        inbound = None;
                                        continue;
                                    }
                                }
                            }
                            Some(Ok(_)) => continue,
                            Some(Err(_)) | None => {
                                read_done = true;
                                inbound = None;
                                continue;
                            }
                        };
                        if kind != "relay" {
                            continue;
                        }
                        if pt.is_empty() {
                            // Ordered EOF marker: everything before it has
                            // already been pushed into the inbound channel.
                            // Dropping the sender surfaces EOF to the reader
                            // while the write half keeps working.
                            read_done = true;
                            inbound = None;
                            continue;
                        }
                        let Some(tx) = inbound.as_ref() else { continue };
                        if tx.send(pt).is_err() {
                            break;
                        }
                    }
                    _ = wake_tick.tick(), if !read_done => {
                        let now_wall = std::time::SystemTime::now();
                        let now_mono = std::time::Instant::now();
                        if let Some(gap) = wake_detector.check(now_wall, now_mono) {
                            tracing::info!(
                                sleep_gap_secs = gap.as_secs(),
                                "host sleep/wake detected on WAN relay; probing tunnel"
                            );
                            last_ping_at = now_mono;
                            match tokio::time::timeout(
                                super::wake::WAKE_PROBE_TIMEOUT,
                                sink.send(Message::Ping(Vec::new().into())),
                            )
                            .await
                            {
                                Ok(Ok(())) => {
                                    wake_probe_deadline = Some(
                                        tokio::time::Instant::now()
                                            + super::wake::WAKE_PROBE_TIMEOUT,
                                    );
                                }
                                _ => {
                                    tracing::warn!("WAN relay wake probe send failed; tearing down");
                                    break;
                                }
                            }
                        } else if now_mono.saturating_duration_since(last_ping_at)
                            >= super::wake::WS_PING_INTERVAL
                        {
                            last_ping_at = now_mono;
                            if !matches!(
                                tokio::time::timeout(
                                    super::wake::WAKE_PROBE_TIMEOUT,
                                    sink.send(Message::Ping(Vec::new().into())),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                    }
                    _ = async {
                        if let Some(deadline) = wake_probe_deadline {
                            tokio::time::sleep_until(deadline).await;
                        }
                    }, if wake_probe_deadline.is_some() => {
                        tracing::warn!("WAN relay wake probe timed out; tearing down half-open socket");
                        break;
                    }
                }
            }
        });
        bridge
    }
}

#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;

    const ROOM: &str = "00112233445566778899aabbccddeeff";
    const EPOCH: u64 = 2_980_000;

    #[test]
    fn auth_payload_matches_the_worker_verifier() {
        assert_eq!(
            auth_payload(ROOM, EPOCH, "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "abab"),
            format!("LUCIOLA_WAN_AUTH:{ROOM}:{EPOCH}:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:abab")
        );
    }

    /// A pathless endpoint must still yield a valid origin-form request
    /// target; this is the `GET ?room=...` regression.
    #[test]
    fn auth_url_keeps_the_request_target_well_formed() {
        let u = auth_url("ws://127.0.0.1:8787", ROOM, "ab", "cd", 1, "ef");
        assert!(u.starts_with("ws://127.0.0.1:8787/?room="), "{u}");
        let u = auth_url("wss://hub.example/ws", ROOM, "ab", "cd", 1, "ef");
        assert!(u.starts_with("wss://hub.example/ws?room="), "{u}");
        // Endpoint already carrying a query string keeps its parameters.
        let u = auth_url("ws://127.0.0.1:8787/ws?legacy=1", ROOM, "ab", "cd", 1, "ef");
        assert!(u.contains("/ws?legacy=1&room="), "{u}");
        // Query params are appended in a fixed order with fixed names.
        let u = auth_url("ws://h/ws", ROOM, "ab", "cd", 7, "ef");
        assert_eq!(
            u,
            format!("ws://h/ws?room={ROOM}&peer=ab&nonce=cd&epoch=7&sig=ef")
        );
    }

    #[test]
    fn hex_roundtrip_and_validation() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(from_hex("00abff"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
    }

    #[test]
    fn signaling_key_is_commutative_and_psk_bound() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(
            signaling_key(b"psk", ROOM, &a, &b),
            signaling_key(b"psk", ROOM, &b, &a)
        );
        assert_ne!(
            signaling_key(b"psk", ROOM, &a, &b),
            signaling_key(b"other-psk", ROOM, &a, &b)
        );
    }

    #[test]
    fn frames_are_authenticated_replay_resistant_and_aad_bound() {
        let key = signaling_key(b"psk", ROOM, &[1u8; 32], &[2u8; 32]);
        let wire = seal(
            &key,
            ROOM,
            EPOCH,
            1,
            "candidate",
            b"{\"srflx\":\"1.2.3.4:5\"}",
        )
        .unwrap();
        let mut last = 0;
        let (kind, pt) = open(&key, ROOM, EPOCH, &mut last, wire.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(kind, "candidate");
        assert_eq!(pt, b"{\"srflx\":\"1.2.3.4:5\"}");
        assert_eq!(last, 1);

        // Replay of the same frame is rejected.
        assert!(open(&key, ROOM, EPOCH, &mut last, wire.as_bytes()).is_err());
        // Wrong epoch (AAD) is rejected even with a fresh sequence.
        let wire2 = seal(&key, ROOM, EPOCH, 2, "candidate", b"x").unwrap();
        let mut last2 = 0;
        assert!(open(&key, ROOM, EPOCH + 1, &mut last2, wire2.as_bytes()).is_err());
        // Frame kind is bound by the AAD.
        let wire3 = seal(&key, ROOM, EPOCH, 2, "relay", b"x").unwrap();
        let forged: WireFrame = serde_json::from_str(&wire3).unwrap();
        let mut tampered = forged;
        tampered.t = "candidate".into();
        let mut last3 = 0;
        assert!(open(
            &key,
            ROOM,
            EPOCH,
            &mut last3,
            serde_json::to_string(&tampered).unwrap().as_bytes()
        )
        .is_err());
    }

    #[test]
    fn control_notices_are_not_treated_as_encrypted_frames() {
        let key = signaling_key(b"psk", ROOM, &[1u8; 32], &[2u8; 32]);
        let mut last = 0;
        assert_eq!(
            open(
                &key,
                ROOM,
                EPOCH,
                &mut last,
                br#"{"type":"peer_online","peer":"ab"}"#
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn oversized_plaintext_is_refused() {
        let key = signaling_key(b"psk", ROOM, &[1u8; 32], &[2u8; 32]);
        let big = vec![0u8; MAX_SIGNAL_FRAME + 1];
        assert!(seal(&key, ROOM, EPOCH, 1, "candidate", &big).is_err());
    }

    #[test]
    fn relay_chunk_fits_the_receive_cap_and_roundtrips() {
        let key = signaling_key(b"psk", ROOM, &[1u8; 32], &[2u8; 32]);
        let chunk = vec![7u8; RELAY_CHUNK];
        let wire = seal(&key, ROOM, EPOCH, 1, "relay", &chunk).unwrap();
        assert!(
            wire.len() <= MAX_SIGNAL_FRAME * 2,
            "hex-encoded wire frame must fit the receive cap: {}",
            wire.len()
        );
        let mut last = 0;
        let (kind, plaintext) = open(&key, ROOM, EPOCH, &mut last, wire.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(kind, "relay");
        assert_eq!(plaintext, chunk);
    }

    /// Peer EOF must not take the write half with it.
    #[tokio::test(flavor = "multi_thread")]
    async fn relay_half_close_keeps_the_write_side_usable() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::{accept_async, connect_async};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let forwarder = tokio::spawn(async move {
            let (s1, _) = listener.accept().await.unwrap();
            let ws1 = accept_async(s1).await.unwrap();
            let (s2, _) = listener.accept().await.unwrap();
            let ws2 = accept_async(s2).await.unwrap();
            let (mut w1, mut r1) = ws1.split();
            let (mut w2, mut r2) = ws2.split();
            loop {
                tokio::select! {
                    m = r1.next() => match m {
                        Some(Ok(m)) => { if w2.send(m).await.is_err() { break } }
                        _ => break,
                    },
                    m = r2.next() => match m {
                        Some(Ok(m)) => { if w1.send(m).await.is_err() { break } }
                        _ => break,
                    },
                }
            }
        });

        let connect = |port: u16| async move {
            let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}/ws"))
                .await
                .unwrap();
            let (sink, stream) = ws.split();
            SignalingClient {
                sink,
                stream,
                key: Zeroizing::new([3u8; AEAD_KEY_LEN]),
                room: ROOM.to_string(),
                epoch: EPOCH,
                send_seq: 0,
                recv_seq: 0,
                server_epoch: None,
            }
        };
        let mut a = connect(port).await.into_relay();
        let mut b = connect(port).await.into_relay();

        a.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // A closes only its write direction.
        a.shutdown().await.unwrap();
        let mut probe = [0u8; 1];
        assert_eq!(b.read(&mut probe).await.unwrap(), 0, "B must see EOF");

        // B's write half must still work after the peer's EOF.
        b.write_all(b"pong").await.unwrap();
        let mut back = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), a.read_exact(&mut back))
            .await
            .expect("response must survive the peer's half close")
            .unwrap();
        assert_eq!(&back, b"pong");

        forwarder.abort();
    }

    /// The Worker reports its epoch in the handshake response so a client on
    /// the other side of a 10-minute boundary can realign its room.
    #[tokio::test]
    async fn connect_reads_the_worker_epoch_header() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_hdr_async;
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ws = accept_hdr_async(stream, |_req: &Request, mut resp: Response| {
                resp.headers_mut()
                    .append("x-luciola-epoch", "424242".parse().unwrap());
                Ok(resp)
            })
            .await
            .unwrap();
            // Keep the socket open until the client has read the response.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let seed = [1u8; 32];
        let my_pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let endpoint = format!("ws://127.0.0.1:{port}/ws");
        let client = SignalingClient::connect(SignalParams {
            endpoint: &endpoint,
            room: "00112233445566778899aabbccddeeff",
            epoch: 7,
            identity_seed: &seed,
            my_pk: &my_pk,
            peer_pk: &[2u8; 32],
            psk: b"psk",
            timeout: Duration::from_secs(2),
            // A loopback endpoint must bypass any proxy in the environment;
            // this would fail against a machine-wide HTTPS_PROXY otherwise.
            proxy: None,
        })
        .await
        .unwrap();
        assert_eq!(client.server_epoch, Some(424_242));
        server.abort();
    }

    /// The first real `wss://` connect panicked because tokio-tungstenite
    /// enables rustls without a crypto provider. Pin that fix at the unit
    /// layer: the deployed-Worker test is skipped by default, so without this
    /// the local gate would not catch a regression.
    #[test]
    fn tls_provider_is_installed_before_the_first_wss_handshake() {
        ensure_tls_provider();
        let _ = rustls::ClientConfig::builder();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    #[test]
    fn empty_relay_frame_is_a_valid_eof_marker() {
        let key = signaling_key(b"psk", ROOM, &[1u8; 32], &[2u8; 32]);
        let wire = seal(&key, ROOM, EPOCH, 9, "relay", &[]).unwrap();
        let mut last = 0;
        let (kind, plaintext) = open(&key, ROOM, EPOCH, &mut last, wire.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(kind, "relay");
        assert!(plaintext.is_empty());
    }

    /// Read an HTTP header block one byte at a time, so no bytes belonging to
    /// the tunnelled WebSocket handshake are consumed.
    async fn read_http_head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        use tokio::io::AsyncReadExt;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut byte).await.unwrap();
            assert_eq!(read, 1, "peer closed before the header terminator");
            head.push(byte[0]);
            assert!(head.len() < 4096, "unterminated HTTP header block");
        }
        String::from_utf8(head).unwrap()
    }

    /// A real in-process CONNECT proxy proves the native path: valid CONNECT
    /// request target, Basic credentials, no bytes swallowed past the header
    /// terminator, and the Worker's epoch header still arrives over the tunnel.
    /// Entirely local — no external network and no process-wide env mutation.
    #[tokio::test]
    async fn connect_tunnels_through_an_http_connect_proxy() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_hdr_async;
        use tokio_tungstenite::tungstenite::handshake::server::{
            Request as SrvRequest, Response as SrvResponse,
        };

        let worker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let worker_port = worker.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = worker.accept().await.unwrap();
            let _ws = accept_hdr_async(stream, |_req: &SrvRequest, mut resp: SrvResponse| {
                resp.headers_mut()
                    .append("x-luciola-epoch", "424242".parse().unwrap());
                Ok(resp)
            })
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel::<String>();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let head = read_http_head(&mut client).await;
            let _ = observed_tx.send(head.clone());
            let expected = format!("CONNECT 127.0.0.1:{worker_port} HTTP/1.1\r\n");
            let ok = head.starts_with(&expected)
                && head.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n");
            if ok {
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let upstream = TcpStream::connect(("127.0.0.1", worker_port))
                    .await
                    .unwrap();
                let (mut cr, mut cw) = tokio::io::split(client);
                let (mut ur, mut uw) = tokio::io::split(upstream);
                tokio::select! {
                    _ = tokio::io::copy(&mut cr, &mut uw) => {},
                    _ = tokio::io::copy(&mut ur, &mut cw) => {},
                }
            } else {
                client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    .await
                    .unwrap();
            }
        });

        let seed = [1u8; 32];
        let my_pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let proxy_url = format!("http://user:pass@127.0.0.1:{proxy_port}");
        let endpoint = format!("ws://127.0.0.1:{worker_port}/ws");
        let client = SignalingClient::connect(SignalParams {
            endpoint: &endpoint,
            room: ROOM,
            epoch: 7,
            identity_seed: &seed,
            my_pk: &my_pk,
            peer_pk: &[2u8; 32],
            psk: b"psk",
            timeout: Duration::from_secs(3),
            proxy: Some(&proxy_url),
        })
        .await
        .unwrap();
        assert_eq!(client.server_epoch, Some(424_242));

        let observed = observed_rx.await.unwrap();
        assert!(
            observed.starts_with(&format!("CONNECT 127.0.0.1:{worker_port} HTTP/1.1\r\n")),
            "unexpected CONNECT request: {observed:?}"
        );
        assert!(
            observed.contains(&format!("Host: 127.0.0.1:{worker_port}\r\n")),
            "unexpected CONNECT request: {observed:?}"
        );
        drop(client);
        server.abort();
        proxy_task.abort();
    }

    /// A non-200 CONNECT response must surface as a signalling error naming the
    /// status, not as a generic timeout.
    #[tokio::test]
    async fn connect_reports_a_rejected_connect_tunnel() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let _ = read_http_head(&mut client).await;
            client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        });

        let seed = [1u8; 32];
        let my_pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let err = SignalingClient::connect(SignalParams {
            // Non-loopback wss:// keeps this fully offline: the target host is
            // only ever written into the CONNECT request line.
            endpoint: "wss://hub.example/ws",
            room: ROOM,
            epoch: 7,
            identity_seed: &seed,
            my_pk: &my_pk,
            peer_pk: &[2u8; 32],
            psk: b"psk",
            timeout: Duration::from_secs(3),
            proxy: Some(&proxy_url),
        })
        .await
        .err()
        .expect("a rejected CONNECT tunnel must fail the handshake");
        assert!(err.to_string().contains("407"), "{err}");
        proxy_task.abort();
    }

    /// Regression for audit question #4: even though `derive_rendezvous_room_id_flexible`
    /// hashes non-32-byte PSKs with SHA-256 for room derivation, `signaling_key`
    /// feeds the raw PSK bytes directly into HKDF, so a raw passphrase and its
    /// 32-byte SHA-256 digest never produce the same AEAD traffic key.
    #[test]
    fn signaling_key_separates_raw_psk_from_its_sha256_digest() {
        use sha2::{Digest, Sha256};

        let raw_psk = b"short-passphrase";
        let digest_psk: [u8; 32] = Sha256::digest(raw_psk).into();
        let k1 = signaling_key(raw_psk, ROOM, &[1u8; 32], &[2u8; 32]);
        let k2 = signaling_key(&digest_psk, ROOM, &[1u8; 32], &[2u8; 32]);
        assert_ne!(k1, k2);
    }

    #[tokio::test]
    async fn plain_ws_rejects_loopback_prefix_spoofing() {
        let seed = [1u8; 32];
        let my_pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        for bad in [
            "ws://localhost.attacker.com/ws",
            "ws://127.0.0.1.nip.io/ws",
            "ws://localhost@attacker.com/ws",
            "http://127.0.0.1:8787/ws",
        ] {
            let err = SignalingClient::connect(SignalParams {
                endpoint: bad,
                room: ROOM,
                epoch: 7,
                identity_seed: &seed,
                my_pk: &my_pk,
                peer_pk: &[2u8; 32],
                psk: b"psk",
                timeout: Duration::from_secs(1),
                proxy: None,
            })
            .await
            .err()
            .unwrap_or_else(|| panic!("must reject spoofed ws endpoint: {bad}"));
            assert!(
                matches!(err, WanError::InvalidConfig(_)),
                "expected InvalidConfig for {bad}, got {err:?}"
            );
        }
    }

    #[test]
    fn binary_v2_frames_roundtrip_and_halve_wire_overhead() {
        let key = signaling_key(b"psk", ROOM, &[1u8; 32], &[2u8; 32]);
        let payload = vec![0x5au8; BINARY_RELAY_CHUNK];
        let wire = seal_binary(&key, ROOM, EPOCH, 1, "relay", &payload).unwrap();
        assert_eq!(wire[0], BINARY_FRAME_VERSION);
        assert!(
            wire.len() <= MAX_WIRE_FRAME,
            "v2 chunk must fit under 32 KiB worker cap: {}",
            wire.len()
        );
        // Same plaintext size compared to v1 JSON+hex overhead (15 KiB fits both).
        let sample = vec![0x33u8; RELAY_CHUNK];
        let v1_len = seal(&key, ROOM, EPOCH, 1, "relay", &sample).unwrap().len();
        let v2_len = seal_binary(&key, ROOM, EPOCH, 1, "relay", &sample)
            .unwrap()
            .len();
        assert!(
            v2_len * 2 <= v1_len + 128,
            "v2 ({v2_len}B) should be ~half of v1 ({v1_len}B)"
        );

        let mut last = 0;
        let (kind, opened) = open(&key, ROOM, EPOCH, &mut last, &wire).unwrap().unwrap();
        assert_eq!(kind, "relay");
        assert_eq!(opened, payload);
        assert_eq!(last, 1);

        // Replay must be rejected.
        assert!(open(&key, ROOM, EPOCH, &mut last, &wire).is_err());

        // Tampering with kind, seq, or ciphertext breaks AAD / tag verification.
        let mut bad_kind = seal_binary(&key, ROOM, EPOCH, 2, "relay", b"hello").unwrap();
        bad_kind[1] = 0x01; // swap relay -> candidate
        assert!(open(&key, ROOM, EPOCH, &mut last, &bad_kind).is_err());

        let mut bad_ct = seal_binary(&key, ROOM, EPOCH, 2, "relay", b"hello").unwrap();
        let tail = bad_ct.len() - 1;
        bad_ct[tail] ^= 0x01;
        assert!(open(&key, ROOM, EPOCH, &mut last, &bad_ct).is_err());
    }

    #[test]
    fn mixed_v1_and_v2_frames_share_monotonic_sequence_space() {
        let key = signaling_key(b"psk", ROOM, &[1u8; 32], &[2u8; 32]);
        let mut last = 0;
        // Frame 1: v1 JSON+hex
        let f1 = seal(&key, ROOM, EPOCH, 1, "route", b"{\"direct\":false}").unwrap();
        let (k1, p1) = open(&key, ROOM, EPOCH, &mut last, f1.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(k1, "route");
        assert_eq!(p1, b"{\"direct\":false}");
        // Plaintext DO notice in between is ignored without touching last_seq.
        assert!(
            open(&key, ROOM, EPOCH, &mut last, br#"{"type":"peer_online"}"#)
                .unwrap()
                .is_none()
        );
        // Frame 2: v2 binary
        let f2 = seal_binary(&key, ROOM, EPOCH, 2, "relay", b"chunk").unwrap();
        let (k2, p2) = open(&key, ROOM, EPOCH, &mut last, &f2).unwrap().unwrap();
        assert_eq!(k2, "relay");
        assert_eq!(p2, b"chunk");
        // Oversized binary payload is rejected.
        let oversized = vec![0u8; MAX_WIRE_FRAME];
        assert!(seal_binary(&key, ROOM, EPOCH, 3, "relay", &oversized).is_err());
    }
}
