//! Blocking bounded duplex byte stream over an authenticated WAN session.
//!
//! This is the sink-down target for the two mobile shells: room derivation,
//! badge capture, the `set_keepalive(0,0)`-before-attach ordering, and the
//! bounded inbound ring all live here once, instead of being written twice in
//! Kotlin and Swift (where they had already drifted).
//!
//! The callback listener runs on the engine's dispatcher thread, so the ring
//! uses only `std::sync` primitives — a tokio waker here would starve the
//! runtime. `read`/`write` are deliberately blocking FFI calls: hosts already
//! drive their wire protocol on IO threads.

use crate::{
    connect_wan, require_key, wan_current_epoch, wan_derive_room_id, SecureSession,
    SecureSessionListener, WanChannelKind, WanConfig, WanFfiError,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// 256 KiB — the chunk size both shells had settled on independently.
pub(crate) const DEFAULT_CHUNK_BYTES: usize = 256 * 1024;
/// 8 MiB inbound high-water mark. A peer that exceeds this is disconnected,
/// never allowed to grow the ring without bound.
pub(crate) const DEFAULT_MAX_INBOUND_BYTES: usize = 8 * 1024 * 1024;
/// 30 s total write budget across all chunks of one `write` call.
pub(crate) const DEFAULT_SEND_DEADLINE_MS: u64 = 30_000;
/// Backoff when the engine's outbound queue is full.
const RETRY_BACKOFF_MS: u64 = 20;

/// Mutable ring state shared by the listener (producer) and `read` (consumer).
struct Ring {
    bytes: VecDeque<u8>,
    closed: bool,
    max_inbound: usize,
}

struct Shared {
    ring: Mutex<Ring>,
    wake: Condvar,
    /// The authenticated identity is kept separate from `state`: terminal
    /// transitions store their error detail in `state.1`, so reading the
    /// fingerprint from that slot would lose it the moment the link closes.
    peer_fingerprint: Mutex<String>,
    /// Number of `read` calls currently parked on `wake`. Lets the unit test
    /// prove a reader is genuinely blocked before `shutdown()`, instead of
    /// relying on a sleep (which could pass without ever exercising the wake).
    waiters: AtomicUsize,
}

/// A deadline that cannot overflow `Instant` on any platform. `u64::MAX`
/// milliseconds is far beyond what `Instant` can represent on some targets;
/// saturate to a century instead of panicking inside the FFI boundary.
fn deadline_after(ms: u64) -> Instant {
    Instant::now()
        .checked_add(Duration::from_millis(ms))
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(100 * 365 * 24 * 3600))
}

/// Terminal transition shared by the listener and the object's `close`/`Drop`.
/// `session` is optional only so the listener (which holds a `Weak`) can take
/// part without creating a strong reference cycle.
fn terminate(
    shared: &Arc<Shared>,
    session: Option<&Arc<SecureSession>>,
    state: &Mutex<(String, Option<String>)>,
    next: &str,
    detail: Option<String>,
) {
    {
        // Hold `ring` across the `closed` flip and `state` write (strict lock
        // order `ring -> state`) so neither a woken reader nor a late
        // `on_state("connected")` callback can observe an inconsistent state.
        let mut ring = shared.ring.lock().expect("wan ring poisoned");
        if ring.closed {
            return;
        }
        ring.closed = true;
        *state.lock().expect("wan state poisoned") = (next.to_string(), detail);
    }
    shared.wake.notify_all();
    if let Some(session) = session {
        // Use `disconnect()` rather than `closeCurrentChannel()` so
        // `outbound_tx` is cleared and `connected` is set to `false` BEFORE
        // `shutdown_tx` wakes `drain_outbound` — eliminating the TOCTOU window
        // where a concurrent `write()` could enqueue a frame after drain ends.
        session.disconnect();
    }
}

/// Internal listener: feeds messages into the ring and converts terminal
/// session states into a ring close that wakes blocked readers immediately.
/// The authenticated peer fingerprint arrives via `on_state("connected",
/// Some(fp))` — the same callback the existing WAN attach path already emits.
struct StreamListener {
    shared: Arc<Shared>,
    // Weak breaks the session -> listener -> session cycle; the attach pump
    // holds the only strong listener reference while the channel is alive.
    session: Weak<SecureSession>,
    state: Arc<Mutex<(String, Option<String>)>>,
}

impl StreamListener {
    fn terminate(&self, next: &str, detail: Option<String>) {
        let session = self.session.upgrade();
        terminate(&self.shared, session.as_ref(), &self.state, next, detail);
    }
}

impl SecureSessionListener for StreamListener {
    fn on_state(&self, state: String, detail: Option<String>) {
        if state == "closed" || state == "error" {
            self.terminate(&state, detail);
        } else {
            // Lock `ring` first (matching `terminate()`'s `ring -> state`
            // order): once `ring.closed` is true, a late async `"connected"`
            // callback must never clobber the terminal `"closed"`/`"error"`
            // state back to `"connected"`.
            let ring = self.shared.ring.lock().expect("wan ring poisoned");
            if ring.closed {
                return;
            }
            // The engine emits `("connected", Some(<sha256 fingerprint>))`.
            // Keep the identity in its own slot so terminal detail can never
            // overwrite it (the original bug: `peer_fingerprint()` returned
            // "inbound buffer limit exceeded" after an error).
            if state == "connected" {
                if let Some(fp) = detail.as_deref() {
                    *self
                        .shared
                        .peer_fingerprint
                        .lock()
                        .expect("wan state poisoned") = fp.to_string();
                }
            }
            *self.state.lock().expect("wan state poisoned") = (state, detail);
        }
    }

    fn on_message(&self, message: Vec<u8>, peer_fingerprint: String, _remote_addr: Option<String>) {
        // Belt-and-braces: `on_state("connected")` normally captures the
        // fingerprint first, but the per-message callback carries it too.
        // Never overwrite a fingerprint already recorded at connect time.
        {
            let mut stored = self
                .shared
                .peer_fingerprint
                .lock()
                .expect("wan state poisoned");
            if stored.is_empty() && peer_fingerprint.starts_with("sha256:") {
                *stored = peer_fingerprint;
            }
        }
        let overflow = {
            let mut ring = self.shared.ring.lock().expect("wan ring poisoned");
            if ring.closed {
                return;
            }
            if message.len() > ring.max_inbound.saturating_sub(ring.bytes.len()) {
                ring.bytes.clear();
                true
            } else {
                ring.bytes.extend(message);
                false
            }
        };
        if overflow {
            self.terminate("error", Some("inbound buffer limit exceeded".into()));
        } else {
            self.shared.wake.notify_all();
        }
    }
}

/// An authenticated WAN channel exposed as a bounded blocking byte stream.
#[derive(uniffi::Object)]
pub struct WanDataStream {
    session: Arc<SecureSession>,
    shared: Arc<Shared>,
    state: Arc<Mutex<(String, Option<String>)>>,
    /// Serializes multi-chunk `write()` calls so concurrent writers (e.g. a
    /// heartbeat thread and a payload transfer thread) cannot interleave
    /// chunks on the wire.
    write_lock: Mutex<()>,
    closed: AtomicBool,
    channel_type: WanChannelKind,
    remote_addr: Option<String>,
    is_initiator: bool,
    chunk_bytes: usize,
}

impl Drop for WanDataStream {
    fn drop(&mut self) {
        terminate(
            &self.shared,
            Some(&self.session),
            &self.state,
            "closed",
            Some("stream dropped".into()),
        );
    }
}

#[uniffi::export]
impl WanDataStream {
    /// Read up to `max_bytes` into a single buffer. Blocks until data arrives,
    /// the peer closes (returns an empty frame = EOF), or `timeout_ms` elapses
    /// (`timeout_ms = 0` waits forever). An empty return only means EOF.
    pub fn read(&self, max_bytes: u32, timeout_ms: u64) -> Result<Vec<u8>, WanFfiError> {
        if max_bytes == 0 {
            return Err(WanFfiError::InvalidConfig {
                detail: "max_bytes must be greater than zero".into(),
            });
        }
        let cap = max_bytes as usize;
        let deadline = (timeout_ms > 0).then(|| deadline_after(timeout_ms));
        let mut ring = self.shared.ring.lock().expect("wan ring poisoned");
        loop {
            if !ring.bytes.is_empty() {
                let n = cap.min(ring.bytes.len());
                return Ok(ring.bytes.drain(..n).collect());
            }
            if ring.closed {
                return Ok(Vec::new());
            }
            match deadline {
                None => {
                    // Increment while still holding the ring lock, immediately
                    // before `wait` atomically releases it: a terminator cannot
                    // set `closed` (and notify) between the check above and the
                    // park, so there is no lost-wake window.
                    self.shared.waiters.fetch_add(1, Ordering::SeqCst);
                    ring = self.shared.wake.wait(ring).expect("wan ring poisoned");
                    self.shared.waiters.fetch_sub(1, Ordering::SeqCst);
                }
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(WanFfiError::Timeout {
                            detail: "wan stream read deadline exceeded".into(),
                        });
                    }
                    self.shared.waiters.fetch_add(1, Ordering::SeqCst);
                    let (guard, _) = self
                        .shared
                        .wake
                        .wait_timeout(ring, deadline - now)
                        .expect("wan ring poisoned");
                    self.shared.waiters.fetch_sub(1, Ordering::SeqCst);
                    ring = guard;
                }
            }
        }
    }

    /// Write all bytes, split into `chunk_bytes` frames. Retries a full engine
    /// queue with a short backoff until one absolute deadline for the whole
    /// call. Any disconnect or deadline closes the stream and returns an
    /// error — a partially written frame is never reported as success.
    pub fn write(&self, data: Vec<u8>, deadline_ms: u64) -> Result<(), WanFfiError> {
        let _write_guard = self.write_lock.lock().expect("wan write lock poisoned");
        if self.closed.load(Ordering::SeqCst)
            || self.shared.ring.lock().expect("wan ring poisoned").closed
        {
            return Err(WanFfiError::Io {
                detail: "wan stream is closed".into(),
            });
        }
        let effective_ms = if deadline_ms == 0 {
            DEFAULT_SEND_DEADLINE_MS
        } else {
            deadline_ms
        };
        let deadline = deadline_after(effective_ms);
        for chunk in data.chunks(self.chunk_bytes) {
            loop {
                if self.closed.load(Ordering::SeqCst)
                    || self.shared.ring.lock().expect("wan ring poisoned").closed
                {
                    return Err(WanFfiError::Io {
                        detail: "wan stream is closed".into(),
                    });
                }
                // The deadline is an absolute budget for the WHOLE call, not
                // just for the retry branch. Check it before every send so a
                // queue that keeps accepting cannot push us past it silently.
                let now = Instant::now();
                if now >= deadline {
                    self.close_with("error", Some("wan send deadline exceeded".into()));
                    return Err(WanFfiError::Timeout {
                        detail: "wan send deadline exceeded".into(),
                    });
                }
                if self.session.send(chunk.to_vec()) {
                    break;
                }
                if !self.session.is_connected() {
                    self.close_with(
                        "error",
                        Some("wan channel disconnected during write".into()),
                    );
                    return Err(WanFfiError::Io {
                        detail: "wan channel disconnected during write".into(),
                    });
                }
                let backoff = Duration::from_millis(RETRY_BACKOFF_MS)
                    .min(deadline.saturating_duration_since(now));
                std::thread::sleep(backoff);
            }
        }
        Ok(())
    }

    /// Close the stream. Idempotent; wakes any blocked reader with EOF.
    /// Named `shutdown` rather than `close` to avoid colliding with uniffi's
    /// `Disposable.close()` in the generated Kotlin/Swift bindings.
    pub fn shutdown(&self) {
        self.close_with("closed", Some("local close".into()));
    }

    /// The data plane negotiated when this channel connected (snapshot at
    /// connect time; does not reflect later progressive relay-to-direct
    /// migration).
    pub fn channel_type(&self) -> WanChannelKind {
        self.channel_type
    }

    /// Whether this peer is the deterministic initiator (`my_pk <= peer_pk`).
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// Peer socket endpoint, when the transport exposes one.
    pub fn remote_addr(&self) -> Option<String> {
        self.remote_addr.clone()
    }

    /// Authenticated peer identity, captured from the engine's `connected`
    /// state callback. Empty until the channel is attached and connected.
    /// Kept in its own slot (not `state.1`) so a terminal transition's detail
    /// can never replace the identity we verified at connect time.
    pub fn peer_fingerprint(&self) -> String {
        self.shared
            .peer_fingerprint
            .lock()
            .expect("wan state poisoned")
            .clone()
    }

    /// Last session state reported by the engine.
    pub fn last_state(&self) -> String {
        self.state.lock().expect("wan state poisoned").0.clone()
    }
}

impl WanDataStream {
    fn close_with(&self, next: &str, detail: Option<String>) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        terminate(&self.shared, Some(&self.session), &self.state, next, detail);
    }

    pub(crate) fn from_channel(
        channel: Arc<crate::WanChannel>,
        identity_seed: Vec<u8>,
        my_public_key: [u8; 32],
        peer_public_key: [u8; 32],
        chunk_bytes: usize,
        max_inbound_bytes: usize,
    ) -> Result<Arc<Self>, WanFfiError> {
        // Capture route evidence and authenticated peer fingerprint before
        // attach consumes the channel's stream, so `peer_fingerprint()` and
        // `last_state()` are immediately valid upon return with no callback race.
        let channel_type = channel.channel_type();
        let remote_addr = channel.remote_addr();
        let peer_fp = channel.peer_fingerprint().unwrap_or_default();

        let session = Arc::new(SecureSession::new(identity_seed));
        // Upper-layer protocols own WAN liveness via their own PING/PONG.
        // The engine's default 15 s ping would go unanswered on a raw stream
        // peer and drop the link. Setting this BEFORE attach avoids the race.
        session.set_keepalive(0, 0);

        let shared = Arc::new(Shared {
            ring: Mutex::new(Ring {
                bytes: VecDeque::new(),
                closed: false,
                max_inbound: max_inbound_bytes.max(1),
            }),
            wake: Condvar::new(),
            peer_fingerprint: Mutex::new(peer_fp.clone()),
            waiters: AtomicUsize::new(0),
        });
        let initial_detail = (!peer_fp.is_empty()).then_some(peer_fp);
        let state = Arc::new(Mutex::new(("connected".to_string(), initial_detail)));
        let listener = StreamListener {
            shared: shared.clone(),
            session: Arc::downgrade(&session),
            state: state.clone(),
        };
        session
            .clone()
            .attach_wan_channel(channel, Box::new(listener))?;

        let is_initiator = my_public_key <= peer_public_key;
        let chunk_bytes = if chunk_bytes == 0 {
            DEFAULT_CHUNK_BYTES
        } else {
            chunk_bytes
        };
        Ok(Arc::new(Self {
            session,
            shared,
            state,
            write_lock: Mutex::new(()),
            closed: AtomicBool::new(false),
            channel_type,
            remote_addr,
            is_initiator,
            chunk_bytes,
        }))
    }
}

/// Validate keys and fill in the room/epoch exactly as `connect_wan_stream`
/// does. Kept separate so the epoch→room sink-down is testable without a live
/// signalling server (the network part is covered by `connect_wan`'s tests).
pub(crate) fn prepare_wan_config(
    mut config: WanConfig,
) -> Result<([u8; 32], [u8; 32], WanConfig), WanFfiError> {
    let my = require_key(&config.my_public_key, "my_public_key")?;
    let peer = require_key(&config.peer_public_key, "peer_public_key")?;
    if config.room.is_empty() {
        config.room = wan_derive_room_id(
            config.my_public_key.clone(),
            config.peer_public_key.clone(),
            config.psk.clone(),
            wan_current_epoch(),
        )?;
        config.epoch = 0;
    }
    Ok((my, peer, config))
}

/// Validate and normalize `chunk_bytes` against `SecureStream`'s
/// `MAX_FRAME_LEN` (8 MiB). Rejecting oversized values up front avoids
/// establishing a WAN session only to have the peer disconnect on the first
/// frame with `FrameTooLarge`.
pub(crate) fn resolve_chunk_bytes(chunk_bytes: u32) -> Result<usize, WanFfiError> {
    if chunk_bytes == 0 {
        Ok(DEFAULT_CHUNK_BYTES)
    } else if chunk_bytes > luciola::link::secure::MAX_FRAME_LEN {
        Err(WanFfiError::InvalidConfig {
            detail: format!(
                "chunk_bytes ({chunk_bytes}) exceeds MAX_FRAME_LEN ({})",
                luciola::link::secure::MAX_FRAME_LEN
            ),
        })
    } else {
        Ok(chunk_bytes as usize)
    }
}

/// Establish a WAN channel and expose it as a bounded duplex byte stream.
///
/// When `config.room` is empty the engine derives the room from the two pinned
/// public keys, the PSK and the current rendezvous epoch, and leaves
/// `config.epoch = 0` so the existing server-epoch realignment still applies.
/// This is the single place that replaces both shells' local room derivation.
/// `chunk_bytes = 0` and `max_inbound_bytes = 0` select the engine defaults
/// (256 KiB chunks, 8 MiB inbound ring).
#[uniffi::export]
pub fn connect_wan_stream(
    config: WanConfig,
    chunk_bytes: u32,
    max_inbound_bytes: u32,
) -> Result<Arc<WanDataStream>, WanFfiError> {
    let chunk_bytes = resolve_chunk_bytes(chunk_bytes)?;
    let (my, peer, config) = prepare_wan_config(config)?;
    let identity_seed = config.identity_seed.clone();
    let channel = connect_wan(config)?;
    let max_inbound_bytes = if max_inbound_bytes == 0 {
        DEFAULT_MAX_INBOUND_BYTES
    } else {
        max_inbound_bytes as usize
    };
    WanDataStream::from_channel(
        channel,
        identity_seed,
        my,
        peer,
        chunk_bytes,
        max_inbound_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WanChannel, WanChannelKind};
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    fn sample_config(room: &str) -> WanConfig {
        WanConfig {
            signaling_endpoint: "wss://invalid.example/ws".into(),
            room: room.into(),
            epoch: 123,
            psk: vec![0x5a; 32],
            identity_seed: vec![0x11; 32],
            my_public_key: vec![0x01; 32],
            peer_public_key: vec![0x02; 32],
            relay: crate::WanRelayConfig {
                allow_relay: false,
                allow_wan_signaling: true,
                relay_endpoints: Vec::new(),
                connection_timeout_ms: 1000,
            },
            stun_server: None,
            punch_timeout_ms: 1000,
            enable_hole_punching: true,
            tcp_port: 0,
            progressive: false,
            proxy: None,
        }
    }

    /// Build two authenticated SecureStreams over a real loopback TCP socket
    /// and wrap them as WanChannels (same shape `connect_wan` produces).
    fn channel_pair() -> (Arc<WanChannel>, Arc<WanChannel>, Vec<u8>, Vec<u8>) {
        let a = luciola::trust::generate_identity();
        let b = luciola::trust::generate_identity();
        let (client, server) = crate::wan_runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let seed_b = b.seed.clone();
            let key_a = a.public_key.clone();
            let srv = tokio::spawn(async move {
                luciola::link::secure::accept_secure(&listener, &seed_b, Some(&key_a))
                    .await
                    .unwrap()
            });
            let cli =
                luciola::link::secure::connect_secure("127.0.0.1", port, &a.seed, &b.public_key)
                    .await
                    .unwrap();
            (cli, srv.await.unwrap())
        });
        (
            Arc::new(WanChannel {
                inner: StdMutex::new(Some(client)),
            }),
            Arc::new(WanChannel {
                inner: StdMutex::new(Some(server)),
            }),
            a.public_key.clone(),
            b.public_key.clone(),
        )
    }

    fn stream_pair() -> (Arc<WanDataStream>, Arc<WanDataStream>, [u8; 32], [u8; 32]) {
        let (ca, cb, ka, kb) = channel_pair();
        // Use the ACTUAL authenticated keys so `is_initiator` is deterministic
        // and agrees with the engine's role_for rule. Fixed dummy keys here
        // made the assertion depend on random identity generation (~50% flake).
        let ka_arr: [u8; 32] = ka.try_into().unwrap();
        let kb_arr: [u8; 32] = kb.try_into().unwrap();
        let a = WanDataStream::from_channel(
            ca,
            vec![0x11; 32],
            ka_arr,
            kb_arr,
            64 * 1024,
            16 * 1024 * 1024,
        )
        .unwrap();
        let b = WanDataStream::from_channel(
            cb,
            vec![0x22; 32],
            kb_arr,
            ka_arr,
            64 * 1024,
            16 * 1024 * 1024,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while a.last_state() != "connected" || b.last_state() != "connected" {
            assert!(Instant::now() < deadline, "attach never reached connected");
            std::thread::sleep(Duration::from_millis(10));
        }
        (a, b, ka_arr, kb_arr)
    }

    /// Fixed cross-consumer room vector. Unlike recomputing via the same
    /// derivation function, this breaks if the PSK/epoch/key semantics ever
    /// change and silently desync the two peers.
    const ROOM_VECTOR_MY: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];
    const ROOM_VECTOR_PEER: [u8; 32] = [
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
        0x3f, 0x40,
    ];
    const ROOM_VECTOR_PSK: [u8; 32] = [0x42; 32];
    const ROOM_VECTOR_EPOCH: u64 = 123456;
    const ROOM_VECTOR_ROOM: &str = "4607abdb483a26c6751daeda8133ce22";

    #[test]
    fn room_derivation_matches_fixed_cross_consumer_vector() {
        let room = luciola::pairing::derive_rendezvous_room_id(
            &ROOM_VECTOR_MY,
            &ROOM_VECTOR_PEER,
            &ROOM_VECTOR_PSK,
            ROOM_VECTOR_EPOCH,
        );
        assert_eq!(room, ROOM_VECTOR_ROOM);
    }

    #[test]
    fn empty_room_is_derived_with_current_epoch_and_epoch_zeroed() {
        // Bracket the call with both epochs so straddling a 10-minute boundary
        // never flakes, while still asserting the derived room matches one of
        // the two valid epochs.
        let epoch_before = wan_current_epoch();
        let input = sample_config("");
        let my = input.my_public_key.clone();
        let peer = input.peer_public_key.clone();
        let psk = input.psk.clone();
        let (_, _, config) = prepare_wan_config(input).unwrap();
        let epoch_after = wan_current_epoch();
        let expected_before =
            wan_derive_room_id(my.clone(), peer.clone(), psk.clone(), epoch_before).unwrap();
        let expected_after = wan_derive_room_id(my, peer, psk, epoch_after).unwrap();
        assert_eq!(config.epoch, 0);
        assert_eq!(config.room.len(), 32, "derived room must be 32 hex chars");
        assert!(config.room.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(
            config.room == expected_before || config.room == expected_after,
            "derived room {} did not match epoch {epoch_before} ({expected_before}) or {epoch_after} ({expected_after})",
            config.room
        );
    }

    #[test]
    fn explicit_room_is_preserved_without_realigning_epoch() {
        let (_, _, config) = prepare_wan_config(sample_config("pinned-room")).unwrap();
        assert_eq!(config.room, "pinned-room");
        assert_eq!(config.epoch, 123);
    }

    #[test]
    fn short_key_is_rejected_fail_closed() {
        let mut config = sample_config("room");
        config.my_public_key = vec![0x01; 31];
        assert!(matches!(
            prepare_wan_config(config),
            Err(WanFfiError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn is_initiator_matches_core_key_order_for_both_directions() {
        let (a, b, ka, kb) = stream_pair();
        assert_eq!(a.is_initiator(), ka <= kb);
        assert_eq!(b.is_initiator(), kb <= ka);
        assert_ne!(a.is_initiator(), b.is_initiator());
    }

    #[test]
    fn large_write_roundtrips_chunked_and_byte_exact() {
        let (a, b, _, _) = stream_pair();
        let payload: Vec<u8> = (0..900_000u32).map(|i| (i % 251) as u8).collect();
        a.write(payload.clone(), 10_000).unwrap();
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while got.len() < payload.len() {
            let chunk = b.read((payload.len() - got.len()) as u32, 5000).unwrap();
            assert!(!chunk.is_empty(), "unexpected EOF at {} bytes", got.len());
            got.extend_from_slice(&chunk);
            assert!(Instant::now() < deadline, "read deadline");
        }
        assert_eq!(got, payload);
        assert!(matches!(
            b.channel_type(),
            WanChannelKind::HolePunchedDirect | WanChannelKind::LanDirect | WanChannelKind::Unknown
        ));
    }

    #[test]
    fn close_wakes_blocked_reader_with_eof() {
        let (a, _peer, _, _) = stream_pair();
        let reader = a.clone();
        // A finite timeout turns a missing wake into a clean `Timeout` error
        // (test fails) instead of hanging `join()` forever on a loaded CI.
        let handle = std::thread::spawn(move || reader.read(1024, 5_000));
        let park_deadline = Instant::now() + Duration::from_secs(3);
        while a.shared.waiters.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < park_deadline, "reader never parked");
            std::thread::sleep(Duration::from_millis(1));
        }
        a.shutdown();
        let result = handle.join().unwrap().unwrap();
        assert!(result.is_empty(), "close must wake reader with EOF");
    }

    #[test]
    fn fingerprint_survives_terminal_detail() {
        let shared = Arc::new(Shared {
            ring: StdMutex::new(Ring {
                bytes: VecDeque::new(),
                closed: false,
                max_inbound: 8,
            }),
            wake: Condvar::new(),
            peer_fingerprint: Mutex::new(String::new()),
            waiters: AtomicUsize::new(0),
        });
        let state = Arc::new(StdMutex::new(("dialing".to_string(), None)));
        let listener = StreamListener {
            shared: shared.clone(),
            session: Weak::new(),
            state: state.clone(),
        };
        listener.on_state("connected".into(), Some("sha256:abc123".into()));
        listener.on_message(vec![0xAB; 9], String::new(), None); // overflow -> error
                                                                 // The terminal detail must not clobber the identity captured at connect.
        assert_eq!(
            shared.peer_fingerprint.lock().unwrap().as_str(),
            "sha256:abc123"
        );
        assert_eq!(state.lock().unwrap().0, "error");
        // And the object's getter reads the same dedicated slot.
        let stream = WanDataStream {
            session: Arc::new(SecureSession::new(vec![0x11; 32])),
            shared,
            state,
            write_lock: Mutex::new(()),
            closed: AtomicBool::new(true),
            channel_type: WanChannelKind::Unknown,
            remote_addr: None,
            is_initiator: true,
            chunk_bytes: 1024,
        };
        assert_eq!(stream.peer_fingerprint(), "sha256:abc123");
    }

    #[test]
    fn write_deadline_is_enforced_even_when_queue_accepts() {
        let (ca, _cb, ka, kb) = channel_pair();
        let a = WanDataStream::from_channel(
            ca,
            vec![0x11; 32],
            ka.try_into().unwrap(),
            kb.try_into().unwrap(),
            1, // 1-byte chunks: 10_000 sends cannot finish inside a 1 ms budget
            16 * 1024 * 1024,
        )
        .unwrap();
        // 100k one-byte chunks is far more than any machine can enqueue in
        // 1 ms, so the deadline must fire regardless of CPU speed.
        let result = a.write(vec![0x5a; 100_000], 1);
        assert!(
            matches!(result, Err(WanFfiError::Timeout { .. })),
            "deadline must bound the whole call, got {result:?}"
        );
    }

    #[test]
    fn shutdown_flushes_queued_frames_before_closing() {
        // Many small chunks keep the 64-slot engine queue backed up when
        // shutdown() is called, so this exercises the drain path rather than
        // a case where the pump had already sent everything.
        let (ca, cb, ka, kb) = channel_pair();
        let ka: [u8; 32] = ka.try_into().unwrap();
        let kb: [u8; 32] = kb.try_into().unwrap();
        let a =
            WanDataStream::from_channel(ca, vec![0x11; 32], ka, kb, 256, 16 * 1024 * 1024).unwrap();
        let b =
            WanDataStream::from_channel(cb, vec![0x22; 32], kb, ka, 256, 16 * 1024 * 1024).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while a.last_state() != "connected" || b.last_state() != "connected" {
            assert!(Instant::now() < deadline, "attach never reached connected");
            std::thread::sleep(Duration::from_millis(10));
        }

        let payload: Vec<u8> = (0..500_000u32).map(|i| (i % 251) as u8).collect();
        a.write(payload.clone(), 10_000).unwrap();
        a.shutdown(); // must flush every frame accepted by `write`

        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while got.len() < payload.len() {
            let chunk = b.read((payload.len() - got.len()) as u32, 5000).unwrap();
            assert!(!chunk.is_empty(), "truncated at {} bytes", got.len());
            got.extend_from_slice(&chunk);
            assert!(Instant::now() < deadline, "read deadline");
        }
        assert_eq!(got, payload);
    }

    #[test]
    fn write_after_close_fails_loud() {
        let (a, _peer, _, _) = stream_pair();
        a.shutdown();
        assert!(matches!(
            a.write(b"payload".to_vec(), 1000),
            Err(WanFfiError::Io { .. })
        ));
        assert!(matches!(
            a.write(Vec::new(), 1000),
            Err(WanFfiError::Io { .. })
        ));
    }

    #[test]
    fn peer_fingerprint_and_connected_state_are_available_immediately() {
        let (ca, _cb, ka, kb) = channel_pair();
        let ka: [u8; 32] = ka.try_into().unwrap();
        let kb: [u8; 32] = kb.try_into().unwrap();
        let stream =
            WanDataStream::from_channel(ca, vec![0x11; 32], ka, kb, 64 * 1024, 16 * 1024 * 1024)
                .unwrap();
        // Must be populated synchronously without waiting for the callback thread.
        assert!(
            stream.peer_fingerprint().starts_with("sha256:"),
            "expected immediate sha256 fingerprint, got {:?}",
            stream.peer_fingerprint()
        );
        assert_eq!(stream.last_state(), "connected");
    }

    #[test]
    fn concurrent_large_writes_do_not_interleave() {
        let (ca, cb, ka, kb) = channel_pair();
        let ka: [u8; 32] = ka.try_into().unwrap();
        let kb: [u8; 32] = kb.try_into().unwrap();
        let a = WanDataStream::from_channel(ca, vec![0x11; 32], ka, kb, 4096, 16 * 1024 * 1024)
            .unwrap();
        let b = WanDataStream::from_channel(cb, vec![0x22; 32], kb, ka, 4096, 16 * 1024 * 1024)
            .unwrap();

        let n = 200_000usize;
        let a1 = a.clone();
        let a2 = a.clone();
        let t1 = std::thread::spawn(move || a1.write(vec![0xAA; n], 10_000).unwrap());
        let t2 = std::thread::spawn(move || a2.write(vec![0xBB; n], 10_000).unwrap());

        let mut got = Vec::with_capacity(n * 2);
        let deadline = Instant::now() + Duration::from_secs(10);
        while got.len() < n * 2 {
            let chunk = b.read((n * 2 - got.len()) as u32, 5000).unwrap();
            assert!(!chunk.is_empty(), "unexpected EOF at {} bytes", got.len());
            got.extend_from_slice(&chunk);
            assert!(Instant::now() < deadline, "read deadline");
        }
        t1.join().unwrap();
        t2.join().unwrap();

        let first = got[0];
        let second = if first == 0xAA { 0xBB } else { 0xAA };
        assert!(
            got[..n].iter().all(|&byte| byte == first),
            "first write was interleaved by concurrent writer"
        );
        assert!(
            got[n..].iter().all(|&byte| byte == second),
            "second write was interleaved by concurrent writer"
        );
    }

    #[test]
    fn bounded_ring_closes_on_overflow_instead_of_growing() {
        let shared = Arc::new(Shared {
            ring: StdMutex::new(Ring {
                bytes: VecDeque::new(),
                closed: false,
                max_inbound: 8,
            }),
            wake: Condvar::new(),
            peer_fingerprint: Mutex::new(String::new()),
            waiters: AtomicUsize::new(0),
        });
        let state = Arc::new(StdMutex::new(("dialing".to_string(), None)));
        let listener = StreamListener {
            shared: shared.clone(),
            session: Weak::new(),
            state: state.clone(),
        };
        listener.on_message(vec![0xAB; 9], String::new(), None);
        assert!(shared.ring.lock().unwrap().closed);
        assert_eq!(
            *state.lock().unwrap(),
            (
                "error".to_string(),
                Some("inbound buffer limit exceeded".into())
            )
        );
    }

    #[test]
    fn late_connected_callback_cannot_clobber_closed_or_error_state() {
        let shared = Arc::new(Shared {
            ring: StdMutex::new(Ring {
                bytes: VecDeque::new(),
                closed: false,
                max_inbound: 64,
            }),
            wake: Condvar::new(),
            peer_fingerprint: Mutex::new("sha256:initial".into()),
            waiters: AtomicUsize::new(0),
        });
        let state = Arc::new(StdMutex::new((
            "connected".to_string(),
            Some("sha256:initial".to_string()),
        )));
        let listener = StreamListener {
            shared: shared.clone(),
            session: Weak::new(),
            state: state.clone(),
        };

        // Stream closes locally before the async "connected" callback fires.
        terminate(&shared, None, &state, "closed", Some("local close".into()));
        listener.on_state("connected".into(), Some("sha256:late".into()));

        assert_eq!(state.lock().unwrap().0, "closed");
        assert_eq!(
            shared.peer_fingerprint.lock().unwrap().as_str(),
            "sha256:initial"
        );
    }

    #[test]
    fn chunk_bytes_exceeding_max_frame_len_is_rejected() {
        assert_eq!(resolve_chunk_bytes(0).unwrap(), DEFAULT_CHUNK_BYTES);
        assert_eq!(
            resolve_chunk_bytes(luciola::link::secure::MAX_FRAME_LEN).unwrap(),
            luciola::link::secure::MAX_FRAME_LEN as usize
        );
        assert!(matches!(
            resolve_chunk_bytes(luciola::link::secure::MAX_FRAME_LEN + 1),
            Err(WanFfiError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn read_zero_max_bytes_and_read_timeout_return_expected_errors() {
        let (a, _peer, _, _) = stream_pair();
        assert!(matches!(
            a.read(0, 100),
            Err(WanFfiError::InvalidConfig { .. })
        ));
        assert!(matches!(a.read(64, 25), Err(WanFfiError::Timeout { .. })));
    }

    #[test]
    fn concurrent_write_and_shutdown_never_drops_acknowledged_frame() {
        for round in 0..20u64 {
            let (a, b, _, _) = stream_pair();
            let writer = a.clone();
            let handle = std::thread::spawn(move || {
                let mut accepted = 0u64;
                for seq in 0..200u64 {
                    if writer.write(seq.to_le_bytes().to_vec(), 2_000).is_ok() {
                        accepted += 1;
                    } else {
                        break;
                    }
                }
                accepted
            });
            // Vary shutdown timing across rounds to hit the write/shutdown race.
            if round % 3 != 0 {
                std::thread::sleep(Duration::from_micros((round % 5) * 200));
            }
            a.shutdown();
            let accepted = handle.join().unwrap();

            let mut got = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let chunk = b.read(4096, 5_000).unwrap();
                if chunk.is_empty() {
                    break;
                }
                got.extend_from_slice(&chunk);
                assert!(Instant::now() < deadline, "round {round}: read deadline");
            }
            assert_eq!(
                got.len(),
                (accepted as usize) * 8,
                "round {round}: peer received {} bytes for {accepted} acknowledged 8-byte writes",
                got.len()
            );
            for (idx, rec) in got.as_chunks::<8>().0.iter().enumerate() {
                assert_eq!(
                    u64::from_le_bytes(*rec),
                    idx as u64,
                    "round {round}: sequence mismatch at record {idx}"
                );
            }
        }
    }
}
