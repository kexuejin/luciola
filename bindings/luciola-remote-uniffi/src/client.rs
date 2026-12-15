//! Encrypted Noise + Ed25519 `MuxSession` native client for Android & iOS.
//!
//! Connects directly to Firefly Desktop (`17900`) or Tenon Desktop (`17883` / `27883`)
//! `NativeRemoteHost` over TCP + Noise XX + Ed25519 mutual authentication +
//! `luciola-tunnel` `MuxSession`, routing:
//! - P0 Control stream (`RemoteChannel::Control`)
//! - P0 HID stream (`RemoteChannel::Hid`)
//! - P1 PTY stream (`RemoteChannel::Pty`, optional)
//! - P2 Drop-Oldest video media datagrams (`MuxSession::recv_media_datagram`)
//!   reassembled into zero-copy `FfiVideoAccessUnit` callbacks (`nal_bytes` for
//!   Android `MediaCodec`, `avcc_sample_bytes` + `vps`/`sps`/`pps` for iOS `VideoToolbox`).

use crate::{
    FfiRemoteEvent, FfiRemoteRole, MobileRemoteController, RemoteEventCallback, RemoteFfiError,
    RemoteWireSink, VideoAccessUnitCallback, MAX_CONTROL_FRAME_BYTES, MAX_PTY_FRAME_BYTES,
};
use luciola::link::secure::secure_handshake_client;
use luciola::trust::{fingerprint, identity_from_seed};
use luciola_remote_proto::RemoteChannel;
use luciola_tunnel::{DialTarget, MuxConfig, MuxSession, MuxStream, Role, StreamPriority};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const NATIVE_VIDEO_MEDIA_CHANNEL_ID: u32 = 1;

fn shared_runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .thread_name("luciola-remote-client")
            .build()
            .expect("failed to build luciola-remote-uniffi tokio runtime")
    })
}

fn decode_hex_32(hex: &str, label: &str) -> Result<[u8; 32], RemoteFfiError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(RemoteFfiError::InvalidArgument {
            reason: format!("{label} must be 64 hex characters (32 bytes)"),
        });
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|_| {
            RemoteFfiError::InvalidArgument {
                reason: format!("{label} contains invalid hex at byte {i}"),
            }
        })?;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Derive the canonical Luciola Ed25519 fingerprint from a 64-char hex seed.
#[uniffi::export]
pub fn derive_ed25519_fingerprint(seed_hex: String) -> Result<String, RemoteFfiError> {
    let seed = decode_hex_32(&seed_hex, "seed_hex")?;
    let id = identity_from_seed(&seed);
    Ok(fingerprint(&id.public_key))
}

/// Derive the 64-char lowercase hex Ed25519 public key from a 64-char hex seed.
#[uniffi::export]
pub fn derive_ed25519_pubkey_hex(seed_hex: String) -> Result<String, RemoteFfiError> {
    let seed = decode_hex_32(&seed_hex, "seed_hex")?;
    let id = identity_from_seed(&seed);
    Ok(encode_hex(&id.public_key))
}

enum OutboundFrame {
    Data(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<()>),
}

struct ChannelWireSink {
    ctrl_tx: mpsc::Sender<OutboundFrame>,
    hid_tx: mpsc::Sender<Vec<u8>>,
    pty_tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl RemoteWireSink for ChannelWireSink {
    fn send_control_frame(&self, bytes: Vec<u8>) {
        if let Err(mpsc::error::TrySendError::Full(frame)) = self.ctrl_tx.try_send(OutboundFrame::Data(bytes)) {
            let tx = self.ctrl_tx.clone();
            shared_runtime().spawn(async move {
                let _ = tx.send(frame).await;
            });
        }
    }

    fn send_hid_frame(&self, bytes: Vec<u8>) {
        if let Err(mpsc::error::TrySendError::Full(frame)) = self.hid_tx.try_send(bytes) {
            let tx = self.hid_tx.clone();
            shared_runtime().spawn(async move {
                let _ = tx.send(frame).await;
            });
        }
    }

    fn send_pty_frame(&self, bytes: Vec<u8>) {
        if let Some(tx) = &self.pty_tx {
            if let Err(mpsc::error::TrySendError::Full(frame)) = tx.try_send(bytes) {
                let tx_c = tx.clone();
                shared_runtime().spawn(async move {
                    let _ = tx_c.send(frame).await;
                });
            }
        }
    }
}

async fn open_channel(mux: &MuxSession, channel: RemoteChannel) -> Result<MuxStream, RemoteFfiError> {
    let priority = match channel {
        RemoteChannel::Control | RemoteChannel::Hid => StreamPriority::P0Critical,
        RemoteChannel::Pty | RemoteChannel::Audio => StreamPriority::P1Interactive,
        RemoteChannel::Screen => StreamPriority::P2Media,
    };
    mux.open_with_priority(
        DialTarget::new(RemoteChannel::MUX_HOST, channel.mux_port()),
        priority,
    )
    .await
    .map_err(|e| RemoteFfiError::ConnectionFailed {
        reason: format!("failed to open {channel:?} channel: {e}"),
    })
}

async fn read_control_raw<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("control frame length {len} exceeds limit {MAX_CONTROL_FRAME_BYTES}"),
        ));
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&len_buf);
    frame.resize(4 + len, 0);
    reader.read_exact(&mut frame[4..]).await?;
    Ok(Some(frame))
}

async fn read_pty_raw<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 9];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if payload_len > MAX_PTY_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("pty frame length {payload_len} exceeds limit {MAX_PTY_FRAME_BYTES}"),
        ));
    }
    let mut frame = Vec::with_capacity(9 + payload_len);
    frame.extend_from_slice(&header);
    frame.resize(9 + payload_len, 0);
    reader.read_exact(&mut frame[9..]).await?;
    Ok(Some(frame))
}

/// Encrypted Noise + Ed25519 + `MuxSession` native remote controller client.
#[derive(uniffi::Object)]
pub struct NativeRemoteClient {
    host_fp: String,
    mux: MuxSession,
    ctrl_tx: mpsc::Sender<OutboundFrame>,
    controller: Arc<MobileRemoteController>,
    closed: AtomicBool,
}

#[uniffi::export]
impl NativeRemoteClient {
    /// Connect to a desktop `NativeRemoteHost` (`host:port`) with Noise + Ed25519
    /// mutual authentication, optional pinned host public key verification,
    /// `MuxSession` multiplexing, and zero-copy video/event callbacks.
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        host_addr: String,
        local_seed_hex: String,
        expected_host_pubkey_hex: Option<String>,
        device_name: String,
        supports_hevc: bool,
        supports_444: bool,
        initial_role: FfiRemoteRole,
        open_pty: bool,
        video_cb: Box<dyn VideoAccessUnitCallback>,
        event_cb: Box<dyn RemoteEventCallback>,
    ) -> Result<Arc<Self>, RemoteFfiError> {
        let seed = decode_hex_32(&local_seed_hex, "local_seed_hex")?;
        let expected_pk = match expected_host_pubkey_hex {
            Some(ref s) if !s.trim().is_empty() => {
                Some(decode_hex_32(s, "expected_host_pubkey_hex")?)
            }
            _ => None,
        };

        let rt = shared_runtime();
        let (host_fp, mux, ctrl_stream, hid_stream, pty_stream) = rt.block_on(async move {
            let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&host_addr))
                .await
                .map_err(|_| RemoteFfiError::ConnectionFailed {
                    reason: format!("timed out connecting to {host_addr}"),
                })?
                .map_err(|e| RemoteFfiError::ConnectionFailed {
                    reason: format!("TCP connect to {host_addr} failed: {e}"),
                })?;
            let _ = tcp.set_nodelay(true);

            let secure = tokio::time::timeout(
                CONNECT_TIMEOUT,
                secure_handshake_client(tcp, &seed, expected_pk.as_ref().map(|b| b.as_slice())),
            )
            .await
            .map_err(|_| RemoteFfiError::ConnectionFailed {
                reason: "Noise + Ed25519 handshake timed out".into(),
            })?
            .map_err(|e| RemoteFfiError::ConnectionFailed {
                reason: format!("Noise + Ed25519 handshake failed: {e}"),
            })?;

            let host_fp = secure.peer_fingerprint();
            let mux = MuxSession::start(secure, Role::Initiator, MuxConfig::default());

            let ctrl_stream = open_channel(&mux, RemoteChannel::Control).await?;
            let hid_stream = open_channel(&mux, RemoteChannel::Hid).await?;
            let pty_stream = if open_pty {
                open_channel(&mux, RemoteChannel::Pty).await.ok()
            } else {
                None
            };

            Ok::<_, RemoteFfiError>((host_fp, mux, ctrl_stream, hid_stream, pty_stream))
        })?;

        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<OutboundFrame>(512);
        let (hid_tx, mut hid_rx) = mpsc::channel::<Vec<u8>>(512);
        let (pty_tx, pty_rx_opt) = if pty_stream.is_some() {
            let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let sink = Box::new(ChannelWireSink {
            ctrl_tx: ctrl_tx.clone(),
            hid_tx,
            pty_tx,
        });
        let controller = MobileRemoteController::new(sink, video_cb, event_cb);

        let (mut ctrl_r, mut ctrl_w) = tokio::io::split(ctrl_stream);
        rt.spawn(async move {
            while let Some(item) = ctrl_rx.recv().await {
                match item {
                    OutboundFrame::Data(frame) => {
                        if ctrl_w.write_all(&frame).await.is_err() || ctrl_w.flush().await.is_err() {
                            break;
                        }
                    }
                    OutboundFrame::Flush(done) => {
                        let _ = ctrl_w.flush().await;
                        let _ = done.send(());
                    }
                }
            }
        });

        let ctrl_for_read = controller.clone();
        rt.spawn(async move {
            loop {
                match read_control_raw(&mut ctrl_r).await {
                    Ok(Some(frame)) => {
                        let _ = ctrl_for_read.push_control_frame(frame);
                    }
                    Ok(None) => {
                        ctrl_for_read.event_cb.on_event(FfiRemoteEvent::Disconnected {
                            reason: "host closed control stream".into(),
                        });
                        break;
                    }
                    Err(e) => {
                        ctrl_for_read.event_cb.on_event(FfiRemoteEvent::Disconnected {
                            reason: format!("control stream read error: {e}"),
                        });
                        break;
                    }
                }
            }
        });

        let mut hid_w = hid_stream;
        rt.spawn(async move {
            while let Some(frame) = hid_rx.recv().await {
                if hid_w.write_all(&frame).await.is_err() || hid_w.flush().await.is_err() {
                    break;
                }
            }
        });

        if let (Some(stream), Some(mut pty_rx)) = (pty_stream, pty_rx_opt) {
            let (mut pty_r, mut pty_w) = tokio::io::split(stream);
            rt.spawn(async move {
                while let Some(frame) = pty_rx.recv().await {
                    if pty_w.write_all(&frame).await.is_err() || pty_w.flush().await.is_err() {
                        break;
                    }
                }
            });
            let ctrl_for_pty = controller.clone();
            rt.spawn(async move {
                while let Ok(Some(frame)) = read_pty_raw(&mut pty_r).await {
                    let _ = ctrl_for_pty.push_pty_frame(frame);
                }
            });
        }

        let mux_media = mux.clone();
        let ctrl_for_media = controller.clone();
        rt.spawn(async move {
            let started = Instant::now();
            while let Some((chan_id, datagram)) = mux_media.recv_media_datagram().await {
                if chan_id == NATIVE_VIDEO_MEDIA_CHANNEL_ID {
                    let now_ms = started.elapsed().as_millis() as u64;
                    let _ = ctrl_for_media.push_screen_fragment(datagram, now_ms);
                }
            }
        });

        controller.send_hello(device_name, supports_hevc, supports_444, initial_role)?;

        Ok(Arc::new(Self {
            host_fp,
            mux,
            ctrl_tx,
            controller,
            closed: AtomicBool::new(false),
        }))
    }

    /// Cryptographically authenticated Ed25519 fingerprint of the connected desktop host.
    pub fn host_fingerprint(&self) -> String {
        self.host_fp.clone()
    }

    /// Request a role transition (`ViewOnly` / `Interactive`) over P0 Control.
    pub fn request_role(&self, role: FfiRemoteRole) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.request_role(role)
    }

    /// Request an immediate IDR keyframe (PLI) over P0 Control.
    pub fn request_keyframe(&self, display_id: u32) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.request_keyframe(display_id)
    }

    /// Send a P0 Heartbeat ping for RTT probing.
    pub fn send_heartbeat(&self, ts_ms: u64) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.send_heartbeat(ts_ms)
    }

    /// Send PTY stdin bytes on P1 Interactive lane.
    pub fn send_pty_input(&self, session_id: u32, bytes: Vec<u8>) {
        if !self.closed.load(Ordering::Relaxed) {
            self.controller.send_pty_input(session_id, bytes);
        }
    }

    /// Send PTY window resize (`cols x rows`) on P1 Interactive lane.
    pub fn send_pty_resize(&self, session_id: u32, cols: u16, rows: u16) {
        if !self.closed.load(Ordering::Relaxed) {
            self.controller.send_pty_resize(session_id, cols, rows);
        }
    }

    /// Send POSIX signal (`1`=SIGHUP, `2`=SIGINT, `15`=SIGTERM) on P1 PTY lane.
    pub fn send_pty_signal(&self, session_id: u32, signal: u8) {
        if !self.closed.load(Ordering::Relaxed) {
            self.controller.send_pty_signal(session_id, signal);
        }
    }

    /// Send normalized pointer move (`0..=65535`) on P0 HID lane.
    pub fn send_pointer_move(
        &self,
        display_id: u32,
        x_norm: u16,
        y_norm: u16,
    ) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.send_pointer_move(display_id, x_norm, y_norm)
    }

    /// Send relative trackpad movement delta on P0 HID lane.
    pub fn send_pointer_relative(&self, dx: i16, dy: i16) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.send_pointer_relative(dx, dy)
    }

    /// Send mouse button press/release (`0`=Left, `1`=Right, `2`=Middle, `3`=Back, `4`=Forward).
    pub fn send_pointer_button(&self, button: u8, pressed: bool) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.send_pointer_button(button, pressed)
    }

    /// Send scroll delta on P0 HID lane.
    pub fn send_pointer_scroll(&self, dx: i16, dy: i16) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.send_pointer_scroll(dx, dy)
    }

    /// Send USB HID key event on P0 HID lane.
    pub fn send_key_event(
        &self,
        hid_usage: u16,
        modifiers: u8,
        pressed: bool,
    ) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.send_key_event(hid_usage, modifiers, pressed)
    }

    /// Send UTF-8 IME text commit on P0 HID lane.
    pub fn send_text_commit(&self, utf8: String) -> Result<(), RemoteFfiError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(RemoteFfiError::SessionClosed);
        }
        self.controller.send_text_commit(utf8)
    }

    /// Gracefully notify the host and shut down the encrypted `MuxSession`.
    pub fn disconnect(&self, reason: String) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.controller.send_disconnect(reason);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let ctrl_tx = self.ctrl_tx.clone();
        let _ = shared_runtime().block_on(async move {
            let _ = tokio::time::timeout(Duration::from_millis(100), async {
                if ctrl_tx.send(OutboundFrame::Flush(tx)).await.is_ok() {
                    let _ = rx.await;
                }
            })
            .await;
        });
        self.mux.shutdown();
    }
}

impl Drop for NativeRemoteClient {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.mux.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FfiVideoAccessUnit, FfiVideoCodec};
    use luciola::link::secure::secure_handshake_server;
    use luciola::trust::generate_identity;
    use luciola_remote::proto::{
        DisplayInfo, RemoteRole, SessionPolicy, TrustLevel, VideoCodec,
    };
    use luciola_remote::{NativeRemoteHost, NativeRemoteHostConfig};
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    struct CaptureVideoCb {
        units: Arc<Mutex<Vec<FfiVideoAccessUnit>>>,
    }

    impl VideoAccessUnitCallback for CaptureVideoCb {
        fn on_video_access_unit(&self, unit: FfiVideoAccessUnit) {
            self.units.lock().unwrap().push(unit);
        }
        fn on_request_keyframe(&self, _display_id: u32) {}
    }

    struct CaptureEventCb {
        events: Arc<Mutex<Vec<FfiRemoteEvent>>>,
    }

    impl RemoteEventCallback for CaptureEventCb {
        fn on_event(&self, event: FfiRemoteEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    #[test]
    fn native_remote_client_e2e_noise_mux_video_and_host_downgrade() {
        let host_id = generate_identity();
        let client_id = generate_identity();
        let host_pk_hex = encode_hex(&host_id.public_key);
        let client_seed_hex = encode_hex(&client_id.seed);
        let expected_host_fp = fingerprint(&host_id.public_key);

        assert_eq!(
            derive_ed25519_fingerprint(encode_hex(&host_id.seed)).unwrap(),
            expected_host_fp
        );
        assert_eq!(
            derive_ed25519_pubkey_hex(encode_hex(&host_id.seed)).unwrap(),
            host_pk_hex
        );

        let rt = shared_runtime();
        let (addr, host_handle_rx, host_mux_rx) = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let host_seed = host_id.seed;
            let (tx_h, rx_h) = tokio::sync::oneshot::channel();
            let (tx_m, rx_m) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let sec = secure_handshake_server(sock, &host_seed, None)
                    .await
                    .unwrap();
                let mux = MuxSession::start(sec, Role::Responder, MuxConfig::default());
                let host = NativeRemoteHost::new(NativeRemoteHostConfig {
                    policy: SessionPolicy {
                        require_full_trust: true,
                        allow_remote_pty: false,
                        allow_remote_screen: true,
                        allow_remote_hid: true,
                        initial_role: RemoteRole::ViewOnly,
                    },
                    no_screen: true,
                    pty_disconnect_grace: Duration::from_millis(50),
                    ..Default::default()
                });
                host.set_displays(vec![DisplayInfo {
                    display_id: 7,
                    name: "Virtual Display".into(),
                    width: 1920,
                    height: 1080,
                    scale_permille: 2000,
                    is_primary: true,
                }]);
                let (handle, join) = host.serve_session(mux.clone(), TrustLevel::Full).unwrap();
                let _ = tx_h.send(handle);
                let _ = tx_m.send(mux);
                let _ = join.await;
            });
            (addr, rx_h, rx_m)
        });

        let units = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));

        let client = NativeRemoteClient::connect(
            addr.to_string(),
            client_seed_hex,
            Some(host_pk_hex),
            "Pixel 9 Pro".into(),
            true,
            true,
            FfiRemoteRole::ViewOnly,
            false,
            Box::new(CaptureVideoCb {
                units: units.clone(),
            }),
            Box::new(CaptureEventCb {
                events: events.clone(),
            }),
        )
        .expect("encrypted Noise + MuxSession connect should succeed");

        assert_eq!(client.host_fingerprint(), expected_host_fp);

        let (host_handle, host_mux) = rt.block_on(async {
            (
                host_handle_rx.await.unwrap(),
                host_mux_rx.await.unwrap(),
            )
        });

        // Wait for HelloAck
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, FfiRemoteEvent::HelloAck { .. }))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(
            events.lock().unwrap().iter().any(|e| matches!(
                e,
                FfiRemoteEvent::HelloAck {
                    active_role: FfiRemoteRole::ViewOnly,
                    ..
                }
            )),
            "expected Fail-Closed HelloAck(ViewOnly)"
        );

        // Push fragmented H.264 IDR over P2 media datagram from NativeRemoteHost
        let annex_b = vec![
            0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, // SPS
            0x00, 0x00, 0x00, 0x01, 0x68, 0xee, 0x3c, // PPS
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, // IDR
        ];
        host_handle
            .send_video_access_unit(
                &host_mux,
                7,
                1,
                42_000,
                VideoCodec::H264,
                true,
                false,
                &annex_b,
            )
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !units.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        {
            let got = units.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].display_id, 7);
            assert_eq!(got[0].codec, FfiVideoCodec::H264);
            assert!(got[0].is_keyframe);
            assert_eq!(got[0].sps.len(), 1);
            assert_eq!(got[0].pps.len(), 1);
            assert_eq!(
                got[0].avcc_sample_bytes,
                vec![0x00, 0x00, 0x00, 0x04, 0x65, 0x88, 0x84, 0x21]
            );
        }

        // Host one-click downgrade -> controller receives RoleChanged(ViewOnly)
        host_handle.downgrade_to_view_only();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, FfiRemoteEvent::RoleChanged { role: FfiRemoteRole::ViewOnly }))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(events.lock().unwrap().iter().any(|e| matches!(
            e,
            FfiRemoteEvent::RoleChanged {
                role: FfiRemoteRole::ViewOnly
            }
        )));

        client.disconnect("user_closed".into());
        host_mux.shutdown();
    }

    #[test]
    fn native_remote_client_rejects_mismatched_pinned_host_pubkey() {
        let host_id = generate_identity();
        let wrong_id = generate_identity();
        let client_id = generate_identity();

        let rt = shared_runtime();
        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let host_seed = host_id.seed;
            tokio::spawn(async move {
                if let Ok((sock, _)) = listener.accept().await {
                    let _ = secure_handshake_server(sock, &host_seed, None).await;
                }
            });
            addr
        });

        let res = NativeRemoteClient::connect(
            addr.to_string(),
            encode_hex(&client_id.seed),
            Some(encode_hex(&wrong_id.public_key)),
            "iPhone 16".into(),
            true,
            false,
            FfiRemoteRole::ViewOnly,
            false,
            Box::new(CaptureVideoCb {
                units: Arc::new(Mutex::new(Vec::new())),
            }),
            Box::new(CaptureEventCb {
                events: Arc::new(Mutex::new(Vec::new())),
            }),
        );
        assert!(matches!(res, Err(RemoteFfiError::ConnectionFailed { .. })));
    }
}
