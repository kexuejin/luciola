//! Reusable desktop host orchestration wiring `luciola-remote-web` to
//! `luciola-remote-screen`, `luciola-remote-hid`, and `luciola-remote-pty`.

use crate::protocol::DropOldestVideoSlot;
use crate::session::{WebSessionChannels, WebSessionHooks};
use luciola_remote_hid::{HidInjector, HidPermissionStatus, PlatformHidInjector};
use luciola_remote_proto::{
    negotiate_capabilities, ControlMessage, DisplayInfo, HidEvent, PtyMessage, RemoteCapability,
    RemoteErrorCode, RemoteRole, VideoCodec,
};
use luciola_remote_pty::{PortablePtyBackend, PtyHostManager, PtySpawnConfig};
#[cfg(target_os = "macos")]
use luciola_remote_screen::{
    has_screen_recording_permission, MacOsScreenCaptureBackend, MacOsVideoToolboxEncoder,
    ScreenCaptureBackend, VideoEncoder,
};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use qrcode::render::svg;
use qrcode::QrCode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Callback invoked on a first-time QR pairing request (`(browser_label, remote_addr) -> approved`).
pub type PairingApprover = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

/// Detect the host's primary non-loopback LAN IPv4 address.
pub fn detect_lan_ipv4() -> Ipv4Addr {
    if let Ok(ifaces) = NetworkInterface::show() {
        for iface in ifaces {
            for addr in iface.addr {
                if let Addr::V4(v4) = addr {
                    let ip = v4.ip;
                    if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                        return ip;
                    }
                }
            }
        }
    }
    Ipv4Addr::LOCALHOST
}

/// Render a clean SVG QR code string for embedding in desktop host UIs (e.g. Firefly Tauri).
pub fn render_qr_svg(url: &str) -> Result<String, String> {
    let code = QrCode::new(url.as_bytes()).map_err(|e| e.to_string())?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#111827"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

/// Generate an ephemeral 24h self-signed TLS certificate for offline LAN fallback (R7).
pub fn generate_ephemeral_self_signed(
    host_label: &str,
    lan_ip: Ipv4Addr,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let dir = std::env::temp_dir().join(format!(
        "luciola_remote_web_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let key_pem = dir.join("key.pem");
    let cert_pem = dir.join("cert.pem");
    let key_der = dir.join("key.der");
    let cert_der = dir.join("cert.der");

    let san = format!("subjectAltName=DNS:{host_label},DNS:localhost,IP:{lan_ip},IP:127.0.0.1");
    let status = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_pem.to_str().unwrap_or_default(),
            "-out", cert_pem.to_str().unwrap_or_default(),
            "-days", "1",
            "-subj", &format!("/CN={host_label}"),
            "-addext", &san,
        ])
        .status()
        .map_err(|e| format!("failed to invoke openssl: {e}"))?;
    if !status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("openssl req exited with non-zero status".into());
    }

    let ok_cert = Command::new("openssl")
        .args(["x509", "-in", cert_pem.to_str().unwrap_or_default(), "-outform", "DER", "-out", cert_der.to_str().unwrap_or_default()])
        .status()
        .map_err(|e| e.to_string())?
        .success();
    let ok_key = Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt", "-in", key_pem.to_str().unwrap_or_default(), "-outform", "DER", "-out", key_der.to_str().unwrap_or_default()])
        .status()
        .map_err(|e| e.to_string())?
        .success();

    let result = if ok_cert && ok_key {
        let c = std::fs::read(&cert_der).map_err(|e| e.to_string())?;
        let k = std::fs::read(&key_der).map_err(|e| e.to_string())?;
        Ok((vec![CertificateDer::from(c)], PrivateKeyDer::Pkcs8(k.into())))
    } else {
        Err("openssl DER conversion failed".into())
    };
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// Configuration for [`DesktopHostBridge`].
#[derive(Debug, Clone)]
pub struct DesktopHostConfig {
    /// Target capture frame rate (`1..=60`).
    pub target_fps: u8,
    /// Optional preferred display ID (e.g. a virtual display).
    pub preferred_display_id: Option<u32>,
    /// Whether the host allows upgrading from `ViewOnly` to `Interactive`.
    pub allow_interactive: bool,
    /// Disable screen capture/encoding (terminal-only mode).
    pub no_screen: bool,
}

impl Default for DesktopHostConfig {
    fn default() -> Self {
        Self {
            target_fps: 30,
            preferred_display_id: None,
            allow_interactive: true,
            no_screen: false,
        }
    }
}

/// Fail-closed host bridge connecting browser WebSocket sessions to local
/// display capture, VideoToolbox encoding, HID injection, and PTY sessions.
pub struct DesktopHostBridge {
    cfg: DesktopHostConfig,
    hid: PlatformHidInjector,
    pty: Arc<PtyHostManager>,
    active_role: Mutex<RemoteRole>,
    active_display_id: AtomicU32,
    preferred_codec: Mutex<VideoCodec>,
    force_idr: AtomicBool,
    displays: Mutex<Vec<DisplayInfo>>,
    active_p0: Mutex<Option<tokio::sync::mpsc::Sender<ControlMessage>>>,
    approver: Option<PairingApprover>,
}

impl DesktopHostBridge {
    /// Create a new host bridge with CLI `[y/N]` stdin pairing approval and `ViewOnly` default.
    pub fn new(cfg: DesktopHostConfig) -> Arc<Self> {
        Self::build(cfg, None)
    }

    /// Create a new host bridge with a custom GUI pairing approval callback (e.g. Firefly Tauri).
    pub fn with_pairing_approver(cfg: DesktopHostConfig, approver: PairingApprover) -> Arc<Self> {
        Self::build(cfg, Some(approver))
    }

    fn build(cfg: DesktopHostConfig, approver: Option<PairingApprover>) -> Arc<Self> {
        let pty = Arc::new(PtyHostManager::new(
            Arc::new(PortablePtyBackend),
            Duration::from_secs(60),
        ));
        let preferred = cfg.preferred_display_id.unwrap_or(0);
        let bridge = Arc::new(Self {
            cfg,
            hid: PlatformHidInjector::new(),
            pty,
            active_role: Mutex::new(RemoteRole::ViewOnly),
            active_display_id: AtomicU32::new(preferred),
            preferred_codec: Mutex::new(VideoCodec::H264),
            force_idr: AtomicBool::new(true),
            displays: Mutex::new(Vec::new()),
            active_p0: Mutex::new(None),
            approver,
        });
        bridge.refresh_displays();
        bridge
    }

    /// Probe whether OS input injection (Accessibility) is granted.
    pub fn hid_permission_granted(&self) -> bool {
        matches!(self.hid.check_permission(), HidPermissionStatus::Granted)
    }

    /// Terminate all active PTY sessions immediately.
    pub fn terminate_all_pty(&self) {
        self.pty.terminate_all();
    }

    /// Refresh the local display list from the OS.
    pub fn refresh_displays(&self) -> Vec<DisplayInfo> {
        #[cfg(target_os = "macos")]
        let list = MacOsScreenCaptureBackend::new()
            .list_displays()
            .unwrap_or_default();
        #[cfg(not(target_os = "macos"))]
        let list = Vec::new();

        if let Ok(mut guard) = self.displays.lock() {
            *guard = list.clone();
        }
        if self.active_display_id.load(Ordering::Relaxed) == 0 {
            let pick = self
                .cfg
                .preferred_display_id
                .or_else(|| list.first().map(|d| d.display_id))
                .unwrap_or(0);
            self.active_display_id.store(pick, Ordering::Relaxed);
        }
        list
    }

    fn send_p0(&self, msg: ControlMessage) {
        if let Ok(guard) = self.active_p0.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.try_send(msg);
            }
        }
    }

    /// Attach an authenticated browser session, starting its PTY and screen pipeline.
    pub fn attach_session(self: &Arc<Self>, channels: WebSessionChannels) {
        if let Ok(mut guard) = self.active_p0.lock() {
            *guard = Some(channels.p0_control_tx.clone());
        }
        if let Ok(mut r) = self.active_role.lock() {
            *r = RemoteRole::ViewOnly;
        }
        self.force_idr.store(true, Ordering::SeqCst);

        let pty_tx = channels.p1_pty_tx.clone();
        let pty_mgr = self.pty.clone();
        pty_mgr.terminate_all();
        match pty_mgr.open_session(&PtySpawnConfig::default()) {
            Ok((sid, mut stdout_rx)) => {
                info!("spawned PTY session #{sid}");
                tokio::spawn(async move {
                    while let Some(chunk) = stdout_rx.recv().await {
                        if pty_tx.send((sid, chunk)).await.is_err() {
                            break;
                        }
                    }
                    pty_mgr.terminate_all();
                    info!("PTY session #{sid} reaped after browser disconnect");
                });
            }
            Err(e) => warn!("failed to spawn PTY session: {e}"),
        }

        if !self.cfg.no_screen {
            let bridge = self.clone();
            let p0_tx = channels.p0_control_tx.clone();
            let video_slot = channels.p2_video_slot.clone();
            tokio::task::spawn_blocking(move || {
                bridge.run_screen_loop(p0_tx, video_slot);
            });
        }
    }

    #[cfg(target_os = "macos")]
    fn run_screen_loop(
        &self,
        p0_tx: tokio::sync::mpsc::Sender<ControlMessage>,
        video_slot: DropOldestVideoSlot,
    ) {
        if !has_screen_recording_permission() {
            warn!("macOS Screen Recording permission missing; degrading honestly");
            let _ = p0_tx.blocking_send(ControlMessage::Error {
                code: RemoteErrorCode::ScreenPermissionMissing,
                message: "macOS Screen Recording permission is not granted (terminal remains available)".into(),
            });
            return;
        }

        let backend = MacOsScreenCaptureBackend::new();
        let frame_interval =
            Duration::from_millis((1000 / u64::from(self.cfg.target_fps.max(1))).max(16));
        let mut encoder: Option<MacOsVideoToolboxEncoder> = None;
        let mut active_codec = VideoCodec::H264;
        let mut last_hash: Option<u64> = None;
        let mut last_sent = Instant::now() - Duration::from_secs(1);

        while !p0_tx.is_closed() {
            let tick_start = Instant::now();
            let display_id = self.active_display_id.load(Ordering::Relaxed);
            let desired_codec = self
                .preferred_codec
                .lock()
                .map(|c| *c)
                .unwrap_or(VideoCodec::H264);

            match backend.capture_frame(display_id) {
                Ok(frame) => {
                    let force_idr = self.force_idr.swap(false, Ordering::SeqCst);
                    let is_static = last_hash == Some(frame.content_hash);
                    if is_static && !force_idr && last_sent.elapsed() < Duration::from_millis(500) {
                        std::thread::sleep(frame_interval);
                        continue;
                    }
                    last_hash = Some(frame.content_hash);

                    if encoder.is_none() || active_codec != desired_codec {
                        active_codec = desired_codec;
                        match MacOsVideoToolboxEncoder::new(
                            frame.width,
                            frame.height,
                            active_codec,
                            false,
                        ) {
                            Ok(enc) => {
                                encoder = Some(enc);
                                info!(
                                    "VideoToolbox encoder ready ({active_codec:?} {}x{})",
                                    frame.width, frame.height
                                );
                            }
                            Err(e) => {
                                warn!("VideoToolbox init failed: {e}");
                                let _ = p0_tx.blocking_send(ControlMessage::Error {
                                    code: RemoteErrorCode::HardwareEncoderUnavailable,
                                    message: e.to_string(),
                                });
                                return;
                            }
                        }
                    }

                    if let Some(enc) = encoder.as_mut() {
                        match enc.encode(&frame, force_idr) {
                            Ok(au) => {
                                last_sent = Instant::now();
                                if video_slot.push(&au) {
                                    self.force_idr.store(true, Ordering::SeqCst);
                                }
                            }
                            Err(e) => {
                                warn!("VideoToolbox encode error: {e}");
                                self.force_idr.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!("screen capture error: {e}");
                    let _ = p0_tx.blocking_send(ControlMessage::Error {
                        code: RemoteErrorCode::ScreenPermissionMissing,
                        message: e.to_string(),
                    });
                    return;
                }
            }

            let spent = tick_start.elapsed();
            if spent < frame_interval {
                std::thread::sleep(frame_interval - spent);
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn run_screen_loop(
        &self,
        p0_tx: tokio::sync::mpsc::Sender<ControlMessage>,
        _video_slot: DropOldestVideoSlot,
    ) {
        let _ = p0_tx.blocking_send(ControlMessage::Error {
            code: RemoteErrorCode::HardwareEncoderUnavailable,
            message: "Native screen capture is currently implemented on macOS only".into(),
        });
    }
}

impl WebSessionHooks for DesktopHostBridge {
    fn approve_pairing(&self, browser_label: &str, remote_addr: &str) -> bool {
        if let Some(cb) = &self.approver {
            return cb(browser_label, remote_addr);
        }
        print!("\n[PAIR REQUEST] {browser_label} ({remote_addr}) — Approve? [y/N]: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let trimmed = line.trim().to_ascii_lowercase();
            return trimmed == "y" || trimmed == "yes";
        }
        false
    }

    fn on_control(&self, msg: ControlMessage) {
        match msg {
            ControlMessage::Hello(hello) => {
                let mut local_caps = vec![
                    RemoteCapability::RemotePtyV1,
                    RemoteCapability::RemoteHidV1,
                ];
                if !self.cfg.no_screen {
                    local_caps.push(RemoteCapability::RemoteScreenV1);
                    local_caps.push(RemoteCapability::RemoteHevcV1);
                }
                let negotiated = negotiate_capabilities(&local_caps, &hello.capabilities);
                if let Ok(mut codec) = self.preferred_codec.lock() {
                    *codec = if negotiated.contains(&RemoteCapability::RemoteHevcV1) {
                        VideoCodec::Hevc
                    } else {
                        VideoCodec::H264
                    };
                }
                let displays = self.refresh_displays();
                let active_role = self
                    .active_role
                    .lock()
                    .map(|r| *r)
                    .unwrap_or(RemoteRole::ViewOnly);
                self.force_idr.store(true, Ordering::SeqCst);
                self.send_p0(ControlMessage::HelloAck {
                    negotiated,
                    active_role,
                    displays,
                });
            }
            ControlMessage::SetRole { role } => {
                if role == RemoteRole::Interactive {
                    if !self.cfg.allow_interactive {
                        self.send_p0(ControlMessage::Error {
                            code: RemoteErrorCode::ViewOnlyMode,
                            message: "Host disabled interactive mode".into(),
                        });
                        return;
                    }
                    if let HidPermissionStatus::Missing { code, reason } =
                        self.hid.check_permission()
                    {
                        self.send_p0(ControlMessage::Error {
                            code,
                            message: reason,
                        });
                        return;
                    }
                }
                if let Ok(mut r) = self.active_role.lock() {
                    *r = role;
                }
                self.send_p0(ControlMessage::SetRole { role });
            }
            ControlMessage::RequestKeyframe { display_id } => {
                if display_id != 0 {
                    self.active_display_id.store(display_id, Ordering::Relaxed);
                }
                self.force_idr.store(true, Ordering::SeqCst);
            }
            ControlMessage::Heartbeat { ts_ms } => {
                self.send_p0(ControlMessage::Heartbeat { ts_ms });
            }
            ControlMessage::Disconnect { reason } => {
                info!("browser disconnected: {reason}");
                self.pty.terminate_all();
            }
            _ => {}
        }
    }

    fn on_hid(&self, evt: HidEvent) {
        let is_interactive = self
            .active_role
            .lock()
            .map(|r| *r == RemoteRole::Interactive)
            .unwrap_or(false);
        if !is_interactive {
            return;
        }
        let displays = self
            .displays
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default();
        if let Err(e) = self.hid.inject(&evt, &displays) {
            warn!("HID inject failed: {e}");
        }
    }

    fn on_pty_input(&self, session_id: u32, bytes: Vec<u8>) {
        let _ = self
            .pty
            .handle_message(&PtyMessage::Data { session_id, bytes });
    }

    fn on_pty_ctrl(&self, msg: PtyMessage) {
        let _ = self.pty.handle_message(&msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luciola_remote_proto::{PointerButtonKind, RemoteHello};

    #[tokio::test]
    async fn host_bridge_negotiates_hello_and_enforces_view_only_fail_closed() {
        let bridge = DesktopHostBridge::new(DesktopHostConfig {
            target_fps: 30,
            preferred_display_id: None,
            allow_interactive: false,
            no_screen: true,
        });
        let (p0_tx, mut p0_rx) = tokio::sync::mpsc::channel(8);
        if let Ok(mut guard) = bridge.active_p0.lock() {
            *guard = Some(p0_tx);
        }

        bridge.on_control(ControlMessage::Hello(RemoteHello {
            version: 1,
            device_name: "TestBrowser".into(),
            capabilities: vec![
                RemoteCapability::RemotePtyV1,
                RemoteCapability::RemoteHidV1,
                RemoteCapability::RemoteScreenV1,
            ],
            role: RemoteRole::ViewOnly,
        }));

        match p0_rx.recv().await.expect("should emit HelloAck") {
            ControlMessage::HelloAck {
                negotiated,
                active_role,
                ..
            } => {
                assert_eq!(active_role, RemoteRole::ViewOnly);
                assert!(negotiated.contains(&RemoteCapability::RemotePtyV1));
                assert!(negotiated.contains(&RemoteCapability::RemoteHidV1));
                assert!(!negotiated.contains(&RemoteCapability::RemoteScreenV1));
            }
            other => panic!("expected HelloAck, got {other:?}"),
        }

        bridge.on_control(ControlMessage::SetRole {
            role: RemoteRole::Interactive,
        });
        match p0_rx.recv().await.expect("should emit ViewOnlyMode") {
            ControlMessage::Error { code, .. } => {
                assert_eq!(code, RemoteErrorCode::ViewOnlyMode);
            }
            other => panic!("expected ViewOnlyMode error, got {other:?}"),
        }

        bridge.on_hid(HidEvent::PointerButton {
            button: PointerButtonKind::Left,
            pressed: true,
        });
        assert_eq!(*bridge.active_role.lock().unwrap(), RemoteRole::ViewOnly);
    }
}
