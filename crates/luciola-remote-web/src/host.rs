//! Reusable desktop host orchestration wiring `luciola-remote-web` to
//! `luciola-remote-screen`, `luciola-remote-hid`, and `luciola-remote-pty`.

use crate::protocol::DropOldestVideoSlot;
use crate::session::{WebSessionChannels, WebSessionHooks};
use luciola_remote_hid::{HidInjector, HidPermissionStatus, PlatformHidInjector};
use luciola_remote_proto::{
    negotiate_capabilities, ControlMessage, DisplayInfo, HidEvent, PointerButtonKind, PtyMessage,
    RemoteCapability, RemoteErrorCode, RemoteRole, VideoCodec,
};
use luciola_remote_pty::{PortablePtyBackend, PtyHostManager, PtySpawnConfig};
#[cfg(target_os = "macos")]
use luciola_remote_screen::{
    has_screen_recording_permission, MacOsScreenCaptureBackend, MacOsVideoToolboxEncoder,
    ScreenCaptureBackend, ScreenError, VideoEncoder,
};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use qrcode::render::svg;
use qrcode::QrCode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashSet;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Callback invoked on a first-time QR pairing request (`(browser_label, remote_addr) -> approved`).
pub type PairingApprover = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

type ActivePtyTx = Arc<Mutex<Option<tokio::sync::mpsc::Sender<(u32, Vec<u8>)>>>>;

const PTY_DISCONNECT_GRACE: Duration = Duration::from_secs(60);

fn is_virtual_iface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "utun", "tun", "tap", "feth", "veth", "docker", "br-", "bridge", "wg", "tailscale",
        "awdl", "llw", "gif", "stf", "anpi", "ap", "lo",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn is_preferred_physical_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["en", "eth", "wlan", "wlp", "eno", "ens", "enp", "em"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn is_benchmark_198_18(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

/// Select the best LAN IPv4 from `(iface_name, ip)` pairs, preferring physical
/// interfaces with RFC 1918 addresses and skipping TUN/Fake-IP (`198.18.0.0/15`).
pub fn select_preferred_lan_ipv4<'a, I>(candidates: I) -> Ipv4Addr
where
    I: IntoIterator<Item = (&'a str, Ipv4Addr)>,
{
    let mut best: Option<(u8, Ipv4Addr)> = None;
    for (name, ip) in candidates {
        if ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || is_benchmark_198_18(ip)
        {
            continue;
        }
        let is_virt = is_virtual_iface_name(name);
        let is_phys = !is_virt && is_preferred_physical_iface(name);
        let tier = if ip.is_private() {
            if is_phys {
                0
            } else if !is_virt {
                1
            } else {
                2
            }
        } else if crate::lan_dns::is_private_lan_ipv4(ip) {
            // CGNAT 100.64.0.0/10 (e.g. Tailscale)
            3
        } else if !is_virt {
            4
        } else {
            5
        };
        if best.map_or(true, |(best_tier, _)| tier < best_tier) {
            best = Some((tier, ip));
        }
    }
    best.map(|(_, ip)| ip).unwrap_or(Ipv4Addr::LOCALHOST)
}

/// Detect the host's primary non-loopback LAN IPv4 address.
pub fn detect_lan_ipv4() -> Ipv4Addr {
    if let Ok(ifaces) = NetworkInterface::show() {
        let mut pairs = Vec::new();
        for iface in &ifaces {
            for addr in &iface.addr {
                if let Addr::V4(v4) = addr {
                    pairs.push((iface.name.as_str(), v4.ip));
                }
            }
        }
        return select_preferred_lan_ipv4(pairs);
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
    session_epoch: AtomicU64,
    active_session_id: AtomicU64,
    active_role: Mutex<RemoteRole>,
    active_display_id: AtomicU32,
    preferred_codec: Mutex<VideoCodec>,
    force_idr: AtomicBool,
    displays: Mutex<Vec<DisplayInfo>>,
    active_p0: Mutex<Option<tokio::sync::mpsc::Sender<ControlMessage>>>,
    active_pty_tx: ActivePtyTx,
    pressed_keys: Mutex<HashSet<u16>>,
    pressed_buttons: Mutex<Vec<PointerButtonKind>>,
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
            PTY_DISCONNECT_GRACE,
        ));
        let preferred = cfg.preferred_display_id.unwrap_or(0);
        let bridge = Arc::new(Self {
            cfg,
            hid: PlatformHidInjector::new(),
            pty,
            session_epoch: AtomicU64::new(0),
            active_session_id: AtomicU64::new(0),
            active_role: Mutex::new(RemoteRole::ViewOnly),
            active_display_id: AtomicU32::new(preferred),
            preferred_codec: Mutex::new(VideoCodec::H264),
            force_idr: AtomicBool::new(true),
            displays: Mutex::new(Vec::new()),
            active_p0: Mutex::new(None),
            active_pty_tx: Arc::new(Mutex::new(None)),
            pressed_keys: Mutex::new(HashSet::new()),
            pressed_buttons: Mutex::new(Vec::new()),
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

    /// Release every tracked pressed key and pointer button so downgrades or
    /// unexpected disconnects can never leave stuck modifiers or mouse buttons.
    pub fn release_all_pressed_hid(&self) {
        let keys: Vec<u16> = self
            .pressed_keys
            .lock()
            .map(|mut s| s.drain().collect())
            .unwrap_or_default();
        let buttons: Vec<PointerButtonKind> = self
            .pressed_buttons
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default();
        if keys.is_empty() && buttons.is_empty() {
            return;
        }
        let displays = self
            .displays
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default();
        for hid_usage in keys {
            let _ = self.hid.inject(
                &HidEvent::KeyEvent {
                    hid_usage,
                    modifiers: 0,
                    pressed: false,
                },
                &displays,
            );
        }
        for button in buttons {
            let _ = self.hid.inject(
                &HidEvent::PointerButton {
                    button,
                    pressed: false,
                },
                &displays,
            );
        }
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

    /// Attach an authenticated browser session, bumping `session_epoch` to
    /// supersede any stale screen loop and reusing any live PTY within the 60s grace period.
    pub fn attach_session(self: &Arc<Self>, channels: WebSessionChannels) {
        let epoch = self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        self.active_session_id
            .store(channels.session_id, Ordering::SeqCst);
        self.release_all_pressed_hid();

        if let Ok(mut guard) = self.active_p0.lock() {
            *guard = Some(channels.p0_control_tx.clone());
        }
        if let Ok(mut guard) = self.active_pty_tx.lock() {
            *guard = Some(channels.p1_pty_tx.clone());
        }
        if let Ok(mut r) = self.active_role.lock() {
            *r = RemoteRole::ViewOnly;
        }
        self.force_idr.store(true, Ordering::SeqCst);

        // Reuse existing shell if browser reconnected within the 60s grace period.
        self.pty.on_transport_reconnected();
        if self.pty.active_count() == 0 {
            match self.pty.open_session(&PtySpawnConfig::default()) {
                Ok((sid, mut stdout_rx)) => {
                    info!("spawned PTY session #{sid}");
                    let sink_slot = self.active_pty_tx.clone();
                    tokio::spawn(async move {
                        while let Some(chunk) = stdout_rx.recv().await {
                            let tx_opt = sink_slot.lock().ok().and_then(|g| g.clone());
                            if let Some(tx) = tx_opt {
                                let _ = tx.send((sid, chunk)).await;
                            }
                        }
                        info!("PTY session #{sid} stdout stream ended");
                    });
                }
                Err(e) => warn!("failed to spawn PTY session: {e}"),
            }
        } else {
            info!("reattached browser to existing live PTY session(s)");
        }

        if !self.cfg.no_screen {
            let bridge = self.clone();
            let p0_tx = channels.p0_control_tx.clone();
            let video_slot = channels.p2_video_slot.clone();
            tokio::task::spawn_blocking(move || {
                bridge.run_screen_loop(epoch, p0_tx, video_slot);
            });
        }
    }

    #[cfg(target_os = "macos")]
    fn run_screen_loop(
        &self,
        epoch: u64,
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
        let mut enc_dims: Option<(u32, u32)> = None;
        let mut last_hash: Option<u64> = None;
        let mut last_sent = Instant::now() - Duration::from_secs(1);
        let mut consecutive_capture_errors: u32 = 0;

        while !p0_tx.is_closed() && self.session_epoch.load(Ordering::SeqCst) == epoch {
            let tick_start = Instant::now();
            let display_id = self.active_display_id.load(Ordering::Relaxed);
            let desired_codec = self
                .preferred_codec
                .lock()
                .map(|c| *c)
                .unwrap_or(VideoCodec::H264);

            match backend.capture_frame(display_id) {
                Ok(frame) => {
                    consecutive_capture_errors = 0;
                    let dims = (frame.width, frame.height);
                    let need_rebuild = encoder.is_none()
                        || active_codec != desired_codec
                        || enc_dims != Some(dims);
                    let mut force_idr = self.force_idr.swap(false, Ordering::SeqCst) || need_rebuild;

                    let is_static = last_hash == Some(frame.content_hash);
                    if is_static && !force_idr && last_sent.elapsed() < Duration::from_millis(500) {
                        std::thread::sleep(frame_interval);
                        continue;
                    }
                    last_hash = Some(frame.content_hash);

                    if need_rebuild {
                        active_codec = desired_codec;
                        enc_dims = Some(dims);
                        force_idr = true;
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
                                warn!("VideoToolbox encode error: {e}; rebuilding encoder");
                                encoder = None;
                                self.force_idr.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                }
                Err(ScreenError::Permission { code, message }) => {
                    warn!("screen capture permission error ({code:?}): {message}");
                    let _ = p0_tx.blocking_send(ControlMessage::Error { code, message });
                    return;
                }
                Err(e) => {
                    // Transient capture failure (e.g. lock screen, display sleep, mode switch):
                    // back off and retry instead of permanently terminating the stream.
                    consecutive_capture_errors = consecutive_capture_errors.saturating_add(1);
                    warn!("transient screen capture error #{consecutive_capture_errors}: {e}");
                    if consecutive_capture_errors == 5 {
                        let _ = p0_tx.blocking_send(ControlMessage::Error {
                            code: RemoteErrorCode::HardwareEncoderUnavailable,
                            message: format!("Transient display capture issue (retrying): {e}"),
                        });
                    }
                    let backoff_ms = (100 * u64::from(consecutive_capture_errors.min(10))).min(1000);
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                    continue;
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
        _epoch: u64,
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
                } else {
                    // Release any held keys/buttons immediately on downgrade to ViewOnly.
                    self.release_all_pressed_hid();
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
                self.release_all_pressed_hid();
                if reason == "user_closed" {
                    self.pty.terminate_all();
                }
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
        match &evt {
            HidEvent::KeyEvent {
                hid_usage, pressed, ..
            } => {
                if let Ok(mut keys) = self.pressed_keys.lock() {
                    if *pressed {
                        keys.insert(*hid_usage);
                    } else {
                        keys.remove(hid_usage);
                    }
                }
            }
            HidEvent::PointerButton { button, pressed } => {
                if let Ok(mut btns) = self.pressed_buttons.lock() {
                    if *pressed {
                        if !btns.contains(button) {
                            btns.push(*button);
                        }
                    } else {
                        btns.retain(|b| b != button);
                    }
                }
            }
            _ => {}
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

    fn on_session_disconnected(&self, session_id: u64) {
        // Ignore stale disconnect callbacks from superseded connections (ABA guard).
        if self.active_session_id.load(Ordering::SeqCst) != session_id {
            return;
        }
        self.release_all_pressed_hid();
        if let Ok(mut r) = self.active_role.lock() {
            *r = RemoteRole::ViewOnly;
        }
        if let Ok(mut p0) = self.active_p0.lock() {
            *p0 = None;
        }
        if let Ok(mut sink) = self.active_pty_tx.lock() {
            *sink = None;
        }
        // Start the 60s PTY grace period instead of immediately killing the shell.
        self.pty.on_transport_disconnected();
        let pty_mgr = self.pty.clone();
        tokio::spawn(async move {
            tokio::time::sleep(PTY_DISCONNECT_GRACE + Duration::from_secs(1)).await;
            let reaped = pty_mgr.reap_expired();
            if !reaped.is_empty() {
                info!("reaped expired PTY session(s) after grace period: {reaped:?}");
            }
        });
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

    #[test]
    fn select_preferred_lan_ipv4_skips_fake_ip_and_virtual_ifaces() {
        let picked = select_preferred_lan_ipv4([
            ("lo0", Ipv4Addr::new(127, 0, 0, 1)),
            ("utun5", Ipv4Addr::new(198, 18, 0, 1)),
            ("feth2812", Ipv4Addr::new(10, 233, 138, 167)),
            ("utun4", Ipv4Addr::new(100, 66, 238, 121)),
            ("en1", Ipv4Addr::new(192, 168, 2, 217)),
        ]);
        assert_eq!(picked, Ipv4Addr::new(192, 168, 2, 217));

        let cgnat_only = select_preferred_lan_ipv4([
            ("utun5", Ipv4Addr::new(198, 18, 0, 1)),
            ("utun4", Ipv4Addr::new(100, 66, 238, 121)),
        ]);
        assert_eq!(cgnat_only, Ipv4Addr::new(100, 66, 238, 121));
    }
}
