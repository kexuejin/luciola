//! Native Luciola `MuxSession` desktop host driver for Firefly, Tenon, and
//! `luciola-remote-uniffi` mobile controllers.
//!
//! Runs directly over an encrypted Luciola `MuxSession` (TCP Noise + P0/P1
//! streams + P2 Drop-Oldest media datagrams) with zero browser or TLS certificate
//! dependency, while preserving every fail-closed safety guarantee:
//! - `TrustLevel::Full` gate and `ViewOnly` default
//! - `session_epoch` ABA guard across concurrent reconnects
//! - HID pressed-key / mouse-button tracking with full release on downgrade or disconnect
//! - 60-second PTY reconnect grace period (`PtyHostManager`)
//! - Resolution hot-rebuild, transient capture backoff, and `AdaptiveVideoController`

use crate::{
    recv_control, recv_hid, send_control, to_video_link_sample, RemoteError, RemoteHostSession,
};
use luciola_remote_proto::{
    AdaptiveVideoController, ControlMessage, DisplayInfo, HidEvent, PointerButtonKind, PtyMessage,
    RemoteCapability, RemoteChannel, RemoteErrorCode, RemoteRole, SessionPolicy, TrustLevel,
    VideoCodec, VideoFrameFragmenter, FLAG_CHROMA_444, FLAG_KEYFRAME,
};
use luciola_tunnel::{MuxSession, StreamPriority};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{info, warn};

#[cfg(feature = "hid")]
use luciola_remote_hid::{HidInjector, HidPermissionStatus, PlatformHidInjector};
#[cfg(feature = "pty")]
use luciola_remote_pty::{
    read_pty_frame, write_pty_frame, PortablePtyBackend, PtyHostManager, PtySpawnConfig,
};
#[cfg(all(feature = "screen", target_os = "macos"))]
use luciola_remote_screen::{
    has_screen_recording_permission, MacOsScreenCaptureBackend, MacOsVideoToolboxEncoder,
    ScreenCaptureBackend, ScreenError, VideoEncoder,
};

/// Media datagram channel ID used for P2 fragmented video frames.
pub const NATIVE_VIDEO_MEDIA_CHANNEL_ID: u32 = 1;

/// Configuration for [`NativeRemoteHost`].
#[derive(Debug, Clone)]
pub struct NativeRemoteHostConfig {
    /// Fail-closed session policy (`TrustLevel::Full`, opt-in switches, initial role).
    pub policy: SessionPolicy,
    /// Target capture frame rate (`1..=60`).
    pub target_fps: u8,
    /// Optional preferred display ID (e.g., a virtual display).
    pub preferred_display_id: Option<u32>,
    /// Maximum payload bytes per fragmented video media datagram (default `1150`).
    pub mtu_payload: usize,
    /// Grace period before reaping orphaned PTY shells after disconnect (default 60s).
    pub pty_disconnect_grace: Duration,
    /// Optional explicit shell executable for spawned PTY sessions.
    pub pty_shell: Option<String>,
    /// Disable OS screen capture (e.g., terminal-only mode or custom video feeder).
    pub no_screen: bool,
}

impl Default for NativeRemoteHostConfig {
    fn default() -> Self {
        Self {
            policy: SessionPolicy::default(),
            target_fps: 30,
            preferred_display_id: None,
            mtu_payload: 1150,
            pty_disconnect_grace: Duration::from_secs(60),
            pty_shell: None,
            no_screen: false,
        }
    }
}

/// Handle returned by [`NativeRemoteHost::serve_session`] for desktop host UIs
/// (Firefly / Tenon banners) to inspect status, downgrade to `ViewOnly`, or kick.
#[derive(Clone)]
pub struct NativeHostControlHandle {
    host: Arc<NativeRemoteHost>,
}

impl NativeHostControlHandle {
    /// Current active permission role (`ViewOnly` or `Interactive`).
    pub fn active_role(&self) -> RemoteRole {
        self.host.active_role()
    }

    /// Immediately downgrade the active session to `ViewOnly`, release all held HID
    /// keys/buttons, and notify the controller over P0 Control.
    pub fn downgrade_to_view_only(&self) {
        self.host.downgrade_to_view_only();
    }

    /// Push a single encoded video access unit over the active session's P2 media
    /// datagram lane (useful for external encoders or deterministic E2E tests).
    #[allow(clippy::too_many_arguments)]
    pub fn send_video_access_unit(
        &self,
        mux: &MuxSession,
        display_id: u32,
        frame_id: u32,
        pts_us: u64,
        codec: VideoCodec,
        is_keyframe: bool,
        is_chroma_444: bool,
        nal_bytes: &[u8],
    ) -> Result<usize, RemoteError> {
        let mut flags = 0u8;
        if is_keyframe {
            flags |= FLAG_KEYFRAME;
        }
        if is_chroma_444 {
            flags |= FLAG_CHROMA_444;
        }
        let frag = VideoFrameFragmenter::new(self.host.cfg.mtu_payload);
        let packets = frag.fragment(display_id, frame_id, pts_us, codec, flags, nal_bytes)?;
        let mut dropped = 0usize;
        for pkt in packets {
            dropped += mux.send_media_datagram(NATIVE_VIDEO_MEDIA_CHANNEL_ID, &pkt, is_keyframe)?;
        }
        Ok(dropped)
    }

    /// Immediately terminate all managed PTY sessions (e.g., on host shutdown).
    pub fn terminate_all_pty(&self) {
        #[cfg(feature = "pty")]
        self.host.pty.terminate_all();
    }
}

type PtyTxSlot = Arc<Mutex<Option<mpsc::Sender<(u32, Vec<u8>)>>>>;

/// Reusable native Luciola `MuxSession` desktop host bridge.
pub struct NativeRemoteHost {
    cfg: NativeRemoteHostConfig,
    #[cfg(feature = "hid")]
    hid: PlatformHidInjector,
    #[cfg(feature = "pty")]
    pty: Arc<PtyHostManager>,
    session_epoch: AtomicU64,
    active_role: Mutex<RemoteRole>,
    active_display_id: AtomicU32,
    preferred_codec: Mutex<VideoCodec>,
    force_idr: AtomicBool,
    displays: Mutex<Vec<DisplayInfo>>,
    active_p0: Mutex<Option<mpsc::Sender<ControlMessage>>>,
    #[cfg(feature = "pty")]
    active_pty_tx: PtyTxSlot,
    pressed_keys: Mutex<HashSet<u16>>,
    pressed_buttons: Mutex<Vec<PointerButtonKind>>,
}

impl NativeRemoteHost {
    /// Construct a new native desktop host with fail-closed defaults.
    pub fn new(cfg: NativeRemoteHostConfig) -> Arc<Self> {
        #[cfg(feature = "pty")]
        let pty = Arc::new(PtyHostManager::new(
            Arc::new(PortablePtyBackend),
            cfg.pty_disconnect_grace,
        ));
        let preferred = cfg.preferred_display_id.unwrap_or(0);
        let host = Arc::new(Self {
            cfg,
            #[cfg(feature = "hid")]
            hid: PlatformHidInjector::new(),
            #[cfg(feature = "pty")]
            pty,
            session_epoch: AtomicU64::new(0),
            active_role: Mutex::new(RemoteRole::ViewOnly),
            active_display_id: AtomicU32::new(preferred),
            preferred_codec: Mutex::new(VideoCodec::H264),
            force_idr: AtomicBool::new(true),
            displays: Mutex::new(Vec::new()),
            active_p0: Mutex::new(None),
            #[cfg(feature = "pty")]
            active_pty_tx: Arc::new(Mutex::new(None)),
            pressed_keys: Mutex::new(HashSet::new()),
            pressed_buttons: Mutex::new(Vec::new()),
        });
        host.refresh_displays();
        host
    }

    /// Return the current active permission role.
    pub fn active_role(&self) -> RemoteRole {
        self.active_role
            .lock()
            .map(|r| *r)
            .unwrap_or(RemoteRole::ViewOnly)
    }

    /// Refresh the local display list from the OS (or keep existing injected displays).
    pub fn refresh_displays(&self) -> Vec<DisplayInfo> {
        #[cfg(all(feature = "screen", target_os = "macos"))]
        let list = MacOsScreenCaptureBackend::new()
            .list_displays()
            .unwrap_or_default();
        #[cfg(not(all(feature = "screen", target_os = "macos")))]
        let list: Vec<DisplayInfo> = self
            .displays
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default();

        if !list.is_empty() {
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
        }
        list
    }

    /// Override the advertised display list (for virtual displays or deterministic tests).
    pub fn set_displays(&self, list: Vec<DisplayInfo>) {
        if let Some(first) = list.first() {
            if self.active_display_id.load(Ordering::Relaxed) == 0 {
                self.active_display_id
                    .store(first.display_id, Ordering::Relaxed);
            }
        }
        if let Ok(mut guard) = self.displays.lock() {
            *guard = list;
        }
    }

    /// Release every tracked pressed key and pointer button so downgrades or
    /// disconnects never leave stuck modifiers or mouse buttons.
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
        #[cfg(feature = "hid")]
        {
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
    }

    /// Downgrade active session to `ViewOnly`, release held HID inputs, and notify controller.
    pub fn downgrade_to_view_only(&self) {
        self.release_all_pressed_hid();
        if let Ok(mut r) = self.active_role.lock() {
            *r = RemoteRole::ViewOnly;
        }
        self.send_p0(ControlMessage::SetRole {
            role: RemoteRole::ViewOnly,
        });
    }

    /// Number of currently tracked pressed HID keys (exposed for verification).
    pub fn pressed_key_count(&self) -> usize {
        self.pressed_keys.lock().map(|s| s.len()).unwrap_or(0)
    }

    fn send_p0(&self, msg: ControlMessage) {
        if let Ok(guard) = self.active_p0.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.try_send(msg);
            }
        }
    }

    fn local_capabilities(&self) -> Vec<RemoteCapability> {
        let mut caps = Vec::new();
        if self.cfg.policy.allow_remote_pty {
            caps.push(RemoteCapability::RemotePtyV1);
        }
        if self.cfg.policy.allow_remote_hid {
            caps.push(RemoteCapability::RemoteHidV1);
        }
        if self.cfg.policy.allow_remote_screen && !self.cfg.no_screen {
            caps.push(RemoteCapability::RemoteScreenV1);
            caps.push(RemoteCapability::RemoteHevcV1);
        }
        caps
    }

    /// Serve one authenticated Luciola `MuxSession` until disconnect or shutdown.
    ///
    /// Enforces `TrustLevel::Full` before accepting any remote channels, routes
    /// `Control`, `Hid`, and `Pty` sub-channels, streams adaptive fragmented video
    /// over P2 media datagrams, and cleans up safely via `session_epoch`.
    pub fn serve_session(
        self: &Arc<Self>,
        mux: MuxSession,
        peer_trust: TrustLevel,
    ) -> Result<(NativeHostControlHandle, tokio::task::JoinHandle<()>), RemoteError> {
        let displays = self.refresh_displays();
        let host_session = RemoteHostSession::new(
            self.cfg.policy.clone(),
            peer_trust,
            self.local_capabilities(),
            displays,
        )?;
        let host_session = Arc::new(Mutex::new(host_session));

        let epoch = self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        self.release_all_pressed_hid();
        if let Ok(mut r) = self.active_role.lock() {
            *r = self.cfg.policy.initial_role;
        }
        self.force_idr.store(true, Ordering::SeqCst);

        let (p0_tx, p0_rx) = mpsc::channel::<ControlMessage>(128);
        if let Ok(mut guard) = self.active_p0.lock() {
            *guard = Some(p0_tx.clone());
        }

        #[cfg(feature = "pty")]
        let pty_enabled = self.cfg.policy.allow_remote_pty;
        #[cfg(feature = "pty")]
        if pty_enabled {
            self.pty.on_transport_reconnected();
        }

        // Start OS screen streaming loop if enabled.
        if self.cfg.policy.allow_remote_screen && !self.cfg.no_screen {
            let host_bg = self.clone();
            let mux_bg = mux.clone();
            let p0_bg = p0_tx.clone();
            tokio::task::spawn_blocking(move || {
                host_bg.run_screen_loop(epoch, mux_bg, p0_bg);
            });
        }

        let host = self.clone();
        let join = tokio::spawn(async move {
            let mut p0_rx_opt = Some(p0_rx);
            while let Ok(req) = mux.accept_open().await {
                let port = req.target.port;
                if port == RemoteChannel::Control.mux_port() {
                    if let Ok(mut stream) = req.grant().await {
                        stream.set_priority(StreamPriority::P0Critical);
                        let (mut r_half, mut w_half) = tokio::io::split(stream);
                        if let Some(mut rx) = p0_rx_opt.take() {
                            tokio::spawn(async move {
                                while let Some(msg) = rx.recv().await {
                                    if send_control(&mut w_half, &msg).await.is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                        let host_c = host.clone();
                        let sess_c = host_session.clone();
                        tokio::spawn(async move {
                            while let Ok(Some(msg)) = recv_control(&mut r_half).await {
                                host_c.handle_inbound_control(&sess_c, msg);
                            }
                        });
                    }
                } else if port == RemoteChannel::Hid.mux_port() {
                    if let Ok(mut stream) = req.grant().await {
                        stream.set_priority(StreamPriority::P0Critical);
                        let host_h = host.clone();
                        tokio::spawn(async move {
                            while let Ok(Some(evt)) = recv_hid(&mut stream).await {
                                host_h.handle_inbound_hid(evt);
                            }
                        });
                    }
                } else if port == RemoteChannel::Pty.mux_port() {
                    #[cfg(feature = "pty")]
                    if pty_enabled {
                        if let Ok(mut stream) = req.grant().await {
                            stream.set_priority(StreamPriority::P1Interactive);
                            let (mut pty_r, mut pty_w) = tokio::io::split(stream);
                            let (out_tx, mut out_rx) = mpsc::channel::<(u32, Vec<u8>)>(256);
                            if let Ok(mut slot) = host.active_pty_tx.lock() {
                                *slot = Some(out_tx);
                            }

                            if host.pty.active_count() == 0 {
                                let cfg = PtySpawnConfig {
                                    cols: 80,
                                    rows: 24,
                                    shell: host.cfg.pty_shell.clone(),
                                    cwd: None,
                                };
                                match host.pty.open_session(&cfg) {
                                    Ok((sid, mut stdout_rx)) => {
                                        info!("native host spawned PTY session #{sid}");
                                        let sink_slot = host.active_pty_tx.clone();
                                        tokio::spawn(async move {
                                            while let Some(chunk) = stdout_rx.recv().await {
                                                let tx_opt =
                                                    sink_slot.lock().ok().and_then(|g| g.clone());
                                                if let Some(tx) = tx_opt {
                                                    let _ = tx.send((sid, chunk)).await;
                                                }
                                            }
                                        });
                                    }
                                    Err(e) => warn!("native host failed to spawn PTY: {e}"),
                                }
                            }

                            tokio::spawn(async move {
                                while let Some((sid, bytes)) = out_rx.recv().await {
                                    if write_pty_frame(
                                        &mut pty_w,
                                        &PtyMessage::Data {
                                            session_id: sid,
                                            bytes,
                                        },
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            });

                            let host_p = host.clone();
                            tokio::spawn(async move {
                                while let Ok(Some(msg)) = read_pty_frame(&mut pty_r).await {
                                    let _ = host_p.pty.handle_message(&msg);
                                }
                            });
                        }
                    } else {
                        let _ = req
                            .deny(3, Some("remote PTY disabled by host policy".into()))
                            .await;
                    }
                    #[cfg(not(feature = "pty"))]
                    {
                        let _ = req
                            .deny(3, Some("remote PTY feature not compiled".into()))
                            .await;
                    }
                } else {
                    let _ = req
                        .deny(3, Some("unknown remote channel port".into()))
                        .await;
                }
            }

            // Session ended: guard cleanup with epoch so stale disconnects never clobber a newer session.
            if host.session_epoch.load(Ordering::SeqCst) == epoch {
                host.release_all_pressed_hid();
                if let Ok(mut r) = host.active_role.lock() {
                    *r = RemoteRole::ViewOnly;
                }
                if let Ok(mut p0) = host.active_p0.lock() {
                    *p0 = None;
                }
                #[cfg(feature = "pty")]
                {
                    if let Ok(mut slot) = host.active_pty_tx.lock() {
                        *slot = None;
                    }
                    host.pty.on_transport_disconnected();
                    let pty_mgr = host.pty.clone();
                    let grace = host.cfg.pty_disconnect_grace;
                    tokio::spawn(async move {
                        tokio::time::sleep(grace + Duration::from_millis(200)).await;
                        let reaped = pty_mgr.reap_expired();
                        if !reaped.is_empty() {
                            info!("native host reaped expired PTY session(s): {reaped:?}");
                        }
                    });
                }
            }
        });

        Ok((NativeHostControlHandle { host: self.clone() }, join))
    }

    fn handle_inbound_control(&self, session: &Arc<Mutex<RemoteHostSession>>, msg: ControlMessage) {
        match msg {
            ControlMessage::Hello(hello) => {
                let ack = session
                    .lock()
                    .ok()
                    .and_then(|mut s| s.handle_control(ControlMessage::Hello(hello)));
                if let Some(ControlMessage::HelloAck {
                    negotiated,
                    active_role,
                    displays,
                }) = ack
                {
                    if let Ok(mut codec) = self.preferred_codec.lock() {
                        *codec = if negotiated.contains(&RemoteCapability::RemoteHevcV1) {
                            VideoCodec::Hevc
                        } else {
                            VideoCodec::H264
                        };
                    }
                    if let Ok(mut r) = self.active_role.lock() {
                        *r = active_role;
                    }
                    self.force_idr.store(true, Ordering::SeqCst);
                    self.send_p0(ControlMessage::HelloAck {
                        negotiated,
                        active_role,
                        displays,
                    });
                }
            }
            ControlMessage::SetRole { role } => {
                if role == RemoteRole::Interactive {
                    #[cfg(feature = "hid")]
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
                    self.release_all_pressed_hid();
                }
                let reply = session
                    .lock()
                    .ok()
                    .and_then(|mut s| s.handle_control(ControlMessage::SetRole { role }));
                if let Some(reply_msg) = reply {
                    if let ControlMessage::SetRole { role: granted } = &reply_msg {
                        if let Ok(mut r) = self.active_role.lock() {
                            *r = *granted;
                        }
                    }
                    self.send_p0(reply_msg);
                }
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
                info!("native remote controller disconnected: {reason}");
                self.release_all_pressed_hid();
                if reason == "user_closed" {
                    #[cfg(feature = "pty")]
                    self.pty.terminate_all();
                }
            }
            _ => {}
        }
    }

    fn handle_inbound_hid(&self, evt: HidEvent) {
        if self.active_role() != RemoteRole::Interactive {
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
        #[cfg(feature = "hid")]
        {
            let displays = self
                .displays
                .lock()
                .map(|d| d.clone())
                .unwrap_or_default();
            if let Err(e) = self.hid.inject(&evt, &displays) {
                warn!("native HID inject failed: {e}");
            }
        }
    }

    #[cfg(all(feature = "screen", target_os = "macos"))]
    fn run_screen_loop(
        &self,
        epoch: u64,
        mux: MuxSession,
        p0_tx: mpsc::Sender<ControlMessage>,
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
        let frag = VideoFrameFragmenter::new(self.cfg.mtu_payload);
        let mut adaptive = AdaptiveVideoController::default();
        let mut encoder: Option<MacOsVideoToolboxEncoder> = None;
        let mut active_codec = VideoCodec::H264;
        let mut enc_dims: Option<(u32, u32)> = None;
        let mut frame_id: u32 = 0;
        let mut last_hash: Option<u64> = None;
        let mut last_sent = Instant::now() - Duration::from_secs(1);
        let mut consecutive_errors: u32 = 0;

        while !p0_tx.is_closed() && self.session_epoch.load(Ordering::SeqCst) == epoch {
            let tick_start = Instant::now();
            let target = adaptive.update(to_video_link_sample(mux.link_metrics()), false);
            let effective_fps = self.cfg.target_fps.min(target.target_fps).max(1);
            let frame_interval = Duration::from_millis((1000 / u64::from(effective_fps)).max(16));

            let display_id = self.active_display_id.load(Ordering::Relaxed);
            let desired_codec = self
                .preferred_codec
                .lock()
                .map(|c| *c)
                .unwrap_or(VideoCodec::H264);

            match backend.capture_frame(display_id) {
                Ok(frame) => {
                    consecutive_errors = 0;
                    let dims = (frame.width, frame.height);
                    let need_rebuild = encoder.is_none()
                        || active_codec != desired_codec
                        || enc_dims != Some(dims);
                    let mut force_idr =
                        self.force_idr.swap(false, Ordering::SeqCst) || need_rebuild;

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
                            Ok(enc) => encoder = Some(enc),
                            Err(e) => {
                                warn!("native VideoToolbox init failed: {e}");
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
                                frame_id = frame_id.wrapping_add(1);
                                let mut flags = 0u8;
                                if au.is_keyframe {
                                    flags |= FLAG_KEYFRAME;
                                }
                                if au.chroma_444 {
                                    flags |= FLAG_CHROMA_444;
                                }
                                if let Ok(pkts) = frag.fragment(
                                    au.display_id,
                                    frame_id,
                                    au.pts_us,
                                    au.codec,
                                    flags,
                                    &au.nal_bytes,
                                ) {
                                    let mut dropped = 0usize;
                                    for pkt in pkts {
                                        match mux.send_media_datagram(
                                            NATIVE_VIDEO_MEDIA_CHANNEL_ID,
                                            &pkt,
                                            au.is_keyframe,
                                        ) {
                                            Ok(d) => dropped += d,
                                            Err(_) => return,
                                        }
                                    }
                                    last_sent = Instant::now();
                                    if dropped > 0 {
                                        self.force_idr.store(true, Ordering::SeqCst);
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("native VideoToolbox encode error: {e}; rebuilding");
                                encoder = None;
                                self.force_idr.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                }
                Err(ScreenError::Permission { code, message }) => {
                    let _ = p0_tx.blocking_send(ControlMessage::Error { code, message });
                    return;
                }
                Err(e) => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    warn!("transient native screen capture error #{consecutive_errors}: {e}");
                    let backoff_ms = (100 * u64::from(consecutive_errors.min(10))).min(1000);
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

    #[cfg(not(all(feature = "screen", target_os = "macos")))]
    fn run_screen_loop(
        &self,
        _epoch: u64,
        _mux: MuxSession,
        p0_tx: mpsc::Sender<ControlMessage>,
    ) {
        let _ = p0_tx.blocking_send(ControlMessage::Error {
            code: RemoteErrorCode::HardwareEncoderUnavailable,
            message: "Native screen capture is currently implemented on macOS only".into(),
        });
    }
}
