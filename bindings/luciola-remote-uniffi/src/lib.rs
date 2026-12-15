//! Standalone mobile controller UniFFI bindings for Android (Kotlin) and iOS (Swift).
//!
//! Deliberately decoupled from `bindings/luciola-uniffi` so lightweight network
//! consumers pay zero binary size or OS permission overhead.
//!
//! Mobile clients act strictly as **controllers**: Rust handles protocol
//! signaling, PTY framing, HID encoding, video fragment reassembly, and
//! Annex-B → AVCC/HVCC NAL extraction, then hands decoded access units directly
//! to native hardware decoders (`MediaCodec` on Android, `VideoToolbox` /
//! `AVSampleBufferDisplayLayer` on iOS).

mod client;
mod nal;

pub use client::{
    derive_ed25519_fingerprint, derive_ed25519_pubkey_hex, NativeRemoteClient,
};
pub use nal::{parse_annex_b_access_unit, FfiParsedVideoUnit};

use luciola_remote_proto::{
    decode_control, decode_pty, encode_control, encode_hid, encode_pty, ControlMessage,
    DisplayInfo, HidEvent, PointerButtonKind, PtyMessage, RemoteCapability, RemoteHello,
    RemoteRole, VideoCodec, VideoFrameReassembler, FLAG_CHROMA_444, FLAG_KEYFRAME,
};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

uniffi::setup_scaffolding!();

pub(crate) const MAX_CONTROL_FRAME_BYTES: usize = 256 * 1024;
pub(crate) const MAX_PTY_FRAME_BYTES: usize = 1024 * 1024;

/// FFI-safe error surfaced to Android/iOS controllers.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RemoteFfiError {
    #[error("invalid argument: {reason}")]
    InvalidArgument { reason: String },
    #[error("connection failed: {reason}")]
    ConnectionFailed { reason: String },
    #[error("protocol error: {reason}")]
    Protocol { reason: String },
    #[error("session closed")]
    SessionClosed,
}

/// FFI-safe permission role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRemoteRole {
    ViewOnly,
    Interactive,
}

impl From<FfiRemoteRole> for RemoteRole {
    fn from(r: FfiRemoteRole) -> Self {
        match r {
            FfiRemoteRole::ViewOnly => RemoteRole::ViewOnly,
            FfiRemoteRole::Interactive => RemoteRole::Interactive,
        }
    }
}

impl From<RemoteRole> for FfiRemoteRole {
    fn from(r: RemoteRole) -> Self {
        match r {
            RemoteRole::ViewOnly => FfiRemoteRole::ViewOnly,
            RemoteRole::Interactive => FfiRemoteRole::Interactive,
        }
    }
}

/// FFI-safe video codec identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiVideoCodec {
    H264,
    Hevc,
}

impl From<VideoCodec> for FfiVideoCodec {
    fn from(c: VideoCodec) -> Self {
        match c {
            VideoCodec::H264 => FfiVideoCodec::H264,
            VideoCodec::Hevc => FfiVideoCodec::Hevc,
        }
    }
}

/// FFI-safe host display descriptor.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDisplayInfo {
    pub display_id: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub scale_permille: u32,
    pub is_primary: bool,
}

impl From<DisplayInfo> for FfiDisplayInfo {
    fn from(d: DisplayInfo) -> Self {
        Self {
            display_id: d.display_id,
            name: d.name,
            width: d.width,
            height: d.height,
            scale_permille: d.scale_permille,
            is_primary: d.is_primary,
        }
    }
}

/// Complete reassembled video access unit ready for zero-copy Android `MediaCodec`
/// (`nal_bytes`) or iOS `AVSampleBufferDisplayLayer` (`avcc_sample_bytes` + `vps`/`sps`/`pps`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiVideoAccessUnit {
    pub display_id: u32,
    pub frame_id: u32,
    pub pts_us: u64,
    pub codec: FfiVideoCodec,
    pub is_keyframe: bool,
    pub is_chroma_444: bool,
    /// Raw contiguous Annex-B bytes (preferred by Android `MediaCodec`).
    pub nal_bytes: Vec<u8>,
    /// 4-byte length-prefixed AVCC/HVCC sample payload (preferred by iOS `VideoToolbox`).
    pub avcc_sample_bytes: Vec<u8>,
    /// Extracted HEVC VPS NALs (empty for H.264 or non-keyframe deltas).
    pub vps: Vec<Vec<u8>>,
    /// Extracted SPS NALs (present on keyframes/format changes).
    pub sps: Vec<Vec<u8>>,
    /// Extracted PPS NALs (present on keyframes/format changes).
    pub pps: Vec<Vec<u8>>,
}

/// Typed inbound Control and PTY events delivered to native mobile UI.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRemoteEvent {
    HelloAck {
        negotiated_caps: Vec<String>,
        active_role: FfiRemoteRole,
        displays: Vec<FfiDisplayInfo>,
    },
    DisplayList {
        displays: Vec<FfiDisplayInfo>,
    },
    RoleChanged {
        role: FfiRemoteRole,
    },
    PrivacyBlank {
        enabled: bool,
    },
    HeartbeatPong {
        ts_ms: u64,
    },
    HostError {
        code: String,
        message: String,
    },
    Disconnected {
        reason: String,
    },
    PtyOutput {
        session_id: u32,
        bytes: Vec<u8>,
    },
}

/// Standalone UniFFI helper to parse Annex-B NALs into AVCC/HVCC + parameter sets.
#[uniffi::export]
pub fn parse_video_access_unit(codec: FfiVideoCodec, annex_b: Vec<u8>) -> FfiParsedVideoUnit {
    parse_annex_b_access_unit(codec, &annex_b)
}

/// Callback implemented by Android (`MediaCodec`) and iOS (`VideoToolbox`)
/// to receive reassembled video access units for zero-copy hardware decoding.
#[uniffi::export(callback_interface)]
pub trait VideoAccessUnitCallback: Send + Sync {
    /// Invoked whenever a complete video access unit is reassembled.
    fn on_video_access_unit(&self, unit: FfiVideoAccessUnit);
    /// Invoked when consecutive frame loss triggers a rate-limited PLI request.
    fn on_request_keyframe(&self, display_id: u32);
}

/// Callback implemented by mobile UI to receive decoded Control & PTY events.
#[uniffi::export(callback_interface)]
pub trait RemoteEventCallback: Send + Sync {
    /// Invoked for each inbound Control or PTY event from the host.
    fn on_event(&self, event: FfiRemoteEvent);
}

/// Callback implemented by mobile UI for outbound wire frames (Control, HID, PTY).
#[uniffi::export(callback_interface)]
pub trait RemoteWireSink: Send + Sync {
    /// Send a P0 Control wire frame.
    fn send_control_frame(&self, bytes: Vec<u8>);
    /// Send a P0 HID wire frame.
    fn send_hid_frame(&self, bytes: Vec<u8>);
    /// Send a P1 PTY wire frame.
    fn send_pty_frame(&self, bytes: Vec<u8>);
}

fn capability_name(cap: &RemoteCapability) -> String {
    match cap {
        RemoteCapability::RemotePtyV1 => "remote_pty_v1".into(),
        RemoteCapability::RemoteHidV1 => "remote_hid_v1".into(),
        RemoteCapability::RemoteScreenV1 => "remote_screen_v1".into(),
        RemoteCapability::RemoteAudioV1 => "remote_audio_v1".into(),
        RemoteCapability::RemoteHevcV1 => "remote_hevc_v1".into(),
        RemoteCapability::Remote444V1 => "remote_444_v1".into(),
        RemoteCapability::RemoteMultiDisplayV1 => "remote_multi_display_v1".into(),
    }
}

/// Mobile controller handle managing Control, PTY, HID, and zero-copy video reassembly.
#[derive(uniffi::Object)]
pub struct MobileRemoteController {
    sink: Box<dyn RemoteWireSink>,
    video_cb: Box<dyn VideoAccessUnitCallback>,
    event_cb: Box<dyn RemoteEventCallback>,
    reassembler: Mutex<VideoFrameReassembler>,
    last_display_id: AtomicU32,
}

#[uniffi::export]
impl MobileRemoteController {
    /// Construct a mobile controller bound to platform wire, hardware-decoder, and UI event callbacks.
    #[uniffi::constructor]
    pub fn new(
        sink: Box<dyn RemoteWireSink>,
        video_cb: Box<dyn VideoAccessUnitCallback>,
        event_cb: Box<dyn RemoteEventCallback>,
    ) -> Arc<Self> {
        Arc::new(Self {
            sink,
            video_cb,
            event_cb,
            reassembler: Mutex::new(VideoFrameReassembler::default()),
            last_display_id: AtomicU32::new(0),
        })
    }

    /// Send the initial P0 `Hello` handshake advertising native hardware capabilities.
    pub fn send_hello(
        &self,
        device_name: String,
        supports_hevc: bool,
        supports_444: bool,
        initial_role: FfiRemoteRole,
    ) -> Result<(), RemoteFfiError> {
        let mut capabilities = vec![
            RemoteCapability::RemoteScreenV1,
            RemoteCapability::RemoteHidV1,
            RemoteCapability::RemotePtyV1,
        ];
        if supports_hevc {
            capabilities.push(RemoteCapability::RemoteHevcV1);
        }
        if supports_444 {
            capabilities.push(RemoteCapability::Remote444V1);
        }
        let frame = encode_control(&ControlMessage::Hello(RemoteHello {
            version: 1,
            device_name,
            capabilities,
            role: initial_role.into(),
        }))
        .map_err(|e| RemoteFfiError::Protocol {
            reason: e.to_string(),
        })?;
        self.sink.send_control_frame(frame);
        Ok(())
    }

    /// Feed one inbound framed P0 `ControlMessage` from the Luciola Control stream.
    pub fn push_control_frame(&self, frame_bytes: Vec<u8>) -> Result<(), RemoteFfiError> {
        if frame_bytes.len() > MAX_CONTROL_FRAME_BYTES + 4 {
            return Err(RemoteFfiError::Protocol {
                reason: format!(
                    "control frame {} exceeds limit {MAX_CONTROL_FRAME_BYTES}",
                    frame_bytes.len()
                ),
            });
        }
        let msg = decode_control(&frame_bytes).map_err(|e| RemoteFfiError::Protocol {
            reason: e.to_string(),
        })?;
        let event = match msg {
            ControlMessage::HelloAck {
                negotiated,
                active_role,
                displays,
            } => {
                if let Some(first) = displays.first() {
                    self.last_display_id
                        .store(first.display_id, Ordering::Relaxed);
                }
                Some(FfiRemoteEvent::HelloAck {
                    negotiated_caps: negotiated.iter().map(capability_name).collect(),
                    active_role: active_role.into(),
                    displays: displays.into_iter().map(Into::into).collect(),
                })
            }
            ControlMessage::DisplayList { displays } => {
                if let Some(first) = displays.first() {
                    self.last_display_id
                        .store(first.display_id, Ordering::Relaxed);
                }
                Some(FfiRemoteEvent::DisplayList {
                    displays: displays.into_iter().map(Into::into).collect(),
                })
            }
            ControlMessage::SetRole { role } => {
                Some(FfiRemoteEvent::RoleChanged { role: role.into() })
            }
            ControlMessage::PrivacyBlank { enabled } => {
                Some(FfiRemoteEvent::PrivacyBlank { enabled })
            }
            ControlMessage::Heartbeat { ts_ms } => Some(FfiRemoteEvent::HeartbeatPong { ts_ms }),
            ControlMessage::Error { code, message } => Some(FfiRemoteEvent::HostError {
                code: format!("{code:?}"),
                message,
            }),
            ControlMessage::Disconnect { reason } => Some(FfiRemoteEvent::Disconnected { reason }),
            ControlMessage::Hello(_) | ControlMessage::RequestKeyframe { .. } => None,
        };
        if let Some(ev) = event {
            self.event_cb.on_event(ev);
        }
        Ok(())
    }

    /// Feed one inbound framed P1 `PtyMessage` from the Luciola PTY stream.
    pub fn push_pty_frame(&self, frame_bytes: Vec<u8>) -> Result<(), RemoteFfiError> {
        if frame_bytes.len() > MAX_PTY_FRAME_BYTES + 9 {
            return Err(RemoteFfiError::Protocol {
                reason: format!(
                    "pty frame {} exceeds limit {MAX_PTY_FRAME_BYTES}",
                    frame_bytes.len()
                ),
            });
        }
        let msg = decode_pty(&frame_bytes).map_err(|e| RemoteFfiError::Protocol {
            reason: e.to_string(),
        })?;
        if let PtyMessage::Data { session_id, bytes } = msg {
            self.event_cb
                .on_event(FfiRemoteEvent::PtyOutput { session_id, bytes });
        }
        Ok(())
    }

    /// Feed a raw incoming `Screen` media fragment datagram (`now_ms` = monotonic clock ms).
    pub fn push_screen_fragment(
        &self,
        datagram: Vec<u8>,
        now_ms: u64,
    ) -> Result<(), RemoteFfiError> {
        let mut r = self.reassembler.lock().unwrap();
        let (frame_opt, need_pli) =
            r.push_fragment(&datagram, now_ms)
                .map_err(|e| RemoteFfiError::Protocol {
                    reason: e.to_string(),
                })?;
        drop(r);

        if let Some(frame) = frame_opt {
            self.last_display_id
                .store(frame.display_id, Ordering::Relaxed);
            let codec: FfiVideoCodec = frame.codec.into();
            let parsed = parse_annex_b_access_unit(codec, &frame.nal_bytes);
            let is_keyframe = (frame.flags & FLAG_KEYFRAME) != 0 || parsed.is_idr;
            let is_chroma_444 = (frame.flags & FLAG_CHROMA_444) != 0;
            self.video_cb.on_video_access_unit(FfiVideoAccessUnit {
                display_id: frame.display_id,
                frame_id: frame.frame_id,
                pts_us: frame.pts_us,
                codec,
                is_keyframe,
                is_chroma_444,
                nal_bytes: frame.nal_bytes,
                avcc_sample_bytes: parsed.avcc_sample_bytes,
                vps: parsed.vps,
                sps: parsed.sps,
                pps: parsed.pps,
            });
        } else if need_pli {
            let display_id = self.last_display_id.load(Ordering::Relaxed);
            self.video_cb.on_request_keyframe(display_id);
        }
        Ok(())
    }

    /// Request a role switch (`ViewOnly` / `Interactive`) over P0 Control.
    pub fn request_role(&self, role: FfiRemoteRole) -> Result<(), RemoteFfiError> {
        let frame = encode_control(&ControlMessage::SetRole { role: role.into() }).map_err(
            |e| RemoteFfiError::Protocol {
                reason: e.to_string(),
            },
        )?;
        self.sink.send_control_frame(frame);
        Ok(())
    }

    /// Request an immediate IDR keyframe (PLI) over P0 Control (e.g., on decoder reset).
    pub fn request_keyframe(&self, display_id: u32) -> Result<(), RemoteFfiError> {
        if display_id != 0 {
            self.last_display_id.store(display_id, Ordering::Relaxed);
        }
        let frame = encode_control(&ControlMessage::RequestKeyframe { display_id }).map_err(
            |e| RemoteFfiError::Protocol {
                reason: e.to_string(),
            },
        )?;
        self.sink.send_control_frame(frame);
        Ok(())
    }

    /// Send a P0 Heartbeat ping for RTT telemetry and liveness probing.
    pub fn send_heartbeat(&self, ts_ms: u64) -> Result<(), RemoteFfiError> {
        let frame = encode_control(&ControlMessage::Heartbeat { ts_ms }).map_err(|e| {
            RemoteFfiError::Protocol {
                reason: e.to_string(),
            }
        })?;
        self.sink.send_control_frame(frame);
        Ok(())
    }

    /// Send an explicit P0 `Disconnect` notification (e.g., `"user_closed"`).
    pub fn send_disconnect(&self, reason: String) -> Result<(), RemoteFfiError> {
        let frame = encode_control(&ControlMessage::Disconnect { reason }).map_err(|e| {
            RemoteFfiError::Protocol {
                reason: e.to_string(),
            }
        })?;
        self.sink.send_control_frame(frame);
        Ok(())
    }

    /// Send PTY stdin bytes on P1 Interactive lane.
    pub fn send_pty_input(&self, session_id: u32, bytes: Vec<u8>) {
        let frame = encode_pty(&PtyMessage::Data { session_id, bytes });
        self.sink.send_pty_frame(frame);
    }

    /// Send PTY terminal resize (`cols x rows`) on P1 Interactive lane.
    pub fn send_pty_resize(&self, session_id: u32, cols: u16, rows: u16) {
        let frame = encode_pty(&PtyMessage::Resize {
            session_id,
            cols,
            rows,
        });
        self.sink.send_pty_frame(frame);
    }

    /// Send a POSIX signal (`1`=SIGHUP, `2`=SIGINT/Ctrl-C, `15`=SIGTERM) to a PTY session.
    pub fn send_pty_signal(&self, session_id: u32, signal: u8) {
        let frame = encode_pty(&PtyMessage::Signal { session_id, signal });
        self.sink.send_pty_frame(frame);
    }

    /// Send normalized pointer move (`0..=65535`) on P0 HID lane.
    pub fn send_pointer_move(
        &self,
        display_id: u32,
        x_norm: u16,
        y_norm: u16,
    ) -> Result<(), RemoteFfiError> {
        let frame = encode_hid(&HidEvent::PointerMove {
            display_id,
            x_norm,
            y_norm,
        })
        .map_err(|e| RemoteFfiError::Protocol {
            reason: e.to_string(),
        })?;
        self.sink.send_hid_frame(frame);
        Ok(())
    }

    /// Send relative trackpad movement delta on P0 HID lane.
    pub fn send_pointer_relative(&self, dx: i16, dy: i16) -> Result<(), RemoteFfiError> {
        let frame = encode_hid(&HidEvent::PointerRelative { dx, dy }).map_err(|e| {
            RemoteFfiError::Protocol {
                reason: e.to_string(),
            }
        })?;
        self.sink.send_hid_frame(frame);
        Ok(())
    }

    /// Send mouse button press/release (`0`=Left, `1`=Right, `2`=Middle, `3`=Back, `4`=Forward).
    pub fn send_pointer_button(&self, button: u8, pressed: bool) -> Result<(), RemoteFfiError> {
        let kind = match button {
            0 => PointerButtonKind::Left,
            1 => PointerButtonKind::Right,
            2 => PointerButtonKind::Middle,
            3 => PointerButtonKind::Back,
            4 => PointerButtonKind::Forward,
            _ => {
                return Err(RemoteFfiError::InvalidArgument {
                    reason: format!("unknown pointer button {button}"),
                })
            }
        };
        let frame = encode_hid(&HidEvent::PointerButton {
            button: kind,
            pressed,
        })
        .map_err(|e| RemoteFfiError::Protocol {
            reason: e.to_string(),
        })?;
        self.sink.send_hid_frame(frame);
        Ok(())
    }

    /// Send two-finger / wheel scroll delta on P0 HID lane.
    pub fn send_pointer_scroll(&self, dx: i16, dy: i16) -> Result<(), RemoteFfiError> {
        let frame = encode_hid(&HidEvent::PointerScroll { dx, dy }).map_err(|e| {
            RemoteFfiError::Protocol {
                reason: e.to_string(),
            }
        })?;
        self.sink.send_hid_frame(frame);
        Ok(())
    }

    /// Send USB HID key event (`hid_usage` on Usage Page 0x07).
    pub fn send_key_event(
        &self,
        hid_usage: u16,
        modifiers: u8,
        pressed: bool,
    ) -> Result<(), RemoteFfiError> {
        let frame = encode_hid(&HidEvent::KeyEvent {
            hid_usage,
            modifiers,
            pressed,
        })
        .map_err(|e| RemoteFfiError::Protocol {
            reason: e.to_string(),
        })?;
        self.sink.send_hid_frame(frame);
        Ok(())
    }

    /// Send direct UTF-8 IME text commit (for mobile Chinese/CJK input without per-key simulation).
    pub fn send_text_commit(&self, utf8: String) -> Result<(), RemoteFfiError> {
        let frame = encode_hid(&HidEvent::TextCommit { utf8 }).map_err(|e| {
            RemoteFfiError::Protocol {
                reason: e.to_string(),
            }
        })?;
        self.sink.send_hid_frame(frame);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luciola_remote_proto::{RemoteErrorCode, VideoFrameFragmenter};

    struct TestSink {
        controls: Arc<Mutex<Vec<Vec<u8>>>>,
        hids: Arc<Mutex<Vec<Vec<u8>>>>,
        ptys: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl RemoteWireSink for TestSink {
        fn send_control_frame(&self, bytes: Vec<u8>) {
            self.controls.lock().unwrap().push(bytes);
        }
        fn send_hid_frame(&self, bytes: Vec<u8>) {
            self.hids.lock().unwrap().push(bytes);
        }
        fn send_pty_frame(&self, bytes: Vec<u8>) {
            self.ptys.lock().unwrap().push(bytes);
        }
    }

    struct TestVideoCb {
        units: Arc<Mutex<Vec<FfiVideoAccessUnit>>>,
        plis: Arc<Mutex<Vec<u32>>>,
    }

    impl VideoAccessUnitCallback for TestVideoCb {
        fn on_video_access_unit(&self, unit: FfiVideoAccessUnit) {
            self.units.lock().unwrap().push(unit);
        }
        fn on_request_keyframe(&self, display_id: u32) {
            self.plis.lock().unwrap().push(display_id);
        }
    }

    struct TestEventCb {
        events: Arc<Mutex<Vec<FfiRemoteEvent>>>,
    }

    impl RemoteEventCallback for TestEventCb {
        fn on_event(&self, event: FfiRemoteEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    #[test]
    fn mobile_controller_roundtrips_control_pty_hid_and_video_avcc() {
        let controls = Arc::new(Mutex::new(Vec::new()));
        let hids = Arc::new(Mutex::new(Vec::new()));
        let ptys = Arc::new(Mutex::new(Vec::new()));
        let units = Arc::new(Mutex::new(Vec::new()));
        let plis = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));

        let ctrl = MobileRemoteController::new(
            Box::new(TestSink {
                controls: controls.clone(),
                hids: hids.clone(),
                ptys: ptys.clone(),
            }),
            Box::new(TestVideoCb {
                units: units.clone(),
                plis: plis.clone(),
            }),
            Box::new(TestEventCb {
                events: events.clone(),
            }),
        );

        // 1. Outbound Hello + Heartbeat + Scroll + PTY Signal
        ctrl.send_hello("iPhone 16 Pro".into(), true, true, FfiRemoteRole::ViewOnly)
            .unwrap();
        ctrl.send_heartbeat(12345).unwrap();
        ctrl.send_pointer_scroll(0, -24).unwrap();
        ctrl.send_pty_signal(7, 2);
        assert_eq!(controls.lock().unwrap().len(), 2);
        assert_eq!(hids.lock().unwrap().len(), 1);
        assert_eq!(ptys.lock().unwrap().len(), 1);

        // 2. Inbound Control (HelloAck + HostError)
        let ack_wire = encode_control(&ControlMessage::HelloAck {
            negotiated: vec![
                RemoteCapability::RemoteScreenV1,
                RemoteCapability::RemoteHevcV1,
            ],
            active_role: RemoteRole::ViewOnly,
            displays: vec![DisplayInfo {
                display_id: 42,
                name: "Built-in Retina".into(),
                width: 2560,
                height: 1600,
                scale_permille: 2000,
                is_primary: true,
            }],
        })
        .unwrap();
        ctrl.push_control_frame(ack_wire).unwrap();

        let err_wire = encode_control(&ControlMessage::Error {
            code: RemoteErrorCode::InputPermissionMissing,
            message: "grant accessibility".into(),
        })
        .unwrap();
        ctrl.push_control_frame(err_wire).unwrap();

        // 3. Inbound PTY Output
        let pty_wire = encode_pty(&PtyMessage::Data {
            session_id: 7,
            bytes: b"hello\n".to_vec(),
        });
        ctrl.push_pty_frame(pty_wire).unwrap();

        let evs = events.lock().unwrap();
        assert_eq!(evs.len(), 3);
        assert!(matches!(
            &evs[0],
            FfiRemoteEvent::HelloAck { displays, .. } if displays.len() == 1 && displays[0].display_id == 42
        ));
        assert!(matches!(&evs[1], FfiRemoteEvent::HostError { .. }));
        assert!(matches!(
            &evs[2],
            FfiRemoteEvent::PtyOutput { session_id: 7, bytes } if bytes == b"hello\n"
        ));

        // 4. Inbound fragmented H.264 Annex-B IDR -> parsed AVCC + SPS/PPS
        let annex_b = vec![
            0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, // SPS
            0x00, 0x00, 0x00, 0x01, 0x68, 0xee, 0x3c, // PPS
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, // IDR
        ];
        let frag = VideoFrameFragmenter::new(1100);
        let pkts = frag
            .fragment(42, 1, 99_000, VideoCodec::H264, FLAG_KEYFRAME, &annex_b)
            .unwrap();
        for p in pkts {
            ctrl.push_screen_fragment(p, 1000).unwrap();
        }
        let u = units.lock().unwrap();
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].display_id, 42);
        assert_eq!(u[0].codec, FfiVideoCodec::H264);
        assert!(u[0].is_keyframe);
        assert_eq!(u[0].sps.len(), 1);
        assert_eq!(u[0].pps.len(), 1);
        assert_eq!(
            u[0].avcc_sample_bytes,
            vec![0x00, 0x00, 0x00, 0x04, 0x65, 0x88, 0x84, 0x21]
        );
    }
}
