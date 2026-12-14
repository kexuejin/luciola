//! Standalone mobile controller UniFFI bindings for Android (Kotlin) and iOS (Swift).
//!
//! Deliberately decoupled from `bindings/luciola-uniffi` so lightweight network
//! consumers pay zero binary size or OS permission overhead.
//!
//! Mobile clients act strictly as **controllers**: Rust handles protocol
//! signaling, PTY framing, HID encoding, and video fragment reassembly, then
//! hands raw Annex-B NAL access units directly to native hardware decoders
//! (`MediaCodec` on Android, `VideoToolbox` / `AVSampleBufferDisplayLayer` on iOS).

use luciola_remote_proto::{
    encode_control, encode_hid, encode_pty, ControlMessage, HidEvent, PointerButtonKind,
    PtyMessage, RemoteRole, VideoFrameReassembler, FLAG_KEYFRAME,
};
use std::sync::{Arc, Mutex};

uniffi::setup_scaffolding!();

/// FFI-safe error surfaced to Android/iOS controllers.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RemoteFfiError {
    #[error("invalid argument: {reason}")]
    InvalidArgument { reason: String },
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

/// Callback implemented by Android (`MediaCodec`) and iOS (`VideoToolbox`)
/// to receive reassembled Annex-B video access units for zero-copy hardware decoding.
#[uniffi::export(callback_interface)]
pub trait VideoAccessUnitCallback: Send + Sync {
    /// Invoked whenever a complete video access unit is reassembled.
    fn on_video_access_unit(
        &self,
        display_id: u32,
        pts_us: u64,
        is_keyframe: bool,
        nal_bytes: Vec<u8>,
    );
    /// Invoked when consecutive frame loss triggers a rate-limited PLI request.
    fn on_request_keyframe(&self, display_id: u32);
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

/// Mobile controller handle managing PTY, HID, and video fragment reassembly.
#[derive(uniffi::Object)]
pub struct MobileRemoteController {
    sink: Box<dyn RemoteWireSink>,
    video_cb: Box<dyn VideoAccessUnitCallback>,
    reassembler: Mutex<VideoFrameReassembler>,
}

#[uniffi::export]
impl MobileRemoteController {
    /// Construct a mobile controller bound to platform wire & hardware-decoder callbacks.
    #[uniffi::constructor]
    pub fn new(
        sink: Box<dyn RemoteWireSink>,
        video_cb: Box<dyn VideoAccessUnitCallback>,
    ) -> Arc<Self> {
        Arc::new(Self {
            sink,
            video_cb,
            reassembler: Mutex::new(VideoFrameReassembler::default()),
        })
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
        if let Some(frame) = frame_opt {
            let is_kf = (frame.flags & FLAG_KEYFRAME) != 0;
            self.video_cb.on_video_access_unit(
                frame.display_id,
                frame.pts_us,
                is_kf,
                frame.nal_bytes,
            );
        } else if need_pli {
            self.video_cb.on_request_keyframe(1);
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
        let frame = encode_control(&ControlMessage::RequestKeyframe { display_id }).map_err(
            |e| RemoteFfiError::Protocol {
                reason: e.to_string(),
            },
        )?;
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

    /// Send mouse button press/release (`0`=Left, `1`=Right, `2`=Middle).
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
