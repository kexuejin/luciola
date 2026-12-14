//! Pure-Rust protocol frames, capability negotiation, fail-closed security
//! gates, video fragmentation/reassembly, and adaptive bitrate control for
//! Luciola Remote.
//!
//! This crate has **zero OS dependencies** and is shared across desktop hosts,
//! mobile controllers (`luciola-remote-uniffi`), Firefly, and Tenon.

#![deny(missing_docs)]

pub mod codec;
pub mod policy;
pub mod video;

pub use codec::{
    decode_control, decode_hid, decode_pty, encode_control, encode_hid, encode_pty,
    PTY_TAG_DATA, PTY_TAG_RESIZE, PTY_TAG_SIGNAL,
};
pub use policy::{RemoteErrorCode, RemoteSessionGate, SessionPolicy, TrustLevel};
pub use video::{
    AdaptiveVideoController, VideoCodec, VideoEncodeTarget, VideoFrameFragmenter,
    VideoFrameReassembler, VideoLinkSample, FLAG_CHROMA_444, FLAG_KEYFRAME,
    SCREEN_FRAGMENT_HEADER_LEN,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protocol-level wire or state-machine errors.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Wire payload was truncated or malformed.
    #[error("malformed frame: {0}")]
    Malformed(String),
    /// JSON serialization/deserialization failed.
    #[error("serde error: {0}")]
    Serde(#[from] serde_json::Error),
    /// Action rejected by fail-closed policy or permission boundary.
    #[error("policy rejected ({code:?}): {message}")]
    PolicyRejected {
        /// Structured error code surfaced honestly to controller UI.
        code: RemoteErrorCode,
        /// Human-readable diagnostic message.
        message: String,
    },
}

/// Capability identifiers exchanged in [`RemoteHello`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteCapability {
    /// Phase 1: Remote PTY terminal (`remote_pty_v1`).
    #[serde(rename = "remote_pty_v1")]
    RemotePtyV1,
    /// Phase 3: Normalized keyboard/mouse/trackpad/IME input (`remote_hid_v1`).
    #[serde(rename = "remote_hid_v1")]
    RemoteHidV1,
    /// Phase 3: Hardware H.264 4:2:0 screen streaming (`remote_screen_v1`).
    #[serde(rename = "remote_screen_v1")]
    RemoteScreenV1,
    /// Phase 4: Opus audio channel (`remote_audio_v1`).
    #[serde(rename = "remote_audio_v1")]
    RemoteAudioV1,
    /// Phase 4: HEVC (H.265) hardware video codec (`remote_hevc_v1`).
    #[serde(rename = "remote_hevc_v1")]
    RemoteHevcV1,
    /// Phase 4: Sharp-text 4:4:4 chroma subsampling (`remote_444_v1`).
    #[serde(rename = "remote_444_v1")]
    Remote444V1,
    /// Phase 4: Independent multi-display streams (`remote_multi_display_v1`).
    #[serde(rename = "remote_multi_display_v1")]
    RemoteMultiDisplayV1,
}

/// Logical sub-channels multiplexed over a single Luciola `MuxSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RemoteChannel {
    /// P0 Critical: handshake, display list, role switch, PLI, stats.
    Control,
    /// P0 Critical: pointer, key, scroll, and UTF-8 `TextCommit` events.
    Hid,
    /// P1 Interactive: PTY byte stream, resize, signal/close.
    Pty,
    /// P2 Media (Drop-Oldest): fragmented video access units.
    Screen,
    /// P1 Interactive: Opus audio frames (Phase 4).
    Audio,
}

impl RemoteChannel {
    /// Canonical virtual Mux dial target port for this sub-channel.
    pub fn mux_port(self) -> u16 {
        match self {
            Self::Control => 41000,
            Self::Hid => 41001,
            Self::Pty => 41002,
            Self::Screen => 41003,
            Self::Audio => 41004,
        }
    }

    /// Canonical virtual Mux dial target host name.
    pub const MUX_HOST: &'static str = "remote.luciola.internal";
}

/// Session permission level enforced on the controlled host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RemoteRole {
    /// Read-only viewing: screen frames flow, all HID injection is rejected.
    #[default]
    ViewOnly,
    /// Interactive control: screen frames + HID input injection permitted.
    Interactive,
}

/// Handshake payload exchanged on the P0 Control channel immediately after
/// verifying `TrustLevel::Full`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHello {
    /// Protocol version (currently `1`).
    pub version: u16,
    /// Human-readable device name shown in the host's active session banner.
    pub device_name: String,
    /// Capabilities advertised by this endpoint.
    pub capabilities: Vec<RemoteCapability>,
    /// Requested or granted initial permission role.
    pub role: RemoteRole,
}

/// Metadata describing one physical display on the controlled host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayInfo {
    /// Stable display identifier carried in [`ScreenFragmentHeader`].
    pub display_id: u32,
    /// Human-readable display label (e.g., `"Built-in Retina Display"`).
    pub name: String,
    /// Width in physical pixels.
    pub width: u32,
    /// Height in physical pixels.
    pub height: u32,
    /// Scale factor in permille (`2000` = 2.0x HiDPI).
    pub scale_permille: u32,
    /// True if this is the primary display.
    pub is_primary: bool,
}

/// P0 Control channel messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    /// Initial capability and role advertisement.
    Hello(RemoteHello),
    /// Host acknowledgement with negotiated capabilities and active role.
    HelloAck {
        /// Intersection of mutually supported capabilities.
        negotiated: Vec<RemoteCapability>,
        /// Active role enforced by host (`ViewOnly` unless explicitly upgraded).
        active_role: RemoteRole,
        /// Available displays on the host.
        displays: Vec<DisplayInfo>,
    },
    /// Updated display topology notification.
    DisplayList {
        /// Current list of available displays.
        displays: Vec<DisplayInfo>,
    },
    /// Request or enforce a permission role change (`view_only` <-> `interactive`).
    SetRole {
        /// Target permission role.
        role: RemoteRole,
    },
    /// Toggle host privacy screen blanking (when supported).
    PrivacyBlank {
        /// True to blank host screen.
        enabled: bool,
    },
    /// Picture Loss Indication (PLI): request an immediate IDR keyframe.
    RequestKeyframe {
        /// Target display stream ID.
        display_id: u32,
    },
    /// Controller-to-host or host-to-controller heartbeat.
    Heartbeat {
        /// Monotonic timestamp in milliseconds.
        ts_ms: u64,
    },
    /// Honest degradation or runtime permission error surfaced to UI.
    Error {
        /// Structured error code.
        code: RemoteErrorCode,
        /// Human-readable reason.
        message: String,
    },
    /// Explicit session teardown initiated by host banner or controller.
    Disconnect {
        /// Reason for disconnecting.
        reason: String,
    },
}

/// P1 PTY terminal sub-channel messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PtyMessage {
    /// `0x01`: Raw terminal stdin/stdout byte chunk for a PTY session.
    Data {
        /// Multi-session PTY identifier.
        session_id: u32,
        /// Raw terminal bytes.
        bytes: Vec<u8>,
    },
    /// `0x02`: Terminal window resize notification.
    Resize {
        /// Multi-session PTY identifier.
        session_id: u32,
        /// Column count.
        cols: u16,
        /// Row count.
        rows: u16,
    },
    /// `0x03`: Signal or close request (`signal = 0` means graceful close / SIGHUP).
    Signal {
        /// Multi-session PTY identifier.
        session_id: u32,
        /// POSIX signal number (`1` = SIGHUP, `2` = SIGINT, `15` = SIGTERM, `0` = close).
        signal: u8,
    },
}

/// Mouse/pointer button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointerButtonKind {
    /// Primary / left mouse button.
    Left,
    /// Secondary / right mouse button.
    Right,
    /// Middle mouse button.
    Middle,
    /// Back / X1 button.
    Back,
    /// Forward / X2 button.
    Forward,
}

/// P0 HID input events (DPI-agnostic coordinates, USB HID Usage IDs, UTF-8 IME).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HidEvent {
    /// Absolute pointer move using `0..=65535` normalized coordinates (immune to DPI scaling).
    PointerMove {
        /// Target display ID.
        display_id: u32,
        /// Normalized X coordinate (`0` = left edge, `65535` = right edge).
        x_norm: u16,
        /// Normalized Y coordinate (`0` = top edge, `65535` = bottom edge).
        y_norm: u16,
    },
    /// Relative pointer delta (for mobile trackpad mode).
    PointerRelative {
        /// Horizontal delta in logical pixels.
        dx: i16,
        /// Vertical delta in logical pixels.
        dy: i16,
    },
    /// Pointer button press or release.
    PointerButton {
        /// Button identifier.
        button: PointerButtonKind,
        /// True when pressed, false when released.
        pressed: bool,
    },
    /// Scroll wheel / two-finger trackpad scroll delta.
    PointerScroll {
        /// Horizontal scroll delta.
        dx: i16,
        /// Vertical scroll delta.
        dy: i16,
    },
    /// Physical keyboard event using USB HID Usage Page 0x07 IDs.
    KeyEvent {
        /// USB HID Usage ID (platform-independent across macOS/Windows/Linux).
        hid_usage: u16,
        /// Modifier bitmask (`1`=Ctrl, `2`=Shift, `4`=Alt/Option, `8`=Meta/Cmd/Win).
        modifiers: u8,
        /// True on key down, false on key up.
        pressed: bool,
    },
    /// Direct UTF-8 text commit (bypasses per-key simulation for CJK / mobile IME).
    TextCommit {
        /// UTF-8 string to inject directly into the focused input.
        utf8: String,
    },
}

/// Compute the negotiated intersection of capabilities between local and remote peers.
pub fn negotiate_capabilities(
    local: &[RemoteCapability],
    remote: &[RemoteCapability],
) -> Vec<RemoteCapability> {
    local
        .iter()
        .filter(|cap| remote.contains(cap))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_negotiation_intersects_preserving_order() {
        let local = vec![
            RemoteCapability::RemotePtyV1,
            RemoteCapability::RemoteHidV1,
            RemoteCapability::RemoteScreenV1,
            RemoteCapability::RemoteHevcV1,
        ];
        let remote = vec![
            RemoteCapability::RemoteScreenV1,
            RemoteCapability::RemotePtyV1,
        ];
        let negotiated = negotiate_capabilities(&local, &remote);
        assert_eq!(
            negotiated,
            vec![
                RemoteCapability::RemotePtyV1,
                RemoteCapability::RemoteScreenV1,
            ]
        );
    }
}
