//! Optional cross-product remote terminal, HID, and low-latency screen engine
//! built on top of `luciola` and `luciola-tunnel`.
//!
//! Never depended on by default `luciola` or `luciola-uniffi`. Consumers
//! (Firefly, Tenon, or mobile controllers via `luciola-remote-uniffi`) opt in
//! explicitly via Cargo features (`pty`, `hid`, `screen`, `audio`).

#![deny(missing_docs)]

pub mod native_host;

pub use luciola_remote_proto as proto;
#[cfg(feature = "hid")]
pub use luciola_remote_hid as hid;
#[cfg(feature = "pty")]
pub use luciola_remote_pty as pty;
#[cfg(feature = "screen")]
pub use luciola_remote_screen as screen;
pub use native_host::{
    NativeHostControlHandle, NativeRemoteHost, NativeRemoteHostConfig,
    NATIVE_VIDEO_MEDIA_CHANNEL_ID,
};

use luciola::LinkMetrics;
use luciola_remote_proto::{
    decode_control, decode_hid, encode_control, encode_hid, negotiate_capabilities,
    ControlMessage, DisplayInfo, HidEvent, ProtoError, RemoteCapability, RemoteChannel,
    RemoteErrorCode, RemoteHello, RemoteRole, RemoteSessionGate, SessionPolicy, TrustLevel,
    VideoLinkSample,
};
use luciola_tunnel::{DialTarget, MuxError, MuxSession, MuxStream, StreamPriority};
use std::io;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum accepted serialized byte length for a single P0 Control frame (256 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 256 * 1024;
/// Maximum accepted serialized byte length for a single P0 HID frame (16 KiB).
pub const MAX_HID_FRAME_BYTES: usize = 16 * 1024;

/// Unified runtime errors for `luciola-remote` sessions.
#[derive(Debug, Error)]
pub enum RemoteError {
    /// Mux transport error.
    #[error("mux error: {0}")]
    Mux(#[from] MuxError),
    /// Protocol or fail-closed policy error.
    #[error("protocol/policy error: {0}")]
    Proto(#[from] ProtoError),
    /// Underlying stream I/O error.
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Convert L1 [`LinkMetrics`] into L2 [`VideoLinkSample`] for adaptive encoding.
pub fn to_video_link_sample(metrics: LinkMetrics) -> VideoLinkSample {
    VideoLinkSample {
        rtt_ms: metrics.rtt_ms,
        loss_permille: metrics.loss_permille,
        estimated_bps: metrics.estimated_bps,
        media_queue_depth: metrics.media_queue_depth,
    }
}

/// Open a logical remote sub-channel over a `MuxSession` with the spec-defined
/// static priority tier:
/// - `Control` / `Hid` -> `P0Critical`
/// - `Pty` / `Audio` -> `P1Interactive`
/// - `Screen` -> `P2Media` (use `MuxSession::send_media_datagram` for video frames)
pub async fn open_remote_channel(
    mux: &MuxSession,
    channel: RemoteChannel,
) -> Result<MuxStream, MuxError> {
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
}

/// Send one [`ControlMessage`] over a P0 Control stream.
pub async fn send_control<W: AsyncWrite + Unpin>(
    stream: &mut W,
    msg: &ControlMessage,
) -> Result<(), RemoteError> {
    let bytes = encode_control(msg)?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Receive one [`ControlMessage`] from a P0 Control stream.
pub async fn recv_control<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<Option<ControlMessage>, RemoteError> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(RemoteError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_BYTES {
        return Err(RemoteError::Proto(ProtoError::Malformed(format!(
            "control frame length {len} exceeds limit {MAX_CONTROL_FRAME_BYTES}"
        ))));
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&len_buf);
    frame.resize(4 + len, 0);
    stream.read_exact(&mut frame[4..]).await?;
    Ok(Some(decode_control(&frame)?))
}

/// Send one [`HidEvent`] over a P0 HID stream.
pub async fn send_hid<W: AsyncWrite + Unpin>(
    stream: &mut W,
    event: &HidEvent,
) -> Result<(), RemoteError> {
    let bytes = encode_hid(event)?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Receive one [`HidEvent`] from a P0 HID stream.
pub async fn recv_hid<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<Option<HidEvent>, RemoteError> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(RemoteError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_HID_FRAME_BYTES {
        return Err(RemoteError::Proto(ProtoError::Malformed(format!(
            "hid frame length {len} exceeds limit {MAX_HID_FRAME_BYTES}"
        ))));
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&len_buf);
    frame.resize(4 + len, 0);
    stream.read_exact(&mut frame[4..]).await?;
    Ok(Some(decode_hid(&frame)?))
}

/// Host-side remote session controller enforcing `TrustLevel::Full`, explicit
/// opt-in flags, and active `ViewOnly` / `Interactive` role management.
pub struct RemoteHostSession {
    gate: RemoteSessionGate,
    local_caps: Vec<RemoteCapability>,
    negotiated: Vec<RemoteCapability>,
    displays: Vec<DisplayInfo>,
    controller_name: String,
}

impl RemoteHostSession {
    /// Create a fail-closed host session after verifying peer `TrustLevel`.
    pub fn new(
        policy: SessionPolicy,
        peer_trust: TrustLevel,
        local_caps: Vec<RemoteCapability>,
        displays: Vec<DisplayInfo>,
    ) -> Result<Self, RemoteError> {
        let gate = RemoteSessionGate::new(policy, peer_trust)?;
        Ok(Self {
            gate,
            local_caps,
            negotiated: Vec::new(),
            displays,
            controller_name: String::new(),
        })
    }

    /// Process an inbound [`ControlMessage`] and return the host's response message.
    pub fn handle_control(&mut self, msg: ControlMessage) -> Option<ControlMessage> {
        match msg {
            ControlMessage::Hello(hello) => {
                self.controller_name = hello.device_name;
                self.negotiated = negotiate_capabilities(&self.local_caps, &hello.capabilities);
                if hello.role == RemoteRole::Interactive {
                    let _ = self.gate.set_role(RemoteRole::Interactive);
                }
                Some(ControlMessage::HelloAck {
                    negotiated: self.negotiated.clone(),
                    active_role: self.gate.active_role(),
                    displays: self.displays.clone(),
                })
            }
            ControlMessage::SetRole { role } => match self.gate.set_role(role) {
                Ok(active) => Some(ControlMessage::SetRole { role: active }),
                Err(ProtoError::PolicyRejected { code, message }) => {
                    Some(ControlMessage::Error { code, message })
                }
                Err(e) => Some(ControlMessage::Error {
                    code: RemoteErrorCode::SessionClosed,
                    message: e.to_string(),
                }),
            },
            _ => None,
        }
    }

    /// Instant host-side downgrade to `ViewOnly` (e.g., from desktop status bar).
    pub fn downgrade_to_view_only(&mut self) -> ControlMessage {
        self.gate.downgrade_to_view_only();
        ControlMessage::SetRole {
            role: RemoteRole::ViewOnly,
        }
    }

    /// Access the underlying security gate.
    pub fn gate(&self) -> &RemoteSessionGate {
        &self.gate
    }

    /// Name of the connected controller device (for the host's always-visible banner).
    pub fn controller_name(&self) -> &str {
        &self.controller_name
    }

    /// Negotiated capabilities after handshake.
    pub fn negotiated_capabilities(&self) -> &[RemoteCapability] {
        &self.negotiated
    }
}

/// Build the default `RemoteHello` for a controller endpoint.
pub fn build_controller_hello(
    device_name: impl Into<String>,
    capabilities: Vec<RemoteCapability>,
    role: RemoteRole,
) -> RemoteHello {
    RemoteHello {
        version: 1,
        device_name: device_name.into(),
        capabilities,
        role,
    }
}
