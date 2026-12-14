//! Lightweight browser gateway for Luciola Remote.
//!
//! Serves embedded zero-CDN frontend assets (WebCodecs H.264/HEVC viewer +
//! terminal + HID/IME) and upgrades `/ws` on the same TLS port (`7443`) with
//! fail-closed pairing/challenge auth and strict `P0 > P1 > P2` Drop-Oldest
//! scheduling.

#![deny(missing_docs)]

/// Fail-closed ephemeral pairing tokens and WebCrypto ECDSA P-256 verification.
pub mod auth;
/// Reusable desktop host bridge wiring screen capture, VideoToolbox, HID, and PTY.
pub mod host;
/// Wire envelopes, binary video/PTY framing, and Drop-Oldest video slot.
pub mod protocol;
/// Single-port TLS static asset server + `/ws` upgrade router with idle shutdown.
pub mod server;
/// Authenticated WebSocket session multiplexer (`P0 > P1 > P2`).
pub mod session;

pub use auth::{TrustedBrowser, WebAuthStore};
pub use host::{
    detect_lan_ipv4, generate_ephemeral_self_signed, render_qr_svg, DesktopHostBridge,
    DesktopHostConfig, PairingApprover,
};
pub use protocol::{
    encode_pty_packet, encode_video_packet, AuthMessage, DropOldestVideoSlot, TextEnvelope,
    BIN_TAG_PTY, BIN_TAG_VIDEO,
};
pub use server::{start_web_server, WebServerConfig, WebServerHandle};
pub use session::{serve_ws_session, WebSessionChannels, WebSessionHooks};
