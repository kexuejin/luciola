use luciola_remote_proto::{
    ControlMessage, HidEvent, PtyMessage, VideoCodec, FLAG_CHROMA_444, FLAG_KEYFRAME,
};
use luciola_remote_screen::EncodedAccessUnit;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// Binary WebSocket frame tag for Annex-B video access units.
pub const BIN_TAG_VIDEO: u8 = 0x01;
/// Binary WebSocket frame tag for raw PTY terminal bytes.
pub const BIN_TAG_PTY: u8 = 0x02;

/// Authentication handshake messages exchanged on the `"auth"` text channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthMessage {
    /// First-time QR pairing request carrying the single-use `#t=` token and browser JWK.
    PairRequest {
        /// Ephemeral 256-bit base64url token from URL `#t=`.
        token: String,
        /// Stable browser key identifier (base64url SHA-256 prefix of raw P-256 pubkey).
        browser_key_id: String,
        /// WebCrypto ECDSA P-256 public key in JWK format (`{kty:"EC", crv:"P-256", x, y}`).
        browser_pub_jwk: serde_json::Value,
        /// Human-readable browser label shown in the host approval dialog.
        user_agent_label: String,
    },
    /// Random 32-byte challenge issued by the host for bookmark reconnection.
    AuthChallenge {
        /// Base64url-encoded 32-byte random nonce.
        nonce: String,
        /// Host UNIX timestamp in milliseconds.
        server_ts_ms: u64,
    },
    /// Browser's ECDSA P-256 IEEE P1363 signature over `nonce`.
    AuthResponse {
        /// Paired browser key identifier.
        browser_key_id: String,
        /// Base64url-encoded 64-byte `(r || s)` signature.
        signature: String,
    },
    /// Authentication succeeded; browser may proceed with `ControlMessage::Hello`.
    AuthOk,
    /// Authentication rejected by policy or host user.
    AuthDenied {
        /// Human-readable rejection reason.
        reason: String,
    },
}

/// Multiplexed JSON text frame envelope over WebSocket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ch", content = "msg", rename_all = "snake_case")]
pub enum TextEnvelope {
    /// Authentication handshake channel.
    Auth(AuthMessage),
    /// P0 Control channel (`luciola_remote_proto::ControlMessage`).
    Control(ControlMessage),
    /// P0 HID input channel (`luciola_remote_proto::HidEvent`).
    Hid(HidEvent),
    /// P1 PTY control channel (`Resize` / `Signal`).
    PtyCtrl(PtyMessage),
}

/// Encode an [`EncodedAccessUnit`] into a `0x01` binary WebSocket frame:
/// `[0x01][display_id: u32 BE][codec: u8][flags: u8][pts_us: u64 BE][annex_b_nal...]`.
pub fn encode_video_packet(au: &EncodedAccessUnit) -> Vec<u8> {
    let mut buf = Vec::with_capacity(15 + au.nal_bytes.len());
    buf.push(BIN_TAG_VIDEO);
    buf.extend_from_slice(&au.display_id.to_be_bytes());
    buf.push(match au.codec {
        VideoCodec::H264 => 1,
        VideoCodec::Hevc => 2,
    });
    let mut flags = 0u8;
    if au.is_keyframe {
        flags |= FLAG_KEYFRAME;
    }
    if au.chroma_444 {
        flags |= FLAG_CHROMA_444;
    }
    buf.push(flags);
    buf.extend_from_slice(&au.pts_us.to_be_bytes());
    buf.extend_from_slice(&au.nal_bytes);
    buf
}

/// Encode a `0x02` binary PTY WebSocket frame: `[0x02][session_id: u32 BE][raw_bytes...]`.
pub fn encode_pty_packet(session_id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5 + bytes.len());
    buf.push(BIN_TAG_PTY);
    buf.extend_from_slice(&session_id.to_be_bytes());
    buf.extend_from_slice(bytes);
    buf
}

struct VideoSlotState {
    pending: Option<(Vec<u8>, bool)>,
    need_idr: bool,
    paused: bool,
}

/// Capacity-1 Drop-Oldest video send slot preventing TCP HOL blocking.
///
/// When a newer frame arrives before the previous frame is written to the
/// WebSocket sink, the stale frame is overwritten. If a delta (P) frame is
/// dropped, subsequent delta frames are skipped until the next IDR keyframe
/// arrives, and [`push`](Self::push) returns `true` so the host triggers PLI.
#[derive(Clone)]
pub struct DropOldestVideoSlot {
    inner: Arc<Mutex<VideoSlotState>>,
    notify: Arc<Notify>,
}

impl Default for DropOldestVideoSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl DropOldestVideoSlot {
    /// Create a new empty video slot awaiting an initial IDR keyframe.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VideoSlotState {
                pending: None,
                need_idr: true,
                paused: false,
            })),
            notify: Arc::new(Notify::new()),
        }
    }

    /// Pause video delivery (e.g. while browser is in terminal-only tab).
    /// Resuming automatically sets `need_idr = true` so the next frame is an IDR.
    pub fn set_paused(&self, paused: bool) {
        if let Ok(mut st) = self.inner.lock() {
            st.paused = paused;
            if paused {
                st.pending = None;
            } else {
                st.need_idr = true;
            }
        }
    }

    /// Enqueue the latest encoded frame. Returns `true` if a delta frame was
    /// dropped and the caller should trigger `ScreenStreamPump::request_keyframe()`.
    pub fn push(&self, au: &EncodedAccessUnit) -> bool {
        let Ok(mut st) = self.inner.lock() else {
            return false;
        };
        if st.paused {
            return false;
        }
        if st.need_idr && !au.is_keyframe {
            return false;
        }
        let mut request_pli = false;
        if let Some((_, prev_is_key)) = st.pending.take() {
            if !au.is_keyframe || prev_is_key {
                st.need_idr = !au.is_keyframe;
                request_pli = !au.is_keyframe;
            }
        }
        if au.is_keyframe {
            st.need_idr = false;
        }
        if !st.need_idr {
            st.pending = Some((encode_video_packet(au), au.is_keyframe));
            self.notify.notify_one();
        }
        request_pli
    }

    /// Wait asynchronously for the next ready-to-send `0x01` binary packet.
    pub async fn take_next(&self) -> Vec<u8> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            if let Ok(mut st) = self.inner.lock() {
                if let Some((pkt, _)) = st.pending.take() {
                    return pkt;
                }
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_au(is_keyframe: bool, pts_us: u64) -> EncodedAccessUnit {
        EncodedAccessUnit {
            display_id: 7,
            pts_us,
            codec: VideoCodec::H264,
            is_keyframe,
            chroma_444: false,
            nal_bytes: vec![0, 0, 0, 1, if is_keyframe { 0x65 } else { 0x41 }, 0xAA],
        }
    }

    #[test]
    fn video_packet_header_matches_wire_spec() {
        let pkt = encode_video_packet(&fake_au(true, 123_456));
        assert_eq!(pkt[0], BIN_TAG_VIDEO);
        assert_eq!(u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]), 7);
        assert_eq!(pkt[5], 1); // H.264
        assert_eq!(pkt[6], FLAG_KEYFRAME);
        assert_eq!(
            u64::from_be_bytes(pkt[7..15].try_into().unwrap()),
            123_456
        );
        assert_eq!(&pkt[15..19], &[0, 0, 0, 1]);
    }

    #[tokio::test]
    async fn drop_oldest_requests_pli_when_overwriting_delta_frame() {
        let slot = DropOldestVideoSlot::new();
        // Initial P-frame before first IDR is silently skipped.
        assert!(!slot.push(&fake_au(false, 1)));
        // First IDR accepted.
        assert!(!slot.push(&fake_au(true, 2)));
        // Overwriting unread IDR with a P-frame triggers PLI and waits for next IDR.
        assert!(slot.push(&fake_au(false, 3)));
        // Next IDR recovers cleanly.
        assert!(!slot.push(&fake_au(true, 4)));
        let pkt = slot.take_next().await;
        assert_eq!(u64::from_be_bytes(pkt[7..15].try_into().unwrap()), 4);
    }
}
