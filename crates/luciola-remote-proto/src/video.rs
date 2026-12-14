//! Video frame fragmentation, reassembly (with 40ms incomplete-frame drop &
//! 250ms rate-limited PLI), and LinkMetrics-driven adaptive bitrate/fps control.

use crate::ProtoError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Fixed binary header size for each screen video fragment:
/// `display_id(4) + frame_id(4) + pts_us(8) + codec(1) + flags(1) + frag_idx(2) + frag_total(2) = 22` bytes.
pub const SCREEN_FRAGMENT_HEADER_LEN: usize = 22;

/// Flag bit: frame is an IDR / keyframe.
pub const FLAG_KEYFRAME: u8 = 0x01;
/// Flag bit: frame uses 4:4:4 sharp-text chroma subsampling (Phase 4).
pub const FLAG_CHROMA_444: u8 = 0x02;

/// Supported video codecs on the Screen channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum VideoCodec {
    /// Phase 3 baseline: H.264 (AVC) Annex-B 4:2:0 zero-latency.
    H264 = 1,
    /// Phase 4 enhancement: HEVC (H.265) Annex-B.
    Hevc = 2,
}

impl VideoCodec {
    /// Parse codec byte from wire header.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::H264),
            2 => Some(Self::Hevc),
            _ => None,
        }
    }
}

/// Binary header prepended to each fragmented video datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenFragmentHeader {
    /// Display stream identifier.
    pub display_id: u32,
    /// Monotonic video frame counter per display.
    pub frame_id: u32,
    /// Presentation timestamp in microseconds.
    pub pts_us: u64,
    /// Video codec (`H264` or `Hevc`).
    pub codec: VideoCodec,
    /// Bitfield (`FLAG_KEYFRAME`, `FLAG_CHROMA_444`).
    pub flags: u8,
    /// Zero-based fragment index.
    pub frag_idx: u16,
    /// Total number of fragments for this frame (`>= 1`).
    pub frag_total: u16,
}

impl ScreenFragmentHeader {
    /// Serialize the 22-byte header in big-endian byte order.
    pub fn encode(&self) -> [u8; SCREEN_FRAGMENT_HEADER_LEN] {
        let mut out = [0u8; SCREEN_FRAGMENT_HEADER_LEN];
        out[0..4].copy_from_slice(&self.display_id.to_be_bytes());
        out[4..8].copy_from_slice(&self.frame_id.to_be_bytes());
        out[8..16].copy_from_slice(&self.pts_us.to_be_bytes());
        out[16] = self.codec as u8;
        out[17] = self.flags;
        out[18..20].copy_from_slice(&self.frag_idx.to_be_bytes());
        out[20..22].copy_from_slice(&self.frag_total.to_be_bytes());
        out
    }

    /// Decode a 22-byte fragment header.
    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() < SCREEN_FRAGMENT_HEADER_LEN {
            return Err(ProtoError::Malformed("screen fragment header truncated".into()));
        }
        let codec = VideoCodec::from_u8(buf[16])
            .ok_or_else(|| ProtoError::Malformed(format!("unknown video codec {}", buf[16])))?;
        let frag_idx = u16::from_be_bytes([buf[18], buf[19]]);
        let frag_total = u16::from_be_bytes([buf[20], buf[21]]);
        if frag_total == 0 || frag_idx >= frag_total {
            return Err(ProtoError::Malformed(format!(
                "invalid fragment index {frag_idx}/{frag_total}"
            )));
        }
        Ok(Self {
            display_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            frame_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            pts_us: u64::from_be_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            codec,
            flags: buf[17],
            frag_idx,
            frag_total,
        })
    }

    /// True if `FLAG_KEYFRAME` is set.
    pub fn is_keyframe(&self) -> bool {
        (self.flags & FLAG_KEYFRAME) != 0
    }
}

/// Splits an encoded Annex-B access unit into MTU-friendly fragments.
pub struct VideoFrameFragmenter {
    max_fragment_payload: usize,
}

impl VideoFrameFragmenter {
    /// Create a fragmenter with maximum payload bytes per fragment (excluding header).
    pub fn new(max_fragment_payload: usize) -> Self {
        Self {
            max_fragment_payload: max_fragment_payload.max(256),
        }
    }

    /// Fragment one encoded access unit into wire datagrams ready for `MediaDatagram`.
    pub fn fragment(
        &self,
        display_id: u32,
        frame_id: u32,
        pts_us: u64,
        codec: VideoCodec,
        flags: u8,
        access_unit: &[u8],
    ) -> Result<Vec<Vec<u8>>, ProtoError> {
        if access_unit.is_empty() {
            return Err(ProtoError::Malformed("empty video access unit".into()));
        }
        let chunks: Vec<&[u8]> = access_unit.chunks(self.max_fragment_payload).collect();
        if chunks.len() > u16::MAX as usize {
            return Err(ProtoError::Malformed("video frame exceeds max fragments".into()));
        }
        let frag_total = chunks.len() as u16;
        let mut out = Vec::with_capacity(chunks.len());
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let hdr = ScreenFragmentHeader {
                display_id,
                frame_id,
                pts_us,
                codec,
                flags,
                frag_idx: idx as u16,
                frag_total,
            };
            let mut pkt = Vec::with_capacity(SCREEN_FRAGMENT_HEADER_LEN + chunk.len());
            pkt.extend_from_slice(&hdr.encode());
            pkt.extend_from_slice(chunk);
            out.push(pkt);
        }
        Ok(out)
    }
}

/// One reassembled video access unit ready for hardware decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledFrame {
    /// Display stream identifier.
    pub display_id: u32,
    /// Frame sequence number.
    pub frame_id: u32,
    /// Presentation timestamp in microseconds.
    pub pts_us: u64,
    /// Video codec.
    pub codec: VideoCodec,
    /// Frame flags (`FLAG_KEYFRAME`, `FLAG_CHROMA_444`).
    pub flags: u8,
    /// Contiguous Annex-B NAL bytes.
    pub nal_bytes: Vec<u8>,
}

struct PartialFrame {
    header: ScreenFragmentHeader,
    first_seen_ms: u64,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
}

/// Reassembles fragmented video datagrams, drops incomplete frames older than
/// `frame_timeout_ms` (default 40ms), and rate-limits PLI keyframe requests
/// (`min_pli_interval_ms`, default 250ms).
pub struct VideoFrameReassembler {
    frame_timeout_ms: u64,
    min_pli_interval_ms: u64,
    last_pli_ms: Option<u64>,
    last_completed_frame: Option<u32>,
    consecutive_drops: u32,
    in_flight: HashMap<u32, PartialFrame>,
}

impl Default for VideoFrameReassembler {
    fn default() -> Self {
        Self::new(40, 250)
    }
}

impl VideoFrameReassembler {
    /// Create a reassembler with explicit timeout and PLI rate-limit intervals.
    pub fn new(frame_timeout_ms: u64, min_pli_interval_ms: u64) -> Self {
        Self {
            frame_timeout_ms: frame_timeout_ms.max(10),
            min_pli_interval_ms: min_pli_interval_ms.max(50),
            last_pli_ms: None,
            last_completed_frame: None,
            consecutive_drops: 0,
            in_flight: HashMap::new(),
        }
    }

    /// Feed one raw fragment datagram at timestamp `now_ms`.
    /// Returns `(Option<ReassembledFrame>, should_request_pli)`.
    pub fn push_fragment(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<(Option<ReassembledFrame>, bool), ProtoError> {
        let hdr = ScreenFragmentHeader::decode(datagram)?;
        let payload = &datagram[SCREEN_FRAGMENT_HEADER_LEN..];

        // Evict stale incomplete frames (> frame_timeout_ms) first.
        let mut dropped_any = false;
        self.in_flight.retain(|_, partial| {
            let expired = now_ms.saturating_sub(partial.first_seen_ms) > self.frame_timeout_ms;
            if expired {
                dropped_any = true;
            }
            !expired
        });
        if dropped_any {
            self.consecutive_drops = self.consecutive_drops.saturating_add(1);
        }

        // Ignore fragments belonging to frames older than the last completed frame.
        if let Some(last) = self.last_completed_frame {
            if hdr.frame_id <= last {
                return Ok((None, false));
            }
        }

        let entry = self
            .in_flight
            .entry(hdr.frame_id)
            .or_insert_with(|| PartialFrame {
                header: hdr,
                first_seen_ms: now_ms,
                fragments: vec![None; hdr.frag_total as usize],
                received: 0,
            });
        let idx = hdr.frag_idx as usize;
        if idx < entry.fragments.len() && entry.fragments[idx].is_none() {
            entry.fragments[idx] = Some(payload.to_vec());
            entry.received += 1;
        }

        if entry.received == entry.fragments.len() {
            let completed = self.in_flight.remove(&hdr.frame_id).unwrap();
            // Any older partial frames are now obsolete — drop them cleanly.
            let before = self.in_flight.len();
            self.in_flight.retain(|fid, _| *fid > hdr.frame_id);
            if self.in_flight.len() < before {
                self.consecutive_drops = self.consecutive_drops.saturating_add(1);
            } else {
                self.consecutive_drops = 0;
            }
            self.last_completed_frame = Some(hdr.frame_id);
            let total_len: usize = completed
                .fragments
                .iter()
                .filter_map(|f| f.as_ref().map(Vec::len))
                .sum();
            let mut nal_bytes = Vec::with_capacity(total_len);
            for frag in completed.fragments.into_iter().flatten() {
                nal_bytes.extend_from_slice(&frag);
            }
            let frame = ReassembledFrame {
                display_id: completed.header.display_id,
                frame_id: completed.header.frame_id,
                pts_us: completed.header.pts_us,
                codec: completed.header.codec,
                flags: completed.header.flags,
                nal_bytes,
            };
            return Ok((Some(frame), false));
        }

        let need_pli = self.should_trigger_pli(now_ms, self.consecutive_drops >= 2);
        Ok((None, need_pli))
    }

    /// Explicitly request a PLI (e.g., on hardware decoder error), subject to the 250ms rate limit.
    pub fn request_pli_now(&mut self, now_ms: u64) -> bool {
        self.should_trigger_pli(now_ms, true)
    }

    fn should_trigger_pli(&mut self, now_ms: u64, condition: bool) -> bool {
        if !condition {
            return false;
        }
        if let Some(last) = self.last_pli_ms {
            if now_ms.saturating_sub(last) < self.min_pli_interval_ms {
                return false;
            }
        }
        self.last_pli_ms = Some(now_ms);
        true
    }
}

/// Link metrics sample fed into [`AdaptiveVideoController`] (decoupled from L1 types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VideoLinkSample {
    /// Smoothed RTT in milliseconds.
    pub rtt_ms: u32,
    /// Packet loss in permille (`0..=1000`).
    pub loss_permille: u16,
    /// Estimated available send bandwidth in bps.
    pub estimated_bps: u64,
    /// Current media outbound queue depth.
    pub media_queue_depth: u32,
}

/// Target encoding parameters computed by [`AdaptiveVideoController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoEncodeTarget {
    /// Target bitrate in bits per second (`1_000_000..=15_000_000`).
    pub bitrate_bps: u32,
    /// Target frame rate (`1..=60`; drops to `2` when screen is static).
    pub target_fps: u8,
}

/// Dynamic bitrate (1–15 Mbps) & fps controller with static-screen throttling (1–2fps).
pub struct AdaptiveVideoController {
    min_bps: u32,
    max_bps: u32,
    max_fps: u8,
    current_bps: u32,
}

impl Default for AdaptiveVideoController {
    fn default() -> Self {
        Self::new(1_000_000, 15_000_000, 60)
    }
}

impl AdaptiveVideoController {
    /// Construct a controller bounded by `[min_bps, max_bps]` and `max_fps`.
    pub fn new(min_bps: u32, max_bps: u32, max_fps: u8) -> Self {
        let min_bps = min_bps.max(250_000);
        let max_bps = max_bps.max(min_bps);
        Self {
            min_bps,
            max_bps,
            max_fps: max_fps.clamp(1, 120),
            current_bps: (max_bps / 2).clamp(min_bps, max_bps),
        }
    }

    /// Update target bitrate & fps from the latest link metrics and screen motion state.
    pub fn update(&mut self, sample: VideoLinkSample, screen_is_static: bool) -> VideoEncodeTarget {
        // React immediately to loss (>2%) or media queue build-up.
        if sample.loss_permille >= 20 || sample.media_queue_depth >= 12 {
            self.current_bps = ((self.current_bps as u64 * 70) / 100) as u32;
        } else if sample.rtt_ms > 120 {
            self.current_bps = ((self.current_bps as u64 * 85) / 100) as u32;
        } else {
            // Gentle additive increase up to 80% of estimated link capacity.
            let budget = ((sample.estimated_bps * 80) / 100).min(self.max_bps as u64) as u32;
            let step = (self.current_bps / 10).max(250_000);
            self.current_bps = self.current_bps.saturating_add(step).min(budget);
        }
        self.current_bps = self.current_bps.clamp(self.min_bps, self.max_bps);

        let target_fps = if screen_is_static {
            2
        } else if sample.loss_permille >= 50 || self.current_bps <= 2_000_000 {
            30.min(self.max_fps)
        } else {
            self.max_fps
        };

        VideoEncodeTarget {
            bitrate_bps: self.current_bps,
            target_fps,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_and_reassemble_handles_reorder_and_timeout_pli() {
        let frag = VideoFrameFragmenter::new(512);
        let au = vec![0xAAu8; 1300];
        let pkts = frag
            .fragment(1, 10, 123_456, VideoCodec::H264, FLAG_KEYFRAME, &au)
            .unwrap();
        assert_eq!(pkts.len(), 3);

        let mut reasm = VideoFrameReassembler::default();
        // Deliver out of order: 2, 0, 1.
        assert!(reasm.push_fragment(&pkts[2], 100).unwrap().0.is_none());
        assert!(reasm.push_fragment(&pkts[0], 105).unwrap().0.is_none());
        let (frame, pli) = reasm.push_fragment(&pkts[1], 110).unwrap();
        assert!(!pli);
        let frame = frame.unwrap();
        assert_eq!(frame.nal_bytes, au);
        assert_eq!(frame.frame_id, 10);

        // Rate-limited PLI: first succeeds, second within 250ms suppressed, third after 250ms succeeds.
        assert!(reasm.request_pli_now(200));
        assert!(!reasm.request_pli_now(350));
        assert!(reasm.request_pli_now(460));
    }

    #[test]
    fn adaptive_controller_throttles_on_static_screen_and_loss() {
        let mut ctrl = AdaptiveVideoController::default();
        let high = ctrl.update(
            VideoLinkSample {
                rtt_ms: 10,
                loss_permille: 0,
                estimated_bps: 30_000_000,
                media_queue_depth: 0,
            },
            false,
        );
        assert_eq!(high.target_fps, 60);

        let idle = ctrl.update(
            VideoLinkSample {
                rtt_ms: 10,
                loss_permille: 0,
                estimated_bps: 30_000_000,
                media_queue_depth: 0,
            },
            true,
        );
        assert_eq!(idle.target_fps, 2);

        let lossy = ctrl.update(
            VideoLinkSample {
                rtt_ms: 80,
                loss_permille: 50,
                estimated_bps: 10_000_000,
                media_queue_depth: 16,
            },
            false,
        );
        assert!(lossy.bitrate_bps < high.bitrate_bps);
        assert_eq!(lossy.target_fps, 30);
    }
}
