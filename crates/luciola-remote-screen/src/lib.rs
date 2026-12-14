//! Cross-platform screen capture & hardware video encoding pipeline.
//!
//! - Phase 3 baseline: **H.264 (AVC) 4:2:0 Annex-B**, zero B-frames, 1–15 Mbps
//!   adaptive bitrate, 1080p @ 30/60fps, static-screen throttling down to 1–2fps.
//! - Phase 4 extensions: HEVC (`remote_hevc_v1`), 4:4:4 sharp-text mode
//!   (`remote_444_v1`), multi-display independent streams (`remote_multi_display_v1`),
//!   and Opus audio frame container (`remote_audio_v1`).
//! - Honest degradation (R7): surfaces `ScreenPermissionMissing`, `PortalDenied`,
//!   and `HardwareEncoderUnavailable` cleanly to the controller UI.

#![deny(missing_docs)]

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub mod macos_virtual_display;
#[cfg(target_os = "macos")]
pub use macos::{has_screen_recording_permission, MacOsScreenCaptureBackend, MacOsVideoToolboxEncoder};
#[cfg(target_os = "macos")]
pub use macos_virtual_display::{MacOsVirtualDisplay, VirtualDisplaySpec};

use luciola_remote_proto::{
    AdaptiveVideoController, DisplayInfo, RemoteCapability, RemoteErrorCode, VideoCodec,
    VideoEncodeTarget, VideoFrameFragmenter, VideoLinkSample, FLAG_CHROMA_444, FLAG_KEYFRAME,
};
use thiserror::Error;

/// Errors produced by screen capture or video encoding backends.
#[derive(Debug, Error)]
pub enum ScreenError {
    /// OS screen capture permission missing or denied by portal.
    #[error("screen permission error ({code:?}): {message}")]
    Permission {
        /// Structured error code for controller UI.
        code: RemoteErrorCode,
        /// Human-readable explanation.
        message: String,
    },
    /// Encoder or capture pipeline failure.
    #[error("screen pipeline error: {0}")]
    Pipeline(String),
    /// Fragmentation/protocol error.
    #[error("proto error: {0}")]
    Proto(#[from] luciola_remote_proto::ProtoError),
}

/// Active native capture/encode backend descriptor reported in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativePipelineKind {
    /// macOS ScreenCaptureKit + VideoToolbox.
    MacOsScreenCaptureKitVideoToolbox,
    /// Windows DXGI Desktop Duplication + NVENC / MediaFoundation.
    WindowsDxgiHardware,
    /// Linux PipeWire (xdg-desktop-portal) / XShm + VAAPI / NVENC.
    LinuxPipeWireVaapi,
    /// Honest software fallback when hardware encoding is unavailable.
    SoftwareFallback,
}

/// Pixel format of a raw captured frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// 32-bit BGRA (native for macOS ScreenCaptureKit & Windows DXGI).
    Bgra8,
    /// NV12 4:2:0 semi-planar YUV.
    Nv12,
    /// YUV 4:4:4 planar (Phase 4 sharp-text mode).
    Yuv444,
}

/// Raw captured desktop frame ready for encoding.
#[derive(Debug, Clone)]
pub struct CapturedFrame {
    /// Display stream identifier.
    pub display_id: u32,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Capture timestamp in microseconds.
    pub pts_us: u64,
    /// Pixel format.
    pub format: PixelFormat,
    /// Frame content hash (used for zero-cost static-screen detection).
    pub content_hash: u64,
    /// Raw pixel buffer.
    pub data: Vec<u8>,
}

/// Encoded Annex-B video access unit produced by a [`VideoEncoder`].
#[derive(Debug, Clone)]
pub struct EncodedAccessUnit {
    /// Display identifier.
    pub display_id: u32,
    /// Presentation timestamp in microseconds.
    pub pts_us: u64,
    /// Video codec used.
    pub codec: VideoCodec,
    /// True when this access unit starts with an IDR keyframe (SPS/PPS + IDR).
    pub is_keyframe: bool,
    /// True when encoded in 4:4:4 sharp-text mode.
    pub chroma_444: bool,
    /// Annex-B NAL unit stream.
    pub nal_bytes: Vec<u8>,
}

/// Negotiated encoding profile for a display stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodeProfile {
    /// Selected video codec (`H264` baseline, `Hevc` when negotiated).
    pub codec: VideoCodec,
    /// True when 4:4:4 sharp-text mode is active.
    pub chroma_444: bool,
    /// Target bitrate in bps (1–15 Mbps).
    pub bitrate_bps: u32,
    /// Target frame rate (1–60 fps).
    pub target_fps: u8,
    /// Zero B-frames for minimal encode/decode latency.
    pub zero_latency: bool,
}

impl EncodeProfile {
    /// Derive the best mutually supported encode profile from negotiated capabilities.
    pub fn from_negotiated(caps: &[RemoteCapability]) -> Self {
        let codec = if caps.contains(&RemoteCapability::RemoteHevcV1) {
            VideoCodec::Hevc
        } else {
            VideoCodec::H264
        };
        let chroma_444 = caps.contains(&RemoteCapability::Remote444V1);
        Self {
            codec,
            chroma_444,
            bitrate_bps: 6_000_000,
            target_fps: 60,
            zero_latency: true,
        }
    }
}

/// Platform screen capture backend abstraction.
pub trait ScreenCaptureBackend: Send + Sync {
    /// Return the native pipeline kind on this host.
    fn pipeline_kind(&self) -> NativePipelineKind;
    /// Enumerate available displays (or return honest permission error).
    fn list_displays(&self) -> Result<Vec<DisplayInfo>, ScreenError>;
    /// Capture the next frame for `display_id`.
    fn capture_frame(&self, display_id: u32) -> Result<CapturedFrame, ScreenError>;
}

/// Hardware (or honest software fallback) video encoder trait.
pub trait VideoEncoder: Send + Sync {
    /// True when backed by hardware acceleration (VideoToolbox / NVENC / MediaFoundation / VAAPI).
    fn is_hardware(&self) -> bool;
    /// Reconfigure bitrate / fps dynamically from `LinkMetrics`.
    fn reconfigure(&mut self, target: VideoEncodeTarget);
    /// Encode one raw captured frame; `force_keyframe` honors incoming PLI requests.
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_keyframe: bool,
    ) -> Result<EncodedAccessUnit, ScreenError>;
}

/// Phase 4 Opus audio packet container (carried on P1 Interactive lane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpusAudioFrame {
    /// Presentation timestamp in microseconds.
    pub pts_us: u64,
    /// Sample rate in Hz (typically `48_000`).
    pub sample_rate: u32,
    /// Channel count (`1` = mono, `2` = stereo).
    pub channels: u8,
    /// Encoded Opus packet bytes.
    pub opus_bytes: Vec<u8>,
}

/// Orchestrates adaptive encoding, static-screen throttling (1–2fps), PLI
/// keyframe pacing (min 250ms), and MTU fragmentation into `MediaDatagram`s.
pub struct ScreenStreamPump {
    profile: EncodeProfile,
    controller: AdaptiveVideoController,
    fragmenter: VideoFrameFragmenter,
    next_frame_id: u32,
    last_content_hash: Option<u64>,
    last_idr_ms: Option<u64>,
    pending_pli: bool,
}

impl ScreenStreamPump {
    /// Create a screen pump for a display stream with negotiated capabilities.
    pub fn new(negotiated_caps: &[RemoteCapability], max_fragment_payload: usize) -> Self {
        Self {
            profile: EncodeProfile::from_negotiated(negotiated_caps),
            controller: AdaptiveVideoController::default(),
            fragmenter: VideoFrameFragmenter::new(max_fragment_payload),
            next_frame_id: 1,
            last_content_hash: None,
            last_idr_ms: None,
            pending_pli: true, // Always start stream with an IDR keyframe.
        }
    }

    /// Record an incoming PLI keyframe request from P0 Control channel.
    pub fn request_keyframe(&mut self) {
        self.pending_pli = true;
    }

    /// Active encoding profile.
    pub fn profile(&self) -> &EncodeProfile {
        &self.profile
    }

    /// Process one captured frame against current link metrics, returning
    /// ready-to-send `MediaDatagram` fragment payloads and `(is_keyframe, target)`.
    pub fn step(
        &mut self,
        encoder: &mut dyn VideoEncoder,
        frame: &CapturedFrame,
        metrics: VideoLinkSample,
        now_ms: u64,
    ) -> Result<(Vec<Vec<u8>>, bool, VideoEncodeTarget), ScreenError> {
        let is_static = self.last_content_hash == Some(frame.content_hash);
        self.last_content_hash = Some(frame.content_hash);

        let target = self.controller.update(metrics, is_static);
        self.profile.bitrate_bps = target.bitrate_bps;
        self.profile.target_fps = target.target_fps;
        encoder.reconfigure(target);

        // Enforce 250ms minimum spacing between PLI-triggered IDR frames.
        let force_idr = self.pending_pli
            && self
                .last_idr_ms
                .is_none_or(|last| now_ms.saturating_sub(last) >= 250);

        let au = encoder.encode(frame, force_idr)?;
        if au.is_keyframe {
            self.pending_pli = false;
            self.last_idr_ms = Some(now_ms);
        }

        let mut flags = 0u8;
        if au.is_keyframe {
            flags |= FLAG_KEYFRAME;
        }
        if au.chroma_444 {
            flags |= FLAG_CHROMA_444;
        }
        let frame_id = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1).max(1);
        let fragments = self.fragmenter.fragment(
            au.display_id,
            frame_id,
            au.pts_us,
            au.codec,
            flags,
            &au.nal_bytes,
        )?;
        Ok((fragments, au.is_keyframe, target))
    }
}

/// Detect the default native pipeline kind for the compiled target OS.
pub fn host_native_pipeline_kind() -> NativePipelineKind {
    #[cfg(target_os = "macos")]
    {
        NativePipelineKind::MacOsScreenCaptureKitVideoToolbox
    }
    #[cfg(target_os = "windows")]
    {
        NativePipelineKind::WindowsDxgiHardware
    }
    #[cfg(target_os = "linux")]
    {
        NativePipelineKind::LinuxPipeWireVaapi
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        NativePipelineKind::SoftwareFallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubEncoder {
        codec: VideoCodec,
        chroma_444: bool,
        last_target: Option<VideoEncodeTarget>,
    }

    impl VideoEncoder for StubEncoder {
        fn is_hardware(&self) -> bool {
            true
        }
        fn reconfigure(&mut self, target: VideoEncodeTarget) {
            self.last_target = Some(target);
        }
        fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_keyframe: bool,
        ) -> Result<EncodedAccessUnit, ScreenError> {
            // Minimal Annex-B start code + fake NAL slice.
            let mut nal = vec![0, 0, 0, 1, if force_keyframe { 0x65 } else { 0x41 }];
            nal.extend_from_slice(&[0x55; 1024]);
            Ok(EncodedAccessUnit {
                display_id: frame.display_id,
                pts_us: frame.pts_us,
                codec: self.codec,
                is_keyframe: force_keyframe,
                chroma_444: self.chroma_444,
                nal_bytes: nal,
            })
        }
    }

    #[test]
    fn screen_pump_starts_with_idr_and_throttles_static_frames() {
        let caps = vec![
            RemoteCapability::RemoteScreenV1,
            RemoteCapability::RemoteHevcV1,
            RemoteCapability::Remote444V1,
        ];
        let mut pump = ScreenStreamPump::new(&caps, 512);
        assert_eq!(pump.profile().codec, VideoCodec::Hevc);
        assert!(pump.profile().chroma_444);

        let mut enc = StubEncoder {
            codec: VideoCodec::Hevc,
            chroma_444: true,
            last_target: None,
        };
        let frame = CapturedFrame {
            display_id: 1,
            width: 1920,
            height: 1080,
            pts_us: 1000,
            format: PixelFormat::Bgra8,
            content_hash: 0xDEAD_BEEF,
            data: vec![],
        };
        let metrics = VideoLinkSample {
            rtt_ms: 8,
            loss_permille: 0,
            estimated_bps: 30_000_000,
            media_queue_depth: 0,
        };

        let (frags1, is_kf1, target1) = pump.step(&mut enc, &frame, metrics, 100).unwrap();
        assert!(is_kf1);
        assert!(frags1.len() >= 2);
        assert_eq!(target1.target_fps, 60);

        // Identical content_hash triggers static-screen 2fps throttling.
        let (_frags2, is_kf2, target2) = pump.step(&mut enc, &frame, metrics, 150).unwrap();
        assert!(!is_kf2);
        assert_eq!(target2.target_fps, 2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn real_macos_videotoolbox_encodes_h264_and_hevc_annex_b() {
        let width = 640u32;
        let height = 360u32;
        let mut bgra = vec![0u8; (width * height * 4) as usize];
        for y in 0..height {
            for x in 0..width {
                let off = ((y * width + x) * 4) as usize;
                bgra[off] = (x & 0xFF) as u8;
                bgra[off + 1] = (y & 0xFF) as u8;
                bgra[off + 2] = ((x + y) & 0xFF) as u8;
                bgra[off + 3] = 255;
            }
        }
        let frame = CapturedFrame {
            display_id: 1,
            width,
            height,
            pts_us: 1_000_000,
            format: PixelFormat::Bgra8,
            content_hash: 0x1234_5678,
            data: bgra,
        };

        for codec in [VideoCodec::H264, VideoCodec::Hevc] {
            let mut enc = MacOsVideoToolboxEncoder::new(width, height, codec, false)
                .expect("VideoToolbox hardware encoder init");
            assert!(enc.is_hardware());
            let au = enc.encode(&frame, true).expect("VideoToolbox encode IDR");
            assert_eq!(au.codec, codec);
            assert!(au.is_keyframe, "{codec:?} first frame must be IDR keyframe");
            assert!(au.nal_bytes.starts_with(&[0, 0, 0, 1]), "{codec:?} must emit Annex-B start code");
            assert!(au.nal_bytes.len() > 32, "{codec:?} encoded NAL too small: {}", au.nal_bytes.len());
        }

        let backend = MacOsScreenCaptureBackend::new();
        let displays = backend.list_displays().expect("CGGetActiveDisplayList");
        assert!(!displays.is_empty(), "expected at least one macOS display");
        let perm = has_screen_recording_permission();
        if !perm {
            let err = backend.capture_frame(0).unwrap_err();
            assert!(matches!(
                err,
                ScreenError::Permission { code: RemoteErrorCode::ScreenPermissionMissing, .. }
            ));
        }
    }
}
