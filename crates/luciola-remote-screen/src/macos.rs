//! Real macOS display enumeration (`CGGetActiveDisplayList`), Screen Recording
//! permission probe (`CGPreflightScreenCaptureAccess`), and hardware H.264/HEVC
//! encoding via Apple `VideoToolbox` (`VTCompressionSession`).

use crate::{
    CapturedFrame, EncodedAccessUnit, NativePipelineKind, PixelFormat, ScreenCaptureBackend,
    ScreenError, VideoEncoder,
};
use luciola_remote_proto::{DisplayInfo, RemoteErrorCode, VideoCodec, VideoEncodeTarget};
use std::ffi::c_void;
use std::sync::Mutex;

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFNumberRef = *const c_void;
type CFBooleanRef = *const c_void;
type CFDataRef = *const c_void;
type CVPixelBufferRef = *mut c_void;
type CMFormatDescriptionRef = *const c_void;
type CMSampleBufferRef = *mut c_void;
type CMBlockBufferRef = *mut c_void;
type VTCompressionSessionRef = *mut c_void;
type CGDirectDisplayID = u32;
type OSStatus = i32;

const K_CV_PIXEL_FORMAT_TYPE_32BGRA: u32 = 0x4247_5241; // 'BGRA'
const K_CM_VIDEO_CODEC_TYPE_H264: u32 = 0x6176_6331; // 'avc1'
const K_CM_VIDEO_CODEC_TYPE_HEVC: u32 = 0x6876_6331; // 'hvc1'
const K_CF_NUMBER_SINT32_TYPE: isize = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

impl CMTime {
    const INVALID: Self = Self {
        value: 0,
        timescale: 0,
        flags: 0,
        epoch: 0,
    };

    fn from_micros(pts_us: u64) -> Self {
        Self {
            value: pts_us as i64,
            timescale: 1_000_000,
            flags: 1, // kCMTimeFlags_Valid
            epoch: 0,
        }
    }
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFBooleanTrue: CFBooleanRef;
    static kCFBooleanFalse: CFBooleanRef;
    static kCFTypeDictionaryKeyCallBacks: u8;
    static kCFTypeDictionaryValueCallBacks: u8;

    fn CFRelease(cf: CFTypeRef);
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: isize,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
    fn CFDictionaryCreateMutable(
        allocator: CFAllocatorRef,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(
        the_dict: CFMutableDictionaryRef,
        key: *const c_void,
        value: *const c_void,
    );
    fn CFDataGetLength(the_data: CFDataRef) -> isize;
    fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> i32;
    fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
    fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> *mut c_void;
    fn CGDisplayModeGetPixelWidth(mode: *mut c_void) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: *mut c_void) -> usize;
    fn CGDisplayModeRelease(mode: *mut c_void);
    fn CGDisplayCreateImage(display: CGDirectDisplayID) -> *mut c_void;
    fn CGImageGetWidth(image: *mut c_void) -> usize;
    fn CGImageGetHeight(image: *mut c_void) -> usize;
    fn CGImageGetDataProvider(image: *mut c_void) -> *mut c_void;
    fn CGDataProviderCopyData(provider: *mut c_void) -> CFDataRef;
}

#[link(name = "CoreVideo", kind = "framework")]
extern "C" {
    fn CVPixelBufferCreate(
        allocator: CFAllocatorRef,
        width: usize,
        height: usize,
        pixel_format_type: u32,
        pixel_buffer_attributes: CFDictionaryRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> i32;
    fn CVPixelBufferLockBaseAddress(pixel_buffer: CVPixelBufferRef, lock_flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(pixel_buffer: CVPixelBufferRef, unlock_flags: u64) -> i32;
    fn CVPixelBufferGetBaseAddress(pixel_buffer: CVPixelBufferRef) -> *mut u8;
    fn CVPixelBufferGetBytesPerRow(pixel_buffer: CVPixelBufferRef) -> usize;
    fn CVPixelBufferRelease(pixel_buffer: CVPixelBufferRef);
}

#[link(name = "CoreMedia", kind = "framework")]
extern "C" {
    fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef;
    fn CMSampleBufferGetDataBuffer(sbuf: CMSampleBufferRef) -> CMBlockBufferRef;
    fn CMBlockBufferGetDataLength(the_buffer: CMBlockBufferRef) -> usize;
    fn CMBlockBufferCopyDataBytes(
        the_source_buffer: CMBlockBufferRef,
        offset_to_data: usize,
        data_length: usize,
        destination: *mut u8,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
        video_desc: CMFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
    fn CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
        video_desc: CMFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;
}

#[link(name = "VideoToolbox", kind = "framework")]
extern "C" {
    static kVTCompressionPropertyKey_RealTime: CFStringRef;
    static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
    static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
    static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
    static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;

    fn VTCompressionSessionCreate(
        allocator: CFAllocatorRef,
        width: i32,
        height: i32,
        codec_type: u32,
        encoder_specification: CFDictionaryRef,
        source_image_buffer_attributes: CFDictionaryRef,
        compressed_data_allocator: CFAllocatorRef,
        output_callback: extern "C" fn(
            output_callback_ref_con: *mut c_void,
            source_frame_ref_con: *mut c_void,
            status: OSStatus,
            info_flags: u32,
            sample_buffer: CMSampleBufferRef,
        ),
        output_callback_ref_con: *mut c_void,
        compression_session_out: *mut VTCompressionSessionRef,
    ) -> OSStatus;
    fn VTSessionSetProperty(
        session: VTCompressionSessionRef,
        property_key: CFStringRef,
        property_value: CFTypeRef,
    ) -> OSStatus;
    fn VTCompressionSessionPrepareToEncodeFrames(session: VTCompressionSessionRef) -> OSStatus;
    fn VTCompressionSessionEncodeFrame(
        session: VTCompressionSessionRef,
        image_buffer: CVPixelBufferRef,
        presentation_time_stamp: CMTime,
        duration: CMTime,
        frame_properties: CFDictionaryRef,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut u32,
    ) -> OSStatus;
    fn VTCompressionSessionCompleteFrames(
        session: VTCompressionSessionRef,
        complete_until_pts: CMTime,
    ) -> OSStatus;
    fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);
}

/// Probe macOS Screen Recording permission without prompting (`CGPreflightScreenCaptureAccess`).
pub fn has_screen_recording_permission() -> bool {
    // SAFETY: CGPreflightScreenCaptureAccess takes no arguments and returns a C bool.
    unsafe { CGPreflightScreenCaptureAccess() }
}

/// Real macOS screen capture backend backed by CoreGraphics display enumeration
/// and `CGPreflightScreenCaptureAccess` Fail-Closed permission checks.
pub struct MacOsScreenCaptureBackend;

impl MacOsScreenCaptureBackend {
    /// Create a new macOS native screen capture backend.
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOsScreenCaptureBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    // Sample every 64th byte for sub-millisecond static-frame detection on 4K BGRA buffers.
    for &b in bytes.iter().step_by(64) {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

impl ScreenCaptureBackend for MacOsScreenCaptureBackend {
    fn pipeline_kind(&self) -> NativePipelineKind {
        NativePipelineKind::MacOsScreenCaptureKitVideoToolbox
    }

    fn list_displays(&self) -> Result<Vec<DisplayInfo>, ScreenError> {
        let mut ids = [0u32; 16];
        let mut count = 0u32;
        // SAFETY: Valid output buffer and count pointer for CGGetActiveDisplayList.
        let rc = unsafe { CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) };
        if rc != 0 {
            return Err(ScreenError::Pipeline(format!(
                "CGGetActiveDisplayList failed with status {rc}"
            )));
        }
        let main_id = unsafe { CGMainDisplayID() };
        let mut out = Vec::with_capacity(count as usize);
        for (idx, &id) in ids.iter().take(count as usize).enumerate() {
            let logical_w = unsafe { CGDisplayPixelsWide(id) }.max(1) as u32;
            let logical_h = unsafe { CGDisplayPixelsHigh(id) }.max(1) as u32;
            let (pixel_w, pixel_h, scale_permille) = unsafe {
                let mode = CGDisplayCopyDisplayMode(id);
                if mode.is_null() {
                    (logical_w, logical_h, 1000u32)
                } else {
                    let pw = (CGDisplayModeGetPixelWidth(mode) as u32).max(logical_w);
                    let ph = (CGDisplayModeGetPixelHeight(mode) as u32).max(logical_h);
                    CGDisplayModeRelease(mode);
                    let scale = ((pw as u64 * 1000) / (logical_w as u64)).clamp(1000, 4000) as u32;
                    (pw, ph, scale)
                }
            };
            out.push(DisplayInfo {
                display_id: id,
                name: if id == main_id {
                    "Main Display".to_string()
                } else {
                    format!("Display {}", idx + 1)
                },
                width: pixel_w,
                height: pixel_h,
                scale_permille,
                is_primary: id == main_id,
            });
        }
        Ok(out)
    }

    fn capture_frame(&self, display_id: u32) -> Result<CapturedFrame, ScreenError> {
        if !has_screen_recording_permission() {
            return Err(ScreenError::Permission {
                code: RemoteErrorCode::ScreenPermissionMissing,
                message: "macOS Screen Recording permission not granted (CGPreflightScreenCaptureAccess=false)".into(),
            });
        }
        let target_id = if display_id == 0 {
            unsafe { CGMainDisplayID() }
        } else {
            display_id
        };
        // SAFETY: CoreGraphics display snapshot freed via CFRelease before returning.
        unsafe {
            let img = CGDisplayCreateImage(target_id);
            if img.is_null() {
                return Err(ScreenError::Permission {
                    code: RemoteErrorCode::ScreenPermissionMissing,
                    message: "CGDisplayCreateImage returned null (Screen Recording permission or ScreenCaptureKit host required)".into(),
                });
            }
            let width = CGImageGetWidth(img) as u32;
            let height = CGImageGetHeight(img) as u32;
            let provider = CGImageGetDataProvider(img);
            let cf_data = CGDataProviderCopyData(provider);
            if cf_data.is_null() {
                CFRelease(img as CFTypeRef);
                return Err(ScreenError::Pipeline("CGDataProviderCopyData returned null".into()));
            }
            let len = CFDataGetLength(cf_data) as usize;
            let ptr = CFDataGetBytePtr(cf_data);
            let data = std::slice::from_raw_parts(ptr, len).to_vec();
            CFRelease(cf_data);
            CFRelease(img as CFTypeRef);

            let content_hash = fnv1a_hash(&data);
            let pts_us = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_micros() as u64)
                .unwrap_or(0);
            Ok(CapturedFrame {
                display_id: target_id,
                width,
                height,
                pts_us,
                format: PixelFormat::Bgra8,
                content_hash,
                data,
            })
        }
    }
}

struct CallbackSink {
    codec: VideoCodec,
    last_nal: Mutex<Option<(Vec<u8>, bool)>>,
}

extern "C" fn vt_output_callback(
    output_callback_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: u32,
    sample_buffer: CMSampleBufferRef,
) {
    if status != 0 || sample_buffer.is_null() || output_callback_ref_con.is_null() {
        return;
    }
    // SAFETY: output_callback_ref_con points to a pinned Box<CallbackSink> alive for the session's lifetime.
    let sink = unsafe { &*(output_callback_ref_con as *const CallbackSink) };
    let mut annex_b = Vec::new();
    let mut is_keyframe = false;

    unsafe {
        let block_buf = CMSampleBufferGetDataBuffer(sample_buffer);
        if block_buf.is_null() {
            return;
        }
        let total_len = CMBlockBufferGetDataLength(block_buf);
        if total_len < 4 {
            return;
        }
        let mut raw = vec![0u8; total_len];
        if CMBlockBufferCopyDataBytes(block_buf, 0, total_len, raw.as_mut_ptr()) != 0 {
            return;
        }

        // Detect IDR NAL unit inside AVCC/HVCC 4-byte length-prefixed slices.
        let mut pos = 0usize;
        let mut nal_slices = Vec::new();
        while pos + 4 <= raw.len() {
            let nal_len =
                u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
            pos += 4;
            if nal_len == 0 || pos + nal_len > raw.len() {
                break;
            }
            let slice = &raw[pos..pos + nal_len];
            let hdr = slice[0];
            match sink.codec {
                VideoCodec::H264 => {
                    if (hdr & 0x1F) == 5 {
                        is_keyframe = true;
                    }
                }
                VideoCodec::Hevc => {
                    let nal_type = (hdr >> 1) & 0x3F;
                    if nal_type == 19 || nal_type == 20 {
                        is_keyframe = true;
                    }
                }
            }
            nal_slices.push(slice);
            pos += nal_len;
        }

        // Prepend parameter sets (SPS/PPS for H.264, VPS/SPS/PPS for HEVC) on keyframes.
        if is_keyframe {
            let desc = CMSampleBufferGetFormatDescription(sample_buffer);
            if !desc.is_null() {
                let mut count: usize = 0;
                let mut hdr_len: i32 = 4;
                let rc = match sink.codec {
                    VideoCodec::H264 => CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                        desc,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &mut count,
                        &mut hdr_len,
                    ),
                    VideoCodec::Hevc => CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                        desc,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &mut count,
                        &mut hdr_len,
                    ),
                };
                if rc == 0 {
                    for i in 0..count {
                        let mut ptr: *const u8 = std::ptr::null();
                        let mut size: usize = 0;
                        let prc = match sink.codec {
                            VideoCodec::H264 => CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                                desc,
                                i,
                                &mut ptr,
                                &mut size,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                            ),
                            VideoCodec::Hevc => CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                                desc,
                                i,
                                &mut ptr,
                                &mut size,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                            ),
                        };
                        if prc == 0 && !ptr.is_null() && size > 0 {
                            annex_b.extend_from_slice(&[0, 0, 0, 1]);
                            annex_b.extend_from_slice(std::slice::from_raw_parts(ptr, size));
                        }
                    }
                }
            }
        }

        for slice in nal_slices {
            annex_b.extend_from_slice(&[0, 0, 0, 1]);
            annex_b.extend_from_slice(slice);
        }
    }

    if !annex_b.is_empty() {
        if let Ok(mut guard) = sink.last_nal.lock() {
            *guard = Some((annex_b, is_keyframe));
        }
    }
}

struct SessionState {
    session: VTCompressionSessionRef,
    width: u32,
    height: u32,
    codec: VideoCodec,
    chroma_444: bool,
    sink: Box<CallbackSink>,
}

// SAFETY: Access to VTCompressionSessionRef is strictly serialized by the outer Mutex.
unsafe impl Send for SessionState {}

impl Drop for SessionState {
    fn drop(&mut self) {
        if !self.session.is_null() {
            unsafe {
                VTCompressionSessionInvalidate(self.session);
                CFRelease(self.session as CFTypeRef);
            }
            self.session = std::ptr::null_mut();
        }
    }
}

/// Real Apple hardware H.264 / HEVC encoder powered by `VideoToolbox`
/// (`VTCompressionSession`) with zero B-frames and Annex-B NAL output.
pub struct MacOsVideoToolboxEncoder {
    state: Mutex<SessionState>,
}

impl MacOsVideoToolboxEncoder {
    /// Create a real-time hardware `VideoToolbox` encoder for the given dimensions and codec.
    pub fn new(
        width: u32,
        height: u32,
        codec: VideoCodec,
        chroma_444: bool,
    ) -> Result<Self, ScreenError> {
        let mut sink = Box::new(CallbackSink {
            codec,
            last_nal: Mutex::new(None),
        });
        let sink_ptr: *mut c_void = (&mut *sink as *mut CallbackSink).cast();
        let codec_type = match codec {
            VideoCodec::H264 => K_CM_VIDEO_CODEC_TYPE_H264,
            VideoCodec::Hevc => K_CM_VIDEO_CODEC_TYPE_HEVC,
        };
        let mut session: VTCompressionSessionRef = std::ptr::null_mut();
        // SAFETY: Valid parameters for VTCompressionSessionCreate.
        let status = unsafe {
            VTCompressionSessionCreate(
                std::ptr::null(),
                width as i32,
                height as i32,
                codec_type,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                vt_output_callback,
                sink_ptr,
                &mut session,
            )
        };
        if status != 0 || session.is_null() {
            return Err(ScreenError::Pipeline(format!(
                "VTCompressionSessionCreate({codec:?} {width}x{height}) failed: OSStatus={status}"
            )));
        }
        unsafe {
            let _ = VTSessionSetProperty(
                session,
                kVTCompressionPropertyKey_RealTime,
                kCFBooleanTrue as CFTypeRef,
            );
            let _ = VTSessionSetProperty(
                session,
                kVTCompressionPropertyKey_AllowFrameReordering,
                kCFBooleanFalse as CFTypeRef,
            );
            let _ = VTCompressionSessionPrepareToEncodeFrames(session);
        }
        Ok(Self {
            state: Mutex::new(SessionState {
                session,
                width,
                height,
                codec,
                chroma_444,
                sink,
            }),
        })
    }
}

impl VideoEncoder for MacOsVideoToolboxEncoder {
    fn is_hardware(&self) -> bool {
        true
    }

    fn reconfigure(&mut self, target: VideoEncodeTarget) {
        let Ok(st) = self.state.lock() else { return };
        let bps = target.bitrate_bps as i32;
        let fps = target.target_fps as i32;
        unsafe {
            let bps_num = CFNumberCreate(
                std::ptr::null(),
                K_CF_NUMBER_SINT32_TYPE,
                (&bps as *const i32).cast(),
            );
            if !bps_num.is_null() {
                let _ = VTSessionSetProperty(
                    st.session,
                    kVTCompressionPropertyKey_AverageBitRate,
                    bps_num,
                );
                CFRelease(bps_num);
            }
            let fps_num = CFNumberCreate(
                std::ptr::null(),
                K_CF_NUMBER_SINT32_TYPE,
                (&fps as *const i32).cast(),
            );
            if !fps_num.is_null() {
                let _ = VTSessionSetProperty(
                    st.session,
                    kVTCompressionPropertyKey_ExpectedFrameRate,
                    fps_num,
                );
                CFRelease(fps_num);
            }
        }
    }

    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_keyframe: bool,
    ) -> Result<EncodedAccessUnit, ScreenError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| ScreenError::Pipeline("encoder mutex poisoned".into()))?;
        if frame.width != st.width || frame.height != st.height {
            let codec_type = match st.codec {
                VideoCodec::H264 => K_CM_VIDEO_CODEC_TYPE_H264,
                VideoCodec::Hevc => K_CM_VIDEO_CODEC_TYPE_HEVC,
            };
            let sink_ptr: *mut c_void = (&mut *st.sink as *mut CallbackSink).cast();
            let mut new_session: VTCompressionSessionRef = std::ptr::null_mut();
            let status = unsafe {
                VTCompressionSessionCreate(
                    std::ptr::null(),
                    frame.width as i32,
                    frame.height as i32,
                    codec_type,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    vt_output_callback,
                    sink_ptr,
                    &mut new_session,
                )
            };
            if status != 0 || new_session.is_null() {
                return Err(ScreenError::Pipeline(format!(
                    "VTCompressionSessionCreate resize ({}x{}) failed: OSStatus={status}",
                    frame.width, frame.height
                )));
            }
            unsafe {
                let _ = VTSessionSetProperty(
                    new_session,
                    kVTCompressionPropertyKey_RealTime,
                    kCFBooleanTrue as CFTypeRef,
                );
                let _ = VTSessionSetProperty(
                    new_session,
                    kVTCompressionPropertyKey_AllowFrameReordering,
                    kCFBooleanFalse as CFTypeRef,
                );
                let _ = VTCompressionSessionPrepareToEncodeFrames(new_session);
                if !st.session.is_null() {
                    VTCompressionSessionInvalidate(st.session);
                    CFRelease(st.session as CFTypeRef);
                }
            }
            st.session = new_session;
            st.width = frame.width;
            st.height = frame.height;
        }
        if frame.format != PixelFormat::Bgra8 {
            return Err(ScreenError::Pipeline(format!(
                "MacOsVideoToolboxEncoder expects Bgra8, got {:?}",
                frame.format
            )));
        }
        let row_bytes = (st.width as usize) * 4;
        let expected = row_bytes * (st.height as usize);
        if frame.data.len() < expected {
            return Err(ScreenError::Pipeline(format!(
                "BGRA buffer too small: {} < {}",
                frame.data.len(),
                expected
            )));
        }

        if let Ok(mut guard) = st.sink.last_nal.lock() {
            *guard = None;
        }

        let mut pixel_buf: CVPixelBufferRef = std::ptr::null_mut();
        let rc = unsafe {
            CVPixelBufferCreate(
                std::ptr::null(),
                st.width as usize,
                st.height as usize,
                K_CV_PIXEL_FORMAT_TYPE_32BGRA,
                std::ptr::null(),
                &mut pixel_buf,
            )
        };
        if rc != 0 || pixel_buf.is_null() {
            return Err(ScreenError::Pipeline(format!(
                "CVPixelBufferCreate failed: status={rc}"
            )));
        }

        unsafe {
            CVPixelBufferLockBaseAddress(pixel_buf, 0);
            let dst_base = CVPixelBufferGetBaseAddress(pixel_buf);
            let dst_stride = CVPixelBufferGetBytesPerRow(pixel_buf);
            for y in 0..(st.height as usize) {
                let src_off = y * row_bytes;
                let dst_off = y * dst_stride;
                std::ptr::copy_nonoverlapping(
                    frame.data.as_ptr().add(src_off),
                    dst_base.add(dst_off),
                    row_bytes,
                );
            }
            CVPixelBufferUnlockBaseAddress(pixel_buf, 0);
        }

        let frame_props = if force_keyframe {
            unsafe {
                let dict = CFDictionaryCreateMutable(
                    std::ptr::null(),
                    1,
                    std::ptr::addr_of!(kCFTypeDictionaryKeyCallBacks).cast(),
                    std::ptr::addr_of!(kCFTypeDictionaryValueCallBacks).cast(),
                );
                if !dict.is_null() {
                    CFDictionarySetValue(
                        dict,
                        kVTEncodeFrameOptionKey_ForceKeyFrame,
                        kCFBooleanTrue,
                    );
                }
                dict
            }
        } else {
            std::ptr::null_mut()
        };

        let pts = CMTime::from_micros(frame.pts_us);
        let mut info_flags = 0u32;
        let enc_rc = unsafe {
            VTCompressionSessionEncodeFrame(
                st.session,
                pixel_buf,
                pts,
                CMTime::INVALID,
                frame_props as CFDictionaryRef,
                std::ptr::null_mut(),
                &mut info_flags,
            )
        };
        unsafe {
            if !frame_props.is_null() {
                CFRelease(frame_props as CFTypeRef);
            }
            CVPixelBufferRelease(pixel_buf);
        }
        if enc_rc != 0 {
            return Err(ScreenError::Pipeline(format!(
                "VTCompressionSessionEncodeFrame failed: OSStatus={enc_rc}"
            )));
        }

        let comp_rc = unsafe { VTCompressionSessionCompleteFrames(st.session, pts) };
        if comp_rc != 0 {
            return Err(ScreenError::Pipeline(format!(
                "VTCompressionSessionCompleteFrames failed: OSStatus={comp_rc}"
            )));
        }

        let produced = st
            .sink
            .last_nal
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| {
                ScreenError::Pipeline("VideoToolbox did not emit an Annex-B access unit".into())
            })?;

        Ok(EncodedAccessUnit {
            display_id: frame.display_id,
            pts_us: frame.pts_us,
            codec: st.codec,
            is_keyframe: produced.1,
            chroma_444: st.chroma_444,
            nal_bytes: produced.0,
        })
    }
}
