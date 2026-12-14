//! Pure-Rust Annex-B NAL unit parser and AVCC/HVCC 4-byte length-prefix converter.
//!
//! Used by `luciola-remote-uniffi` so iOS (`AVSampleBufferDisplayLayer` /
//! `VideoToolbox`) receives ready-to-decode AVCC/HVCC sample buffers plus
//! extracted VPS/SPS/PPS parameter sets without Swift bit-twiddling, while
//! Android (`MediaCodec`) can consume either Annex-B directly or extracted CSDs.

use crate::FfiVideoCodec;

/// Parsed parameter sets and AVCC/HVCC sample payload extracted from one Annex-B access unit.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiParsedVideoUnit {
    /// HEVC Video Parameter Sets (NAL type 32). Empty for H.264.
    pub vps: Vec<Vec<u8>>,
    /// Sequence Parameter Sets (H.264 type 7 / HEVC type 33).
    pub sps: Vec<Vec<u8>>,
    /// Picture Parameter Sets (H.264 type 8 / HEVC type 34).
    pub pps: Vec<Vec<u8>>,
    /// 4-byte big-endian length-prefixed VCL/slice NALs (excluding VPS/SPS/PPS/AUD),
    /// directly consumable by iOS `CMBlockBuffer` / `AVSampleBufferDisplayLayer`.
    pub avcc_sample_bytes: Vec<u8>,
    /// True if any VCL NAL in this access unit is an IDR / CRA random-access frame.
    pub is_idr: bool,
}

/// Split an Annex-B byte stream (`00 00 01` or `00 00 00 01` start codes) into raw NAL slices.
pub fn split_annex_b_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let len = data.len();
    let mut i = 0;
    while i + 2 < len {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            }
            if i + 3 < len && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    let mut nals = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let payload_start = starts[idx].1;
        let payload_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            len
        };
        if payload_start < payload_end {
            let nal = &data[payload_start..payload_end];
            if !nal.is_empty() {
                nals.push(nal);
            }
        }
    }
    nals
}

/// Parse one Annex-B access unit into parameter sets (`vps`, `sps`, `pps`) and
/// AVCC/HVCC 4-byte length-prefixed sample bytes for zero-copy native decoding.
pub fn parse_annex_b_access_unit(codec: FfiVideoCodec, annex_b: &[u8]) -> FfiParsedVideoUnit {
    let nals = split_annex_b_nals(annex_b);
    let mut vps = Vec::new();
    let mut sps = Vec::new();
    let mut pps = Vec::new();
    let mut avcc_sample_bytes = Vec::with_capacity(annex_b.len());
    let mut is_idr = false;

    for nal in nals {
        if nal.is_empty() {
            continue;
        }
        match codec {
            FfiVideoCodec::H264 => {
                let nal_type = nal[0] & 0x1f;
                match nal_type {
                    7 => sps.push(nal.to_vec()),
                    8 => pps.push(nal.to_vec()),
                    9 => {
                        // Access Unit Delimiter — skip for AVCC sample buffer.
                    }
                    _ => {
                        if nal_type == 5 {
                            is_idr = true;
                        }
                        append_length_prefixed(&mut avcc_sample_bytes, nal);
                    }
                }
            }
            FfiVideoCodec::Hevc => {
                let nal_type = (nal[0] >> 1) & 0x3f;
                match nal_type {
                    32 => vps.push(nal.to_vec()),
                    33 => sps.push(nal.to_vec()),
                    34 => pps.push(nal.to_vec()),
                    35 => {
                        // Access Unit Delimiter — skip for HVCC sample buffer.
                    }
                    _ => {
                        // HEVC IDR_W_RADL (19), IDR_N_LP (20), CRA_NUT (21)
                        if matches!(nal_type, 19..=21) {
                            is_idr = true;
                        }
                        append_length_prefixed(&mut avcc_sample_bytes, nal);
                    }
                }
            }
        }
    }

    FfiParsedVideoUnit {
        vps,
        sps,
        pps,
        avcc_sample_bytes,
        is_idr,
    }
}

fn append_length_prefixed(out: &mut Vec<u8>, nal: &[u8]) {
    if let Ok(len) = u32::try_from(nal.len()) {
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(nal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h264_annex_b_extracts_sps_pps_and_builds_avcc_sample() {
        // 4-byte SPS (0x67), 3-byte PPS (0x68), 4-byte IDR slice (0x65)
        let stream: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, // SPS
            0x00, 0x00, 0x01, 0x68, 0xee, 0x3c, // PPS
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, // IDR
        ];
        let parsed = parse_annex_b_access_unit(FfiVideoCodec::H264, &stream);
        assert!(parsed.vps.is_empty());
        assert_eq!(parsed.sps, vec![vec![0x67, 0x64, 0x00, 0x28]]);
        assert_eq!(parsed.pps, vec![vec![0x68, 0xee, 0x3c]]);
        assert!(parsed.is_idr);
        assert_eq!(
            parsed.avcc_sample_bytes,
            vec![0x00, 0x00, 0x00, 0x04, 0x65, 0x88, 0x84, 0x21]
        );
    }

    #[test]
    fn hevc_annex_b_extracts_vps_sps_pps_and_builds_hvcc_sample() {
        // HEVC NAL types: VPS=32 (0x40), SPS=33 (0x42), PPS=34 (0x44), IDR_W_RADL=19 (0x26)
        let stream: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, // VPS
            0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, // SPS
            0x00, 0x00, 0x01, 0x44, 0x01, 0xc1, // PPS
            0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf, 0x00, // IDR_W_RADL
        ];
        let parsed = parse_annex_b_access_unit(FfiVideoCodec::Hevc, &stream);
        assert_eq!(parsed.vps, vec![vec![0x40, 0x01, 0x0c]]);
        assert_eq!(parsed.sps, vec![vec![0x42, 0x01, 0x01]]);
        assert_eq!(parsed.pps, vec![vec![0x44, 0x01, 0xc1]]);
        assert!(parsed.is_idr);
        assert_eq!(
            parsed.avcc_sample_bytes,
            vec![0x00, 0x00, 0x00, 0x04, 0x26, 0x01, 0xaf, 0x00]
        );
    }
}
