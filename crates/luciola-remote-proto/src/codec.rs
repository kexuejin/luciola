//! Compact wire codecs for Control, HID, and PTY sub-channels.

use crate::{ControlMessage, HidEvent, ProtoError, PtyMessage};

/// PTY frame tag: terminal data bytes.
pub const PTY_TAG_DATA: u8 = 0x01;
/// PTY frame tag: window resize `{ cols, rows }`.
pub const PTY_TAG_RESIZE: u8 = 0x02;
/// PTY frame tag: signal or graceful close.
pub const PTY_TAG_SIGNAL: u8 = 0x03;

/// Encode a length-prefixed JSON [`ControlMessage`] frame (`[len: u32be][json]`).
pub fn encode_control(msg: &ControlMessage) -> Result<Vec<u8>, ProtoError> {
    let body = serde_json::to_vec(msg)?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a [`ControlMessage`] from a length-prefixed frame buffer.
pub fn decode_control(buf: &[u8]) -> Result<ControlMessage, ProtoError> {
    if buf.len() < 4 {
        return Err(ProtoError::Malformed("control header truncated".into()));
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return Err(ProtoError::Malformed("control body truncated".into()));
    }
    Ok(serde_json::from_slice(&buf[4..4 + len])?)
}

/// Encode a length-prefixed JSON [`HidEvent`] frame (`[len: u32be][json]`).
pub fn encode_hid(event: &HidEvent) -> Result<Vec<u8>, ProtoError> {
    let body = serde_json::to_vec(event)?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a [`HidEvent`] from a length-prefixed frame buffer.
pub fn decode_hid(buf: &[u8]) -> Result<HidEvent, ProtoError> {
    if buf.len() < 4 {
        return Err(ProtoError::Malformed("hid header truncated".into()));
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return Err(ProtoError::Malformed("hid body truncated".into()));
    }
    Ok(serde_json::from_slice(&buf[4..4 + len])?)
}

/// Encode a binary [`PtyMessage`] frame:
/// `[tag: u8][session_id: u32be][payload_len: u32be][payload]`.
pub fn encode_pty(msg: &PtyMessage) -> Vec<u8> {
    match msg {
        PtyMessage::Data { session_id, bytes } => {
            let mut out = Vec::with_capacity(9 + bytes.len());
            out.push(PTY_TAG_DATA);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
            out
        }
        PtyMessage::Resize {
            session_id,
            cols,
            rows,
        } => {
            let mut out = Vec::with_capacity(13);
            out.push(PTY_TAG_RESIZE);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&4u32.to_be_bytes());
            out.extend_from_slice(&cols.to_be_bytes());
            out.extend_from_slice(&rows.to_be_bytes());
            out
        }
        PtyMessage::Signal { session_id, signal } => {
            let mut out = Vec::with_capacity(10);
            out.push(PTY_TAG_SIGNAL);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&1u32.to_be_bytes());
            out.push(*signal);
            out
        }
    }
}

/// Decode a binary [`PtyMessage`] frame.
pub fn decode_pty(buf: &[u8]) -> Result<PtyMessage, ProtoError> {
    if buf.len() < 9 {
        return Err(ProtoError::Malformed("pty frame header truncated".into()));
    }
    let tag = buf[0];
    let session_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let len = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) as usize;
    if buf.len() < 9 + len {
        return Err(ProtoError::Malformed("pty frame payload truncated".into()));
    }
    let payload = &buf[9..9 + len];
    match tag {
        PTY_TAG_DATA => Ok(PtyMessage::Data {
            session_id,
            bytes: payload.to_vec(),
        }),
        PTY_TAG_RESIZE => {
            if payload.len() != 4 {
                return Err(ProtoError::Malformed(
                    "pty resize payload must be 4 bytes".into(),
                ));
            }
            let cols = u16::from_be_bytes([payload[0], payload[1]]);
            let rows = u16::from_be_bytes([payload[2], payload[3]]);
            Ok(PtyMessage::Resize {
                session_id,
                cols,
                rows,
            })
        }
        PTY_TAG_SIGNAL => {
            if payload.len() != 1 {
                return Err(ProtoError::Malformed(
                    "pty signal payload must be 1 byte".into(),
                ));
            }
            Ok(PtyMessage::Signal {
                session_id,
                signal: payload[0],
            })
        }
        other => Err(ProtoError::Malformed(format!("unknown pty tag {other:#x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PointerButtonKind, RemoteCapability, RemoteHello, RemoteRole};

    #[test]
    fn pty_binary_codec_roundtrips() {
        let msgs = [
            PtyMessage::Data {
                session_id: 7,
                bytes: b"ls -la\n".to_vec(),
            },
            PtyMessage::Resize {
                session_id: 7,
                cols: 120,
                rows: 40,
            },
            PtyMessage::Signal {
                session_id: 7,
                signal: 1,
            },
        ];
        for m in msgs {
            let wire = encode_pty(&m);
            assert_eq!(decode_pty(&wire).unwrap(), m);
        }
    }

    #[test]
    fn control_and_hid_roundtrip() {
        let ctrl = ControlMessage::Hello(RemoteHello {
            version: 1,
            device_name: "MacBook Pro".into(),
            capabilities: vec![RemoteCapability::RemotePtyV1],
            role: RemoteRole::ViewOnly,
        });
        assert_eq!(decode_control(&encode_control(&ctrl).unwrap()).unwrap(), ctrl);

        let hid = HidEvent::TextCommit {
            utf8: "你好 Luciola".into(),
        };
        assert_eq!(decode_hid(&encode_hid(&hid).unwrap()).unwrap(), hid);

        let click = HidEvent::PointerButton {
            button: PointerButtonKind::Left,
            pressed: true,
        };
        assert_eq!(decode_hid(&encode_hid(&click).unwrap()).unwrap(), click);
    }
}
