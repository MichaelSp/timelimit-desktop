//! Bounded observer IPC framing. A frame is a little-endian length and payload.
pub const MAX_FRAME: usize = 4096;

pub fn decode_frame(bytes: &[u8]) -> Result<&[u8], &'static str> {
    let header: [u8; 4] = bytes.get(..4).ok_or("short header")?.try_into().unwrap();
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("invalid length");
    }
    if bytes.len() != 4 + len {
        return Err("incomplete or trailing data");
    }
    Ok(&bytes[4..])
}

/// The only supported request is a versioned readiness probe, not an observation.
pub fn handle_frame(bytes: &[u8]) -> Result<&'static [u8], &'static str> {
    match decode_frame(bytes)? {
        b"TL-OBSERVER/1 PING" => Ok(b"TL-OBSERVER/1 PONG"),
        _ => Err("unsupported request"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut v = (payload.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(payload);
        v
    }
    #[test]
    fn accepts_only_versioned_probe() {
        assert_eq!(
            handle_frame(&frame(b"TL-OBSERVER/1 PING")),
            Ok(&b"TL-OBSERVER/1 PONG"[..])
        );
        assert!(handle_frame(&frame(b"observation")).is_err());
    }
    #[test]
    fn rejects_bad_frames() {
        assert!(decode_frame(&[]).is_err());
        assert!(decode_frame(&[0, 0, 0, 0]).is_err());
        assert!(decode_frame(&((MAX_FRAME as u32) + 1).to_le_bytes()).is_err());
        assert!(decode_frame(&[2, 0, 0, 0, 1]).is_err());
        assert!(decode_frame(&[1, 0, 0, 0, 1, 2]).is_err());
    }
}
