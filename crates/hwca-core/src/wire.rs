//! Zero-panic `#![no_std]` hex & decimal wire helpers (Kani-verified).

use crate::HwcaError;

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode exact-length hex ASCII into `out`.
pub fn decode_hex_exact(hex: &[u8], out: &mut [u8]) -> Result<(), HwcaError> {
    let expected = out.len().checked_mul(2).ok_or(HwcaError::BadWireCommand)?;
    if hex.len() != expected {
        return Err(HwcaError::BadWireCommand);
    }
    let mut i = 0usize;
    while i < out.len() {
        let hi = hex_nibble(hex[2 * i]).ok_or(HwcaError::BadWireCommand)?;
        let lo = hex_nibble(hex[2 * i + 1]).ok_or(HwcaError::BadWireCommand)?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(())
}

/// Decode variable-length even hex ASCII into `out`, returning decoded byte count.
pub fn decode_hex_var(hex: &[u8], out: &mut [u8]) -> Result<usize, HwcaError> {
    if (hex.len() & 1) != 0 {
        return Err(HwcaError::BadWireCommand);
    }
    let byte_len = hex.len() / 2;
    if byte_len > out.len() {
        return Err(HwcaError::BadWireCommand);
    }
    let mut i = 0usize;
    while i < byte_len {
        let hi = hex_nibble(hex[2 * i]).ok_or(HwcaError::BadWireCommand)?;
        let lo = hex_nibble(hex[2 * i + 1]).ok_or(HwcaError::BadWireCommand)?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(byte_len)
}

/// Encode bytes as lowercase hex ASCII into `out`.
pub fn encode_hex(src: &[u8], out: &mut [u8]) -> Result<usize, HwcaError> {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let needed = src
        .len()
        .checked_mul(2)
        .ok_or(HwcaError::EncodeBufferTooSmall)?;
    if out.len() < needed {
        return Err(HwcaError::EncodeBufferTooSmall);
    }
    let mut i = 0usize;
    while i < src.len() {
        out[2 * i] = TABLE[(src[i] >> 4) as usize];
        out[2 * i + 1] = TABLE[(src[i] & 0x0f) as usize];
        i += 1;
    }
    Ok(needed)
}

/// Parse an unsigned base-10 `u64` with overflow checking.
pub fn parse_u64_dec(s: &[u8]) -> Result<u64, HwcaError> {
    if s.is_empty() || s.len() > 20 {
        return Err(HwcaError::BadWireCommand);
    }
    let mut val = 0u64;
    let mut i = 0usize;
    while i < s.len() {
        let b = s[i];
        if !b.is_ascii_digit() {
            return Err(HwcaError::BadWireCommand);
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(HwcaError::BadWireCommand)?;
        i += 1;
    }
    Ok(val)
}

/// Parse an unsigned base-10 `usize` safely on both 32-bit (RISC-V) and 64-bit targets
/// (eliminates silent `u64 as usize` truncation).
pub fn parse_usize_dec(s: &[u8]) -> Result<usize, HwcaError> {
    let v = parse_u64_dec(s)?;
    usize::try_from(v).map_err(|_| HwcaError::BadWireCommand)
}

/// Parse an unsigned base-10 `u32` with overflow checking.
pub fn parse_u32_dec(s: &[u8]) -> Result<u32, HwcaError> {
    let v = parse_u64_dec(s)?;
    u32::try_from(v).map_err(|_| HwcaError::BadWireCommand)
}
