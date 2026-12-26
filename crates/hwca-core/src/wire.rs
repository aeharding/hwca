//! Zero-panic `#![no_std]` hex, decimal, base64url, and IPv4/IPv6 CIDR wire helpers (Kani-verified).

use crate::{HwcaError, Ipv4Cidr, Ipv6Cidr};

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

/// Encode exactly 32 bytes into unpadded RFC 4648 §5 base64url (always 43 ASCII bytes).
pub fn encode_base64url_nopad_32(src: &[u8; 32]) -> [u8; 43] {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = [0u8; 43];
    let mut si = 0usize;
    let mut di = 0usize;
    while si < 30 {
        let b0 = src[si];
        let b1 = src[si + 1];
        let b2 = src[si + 2];
        out[di] = T[(b0 >> 2) as usize];
        out[di + 1] = T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize];
        out[di + 2] = T[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize];
        out[di + 3] = T[(b2 & 0x3f) as usize];
        si += 3;
        di += 4;
    }
    // Remaining 2 bytes (src[30], src[31]) -> 3 base64url chars, no padding
    let b0 = src[30];
    let b1 = src[31];
    out[40] = T[(b0 >> 2) as usize];
    out[41] = T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize];
    out[42] = T[((b1 & 0x0f) << 2) as usize];
    out
}

/// Parse an unsigned base-10 `u64` with overflow checking.
pub fn parse_u64_dec(s: &[u8]) -> Result<u64, HwcaError> {
    if s.is_empty() || s.len() > 20 {
        return Err(HwcaError::BadWireCommand);
    }
    let mut val = 0u64;
    let mut i = 0usize;
    while i < 20 && i < s.len() {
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

/// Strictly parse canonical dotted-quad IPv4 (`a.b.c.d`, no leading zeros except `0`).
pub fn parse_ipv4(s: &[u8]) -> Result<[u8; 4], HwcaError> {
    if s.len() < 7 || s.len() > 15 {
        return Err(HwcaError::BadWireCommand);
    }
    let mut out = [0u8; 4];
    let mut part = 0usize;
    let mut idx = 0usize;
    while part < 4 {
        let start = idx;
        let mut val = 0u16;
        let mut digits = 0usize;
        while digits < 4 && idx < s.len() && s[idx] != b'.' {
            let b = s[idx];
            if !b.is_ascii_digit() || digits >= 3 {
                return Err(HwcaError::BadWireCommand);
            }
            if digits == 1 && s[start] == b'0' {
                return Err(HwcaError::BadWireCommand);
            }
            val = val * 10 + (b - b'0') as u16;
            digits += 1;
            idx += 1;
        }
        if digits == 0 || val > 255 {
            return Err(HwcaError::BadWireCommand);
        }
        out[part] = val as u8;
        part += 1;
        if part < 4 {
            if idx >= s.len() || s[idx] != b'.' {
                return Err(HwcaError::BadWireCommand);
            }
            idx += 1;
        }
    }
    if idx != s.len() {
        return Err(HwcaError::BadWireCommand);
    }
    Ok(out)
}

/// Parse canonical IPv4 CIDR (`a.b.c.d/len`, `1 <= len <= 32`, zero host bits).
pub fn parse_ipv4_cidr(s: &[u8]) -> Result<Ipv4Cidr, HwcaError> {
    if s.len() < 9 || s.len() > 18 {
        return Err(HwcaError::BadWireCommand);
    }
    let mut slash = None;
    let mut i = 0usize;
    while i < 18 && i < s.len() {
        if s[i] == b'/' {
            if slash.is_some() {
                return Err(HwcaError::BadWireCommand);
            }
            slash = Some(i);
        }
        i += 1;
    }
    let Some(pos) = slash else {
        return Err(HwcaError::BadWireCommand);
    };
    let network = parse_ipv4(&s[..pos])?;
    let plen_u64 = parse_u64_dec(&s[pos + 1..])?;
    if plen_u64 == 0 || plen_u64 > 32 {
        return Err(HwcaError::InvalidConfig);
    }
    let cidr = Ipv4Cidr {
        network,
        prefix_len: plen_u64 as u8,
    };
    if !cidr.is_valid() {
        return Err(HwcaError::InvalidConfig);
    }
    Ok(cidr)
}

/// Strictly parse RFC 4291 hex IPv6 address (supports `::` compression; rejects IPv4-mapped tails).
pub fn parse_ipv6(s: &[u8]) -> Result<[u8; 16], HwcaError> {
    if s.len() < 2 || s.len() > 39 {
        return Err(HwcaError::BadWireCommand);
    }
    let mut head = [0u16; 8];
    let mut head_len = 0usize;
    let mut tail = [0u16; 8];
    let mut tail_len = 0usize;
    let mut seen_double = false;

    let mut idx = 0usize;
    if s[0] == b':' {
        if s.len() < 2 || s[1] != b':' {
            return Err(HwcaError::BadWireCommand);
        }
        seen_double = true;
        idx = 2;
        if idx == s.len() {
            return Ok([0u8; 16]);
        }
    }

    let mut group_iter = 0usize;
    while group_iter < 9 && idx < s.len() {
        group_iter += 1;
        let mut val = 0u16;
        let mut digits = 0usize;
        while digits < 5 && idx < s.len() && s[idx] != b':' {
            let nib = hex_nibble(s[idx]).ok_or(HwcaError::BadWireCommand)?;
            if digits >= 4 {
                return Err(HwcaError::BadWireCommand);
            }
            val = (val << 4) | (nib as u16);
            digits += 1;
            idx += 1;
        }
        if digits == 0 {
            return Err(HwcaError::BadWireCommand);
        }
        if !seen_double {
            if head_len >= 8 {
                return Err(HwcaError::BadWireCommand);
            }
            head[head_len] = val;
            head_len += 1;
        } else {
            if tail_len >= 8 {
                return Err(HwcaError::BadWireCommand);
            }
            tail[tail_len] = val;
            tail_len += 1;
        }

        if idx == s.len() {
            break;
        }
        // s[idx] == b':'
        idx += 1;
        if idx == s.len() {
            // Trailing single ':' is invalid!
            return Err(HwcaError::BadWireCommand);
        }
        if s[idx] == b':' {
            if seen_double {
                return Err(HwcaError::BadWireCommand);
            }
            seen_double = true;
            idx += 1;
            if idx == s.len() {
                break;
            }
            if s[idx] == b':' {
                return Err(HwcaError::BadWireCommand);
            }
        }
    }
    if idx != s.len() {
        return Err(HwcaError::BadWireCommand);
    }

    let mut groups = [0u16; 8];
    if seen_double {
        if head_len + tail_len >= 8 {
            return Err(HwcaError::BadWireCommand);
        }
        let mut i = 0usize;
        while i < 8 && i < head_len {
            groups[i] = head[i];
            i += 1;
        }
        let tail_start = 8 - tail_len;
        let mut j = 0usize;
        while j < 8 && j < tail_len {
            groups[tail_start + j] = tail[j];
            j += 1;
        }
    } else {
        if head_len != 8 {
            return Err(HwcaError::BadWireCommand);
        }
        groups = head;
    }

    let mut out = [0u8; 16];
    let mut g = 0usize;
    while g < 8 {
        let be = groups[g].to_be_bytes();
        out[2 * g] = be[0];
        out[2 * g + 1] = be[1];
        g += 1;
    }
    Ok(out)
}

/// Parse canonical IPv6 CIDR (`addr/len`, `1 <= len <= 128`, zero host bits).
pub fn parse_ipv6_cidr(s: &[u8]) -> Result<Ipv6Cidr, HwcaError> {
    if s.len() < 4 || s.len() > 43 {
        return Err(HwcaError::BadWireCommand);
    }
    let mut slash = None;
    let mut i = 0usize;
    while i < 43 && i < s.len() {
        if s[i] == b'/' {
            if slash.is_some() {
                return Err(HwcaError::BadWireCommand);
            }
            slash = Some(i);
        }
        i += 1;
    }
    let Some(pos) = slash else {
        return Err(HwcaError::BadWireCommand);
    };
    let network = parse_ipv6(&s[..pos])?;
    let plen_u64 = parse_u64_dec(&s[pos + 1..])?;
    if plen_u64 == 0 || plen_u64 > 128 {
        return Err(HwcaError::InvalidConfig);
    }
    let cidr = Ipv6Cidr {
        network,
        prefix_len: plen_u64 as u8,
    };
    if !cidr.is_valid() {
        return Err(HwcaError::InvalidConfig);
    }
    Ok(cidr)
}
