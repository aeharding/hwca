//! `#![no_std]` OpenSSH `ssh-ed25519-cert-v01@openssh.com` certificate encoder
//! signed by an ECDSA P-384 (`ecdsa-sha2-nistp384`) CA key (PROTOCOL.certkeys).

use crate::{is_valid_agent_source_cidr, HwcaError, SshPrincipal, P384_PUBKEY_LEN, P384_SIG_LEN};

const SSH_CERT_TYPE_USER: u32 = 1;
const CERT_TYPE_STR: &[u8] = b"ssh-ed25519-cert-v01@openssh.com";
const CA_KEY_TYPE_STR: &[u8] = b"ecdsa-sha2-nistp384";
const NISTP384_CURVE_STR: &[u8] = b"nistp384";

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), HwcaError> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(HwcaError::EncodeBufferTooSmall)?;
        if end > self.buf.len() {
            return Err(HwcaError::EncodeBufferTooSmall);
        }
        self.buf[self.pos..end].copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    fn write_u32(&mut self, v: u32) -> Result<(), HwcaError> {
        self.write_bytes(&v.to_be_bytes())
    }

    fn write_u64(&mut self, v: u64) -> Result<(), HwcaError> {
        self.write_bytes(&v.to_be_bytes())
    }

    fn write_string(&mut self, data: &[u8]) -> Result<(), HwcaError> {
        let len: u32 = data
            .len()
            .try_into()
            .map_err(|_| HwcaError::EncodeBufferTooSmall)?;
        self.write_u32(len)?;
        self.write_bytes(data)
    }

    /// Write an SSH `mpint` (RFC 4251 §5) from an unsigned big-endian byte slice.
    fn write_mpint(&mut self, be: &[u8]) -> Result<(), HwcaError> {
        let mut start = 0usize;
        while start < be.len() && be[start] == 0 {
            start += 1;
        }
        if start == be.len() {
            return self.write_u32(0);
        }
        let trimmed = &be[start..];
        let need_pad = (trimmed[0] & 0x80) != 0;
        let len = trimmed.len() + usize::from(need_pad);
        let len_u32: u32 = len
            .try_into()
            .map_err(|_| HwcaError::EncodeBufferTooSmall)?;
        self.write_u32(len_u32)?;
        if need_pad {
            self.write_bytes(&[0u8])?;
        }
        self.write_bytes(trimmed)
    }

    fn len(&self) -> usize {
        self.pos
    }
}

/// Encode OpenSSH `ecdsa-sha2-nistp384` public key wire blob:
/// `string "ecdsa-sha2-nistp384" || string "nistp384" || string Q[97]`.
pub fn encode_p384_pubkey_blob(
    ca_pub_sec1: &[u8; P384_PUBKEY_LEN],
    out: &mut [u8],
) -> Result<usize, HwcaError> {
    if ca_pub_sec1[0] != 0x04 {
        return Err(HwcaError::InvalidPublicKey);
    }
    let mut w = Writer::new(out);
    w.write_string(CA_KEY_TYPE_STR)?;
    w.write_string(NISTP384_CURVE_STR)?;
    w.write_string(ca_pub_sec1)?;
    Ok(w.len())
}

/// Format `"hwca#<serial>"` without heap allocation.
fn format_key_id(serial: u64, out: &mut [u8; 32]) -> usize {
    let prefix = b"hwca#";
    out[..prefix.len()].copy_from_slice(prefix);
    let mut digits = [0u8; 20];
    let mut n = serial;
    let mut dlen = 0usize;
    if n == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while n > 0 {
            digits[dlen] = b'0' + (n % 10) as u8;
            n /= 10;
            dlen += 1;
        }
    }
    let mut i = 0usize;
    while i < dlen {
        out[prefix.len() + i] = digits[dlen - 1 - i];
        i += 1;
    }
    prefix.len() + dlen
}

/// Encode the signed portion (TBS) of an `ssh-ed25519-cert-v01@openssh.com` user certificate.
///
/// Enforces validity bounds, TTL ceiling, agent zero-extension rule, and optional pinned
/// `source-address` critical option for `AgentHome`/`AgentProd` directly inside the encoder.
#[allow(clippy::too_many_arguments)]
pub fn encode_ssh_cert_tbs(
    cert_nonce: &[u8; 32],
    user_ed25519_pub: &[u8; 32],
    serial: u64,
    principal: SshPrincipal,
    valid_after: u64,
    valid_before: u64,
    ca_pub_sec1: &[u8; P384_PUBKEY_LEN],
    agent_source_cidr: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, HwcaError> {
    if ca_pub_sec1[0] != 0x04 {
        return Err(HwcaError::InvalidPublicKey);
    }
    // Reject OpenSSH sentinel timestamps (0 = EPOCH_MIN, u64::MAX = FOREVER) and invalid windows.
    if valid_after == 0 || valid_before == u64::MAX || valid_before <= valid_after {
        return Err(HwcaError::InvalidValidityWindow);
    }
    if (valid_before - valid_after) > principal.max_ttl_secs() {
        return Err(HwcaError::TtlExceedsPolicy);
    }

    let is_agent = matches!(principal, SshPrincipal::AgentHome | SshPrincipal::AgentProd);
    if is_agent {
        if let Some(cidr) = agent_source_cidr {
            if !is_valid_agent_source_cidr(cidr) {
                return Err(HwcaError::InvalidConfig);
            }
        }
    }

    let mut w = Writer::new(out);

    w.write_string(CERT_TYPE_STR)?;
    w.write_string(cert_nonce)?;
    w.write_string(user_ed25519_pub)?;
    w.write_u64(serial)?;
    w.write_u32(SSH_CERT_TYPE_USER)?;

    let mut kid = [0u8; 32];
    let kid_len = format_key_id(serial, &mut kid);
    w.write_string(&kid[..kid_len])?;

    // valid_principals: string containing length-prefixed principal
    let mut princ_buf = [0u8; 64];
    let mut pw = Writer::new(&mut princ_buf);
    pw.write_string(principal.wire_principal())?;
    let plen = pw.len();
    w.write_string(&princ_buf[..plen])?;

    w.write_u64(valid_after)?;
    w.write_u64(valid_before)?;

    // critical_options (PROTOCOL.certkeys):
    // When pinned for agent principals, emit `source-address` whose value is an inner SSH string.
    if is_agent {
        if let Some(cidr) = agent_source_cidr {
            let mut val_buf = [0u8; 72];
            let mut vw = Writer::new(&mut val_buf);
            vw.write_string(cidr)?;
            let vlen = vw.len();

            let mut crit_buf = [0u8; 112];
            let mut cw = Writer::new(&mut crit_buf);
            cw.write_string(b"source-address")?;
            cw.write_string(&val_buf[..vlen])?;
            let clen = cw.len();
            w.write_string(&crit_buf[..clen])?;
        } else {
            w.write_string(&[])?;
        }
    } else {
        w.write_string(&[])?;
    }

    // extensions (sorted lexicographically per PROTOCOL.certkeys):
    // Human principals receive `permit-port-forwarding` + `permit-pty` (supports local/Unix socket
    // forwarding such as Heeler/herdr & `ssh -L`, while still blocking agent/X11/user-rc).
    // Agent principals strictly receive ZERO extensions.
    let mut ext_buf = [0u8; 96];
    let mut ew = Writer::new(&mut ext_buf);
    if !is_agent {
        ew.write_string(b"permit-port-forwarding")?;
        ew.write_string(&[])?;
        ew.write_string(b"permit-pty")?;
        ew.write_string(&[])?;
    }
    let elen = ew.len();
    w.write_string(&ext_buf[..elen])?;

    // reserved: empty
    w.write_string(&[])?;

    // signature_key: OpenSSH ecdsa-sha2-nistp384 CA pubkey blob
    let mut ca_blob = [0u8; 160];
    let ca_len = encode_p384_pubkey_blob(ca_pub_sec1, &mut ca_blob)?;
    w.write_string(&ca_blob[..ca_len])?;

    Ok(w.len())
}

/// Maximum byte overhead appended by `append_ssh_p384_signature` (`4 + 4 + 19 + 4 + 2*(4+49) = 137 <= 144`).
pub const MAX_SSH_P384_SIG_OVERHEAD: usize = 144;

/// Append the OpenSSH `ecdsa-sha2-nistp384` signature blob (`mpint r || mpint s`) after `tbs_len`.
pub fn append_ssh_p384_signature(
    buf: &mut [u8],
    tbs_len: usize,
    sig_rs: &[u8; P384_SIG_LEN],
) -> Result<usize, HwcaError> {
    if tbs_len > buf.len() {
        return Err(HwcaError::EncodeBufferTooSmall);
    }

    let mut rs_buf = [0u8; 128];
    let mut rw = Writer::new(&mut rs_buf);
    rw.write_mpint(&sig_rs[..48])?;
    rw.write_mpint(&sig_rs[48..96])?;
    let rs_len = rw.len();

    let mut sig_blob = [0u8; 192];
    let mut sw = Writer::new(&mut sig_blob);
    sw.write_string(CA_KEY_TYPE_STR)?;
    sw.write_string(&rs_buf[..rs_len])?;
    let sig_len = sw.len();

    let mut tail = Writer::new(&mut buf[tbs_len..]);
    tail.write_string(&sig_blob[..sig_len])?;
    Ok(tbs_len + tail.len())
}
