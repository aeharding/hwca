//! Power-loss-safe split Cold A/B + Hot Circular Ring persistence for `hwca-core` v0.3.
//!
//! Why Cold + Hot are physically separated (Baochip-1x RRAM endurance ~10,000 cycles/cell):
//! - **Cold A/B Banks (`COLD_SLOT_SIZE = 1024` bytes × 2):** Written ONLY under physical
//!   `ProdLock::Arm` (`init`, `config`, `set-policy`, `enroll`, `revoke`, `set-ski`, `wipe`).
//!   Holds immutable CA private keys, policy config (RP ID, TLS suffix, Issuer CN, pinned
//!   IPv4/IPv6 CIDRs, agent `source-address` CIDR, WebAuthn origin), and pinned YubiKey pubkeys.
//! - **Hot Counter Ring (`HOT_SLOT_SIZE = 64` bytes × `HOT_RING_SLOTS = 16` = 1024 bytes):**
//!   Circular wear-leveled ring written on SSH issuance & boot-epoch bump (**~160,000** durable
//!   writes across 16 slots, zero wear on CA key banks!). Holds strictly monotonic `generation`,
//!   `ssh_cert_serial`, `sign_counts[4]`, `boot_epoch`, and `time_floor_utc`.
//! - **TLS Leaf Serials:** Derived from `boot_epoch (32b) || ram_tls_seq (32b) || trng (64b)`
//!   so automated TLS leaf issuance performs **ZERO per-cert RRAM writes**!

use crate::{
    ct_eq_bytes, is_valid_config_ascii, is_valid_dns_labels_max, is_valid_tls_suffix,
    is_valid_webauthn_origin, zeroize_bytes, CryptoBackend, HwcaError, Ipv4Cidr, Ipv6Cidr,
    KeyScope, PinnedKeySlot, MAX_CONFIG_STR_LEN, MAX_PINNED_KEYS, P384_PUBKEY_LEN, P384_SECRET_LEN,
};
use core::fmt;

pub const COLD_SLOT_SIZE: usize = 1024;
const COLD_PAYLOAD_LEN: usize = 976;
const COLD_MAGIC: &[u8; 8] = b"HWCAC003";
const COLD_VERSION: u32 = 3;
const FLAG_INITIALIZED: u32 = 1;
const FLAG_HAS_TLS_CA_SKI: u32 = 2;
const FLAG_HAS_IPV4_CIDR: u32 = 4;
const FLAG_HAS_IPV6_CIDR: u32 = 8;
const FLAG_HAS_AGENT_SRC_CIDR: u32 = 16;
const FLAG_HAS_WEBAUTHN_ORIGIN: u32 = 32;
const FLAG_SEALED: u32 = 64;
const COLD_INTEGRITY_DOMAIN: &[u8] = b"hwca-cold-v3";

pub const HOT_SLOT_SIZE: usize = 64;
pub const HOT_RING_SLOTS: usize = 16;
const HOT_PAYLOAD_LEN: usize = 48;
const HOT_MAGIC: &[u8; 8] = b"HWCAH002";
const HOT_INTEGRITY_DOMAIN: &[u8] = b"hwca-hot-v2";

/// Erase byte matching `bao1x_hal::ERASE_VALUE` (`0x03`, distinguishable from access-denied `0x00`).
pub const ERASE_BYTE: u8 = 0x03;

/// Which of the two cold A/B persistent banks holds the active generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotBank {
    A,
    B,
}

impl SlotBank {
    #[inline]
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// Platform-provided non-volatile storage backend (e.g. Baochip-1x internal RRAM).
pub trait StorageBackend {
    fn read_cold(&self, bank: SlotBank, out: &mut [u8; COLD_SLOT_SIZE]) -> Result<(), HwcaError>;
    fn write_cold(&mut self, bank: SlotBank, data: &[u8; COLD_SLOT_SIZE]) -> Result<(), HwcaError>;
    fn read_hot(&self, index: usize, out: &mut [u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError>;
    fn write_hot(&mut self, index: usize, data: &[u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError>;
}

/// Non-`Copy`, non-`Clone` wrapper for P-384 CA private keys with redacted `Debug` and zeroize on `Drop`.
pub struct CaSecrets {
    pub(crate) ssh_ca_secret: [u8; P384_SECRET_LEN],
    pub(crate) tls_ca_secret: [u8; P384_SECRET_LEN],
}

impl CaSecrets {
    pub fn new(ssh_ca_secret: [u8; P384_SECRET_LEN], tls_ca_secret: [u8; P384_SECRET_LEN]) -> Self {
        Self {
            ssh_ca_secret,
            tls_ca_secret,
        }
    }
}

impl fmt::Debug for CaSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaSecrets")
            .field("ssh_ca_secret", &"[REDACTED]")
            .field("tls_ca_secret", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CaSecrets {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ssh_ca_secret);
        zeroize_bytes(&mut self.tls_ca_secret);
    }
}

/// Cold policy & pinned-key metadata (separate from `CaSecrets` so mutating config/slots NEVER
/// clones private keys onto the stack!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdConfig {
    pub generation: u64,
    pub rp_id: [u8; MAX_CONFIG_STR_LEN],
    pub rp_id_len: u8,
    pub tls_suffix: [u8; MAX_CONFIG_STR_LEN],
    pub tls_suffix_len: u8,
    pub tls_issuer_cn: [u8; MAX_CONFIG_STR_LEN],
    pub tls_issuer_cn_len: u8,
    pub tls_ca_ski: Option<[u8; 20]>,
    pub pinned_ipv4_cidr: Option<Ipv4Cidr>,
    pub pinned_ipv6_cidr: Option<Ipv6Cidr>,
    pub agent_source_cidr: [u8; MAX_CONFIG_STR_LEN],
    pub agent_source_cidr_len: u8,
    pub webauthn_origin: [u8; MAX_CONFIG_STR_LEN],
    pub webauthn_origin_len: u8,
    pub pinned_keys: [PinnedKeySlot; MAX_PINNED_KEYS],
    /// When `true`, unauthenticated provisioning is permanently disabled; all post-seal
    /// admin mutations require a fresh nonce + enrolled `DirectCtap2` YubiKey `ES384` assertion.
    pub sealed: bool,
}

impl ColdConfig {
    pub fn rp_id_bytes(&self) -> &[u8] {
        let len = (self.rp_id_len as usize).min(MAX_CONFIG_STR_LEN);
        &self.rp_id[..len]
    }

    pub fn tls_suffix_bytes(&self) -> &[u8] {
        let len = (self.tls_suffix_len as usize).min(MAX_CONFIG_STR_LEN);
        &self.tls_suffix[..len]
    }

    pub fn tls_issuer_cn_bytes(&self) -> &[u8] {
        let len = (self.tls_issuer_cn_len as usize).min(MAX_CONFIG_STR_LEN);
        &self.tls_issuer_cn[..len]
    }

    pub fn agent_source_cidr_bytes(&self) -> Option<&[u8]> {
        if self.agent_source_cidr_len == 0 {
            None
        } else {
            let len = (self.agent_source_cidr_len as usize).min(MAX_CONFIG_STR_LEN);
            Some(&self.agent_source_cidr[..len])
        }
    }

    pub fn webauthn_origin_bytes(&self) -> Option<&[u8]> {
        if self.webauthn_origin_len == 0 {
            None
        } else {
            let len = (self.webauthn_origin_len as usize).min(MAX_CONFIG_STR_LEN);
            Some(&self.webauthn_origin[..len])
        }
    }
}

/// Hot monotonic counters persisted in the 16-slot wear-leveled circular ring (secret-free!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotCounters {
    pub generation: u64,
    pub ssh_cert_serial: u64,
    pub sign_counts: [u32; MAX_PINNED_KEYS],
    pub boot_epoch: u32,
    pub time_floor_utc: u64,
}

impl HotCounters {
    pub const fn initial() -> Self {
        Self::initial_with_serial(0)
    }

    pub const fn initial_with_serial(ssh_cert_serial: u64) -> Self {
        Self {
            generation: 1,
            ssh_cert_serial,
            sign_counts: [0u32; MAX_PINNED_KEYS],
            boot_epoch: 1,
            time_floor_utc: 0,
        }
    }
}

/// Returns `true` iff every byte in `buf` equals a uniform blank/erased pattern (`0x00`, `0xFF`, or `0x03`).
pub fn is_blank_bytes(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let first = buf[0];
    if first != 0x00 && first != 0xFF && first != ERASE_BYTE {
        return false;
    }
    let word = u64::from_ne_bytes([first; 8]);
    let mut i = 0usize;
    while i + 8 <= buf.len() {
        let cur = u64::from_ne_bytes([
            buf[i],
            buf[i + 1],
            buf[i + 2],
            buf[i + 3],
            buf[i + 4],
            buf[i + 5],
            buf[i + 6],
            buf[i + 7],
        ]);
        if cur != word {
            return false;
        }
        i += 8;
    }
    while i < buf.len() {
        if buf[i] != first {
            return false;
        }
        i += 1;
    }
    true
}

/// Serialize `(&CaSecrets, &ColdConfig)` into a 1024-byte cold slot with SHA-384 integrity tag.
pub fn encode_cold_slot<C: CryptoBackend>(
    crypto: &C,
    secrets: &CaSecrets,
    cfg: &ColdConfig,
    out: &mut [u8; COLD_SLOT_SIZE],
) -> Result<(), HwcaError> {
    if cfg.generation == 0
        || cfg.rp_id_len == 0
        || (cfg.rp_id_len as usize) > MAX_CONFIG_STR_LEN
        || cfg.tls_suffix_len < 2
        || (cfg.tls_suffix_len as usize) > MAX_CONFIG_STR_LEN
        || cfg.tls_issuer_cn_len == 0
        || (cfg.tls_issuer_cn_len as usize) > MAX_CONFIG_STR_LEN
        || (cfg.agent_source_cidr_len as usize) > MAX_CONFIG_STR_LEN
        || (cfg.webauthn_origin_len as usize) > MAX_CONFIG_STR_LEN
    {
        return Err(HwcaError::StorageCorrupt);
    }

    let mut flags = FLAG_INITIALIZED;
    if cfg.tls_ca_ski.is_some() {
        flags |= FLAG_HAS_TLS_CA_SKI;
    }
    if let Some(v4) = cfg.pinned_ipv4_cidr {
        if !v4.is_valid() {
            return Err(HwcaError::StorageCorrupt);
        }
        flags |= FLAG_HAS_IPV4_CIDR;
    }
    if let Some(v6) = cfg.pinned_ipv6_cidr {
        if !v6.is_valid() {
            return Err(HwcaError::StorageCorrupt);
        }
        flags |= FLAG_HAS_IPV6_CIDR;
    }
    if cfg.agent_source_cidr_len > 0 {
        flags |= FLAG_HAS_AGENT_SRC_CIDR;
    }
    if cfg.webauthn_origin_len > 0 {
        flags |= FLAG_HAS_WEBAUTHN_ORIGIN;
    }
    if cfg.sealed {
        let mut has_ctap2 = false;
        let mut k = 0usize;
        while k < MAX_PINNED_KEYS {
            if cfg.pinned_keys[k].active && cfg.pinned_keys[k].scope == KeyScope::DirectCtap2 {
                has_ctap2 = true;
            }
            k += 1;
        }
        if !has_ctap2 {
            return Err(HwcaError::StorageCorrupt);
        }
        flags |= FLAG_SEALED;
    }

    *out = [0u8; COLD_SLOT_SIZE];
    out[0..8].copy_from_slice(COLD_MAGIC);
    out[8..12].copy_from_slice(&COLD_VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&cfg.generation.to_le_bytes());
    // [24..40] reserved
    out[40..88].copy_from_slice(&secrets.ssh_ca_secret);
    out[88..136].copy_from_slice(&secrets.tls_ca_secret);

    out[136..138].copy_from_slice(&(cfg.rp_id_len as u16).to_le_bytes());
    out[138..202].copy_from_slice(&cfg.rp_id);

    out[202..204].copy_from_slice(&(cfg.tls_suffix_len as u16).to_le_bytes());
    out[204..268].copy_from_slice(&cfg.tls_suffix);

    out[268..270].copy_from_slice(&(cfg.tls_issuer_cn_len as u16).to_le_bytes());
    out[270..334].copy_from_slice(&cfg.tls_issuer_cn);

    let mut i = 0usize;
    while i < MAX_PINNED_KEYS {
        let base = 336 + i * 104;
        let k = &cfg.pinned_keys[i];
        out[base] = u8::from(k.active);
        out[base + 1] = u8::from(k.allow_zero_sign_count);
        out[base + 2] = k.scope as u8;
        out[base + 3..base + 3 + P384_PUBKEY_LEN].copy_from_slice(&k.pubkey_sec1);
        out[base + 100..base + 104].copy_from_slice(&k.initial_sign_count.to_le_bytes());
        i += 1;
    }
    // Unconditional writes for optional policy slots (zero-filled when None).
    let ski_bytes = cfg.tls_ca_ski.unwrap_or([0u8; 20]);
    out[752..772].copy_from_slice(&ski_bytes);

    let (v4_net, v4_plen) = match cfg.pinned_ipv4_cidr {
        Some(v4) => (v4.network, v4.prefix_len),
        None => ([0u8; 4], 0),
    };
    out[772..776].copy_from_slice(&v4_net);
    out[776] = v4_plen;

    let (v6_net, v6_plen) = match cfg.pinned_ipv6_cidr {
        Some(v6) => (v6.network, v6.prefix_len),
        None => ([0u8; 16], 0),
    };
    out[778..794].copy_from_slice(&v6_net);
    out[794] = v6_plen;
    out[796..798].copy_from_slice(&(cfg.agent_source_cidr_len as u16).to_le_bytes());
    out[798..862].copy_from_slice(&cfg.agent_source_cidr);

    out[862..864].copy_from_slice(&(cfg.webauthn_origin_len as u16).to_le_bytes());
    out[864..928].copy_from_slice(&cfg.webauthn_origin);

    let tag = crypto.sha384(&[COLD_INTEGRITY_DOMAIN, &out[..COLD_PAYLOAD_LEN]]);
    out[COLD_PAYLOAD_LEN..COLD_SLOT_SIZE].copy_from_slice(&tag);
    Ok(())
}

/// Validate magic, version, SHA-384 integrity tag, and ALL config/key bounds *before* touching
/// CA secret bytes, then decode `CaSecrets` + `ColdConfig`.
pub fn decode_cold_slot<C: CryptoBackend>(
    crypto: &C,
    raw: &[u8; COLD_SLOT_SIZE],
) -> Result<(CaSecrets, ColdConfig), HwcaError> {
    if &raw[0..8] != COLD_MAGIC {
        return Err(HwcaError::StorageCorrupt);
    }
    let ver = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    if ver != COLD_VERSION || (flags & FLAG_INITIALIZED) == 0 {
        return Err(HwcaError::StorageCorrupt);
    }

    let expected_tag = crypto.sha384(&[COLD_INTEGRITY_DOMAIN, &raw[..COLD_PAYLOAD_LEN]]);
    let stored_tag = &raw[COLD_PAYLOAD_LEN..COLD_SLOT_SIZE];
    if !ct_eq_bytes(&expected_tag, stored_tag) {
        return Err(HwcaError::StorageCorrupt);
    }

    let generation = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    if generation == 0 {
        return Err(HwcaError::StorageCorrupt);
    }

    let rp_id_len = u16::from_le_bytes([raw[136], raw[137]]);
    let tls_suffix_len = u16::from_le_bytes([raw[202], raw[203]]);
    let tls_issuer_cn_len = u16::from_le_bytes([raw[268], raw[269]]);
    if rp_id_len == 0
        || (rp_id_len as usize) > MAX_CONFIG_STR_LEN
        || tls_suffix_len < 2
        || (tls_suffix_len as usize) > MAX_CONFIG_STR_LEN
        || tls_issuer_cn_len == 0
        || (tls_issuer_cn_len as usize) > MAX_CONFIG_STR_LEN
    {
        return Err(HwcaError::StorageCorrupt);
    }

    let mut rp_id = [0u8; MAX_CONFIG_STR_LEN];
    rp_id.copy_from_slice(&raw[138..202]);
    if !is_valid_dns_labels_max::<MAX_CONFIG_STR_LEN>(&rp_id[..rp_id_len as usize]) {
        return Err(HwcaError::StorageCorrupt);
    }

    let mut tls_suffix = [0u8; MAX_CONFIG_STR_LEN];
    tls_suffix.copy_from_slice(&raw[204..268]);
    if !is_valid_tls_suffix(&tls_suffix[..tls_suffix_len as usize]) {
        return Err(HwcaError::StorageCorrupt);
    }

    let mut tls_issuer_cn = [0u8; MAX_CONFIG_STR_LEN];
    tls_issuer_cn.copy_from_slice(&raw[270..334]);
    if !is_valid_config_ascii(&tls_issuer_cn[..tls_issuer_cn_len as usize]) {
        return Err(HwcaError::StorageCorrupt);
    }

    let mut pinned_keys = [PinnedKeySlot::empty(); MAX_PINNED_KEYS];
    let mut i = 0usize;
    while i < MAX_PINNED_KEYS {
        let base = 336 + i * 104;
        let active_byte = raw[base];
        let zero_sc_byte = raw[base + 1];
        let scope_byte = raw[base + 2];
        if active_byte > 1 || zero_sc_byte > 1 {
            return Err(HwcaError::StorageCorrupt);
        }
        let Some(scope) = KeyScope::from_u8(scope_byte) else {
            return Err(HwcaError::StorageCorrupt);
        };
        let active = active_byte == 1;
        let mut pk = [0u8; P384_PUBKEY_LEN];
        pk.copy_from_slice(&raw[base + 3..base + 3 + P384_PUBKEY_LEN]);
        if active && (pk[0] != 0x04 || !crypto.validate_p384_pubkey(&pk)) {
            return Err(HwcaError::StorageCorrupt);
        }
        let initial_sign_count = u32::from_le_bytes([
            raw[base + 100],
            raw[base + 101],
            raw[base + 102],
            raw[base + 103],
        ]);
        pinned_keys[i] = PinnedKeySlot {
            active,
            allow_zero_sign_count: zero_sc_byte == 1,
            scope,
            pubkey_sec1: pk,
            initial_sign_count,
        };
        i += 1;
    }

    let tls_ca_ski = if (flags & FLAG_HAS_TLS_CA_SKI) != 0 {
        let mut ski = [0u8; 20];
        ski.copy_from_slice(&raw[752..772]);
        Some(ski)
    } else {
        None
    };

    let pinned_ipv4_cidr = if (flags & FLAG_HAS_IPV4_CIDR) != 0 {
        let c = Ipv4Cidr {
            network: [raw[772], raw[773], raw[774], raw[775]],
            prefix_len: raw[776],
        };
        if !c.is_valid() {
            return Err(HwcaError::StorageCorrupt);
        }
        Some(c)
    } else {
        None
    };

    let pinned_ipv6_cidr = if (flags & FLAG_HAS_IPV6_CIDR) != 0 {
        let mut net = [0u8; 16];
        net.copy_from_slice(&raw[778..794]);
        let c = Ipv6Cidr {
            network: net,
            prefix_len: raw[794],
        };
        if !c.is_valid() {
            return Err(HwcaError::StorageCorrupt);
        }
        Some(c)
    } else {
        None
    };

    let mut agent_source_cidr = [0u8; MAX_CONFIG_STR_LEN];
    let agent_source_cidr_len = if (flags & FLAG_HAS_AGENT_SRC_CIDR) != 0 {
        let l = u16::from_le_bytes([raw[796], raw[797]]);
        if l == 0 || (l as usize) > 43 {
            return Err(HwcaError::StorageCorrupt);
        }
        agent_source_cidr.copy_from_slice(&raw[798..862]);
        // Full CIDR parsing is enforced on write (`set_extended_policy`) and on cert emit
        // (`encode_ssh_cert_tbs`); decode verifies SHA-384 integrity + printable ASCII bounds.
        if !is_valid_config_ascii(&agent_source_cidr[..l as usize]) {
            return Err(HwcaError::StorageCorrupt);
        }
        l as u8
    } else {
        0
    };

    let mut webauthn_origin = [0u8; MAX_CONFIG_STR_LEN];
    let webauthn_origin_len = if (flags & FLAG_HAS_WEBAUTHN_ORIGIN) != 0 {
        let l = u16::from_le_bytes([raw[862], raw[863]]);
        if l == 0 || (l as usize) > MAX_CONFIG_STR_LEN {
            return Err(HwcaError::StorageCorrupt);
        }
        webauthn_origin.copy_from_slice(&raw[864..928]);
        if is_valid_webauthn_origin(&webauthn_origin[..l as usize]).is_none() {
            return Err(HwcaError::StorageCorrupt);
        }
        l as u8
    } else {
        0
    };

    let sealed = (flags & FLAG_SEALED) != 0;
    if sealed {
        let mut has_ctap2 = false;
        let mut k = 0usize;
        while k < MAX_PINNED_KEYS {
            if pinned_keys[k].active && pinned_keys[k].scope == KeyScope::DirectCtap2 {
                has_ctap2 = true;
            }
            k += 1;
        }
        if !has_ctap2 {
            return Err(HwcaError::StorageCorrupt);
        }
    }

    // Only copy secret scalars AFTER all validation has succeeded!
    let mut ssh_ca_secret = [0u8; P384_SECRET_LEN];
    ssh_ca_secret.copy_from_slice(&raw[40..88]);
    let mut tls_ca_secret = [0u8; P384_SECRET_LEN];
    tls_ca_secret.copy_from_slice(&raw[88..136]);

    // Enforce key separation on load as well.
    if ct_eq_bytes(&ssh_ca_secret, &tls_ca_secret) {
        zeroize_bytes(&mut ssh_ca_secret);
        zeroize_bytes(&mut tls_ca_secret);
        return Err(HwcaError::StorageCorrupt);
    }

    let secrets = CaSecrets::new(ssh_ca_secret, tls_ca_secret);
    let cfg = ColdConfig {
        generation,
        rp_id,
        rp_id_len: rp_id_len as u8,
        tls_suffix,
        tls_suffix_len: tls_suffix_len as u8,
        tls_issuer_cn,
        tls_issuer_cn_len: tls_issuer_cn_len as u8,
        tls_ca_ski,
        pinned_ipv4_cidr,
        pinned_ipv6_cidr,
        agent_source_cidr,
        agent_source_cidr_len,
        webauthn_origin,
        webauthn_origin_len,
        pinned_keys,
        sealed,
    };
    Ok((secrets, cfg))
}

/// Encode a 64-byte hot counter record with trailing 16-byte SHA-384 integrity tag.
pub fn encode_hot_slot<C: CryptoBackend>(
    crypto: &C,
    hot: &HotCounters,
    out: &mut [u8; HOT_SLOT_SIZE],
) -> Result<(), HwcaError> {
    if hot.generation == 0 {
        return Err(HwcaError::StorageCorrupt);
    }
    out.fill(0);
    out[0..8].copy_from_slice(HOT_MAGIC);
    out[8..16].copy_from_slice(&hot.generation.to_le_bytes());
    out[16..24].copy_from_slice(&hot.ssh_cert_serial.to_le_bytes());
    out[24..28].copy_from_slice(&hot.sign_counts[0].to_le_bytes());
    out[28..32].copy_from_slice(&hot.sign_counts[1].to_le_bytes());
    out[32..36].copy_from_slice(&hot.sign_counts[2].to_le_bytes());
    out[36..40].copy_from_slice(&hot.sign_counts[3].to_le_bytes());
    out[40..44].copy_from_slice(&hot.boot_epoch.to_le_bytes());
    // Store lower 32 bits of time_floor_utc in [44..48] (good until year 2106, or u64 if expanded later).
    let tf32 = u32::try_from(hot.time_floor_utc).unwrap_or(u32::MAX);
    out[44..48].copy_from_slice(&tf32.to_le_bytes());

    let tag = crypto.sha384(&[HOT_INTEGRITY_DOMAIN, &out[..HOT_PAYLOAD_LEN]]);
    out[HOT_PAYLOAD_LEN..HOT_SLOT_SIZE].copy_from_slice(&tag[..16]);
    Ok(())
}

/// Validate and decode a 64-byte hot counter record.
pub fn decode_hot_slot<C: CryptoBackend>(
    crypto: &C,
    raw: &[u8; HOT_SLOT_SIZE],
) -> Result<HotCounters, HwcaError> {
    if &raw[0..8] != HOT_MAGIC {
        return Err(HwcaError::StorageCorrupt);
    }
    let expected = crypto.sha384(&[HOT_INTEGRITY_DOMAIN, &raw[..HOT_PAYLOAD_LEN]]);
    if !ct_eq_bytes(&expected[..16], &raw[HOT_PAYLOAD_LEN..HOT_SLOT_SIZE]) {
        return Err(HwcaError::StorageCorrupt);
    }
    let generation = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    if generation == 0 {
        return Err(HwcaError::StorageCorrupt);
    }
    let ssh_cert_serial = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    let sign_counts = [
        u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
        u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
        u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
    ];
    let boot_epoch = u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]);
    let tf32 = u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]);
    Ok(HotCounters {
        generation,
        ssh_cert_serial,
        sign_counts,
        boot_epoch,
        time_floor_utc: tf32 as u64,
    })
}

/// Load the newest valid Cold A/B bank.
///
/// Distinguishes factory-blank RRAM (`Ok(None)`) from corrupted non-blank RRAM (`Err(StorageCorrupt)`)
/// and propagates `StorageIoError` without masking I/O failures as blank!
pub fn load_cold_ab<C: CryptoBackend, S: StorageBackend>(
    crypto: &C,
    storage: &S,
) -> Result<Option<(SlotBank, CaSecrets, ColdConfig)>, HwcaError> {
    let mut raw_a = [0u8; COLD_SLOT_SIZE];
    let mut raw_b = [0u8; COLD_SLOT_SIZE];

    // Propagate hard I/O errors immediately (e.g. missing/wiped COLLATERAL_SECRET or bus error),
    // but treat per-bank `StorageCorrupt` (e.g. torn encrypted envelope during power loss) as a
    // failed decode so failover to the intact sibling bank still works!
    let (res_a, bank_a_env_corrupt) = match storage.read_cold(SlotBank::A, &mut raw_a) {
        Ok(()) => (decode_cold_slot(crypto, &raw_a), false),
        Err(HwcaError::StorageCorrupt) => (Err(HwcaError::StorageCorrupt), true),
        Err(e) => {
            zeroize_bytes(&mut raw_a[40..136]);
            return Err(e);
        }
    };
    let (res_b, bank_b_env_corrupt) = match storage.read_cold(SlotBank::B, &mut raw_b) {
        Ok(()) => (decode_cold_slot(crypto, &raw_b), false),
        Err(HwcaError::StorageCorrupt) => (Err(HwcaError::StorageCorrupt), true),
        Err(e) => {
            zeroize_bytes(&mut raw_a[40..136]);
            zeroize_bytes(&mut raw_b[40..136]);
            return Err(e);
        }
    };

    let result = match (res_a, res_b) {
        (Ok((sa, ca)), Ok((sb, cb))) => {
            if cb.generation > ca.generation {
                Ok(Some((SlotBank::B, sb, cb)))
            } else {
                Ok(Some((SlotBank::A, sa, ca)))
            }
        }
        (Ok((sa, ca)), Err(_)) => Ok(Some((SlotBank::A, sa, ca))),
        (Err(_), Ok((sb, cb))) => Ok(Some((SlotBank::B, sb, cb))),
        (Err(_), Err(_)) => {
            // Only treat as factory-blank when NEITHER bank failed envelope authentication
            // AND both raw buffers are uniform blank/erased bytes.
            if !bank_a_env_corrupt
                && !bank_b_env_corrupt
                && is_blank_bytes(&raw_a)
                && is_blank_bytes(&raw_b)
            {
                Ok(None)
            } else {
                Err(HwcaError::StorageCorrupt)
            }
        }
    };
    zeroize_bytes(&mut raw_a[40..136]);
    zeroize_bytes(&mut raw_b[40..136]);
    result
}

/// Atomically persist cold state into the INACTIVE bank (`active.other()`).
pub fn commit_cold_ab<C: CryptoBackend, S: StorageBackend>(
    crypto: &C,
    storage: &mut S,
    active: Option<SlotBank>,
    secrets: &CaSecrets,
    cfg: &ColdConfig,
) -> Result<SlotBank, HwcaError> {
    let target = match active {
        Some(b) => b.other(),
        None => SlotBank::A,
    };
    let mut buf = [0u8; COLD_SLOT_SIZE];
    let enc = encode_cold_slot(crypto, secrets, cfg, &mut buf);
    let wr = match enc {
        Ok(()) => storage.write_cold(target, &buf),
        Err(e) => Err(e),
    };
    zeroize_bytes(&mut buf[40..136]);
    wr?;
    Ok(target)
}

/// Scan the 16-slot hot circular ring and recover the valid record with the highest `generation`.
pub fn load_hot_ring<C: CryptoBackend, S: StorageBackend>(
    crypto: &C,
    storage: &S,
) -> Result<Option<(usize, HotCounters)>, HwcaError> {
    let mut best: Option<(usize, HotCounters)> = None;
    let mut raw = [0u8; HOT_SLOT_SIZE];
    let mut i = 0usize;
    while i < HOT_RING_SLOTS {
        storage.read_hot(i, &mut raw)?;
        if let Ok(rec) = decode_hot_slot(crypto, &raw) {
            let take = match best {
                None => true,
                Some((_, cur)) => rec.generation > cur.generation,
            };
            if take {
                best = Some((i, rec));
            }
        }
        i += 1;
    }
    Ok(best)
}

/// Append a new hot counter generation into the next circular ring index `(active + 1) % HOT_RING_SLOTS`.
pub fn commit_hot_ring<C: CryptoBackend, S: StorageBackend>(
    crypto: &C,
    storage: &mut S,
    active_idx: Option<usize>,
    hot: &HotCounters,
) -> Result<usize, HwcaError> {
    let target = match active_idx {
        Some(idx) => (idx + 1) % HOT_RING_SLOTS,
        None => 0,
    };
    let mut buf = [0u8; HOT_SLOT_SIZE];
    encode_hot_slot(crypto, hot, &mut buf)?;
    storage.write_hot(target, &buf)?;
    Ok(target)
}

/// Best-effort total wipe of BOTH cold banks AND all 16 hot ring slots (continues wiping remaining
/// slots even if an individual write fails, returning the first error if any).
pub fn wipe_all<S: StorageBackend>(storage: &mut S) -> Result<(), HwcaError> {
    let cold_erase = [ERASE_BYTE; COLD_SLOT_SIZE];
    let hot_erase = [ERASE_BYTE; HOT_SLOT_SIZE];
    let r_a = storage.write_cold(SlotBank::A, &cold_erase);
    let r_b = storage.write_cold(SlotBank::B, &cold_erase);
    let mut err = r_a.and(r_b);
    let mut i = 0usize;
    while i < HOT_RING_SLOTS {
        let r = storage.write_hot(i, &hot_erase);
        if err.is_ok() && r.is_err() {
            err = r;
        }
        i += 1;
    }
    err
}

/// In-memory storage backend for unit tests and Kani harnesses.
#[derive(Clone)]
pub struct MemoryStorage {
    pub cold_a: [u8; COLD_SLOT_SIZE],
    pub cold_b: [u8; COLD_SLOT_SIZE],
    pub hot: [[u8; HOT_SLOT_SIZE]; HOT_RING_SLOTS],
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStorage {
    pub const fn new() -> Self {
        Self {
            cold_a: [0u8; COLD_SLOT_SIZE],
            cold_b: [0u8; COLD_SLOT_SIZE],
            hot: [[0u8; HOT_SLOT_SIZE]; HOT_RING_SLOTS],
        }
    }
}

impl StorageBackend for MemoryStorage {
    fn read_cold(&self, bank: SlotBank, out: &mut [u8; COLD_SLOT_SIZE]) -> Result<(), HwcaError> {
        *out = match bank {
            SlotBank::A => self.cold_a,
            SlotBank::B => self.cold_b,
        };
        Ok(())
    }

    fn write_cold(&mut self, bank: SlotBank, data: &[u8; COLD_SLOT_SIZE]) -> Result<(), HwcaError> {
        match bank {
            SlotBank::A => self.cold_a = *data,
            SlotBank::B => self.cold_b = *data,
        }
        Ok(())
    }

    fn read_hot(&self, index: usize, out: &mut [u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError> {
        if index >= HOT_RING_SLOTS {
            return Err(HwcaError::StorageIoError);
        }
        *out = self.hot[index];
        Ok(())
    }

    fn write_hot(&mut self, index: usize, data: &[u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError> {
        if index >= HOT_RING_SLOTS {
            return Err(HwcaError::StorageIoError);
        }
        self.hot[index] = *data;
        Ok(())
    }
}
