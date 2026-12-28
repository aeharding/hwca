#![no_std]
#![forbid(unsafe_code)]

//! `hwca-core` v0.3 — Formally verified `#![no_std]` policy-enforcing hardware Certificate
//! Authority core (P-384 / SHA-384 CA signing + CTAP2 & WebAuthn `ES384`, zero P-256 anywhere).
//!
//! Hardware-agnostic: targets (e.g. Baochip Dabao, future RISC-V/ARM enclaves) supply only:
//! 1. `CryptoBackend` (SHA-256 for CTAP2/WebAuthn/SKI, SHA-384, ECDSA P-384 verify + hedged RFC 6979 sign)
//! 2. `StorageBackend` (cold A/B 1024-byte banks + 16-slot 64-byte wear-leveled hot ring)
//! 3. Health-tested hardware TRNG bytes (caller-supplied nonces, hedging entropy, key scalars)
//! 4. Physical `ProdLock` hardware pin state (`Lock` vs `Arm`) & monotonic hardware uptime / optional RTC
//!
//! Security guarantees proved via `cargo kani`:
//! 1. Zero panics, zero OOB accesses, zero integer overflows across all untrusted inputs.
//! 2. Non-bypassable FIDO2/WebAuthn `ES384` gate (Protocol v2 client-recomputed `clientDataHash`
//!    or strict WebAuthn `clientDataJSON` over raw single-use TRNG nonce, key-scope isolation,
//!    exact `SshPrincipal` discriminant, strict CTAP2 flags/length, monotonic `signCount`, 60 s
//!    nonce expiry, pinned `source-address` critical option on `agent-*`, hot-ring commit BEFORE signing).
//! 3. Physical `PROD_LOCK` gate: initialization, blank-only deterministic SSH CA import, policy
//!    config, SKI pinning, YubiKey enrollment & revocation, TLS CSR export, and factory wipe are
//!    impossible when `ProdLock::Lock` — and zero key-export path exists in firmware.
//! 4. Non-bypassable TLS leaf policy (`cA == false`, `1..=16` valid ASCII DNS hostnames inside
//!    pinned suffix, zero wildcards, `0..=4` IPv4/IPv6 SANs strictly inside pinned CIDRs, leaf-only
//!    P-384 / Ed25519 / RSA-2048/4096 SPKI validation, `TTL <= 14d`, rate limiting) structurally
//!    embedded inside DER X.509 encoding.
//! 5. Power-loss-safe split Cold A/B + Hot Circular Ring persistence with SHA-384 integrity MACs.

pub mod envelope;
pub mod ssh_cert;
pub mod storage;
pub mod wire;
pub mod x509;

#[cfg(kani)]
mod proofs;

#[cfg(feature = "real-crypto")]
use ecdsa::hazmat::SignPrimitive;
#[cfg(feature = "real-crypto")]
use p384::ecdsa::{
    signature::hazmat::PrehashVerifier, Signature as P384Signature,
    VerifyingKey as P384VerifyingKey,
};
#[cfg(feature = "real-crypto")]
use p384::elliptic_curve::sec1::ToEncodedPoint;
#[cfg(feature = "real-crypto")]
use p384::SecretKey as P384SecretKey;
#[cfg(feature = "real-crypto")]
use sha2::{Digest, Sha256, Sha384};
#[cfg(not(kani))]
use subtle::ConstantTimeEq;

use ssh_cert::MAX_SSH_P384_SIG_OVERHEAD;
use storage::{
    commit_cold_ab, commit_hot_ring, load_cold_ab, load_hot_ring, wipe_all, CaSecrets, ColdConfig,
    HotCounters, SlotBank, StorageBackend,
};
use x509::{
    assemble_pkcs10_csr, assemble_x509_certificate, encode_pkcs10_cri, encode_rsa_pubkey_der,
    encode_tls_leaf_tbs_multi, validate_rsa_modulus, LeafPublicKey, MAX_X509_P384_SIG_OVERHEAD,
};

/// Maximum number of pinned hardware FIDO2/YubiKey P-384 public keys.
pub const MAX_PINNED_KEYS: usize = 4;

/// Number of concurrent single-use pending SSH nonces (ring buffer).
pub const MAX_PENDING_NONCES: usize = 4;

/// Maximum lifetime of an unconsumed SSH challenge nonce (seconds of monotonic uptime).
pub const NONCE_TTL_SECS: u64 = 60;

/// Maximum length for configurable RP ID, TLS domain suffix, TLS Issuer CN, CIDR, and origin.
pub const MAX_CONFIG_STR_LEN: usize = 64;

/// Maximum explicit DNS SANs permitted on a single TLS leaf certificate (zero wildcards).
pub const MAX_TLS_DNS_SANS: usize = 16;

/// Maximum IPv4/IPv6 SANs permitted on a single TLS leaf certificate (must match pinned CIDRs).
pub const MAX_TLS_IP_SANS: usize = 4;

/// Maximum accepted WebAuthn `clientDataJSON` byte length.
pub const MAX_WEBAUTHN_CLIENT_DATA_LEN: usize = 256;

/// Uncompressed SEC1 P-384 public key length (`0x04 || X[48] || Y[48]`).
pub const P384_PUBKEY_LEN: usize = 97;

/// Raw P-384 ECDSA signature length (`r[48] || s[48]`).
pub const P384_SIG_LEN: usize = 96;

/// P-384 scalar secret key length (48 bytes).
pub const P384_SECRET_LEN: usize = 48;

/// Maximum TLS leaf certificate lifetime (14 days, in seconds).
pub const MAX_TLS_TTL_SECS: u64 = 14 * 86_400;

/// Maximum clock skew tolerated when RTC time is present (5 minutes).
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Minimum interval between automated TLS leaf issuances (seconds of monotonic hardware uptime).
pub const MIN_TLS_ISSUE_INTERVAL_SECS: u64 = 10;

/// Minimum interval between unattended `ssh-dev` (OIDC-delegated lab) issuances (seconds of monotonic uptime).
pub const MIN_DEV_SSH_ISSUE_INTERVAL_SECS: u64 = 10;

/// Default CTAP2 Relying Party ID.
pub const DEFAULT_RP_ID: &[u8] = b"ca.home.arpa";

/// Default pinned TLS leaf domain suffix (network-agnostic: configurable when `ProdLock::Arm`).
pub const DEFAULT_TLS_SUFFIX: &[u8] = b".home.arpa";

/// Default TLS Intermediate CA Common Name (configurable when `ProdLock::Arm`).
pub const DEFAULT_TLS_ISSUER_CN: &[u8] = b"hwca Intermediate CA";

/// Domain separation prefix for Protocol v2 SSH FIDO2 challenge binding.
pub const CHALLENGE_DOMAIN_V2: &[u8] = b"hwca-v2:ssh-user:es384";

/// Domain separation prefix for Protocol v2 YubiKey-authenticated admin command binding.
pub const ADMIN_DOMAIN_V2: &[u8] = b"hwca-v2:admin:es384";

/// Maximum admin action string length bound into a Protocol v2 admin challenge.
pub const MAX_ADMIN_ACTION_LEN: usize = 1024;

/// Constant-time byte-slice equality.
#[inline]
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    #[cfg(not(kani))]
    {
        bool::from(a.ct_eq(b))
    }
    #[cfg(kani)]
    {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < a.len() {
            diff |= a[i] ^ b[i];
            i += 1;
        }
        diff == 0
    }
}

/// Volatile zeroization helper (`zeroize::Zeroize` in production, O(1) `fill(0)` under Kani).
#[inline(always)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    #[cfg(not(kani))]
    {
        use zeroize::Zeroize;
        buf.zeroize();
    }
    #[cfg(kani)]
    {
        buf.fill(0);
    }
}

/// Physical `PROD_LOCK` switch / jumper state with high Hamming-distance representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProdLock {
    Lock = 0x5A5A_A5A5,
    Arm = 0xA5A5_5A5A,
}

/// Pinned IPv4 CIDR block (`1 <= prefix_len <= 32`, zero host bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub network: [u8; 4],
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    #[inline]
    pub const fn mask(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else if prefix_len >= 32 {
            u32::MAX
        } else {
            !0u32 << (32 - prefix_len)
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        if self.prefix_len == 0 || self.prefix_len > 32 {
            return false;
        }
        let net = u32::from_be_bytes(self.network);
        let m = Self::mask(self.prefix_len);
        (net & !m) == 0
    }

    #[inline]
    pub const fn contains(self, ip: [u8; 4]) -> bool {
        if !self.is_valid() {
            return false;
        }
        let net = u32::from_be_bytes(self.network);
        let addr = u32::from_be_bytes(ip);
        let m = Self::mask(self.prefix_len);
        (addr & m) == net
    }
}

/// Pinned IPv6 CIDR block (`1 <= prefix_len <= 128`, zero host bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Cidr {
    pub network: [u8; 16],
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    #[inline]
    pub const fn mask(prefix_len: u8) -> u128 {
        if prefix_len == 0 {
            0
        } else if prefix_len >= 128 {
            u128::MAX
        } else {
            !0u128 << (128 - prefix_len)
        }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        if self.prefix_len == 0 || self.prefix_len > 128 {
            return false;
        }
        let net = u128::from_be_bytes(self.network);
        let m = Self::mask(self.prefix_len);
        (net & !m) == 0
    }

    #[inline]
    pub const fn contains(self, ip: [u8; 16]) -> bool {
        if !self.is_valid() {
            return false;
        }
        let net = u128::from_be_bytes(self.network);
        let addr = u128::from_be_bytes(ip);
        let m = Self::mask(self.prefix_len);
        (addr & m) == net
    }
}

/// IPv4 or IPv6 SubjectAltName entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpSan {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// Scope of an enrolled FIDO2 P-384 YubiKey slot (enforces strict RP / flow separation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyScope {
    /// Direct CTAP2 (`fido2-assert` on workstation against `rp_id`, e.g. `ca.home.arpa`).
    DirectCtap2 = 0,
    /// Browser WebAuthn (`jump.home.arpa` mobile YubiKey NFC `ES384`, strictly `agent-*` only).
    WebAuthnAgent = 1,
}

impl KeyScope {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DirectCtap2),
            1 => Some(Self::WebAuthnAgent),
            _ => None,
        }
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            b"ctap2" | b"direct" => Some(Self::DirectCtap2),
            b"webauthn" | b"agent" => Some(Self::WebAuthnAgent),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectCtap2 => "ctap2",
            Self::WebAuthnAgent => "webauthn",
        }
    }
}

/// Protocol v2 SSH assertion verification mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeMode<'a> {
    /// Direct CTAP2: `clientDataHash = compute_ssh_challenge_hash(...)`.
    DirectCtap2,
    /// Browser WebAuthn: validates `client_data_json` strictly against `b64url(v2_hash)` and
    /// pinned `webauthn_origin`, then verifies `ES384` over `authData || SHA256(client_data_json)`.
    /// Restricted strictly to `SshPrincipal::AgentHome | SshPrincipal::AgentProd`.
    WebAuthn { client_data_json: &'a [u8] },
}

/// Allowed SSH user certificate principals and their hard-coded TTL ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshPrincipal {
    SshDev,
    SshHome,
    SshProd,
    SshBackup,
    AgentHome,
    AgentProd,
}

impl SshPrincipal {
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            b"ssh-dev" => Some(Self::SshDev),
            b"ssh-home" => Some(Self::SshHome),
            b"ssh-prod" => Some(Self::SshProd),
            b"ssh-backup" => Some(Self::SshBackup),
            b"agent-home" => Some(Self::AgentHome),
            b"agent-prod" => Some(Self::AgentProd),
            _ => None,
        }
    }

    /// Distinct policy-class identifier hashed into Protocol v2 `clientDataHash`
    /// (prevents `AgentProd` -> `SshProd` extension escalation!).
    pub const fn policy_name(self) -> &'static [u8] {
        match self {
            Self::SshDev => b"ssh-dev",
            Self::SshHome => b"ssh-home",
            Self::SshProd => b"ssh-prod",
            Self::SshBackup => b"ssh-backup",
            Self::AgentHome => b"agent-home",
            Self::AgentProd => b"agent-prod",
        }
    }

    /// Principal string written into OpenSSH `valid_principals`.
    pub const fn wire_principal(self) -> &'static [u8] {
        match self {
            Self::SshDev => b"ssh-dev",
            Self::SshHome | Self::AgentHome => b"ssh-home",
            Self::SshProd | Self::AgentProd => b"ssh-prod",
            Self::SshBackup => b"ssh-backup",
        }
    }

    pub const fn max_ttl_secs(self) -> u64 {
        match self {
            Self::SshDev => 7 * 86_400, // 7d
            Self::SshHome => 4 * 3_600, // 4h
            Self::SshProd => 3_600,     // 1h
            Self::SshBackup => 3_600,   // 1h
            Self::AgentHome => 900,     // 15m
            Self::AgentProd => 900,     // 15m
        }
    }
}

/// All deterministic `hwca-core` errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwcaError {
    NotInitialized,
    AlreadyInitialized,
    ProdLocked,
    InvalidSlot,
    InvalidPublicKey,
    InvalidConfig,
    UnknownPrincipal,
    InvalidValidityWindow,
    TtlExceedsPolicy,
    ClockSkewExceeded,
    RateLimited,
    NoPendingChallenge,
    ChallengeExpired,
    KeySlotEmpty,
    KeyScopeMismatch,
    AuthDataInvalid,
    RpIdMismatch,
    WebAuthnClientDataInvalid,
    UserPresenceMissing,
    UserVerificationMissing,
    SignCountRollback,
    InvalidFido2Signature,
    CaSignFailed,
    SerialOverflow,
    EncodeBufferTooSmall,
    TlsCaForbidden,
    TlsInvalidDomain,
    TlsInvalidIpSan,
    TlsTtlExceedsPolicy,
    StorageCorrupt,
    StorageIoError,
    TrngFault,
    BootWaitEnabled,
    BadWireCommand,
}

/// Abstract P-384 / SHA-384 crypto backend.
pub trait CryptoBackend {
    /// SHA-256 (required by CTAP2/WebAuthn spec for 32-byte `rpIdHash`/`clientDataHash` & SKI).
    fn sha256(&self, chunks: &[&[u8]]) -> [u8; 32];

    /// SHA-384 (used for `ES384` FIDO2 verification, P-384 signing, and RRAM integrity MACs).
    fn sha384(&self, chunks: &[&[u8]]) -> [u8; 48];

    /// Cryptographically validate that `pubkey_sec1` is a valid uncompressed non-identity point on NIST P-384.
    fn validate_p384_pubkey(&self, pubkey_sec1: &[u8; P384_PUBKEY_LEN]) -> bool;

    /// Cryptographically validate that `pubkey` is a valid non-weak Ed25519 public key
    /// (rejecting `[0; 32]`, small-order torsion points, and non-canonical `y >= 2^255 - 19`).
    fn validate_ed25519_pubkey(&self, pubkey: &[u8; 32]) -> bool;

    /// Verify a FIDO2/WebAuthn `ES384` (ECDSA P-384 + SHA-384) signature (`sig_rs`: 96-byte raw `r || s`)
    /// over `message_chunks` (`[authData, clientDataHash]`) using a 97-byte SEC1 P-384 pubkey.
    fn verify_p384_es384(
        &self,
        pubkey_sec1: &[u8; P384_PUBKEY_LEN],
        message_chunks: &[&[u8]],
        sig_rs: &[u8; P384_SIG_LEN],
    ) -> bool;

    /// Sign `message` with a P-384 CA secret using **hedged RFC 6979 §3.6** (`hedg_ad`: 48 bytes
    /// of fresh TRNG entropy), normalize `s` to low-`s`, and **verify-after-sign** against
    /// `cached_ca_pub` before returning so single-fault glitches can never emit a corrupted sig.
    fn sign_p384_ca(
        &self,
        ca_secret: &[u8; P384_SECRET_LEN],
        cached_ca_pub: &[u8; P384_PUBKEY_LEN],
        message: &[u8],
        hedg_ad: &[u8; 48],
    ) -> Result<[u8; P384_SIG_LEN], HwcaError>;

    /// Derive the 97-byte uncompressed SEC1 P-384 public key from a 48-byte scalar secret.
    fn p384_ca_pubkey(
        &self,
        ca_secret: &[u8; P384_SECRET_LEN],
    ) -> Result<[u8; P384_PUBKEY_LEN], HwcaError>;
}

/// Pure `#![no_std]` Ed25519 public key validator: checks canonical `y < 2^255 - 19` and
/// rejects all small-order torsion points (`EIGHT_TORSION`) with zero external dependencies.
pub fn validate_ed25519_point(pk: &[u8; 32]) -> bool {
    const WEAK: [[u8; 32]; 9] = [
        [0u8; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x80,
        ],
        [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x80,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0xfa,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
    ];
    let mut i = 0usize;
    while i < WEAK.len() {
        if pk == &WEAK[i] {
            return false;
        }
        i += 1;
    }
    const WEAK_EXTRA: [u8; 32] = [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ];
    if pk == &WEAK_EXTRA {
        return false;
    }

    let top = pk[31] & 0x7F;
    if top == 0x7F {
        let mut all_ff = true;
        let mut j = 1usize;
        while j < 31 {
            if pk[j] != 0xFF {
                all_ff = false;
                break;
            }
            j += 1;
        }
        if all_ff && pk[0] >= 0xED {
            return false;
        }
    }
    true
}

/// Production pure-Rust P-384 + SHA-384 backend (`p384` + `sha2`).
#[cfg(feature = "real-crypto")]
#[derive(Clone, Copy, Debug, Default)]
pub struct RealCrypto;

#[cfg(feature = "real-crypto")]
impl CryptoBackend for RealCrypto {
    fn sha256(&self, chunks: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha256::new();
        for c in chunks {
            h.update(c);
        }
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    fn sha384(&self, chunks: &[&[u8]]) -> [u8; 48] {
        let mut h = Sha384::new();
        for c in chunks {
            h.update(c);
        }
        let out = h.finalize();
        let mut arr = [0u8; 48];
        arr.copy_from_slice(&out);
        arr
    }

    fn validate_p384_pubkey(&self, pubkey_sec1: &[u8; P384_PUBKEY_LEN]) -> bool {
        pubkey_sec1[0] == 0x04 && P384VerifyingKey::from_sec1_bytes(pubkey_sec1).is_ok()
    }

    fn validate_ed25519_pubkey(&self, pubkey: &[u8; 32]) -> bool {
        validate_ed25519_point(pubkey)
    }

    fn verify_p384_es384(
        &self,
        pubkey_sec1: &[u8; P384_PUBKEY_LEN],
        message_chunks: &[&[u8]],
        sig_rs: &[u8; P384_SIG_LEN],
    ) -> bool {
        let Ok(vk) = P384VerifyingKey::from_sec1_bytes(pubkey_sec1) else {
            return false;
        };
        let Ok(sig) = P384Signature::from_slice(sig_rs) else {
            return false;
        };
        let digest = self.sha384(message_chunks);
        vk.verify_prehash(&digest, &sig).is_ok()
    }

    fn sign_p384_ca(
        &self,
        ca_secret: &[u8; P384_SECRET_LEN],
        cached_ca_pub: &[u8; P384_PUBKEY_LEN],
        message: &[u8],
        hedg_ad: &[u8; 48],
    ) -> Result<[u8; P384_SIG_LEN], HwcaError> {
        let sk = P384SecretKey::from_slice(ca_secret).map_err(|_| HwcaError::CaSignFailed)?;
        let scalar = sk.to_nonzero_scalar();
        let digest = self.sha384(&[message]);
        let z: p384::FieldBytes = digest.into();
        let (raw_sig, _) = scalar
            .as_ref()
            .try_sign_prehashed_rfc6979::<Sha384>(&z, hedg_ad)
            .map_err(|_| HwcaError::CaSignFailed)?;
        let sig = raw_sig.normalize_s().unwrap_or(raw_sig);
        let vk = P384VerifyingKey::from_sec1_bytes(cached_ca_pub)
            .map_err(|_| HwcaError::CaSignFailed)?;
        vk.verify_prehash(&digest, &sig)
            .map_err(|_| HwcaError::CaSignFailed)?;
        let mut out = [0u8; P384_SIG_LEN];
        out.copy_from_slice(&sig.to_bytes());
        Ok(out)
    }

    fn p384_ca_pubkey(
        &self,
        ca_secret: &[u8; P384_SECRET_LEN],
    ) -> Result<[u8; P384_PUBKEY_LEN], HwcaError> {
        let sk = P384SecretKey::from_slice(ca_secret).map_err(|_| HwcaError::CaSignFailed)?;
        let pt = sk.public_key().to_encoded_point(false);
        let mut out = [0u8; P384_PUBKEY_LEN];
        if pt.as_bytes().len() != P384_PUBKEY_LEN {
            return Err(HwcaError::CaSignFailed);
        }
        out.copy_from_slice(pt.as_bytes());
        Ok(out)
    }
}

/// One pinned hardware FIDO2/YubiKey P-384 public key slot (stored in cold bank).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedKeySlot {
    pub active: bool,
    pub allow_zero_sign_count: bool,
    pub scope: KeyScope,
    pub pubkey_sec1: [u8; P384_PUBKEY_LEN],
    pub initial_sign_count: u32,
}

impl PinnedKeySlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            allow_zero_sign_count: false,
            scope: KeyScope::DirectCtap2,
            pubkey_sec1: [0u8; P384_PUBKEY_LEN],
            initial_sign_count: 0,
        }
    }
}

/// Request to mint an OpenSSH user certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshCertRequest {
    pub user_ed25519_pub: [u8; 32],
    pub principal: SshPrincipal,
    pub valid_after: u64,
    pub valid_before: u64,
}

/// Single-use pending TRNG nonce in the 4-slot nonce ring (Protocol v2: zero-trust relay!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingNonce {
    pub active: bool,
    pub id: u32,
    pub nonce: [u8; 32],
    pub issued_uptime: u64,
}

impl PendingNonce {
    pub const fn empty() -> Self {
        Self {
            active: false,
            id: 0,
            nonce: [0u8; 32],
            issued_uptime: 0,
        }
    }

    pub fn clear_in_place(&mut self) {
        self.active = false;
        self.id = 0;
        self.issued_uptime = 0;
        zeroize_bytes(&mut self.nonce);
    }
}

/// Deterministically compute the Protocol v2 SSH challenge hash (32 B).
pub fn compute_ssh_challenge_hash<C: CryptoBackend>(
    crypto: &C,
    rp_id_hash: &[u8; 32],
    nonce: &[u8; 32],
    req: &SshCertRequest,
) -> [u8; 32] {
    let pname = req.principal.policy_name();
    let plen_be = (pname.len() as u16).to_be_bytes();
    let va_be = req.valid_after.to_be_bytes();
    let vb_be = req.valid_before.to_be_bytes();
    crypto.sha256(&[
        CHALLENGE_DOMAIN_V2,
        rp_id_hash,
        nonce,
        &req.user_ed25519_pub,
        &plen_be,
        pname,
        &va_be,
        &vb_be,
    ])
}

/// Deterministically compute the Protocol v2 YubiKey-authenticated admin challenge hash (32 B).
/// Strictly domain-separated from `CHALLENGE_DOMAIN_V2` so SSH and admin assertions can never cross-replay.
pub fn compute_admin_challenge_hash<C: CryptoBackend>(
    crypto: &C,
    rp_id_hash: &[u8; 32],
    nonce: &[u8; 32],
    action: &[u8],
) -> [u8; 32] {
    let alen_be = (action.len() as u16).to_be_bytes();
    crypto.sha256(&[ADMIN_DOMAIN_V2, rp_id_hash, nonce, &alen_be, action])
}

/// Validate printable ASCII config string (no control chars, non-empty, `<= 64` bytes).
pub fn is_valid_config_ascii(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > MAX_CONFIG_STR_LEN {
        return false;
    }
    let mut ok = true;
    let mut i = 0usize;
    while i < MAX_CONFIG_STR_LEN && i < s.len() {
        let b = s[i];
        ok &= (0x20..=0x7E).contains(&b);
        i += 1;
    }
    ok
}

/// Validate a pinned WebAuthn origin (`https://<lowercase-dns-host>`, `<= 64` bytes, no port/path/quotes).
/// Returns the host slice (used to derive `webauthn_rp_id_hash = SHA256(host)`).
pub fn is_valid_webauthn_origin(origin: &[u8]) -> Option<&[u8]> {
    const PREFIX: &[u8] = b"https://";
    if origin.len() <= PREFIX.len() || origin.len() > MAX_CONFIG_STR_LEN {
        return None;
    }
    if &origin[..PREFIX.len()] != PREFIX {
        return None;
    }
    let host = &origin[PREFIX.len()..];
    if !is_valid_dns_labels_max::<MAX_CONFIG_STR_LEN>(host) {
        return None;
    }
    Some(host)
}

/// Validate a pinned OpenSSH `source-address` CIDR string (strictly canonical IPv4 or IPv6 CIDR).
pub fn is_valid_agent_source_cidr(cidr: &[u8]) -> bool {
    if cidr.is_empty() || cidr.len() > MAX_CONFIG_STR_LEN {
        return false;
    }
    wire::parse_ipv4_cidr(cidr).is_ok() || wire::parse_ipv6_cidr(cidr).is_ok()
}

/// Strict `#![no_std]` W3C WebAuthn §5.8.1.1 `clientDataJSON` validator (`<= 256 B`).
///
/// Enforces normative W3C WebAuthn `clientDataJSON` serialization:
/// - Exact fixed prefix `{"type":"webauthn.get","challenge":"<43-char b64url>","origin":"<pinned>"`
/// - Followed either directly by `}` or by `,` + flat optional tail fields ending in `}`.
/// - Printable ASCII (`0x20..=0x7E`) only, ZERO `\` escape sequences (blocks `\u` smuggling),
///   primitive string or exact `true`/`false` boolean values only (no nested `{}`/`[]`).
/// - Forbids duplicate `"type"`/`"challenge"`/`"origin"`/`"crossOrigin"`, `"crossOrigin":true`,
///   and `"topOrigin"`.
/// - Permits `"crossOrigin":false` and benign browser extension flat string/bool keys (e.g.
///   Chrome's `"other_keys_can_be_added_here"`).
pub fn validate_webauthn_client_data(
    json: &[u8],
    expected_challenge_b64url: &[u8; 43],
    expected_origin: &[u8],
) -> bool {
    const P1: &[u8; 36] = b"{\"type\":\"webauthn.get\",\"challenge\":\"";
    const P2: &[u8; 12] = b"\",\"origin\":\"";

    let olen = expected_origin.len();
    if olen == 0
        || olen > MAX_CONFIG_STR_LEN
        || json.len() > MAX_WEBAUTHN_CLIENT_DATA_LEN
        || json.len() < 93 + olen
    {
        return false;
    }

    let mut prefix_ok = true;
    let mut i = 0usize;
    while i < 36 {
        prefix_ok &= json[i] == P1[i];
        i += 1;
    }
    i = 0;
    while i < 43 {
        let b = json[36 + i];
        prefix_ok &= b == expected_challenge_b64url[i]
            && (0x20..=0x7E).contains(&b)
            && b != b'\\'
            && b != b'"';
        i += 1;
    }
    i = 0;
    while i < 12 {
        prefix_ok &= json[79 + i] == P2[i];
        i += 1;
    }
    i = 0;
    while i < MAX_CONFIG_STR_LEN && i < olen {
        let b = json[91 + i];
        prefix_ok &=
            b == expected_origin[i] && (0x20..=0x7E).contains(&b) && b != b'\\' && b != b'"';
        i += 1;
    }
    prefix_ok &= json[91 + olen] == b'"';
    if !prefix_ok {
        return false;
    }

    let tail_start = 92 + olen;
    if json.len() == tail_start + 1 {
        return json[tail_start] == b'}';
    }
    if json[tail_start] != b',' || json[json.len() - 1] != b'}' {
        return false;
    }

    let tail = &json[tail_start + 1..json.len() - 1];
    validate_webauthn_tail(tail)
}

/// Validate the optional flat-JSON tail fields after `"origin":"..."` in WebAuthn `clientDataJSON`.
pub(crate) fn validate_webauthn_tail(tail: &[u8]) -> bool {
    if tail.is_empty() || tail.len() > MAX_WEBAUTHN_CLIENT_DATA_LEN {
        return false;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TailState {
        WantKey,
        InKey,
        WantColon,
        WantVal,
        InStrVal,
        InBoolVal,
        AfterVal,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TailKey {
        Other,
        CrossOrigin,
    }

    let mut st = TailState::WantKey;
    let mut tkey = TailKey::Other;
    let mut kpos = 0usize;
    let mut m_type = false;
    let mut m_chall = false;
    let mut m_orig = false;
    let mut m_cross = false;
    let mut m_top = false;
    let mut seen_cross = false;
    let mut bpos = 0usize;
    let mut m_true = false;
    let mut m_false = false;
    let mut key_count = 0usize;
    let mut ok = true;

    let mut pos = 0usize;
    while pos < MAX_WEBAUTHN_CLIENT_DATA_LEN && pos < tail.len() {
        let b = tail[pos];
        if !(0x20..=0x7E).contains(&b) || b == b'\\' {
            ok = false;
        }
        match st {
            TailState::WantKey => {
                if b == b' ' {
                } else if b == b'"' {
                    if key_count >= 5 {
                        ok = false;
                    }
                    kpos = 0;
                    m_type = true;
                    m_chall = true;
                    m_orig = true;
                    m_cross = true;
                    m_top = true;
                    st = TailState::InKey;
                } else {
                    ok = false;
                }
            }
            TailState::InKey => {
                if b == b'"' {
                    if kpos == 0
                        || (m_type && kpos == 4)
                        || (m_chall && kpos == 9)
                        || (m_orig && kpos == 6)
                        || (m_top && kpos == 9)
                    {
                        ok = false;
                        tkey = TailKey::Other;
                    } else if m_cross && kpos == 11 {
                        if seen_cross {
                            ok = false;
                        }
                        tkey = TailKey::CrossOrigin;
                    } else {
                        tkey = TailKey::Other;
                    }
                    st = TailState::WantColon;
                } else {
                    m_type = m_type && kpos < 4 && b == b"type"[kpos];
                    m_chall = m_chall && kpos < 9 && b == b"challenge"[kpos];
                    m_orig = m_orig && kpos < 6 && b == b"origin"[kpos];
                    m_cross = m_cross && kpos < 11 && b == b"crossOrigin"[kpos];
                    m_top = m_top && kpos < 9 && b == b"topOrigin"[kpos];
                    kpos = kpos.saturating_add(1);
                }
            }
            TailState::WantColon => {
                if b == b' ' {
                } else if b == b':' {
                    st = TailState::WantVal;
                } else {
                    ok = false;
                }
            }
            TailState::WantVal => {
                if b == b' ' {
                } else if b == b'"' {
                    if tkey == TailKey::CrossOrigin {
                        ok = false;
                    }
                    st = TailState::InStrVal;
                } else if b == b't' || b == b'f' {
                    m_true = b == b't';
                    m_false = b == b'f';
                    bpos = 1;
                    st = TailState::InBoolVal;
                } else {
                    ok = false;
                }
            }
            TailState::InStrVal => {
                if b == b'"' {
                    key_count += 1;
                    st = TailState::AfterVal;
                }
            }
            TailState::InBoolVal => {
                if b == b',' || b == b' ' {
                    let is_true = m_true && bpos == 4;
                    let is_false = m_false && bpos == 5;
                    if !is_true && !is_false {
                        ok = false;
                    }
                    if tkey == TailKey::CrossOrigin {
                        if !is_false {
                            ok = false;
                        }
                        seen_cross = true;
                    }
                    key_count += 1;
                    st = if b == b',' {
                        TailState::WantKey
                    } else {
                        TailState::AfterVal
                    };
                } else {
                    m_true = m_true && bpos < 4 && b == b"true"[bpos];
                    m_false = m_false && bpos < 5 && b == b"false"[bpos];
                    bpos = bpos.saturating_add(1);
                }
            }
            TailState::AfterVal => {
                if b == b' ' {
                } else if b == b',' {
                    st = TailState::WantKey;
                } else {
                    ok = false;
                }
            }
        }
        pos += 1;
    }

    if !ok {
        return false;
    }
    if st == TailState::InBoolVal {
        let is_true = m_true && bpos == 4;
        let is_false = m_false && bpos == 5;
        if !is_true && !is_false {
            return false;
        }
        if tkey == TailKey::CrossOrigin && !is_false {
            return false;
        }
        return true;
    }
    st == TailState::AfterVal
}

/// Validate a pinned TLS domain suffix (e.g. `.home.arpa` or `.corp.example`):
/// starts with `.`, length `2..=64`, valid lowercase DNS labels, TLD is not all-numeric.
pub fn is_valid_tls_suffix(suffix: &[u8]) -> bool {
    if suffix.len() < 2 || suffix.len() > MAX_CONFIG_STR_LEN || suffix[0] != b'.' {
        return false;
    }
    is_valid_dns_labels_inner::<MAX_CONFIG_STR_LEN>(&suffix[1..], true)
}

/// Const-bounded DNS label validator (branchless single forward pass, static loop bound `MAX_LEN`).
#[inline(always)]
pub(crate) fn is_valid_dns_labels_max<const MAX_LEN: usize>(name: &[u8]) -> bool {
    is_valid_dns_labels_inner::<MAX_LEN>(name, false)
}

#[inline(always)]
fn is_valid_dns_labels_inner<const MAX_LEN: usize>(name: &[u8], require_alpha_tld: bool) -> bool {
    if name.is_empty() || name.len() > MAX_LEN {
        return false;
    }
    let mut ok = true;
    let mut label_len: u8 = 0;
    let mut prev_dash = false;
    let mut dash_at_2 = false;
    let mut cur_label_alpha = false;
    let mut i = 0usize;
    while i < MAX_LEN && i < name.len() {
        let b = name[i];
        let is_dot = b == b'.';
        let is_dash = b == b'-';
        let is_alpha = b.is_ascii_lowercase();
        let is_alnum = is_alpha || b.is_ascii_digit();
        ok &= (is_dot && label_len > 0 && !prev_dash)
            || (is_alnum && label_len < 63)
            || (is_dash && label_len > 0 && label_len < 63 && !(label_len == 3 && dash_at_2));
        dash_at_2 = if is_dot {
            false
        } else if label_len == 2 && is_dash {
            true
        } else {
            dash_at_2
        };
        cur_label_alpha = if is_dot {
            false
        } else {
            cur_label_alpha || is_alpha
        };
        prev_dash = is_dash;
        label_len = if is_dot {
            0
        } else {
            label_len.saturating_add(1)
        };
        i += 1;
    }
    ok && label_len > 0 && !prev_dash && (!require_alpha_tld || cur_label_alpha)
}

/// Validate one or more non-empty DNS labels separated by `.`:
/// lowercase `a-z`, `0-9`, `-`, no leading/trailing `-`, label len `1..=63`, total `<= 253`,
/// rejects R-LDH `--` at label indices `2..4` (blocks unvalidated Punycode/IDN homographs).
pub fn is_valid_dns_labels(name: &[u8]) -> bool {
    is_valid_dns_labels_max::<253>(name)
}

/// Non-bypassable single-DNS TLS leaf certificate policy guard.
pub fn check_tls_leaf_policy(
    is_ca: bool,
    san: &[u8],
    tls_suffix: &[u8],
    not_before: u64,
    not_after: u64,
) -> Result<(), HwcaError> {
    if is_ca {
        return Err(HwcaError::TlsCaForbidden);
    }
    if !is_valid_tls_suffix(tls_suffix) {
        return Err(HwcaError::TlsInvalidDomain);
    }
    if san.len() <= tls_suffix.len() || san.len() > 253 {
        return Err(HwcaError::TlsInvalidDomain);
    }
    let prefix_len = san.len() - tls_suffix.len();
    if &san[prefix_len..] != tls_suffix {
        return Err(HwcaError::TlsInvalidDomain);
    }
    if !is_valid_dns_labels(&san[..prefix_len]) {
        return Err(HwcaError::TlsInvalidDomain);
    }
    if not_after <= not_before {
        return Err(HwcaError::InvalidValidityWindow);
    }
    if (not_after - not_before) > MAX_TLS_TTL_SECS {
        return Err(HwcaError::TlsTtlExceedsPolicy);
    }
    Ok(())
}

/// Non-bypassable multi-DNS (`1..=8`) + pinned-CIDR IP (`0..=4`) TLS leaf policy guard.
///
/// IP SANs are strictly fail-closed: an IPv4 SAN requires `pinned_ipv4_cidr.is_some()` and
/// membership; an IPv6 SAN requires `pinned_ipv6_cidr.is_some()` and membership.
#[allow(clippy::too_many_arguments)]
pub fn check_tls_leaf_sans_policy(
    is_ca: bool,
    dns_sans: &[&[u8]],
    ip_sans: &[IpSan],
    tls_suffix: &[u8],
    pinned_ipv4_cidr: Option<Ipv4Cidr>,
    pinned_ipv6_cidr: Option<Ipv6Cidr>,
    not_before: u64,
    not_after: u64,
) -> Result<(), HwcaError> {
    if is_ca {
        return Err(HwcaError::TlsCaForbidden);
    }
    if dns_sans.is_empty() || dns_sans.len() > MAX_TLS_DNS_SANS {
        return Err(HwcaError::TlsInvalidDomain);
    }
    let mut i = 0usize;
    while i < dns_sans.len() {
        check_tls_leaf_policy(false, dns_sans[i], tls_suffix, not_before, not_after)?;
        i += 1;
    }
    if ip_sans.len() > MAX_TLS_IP_SANS {
        return Err(HwcaError::TlsInvalidIpSan);
    }
    let mut j = 0usize;
    while j < ip_sans.len() {
        match ip_sans[j] {
            IpSan::V4(v4) => {
                let Some(cidr) = pinned_ipv4_cidr else {
                    return Err(HwcaError::TlsInvalidIpSan);
                };
                if !cidr.contains(v4) {
                    return Err(HwcaError::TlsInvalidIpSan);
                }
            }
            IpSan::V6(v6) => {
                let Some(cidr) = pinned_ipv6_cidr else {
                    return Err(HwcaError::TlsInvalidIpSan);
                };
                if !cidr.contains(v6) {
                    return Err(HwcaError::TlsInvalidIpSan);
                }
            }
        }
        j += 1;
    }
    Ok(())
}

/// Public snapshot of `HwcaCore` status (strictly secret-free; uses cached CA pubkeys!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub initialized: bool,
    pub sealed: bool,
    pub cold_bank: Option<SlotBank>,
    pub cold_generation: u64,
    pub hot_generation: u64,
    pub boot_epoch: u32,
    pub ssh_cert_serial: u64,
    pub tls_session_serial: u32,
    pub pinned_key_count: usize,
    pub ssh_ca_pub: Option<[u8; P384_PUBKEY_LEN]>,
    pub tls_ca_pub: Option<[u8; P384_PUBKEY_LEN]>,
}

/// Active initialized state held in memory (immutable `CaSecrets` separated from mutable metadata!).
struct ActiveState {
    cold_bank: SlotBank,
    secrets: CaSecrets,
    cold_cfg: ColdConfig,
    cached_ssh_pub: [u8; P384_PUBKEY_LEN],
    cached_tls_pub: [u8; P384_PUBKEY_LEN],
    rp_id_hash: [u8; 32],
    hot_idx: Option<usize>,
    hot: HotCounters,
    tls_session_seq: u32,
    last_tls_uptime: Option<u64>,
    dev_ssh_session_seq: u32,
    last_dev_ssh_uptime: Option<u64>,
}

/// Core hardware Certificate Authority state machine with split Cold A/B + Hot Ring persistence.
pub struct HwcaCore<C: CryptoBackend, S: StorageBackend> {
    crypto: C,
    storage: S,
    active: Option<ActiveState>,
    pending: [PendingNonce; MAX_PENDING_NONCES],
    next_nonce_id: u32,
    next_nonce_slot: usize,
}

impl<C: CryptoBackend, S: StorageBackend> Drop for HwcaCore<C, S> {
    fn drop(&mut self) {
        self.clear_all_pending();
    }
}

impl<C: CryptoBackend, S: StorageBackend> HwcaCore<C, S> {
    /// Boot `HwcaCore` from Cold A/B + Hot Circular Ring storage.
    pub fn load(crypto: C, mut storage: S) -> Result<Self, HwcaError> {
        let cold = load_cold_ab(&crypto, &storage)?;
        let active = match cold {
            Some((cold_bank, secrets, cold_cfg)) => {
                let cached_ssh_pub = crypto.p384_ca_pubkey(&secrets.ssh_ca_secret)?;
                let cached_tls_pub = crypto.p384_ca_pubkey(&secrets.tls_ca_secret)?;
                let rp_id_hash = crypto.sha256(&[cold_cfg.rp_id_bytes()]);

                let (mut hot_idx, mut hot) = match load_hot_ring(&crypto, &storage)? {
                    Some((idx, rec)) => (Some(idx), rec),
                    None => {
                        let mut initial = HotCounters::initial();
                        let mut i = 0usize;
                        while i < MAX_PINNED_KEYS {
                            initial.sign_counts[i] = cold_cfg.pinned_keys[i].initial_sign_count;
                            i += 1;
                        }
                        (None, initial)
                    }
                };
                hot.boot_epoch = hot
                    .boot_epoch
                    .checked_add(1)
                    .ok_or(HwcaError::SerialOverflow)?;
                hot.generation = hot
                    .generation
                    .checked_add(1)
                    .ok_or(HwcaError::SerialOverflow)?;
                hot_idx = Some(commit_hot_ring(&crypto, &mut storage, hot_idx, &hot)?);

                Some(ActiveState {
                    cold_bank,
                    secrets,
                    cold_cfg,
                    cached_ssh_pub,
                    cached_tls_pub,
                    rp_id_hash,
                    hot_idx,
                    hot,
                    tls_session_seq: 0,
                    last_tls_uptime: None,
                    dev_ssh_session_seq: 0,
                    last_dev_ssh_uptime: None,
                })
            }
            None => None,
        };

        Ok(Self {
            crypto,
            storage,
            active,
            pending: [PendingNonce::empty(); MAX_PENDING_NONCES],
            next_nonce_id: 1,
            next_nonce_slot: 0,
        })
    }

    #[cfg(kani)]
    pub(crate) fn from_state_for_kani(
        crypto: C,
        storage: S,
        secrets: CaSecrets,
        cold_cfg: ColdConfig,
        hot: HotCounters,
    ) -> Self {
        let cached_ssh_pub = crypto.p384_ca_pubkey(&secrets.ssh_ca_secret).unwrap();
        let cached_tls_pub = crypto.p384_ca_pubkey(&secrets.tls_ca_secret).unwrap();
        let rp_id_hash = crypto.sha256(&[cold_cfg.rp_id_bytes()]);
        Self {
            crypto,
            storage,
            active: Some(ActiveState {
                cold_bank: SlotBank::A,
                secrets,
                cold_cfg,
                cached_ssh_pub,
                cached_tls_pub,
                rp_id_hash,
                hot_idx: Some(0),
                hot,
                tls_session_seq: 0,
                last_tls_uptime: None,
                dev_ssh_session_seq: 0,
                last_dev_ssh_uptime: None,
            }),
            pending: [PendingNonce::empty(); MAX_PENDING_NONCES],
            next_nonce_id: 1,
            next_nonce_slot: 0,
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.active.is_some()
    }

    pub fn is_sealed(&self) -> bool {
        self.active
            .as_ref()
            .map(|a| a.cold_cfg.sealed)
            .unwrap_or(false)
    }

    pub fn rp_id(&self) -> Result<&[u8], HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .rp_id_bytes())
    }

    pub fn rp_id_hash(&self) -> Result<[u8; 32], HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .rp_id_hash)
    }

    pub fn tls_suffix(&self) -> Result<&[u8], HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .tls_suffix_bytes())
    }

    pub fn tls_issuer_cn(&self) -> Result<&[u8], HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .tls_issuer_cn_bytes())
    }

    pub fn pinned_ipv4_cidr(&self) -> Result<Option<Ipv4Cidr>, HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .pinned_ipv4_cidr)
    }

    pub fn pinned_ipv6_cidr(&self) -> Result<Option<Ipv6Cidr>, HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .pinned_ipv6_cidr)
    }

    pub fn agent_source_cidr(&self) -> Result<Option<&[u8]>, HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .agent_source_cidr_bytes())
    }

    pub fn webauthn_origin(&self) -> Result<Option<&[u8]>, HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .webauthn_origin_bytes())
    }

    pub fn ssh_ca_pubkey(&self) -> Result<[u8; P384_PUBKEY_LEN], HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cached_ssh_pub)
    }

    pub fn tls_ca_pubkey(&self) -> Result<[u8; P384_PUBKEY_LEN], HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cached_tls_pub)
    }

    pub fn pinned_keys(&self) -> Result<&[PinnedKeySlot; MAX_PINNED_KEYS], HwcaError> {
        Ok(&self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .cold_cfg
            .pinned_keys)
    }

    pub fn sign_counts(&self) -> Result<[u32; MAX_PINNED_KEYS], HwcaError> {
        Ok(self
            .active
            .as_ref()
            .ok_or(HwcaError::NotInitialized)?
            .hot
            .sign_counts)
    }

    pub fn status(&self) -> StatusSnapshot {
        match &self.active {
            Some(a) => {
                let mut count = 0usize;
                let mut i = 0usize;
                while i < MAX_PINNED_KEYS {
                    if a.cold_cfg.pinned_keys[i].active {
                        count += 1;
                    }
                    i += 1;
                }
                StatusSnapshot {
                    initialized: true,
                    sealed: a.cold_cfg.sealed,
                    cold_bank: Some(a.cold_bank),
                    cold_generation: a.cold_cfg.generation,
                    hot_generation: a.hot.generation,
                    boot_epoch: a.hot.boot_epoch,
                    ssh_cert_serial: a.hot.ssh_cert_serial,
                    tls_session_serial: a.tls_session_seq,
                    pinned_key_count: count,
                    ssh_ca_pub: Some(a.cached_ssh_pub),
                    tls_ca_pub: Some(a.cached_tls_pub),
                }
            }
            None => StatusSnapshot {
                initialized: false,
                sealed: false,
                cold_bank: None,
                cold_generation: 0,
                hot_generation: 0,
                boot_epoch: 0,
                ssh_cert_serial: 0,
                tls_session_serial: 0,
                pinned_key_count: 0,
                ssh_ca_pub: None,
                tls_ca_pub: None,
            },
        }
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    fn copy_cfg_str(src: &[u8]) -> Result<([u8; MAX_CONFIG_STR_LEN], u8), HwcaError> {
        if !is_valid_config_ascii(src) {
            return Err(HwcaError::InvalidConfig);
        }
        let mut buf = [0u8; MAX_CONFIG_STR_LEN];
        buf[..src.len()].copy_from_slice(src);
        Ok((buf, src.len() as u8))
    }

    fn clear_all_pending(&mut self) {
        let mut i = 0usize;
        while i < MAX_PENDING_NONCES {
            self.pending[i].clear_in_place();
            i += 1;
        }
    }

    /// One-time initialization of fresh distinct P-384 SSH CA + TLS Intermediate CA keys.
    pub fn init_provision(
        &mut self,
        lock: ProdLock,
        ssh_ca_secret: &mut [u8; P384_SECRET_LEN],
        tls_ca_secret: &mut [u8; P384_SECRET_LEN],
        rp_id: &[u8],
        tls_suffix: &[u8],
        tls_issuer_cn: &[u8],
    ) -> Result<(), HwcaError> {
        self.init_provision_with_serial(
            lock,
            ssh_ca_secret,
            tls_ca_secret,
            0,
            rp_id,
            tls_suffix,
            tls_issuer_cn,
        )
    }

    /// One-time initialization with an explicit starting `initial_ssh_serial` (used when
    /// deterministically restoring an offline-derived SSH User CA key onto a blank spare board
    /// while keeping a fresh TRNG TLS Intermediate CA key on-chip; rejected once initialized!).
    #[allow(clippy::too_many_arguments)]
    pub fn init_provision_with_serial(
        &mut self,
        lock: ProdLock,
        ssh_ca_secret: &mut [u8; P384_SECRET_LEN],
        tls_ca_secret: &mut [u8; P384_SECRET_LEN],
        initial_ssh_serial: u64,
        rp_id: &[u8],
        tls_suffix: &[u8],
        tls_issuer_cn: &[u8],
    ) -> Result<(), HwcaError> {
        let res = self.init_provision_inner(
            lock,
            ssh_ca_secret,
            tls_ca_secret,
            initial_ssh_serial,
            rp_id,
            tls_suffix,
            tls_issuer_cn,
        );
        zeroize_bytes(ssh_ca_secret);
        zeroize_bytes(tls_ca_secret);
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn init_provision_inner(
        &mut self,
        lock: ProdLock,
        ssh_ca_secret: &[u8; P384_SECRET_LEN],
        tls_ca_secret: &[u8; P384_SECRET_LEN],
        initial_ssh_serial: u64,
        rp_id: &[u8],
        tls_suffix: &[u8],
        tls_issuer_cn: &[u8],
    ) -> Result<(), HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        if self.active.is_some() {
            return Err(HwcaError::AlreadyInitialized);
        }
        if initial_ssh_serial == u64::MAX {
            return Err(HwcaError::InvalidConfig);
        }
        if rp_id.len() > MAX_CONFIG_STR_LEN || !is_valid_dns_labels_max::<MAX_CONFIG_STR_LEN>(rp_id)
        {
            return Err(HwcaError::InvalidConfig);
        }
        if !is_valid_tls_suffix(tls_suffix) {
            return Err(HwcaError::InvalidConfig);
        }
        if ct_eq_bytes(ssh_ca_secret, tls_ca_secret) {
            return Err(HwcaError::InvalidConfig);
        }

        let cached_ssh_pub = self.crypto.p384_ca_pubkey(ssh_ca_secret)?;
        let cached_tls_pub = self.crypto.p384_ca_pubkey(tls_ca_secret)?;
        let (rp_buf, rp_len) = Self::copy_cfg_str(rp_id)?;
        let (suf_buf, suf_len) = Self::copy_cfg_str(tls_suffix)?;
        let (cn_buf, cn_len) = Self::copy_cfg_str(tls_issuer_cn)?;

        let secrets = CaSecrets::new(*ssh_ca_secret, *tls_ca_secret);
        let cold_cfg = ColdConfig {
            generation: 1,
            rp_id: rp_buf,
            rp_id_len: rp_len,
            tls_suffix: suf_buf,
            tls_suffix_len: suf_len,
            tls_issuer_cn: cn_buf,
            tls_issuer_cn_len: cn_len,
            tls_ca_ski: None,
            pinned_ipv4_cidr: None,
            pinned_ipv6_cidr: None,
            agent_source_cidr: [0u8; MAX_CONFIG_STR_LEN],
            agent_source_cidr_len: 0,
            webauthn_origin: [0u8; MAX_CONFIG_STR_LEN],
            webauthn_origin_len: 0,
            pinned_keys: [PinnedKeySlot::empty(); MAX_PINNED_KEYS],
            sealed: false,
        };
        let hot = HotCounters::initial_with_serial(initial_ssh_serial);

        let cold_bank = commit_cold_ab(&self.crypto, &mut self.storage, None, &secrets, &cold_cfg)?;
        let hot_idx = commit_hot_ring(&self.crypto, &mut self.storage, None, &hot)?;
        let rp_id_hash = self.crypto.sha256(&[cold_cfg.rp_id_bytes()]);

        self.active = Some(ActiveState {
            cold_bank,
            secrets,
            cold_cfg,
            cached_ssh_pub,
            cached_tls_pub,
            rp_id_hash,
            hot_idx: Some(hot_idx),
            hot,
            tls_session_seq: 0,
            last_tls_uptime: None,
            dev_ssh_session_seq: 0,
            last_dev_ssh_uptime: None,
        });
        self.clear_all_pending();
        Ok(())
    }

    /// Update RP ID, TLS domain suffix, and TLS Issuer CN (strictly gated by `ProdLock::Arm`).
    pub fn update_policy_config(
        &mut self,
        lock: ProdLock,
        rp_id: &[u8],
        tls_suffix: &[u8],
        tls_issuer_cn: &[u8],
    ) -> Result<(), HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        if rp_id.len() > MAX_CONFIG_STR_LEN || !is_valid_dns_labels_max::<MAX_CONFIG_STR_LEN>(rp_id)
        {
            return Err(HwcaError::InvalidConfig);
        }
        if !is_valid_tls_suffix(tls_suffix) {
            return Err(HwcaError::InvalidConfig);
        }
        let (rp_buf, rp_len) = Self::copy_cfg_str(rp_id)?;
        let (suf_buf, suf_len) = Self::copy_cfg_str(tls_suffix)?;
        let (cn_buf, cn_len) = Self::copy_cfg_str(tls_issuer_cn)?;

        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        let mut next_cfg = a.cold_cfg.clone();
        next_cfg.generation = next_cfg
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_cfg.rp_id = rp_buf;
        next_cfg.rp_id_len = rp_len;
        next_cfg.tls_suffix = suf_buf;
        next_cfg.tls_suffix_len = suf_len;
        next_cfg.tls_issuer_cn = cn_buf;
        next_cfg.tls_issuer_cn_len = cn_len;

        let new_bank = commit_cold_ab(
            &self.crypto,
            &mut self.storage,
            Some(a.cold_bank),
            &a.secrets,
            &next_cfg,
        )?;
        a.rp_id_hash = self.crypto.sha256(&[next_cfg.rp_id_bytes()]);
        a.cold_bank = new_bank;
        a.cold_cfg = next_cfg;
        self.clear_all_pending();
        Ok(())
    }

    /// Configure pinned TLS IPv4/IPv6 SAN CIDRs, pinned agent `source-address` CIDR, and pinned
    /// WebAuthn origin (`https://<host>`). Strictly gated by `ProdLock::Arm`.
    pub fn set_extended_policy(
        &mut self,
        lock: ProdLock,
        pinned_ipv4_cidr: Option<Ipv4Cidr>,
        pinned_ipv6_cidr: Option<Ipv6Cidr>,
        agent_source_cidr: Option<&[u8]>,
        webauthn_origin: Option<&[u8]>,
    ) -> Result<(), HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        if let Some(v4) = pinned_ipv4_cidr {
            if !v4.is_valid() {
                return Err(HwcaError::InvalidConfig);
            }
        }
        if let Some(v6) = pinned_ipv6_cidr {
            if !v6.is_valid() {
                return Err(HwcaError::InvalidConfig);
            }
        }
        let (src_buf, src_len) = match agent_source_cidr {
            Some(s) => {
                if !is_valid_agent_source_cidr(s) {
                    return Err(HwcaError::InvalidConfig);
                }
                Self::copy_cfg_str(s)?
            }
            None => ([0u8; MAX_CONFIG_STR_LEN], 0),
        };
        let (orig_buf, orig_len) = match webauthn_origin {
            Some(o) => {
                if is_valid_webauthn_origin(o).is_none() {
                    return Err(HwcaError::InvalidConfig);
                }
                Self::copy_cfg_str(o)?
            }
            None => ([0u8; MAX_CONFIG_STR_LEN], 0),
        };

        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        let mut next_cfg = a.cold_cfg.clone();
        next_cfg.generation = next_cfg
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_cfg.pinned_ipv4_cidr = pinned_ipv4_cidr;
        next_cfg.pinned_ipv6_cidr = pinned_ipv6_cidr;
        next_cfg.agent_source_cidr = src_buf;
        next_cfg.agent_source_cidr_len = src_len;
        next_cfg.webauthn_origin = orig_buf;
        next_cfg.webauthn_origin_len = orig_len;

        let new_bank = commit_cold_ab(
            &self.crypto,
            &mut self.storage,
            Some(a.cold_bank),
            &a.secrets,
            &next_cfg,
        )?;
        a.cold_bank = new_bank;
        a.cold_cfg = next_cfg;
        self.clear_all_pending();
        Ok(())
    }

    /// Pin the 20-byte SubjectKeyIdentifier from the offline-signed TLS Intermediate CA cert.
    /// Strictly gated by `ProdLock::Arm`.
    pub fn set_tls_ca_ski(
        &mut self,
        lock: ProdLock,
        ski: Option<[u8; 20]>,
    ) -> Result<(), HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        let mut next_cfg = a.cold_cfg.clone();
        next_cfg.generation = next_cfg
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_cfg.tls_ca_ski = ski;
        let new_bank = commit_cold_ab(
            &self.crypto,
            &mut self.storage,
            Some(a.cold_bank),
            &a.secrets,
            &next_cfg,
        )?;
        a.cold_bank = new_bank;
        a.cold_cfg = next_cfg;
        Ok(())
    }

    /// Enroll or update a pinned direct-CTAP2 P-384 YubiKey slot (strictly gated by `ProdLock::Arm`).
    pub fn enroll_yubikey(
        &mut self,
        lock: ProdLock,
        slot: usize,
        pubkey_sec1: [u8; P384_PUBKEY_LEN],
        initial_sign_count: u32,
        allow_zero_sign_count: bool,
    ) -> Result<(), HwcaError> {
        self.enroll_yubikey_scoped(
            lock,
            slot,
            pubkey_sec1,
            initial_sign_count,
            allow_zero_sign_count,
            KeyScope::DirectCtap2,
        )
    }

    /// Enroll or update a pinned P-384 YubiKey slot with explicit `KeyScope`
    /// (`DirectCtap2` for `ca.home.arpa` workstation auth, or `WebAuthnAgent` for `jump.home.arpa`).
    pub fn enroll_yubikey_scoped(
        &mut self,
        lock: ProdLock,
        slot: usize,
        pubkey_sec1: [u8; P384_PUBKEY_LEN],
        initial_sign_count: u32,
        allow_zero_sign_count: bool,
        scope: KeyScope,
    ) -> Result<(), HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        if slot >= MAX_PINNED_KEYS {
            return Err(HwcaError::InvalidSlot);
        }
        if pubkey_sec1[0] != 0x04 || !self.crypto.validate_p384_pubkey(&pubkey_sec1) {
            return Err(HwcaError::InvalidPublicKey);
        }
        if initial_sign_count == u32::MAX {
            return Err(HwcaError::InvalidConfig);
        }

        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        if a.cold_cfg.sealed && scope != KeyScope::DirectCtap2 {
            // Never allow overwriting the last remaining DirectCtap2 admin key while sealed!
            let mut other_ctap2 = 0usize;
            let mut i = 0usize;
            while i < MAX_PINNED_KEYS {
                if i != slot
                    && a.cold_cfg.pinned_keys[i].active
                    && a.cold_cfg.pinned_keys[i].scope == KeyScope::DirectCtap2
                {
                    other_ctap2 += 1;
                }
                i += 1;
            }
            if other_ctap2 == 0 {
                return Err(HwcaError::InvalidConfig);
            }
        }
        let mut next_cfg = a.cold_cfg.clone();
        next_cfg.generation = next_cfg
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_cfg.pinned_keys[slot] = PinnedKeySlot {
            active: true,
            allow_zero_sign_count,
            scope,
            pubkey_sec1,
            initial_sign_count,
        };

        let mut next_hot = a.hot;
        next_hot.generation = next_hot
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_hot.sign_counts[slot] = initial_sign_count;

        let new_bank = commit_cold_ab(
            &self.crypto,
            &mut self.storage,
            Some(a.cold_bank),
            &a.secrets,
            &next_cfg,
        )?;
        let new_hot_idx = commit_hot_ring(&self.crypto, &mut self.storage, a.hot_idx, &next_hot)?;
        a.cold_bank = new_bank;
        a.cold_cfg = next_cfg;
        a.hot_idx = Some(new_hot_idx);
        a.hot = next_hot;
        Ok(())
    }

    /// Revoke a pinned YubiKey slot (strictly gated by `ProdLock::Arm`).
    pub fn revoke_yubikey(&mut self, lock: ProdLock, slot: usize) -> Result<(), HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        if slot >= MAX_PINNED_KEYS {
            return Err(HwcaError::InvalidSlot);
        }
        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        if a.cold_cfg.sealed {
            // Prevent self-lockout: never revoke the last remaining DirectCtap2 admin key while sealed!
            let mut remaining_ctap2 = 0usize;
            let mut i = 0usize;
            while i < MAX_PINNED_KEYS {
                if i != slot
                    && a.cold_cfg.pinned_keys[i].active
                    && a.cold_cfg.pinned_keys[i].scope == KeyScope::DirectCtap2
                {
                    remaining_ctap2 += 1;
                }
                i += 1;
            }
            if remaining_ctap2 == 0 {
                return Err(HwcaError::InvalidConfig);
            }
        }
        let mut next_cfg = a.cold_cfg.clone();
        next_cfg.generation = next_cfg
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_cfg.pinned_keys[slot] = PinnedKeySlot::empty();

        let new_bank = commit_cold_ab(
            &self.crypto,
            &mut self.storage,
            Some(a.cold_bank),
            &a.secrets,
            &next_cfg,
        )?;
        a.cold_bank = new_bank;
        a.cold_cfg = next_cfg;
        Ok(())
    }

    /// Permanently seal admin mode to enrolled `DirectCtap2` YubiKeys (`hwca-admin` ES384
    /// assertions). Refuses to seal unless at least one `DirectCtap2` YubiKey is active.
    pub fn seal_admin(&mut self, lock: ProdLock) -> Result<usize, HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        let mut ctap2_count = 0usize;
        let mut i = 0usize;
        while i < MAX_PINNED_KEYS {
            if a.cold_cfg.pinned_keys[i].active
                && a.cold_cfg.pinned_keys[i].scope == KeyScope::DirectCtap2
            {
                ctap2_count += 1;
            }
            i += 1;
        }
        if ctap2_count == 0 {
            return Err(HwcaError::KeySlotEmpty);
        }
        if a.cold_cfg.sealed {
            return Ok(ctap2_count);
        }
        let mut next_cfg = a.cold_cfg.clone();
        next_cfg.generation = next_cfg
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_cfg.sealed = true;
        let new_bank = commit_cold_ab(
            &self.crypto,
            &mut self.storage,
            Some(a.cold_bank),
            &a.secrets,
            &next_cfg,
        )?;
        a.cold_bank = new_bank;
        a.cold_cfg = next_cfg;
        self.clear_all_pending();
        Ok(ctap2_count)
    }

    /// Verify a Protocol v2 YubiKey `DirectCtap2` `ES384` assertion over a specific admin action
    /// string, consume the single-use TRNG nonce, and commit the bumped `sign_count` to the Hot
    /// Ring BEFORE returning `Ok(ProdLock::Arm)`.
    pub fn verify_admin_assertion(
        &mut self,
        nonce_id: u32,
        slot_idx: usize,
        auth_data: &[u8],
        sig_rs: &[u8; P384_SIG_LEN],
        action: &[u8],
        uptime_secs: u64,
    ) -> Result<ProdLock, HwcaError> {
        let mut found: Option<([u8; 32], u64)> = None;
        let mut idx = 0usize;
        while idx < MAX_PENDING_NONCES {
            if self.pending[idx].active && self.pending[idx].id == nonce_id {
                let n = self.pending[idx].nonce;
                let t = self.pending[idx].issued_uptime;
                self.pending[idx].clear_in_place();
                found = Some((n, t));
                break;
            }
            idx += 1;
        }
        let Some((mut nonce, issued_uptime)) = found else {
            return Err(HwcaError::NoPendingChallenge);
        };

        let res = self.verify_admin_assertion_with_nonce(
            &nonce,
            issued_uptime,
            slot_idx,
            auth_data,
            sig_rs,
            action,
            uptime_secs,
        );
        zeroize_bytes(&mut nonce);
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_admin_assertion_with_nonce(
        &mut self,
        nonce: &[u8; 32],
        issued_uptime: u64,
        slot_idx: usize,
        auth_data: &[u8],
        sig_rs: &[u8; P384_SIG_LEN],
        action: &[u8],
        uptime_secs: u64,
    ) -> Result<ProdLock, HwcaError> {
        if action.is_empty() || action.len() > MAX_ADMIN_ACTION_LEN {
            return Err(HwcaError::BadWireCommand);
        }
        if uptime_secs < issued_uptime || (uptime_secs - issued_uptime) > NONCE_TTL_SECS {
            return Err(HwcaError::ChallengeExpired);
        }
        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        if slot_idx >= MAX_PINNED_KEYS {
            return Err(HwcaError::InvalidSlot);
        }
        let slot = a.cold_cfg.pinned_keys[slot_idx];
        if !slot.active {
            return Err(HwcaError::KeySlotEmpty);
        }
        if slot.scope != KeyScope::DirectCtap2 {
            return Err(HwcaError::KeyScopeMismatch);
        }

        if auth_data.len() != 37 {
            return Err(HwcaError::AuthDataInvalid);
        }
        if !ct_eq_bytes(&auth_data[..32], &a.rp_id_hash) {
            return Err(HwcaError::RpIdMismatch);
        }
        let flags = auth_data[32];
        if (flags & (0x40 | 0x80 | 0x10 | 0x22)) != 0 {
            return Err(HwcaError::AuthDataInvalid);
        }
        if (flags & 0x01) == 0 {
            return Err(HwcaError::UserPresenceMissing);
        }
        if (flags & 0x04) == 0 {
            return Err(HwcaError::UserVerificationMissing);
        }

        let sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        let last_sc = a.hot.sign_counts[slot_idx];
        if sign_count == 0 {
            if !(slot.allow_zero_sign_count && last_sc == 0) {
                return Err(HwcaError::SignCountRollback);
            }
        } else if sign_count <= last_sc {
            return Err(HwcaError::SignCountRollback);
        }

        let ch_hash = compute_admin_challenge_hash(&self.crypto, &a.rp_id_hash, nonce, action);
        if !self
            .crypto
            .verify_p384_es384(&slot.pubkey_sec1, &[auth_data, &ch_hash], sig_rs)
        {
            return Err(HwcaError::InvalidFido2Signature);
        }

        let mut next_hot = a.hot;
        next_hot.sign_counts[slot_idx] = sign_count;
        next_hot.generation = next_hot
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        let new_hot_idx = commit_hot_ring(&self.crypto, &mut self.storage, a.hot_idx, &next_hot)?;
        a.hot_idx = Some(new_hot_idx);
        a.hot = next_hot;
        Ok(ProdLock::Arm)
    }

    /// Factory wipe of ALL cold banks, hot ring slots, pending nonces, and RAM state.
    /// Strictly gated by `ProdLock::Arm`.
    pub fn factory_wipe(&mut self, lock: ProdLock) -> Result<(), HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        let res = wipe_all(&mut self.storage);
        self.clear_all_pending();
        self.active = None;
        res
    }

    /// Protocol v2 Step 1: mint a fresh single-use 256-bit TRNG nonce in the 4-slot nonce ring.
    pub fn issue_ssh_nonce(
        &mut self,
        trng_nonce: [u8; 32],
        uptime_secs: u64,
    ) -> Result<(u32, [u8; 32]), HwcaError> {
        if self.active.is_none() {
            return Err(HwcaError::NotInitialized);
        }
        let id = self.next_nonce_id;
        self.next_nonce_id = self.next_nonce_id.wrapping_add(1);
        if self.next_nonce_id == 0 {
            self.next_nonce_id = 1;
        }
        let slot = self.next_nonce_slot % MAX_PENDING_NONCES;
        self.next_nonce_slot = (slot + 1) % MAX_PENDING_NONCES;
        self.pending[slot].clear_in_place();
        self.pending[slot] = PendingNonce {
            active: true,
            id,
            nonce: trng_nonce,
            issued_uptime: uptime_secs,
        };
        Ok((id, trng_nonce))
    }

    /// Protocol v2 Step 2 (Direct CTAP2 convenience wrapper).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_sign_ssh(
        &mut self,
        nonce_id: u32,
        req: SshCertRequest,
        slot_idx: usize,
        auth_data: &[u8],
        sig_rs: &[u8; P384_SIG_LEN],
        cert_nonce: [u8; 32],
        hedg_ad: &[u8; 48],
        uptime_secs: u64,
        rtc_now: Option<u64>,
        cert_out: &mut [u8],
    ) -> Result<(usize, u64), HwcaError> {
        self.verify_and_sign_ssh_ex(
            nonce_id,
            req,
            slot_idx,
            ChallengeMode::DirectCtap2,
            auth_data,
            sig_rs,
            cert_nonce,
            hedg_ad,
            uptime_secs,
            rtc_now,
            cert_out,
        )
    }

    /// Protocol v2 Step 2 (supports both Direct CTAP2 and WebAuthn `clientDataJSON` `ES384`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_sign_ssh_ex(
        &mut self,
        nonce_id: u32,
        req: SshCertRequest,
        slot_idx: usize,
        mode: ChallengeMode<'_>,
        auth_data: &[u8],
        sig_rs: &[u8; P384_SIG_LEN],
        cert_nonce: [u8; 32],
        hedg_ad: &[u8; 48],
        uptime_secs: u64,
        rtc_now: Option<u64>,
        cert_out: &mut [u8],
    ) -> Result<(usize, u64), HwcaError> {
        let mut found: Option<([u8; 32], u64)> = None;
        let mut idx = 0usize;
        while idx < MAX_PENDING_NONCES {
            if self.pending[idx].active && self.pending[idx].id == nonce_id {
                let n = self.pending[idx].nonce;
                let t = self.pending[idx].issued_uptime;
                self.pending[idx].clear_in_place();
                found = Some((n, t));
                break;
            }
            idx += 1;
        }
        let Some((mut nonce, issued_uptime)) = found else {
            return Err(HwcaError::NoPendingChallenge);
        };

        let res = self.verify_and_sign_ssh_with_nonce(
            &nonce,
            issued_uptime,
            req,
            slot_idx,
            mode,
            auth_data,
            sig_rs,
            cert_nonce,
            hedg_ad,
            uptime_secs,
            rtc_now,
            cert_out,
        );
        zeroize_bytes(&mut nonce);
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_and_sign_ssh_with_nonce(
        &mut self,
        nonce: &[u8; 32],
        issued_uptime: u64,
        req: SshCertRequest,
        slot_idx: usize,
        mode: ChallengeMode<'_>,
        auth_data: &[u8],
        sig_rs: &[u8; P384_SIG_LEN],
        cert_nonce: [u8; 32],
        hedg_ad: &[u8; 48],
        uptime_secs: u64,
        rtc_now: Option<u64>,
        cert_out: &mut [u8],
    ) -> Result<(usize, u64), HwcaError> {
        if uptime_secs < issued_uptime || (uptime_secs - issued_uptime) > NONCE_TTL_SECS {
            return Err(HwcaError::ChallengeExpired);
        }

        if !self.crypto.validate_ed25519_pubkey(&req.user_ed25519_pub) {
            return Err(HwcaError::InvalidPublicKey);
        }
        if req.valid_after == 0
            || req.valid_before == u64::MAX
            || req.valid_before <= req.valid_after
        {
            return Err(HwcaError::InvalidValidityWindow);
        }
        if (req.valid_before - req.valid_after) > req.principal.max_ttl_secs() {
            return Err(HwcaError::TtlExceedsPolicy);
        }
        if let Some(now) = rtc_now {
            if req.valid_after.abs_diff(now) > MAX_CLOCK_SKEW_SECS {
                return Err(HwcaError::ClockSkewExceeded);
            }
        }

        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        if slot_idx >= MAX_PINNED_KEYS {
            return Err(HwcaError::InvalidSlot);
        }
        let slot = a.cold_cfg.pinned_keys[slot_idx];
        if !slot.active {
            return Err(HwcaError::KeySlotEmpty);
        }

        // Enforce strict key-scope & principal isolation between DirectCtap2 and WebAuthnAgent!
        let (expected_scope, effective_rp_id_hash, webauthn_origin_opt) = match mode {
            ChallengeMode::DirectCtap2 => (KeyScope::DirectCtap2, a.rp_id_hash, None),
            ChallengeMode::WebAuthn { .. } => {
                if !matches!(
                    req.principal,
                    SshPrincipal::AgentHome | SshPrincipal::AgentProd
                ) {
                    return Err(HwcaError::KeyScopeMismatch);
                }
                let Some(origin) = a.cold_cfg.webauthn_origin_bytes() else {
                    return Err(HwcaError::InvalidConfig);
                };
                let Some(host) = is_valid_webauthn_origin(origin) else {
                    return Err(HwcaError::InvalidConfig);
                };
                let rp_hash = self.crypto.sha256(&[host]);
                (KeyScope::WebAuthnAgent, rp_hash, Some(origin))
            }
        };
        if slot.scope != expected_scope {
            return Err(HwcaError::KeyScopeMismatch);
        }

        // Strict CTAP2/WebAuthn authenticatorData validation (37 B, UP=1, UV=1, AT=0, BS=0, ED=0).
        if auth_data.len() != 37 {
            return Err(HwcaError::AuthDataInvalid);
        }
        if !ct_eq_bytes(&auth_data[..32], &effective_rp_id_hash) {
            return Err(HwcaError::RpIdMismatch);
        }
        let flags = auth_data[32];
        if (flags & (0x40 | 0x80 | 0x10 | 0x22)) != 0 {
            return Err(HwcaError::AuthDataInvalid);
        }
        if (flags & 0x01) == 0 {
            return Err(HwcaError::UserPresenceMissing);
        }
        if (flags & 0x04) == 0 {
            return Err(HwcaError::UserVerificationMissing);
        }

        let sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        let last_sc = a.hot.sign_counts[slot_idx];
        if sign_count == 0 {
            if !(slot.allow_zero_sign_count && last_sc == 0) {
                return Err(HwcaError::SignCountRollback);
            }
        } else if sign_count <= last_sc {
            return Err(HwcaError::SignCountRollback);
        }

        // Recompute Protocol v2 hash and derive clientDataHash (direct or SHA256(clientDataJSON)).
        let v2_hash = compute_ssh_challenge_hash(&self.crypto, &effective_rp_id_hash, nonce, &req);
        let client_data_hash = match mode {
            ChallengeMode::DirectCtap2 => v2_hash,
            ChallengeMode::WebAuthn { client_data_json } => {
                let expected_b64 = wire::encode_base64url_nopad_32(&v2_hash);
                let Some(origin) = webauthn_origin_opt else {
                    return Err(HwcaError::InvalidConfig);
                };
                if !validate_webauthn_client_data(client_data_json, &expected_b64, origin) {
                    return Err(HwcaError::WebAuthnClientDataInvalid);
                }
                self.crypto.sha256(&[client_data_json])
            }
        };

        if !self.crypto.verify_p384_es384(
            &slot.pubkey_sec1,
            &[auth_data, &client_data_hash],
            sig_rs,
        ) {
            return Err(HwcaError::InvalidFido2Signature);
        }

        let mut next_hot = a.hot;
        let next_serial = next_hot
            .ssh_cert_serial
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        next_hot.ssh_cert_serial = next_serial;
        next_hot.sign_counts[slot_idx] = sign_count;
        next_hot.generation = next_hot
            .generation
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;

        let tbs_len = ssh_cert::encode_ssh_cert_tbs(
            &cert_nonce,
            &req.user_ed25519_pub,
            next_serial,
            req.principal,
            req.valid_after,
            req.valid_before,
            &a.cached_ssh_pub,
            a.cold_cfg.agent_source_cidr_bytes(),
            cert_out,
        )?;
        if tbs_len.saturating_add(MAX_SSH_P384_SIG_OVERHEAD) > cert_out.len() {
            zeroize_bytes(&mut cert_out[..tbs_len]);
            return Err(HwcaError::EncodeBufferTooSmall);
        }

        // Persist updated signCount & serial to the hot circular ring BEFORE calling CA sign!
        let new_hot_idx = commit_hot_ring(&self.crypto, &mut self.storage, a.hot_idx, &next_hot)?;
        a.hot_idx = Some(new_hot_idx);
        a.hot = next_hot;

        let ca_sig = match self.crypto.sign_p384_ca(
            &a.secrets.ssh_ca_secret,
            &a.cached_ssh_pub,
            &cert_out[..tbs_len],
            hedg_ad,
        ) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut cert_out[..tbs_len]);
                return Err(e);
            }
        };
        let total_len = match ssh_cert::append_ssh_p384_signature(cert_out, tbs_len, &ca_sig) {
            Ok(n) => n,
            Err(e) => {
                zeroize_bytes(cert_out);
                return Err(e);
            }
        };
        Ok((total_len, next_serial))
    }

    /// Mint an OpenSSH user certificate **structurally hard-coded to `SshPrincipal::SshDev` only**
    /// (isolated `vlan7-lab` tier, e.g. OIDC-verified by `ca.home.arpa` against Pocket ID for Heeler).
    ///
    /// Security & wear invariants enforced on-chip:
    /// - Principal is hard-coded to `SshPrincipal::SshDev` (no principal parameter exists; can NEVER
    ///   mint `ssh-home`, `ssh-prod`, `ssh-backup`, `agent-home`, or `agent-prod`).
    /// - `TTL <= 7d` (`SshDev.max_ttl_secs()`), valid Ed25519 pubkey, `permit-port-forwarding` + `permit-pty`.
    /// - Monotonic hardware uptime rate limit (`>= MIN_DEV_SSH_ISSUE_INTERVAL_SECS`).
    /// - Zero per-cert RRAM wear: unique 64-bit serial with high bit set
    ///   `(1<<63) | ((boot_epoch & 0x7FFF_FFFF) << 32) | dev_ssh_session_seq`, disjoint from
    ///   Hot Ring sequential SSH serials (`1..2^63-1`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_dev_ssh(
        &mut self,
        user_ed25519_pub: [u8; 32],
        valid_after: u64,
        valid_before: u64,
        cert_nonce: [u8; 32],
        hedg_ad: &[u8; 48],
        uptime_secs: u64,
        rtc_now: Option<u64>,
        cert_out: &mut [u8],
    ) -> Result<(usize, u64), HwcaError> {
        if !self.crypto.validate_ed25519_pubkey(&user_ed25519_pub) {
            return Err(HwcaError::InvalidPublicKey);
        }
        if valid_after == 0 || valid_before == u64::MAX || valid_before <= valid_after {
            return Err(HwcaError::InvalidValidityWindow);
        }
        if (valid_before - valid_after) > SshPrincipal::SshDev.max_ttl_secs() {
            return Err(HwcaError::TtlExceedsPolicy);
        }
        if let Some(now) = rtc_now {
            if valid_after.abs_diff(now) > MAX_CLOCK_SKEW_SECS {
                return Err(HwcaError::ClockSkewExceeded);
            }
        }

        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;
        if let Some(prev) = a.last_dev_ssh_uptime {
            if uptime_secs < prev || (uptime_secs - prev) < MIN_DEV_SSH_ISSUE_INTERVAL_SECS {
                return Err(HwcaError::RateLimited);
            }
        }

        let next_seq = a
            .dev_ssh_session_seq
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;
        let serial =
            (1u64 << 63) | (((a.hot.boot_epoch as u64) & 0x7FFF_FFFF) << 32) | (next_seq as u64);

        let tbs_len = ssh_cert::encode_ssh_cert_tbs(
            &cert_nonce,
            &user_ed25519_pub,
            serial,
            SshPrincipal::SshDev,
            valid_after,
            valid_before,
            &a.cached_ssh_pub,
            None,
            cert_out,
        )?;
        if tbs_len.saturating_add(MAX_SSH_P384_SIG_OVERHEAD) > cert_out.len() {
            zeroize_bytes(&mut cert_out[..tbs_len]);
            return Err(HwcaError::EncodeBufferTooSmall);
        }

        // Advance RAM seq & rate-limit timestamp BEFORE signing (zero RRAM wear!).
        a.dev_ssh_session_seq = next_seq;
        a.last_dev_ssh_uptime = Some(uptime_secs);

        let ca_sig = match self.crypto.sign_p384_ca(
            &a.secrets.ssh_ca_secret,
            &a.cached_ssh_pub,
            &cert_out[..tbs_len],
            hedg_ad,
        ) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut cert_out[..tbs_len]);
                return Err(e);
            }
        };
        let total_len = match ssh_cert::append_ssh_p384_signature(cert_out, tbs_len, &ca_sig) {
            Ok(n) => n,
            Err(e) => {
                zeroize_bytes(cert_out);
                return Err(e);
            }
        };
        Ok((total_len, serial))
    }

    /// Generate a DER PKCS#10 CSR for the on-chip P-384 TLS Intermediate CA key (PROD_LOCK gated).
    pub fn generate_tls_ca_csr(
        &self,
        lock: ProdLock,
        hedg_ad: &[u8; 48],
        out: &mut [u8],
    ) -> Result<usize, HwcaError> {
        if lock != ProdLock::Arm {
            return Err(HwcaError::ProdLocked);
        }
        let a = self.active.as_ref().ok_or(HwcaError::NotInitialized)?;
        let mut cri_buf = [0u8; 384];
        let cri_len = encode_pkcs10_cri(
            a.cold_cfg.tls_issuer_cn_bytes(),
            &a.cached_tls_pub,
            &mut cri_buf,
        )?;
        if cri_len.saturating_add(MAX_X509_P384_SIG_OVERHEAD) > out.len() {
            return Err(HwcaError::EncodeBufferTooSmall);
        }
        let sig = self.crypto.sign_p384_ca(
            &a.secrets.tls_ca_secret,
            &a.cached_tls_pub,
            &cri_buf[..cri_len],
            hedg_ad,
        )?;
        assemble_pkcs10_csr(&cri_buf[..cri_len], &sig, out)
    }

    /// Mint a single-DNS TLS server leaf certificate (convenience wrapper).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_tls_leaf(
        &mut self,
        san: &[u8],
        not_before: u64,
        not_after: u64,
        leaf_pub: LeafPublicKey<'_>,
        serial_rand_8: [u8; 8],
        hedg_ad: &[u8; 48],
        rtc_now: Option<u64>,
        uptime_secs: u64,
        cert_out: &mut [u8],
    ) -> Result<(usize, u64), HwcaError> {
        self.sign_tls_leaf_multi(
            &[san],
            &[],
            not_before,
            not_after,
            leaf_pub,
            serial_rand_8,
            hedg_ad,
            rtc_now,
            uptime_secs,
            cert_out,
        )
    }

    /// Mint a real DER X.509 v3 TLS server leaf certificate with `1..=8` explicit DNS SANs and
    /// `0..=4` pinned-CIDR IPv4/IPv6 SANs, supporting P-384, Ed25519, and leaf-only RSA-2048/4096
    /// SPKI pass-through (signed on-chip by the P-384 / SHA-384 TLS Intermediate CA, zero RRAM wear).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_tls_leaf_multi(
        &mut self,
        dns_sans: &[&[u8]],
        ip_sans: &[IpSan],
        not_before: u64,
        not_after: u64,
        leaf_pub: LeafPublicKey<'_>,
        serial_rand_8: [u8; 8],
        hedg_ad: &[u8; 48],
        rtc_now: Option<u64>,
        uptime_secs: u64,
        cert_out: &mut [u8],
    ) -> Result<(usize, u64), HwcaError> {
        let a = self.active.as_mut().ok_or(HwcaError::NotInitialized)?;

        // 1. Validate policy & public key BEFORE touching secrets or counters.
        check_tls_leaf_sans_policy(
            false,
            dns_sans,
            ip_sans,
            a.cold_cfg.tls_suffix_bytes(),
            a.cold_cfg.pinned_ipv4_cidr,
            a.cold_cfg.pinned_ipv6_cidr,
            not_before,
            not_after,
        )?;
        if let Some(now) = rtc_now {
            if not_before.abs_diff(now) > MAX_CLOCK_SKEW_SECS {
                return Err(HwcaError::ClockSkewExceeded);
            }
        }
        let pk_ok = match leaf_pub {
            LeafPublicKey::P384(pk) => self.crypto.validate_p384_pubkey(pk),
            LeafPublicKey::Ed25519(pk) => self.crypto.validate_ed25519_pubkey(pk),
            LeafPublicKey::RsaE65537(modulus) => validate_rsa_modulus(modulus),
        };
        if !pk_ok {
            return Err(HwcaError::InvalidPublicKey);
        }

        // 2. Enforce monotonic hardware uptime rate limit.
        if let Some(prev) = a.last_tls_uptime {
            if uptime_secs < prev || (uptime_secs - prev) < MIN_TLS_ISSUE_INTERVAL_SECS {
                return Err(HwcaError::RateLimited);
            }
        }

        let next_seq = a
            .tls_session_seq
            .checked_add(1)
            .ok_or(HwcaError::SerialOverflow)?;

        let mut serial_16 = [0u8; 16];
        serial_16[0..4].copy_from_slice(&a.hot.boot_epoch.to_be_bytes());
        serial_16[4..8].copy_from_slice(&next_seq.to_be_bytes());
        serial_16[8..16].copy_from_slice(&serial_rand_8);
        let serial_u64 = ((a.hot.boot_epoch as u64) << 32) | (next_seq as u64);

        let leaf_ski_full = match leaf_pub {
            LeafPublicKey::P384(pk) => self.crypto.sha256(&[pk]),
            LeafPublicKey::Ed25519(pk) => self.crypto.sha256(&[pk]),
            LeafPublicKey::RsaE65537(modulus) => {
                let mut rsa_der = [0u8; 540];
                let rlen = encode_rsa_pubkey_der(modulus, &mut rsa_der)?;
                self.crypto.sha256(&[&rsa_der[..rlen]])
            }
        };
        let mut leaf_ski_20 = [0u8; 20];
        leaf_ski_20.copy_from_slice(&leaf_ski_full[..20]);

        let mut tbs_buf = [0u8; 2048];
        let tbs_cap = cert_out.len().min(tbs_buf.len());
        let tbs_len = encode_tls_leaf_tbs_multi(
            &serial_16,
            a.cold_cfg.tls_issuer_cn_bytes(),
            dns_sans,
            ip_sans,
            a.cold_cfg.tls_suffix_bytes(),
            a.cold_cfg.pinned_ipv4_cidr,
            a.cold_cfg.pinned_ipv6_cidr,
            not_before,
            not_after,
            leaf_pub,
            &leaf_ski_20,
            a.cold_cfg.tls_ca_ski.as_ref(),
            &mut tbs_buf[..tbs_cap],
        )?;
        if tbs_len.saturating_add(MAX_X509_P384_SIG_OVERHEAD) > cert_out.len() {
            return Err(HwcaError::EncodeBufferTooSmall);
        }

        // Advance RAM seq & rate-limit timestamp BEFORE signing.
        a.tls_session_seq = next_seq;
        a.last_tls_uptime = Some(uptime_secs);

        let sig = self.crypto.sign_p384_ca(
            &a.secrets.tls_ca_secret,
            &a.cached_tls_pub,
            &tbs_buf[..tbs_len],
            hedg_ad,
        )?;
        let total_len = assemble_x509_certificate(&tbs_buf[..tbs_len], &sig, cert_out)?;
        Ok((total_len, serial_u64))
    }
}

#[cfg(all(test, feature = "real-crypto"))]
mod tests {
    extern crate std;
    use super::*;
    use p384::ecdsa::{signature::Signer, Signature as P384Sig, SigningKey as P384Sk};
    use std::fs;
    use std::process::Command;
    use std::vec::Vec;
    use storage::{MemoryStorage, SlotBank, COLD_SLOT_SIZE, HOT_SLOT_SIZE};

    fn base64_std(data: &[u8]) -> std::string::String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = std::string::String::new();
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i];
            let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
            let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
            out.push(T[(b0 >> 2) as usize] as char);
            out.push(T[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < data.len() {
                out.push(T[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < data.len() {
                out.push(T[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    fn make_initialized_core() -> HwcaCore<RealCrypto, MemoryStorage> {
        let mut core = HwcaCore::load(RealCrypto, MemoryStorage::new()).unwrap();
        assert!(!core.is_initialized());
        let mut ssh_sk = [0x42u8; P384_SECRET_LEN];
        let mut tls_sk = [0x77u8; P384_SECRET_LEN];
        assert_eq!(
            core.init_provision(
                ProdLock::Lock,
                &mut ssh_sk,
                &mut tls_sk,
                DEFAULT_RP_ID,
                DEFAULT_TLS_SUFFIX,
                DEFAULT_TLS_ISSUER_CN,
            ),
            Err(HwcaError::ProdLocked)
        );
        assert_eq!(ssh_sk, [0u8; 48]);
        assert_eq!(tls_sk, [0u8; 48]);

        let mut same1 = [0x42u8; 48];
        let mut same2 = [0x42u8; 48];
        assert_eq!(
            core.init_provision(
                ProdLock::Arm,
                &mut same1,
                &mut same2,
                DEFAULT_RP_ID,
                DEFAULT_TLS_SUFFIX,
                DEFAULT_TLS_ISSUER_CN,
            ),
            Err(HwcaError::InvalidConfig)
        );

        let mut ssh_sk = [0x42u8; P384_SECRET_LEN];
        let mut tls_sk = [0x77u8; P384_SECRET_LEN];
        core.init_provision(
            ProdLock::Arm,
            &mut ssh_sk,
            &mut tls_sk,
            DEFAULT_RP_ID,
            DEFAULT_TLS_SUFFIX,
            DEFAULT_TLS_ISSUER_CN,
        )
        .unwrap();
        assert_eq!(ssh_sk, [0u8; 48]);
        assert_eq!(tls_sk, [0u8; 48]);
        assert!(core.is_initialized());
        core
    }

    #[test]
    fn split_cold_ab_and_hot_ring_recovery() {
        let mut core = make_initialized_core();
        let yk_sk = P384Sk::from_slice(&[0x11u8; 48]).unwrap();
        let yk_pt = yk_sk.verifying_key().to_encoded_point(false);
        let mut yk_pub = [0u8; P384_PUBKEY_LEN];
        yk_pub.copy_from_slice(yk_pt.as_bytes());

        let bad_pub = [0x04u8; P384_PUBKEY_LEN];
        assert_eq!(
            core.enroll_yubikey(ProdLock::Arm, 0, bad_pub, 10, false),
            Err(HwcaError::InvalidPublicKey)
        );
        assert_eq!(
            core.enroll_yubikey(ProdLock::Arm, 0, yk_pub, u32::MAX, false),
            Err(HwcaError::InvalidConfig)
        );

        core.enroll_yubikey(ProdLock::Arm, 0, yk_pub, 50, false)
            .unwrap();
        assert_eq!(core.status().cold_bank, Some(SlotBank::B));
        assert_eq!(core.status().cold_generation, 2);

        let v4 = wire::parse_ipv4_cidr(b"10.94.0.0/16").unwrap();
        let v6 = wire::parse_ipv6_cidr(b"fd35:f965::/32").unwrap();
        core.set_extended_policy(
            ProdLock::Arm,
            Some(v4),
            Some(v6),
            Some(b"10.94.12.26/32"),
            Some(b"https://jump.home.arpa"),
        )
        .unwrap();

        let mem = core.storage().clone();
        let reloaded = HwcaCore::load(RealCrypto, mem.clone()).unwrap();
        assert_eq!(reloaded.status().cold_generation, 3);
        assert_eq!(reloaded.sign_counts().unwrap()[0], 50);
        assert_eq!(reloaded.status().boot_epoch, 2);
        assert_eq!(reloaded.pinned_ipv4_cidr().unwrap(), Some(v4));
        assert_eq!(reloaded.pinned_ipv6_cidr().unwrap(), Some(v6));
        assert_eq!(
            reloaded.agent_source_cidr().unwrap(),
            Some(b"10.94.12.26/32".as_slice())
        );
        assert_eq!(
            reloaded.webauthn_origin().unwrap(),
            Some(b"https://jump.home.arpa".as_slice())
        );

        // Torn cold Bank A falls back cleanly to Cold Bank B (gen 2)!
        let mut torn = mem.clone();
        torn.cold_a[123] ^= 0x01;
        let recovered = HwcaCore::load(RealCrypto, torn).unwrap();
        assert_eq!(recovered.status().cold_bank, Some(SlotBank::B));
        assert_eq!(recovered.status().cold_generation, 2);

        // Dual corruption (non-blank!) MUST return Err(StorageCorrupt)!
        let mut both_corrupt = mem;
        both_corrupt.cold_a[123] ^= 0x01;
        both_corrupt.cold_b[123] ^= 0x01;
        assert!(matches!(
            HwcaCore::load(RealCrypto, both_corrupt),
            Err(HwcaError::StorageCorrupt)
        ));
    }

    #[test]
    fn e2e_protocol_v2_es384_and_webauthn_agent_source_address_validated_by_ssh_keygen() {
        let mut core = make_initialized_core();
        core.set_extended_policy(
            ProdLock::Arm,
            None,
            None,
            Some(b"10.94.12.26/32"),
            Some(b"https://jump.home.arpa"),
        )
        .unwrap();

        // Slot 0: DirectCtap2 (ca.home.arpa)
        let yk_sk = P384Sk::from_slice(&[0x22u8; 48]).unwrap();
        let mut yk_pub = [0u8; P384_PUBKEY_LEN];
        yk_pub.copy_from_slice(yk_sk.verifying_key().to_encoded_point(false).as_bytes());
        core.enroll_yubikey_scoped(ProdLock::Arm, 0, yk_pub, 10, false, KeyScope::DirectCtap2)
            .unwrap();

        // Slot 2: WebAuthnAgent (jump.home.arpa)
        let jump_sk = P384Sk::from_slice(&[0x29u8; 48]).unwrap();
        let mut jump_pub = [0u8; P384_PUBKEY_LEN];
        jump_pub.copy_from_slice(jump_sk.verifying_key().to_encoded_point(false).as_bytes());
        core.enroll_yubikey_scoped(
            ProdLock::Arm,
            2,
            jump_pub,
            5,
            false,
            KeyScope::WebAuthnAgent,
        )
        .unwrap();

        // 1. Direct CTAP2 ssh-prod cert
        let (nonce_id, nonce) = core.issue_ssh_nonce([0xABu8; 32], 100).unwrap();
        let now = 1_770_000_000u64;
        let req = SshCertRequest {
            user_ed25519_pub: [0x99u8; 32],
            principal: SshPrincipal::SshProd,
            valid_after: now,
            valid_before: now + 3600,
        };
        let ch = compute_ssh_challenge_hash(&RealCrypto, &core.rp_id_hash().unwrap(), &nonce, &req);
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&core.rp_id_hash().unwrap());
        auth_data.push(0x05);
        auth_data.extend_from_slice(&11u32.to_be_bytes());
        let mut msg = Vec::new();
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(&ch);
        let sig: P384Sig = yk_sk.sign(&msg);
        let mut sig_rs = [0u8; P384_SIG_LEN];
        sig_rs.copy_from_slice(&sig.to_bytes());

        let mut cert_buf = [0u8; 1024];
        let (cert_len, serial) = core
            .verify_and_sign_ssh(
                nonce_id,
                req,
                0,
                &auth_data,
                &sig_rs,
                [0xCDu8; 32],
                &[0xEFu8; 48],
                105,
                Some(now),
                &mut cert_buf,
            )
            .unwrap();
        assert_eq!(serial, 1);

        // Replay MUST fail with NoPendingChallenge!
        assert_eq!(
            core.verify_and_sign_ssh(
                nonce_id,
                req,
                0,
                &auth_data,
                &sig_rs,
                [0xEEu8; 32],
                &[0xEFu8; 48],
                106,
                Some(now),
                &mut cert_buf,
            ),
            Err(HwcaError::NoPendingChallenge)
        );

        let cert_line = std::format!(
            "ssh-ed25519-cert-v01@openssh.com {} hwca#1\n",
            base64_std(&cert_buf[..cert_len])
        );
        let path = std::env::temp_dir().join("hwca-v3-test-p384-cert.pub");
        fs::write(&path, &cert_line).unwrap();
        let out = Command::new("ssh-keygen")
            .args(["-L", "-f", path.to_str().unwrap()])
            .output()
            .expect("ssh-keygen must be installed");
        let stdout = std::string::String::from_utf8_lossy(&out.stdout);
        let _ = fs::remove_file(&path);
        assert!(out.status.success(), "ssh-keygen failed: {stdout}");
        assert!(stdout.contains("using ecdsa-sha2-nistp384"), "{stdout}");
        assert!(stdout.contains("ssh-prod"), "{stdout}");
        assert!(stdout.contains("Critical Options: (none)"), "{stdout}");

        // 2. WebAuthnAgent (`jump.home.arpa` YubiKey NFC ES384) -> agent-prod with source-address!
        let (nid2, n2) = core.issue_ssh_nonce([0xBCu8; 32], 120).unwrap();
        let jump_rp_hash = RealCrypto.sha256(&[b"jump.home.arpa"]);
        let req_agent = SshCertRequest {
            user_ed25519_pub: [0x77u8; 32],
            principal: SshPrincipal::AgentProd,
            valid_after: now,
            valid_before: now + 600,
        };
        let v2_h = compute_ssh_challenge_hash(&RealCrypto, &jump_rp_hash, &n2, &req_agent);
        let b64_ch = wire::encode_base64url_nopad_32(&v2_h);
        // Include Safari/Chrome's benign extension key + crossOrigin:false
        let cdj = std::format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://jump.home.arpa\",\"crossOrigin\":false,\"other_keys_can_be_added_here\":\"do not compare\"}}",
            core::str::from_utf8(&b64_ch).unwrap()
        );
        let cdh = RealCrypto.sha256(&[cdj.as_bytes()]);
        let mut ad2 = Vec::new();
        ad2.extend_from_slice(&jump_rp_hash);
        ad2.push(0x05);
        ad2.extend_from_slice(&6u32.to_be_bytes());
        let mut msg2 = Vec::new();
        msg2.extend_from_slice(&ad2);
        msg2.extend_from_slice(&cdh);
        let sig2: P384Sig = jump_sk.sign(&msg2);
        let mut sig2_rs = [0u8; P384_SIG_LEN];
        sig2_rs.copy_from_slice(&sig2.to_bytes());

        // Attempting interactive ssh-prod over WebAuthn MUST be rejected (KeyScopeMismatch)!
        let (nid_bad, _) = core.issue_ssh_nonce([0x11u8; 32], 121).unwrap();
        assert_eq!(
            core.verify_and_sign_ssh_ex(
                nid_bad,
                req,
                2,
                ChallengeMode::WebAuthn {
                    client_data_json: cdj.as_bytes()
                },
                &ad2,
                &sig2_rs,
                [0x12u8; 32],
                &[0x13u8; 48],
                122,
                Some(now),
                &mut cert_buf,
            ),
            Err(HwcaError::KeyScopeMismatch)
        );

        let (ac_len, ac_ser) = core
            .verify_and_sign_ssh_ex(
                nid2,
                req_agent,
                2,
                ChallengeMode::WebAuthn {
                    client_data_json: cdj.as_bytes(),
                },
                &ad2,
                &sig2_rs,
                [0x22u8; 32],
                &[0x33u8; 48],
                125,
                Some(now),
                &mut cert_buf,
            )
            .unwrap();
        assert_eq!(ac_ser, 2);

        let ac_line = std::format!(
            "ssh-ed25519-cert-v01@openssh.com {} hwca#2\n",
            base64_std(&cert_buf[..ac_len])
        );
        let apath = std::env::temp_dir().join("hwca-v3-test-agent-cert.pub");
        fs::write(&apath, &ac_line).unwrap();
        let aout = Command::new("ssh-keygen")
            .args(["-L", "-f", apath.to_str().unwrap()])
            .output()
            .expect("ssh-keygen must be installed");
        let astdout = std::string::String::from_utf8_lossy(&aout.stdout);
        let _ = fs::remove_file(&apath);
        assert!(aout.status.success(), "ssh-keygen failed: {astdout}");
        assert!(
            astdout.contains("source-address 10.94.12.26/32"),
            "{astdout}"
        );
        assert!(astdout.contains("Extensions: (none)"), "{astdout}");
        assert!(astdout.contains("ssh-prod"), "{astdout}");
    }

    #[test]
    fn e2e_x509_3tier_multi_san_ip_cidr_and_rsa_leaf_verified_by_real_openssl() {
        let mut core = make_initialized_core();
        let v4 = wire::parse_ipv4_cidr(b"10.94.0.0/16").unwrap();
        let v6 = wire::parse_ipv6_cidr(b"fd35:f965::/32").unwrap();
        core.set_extended_policy(ProdLock::Arm, Some(v4), Some(v6), None, None)
            .unwrap();

        let mut csr_der = [0u8; 768];
        assert_eq!(
            core.generate_tls_ca_csr(ProdLock::Lock, &[0x55u8; 48], &mut csr_der),
            Err(HwcaError::ProdLocked)
        );
        let csr_len = core
            .generate_tls_ca_csr(ProdLock::Arm, &[0x55u8; 48], &mut csr_der)
            .unwrap();

        let leaf_sk = P384Sk::from_slice(&[0x33u8; 48]).unwrap();
        let mut leaf_pub = [0u8; P384_PUBKEY_LEN];
        leaf_pub.copy_from_slice(leaf_sk.verifying_key().to_encoded_point(false).as_bytes());

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Out-of-CIDR IP SAN MUST be rejected!
        let mut leaf_der = [0u8; 2048];
        assert_eq!(
            core.sign_tls_leaf_multi(
                &[b"nas.home.arpa"],
                &[IpSan::V4([192, 168, 1, 1])],
                now - 60,
                now + 86_400,
                LeafPublicKey::P384(&leaf_pub),
                [1; 8],
                &[2; 48],
                Some(now),
                100,
                &mut leaf_der,
            ),
            Err(HwcaError::TlsInvalidIpSan)
        );

        // Multi-DNS + IPv4 + IPv6 inside pinned CIDRs succeeds!
        let ipv6_router = wire::parse_ipv6(b"fd35:f965:10::1").unwrap();
        let (leaf_len, _) = core
            .sign_tls_leaf_multi(
                &[
                    b"nas.home.arpa",
                    b"drive.nas.home.arpa",
                    b"photos.nas.home.arpa",
                ],
                &[IpSan::V4([10, 94, 60, 10]), IpSan::V6(ipv6_router)],
                now - 60,
                now + 7 * 86_400,
                LeafPublicKey::P384(&leaf_pub),
                [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0],
                &[0x66u8; 48],
                Some(now),
                100,
                &mut leaf_der,
            )
            .unwrap();

        // Immediate second TLS call MUST be rate-limited!
        assert_eq!(
            core.sign_tls_leaf(
                b"vault.home.arpa",
                now - 60,
                now + 7 * 86_400,
                LeafPublicKey::P384(&leaf_pub),
                [0xAA; 8],
                &[0x66u8; 48],
                Some(now),
                105,
                &mut leaf_der,
            ),
            Err(HwcaError::RateLimited)
        );

        let openssl = if std::path::Path::new("/opt/homebrew/bin/openssl").exists() {
            "/opt/homebrew/bin/openssl"
        } else {
            "openssl"
        };
        let dir = std::env::temp_dir().join("hwca-v3-x509-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let csr_path = dir.join("inter.csr.der");
        let leaf_path = dir.join("leaf.der");
        let root_key = dir.join("root.key");
        let root_crt = dir.join("root.pem");
        let inter_ext = dir.join("inter.ext");
        let inter_crt = dir.join("inter.pem");
        let leaf_pem = dir.join("leaf.pem");

        fs::write(&csr_path, &csr_der[..csr_len]).unwrap();
        fs::write(&leaf_path, &leaf_der[..leaf_len]).unwrap();
        fs::write(
            &inter_ext,
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\nnameConstraints=permitted;DNS:.home.arpa,permitted;IP:10.94.0.0/255.255.0.0,permitted;IP:fd35:f965::/ffff:ffff::\n",
        )
        .unwrap();

        assert!(Command::new(openssl)
            .args([
                "ecparam",
                "-name",
                "secp384r1",
                "-genkey",
                "-noout",
                "-out",
                root_key.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success());
        assert!(Command::new(openssl)
            .args([
                "req",
                "-new",
                "-x509",
                "-sha384",
                "-days",
                "365",
                "-key",
                root_key.to_str().unwrap(),
                "-subj",
                "/CN=Test Offline Root CA G2",
                "-out",
                root_crt.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());
        assert!(Command::new(openssl)
            .args([
                "x509",
                "-req",
                "-sha384",
                "-days",
                "90",
                "-inform",
                "DER",
                "-in",
                csr_path.to_str().unwrap(),
                "-CA",
                root_crt.to_str().unwrap(),
                "-CAkey",
                root_key.to_str().unwrap(),
                "-CAcreateserial",
                "-extfile",
                inter_ext.to_str().unwrap(),
                "-out",
                inter_crt.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());
        assert!(Command::new(openssl)
            .args([
                "x509",
                "-inform",
                "DER",
                "-in",
                leaf_path.to_str().unwrap(),
                "-out",
                leaf_pem.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success());

        // Verify multi-DNS + IPv4 + IPv6 against name-constrained Intermediate!
        for check in [
            ["-verify_hostname", "drive.nas.home.arpa"],
            ["-verify_ip", "10.94.60.10"],
            ["-verify_ip", "fd35:f965:10::1"],
        ] {
            let v = Command::new(openssl)
                .args([
                    "verify",
                    "-purpose",
                    "sslserver",
                    check[0],
                    check[1],
                    "-CAfile",
                    root_crt.to_str().unwrap(),
                    "-untrusted",
                    inter_crt.to_str().unwrap(),
                    leaf_pem.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                v.status.success(),
                "{:?} failed: {}",
                check,
                std::string::String::from_utf8_lossy(&v.stderr)
            );
        }

        // Generate a REAL RSA-2048 key via OpenSSL, extract its 256-byte modulus, mint & verify!
        let rsa_key = dir.join("router-acme.key");
        assert!(Command::new(openssl)
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out",
                rsa_key.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());
        let mod_out = Command::new(openssl)
            .args([
                "rsa",
                "-in",
                rsa_key.to_str().unwrap(),
                "-modulus",
                "-noout",
            ])
            .output()
            .unwrap();
        assert!(mod_out.status.success());
        let mod_str = std::string::String::from_utf8(mod_out.stdout).unwrap();
        let mod_hex = mod_str.trim().strip_prefix("Modulus=").unwrap();
        let mut rsa_mod = [0u8; 256];
        wire::decode_hex_exact(mod_hex.as_bytes(), &mut rsa_mod).unwrap();

        let (rsa_len, _) = core
            .sign_tls_leaf_multi(
                &[b"router.home.arpa"],
                &[IpSan::V4([10, 94, 10, 1])],
                now - 60,
                now + 14 * 86_400 - 60,
                LeafPublicKey::RsaE65537(&rsa_mod),
                [0x55; 8],
                &[0x77; 48],
                Some(now),
                120,
                &mut leaf_der,
            )
            .unwrap();
        let rsa_der = dir.join("rsa.der");
        let rsa_pem = dir.join("rsa.pem");
        fs::write(&rsa_der, &leaf_der[..rsa_len]).unwrap();
        assert!(Command::new(openssl)
            .args([
                "x509",
                "-inform",
                "DER",
                "-in",
                rsa_der.to_str().unwrap(),
                "-out",
                rsa_pem.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success());
        let vr = Command::new(openssl)
            .args([
                "verify",
                "-purpose",
                "sslserver",
                "-verify_hostname",
                "router.home.arpa",
                "-verify_ip",
                "10.94.10.1",
                "-CAfile",
                root_crt.to_str().unwrap(),
                "-untrusted",
                inter_crt.to_str().unwrap(),
                rsa_pem.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            vr.status.success(),
            "RSA-2048 leaf verify failed: {}",
            std::string::String::from_utf8_lossy(&vr.stderr)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blank_only_deterministic_ssh_ca_import_and_serial_bump() {
        let mut core = HwcaCore::load(RealCrypto, MemoryStorage::new()).unwrap();
        let mut ssh_sk = [0x51u8; 48];
        let mut tls_sk = [0x61u8; 48];
        core.init_provision_with_serial(
            ProdLock::Arm,
            &mut ssh_sk,
            &mut tls_sk,
            1_000_000,
            DEFAULT_RP_ID,
            DEFAULT_TLS_SUFFIX,
            DEFAULT_TLS_ISSUER_CN,
        )
        .unwrap();
        assert_eq!(core.status().ssh_cert_serial, 1_000_000);
        // Second import MUST fail with AlreadyInitialized!
        let mut s2 = [0x52u8; 48];
        let mut t2 = [0x62u8; 48];
        assert_eq!(
            core.init_provision_with_serial(
                ProdLock::Arm,
                &mut s2,
                &mut t2,
                2_000_000,
                DEFAULT_RP_ID,
                DEFAULT_TLS_SUFFIX,
                DEFAULT_TLS_ISSUER_CN,
            ),
            Err(HwcaError::AlreadyInitialized)
        );
        assert_eq!(s2, [0u8; 48]);
        assert_eq!(t2, [0u8; 48]);
    }

    #[test]
    fn slot_sizes_are_32byte_aligned() {
        assert_eq!(COLD_SLOT_SIZE % 32, 0);
        assert_eq!(HOT_SLOT_SIZE % 32, 0);
    }

    #[test]
    fn sealed_yubikey_admin_gate_and_last_key_lockout_guard() {
        let mut core = HwcaCore::load(RealCrypto, MemoryStorage::new()).unwrap();
        let mut ssh_sk = [0x41u8; 48];
        let mut tls_sk = [0x42u8; 48];
        core.init_provision(
            ProdLock::Arm,
            &mut ssh_sk,
            &mut tls_sk,
            DEFAULT_RP_ID,
            DEFAULT_TLS_SUFFIX,
            DEFAULT_TLS_ISSUER_CN,
        )
        .unwrap();

        // Cannot seal with zero DirectCtap2 keys enrolled.
        assert_eq!(core.seal_admin(ProdLock::Arm), Err(HwcaError::KeySlotEmpty));

        // Enroll slot 0 (DirectCtap2) and slot 2 (WebAuthnAgent).
        let yk0 = P384Sk::from_bytes((&[0x11u8; 48]).into()).unwrap();
        let mut yk0_pub = [0u8; P384_PUBKEY_LEN];
        yk0_pub.copy_from_slice(yk0.verifying_key().to_encoded_point(false).as_bytes());
        core.enroll_yubikey_scoped(ProdLock::Arm, 0, yk0_pub, 5, false, KeyScope::DirectCtap2)
            .unwrap();

        let yk2 = P384Sk::from_bytes((&[0x22u8; 48]).into()).unwrap();
        let mut yk2_pub = [0u8; P384_PUBKEY_LEN];
        yk2_pub.copy_from_slice(yk2.verifying_key().to_encoded_point(false).as_bytes());
        core.enroll_yubikey_scoped(ProdLock::Arm, 2, yk2_pub, 1, false, KeyScope::WebAuthnAgent)
            .unwrap();

        // Seal succeeds and persists across reboot!
        assert_eq!(core.seal_admin(ProdLock::Arm), Ok(1));
        assert!(core.is_sealed());
        let storage_after = core.storage().clone();
        let mut core = HwcaCore::load(RealCrypto, storage_after).unwrap();
        assert!(core.is_sealed());

        // Cannot revoke or overwrite the last remaining DirectCtap2 key while sealed!
        assert_eq!(
            core.revoke_yubikey(ProdLock::Arm, 0),
            Err(HwcaError::InvalidConfig)
        );
        assert_eq!(
            core.enroll_yubikey_scoped(
                ProdLock::Arm,
                0,
                yk2_pub,
                1,
                false,
                KeyScope::WebAuthnAgent
            ),
            Err(HwcaError::InvalidConfig)
        );

        // Build a valid YubiKey ES384 admin assertion for enrolling backup slot 1.
        let action = b"hwca-enroll 1 backup";
        let (nid, nonce) = core.issue_ssh_nonce([0x99u8; 32], 100).unwrap();
        let rp_hash = core.rp_id_hash().unwrap();
        let ch = compute_admin_challenge_hash(&RealCrypto, &rp_hash, &nonce, action);
        let mut ad = [0u8; 37];
        ad[..32].copy_from_slice(&rp_hash);
        ad[32] = 0x05; // UP | UV
        ad[33..37].copy_from_slice(&6u32.to_be_bytes());
        let mut msg = Vec::new();
        msg.extend_from_slice(&ad);
        msg.extend_from_slice(&ch);
        let sig: P384Sig = yk0.sign(&msg);
        let mut sig_rs = [0u8; P384_SIG_LEN];
        sig_rs.copy_from_slice(&sig.to_bytes());

        // Wrong action string MUST fail signature verification (and consumes single-use nonce).
        assert_eq!(
            core.verify_admin_assertion(nid, 0, &ad, &sig_rs, b"hwca-wipe CONFIRM", 105),
            Err(HwcaError::InvalidFido2Signature)
        );
        // Replaying the same nonce MUST fail with NoPendingChallenge.
        assert_eq!(
            core.verify_admin_assertion(nid, 0, &ad, &sig_rs, action, 105),
            Err(HwcaError::NoPendingChallenge)
        );

        // WebAuthnAgent key (slot 2) MUST be rejected for admin even with a fresh nonce!
        let (nid2, _n2) = core.issue_ssh_nonce([0x88u8; 32], 110).unwrap();
        assert_eq!(
            core.verify_admin_assertion(nid2, 2, &ad, &sig_rs, action, 111),
            Err(HwcaError::KeyScopeMismatch)
        );

        // Valid DirectCtap2 assertion succeeds and commits sign_count = 6 to Hot Ring!
        let (nid3, nonce3) = core.issue_ssh_nonce([0x77u8; 32], 120).unwrap();
        let ch3 = compute_admin_challenge_hash(&RealCrypto, &rp_hash, &nonce3, action);
        let mut msg3 = Vec::new();
        msg3.extend_from_slice(&ad);
        msg3.extend_from_slice(&ch3);
        let sig3: P384Sig = yk0.sign(&msg3);
        let mut sig3_rs = [0u8; P384_SIG_LEN];
        sig3_rs.copy_from_slice(&sig3.to_bytes());
        assert_eq!(
            core.verify_admin_assertion(nid3, 0, &ad, &sig3_rs, action, 125),
            Ok(ProdLock::Arm)
        );
        assert_eq!(core.sign_counts().unwrap()[0], 6);

        // Sign-count rollback (reusing sc=6) MUST be rejected!
        let (nid4, nonce4) = core.issue_ssh_nonce([0x66u8; 32], 130).unwrap();
        let ch4 = compute_admin_challenge_hash(&RealCrypto, &rp_hash, &nonce4, action);
        let mut msg4 = Vec::new();
        msg4.extend_from_slice(&ad);
        msg4.extend_from_slice(&ch4);
        let sig4: P384Sig = yk0.sign(&msg4);
        let mut sig4_rs = [0u8; P384_SIG_LEN];
        sig4_rs.copy_from_slice(&sig4.to_bytes());
        assert_eq!(
            core.verify_admin_assertion(nid4, 0, &ad, &sig4_rs, action, 131),
            Err(HwcaError::SignCountRollback)
        );
    }

    #[test]
    fn sign_dev_ssh_enforces_ssh_dev_only_ttl_rate_limit_and_ssh_keygen() {
        let mut core = make_initialized_core();
        // Valid RFC 8032 Ed25519 test vector public key.
        let user_pub: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let mut cert_out = [0u8; 1024];

        // 1. TTL > 7d MUST fail with TtlExceedsPolicy.
        assert_eq!(
            core.sign_dev_ssh(
                user_pub,
                1_700_000_000,
                1_700_604_801,
                [0x11u8; 32],
                &[0x22u8; 48],
                100,
                Some(1_700_000_000),
                &mut cert_out,
            ),
            Err(HwcaError::TtlExceedsPolicy)
        );

        // 2. Valid 7d ssh-dev cert succeeds with high-bit disjoint serial and ZERO Hot Ring writes.
        let hot_gen_before = core.status().hot_generation;
        let (cert_len, serial1) = core
            .sign_dev_ssh(
                user_pub,
                1_700_000_000,
                1_700_604_800,
                [0x33u8; 32],
                &[0x44u8; 48],
                100,
                Some(1_700_000_000),
                &mut cert_out,
            )
            .unwrap();
        assert!((serial1 & (1u64 << 63)) != 0);
        assert_eq!(core.status().hot_generation, hot_gen_before);

        // Verify with real `ssh-keygen -L` if available: strictly `ssh-dev`,
        // `permit-port-forwarding` + `permit-pty` only (no agent/X11/user-rc).
        if let Ok(tmp) = fs::canonicalize("/tmp") {
            let p = tmp.join("hwca-dev-ssh-test-cert.pub");
            let line = std::format!(
                "ssh-ed25519-cert-v01@openssh.com {} hwca#{}\n",
                base64_std(&cert_out[..cert_len]),
                serial1
            );
            fs::write(&p, line).unwrap();
            if let Ok(out) = Command::new("ssh-keygen")
                .args(["-L", "-f"])
                .arg(&p)
                .output()
            {
                assert!(
                    out.status.success(),
                    "ssh-keygen -L failed: {}",
                    std::string::String::from_utf8_lossy(&out.stderr)
                );
                let txt = std::string::String::from_utf8_lossy(&out.stdout);
                assert!(txt.contains("ssh-dev"), "expected ssh-dev in:\n{txt}");
                assert!(!txt.contains("ssh-home") && !txt.contains("ssh-prod"));
                assert!(
                    txt.contains("permit-port-forwarding"),
                    "expected permit-port-forwarding in:\n{txt}"
                );
                assert!(txt.contains("permit-pty"), "expected permit-pty in:\n{txt}");
                assert!(!txt.contains("permit-agent-forwarding"));
                assert!(!txt.contains("permit-X11-forwarding"));
                assert!(!txt.contains("permit-user-rc"));
                assert!(!txt.contains("source-address"));
            }
            let _ = fs::remove_file(&p);
        }

        // 3. Immediate second request (< 10s uptime) MUST fail with RateLimited.
        assert_eq!(
            core.sign_dev_ssh(
                user_pub,
                1_700_000_005,
                1_700_604_805,
                [0x55u8; 32],
                &[0x66u8; 48],
                105,
                Some(1_700_000_005),
                &mut cert_out,
            ),
            Err(HwcaError::RateLimited)
        );

        // 4. After >= 10s uptime, second request succeeds with bumped serial.
        let (_len2, serial2) = core
            .sign_dev_ssh(
                user_pub,
                1_700_000_010,
                1_700_604_810,
                [0x77u8; 32],
                &[0x88u8; 48],
                110,
                Some(1_700_000_010),
                &mut cert_out,
            )
            .unwrap();
        assert_eq!(serial2, serial1 + 1);
    }
}
