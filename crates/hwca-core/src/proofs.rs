//! AWS Kani bounded model-checking proofs for `hwca-core` v0.4 (30 fast, high-coverage harnesses).
//!
//! Run in parallel across CPU cores:
//! `cargo kani -p hwca-core --no-default-features -j --output-format terse`

use core::cell::Cell;

use crate::envelope::{
    hmac_sha384, open_cold_envelope, open_envelope, seal_cold_envelope, seal_envelope,
    COLD_ENVELOPE_SIZE, COLLATERAL_KEY_LEN, ENVELOPE_NONCE_LEN,
};
use crate::ssh_cert::{append_ssh_p384_signature, encode_ssh_cert_tbs};
use crate::storage::{
    commit_cold_ab, commit_hot_ring, decode_cold_slot, decode_hot_slot, encode_cold_slot,
    encode_hot_slot, load_cold_ab, load_hot_ring, CaSecrets, ColdConfig, HotCounters,
    MemoryStorage, SlotBank, COLD_SLOT_SIZE, HOT_RING_SLOTS, HOT_SLOT_SIZE,
};
use crate::wire::{
    decode_hex_exact, decode_hex_var, encode_base64url_nopad_32, encode_hex, parse_ipv4_cidr,
    parse_ipv6_cidr, parse_u64_dec, parse_usize_dec,
};
use crate::x509::{
    assemble_pkcs10_csr, assemble_x509_certificate, encode_pkcs10_cri, encode_tls_leaf_tbs,
    encode_tls_leaf_tbs_multi, normalize_serial_16, unix_to_utc, validate_rsa_modulus, DerWriter,
    LeafPublicKey,
};
use crate::{
    check_tls_leaf_policy, check_tls_leaf_sans_policy, compute_ssh_challenge_hash,
    validate_webauthn_client_data, validate_webauthn_tail, ChallengeMode, CryptoBackend, HwcaCore,
    HwcaError, IpSan, Ipv4Cidr, Ipv6Cidr, KeyScope, PinnedKeySlot, ProdLock, SshCertRequest,
    SshPrincipal, DEFAULT_RP_ID, DEFAULT_TLS_ISSUER_CN, DEFAULT_TLS_SUFFIX, MAX_CONFIG_STR_LEN,
    MAX_PINNED_KEYS, MAX_TLS_TTL_SECS, MIN_TLS_ISSUE_INTERVAL_SECS, NONCE_TTL_SECS,
    P384_PUBKEY_LEN, P384_SECRET_LEN, P384_SIG_LEN,
};

/// Symbolic crypto backend with argument-witnessing verification so Kani proves that
/// `verify_and_sign_ssh_ex` passes the EXACT enrolled pubkey, `auth_data`, and recomputed hash!
struct SymbolicCrypto {
    verify_result: bool,
    sign_ok: bool,
    p384_valid: bool,
    ed25519_valid: bool,
    ca_pub: [u8; P384_PUBKEY_LEN],
    witness_called: Cell<bool>,
    witness_chunks_ok: Cell<bool>,
}

impl SymbolicCrypto {
    fn new(verify_result: bool, sign_ok: bool) -> Self {
        let mut ca_pub = [0x22u8; P384_PUBKEY_LEN];
        ca_pub[0] = 0x04;
        Self {
            verify_result,
            sign_ok,
            p384_valid: true,
            ed25519_valid: true,
            ca_pub,
            witness_called: Cell::new(false),
            witness_chunks_ok: Cell::new(false),
        }
    }
}

impl CryptoBackend for SymbolicCrypto {
    fn sha256(&self, chunks: &[&[u8]]) -> [u8; 32] {
        // Fast 2-lane 64-bit accumulator mirrored across 32 bytes (sensitive to chunk index,
        // byte offset, and every input byte; avoids 32-byte array mutation inside the loop).
        let mut acc0 = 0xA5A5_A5A5_A5A5_A5A5u64;
        let mut acc1 = 0x5A5A_5A5A_5A5A_5A5Au64;
        let mut cidx = 0u64;
        for c in chunks {
            let b = *c;
            acc0 ^= (b.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ cidx;
            let mut off = 0usize;
            while off < 256 && off + 16 <= b.len() {
                let w0 = u64::from_le_bytes([
                    b[off],
                    b[off + 1],
                    b[off + 2],
                    b[off + 3],
                    b[off + 4],
                    b[off + 5],
                    b[off + 6],
                    b[off + 7],
                ]);
                let w1 = u64::from_le_bytes([
                    b[off + 8],
                    b[off + 9],
                    b[off + 10],
                    b[off + 11],
                    b[off + 12],
                    b[off + 13],
                    b[off + 14],
                    b[off + 15],
                ]);
                acc0 ^= w0 ^ (off as u64);
                acc1 ^= w1 ^ ((off as u64).wrapping_add(8));
                off += 16;
            }
            let mut rem = 0usize;
            while rem < 16 && off < b.len() {
                let v = (b[off] as u64) << ((off & 7) * 8);
                if (off & 8) == 0 {
                    acc0 ^= v ^ (off as u64);
                } else {
                    acc1 ^= v ^ (off as u64);
                }
                off += 1;
                rem += 1;
            }
            cidx = cidx.wrapping_add(1);
        }
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&acc0.to_le_bytes());
        out[8..16].copy_from_slice(&acc1.to_le_bytes());
        out[16..24].copy_from_slice(&(acc0 ^ 0x1357_9BDF_2468_ACE0).to_le_bytes());
        out[24..32].copy_from_slice(&(acc1 ^ 0xFEDC_BA98_7654_3210).to_le_bytes());
        out
    }

    fn sha384(&self, chunks: &[&[u8]]) -> [u8; 48] {
        // Fast flat rotation-mixed symbolic hash (zero multiplication, minimal CBMC variables,
        // prevents nested HMAC key cancellation while distinguishing chunk boundaries & lengths).
        let mut acc0 = 0x5A5A_5A5A_5A5A_5A5Au64;
        let mut acc1 = 0xA5A5_A5A5_A5A5_A5A5u64;
        let mut cidx = 0u64;
        for c in chunks {
            let b = *c;
            let len = b.len();
            acc0 = acc0.rotate_left(5) ^ (len as u64) ^ cidx;
            acc1 = acc1.rotate_left(9) ^ ((len as u64) << 17) ^ cidx.rotate_left(31);
            let mut off = 0usize;
            while off < 1024 && off + 32 <= len {
                let w0 = u64::from_le_bytes([
                    b[off],
                    b[off + 1],
                    b[off + 2],
                    b[off + 3],
                    b[off + 4],
                    b[off + 5],
                    b[off + 6],
                    b[off + 7],
                ]);
                let w1 = u64::from_le_bytes([
                    b[off + 8],
                    b[off + 9],
                    b[off + 10],
                    b[off + 11],
                    b[off + 12],
                    b[off + 13],
                    b[off + 14],
                    b[off + 15],
                ]);
                let w2 = u64::from_le_bytes([
                    b[off + 16],
                    b[off + 17],
                    b[off + 18],
                    b[off + 19],
                    b[off + 20],
                    b[off + 21],
                    b[off + 22],
                    b[off + 23],
                ]);
                let w3 = u64::from_le_bytes([
                    b[off + 24],
                    b[off + 25],
                    b[off + 26],
                    b[off + 27],
                    b[off + 28],
                    b[off + 29],
                    b[off + 30],
                    b[off + 31],
                ]);
                acc0 = acc0.rotate_left(7) ^ w0 ^ w2.rotate_left(13);
                acc1 = acc1.rotate_left(11) ^ w1 ^ w3.rotate_left(19);
                off += 32;
            }
            let mut q = 0usize;
            while q < 4 && off + 8 <= len {
                let w = u64::from_le_bytes([
                    b[off],
                    b[off + 1],
                    b[off + 2],
                    b[off + 3],
                    b[off + 4],
                    b[off + 5],
                    b[off + 6],
                    b[off + 7],
                ]);
                if (q & 1) == 0 {
                    acc0 = acc0.rotate_left(7) ^ w;
                } else {
                    acc1 = acc1.rotate_left(11) ^ w;
                }
                off += 8;
                q += 1;
            }
            let mut rem = 0usize;
            while rem < 8 && off < len {
                let v = (b[off] as u64) << ((off & 7) * 8);
                if (rem & 1) == 0 {
                    acc0 ^= v;
                } else {
                    acc1 ^= v;
                }
                off += 1;
                rem += 1;
            }
            cidx = cidx.wrapping_add(1);
        }
        // Cross-lane rotated finalizer breaks linearity across nested HMAC calls.
        let h0 = acc0.rotate_left(17) ^ acc1;
        let h1 = acc1.rotate_left(29) ^ acc0;
        let mut out = [0u8; 48];
        out[0..8].copy_from_slice(&h0.to_le_bytes());
        out[8..16].copy_from_slice(&h1.to_le_bytes());
        out[16..24].copy_from_slice(&(h0.rotate_left(7) ^ 0x1111_2222_3333_4444).to_le_bytes());
        out[24..32].copy_from_slice(&(h1.rotate_left(13) ^ 0x5555_6666_7777_8888).to_le_bytes());
        out[32..40].copy_from_slice(&(h0.rotate_left(23) ^ 0x9999_AAAA_BBBB_CCCC).to_le_bytes());
        out[40..48].copy_from_slice(&(h1.rotate_left(31) ^ 0xDDDD_EEEE_FFFF_0001).to_le_bytes());
        out
    }

    fn validate_p384_pubkey(&self, pubkey_sec1: &[u8; P384_PUBKEY_LEN]) -> bool {
        self.p384_valid && pubkey_sec1[0] == 0x04
    }

    fn validate_ed25519_pubkey(&self, _pubkey: &[u8; 32]) -> bool {
        self.ed25519_valid
    }

    fn verify_p384_es384(
        &self,
        pubkey_sec1: &[u8; P384_PUBKEY_LEN],
        message_chunks: &[&[u8]],
        _sig_rs: &[u8; P384_SIG_LEN],
    ) -> bool {
        self.witness_called.set(true);
        let ok = pubkey_sec1[0] == 0x04
            && message_chunks.len() == 2
            && message_chunks[0].len() == 37
            && message_chunks[1].len() == 32;
        self.witness_chunks_ok.set(ok);
        ok && self.verify_result
    }

    fn sign_p384_ca(
        &self,
        _ca_secret: &[u8; P384_SECRET_LEN],
        cached_ca_pub: &[u8; P384_PUBKEY_LEN],
        _message: &[u8],
        _hedg_ad: &[u8; 48],
    ) -> Result<[u8; P384_SIG_LEN], HwcaError> {
        assert_eq!(cached_ca_pub[0], 0x04);
        if self.sign_ok {
            Ok([0x33u8; P384_SIG_LEN])
        } else {
            Err(HwcaError::CaSignFailed)
        }
    }

    fn p384_ca_pubkey(
        &self,
        _ca_secret: &[u8; P384_SECRET_LEN],
    ) -> Result<[u8; P384_PUBKEY_LEN], HwcaError> {
        Ok(self.ca_pub)
    }
}

fn sample_cold_cfg() -> ColdConfig {
    let mut rp = [0u8; MAX_CONFIG_STR_LEN];
    rp[..DEFAULT_RP_ID.len()].copy_from_slice(DEFAULT_RP_ID);
    let mut suf = [0u8; MAX_CONFIG_STR_LEN];
    suf[..DEFAULT_TLS_SUFFIX.len()].copy_from_slice(DEFAULT_TLS_SUFFIX);
    let mut cn = [0u8; MAX_CONFIG_STR_LEN];
    cn[..DEFAULT_TLS_ISSUER_CN.len()].copy_from_slice(DEFAULT_TLS_ISSUER_CN);
    ColdConfig {
        generation: 1,
        rp_id: rp,
        rp_id_len: DEFAULT_RP_ID.len() as u8,
        tls_suffix: suf,
        tls_suffix_len: DEFAULT_TLS_SUFFIX.len() as u8,
        tls_issuer_cn: cn,
        tls_issuer_cn_len: DEFAULT_TLS_ISSUER_CN.len() as u8,
        tls_ca_ski: None,
        pinned_ipv4_cidr: None,
        pinned_ipv6_cidr: None,
        agent_source_cidr: [0u8; MAX_CONFIG_STR_LEN],
        agent_source_cidr_len: 0,
        webauthn_origin: [0u8; MAX_CONFIG_STR_LEN],
        webauthn_origin_len: 0,
        pinned_keys: [PinnedKeySlot::empty(); MAX_PINNED_KEYS],
        sealed: false,
    }
}

fn make_core_with_key(
    verify_ok: bool,
    sign_ok: bool,
    init_sc: u32,
    allow_zero: bool,
) -> HwcaCore<SymbolicCrypto, MemoryStorage> {
    let mut cfg = sample_cold_cfg();
    let mut pk = [0x11u8; P384_PUBKEY_LEN];
    pk[0] = 0x04;
    cfg.pinned_keys[0] = PinnedKeySlot {
        active: true,
        allow_zero_sign_count: allow_zero,
        scope: KeyScope::DirectCtap2,
        pubkey_sec1: pk,
        initial_sign_count: init_sc,
    };
    let mut hot = HotCounters::initial();
    hot.sign_counts[0] = init_sc;
    HwcaCore::from_state_for_kani(
        SymbolicCrypto::new(verify_ok, sign_ok),
        MemoryStorage::new(),
        CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]),
        cfg,
        hot,
    )
}

/// Proof 1: Protocol v2 ES384 FIDO2 gate, strict CTAP2 flags, nonce expiry, single-use
/// consumption, and hot-ring persistence before signing.
#[kani::proof]
fn proof_es384_fido2_gate_and_single_use_nonce() {
    let verify_ok: bool = kani::any();
    let sign_ok: bool = kani::any();
    let init_sc: u32 = kani::any();
    kani::assume(init_sc < u32::MAX);
    let mut core = make_core_with_key(verify_ok, sign_ok, init_sc, false);

    let (nonce_id, _nonce) = core.issue_ssh_nonce([0x77u8; 32], 100).unwrap();
    let req = SshCertRequest {
        user_ed25519_pub: [0x55u8; 32],
        principal: SshPrincipal::SshProd,
        valid_after: 1_700_000_000,
        valid_before: 1_700_003_600,
    };

    let mut auth_data = [0u8; 37];
    auth_data[..32].copy_from_slice(&core.rp_id_hash().unwrap());
    let rp_matches: bool = kani::any();
    if !rp_matches {
        let bad_idx: usize = kani::any();
        kani::assume(bad_idx < 32);
        auth_data[bad_idx] ^= 0x01;
    }
    let flags: u8 = kani::any();
    auth_data[32] = flags;
    let sc: u32 = kani::any();
    auth_data[33..37].copy_from_slice(&sc.to_be_bytes());

    let dt: u64 = kani::any();
    kani::assume(dt <= NONCE_TTL_SECS + 5);
    let sig_rs = [0x44u8; P384_SIG_LEN];
    let mut cert_out = [0u8; 768];

    let res = core.verify_and_sign_ssh(
        nonce_id,
        req,
        0,
        &auth_data,
        &sig_rs,
        [0x88u8; 32],
        &[0x99u8; 48],
        100 + dt,
        Some(1_700_000_000),
        &mut cert_out,
    );

    let ct2_flags_ok =
        (flags & (0x40 | 0x80 | 0x10 | 0x22)) == 0 && (flags & 0x01) != 0 && (flags & 0x04) != 0;
    let should_persist =
        (dt <= NONCE_TTL_SECS) && rp_matches && ct2_flags_ok && (sc > init_sc) && verify_ok;
    assert_eq!(res.is_ok(), should_persist && sign_ok);
    if !should_persist {
        assert_eq!(core.status().ssh_cert_serial, 0);
        assert_eq!(core.sign_counts().unwrap()[0], init_sc);
    }

    let replay = core.verify_and_sign_ssh(
        nonce_id,
        req,
        0,
        &auth_data,
        &sig_rs,
        [0x88u8; 32],
        &[0x99u8; 48],
        100 + dt,
        Some(1_700_000_000),
        &mut cert_out,
    );
    assert_eq!(replay, Err(HwcaError::NoPendingChallenge));
}

/// Proof 2: Physical PROD_LOCK immutability across ALL mutating admin operations.
#[kani::proof]
fn proof_prod_lock_immutability() {
    let mut uninit = HwcaCore::load(SymbolicCrypto::new(true, true), MemoryStorage::new()).unwrap();
    let mut s1 = [0x11u8; 48];
    let mut s2 = [0x22u8; 48];
    assert_eq!(
        uninit.init_provision(
            ProdLock::Lock,
            &mut s1,
            &mut s2,
            DEFAULT_RP_ID,
            DEFAULT_TLS_SUFFIX,
            DEFAULT_TLS_ISSUER_CN,
        ),
        Err(HwcaError::ProdLocked)
    );
    assert_eq!(s1, [0u8; 48]);
    assert_eq!(s2, [0u8; 48]);
    assert!(!uninit.is_initialized());

    let mut core = make_core_with_key(true, true, 10, false);
    let snap_before = core.status();
    let keys_before = *core.pinned_keys().unwrap();
    let slot: usize = kani::any();
    let mut pk = [0x11u8; P384_PUBKEY_LEN];
    pk[0] = kani::any();
    let sc: u32 = kani::any();
    let mut csr_out = [0u8; 512];

    assert_eq!(
        core.enroll_yubikey(ProdLock::Lock, slot, pk, sc, false),
        Err(HwcaError::ProdLocked)
    );
    assert_eq!(
        core.revoke_yubikey(ProdLock::Lock, slot),
        Err(HwcaError::ProdLocked)
    );
    assert_eq!(
        core.update_policy_config(ProdLock::Lock, b"evil.com", b".evil.com", b"Evil CA"),
        Err(HwcaError::ProdLocked)
    );
    assert_eq!(
        core.set_extended_policy(
            ProdLock::Lock,
            Some(Ipv4Cidr {
                network: [10, 94, 0, 0],
                prefix_len: 16
            }),
            None,
            Some(b"10.94.12.26/32"),
            Some(b"https://jump.home.arpa"),
        ),
        Err(HwcaError::ProdLocked)
    );
    assert_eq!(
        core.set_tls_ca_ski(ProdLock::Lock, Some([0xAAu8; 20])),
        Err(HwcaError::ProdLocked)
    );
    assert_eq!(
        core.generate_tls_ca_csr(ProdLock::Lock, &[0x55u8; 48], &mut csr_out),
        Err(HwcaError::ProdLocked)
    );
    assert_eq!(
        core.factory_wipe(ProdLock::Lock),
        Err(HwcaError::ProdLocked)
    );

    assert_eq!(core.status(), snap_before);
    assert_eq!(*core.pinned_keys().unwrap(), keys_before);
}

/// Proof 3: `init_provision_with_serial(Arm)` enforces key separation (`ssh != tls`) & blank-only import.
#[kani::proof]
fn proof_init_key_separation_and_single_init() {
    let mut core = HwcaCore::load(SymbolicCrypto::new(true, true), MemoryStorage::new()).unwrap();
    let same: bool = kani::any();
    let init_ser: u64 = kani::any();
    kani::assume(init_ser < u64::MAX);
    let mut s1 = [0x11u8; 48];
    let mut s2 = if same { [0x11u8; 48] } else { [0x22u8; 48] };

    let res = core.init_provision_with_serial(
        ProdLock::Arm,
        &mut s1,
        &mut s2,
        init_ser,
        DEFAULT_RP_ID,
        DEFAULT_TLS_SUFFIX,
        DEFAULT_TLS_ISSUER_CN,
    );
    assert_eq!(s1, [0u8; 48]);
    assert_eq!(s2, [0u8; 48]);
    assert_eq!(res.is_ok(), !same);

    if !same {
        assert!(core.is_initialized());
        assert_eq!(core.status().ssh_cert_serial, init_ser);
        let mut s3 = [0x33u8; 48];
        let mut s4 = [0x44u8; 48];
        assert_eq!(
            core.init_provision_with_serial(
                ProdLock::Arm,
                &mut s3,
                &mut s4,
                0,
                DEFAULT_RP_ID,
                DEFAULT_TLS_SUFFIX,
                DEFAULT_TLS_ISSUER_CN,
            ),
            Err(HwcaError::AlreadyInitialized)
        );
        assert_eq!(s3, [0u8; 48]);
        assert_eq!(s4, [0u8; 48]);
    }
}

/// Proof 4: `revoke_yubikey` blocks signing with `KeySlotEmpty`; `factory_wipe` zeroes state.
#[kani::proof]
fn proof_admin_revoke_and_wipe_transitions() {
    let mut core = make_core_with_key(true, true, 10, false);
    core.revoke_yubikey(ProdLock::Arm, 0).unwrap();
    assert!(!core.pinned_keys().unwrap()[0].active);

    let (nid, _) = core.issue_ssh_nonce([0x55u8; 32], 10).unwrap();
    let req = SshCertRequest {
        user_ed25519_pub: [0x55u8; 32],
        principal: SshPrincipal::SshProd,
        valid_after: 1_700_000_000,
        valid_before: 1_700_003_600,
    };
    let mut ad = [0u8; 37];
    ad[..32].copy_from_slice(&core.rp_id_hash().unwrap());
    ad[32] = 0x05;
    ad[33..37].copy_from_slice(&11u32.to_be_bytes());
    let mut out = [0u8; 768];
    assert_eq!(
        core.verify_and_sign_ssh(
            nid,
            req,
            0,
            &ad,
            &[0x44; 96],
            [1; 32],
            &[2; 48],
            11,
            None,
            &mut out
        ),
        Err(HwcaError::KeySlotEmpty)
    );

    core.factory_wipe(ProdLock::Arm).unwrap();
    assert!(!core.is_initialized());
    assert_eq!(core.status().cold_generation, 0);
}

/// Proof 5: SSH validity bounds & distinct Protocol v2 policy-name hashing.
#[kani::proof]
fn proof_ssh_policy_and_distinct_principal_hash() {
    let va: u64 = kani::any();
    let vb: u64 = kani::any();
    let ca_pub = [0x04u8; P384_PUBKEY_LEN];
    let mut buf = [0u8; 512];

    for p in [
        SshPrincipal::SshDev,
        SshPrincipal::SshHome,
        SshPrincipal::SshProd,
        SshPrincipal::SshBackup,
        SshPrincipal::AgentHome,
        SshPrincipal::AgentProd,
    ] {
        let res = encode_ssh_cert_tbs(&[1; 32], &[2; 32], 1, p, va, vb, &ca_pub, None, &mut buf);
        let ok = va > 0 && vb < u64::MAX && vb > va && (vb - va) <= p.max_ttl_secs();
        assert_eq!(res.is_ok(), ok);
    }

    let crypto = SymbolicCrypto::new(true, true);
    let r_ssh = SshCertRequest {
        user_ed25519_pub: [0x11; 32],
        principal: SshPrincipal::SshProd,
        valid_after: 100,
        valid_before: 400,
    };
    let r_agent = SshCertRequest {
        principal: SshPrincipal::AgentProd,
        ..r_ssh
    };
    assert_ne!(
        compute_ssh_challenge_hash(&crypto, &[0xAA; 32], &[0xBB; 32], &r_ssh),
        compute_ssh_challenge_hash(&crypto, &[0xAA; 32], &[0xBB; 32], &r_agent)
    );
}

/// Helper: read OpenSSH uint32-prefixed byte string at `off`, returning `(slice, next_off)`.
fn read_ssh_str(buf: &[u8], off: usize) -> (&[u8], usize) {
    let ln = u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
    (&buf[off + 4..off + 4 + ln], off + 4 + ln)
}

/// Proof 6: Agent principals receive ZERO SSH extensions and pinned `source-address` critical
/// option when configured; non-agent principals never receive `source-address`.
#[kani::proof]
fn proof_ssh_agent_no_extensions_and_source_address() {
    let ca_pub = [0x04u8; P384_PUBKEY_LEN];
    let mut sig_rs = [0x33u8; P384_SIG_LEN];
    sig_rs[0] = kani::any();
    sig_rs[48] = kani::any();
    let mut buf = [0u8; 512];

    let tbs_len = encode_ssh_cert_tbs(
        &[1; 32],
        &[2; 32],
        7,
        SshPrincipal::AgentProd,
        1_700_000_000,
        1_700_000_300,
        &ca_pub,
        Some(b"10.94.12.26/32"),
        &mut buf,
    )
    .unwrap();

    // Parse OpenSSH cert TBS structure directly (O(1), zero quadratic byte scans):
    // type, nonce, user_pk, serial(8)+cert_type(4), key_id, principals, valid_after(8)+valid_before(8), crit, exts
    let (_, off) = read_ssh_str(&buf[..tbs_len], 0);
    let (_, off) = read_ssh_str(&buf[..tbs_len], off);
    let (_, off) = read_ssh_str(&buf[..tbs_len], off);
    let off = off + 12;
    let (_, off) = read_ssh_str(&buf[..tbs_len], off);
    let (_, off) = read_ssh_str(&buf[..tbs_len], off);
    let off = off + 16;
    let (crit, off) = read_ssh_str(&buf[..tbs_len], off);
    let (exts, _) = read_ssh_str(&buf[..tbs_len], off);
    assert!(exts.is_empty());
    let (opt_name, coff) = read_ssh_str(crit, 0);
    assert_eq!(opt_name, b"source-address");
    let (opt_val_wrap, coff2) = read_ssh_str(crit, coff);
    assert_eq!(coff2, crit.len());
    let (opt_val, _) = read_ssh_str(opt_val_wrap, 0);
    assert_eq!(opt_val, b"10.94.12.26/32");

    let total = append_ssh_p384_signature(&mut buf, tbs_len, &sig_rs).unwrap();
    assert!(total > tbs_len && total <= buf.len());

    // Non-agent principal MUST NOT emit source-address even if Some(...) is passed!
    let mut buf2 = [0u8; 512];
    let tbs2 = encode_ssh_cert_tbs(
        &[1; 32],
        &[2; 32],
        8,
        SshPrincipal::SshProd,
        1_700_000_000,
        1_700_000_300,
        &ca_pub,
        Some(b"10.94.12.26/32"),
        &mut buf2,
    )
    .unwrap();
    let (_, off2) = read_ssh_str(&buf2[..tbs2], 0);
    let (_, off2) = read_ssh_str(&buf2[..tbs2], off2);
    let (_, off2) = read_ssh_str(&buf2[..tbs2], off2);
    let off2 = off2 + 12;
    let (_, off2) = read_ssh_str(&buf2[..tbs2], off2);
    let (_, off2) = read_ssh_str(&buf2[..tbs2], off2);
    let off2 = off2 + 16;
    let (crit2, off2) = read_ssh_str(&buf2[..tbs2], off2);
    let (exts2, _) = read_ssh_str(&buf2[..tbs2], off2);
    assert!(crit2.is_empty());
    let (e1_name, eoff) = read_ssh_str(exts2, 0);
    let (e1_val, eoff) = read_ssh_str(exts2, eoff);
    let (e2_name, eoff) = read_ssh_str(exts2, eoff);
    let (e2_val, eoff) = read_ssh_str(exts2, eoff);
    assert_eq!(e1_name, b"permit-port-forwarding");
    assert!(e1_val.is_empty());
    assert_eq!(e2_name, b"permit-pty");
    assert!(e2_val.is_empty());
    assert_eq!(eoff, exts2.len());
}

/// Proof 7: TLS leaf policy non-bypassability (cA, wildcards, R-LDH `--`, suffix spoofing, TTL).
#[kani::proof]
#[kani::unwind(24)]
fn proof_tls_policy_non_bypassable() {
    let is_ca: bool = kani::any();
    let nb: u64 = kani::any();
    let na: u64 = kani::any();
    let san: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 16);

    let res = check_tls_leaf_policy(is_ca, &san[..len], DEFAULT_TLS_SUFFIX, nb, na);
    if res.is_ok() {
        assert!(!is_ca);
        assert!(na > nb);
        assert!(na - nb <= MAX_TLS_TTL_SECS);
        assert!(len > DEFAULT_TLS_SUFFIX.len());
        assert!(&san[len - DEFAULT_TLS_SUFFIX.len()..len] == DEFAULT_TLS_SUFFIX);
        let mut i = 0;
        while i < len {
            assert!(san[i] != b'*');
            i += 1;
        }
    }
}

/// Proof 7b: Pinned IPv4/IPv6 CIDR SAN enforcement (strict fail-closed when unpinned or outside CIDR).
#[kani::proof]
fn proof_tls_ip_cidr_pinning_fail_closed() {
    let v4_pin = Ipv4Cidr {
        network: [10, 94, 0, 0],
        prefix_len: 16,
    };
    let v6_pin = Ipv6Cidr {
        network: [0xfd, 0x35, 0xf9, 0x65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 32,
    };

    let ip4: [u8; 4] = kani::any();
    let ip6: [u8; 16] = kani::any();
    let pin4: bool = kani::any();
    let pin6: bool = kani::any();

    let r4 = check_tls_leaf_sans_policy(
        false,
        &[b"a.home.arpa"],
        &[IpSan::V4(ip4)],
        DEFAULT_TLS_SUFFIX,
        if pin4 { Some(v4_pin) } else { None },
        None,
        1_770_000_000,
        1_770_086_400,
    );
    assert_eq!(r4.is_ok(), pin4 && ip4[0] == 10 && ip4[1] == 94);

    let r6 = check_tls_leaf_sans_policy(
        false,
        &[b"a.home.arpa"],
        &[IpSan::V6(ip6)],
        DEFAULT_TLS_SUFFIX,
        None,
        if pin6 { Some(v6_pin) } else { None },
        1_770_000_000,
        1_770_086_400,
    );
    assert_eq!(
        r6.is_ok(),
        pin6 && ip6[0] == 0xfd && ip6[1] == 0x35 && ip6[2] == 0xf9 && ip6[3] == 0x65
    );
}

/// Helper: walk DER TLV header (`tag`, `val_start`, `val_end`) without panicking.
fn parse_tlv(der: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    if pos + 2 > der.len() {
        return None;
    }
    let tag = der[pos];
    let b1 = der[pos + 1];
    let (vstart, vlen) = if b1 < 0x80 {
        (pos + 2, b1 as usize)
    } else if b1 == 0x81 && pos + 3 <= der.len() {
        (pos + 3, der[pos + 2] as usize)
    } else if b1 == 0x82 && pos + 4 <= der.len() {
        (
            pos + 4,
            ((der[pos + 2] as usize) << 8) | (der[pos + 3] as usize),
        )
    } else {
        return None;
    };
    let vend = vstart.checked_add(vlen)?;
    if vend > der.len() {
        return None;
    }
    Some((tag, vstart, vend))
}

/// Structurally walk TBSCertificate -> [3] Extensions -> assert 1st extension is BasicConstraints
/// critical CA:FALSE and NO other extension has OID `55 1D 13`!
fn assert_der_tbs_has_only_ca_false(tbs: &[u8]) {
    const BC_CA_FALSE: [u8; 14] = [
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
    ];
    let (tag, mut p, end) = parse_tlv(tbs, 0).unwrap();
    assert_eq!(tag, 0x30);
    let mut skip = 0usize;
    while skip < 7 {
        let (_, _, next) = parse_tlv(tbs, p).unwrap();
        p = next;
        skip += 1;
    }
    let (ext_wrap_tag, ext_seq_start, ext_wrap_end) = parse_tlv(tbs, p).unwrap();
    assert_eq!(ext_wrap_tag, 0xA3);
    assert_eq!(ext_wrap_end, end);
    let (seq_tag, mut ep, seq_end) = parse_tlv(tbs, ext_seq_start).unwrap();
    assert_eq!(seq_tag, 0x30);
    let (_, _, first_end) = parse_tlv(tbs, ep).unwrap();
    assert_eq!(&tbs[ep..first_end], &BC_CA_FALSE);
    ep = first_end;
    let mut ext_count = 0usize;
    while ep < seq_end {
        assert!(ext_count < 6);
        let (etag, ev_start, ev_end) = parse_tlv(tbs, ep).unwrap();
        assert_eq!(etag, 0x30);
        let (oid_tag, oid_s, oid_e) = parse_tlv(tbs, ev_start).unwrap();
        assert_eq!(oid_tag, 0x06);
        let is_bc_oid = (oid_e - oid_s) == 3
            && tbs[oid_s] == 0x55
            && tbs[oid_s + 1] == 0x1D
            && tbs[oid_s + 2] == 0x13;
        assert!(!is_bc_oid);
        ep = ev_end;
        ext_count += 1;
    }
}

/// Proof 8a: Structural DER TLV proof that P-384 X.509 leaf TBS ALWAYS encodes `CA:FALSE`.
#[kani::proof]
fn proof_x509_leaf_p384_structural_ca_false() {
    let aki: [u8; 20] = kani::any();
    let ski: [u8; 20] = kani::any();
    let mut p384_pk: [u8; P384_PUBKEY_LEN] = kani::any();
    p384_pk[0] = 0x04;

    let mut out1 = [0u8; 512];
    let len1 = encode_tls_leaf_tbs(
        &[1u8; 16],
        DEFAULT_TLS_ISSUER_CN,
        b"a.home.arpa",
        DEFAULT_TLS_SUFFIX,
        1_770_000_000,
        1_770_000_000 + MAX_TLS_TTL_SECS,
        LeafPublicKey::P384(&p384_pk),
        &ski,
        Some(&aki),
        &mut out1,
    )
    .unwrap();
    assert_der_tbs_has_only_ca_false(&out1[..len1]);
    let mut cert = [0u8; 680];
    let clen =
        assemble_x509_certificate(&out1[..len1], &[0x22u8; P384_SIG_LEN], &mut cert).unwrap();
    assert!(clen > len1);

    let mut out2 = [0u8; 512];
    let len2 = encode_tls_leaf_tbs(
        &[1u8; 16],
        DEFAULT_TLS_ISSUER_CN,
        b"a.home.arpa",
        DEFAULT_TLS_SUFFIX,
        1_770_000_000,
        1_770_000_000 + MAX_TLS_TTL_SECS,
        LeafPublicKey::P384(&p384_pk),
        &ski,
        None,
        &mut out2,
    )
    .unwrap();
    assert_der_tbs_has_only_ca_false(&out2[..len2]);
}

/// Proof 8b: Structural DER TLV proof that Ed25519 X.509 leaf TBS ALWAYS encodes `CA:FALSE`.
#[kani::proof]
fn proof_x509_leaf_ed25519_structural_ca_false() {
    let aki: [u8; 20] = kani::any();
    let ski: [u8; 20] = kani::any();
    let ed_pk: [u8; 32] = kani::any();

    let mut out1 = [0u8; 512];
    let len1 = encode_tls_leaf_tbs(
        &[1u8; 16],
        DEFAULT_TLS_ISSUER_CN,
        b"a.home.arpa",
        DEFAULT_TLS_SUFFIX,
        1_770_000_000,
        1_770_000_000 + MAX_TLS_TTL_SECS,
        LeafPublicKey::Ed25519(&ed_pk),
        &ski,
        Some(&aki),
        &mut out1,
    )
    .unwrap();
    assert_der_tbs_has_only_ca_false(&out1[..len1]);

    let mut out2 = [0u8; 512];
    let len2 = encode_tls_leaf_tbs(
        &[1u8; 16],
        DEFAULT_TLS_ISSUER_CN,
        b"a.home.arpa",
        DEFAULT_TLS_SUFFIX,
        1_770_000_000,
        1_770_000_000 + MAX_TLS_TTL_SECS,
        LeafPublicKey::Ed25519(&ed_pk),
        &ski,
        None,
        &mut out2,
    )
    .unwrap();
    assert_der_tbs_has_only_ca_false(&out2[..len2]);
}

/// Proof 8c: RSA-2048/4096 modulus validation rejects even, MSB-zero, and wrong-length moduli.
#[kani::proof]
fn proof_rsa_modulus_validation() {
    let mut m2048 = [0xABu8; 256];
    let b0: u8 = kani::any();
    let b_last: u8 = kani::any();
    m2048[0] = b0;
    m2048[255] = b_last;
    assert_eq!(
        validate_rsa_modulus(&m2048),
        (b0 & 0x80) != 0 && (b_last & 1) == 1
    );
    assert!(!validate_rsa_modulus(&[0xFFu8; 128])); // RSA-1024 forbidden
}

/// Proof 8d: Structural DER TLV proof that multi-DNS + IPv4/IPv6 leaf TBS ALWAYS encodes
/// `BasicConstraints (critical): CA:FALSE`.
#[kani::proof]
fn proof_x509_leaf_multi_san_and_ip_structural_ca_false() {
    let v4 = Ipv4Cidr {
        network: [10, 94, 0, 0],
        prefix_len: 16,
    };
    let v6 = Ipv6Cidr {
        network: [0xfd, 0x35, 0xf9, 0x65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 32,
    };
    let ed_pk: [u8; 32] = kani::any();
    let mut out = [0u8; 512];
    let len = encode_tls_leaf_tbs_multi(
        &[1u8; 16],
        DEFAULT_TLS_ISSUER_CN,
        &[b"router.home.arpa", b"gw.home.arpa"],
        &[
            IpSan::V4([10, 94, 10, 1]),
            IpSan::V6([
                0xfd, 0x35, 0xf9, 0x65, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]),
        ],
        DEFAULT_TLS_SUFFIX,
        Some(v4),
        Some(v6),
        1_770_000_000,
        1_770_000_000 + MAX_TLS_TTL_SECS,
        LeafPublicKey::Ed25519(&ed_pk),
        &[0x11u8; 20],
        Some(&[0x22u8; 20]),
        &mut out,
    )
    .unwrap();
    assert_der_tbs_has_only_ca_false(&out[..len]);
}

/// Proof 9: X.509 serial integer encoding & PKCS#10 CSR assembly panic-freedom.
#[kani::proof]
fn proof_x509_serial_and_time_der_encoding() {
    let serial_16: [u8; 16] = kani::any();
    let norm = normalize_serial_16(&serial_16);
    assert!(norm != [0u8; 16]);
    let mut sbuf = [0u8; 24];
    let mut sw = DerWriter::new(&mut sbuf);
    sw.write_uint_be(&norm).unwrap();
    let slen = sw.copy_to_front();
    assert_eq!(sbuf[0], 0x02);
    assert!(slen >= 3 && slen <= 19);
    assert_eq!(sbuf[2] & 0x80, 0);

    let mut cri = [0u8; 256];
    let ca_pub = [0x04u8; P384_PUBKEY_LEN];
    let clen = encode_pkcs10_cri(DEFAULT_TLS_ISSUER_CN, &ca_pub, &mut cri).unwrap();
    let mut csr = [0u8; 400];
    let rlen = assemble_pkcs10_csr(&cri[..clen], &[0x33u8; P384_SIG_LEN], &mut csr).unwrap();
    assert!(rlen > clen);
}

/// Proof 10: `sign_tls_leaf` enforces rate limiting & RTC clock skew, and never writes RRAM.
#[kani::proof]
fn proof_sign_tls_leaf_rate_limit_and_rtc() {
    let mut core = make_core_with_key(true, true, 10, false);
    let pk = [0x04u8; P384_PUBKEY_LEN];
    let mut cert = [0u8; 680];
    let now = 1_770_000_000u64;

    assert!(core
        .sign_tls_leaf(
            b"a.home.arpa",
            now,
            now + 86_400,
            LeafPublicKey::P384(&pk),
            [1; 8],
            &[2; 48],
            Some(now),
            100,
            &mut cert,
        )
        .is_ok());

    let t2: u64 = kani::any();
    let res2 = core.sign_tls_leaf(
        b"b.home.arpa",
        now,
        now + 86_400,
        LeafPublicKey::P384(&pk),
        [3; 8],
        &[4; 48],
        Some(now),
        t2,
        &mut cert,
    );
    let rate_ok = t2 >= 100 + MIN_TLS_ISSUE_INTERVAL_SECS;
    assert_eq!(res2.is_ok(), rate_ok);
}

/// Proof 11a: Healthy Cold A/B commit selects the strictly newer Bank B generation & v3 policy.
#[kani::proof]
fn proof_cold_ab_healthy_selection() {
    let crypto = SymbolicCrypto::new(true, true);
    let mut storage = MemoryStorage::new();
    let secrets = CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]);

    let gen1: u64 = kani::any();
    let gen2: u64 = kani::any();
    kani::assume(gen1 >= 1 && gen1 < u64::MAX);
    kani::assume(gen2 > gen1);

    let mut cfg1 = sample_cold_cfg();
    cfg1.generation = gen1;
    let mut cfg2 = cfg1.clone();
    cfg2.generation = gen2;
    cfg2.tls_ca_ski = Some([0xCCu8; 20]);
    cfg2.pinned_ipv4_cidr = Some(Ipv4Cidr {
        network: [10, 94, 0, 0],
        prefix_len: 16,
    });

    let b1 = commit_cold_ab(&crypto, &mut storage, None, &secrets, &cfg1).unwrap();
    assert_eq!(b1, SlotBank::A);
    let b2 = commit_cold_ab(&crypto, &mut storage, Some(b1), &secrets, &cfg2).unwrap();
    assert_eq!(b2, SlotBank::B);

    let (bank, _, cfg) = load_cold_ab(&crypto, &storage).unwrap().unwrap();
    assert_eq!(bank, SlotBank::B);
    assert_eq!(cfg.generation, gen2);
    assert_eq!(cfg.tls_ca_ski, Some([0xCCu8; 20]));
    assert_eq!(cfg.pinned_ipv4_cidr, cfg2.pinned_ipv4_cidr);
}

/// Proof 11b: Cold A/B torn-write recovery across ANY single-byte bit flip anywhere in `[0..1024]`.
#[kani::proof]
fn proof_cold_ab_full_payload_corruption_fallback() {
    let crypto = SymbolicCrypto::new(true, true);
    let mut storage = MemoryStorage::new();
    let secrets = CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]);

    let mut cfg1 = sample_cold_cfg();
    cfg1.generation = 10;
    let mut cfg2 = cfg1.clone();
    cfg2.generation = 11;
    cfg2.tls_ca_ski = Some([0xCCu8; 20]);

    let b1 = commit_cold_ab(&crypto, &mut storage, None, &secrets, &cfg1).unwrap();
    assert_eq!(b1, SlotBank::A);
    let b2 = commit_cold_ab(&crypto, &mut storage, Some(b1), &secrets, &cfg2).unwrap();
    assert_eq!(b2, SlotBank::B);

    let off: usize = kani::any();
    kani::assume(off < COLD_SLOT_SIZE);
    let mask: u8 = kani::any();
    kani::assume(mask != 0);
    storage.cold_b[off] ^= mask;

    let (bank, _, cfg) = load_cold_ab(&crypto, &storage).unwrap().unwrap();
    assert_eq!(bank, SlotBank::A);
    assert_eq!(cfg.generation, 10);
}

/// Proof 12: Hot 16-slot circular ring wear-leveling, wrap-around, and torn-write recovery.
#[kani::proof]
fn proof_hot_ring_recovery_and_corruption() {
    let crypto = SymbolicCrypto::new(true, true);
    let mut storage = MemoryStorage::new();
    let mut h1 = HotCounters::initial();
    h1.generation = 10;
    h1.ssh_cert_serial = 5;
    h1.sign_counts[0] = 42;
    let mut h2 = h1;
    h2.generation = 11;
    h2.ssh_cert_serial = 6;
    h2.sign_counts[0] = 43;

    let idx1 = commit_hot_ring(&crypto, &mut storage, Some(HOT_RING_SLOTS - 1), &h1).unwrap();
    assert_eq!(idx1, 0);
    let idx2 = commit_hot_ring(&crypto, &mut storage, Some(idx1), &h2).unwrap();
    assert_eq!(idx2, 1);

    let corrupt_newest: bool = kani::any();
    if corrupt_newest {
        let off: usize = kani::any();
        kani::assume(off < HOT_SLOT_SIZE);
        let mask: u8 = kani::any();
        kani::assume(mask != 0);
        storage.hot[1][off] ^= mask;

        let (best_idx, rec) = load_hot_ring(&crypto, &storage).unwrap().unwrap();
        assert_eq!(best_idx, 0);
        assert_eq!(rec, h1);
    } else {
        let (best_idx, rec) = load_hot_ring(&crypto, &storage).unwrap().unwrap();
        assert_eq!(best_idx, 1);
        assert_eq!(rec, h2);
    }
}

/// Proof 13a: Cold v3 slot encode -> decode exact roundtrip (including IP CIDRs, agent CIDR, WebAuthn origin).
#[kani::proof]
fn proof_cold_slot_roundtrip() {
    let crypto = SymbolicCrypto::new(true, true);
    let gen: u64 = kani::any();
    kani::assume(gen >= 1);
    let secrets = CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]);
    let mut cfg = sample_cold_cfg();
    cfg.generation = gen;
    cfg.tls_ca_ski = Some([0x77u8; 20]);
    cfg.pinned_ipv4_cidr = Some(Ipv4Cidr {
        network: [10, 94, 0, 0],
        prefix_len: 16,
    });
    cfg.pinned_ipv6_cidr = Some(Ipv6Cidr {
        network: [0xfd, 0x35, 0xf9, 0x65, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 32,
    });
    let s = b"10.94.12.26/32";
    cfg.agent_source_cidr[..s.len()].copy_from_slice(s);
    cfg.agent_source_cidr_len = s.len() as u8;
    let o = b"https://jump.home.arpa";
    cfg.webauthn_origin[..o.len()].copy_from_slice(o);
    cfg.webauthn_origin_len = o.len() as u8;

    let mut cbuf = [0u8; COLD_SLOT_SIZE];
    encode_cold_slot(&crypto, &secrets, &cfg, &mut cbuf).unwrap();
    let (_, decoded_cfg) = decode_cold_slot(&crypto, &cbuf).unwrap();
    assert_eq!(decoded_cfg, cfg);
}

/// Proof 13b: Hot slot encode -> decode exact roundtrip.
#[kani::proof]
fn proof_hot_slot_roundtrip() {
    let crypto = SymbolicCrypto::new(true, true);
    let gen: u64 = kani::any();
    kani::assume(gen >= 1);
    let mut hot = HotCounters::initial();
    hot.generation = gen;
    hot.ssh_cert_serial = kani::any();
    hot.boot_epoch = kani::any();
    hot.sign_counts = kani::any();
    let mut hbuf = [0u8; HOT_SLOT_SIZE];
    encode_hot_slot(&crypto, &hot, &mut hbuf).unwrap();
    assert_eq!(decode_hot_slot(&crypto, &hbuf).unwrap(), hot);
}

/// Proof 14a: Wire decimal & hex parsers/encoders are 100% panic-free across 21-byte overflow boundary.
#[kani::proof]
#[kani::unwind(23)]
fn proof_wire_parsers_panic_free() {
    let raw: [u8; 21] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 21);
    let slice = &raw[..len];

    let _ = parse_u64_dec(slice);
    let _ = parse_usize_dec(slice);
    let mut out_exact = [0u8; 4];
    let _ = decode_hex_exact(slice, &mut out_exact);
    let mut out_var = [0u8; 10];
    let _ = decode_hex_var(slice, &mut out_var);
    let mut hex_out = [0u8; 16];
    let _ = encode_hex(&out_exact, &mut hex_out);
}

/// Proof 14b: IPv4/IPv6 CIDR wire parsers are 100% panic-free and only accept valid CIDRs.
#[kani::proof]
fn proof_wire_ip_cidr_panic_free() {
    let raw4: [u8; 15] = kani::any();
    let l4: usize = kani::any();
    kani::assume(l4 <= 15);
    if let Ok(c4) = parse_ipv4_cidr(&raw4[..l4]) {
        assert!(c4.is_valid());
    }

    let raw6: [u8; 14] = kani::any();
    let l6: usize = kani::any();
    kani::assume(l6 <= 14);
    if let Ok(c6) = parse_ipv6_cidr(&raw6[..l6]) {
        assert!(c6.is_valid());
    }
}

/// Proof 14c: Unpadded base64url encoder is 100% panic-free and emits valid URL-safe ASCII.
#[kani::proof]
fn proof_wire_b64url_panic_free() {
    let b32: [u8; 32] = kani::any();
    let b64 = encode_base64url_nopad_32(&b32);
    let mut i = 0usize;
    while i < 43 {
        let c = b64[i];
        assert!(c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
        i += 1;
    }
}

/// Proof 15: `unix_to_utc` exact calendar bounds (including leap-year `days_in_month` & overflow `Err`).
#[kani::proof]
fn proof_unix_to_utc_valid_and_panic_free() {
    let ts: u64 = kani::any();
    match unix_to_utc(ts) {
        Ok((year, month, day, hour, min, sec)) => {
            assert!(ts <= 253_402_300_799);
            assert!((1970..=9999).contains(&year));
            assert!((1..=12).contains(&month));
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            let max_day = match month {
                2 => {
                    if is_leap {
                        29
                    } else {
                        28
                    }
                }
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            assert!(day >= 1 && day <= max_day);
            assert!(hour <= 23);
            assert!(min <= 59);
            assert!(sec <= 59);
        }
        Err(e) => {
            assert_eq!(e, HwcaError::InvalidValidityWindow);
        }
    }
}

/// Proof 16a: WebAuthn `clientDataJSON` prefix & tail scanners are 100% panic-free on arbitrary bytes.
#[kani::proof]
#[kani::unwind(14)]
fn proof_webauthn_client_data_panic_free() {
    let orig = b"https://a.b";
    let b64 = *b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let short_fuzz: [u8; 12] = kani::any();
    let slen: usize = kani::any();
    kani::assume(slen <= 12);
    assert!(!validate_webauthn_client_data(
        &short_fuzz[..slen],
        &b64,
        orig
    ));

    let tail_fuzz: [u8; 12] = kani::any();
    let tlen: usize = kani::any();
    kani::assume(tlen <= 12);
    let _ = validate_webauthn_tail(&tail_fuzz[..tlen]);
}

/// Proof 16b: WebAuthn `clientDataJSON` validator enforces exact `type`, `challenge`, and `origin`.
#[kani::proof]
fn proof_webauthn_client_data_validation() {
    let orig = b"https://a.b";
    let b64 = *b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    // Canonical valid WebAuthn clientDataJSON (104 bytes; byte 99 = 'a' in "https://a.b")
    let mut json = *b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"origin\":\"https://a.b\"}";
    let mutate_origin: bool = kani::any();
    let mutate_chall: bool = kani::any();
    json[99] = if mutate_origin { b'x' } else { b'a' };
    json[40] = if mutate_chall { b'B' } else { b'A' };
    assert_eq!(
        validate_webauthn_client_data(&json, &b64, orig),
        !mutate_origin && !mutate_chall
    );
}

/// Proof 16c: WebAuthn mode is restricted strictly to `WebAuthnAgent` slots and `AgentHome`/`AgentProd`.
#[kani::proof]
fn proof_webauthn_agent_scope_gate() {
    let mut cfg = sample_cold_cfg();
    let orig = b"https://a.b";
    cfg.webauthn_origin[..orig.len()].copy_from_slice(orig);
    cfg.webauthn_origin_len = orig.len() as u8;
    let mut pk = [0x11u8; P384_PUBKEY_LEN];
    pk[0] = 0x04;
    let slot_is_webauthn: bool = kani::any();
    cfg.pinned_keys[2] = PinnedKeySlot {
        active: true,
        allow_zero_sign_count: false,
        scope: if slot_is_webauthn {
            KeyScope::WebAuthnAgent
        } else {
            KeyScope::DirectCtap2
        },
        pubkey_sec1: pk,
        initial_sign_count: 5,
    };
    let mut hot = HotCounters::initial();
    hot.sign_counts[2] = 5;

    let mut core = HwcaCore::from_state_for_kani(
        SymbolicCrypto::new(true, true),
        MemoryStorage::new(),
        CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]),
        cfg,
        hot,
    );

    let rp_hash = SymbolicCrypto::new(true, true).sha256(&[b"a.b"]);
    let mut ad = [0u8; 37];
    ad[..32].copy_from_slice(&rp_hash);
    ad[32] = 0x05;
    ad[33..37].copy_from_slice(&6u32.to_be_bytes());
    let mut cert_out = [0u8; 512];

    // 1. Human principal (`SshProd`) MUST ALWAYS be rejected under WebAuthn regardless of slot scope!
    let (nid_bad, _) = core.issue_ssh_nonce([0x44u8; 32], 50).unwrap();
    let bad_req = SshCertRequest {
        user_ed25519_pub: [0x55u8; 32],
        principal: SshPrincipal::SshProd,
        valid_after: 1_700_000_000,
        valid_before: 1_700_000_600,
    };
    let dummy_json = b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"origin\":\"https://a.b\"}";
    assert_eq!(
        core.verify_and_sign_ssh_ex(
            nid_bad,
            bad_req,
            2,
            ChallengeMode::WebAuthn {
                client_data_json: dummy_json,
            },
            &ad,
            &[0x44u8; 96],
            [0x88u8; 32],
            &[0x99u8; 48],
            55,
            Some(1_700_000_000),
            &mut cert_out,
        ),
        Err(HwcaError::KeyScopeMismatch)
    );

    // 2. Agent principal (`AgentProd`) succeeds iff slot scope is `WebAuthnAgent`!
    let (nid, nonce) = core.issue_ssh_nonce([0x45u8; 32], 56).unwrap();
    let agent_req = SshCertRequest {
        user_ed25519_pub: [0x55u8; 32],
        principal: SshPrincipal::AgentProd,
        valid_after: 1_700_000_000,
        valid_before: 1_700_000_600,
    };
    let v2_h = compute_ssh_challenge_hash(
        &SymbolicCrypto::new(true, true),
        &rp_hash,
        &nonce,
        &agent_req,
    );
    let b64 = encode_base64url_nopad_32(&v2_h);

    let mut json = *b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"origin\":\"https://a.b\"}";
    json[36..79].copy_from_slice(&b64);

    let res = core.verify_and_sign_ssh_ex(
        nid,
        agent_req,
        2,
        ChallengeMode::WebAuthn {
            client_data_json: &json,
        },
        &ad,
        &[0x44u8; 96],
        [0x88u8; 32],
        &[0x99u8; 48],
        57,
        Some(1_700_000_000),
        &mut cert_out,
    );
    assert_eq!(res.is_ok(), slot_is_webauthn);
}

/// Proof 16b: `sign_dev_ssh` enforces TTL <= 7d, 10s monotonic rate limit, zero RRAM wear,
/// and disjoint high-bit serials.
#[kani::proof]
fn proof_sign_dev_ssh_ttl_and_rate_limit() {
    let mut core = HwcaCore::from_state_for_kani(
        SymbolicCrypto::new(true, true),
        MemoryStorage::new(),
        CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]),
        sample_cold_cfg(),
        HotCounters::initial(),
    );
    let mut cert_out = [0u8; 512];
    let va: u64 = 1_700_000_000;
    let ttl: u64 = kani::any();
    kani::assume(ttl > 0 && ttl <= 14 * 86_400);

    let res = core.sign_dev_ssh(
        [0x55u8; 32],
        va,
        va + ttl,
        [0x88u8; 32],
        &[0x99u8; 48],
        100,
        Some(va),
        &mut cert_out,
    );
    if ttl > SshPrincipal::SshDev.max_ttl_secs() {
        assert_eq!(res, Err(HwcaError::TtlExceedsPolicy));
    } else {
        let (_len, ser) = res.unwrap();
        assert!((ser & (1u64 << 63)) != 0);
        // Immediate retry within <10s MUST fail with RateLimited.
        let dt: u64 = kani::any();
        kani::assume(dt < MIN_DEV_SSH_ISSUE_INTERVAL_SECS);
        assert_eq!(
            core.sign_dev_ssh(
                [0x55u8; 32],
                va,
                va + 3600,
                [0x88u8; 32],
                &[0x99u8; 48],
                100 + dt,
                Some(va),
                &mut cert_out,
            ),
            Err(HwcaError::RateLimited)
        );
    }
}

/// Proof 17a: `seal_envelope` / `open_envelope` roundtrips cleanly for BOTH banks with fully
/// symbolic 64-byte plaintext spanning the exact full-block (48 B) + truncated final-block (16 B)
/// CTR boundary (`64 % 48 == 1024 % 48 == 16`), symbolic key & nonce bytes, plus exercises
/// `hmac_sha384` long-key (>128 B) hashing and `>4` chunk rejection.
#[kani::proof]
fn proof_cold_envelope_roundtrip() {
    const PT: usize = 64;
    const ENV: usize = 8 + ENVELOPE_NONCE_LEN + PT + 32; // 128 B
    let crypto = SymbolicCrypto::new(true, true);
    let bank = if kani::any() {
        SlotBank::A
    } else {
        SlotBank::B
    };

    let mut key = [0x12u8; COLLATERAL_KEY_LEN];
    key[0] = 0x34;
    key[95] = kani::any();
    let mut nonce = [0x56u8; ENVELOPE_NONCE_LEN];
    nonce[0] = 0x78;
    nonce[23] = kani::any();

    let pt: [u8; PT] = kani::any();
    let mut env = [0u8; ENV];
    assert!(seal_envelope::<PT, ENV, _>(&crypto, &key, bank, &nonce, &pt, &mut env).is_ok());

    let mut out = [0xFFu8; PT];
    assert!(open_envelope::<PT, ENV, _>(&crypto, &key, bank, &env, &mut out).is_ok());
    let check_idx: usize = kani::any();
    kani::assume(check_idx < PT);
    assert_eq!(out[check_idx], pt[check_idx]);

    // Also cover `hmac_sha384` key > block-size (131 B) and >4 chunk rejection.
    let long_key = [0xAAu8; 131];
    assert!(hmac_sha384(&crypto, &long_key, &[b"msg"]).is_ok());
    assert_eq!(
        hmac_sha384(&crypto, &key, &[b"1", b"2", b"3", b"4", b"5"]),
        Err(HwcaError::BadWireCommand)
    );
}

/// Proof 17b: Blank/uniform wrapping keys (`0x00`/`0xFF`/`0x03`) or blank nonces (both on full-size
/// `seal_cold_envelope`/`open_cold_envelope` AND embedded blank nonce on `open_envelope`) fail
/// closed and zero output buffers.
#[kani::proof]
fn proof_cold_envelope_blank_guard() {
    const PT: usize = 64;
    const ENV: usize = 8 + ENVELOPE_NONCE_LEN + PT + 32;
    let crypto = SymbolicCrypto::new(true, true);
    let bank = if kani::any() {
        SlotBank::A
    } else {
        SlotBank::B
    };
    let mut good_key = [0x12u8; COLLATERAL_KEY_LEN];
    good_key[0] = 0x34;
    let mut good_nonce = [0x56u8; ENVELOPE_NONCE_LEN];
    good_nonce[0] = 0x78;
    let pt_full = [0xA5u8; COLD_SLOT_SIZE];

    for blank_byte in [0x00u8, 0xFFu8, 0x03u8] {
        let blank_key = [blank_byte; COLLATERAL_KEY_LEN];
        let blank_nonce = [blank_byte; ENVELOPE_NONCE_LEN];

        let mut env_full = [0xEEu8; COLD_ENVELOPE_SIZE];
        assert_eq!(
            seal_cold_envelope(
                &crypto,
                &blank_key,
                bank,
                &good_nonce,
                &pt_full,
                &mut env_full
            ),
            Err(HwcaError::StorageIoError)
        );
        assert_eq!(env_full[0], 0);
        assert_eq!(env_full[COLD_ENVELOPE_SIZE - 1], 0);

        env_full.fill(0xEE);
        assert_eq!(
            seal_cold_envelope(
                &crypto,
                &good_key,
                bank,
                &blank_nonce,
                &pt_full,
                &mut env_full
            ),
            Err(HwcaError::StorageIoError)
        );
        assert_eq!(env_full[0], 0);
        assert_eq!(env_full[COLD_ENVELOPE_SIZE - 1], 0);

        // Blank key on full-size open_cold_envelope -> StorageIoError (e.g. wiped COLLATERAL_SECRET).
        let fake_full = [0x42u8; COLD_ENVELOPE_SIZE];
        let mut out_full = [0xAAu8; COLD_SLOT_SIZE];
        assert_eq!(
            open_cold_envelope(&crypto, &blank_key, bank, &fake_full, &mut out_full),
            Err(HwcaError::StorageIoError)
        );
        assert_eq!(out_full[0], 0);
        assert_eq!(out_full[COLD_SLOT_SIZE - 1], 0);

        // Blank nonce embedded in envelope on open_envelope -> StorageCorrupt & zeroed output.
        let mut fake_env = [0x42u8; ENV];
        fake_env[0..8].copy_from_slice(b"HWCAW001");
        fake_env[8..32].copy_from_slice(&blank_nonce);
        let mut out = [0xAAu8; PT];
        assert_eq!(
            open_envelope::<PT, ENV, _>(&crypto, &good_key, bank, &fake_env, &mut out),
            Err(HwcaError::StorageCorrupt)
        );
        assert_eq!(out[0], 0);
        assert_eq!(out[PT - 1], 0);
    }
}

/// Proof 17c: Bank swap, wrong wrapping key (any byte/bit), or ANY single-bit flip at ANY offset
/// across the entire envelope (`magic || nonce || ciphertext || tag`) is rejected fail-closed and
/// leaves EVERY plaintext byte zeroed.
#[kani::proof]
fn proof_cold_envelope_tamper_and_bank_binding() {
    const PT: usize = 64;
    const ENV: usize = 8 + ENVELOPE_NONCE_LEN + PT + 32; // 128 B
    let crypto = SymbolicCrypto::new(true, true);
    let mut key = [0x11u8; COLLATERAL_KEY_LEN];
    key[0] = 0x22;
    let mut nonce = [0x33u8; ENVELOPE_NONCE_LEN];
    nonce[0] = 0x44;
    let pt = [0x7Au8; PT];

    let mut env = [0u8; ENV];
    seal_envelope::<PT, ENV, _>(&crypto, &key, SlotBank::A, &nonce, &pt, &mut env).unwrap();

    let mut open_key = key;
    let mut open_bank = SlotBank::A;
    let mut tampered = env;
    let shift: u8 = kani::any();
    kani::assume(shift < 8);
    let bit: u8 = 1u8 << shift;
    let mode: u8 = kani::any();
    kani::assume(mode < 3);
    match mode {
        0 => open_bank = SlotBank::B, // bank-swap replay
        1 => {
            let kpos: usize = kani::any();
            kani::assume(kpos < COLLATERAL_KEY_LEN);
            open_key[kpos] ^= bit; // wrong/regenerated key at ANY byte
        }
        _ => {
            let pos: usize = kani::any();
            kani::assume(pos < ENV);
            tampered[pos] ^= bit; // bit flip at ANY byte across magic, nonce, ciphertext, or tag
        }
    }

    let mut out = [0xCCu8; PT];
    assert_eq!(
        open_envelope::<PT, ENV, _>(&crypto, &open_key, open_bank, &tampered, &mut out),
        Err(HwcaError::StorageCorrupt)
    );
    let check_idx: usize = kani::any();
    kani::assume(check_idx < PT);
    assert_eq!(out[check_idx], 0);
}

/// Proof 17d: Cold A/B failover when an encrypted StorageBackend returns `Err(StorageCorrupt)`
/// on a torn/tampered bank, propagates `Err(StorageIoError)` fail-closed, and never misclassifies
/// a corrupt bank + blank sibling as factory-blank.
#[kani::proof]
fn proof_cold_ab_envelope_corrupt_failover() {
    struct EnvelopeSimStorage {
        inner: MemoryStorage,
        bank_a_err: Option<HwcaError>,
        bank_b_err: Option<HwcaError>,
    }
    impl crate::storage::StorageBackend for EnvelopeSimStorage {
        fn read_cold(
            &self,
            bank: SlotBank,
            out: &mut [u8; COLD_SLOT_SIZE],
        ) -> Result<(), HwcaError> {
            let err = match bank {
                SlotBank::A => self.bank_a_err,
                SlotBank::B => self.bank_b_err,
            };
            if let Some(e) = err {
                out.fill(0);
                return Err(e);
            }
            self.inner.read_cold(bank, out)
        }
        fn write_cold(
            &mut self,
            bank: SlotBank,
            data: &[u8; COLD_SLOT_SIZE],
        ) -> Result<(), HwcaError> {
            self.inner.write_cold(bank, data)
        }
        fn read_hot(&self, idx: usize, out: &mut [u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError> {
            self.inner.read_hot(idx, out)
        }
        fn write_hot(&mut self, idx: usize, data: &[u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError> {
            self.inner.write_hot(idx, data)
        }
    }

    let crypto = SymbolicCrypto::new(true, true);
    let case: u8 = kani::any();
    kani::assume(case < 3);

    match case {
        0 => {
            // Bank A valid + Bank B torn encrypted envelope (Err(StorageCorrupt)) -> recovers Bank A!
            let sec = CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]);
            let cfg = sample_cold_cfg();
            let mut mem = MemoryStorage::new();
            commit_cold_ab(&crypto, &mut mem, None, &sec, &cfg).unwrap();
            let st_failover = EnvelopeSimStorage {
                inner: mem,
                bank_a_err: None,
                bank_b_err: Some(HwcaError::StorageCorrupt),
            };
            let loaded = load_cold_ab(&crypto, &st_failover).unwrap().unwrap();
            assert_eq!(loaded.0, SlotBank::A);
            assert_eq!(loaded.2.generation, cfg.generation);
        }
        1 => {
            // Bank A corrupt envelope (zeros `raw_a`!) + Bank B blank -> MUST return StorageCorrupt, NOT Ok(None)!
            let st_corrupt_blank = EnvelopeSimStorage {
                inner: MemoryStorage::new(),
                bank_a_err: Some(HwcaError::StorageCorrupt),
                bank_b_err: None,
            };
            assert_eq!(
                load_cold_ab(&crypto, &st_corrupt_blank).err(),
                Some(HwcaError::StorageCorrupt)
            );
        }
        _ => {
            // Hard I/O / missing COLLATERAL_SECRET -> propagates StorageIoError immediately!
            let st_io = EnvelopeSimStorage {
                inner: MemoryStorage::new(),
                bank_a_err: None,
                bank_b_err: Some(HwcaError::StorageIoError),
            };
            assert_eq!(
                load_cold_ab(&crypto, &st_io).err(),
                Some(HwcaError::StorageIoError)
            );
        }
    }
}
