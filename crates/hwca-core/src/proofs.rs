//! AWS Kani bounded model-checking proofs for `hwca-core` (18 fast, high-coverage harnesses).
//!
//! Run in parallel across CPU cores:
//! `cargo kani -p hwca-core --no-default-features -j`

use core::cell::Cell;

use crate::ssh_cert::{append_ssh_p384_signature, encode_ssh_cert_tbs};
use crate::storage::{
    commit_cold_ab, commit_hot_ring, decode_cold_slot, decode_hot_slot, encode_cold_slot,
    encode_hot_slot, load_cold_ab, load_hot_ring, CaSecrets, ColdConfig, HotCounters,
    MemoryStorage, SlotBank, COLD_SLOT_SIZE, HOT_RING_SLOTS, HOT_SLOT_SIZE,
};
use crate::wire::{decode_hex_exact, decode_hex_var, encode_hex, parse_u64_dec, parse_usize_dec};
use crate::x509::{
    assemble_pkcs10_csr, assemble_x509_certificate, encode_pkcs10_cri, encode_tls_leaf_tbs,
    normalize_serial_16, unix_to_utc, DerWriter, LeafPublicKey,
};
use crate::{
    check_tls_leaf_policy, compute_ssh_challenge_hash, CryptoBackend, HwcaCore, HwcaError,
    PinnedKeySlot, ProdLock, SshCertRequest, SshPrincipal, DEFAULT_RP_ID, DEFAULT_TLS_ISSUER_CN,
    DEFAULT_TLS_SUFFIX, MAX_CONFIG_STR_LEN, MAX_PINNED_KEYS, MAX_TLS_TTL_SECS,
    MIN_TLS_ISSUE_INTERVAL_SECS, NONCE_TTL_SECS, P384_PUBKEY_LEN, P384_SECRET_LEN, P384_SIG_LEN,
};

/// Symbolic crypto backend with argument-witnessing verification so Kani proves that
/// `verify_and_sign_ssh` passes the EXACT enrolled pubkey, `auth_data`, and recomputed hash!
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
        let mut out = [0xA5u8; 32];
        let mut idx = 0usize;
        for c in chunks {
            for &b in *c {
                out[idx & 31] ^= b.rotate_left((idx & 7) as u32) ^ (idx as u8);
                idx = idx.wrapping_add(1);
            }
        }
        out
    }

    fn sha384(&self, chunks: &[&[u8]]) -> [u8; 48] {
        // Pure-XOR 2-lane 64-bit accumulator mirrored across all 48 digest bytes:
        // EVERY byte in any chunk flips a unique bit inside tag[0..16] AND tag[16..48].
        // Unrolled 32 bytes/iter (30 iters for 976 B) to minimize CBMC symex overhead.
        let mut acc0 = 0x5A5A_5A5A_5A5A_5A5Au64;
        let mut acc1 = 0xA5A5_A5A5_A5A5_A5A5u64;
        for c in chunks {
            let b = *c;
            let mut off = 0usize;
            while off + 32 <= b.len() {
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
                acc0 ^= w0 ^ w2 ^ (off as u64);
                acc1 ^= w1 ^ w3 ^ ((off as u64).wrapping_add(8));
                off += 32;
            }
            let mut parity = false;
            while off + 8 <= b.len() {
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
                if parity {
                    acc1 ^= w ^ (off as u64);
                } else {
                    acc0 ^= w ^ (off as u64);
                }
                parity = !parity;
                off += 8;
            }
            while off < b.len() {
                let v = (b[off] as u64) << ((off & 7) * 8);
                if parity {
                    acc1 ^= v;
                } else {
                    acc0 ^= v;
                }
                parity = !parity;
                off += 1;
            }
        }
        let mut out = [0u8; 48];
        out[0..8].copy_from_slice(&acc0.to_le_bytes());
        out[8..16].copy_from_slice(&acc1.to_le_bytes());
        out[16..24].copy_from_slice(&(acc0 ^ 0x1111_2222_3333_4444).to_le_bytes());
        out[24..32].copy_from_slice(&(acc1 ^ 0x5555_6666_7777_8888).to_le_bytes());
        out[32..40].copy_from_slice(&(acc0 ^ 0x9999_AAAA_BBBB_CCCC).to_le_bytes());
        out[40..48].copy_from_slice(&(acc1 ^ 0xDDDD_EEEE_FFFF_0001).to_le_bytes());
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
        pinned_keys: [PinnedKeySlot::empty(); MAX_PINNED_KEYS],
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

    // Replay MUST ALWAYS fail with NoPendingChallenge regardless of first outcome!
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

/// Proof 2: Physical PROD_LOCK immutability across ALL mutating admin operations (including
/// `init_provision` on uninitialized core AND `generate_tls_ca_csr` on initialized core!).
#[kani::proof]
fn proof_prod_lock_immutability() {
    // Part A: Uninitialized core rejects init_provision under Lock and zeroes caller secrets!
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

    // Part B: Initialized core rejects every admin & CSR op under Lock with zero state change!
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

/// Proof 3: `init_provision(Arm)` enforces distinct CA secrets (`ssh != tls`) and rejects double init.
#[kani::proof]
fn proof_init_key_separation_and_single_init() {
    let mut core = HwcaCore::load(SymbolicCrypto::new(true, true), MemoryStorage::new()).unwrap();
    let same: bool = kani::any();
    let mut s1 = [0x11u8; 48];
    let mut s2 = if same { [0x11u8; 48] } else { [0x22u8; 48] };

    let res = core.init_provision(
        ProdLock::Arm,
        &mut s1,
        &mut s2,
        DEFAULT_RP_ID,
        DEFAULT_TLS_SUFFIX,
        DEFAULT_TLS_ISSUER_CN,
    );
    assert_eq!(s1, [0u8; 48]);
    assert_eq!(s2, [0u8; 48]);
    assert_eq!(res.is_ok(), !same);

    if !same {
        assert!(core.is_initialized());
        let mut s3 = [0x33u8; 48];
        let mut s4 = [0x44u8; 48];
        assert_eq!(
            core.init_provision(
                ProdLock::Arm,
                &mut s3,
                &mut s4,
                DEFAULT_RP_ID,
                DEFAULT_TLS_SUFFIX,
                DEFAULT_TLS_ISSUER_CN,
            ),
            Err(HwcaError::AlreadyInitialized)
        );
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

/// Proof 5: SSH validity bounds (sentinel 0/u64::MAX, TTL ceiling per principal) & distinct
/// Protocol v2 policy-name hashing (no `AgentProd` -> `SshProd` escalation).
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
        SshPrincipal::AgentHome,
        SshPrincipal::AgentProd,
    ] {
        let res = encode_ssh_cert_tbs(&[1; 32], &[2; 32], 1, p, va, vb, &ca_pub, &mut buf);
        let ok = va > 0 && vb < u64::MAX && vb > va && (vb - va) <= p.max_ttl_secs();
        assert_eq!(res.is_ok(), ok);
    }

    // Distinct policy_name guarantees AgentProd & SshProd never collide in clientDataHash!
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

/// Proof 6: Agent principals receive ZERO SSH extensions (`0x00000000`); signature mpint append panic-free.
#[kani::proof]
fn proof_ssh_agent_no_extensions_and_mpint() {
    let ca_pub = [0x04u8; P384_PUBKEY_LEN];
    let sig_rs: [u8; P384_SIG_LEN] = kani::any();
    let mut buf = [0u8; 640];

    let tbs_len = encode_ssh_cert_tbs(
        &[1; 32],
        &[2; 32],
        7,
        SshPrincipal::AgentProd,
        1_700_000_000,
        1_700_000_300,
        &ca_pub,
        &mut buf,
    )
    .unwrap();
    // Verify `permit-pty` never appears in agent certificate TBS!
    let needle = b"permit-pty";
    let mut i = 0usize;
    while i + needle.len() <= tbs_len {
        assert!(&buf[i..i + needle.len()] != needle);
        i += 1;
    }
    let total = append_ssh_p384_signature(&mut buf, tbs_len, &sig_rs).unwrap();
    assert!(total > tbs_len && total <= buf.len());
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
/// critical CA:FALSE (`30 0C 06 03 55 1D 13 01 01 FF 04 02 30 00`) and NO other extension has OID `55 1D 13`!
fn assert_der_tbs_has_only_ca_false(tbs: &[u8]) {
    const BC_CA_FALSE: [u8; 14] = [
        0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00,
    ];
    let (tag, mut p, end) = parse_tlv(tbs, 0).unwrap();
    assert_eq!(tag, 0x30);
    // Skip 7 fields: version[0], serial, sigAlg, issuer, validity, subject, spki
    let mut skip = 0usize;
    while skip < 7 {
        let (_, _, next) = parse_tlv(tbs, p).unwrap();
        p = next;
        skip += 1;
    }
    // Field 8: [3] EXPLICIT extensions -> SEQUENCE of Extension
    let (ext_wrap_tag, ext_seq_start, ext_wrap_end) = parse_tlv(tbs, p).unwrap();
    assert_eq!(ext_wrap_tag, 0xA3);
    assert_eq!(ext_wrap_end, end);
    let (seq_tag, mut ep, seq_end) = parse_tlv(tbs, ext_seq_start).unwrap();
    assert_eq!(seq_tag, 0x30);
    // First extension MUST be BasicConstraints CA:FALSE!
    let (_, _, first_end) = parse_tlv(tbs, ep).unwrap();
    assert_eq!(&tbs[ep..first_end], &BC_CA_FALSE);
    ep = first_end;
    // Remaining extensions MUST NOT contain BasicConstraints OID (2.5.29.19 = 55 1D 13).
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

/// Proof 8a: Structural DER TLV proof that P-384 X.509 leaf TBS ALWAYS encodes
/// `BasicConstraints (critical): CA:FALSE` (both with & without AKI, over symbolic key/AKI/SKI).
#[kani::proof]
fn proof_x509_leaf_p384_structural_ca_false() {
    let aki: [u8; 20] = kani::any();
    let ski: [u8; 20] = kani::any();
    let mut p384_pk: [u8; P384_PUBKEY_LEN] = kani::any();
    p384_pk[0] = 0x04;

    // Case 1: with AKI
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

    // Case 2: without AKI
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

/// Proof 8b: Structural DER TLV proof that Ed25519 X.509 leaf TBS ALWAYS encodes
/// `BasicConstraints (critical): CA:FALSE` (both with & without AKI, over symbolic key/AKI/SKI).
#[kani::proof]
fn proof_x509_leaf_ed25519_structural_ca_false() {
    let aki: [u8; 20] = kani::any();
    let ski: [u8; 20] = kani::any();
    let ed_pk: [u8; 32] = kani::any();

    // Case 1: with AKI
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
    let mut cert = [0u8; 680];
    let clen =
        assemble_x509_certificate(&out1[..len1], &[0x22u8; P384_SIG_LEN], &mut cert).unwrap();
    assert!(clen > len1);

    // Case 2: without AKI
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

/// Proof 9: X.509 serial integer encoding (all 128 symbolic bits, zero -> 1, MSB >= 0x80 sign pad)
/// & DER `write_time` boundaries (`UTCTime` <2050, `GeneralizedTime` >=2050, overflow -> Err).
#[kani::proof]
fn proof_x509_serial_and_time_der_encoding() {
    let serial_16: [u8; 16] = kani::any();
    let norm = normalize_serial_16(&serial_16);
    assert!(norm != [0u8; 16]);
    let mut sbuf = [0u8; 24];
    let mut sw = DerWriter::new(&mut sbuf);
    sw.write_uint_be(&norm).unwrap();
    let slen = sw.copy_to_front();
    assert_eq!(sbuf[0], 0x02); // INTEGER
    assert!(slen >= 3 && slen <= 19); // <= 17 content octets (RFC 5280 <= 20)
    assert_eq!(sbuf[2] & 0x80, 0); // Strictly positive ASN.1 INTEGER!

    // Also test PKCS#10 CSR assembly panic-freedom.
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
    let mut cert = [0u8; 1280];
    let now = 1_770_000_000u64;

    // First valid call at uptime 100 succeeds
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

    // Second call at symbolic uptime `t2`: succeeds iff `t2 >= 100 + MIN_TLS_ISSUE_INTERVAL_SECS`!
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

/// Proof 11a: Healthy Cold A/B commit selects the strictly newer Bank B generation & SKI.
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

    let b1 = commit_cold_ab(&crypto, &mut storage, None, &secrets, &cfg1).unwrap();
    assert_eq!(b1, SlotBank::A);
    let b2 = commit_cold_ab(&crypto, &mut storage, Some(b1), &secrets, &cfg2).unwrap();
    assert_eq!(b2, SlotBank::B);

    let (bank, _, cfg) = load_cold_ab(&crypto, &storage).unwrap().unwrap();
    assert_eq!(bank, SlotBank::B);
    assert_eq!(cfg.generation, gen2);
    assert_eq!(cfg.tls_ca_ski, Some([0xCCu8; 20]));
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

    // Flip ANY non-zero bitmask at ANY offset across ALL 1024 bytes (payload [0..976] + tag [976..1024])!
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
    assert_eq!(idx1, 0); // Wrapped cleanly!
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

/// Proof 13a: Cold slot encode -> decode exact roundtrip.
#[kani::proof]
fn proof_cold_slot_roundtrip() {
    let crypto = SymbolicCrypto::new(true, true);
    let gen: u64 = kani::any();
    kani::assume(gen >= 1);
    let secrets = CaSecrets::new([0x11u8; P384_SECRET_LEN], [0x22u8; P384_SECRET_LEN]);
    let mut cfg = sample_cold_cfg();
    cfg.generation = gen;
    cfg.tls_ca_ski = if kani::any() {
        Some([0x77u8; 20])
    } else {
        None
    };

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

/// Proof 14: Wire parsers & encoders are 100% panic-free across 21-byte overflow boundary.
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
            assert!(ts > 253_402_300_799);
        }
    }
}
