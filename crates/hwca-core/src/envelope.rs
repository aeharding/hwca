//! Hardware-secret-bound authenticated storage envelope (`HWCAW001`) for `hwca-core`.
//!
//! Protects Cold A/B CA key banks (`1024` bytes each) at rest against physical flash/RRAM
//! extraction using a hardware-managed wrapping secret (e.g., Baochip-1x `COLLATERAL_SECRET`,
//! 96 bytes in ACRAM slots `261..263`, which factory `boot0` automatically wipes before any
//! unauthorized or foreign-signed `boot1`/`alt-boot1` executes).
//!
//! Design (`#![no_std]`, `#![forbid(unsafe_code)]`, zero extra crypto crates):
//! - **RFC 2104 `HMAC-SHA384`** over `CryptoBackend::sha384` for key derivation and MAC.
//! - **Per-write 192-bit random nonce** (`ENVELOPE_NONCE_LEN = 24` bytes from hardware TRNG).
//! - **Domain-separated subkeys** per bank (`A` vs `B`) and nonce (`enc_key`, `mac_key`).
//! - **Encrypt-then-MAC:** Fixed-length domain-separated `SHA-384`-CTR stream encryption +
//!   256-bit truncated `HMAC-SHA384` tag authenticating `magic || bank_id || nonce || ciphertext`
//!   (verified in constant time BEFORE decrypting).
//! - **Layout (`COLD_ENVELOPE_SIZE = 1088` bytes = 34 × 32 B RRAM-aligned):**
//!   - `[0..8]`       Magic `b"HWCAW001"`
//!   - `[8..32]`      Nonce (`24` bytes)
//!   - `[32..1056]`   Ciphertext (`1024` bytes)
//!   - `[1056..1088]` Authentication tag (`32` bytes)
//! - **Fail-closed:** Rejects blank/uniform (`0x00`/`0xFF`/`0x03`) wrapping keys or nonces,
//!   zeroes plaintext output on any error, and zeroizes all intermediate keystream/key buffers.

use crate::storage::{is_blank_bytes, SlotBank, COLD_SLOT_SIZE};
use crate::{ct_eq_bytes, zeroize_bytes, CryptoBackend, HwcaError};

/// Hardware wrapping secret length (96 bytes = 3 × 32 B Baochip-1x `COLLATERAL_SECRET` slots).
pub const COLLATERAL_KEY_LEN: usize = 96;

/// Random nonce length per envelope write (192 bits).
pub const ENVELOPE_NONCE_LEN: usize = 24;

/// Truncated `HMAC-SHA384` authentication tag length (256 bits).
pub const ENVELOPE_TAG_LEN: usize = 32;

/// Total serialized envelope size (`8 + 24 + 1024 + 32 = 1088` bytes, strictly 32-byte aligned).
pub const COLD_ENVELOPE_SIZE: usize = 8 + ENVELOPE_NONCE_LEN + COLD_SLOT_SIZE + ENVELOPE_TAG_LEN;

const ENVELOPE_MAGIC: &[u8; 8] = b"HWCAW001";
const SHA384_BLOCK_LEN: usize = 128;
const SHA384_OUT_LEN: usize = 48;
const DOMAIN_ENC: &[u8] = b"hwca-wrap-v1-enc";
const DOMAIN_MAC: &[u8] = b"hwca-wrap-v1-mac";
const DOMAIN_CTR: &[u8] = b"hwca-wrap-v1-ctr";

#[inline]
const fn bank_id_byte(bank: SlotBank) -> u8 {
    match bank {
        SlotBank::A => 0x00,
        SlotBank::B => 0x01,
    }
}

fn hmac_pads<C: CryptoBackend>(
    crypto: &C,
    key: &[u8],
) -> ([u8; SHA384_BLOCK_LEN], [u8; SHA384_BLOCK_LEN]) {
    let mut k_block = [0u8; SHA384_BLOCK_LEN];
    if key.len() > SHA384_BLOCK_LEN {
        let mut kh = crypto.sha384(&[key]);
        k_block[..SHA384_OUT_LEN].copy_from_slice(&kh);
        zeroize_bytes(&mut kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; SHA384_BLOCK_LEN];
    let mut opad = [0u8; SHA384_BLOCK_LEN];
    let (k_words, _) = k_block.as_chunks::<8>();
    let (ip_words, _) = ipad.as_chunks_mut::<8>();
    let (op_words, _) = opad.as_chunks_mut::<8>();
    let mut i = 0usize;
    while i < 16 {
        let kw = u64::from_ne_bytes(k_words[i]);
        ip_words[i] = (kw ^ 0x3636_3636_3636_3636u64).to_ne_bytes();
        op_words[i] = (kw ^ 0x5c5c_5c5c_5c5c_5c5cu64).to_ne_bytes();
        i += 1;
    }
    zeroize_bytes(&mut k_block);
    (ipad, opad)
}

/// Textbook RFC 2104 `HMAC-SHA384` built over `CryptoBackend::sha384`.
///
/// Explicitly rejects `chunks.len() > 4` instead of silently truncating trailing message chunks.
pub fn hmac_sha384<C: CryptoBackend>(
    crypto: &C,
    key: &[u8],
    chunks: &[&[u8]],
) -> Result<[u8; 48], HwcaError> {
    if chunks.len() > 4 {
        return Err(HwcaError::BadWireCommand);
    }
    let (mut ipad, mut opad) = hmac_pads(crypto, key);
    let mut inner = match chunks {
        [] => crypto.sha384(&[&ipad]),
        [a] => crypto.sha384(&[&ipad, a]),
        [a, b] => crypto.sha384(&[&ipad, a, b]),
        [a, b, c] => crypto.sha384(&[&ipad, a, b, c]),
        [a, b, c, d] => crypto.sha384(&[&ipad, a, b, c, d]),
        _ => unreachable!(),
    };
    let outer = crypto.sha384(&[&opad, &inner]);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner);
    Ok(outer)
}

fn hmac_sha384_3<C: CryptoBackend>(
    crypto: &C,
    key: &[u8],
    a: &[u8],
    b: &[u8],
    c: &[u8],
) -> [u8; 48] {
    let (mut ipad, mut opad) = hmac_pads(crypto, key);
    let mut inner = crypto.sha384(&[&ipad, a, b, c]);
    let outer = crypto.sha384(&[&opad, &inner]);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner);
    outer
}

fn hmac_sha384_4<C: CryptoBackend>(
    crypto: &C,
    key: &[u8],
    a: &[u8],
    b: &[u8],
    c: &[u8],
    d: &[u8],
) -> [u8; 48] {
    let (mut ipad, mut opad) = hmac_pads(crypto, key);
    let mut inner = crypto.sha384(&[&ipad, a, b, c, d]);
    let outer = crypto.sha384(&[&opad, &inner]);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner);
    outer
}

fn derive_subkeys<C: CryptoBackend>(
    crypto: &C,
    wrapping_key: &[u8; COLLATERAL_KEY_LEN],
    bank: SlotBank,
    nonce: &[u8; ENVELOPE_NONCE_LEN],
) -> ([u8; SHA384_OUT_LEN], [u8; SHA384_OUT_LEN]) {
    let bank_b = [bank_id_byte(bank)];
    let enc_key = hmac_sha384_3(crypto, wrapping_key, DOMAIN_ENC, &bank_b, nonce);
    let mac_key = hmac_sha384_3(crypto, wrapping_key, DOMAIN_MAC, &bank_b, nonce);
    (enc_key, mac_key)
}

fn xor_keystream<const PT_LEN: usize, C: CryptoBackend>(
    crypto: &C,
    enc_key: &[u8; SHA384_OUT_LEN],
    input: &[u8; PT_LEN],
    output: &mut [u8; PT_LEN],
) {
    let ctr_blocks = PT_LEN.div_ceil(SHA384_OUT_LEN);
    let mut blk = 0usize;
    while blk < ctr_blocks {
        let ctr = (blk as u32).to_le_bytes();
        // Fixed-length 68-byte input (16 B domain || 48 B HMAC-derived enc_key || 4 B counter):
        // immune to length-extension, fast on RV32 and clean to formally verify.
        let mut ks = crypto.sha384(&[DOMAIN_CTR, enc_key, &ctr]);
        let start = blk * SHA384_OUT_LEN;
        let remain = PT_LEN - start;
        let n = if remain < SHA384_OUT_LEN {
            remain
        } else {
            SHA384_OUT_LEN
        };
        let mut j = 0usize;
        while j + 8 <= n {
            let s = start + j;
            let iw = u64::from_ne_bytes([
                input[s],
                input[s + 1],
                input[s + 2],
                input[s + 3],
                input[s + 4],
                input[s + 5],
                input[s + 6],
                input[s + 7],
            ]);
            let kw = u64::from_ne_bytes([
                ks[j],
                ks[j + 1],
                ks[j + 2],
                ks[j + 3],
                ks[j + 4],
                ks[j + 5],
                ks[j + 6],
                ks[j + 7],
            ]);
            let x = (iw ^ kw).to_ne_bytes();
            output[s] = x[0];
            output[s + 1] = x[1];
            output[s + 2] = x[2];
            output[s + 3] = x[3];
            output[s + 4] = x[4];
            output[s + 5] = x[5];
            output[s + 6] = x[6];
            output[s + 7] = x[7];
            j += 8;
        }
        while j < n {
            output[start + j] = input[start + j] ^ ks[j];
            j += 1;
        }
        zeroize_bytes(&mut ks);
        blk += 1;
    }
}

/// Core const-generic Encrypt-then-MAC envelope sealer shared by `seal_cold_envelope` (`1024 -> 1088`)
/// and bounded formal verification harnesses (e.g. `64 -> 128`, exercising the exact same full-block
/// + 16-byte truncated final-block CTR boundary).
pub(crate) fn seal_envelope<const PT_LEN: usize, const ENV_LEN: usize, C: CryptoBackend>(
    crypto: &C,
    wrapping_key: &[u8; COLLATERAL_KEY_LEN],
    bank: SlotBank,
    nonce: &[u8; ENVELOPE_NONCE_LEN],
    plaintext: &[u8; PT_LEN],
    out: &mut [u8; ENV_LEN],
) -> Result<(), HwcaError> {
    const {
        assert!(ENV_LEN == 8 + ENVELOPE_NONCE_LEN + PT_LEN + ENVELOPE_TAG_LEN);
    }
    if is_blank_bytes(wrapping_key) || is_blank_bytes(nonce) {
        zeroize_bytes(out);
        return Err(HwcaError::StorageIoError);
    }

    let (mut enc_key, mut mac_key) = derive_subkeys(crypto, wrapping_key, bank, nonce);
    out[0..8].copy_from_slice(ENVELOPE_MAGIC);
    out[8..32].copy_from_slice(nonce);

    // Encrypt directly into `out[32..32 + PT_LEN]` (saves 1 KiB of bare-metal stack).
    let ct_out: &mut [u8; PT_LEN] = (&mut out[32..32 + PT_LEN])
        .try_into()
        .map_err(|_| HwcaError::StorageIoError)?;
    xor_keystream(crypto, &enc_key, plaintext, ct_out);

    let bank_b = [bank_id_byte(bank)];
    let mut full_tag = hmac_sha384_4(
        crypto,
        &mac_key,
        ENVELOPE_MAGIC,
        &bank_b,
        nonce,
        &out[32..32 + PT_LEN],
    );
    out[32 + PT_LEN..ENV_LEN].copy_from_slice(&full_tag[..ENVELOPE_TAG_LEN]);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut full_tag);
    Ok(())
}

/// Core const-generic Encrypt-then-MAC envelope opener shared by `open_cold_envelope` (`1088 -> 1024`).
///
/// Always verifies the HMAC-SHA384 authentication tag in constant time BEFORE decrypting,
/// and zeroes `out` on any failure.
pub(crate) fn open_envelope<const PT_LEN: usize, const ENV_LEN: usize, C: CryptoBackend>(
    crypto: &C,
    wrapping_key: &[u8; COLLATERAL_KEY_LEN],
    bank: SlotBank,
    envelope: &[u8; ENV_LEN],
    out: &mut [u8; PT_LEN],
) -> Result<(), HwcaError> {
    const {
        assert!(ENV_LEN == 8 + ENVELOPE_NONCE_LEN + PT_LEN + ENVELOPE_TAG_LEN);
    }
    zeroize_bytes(out);
    if is_blank_bytes(wrapping_key) {
        return Err(HwcaError::StorageIoError);
    }
    if !ct_eq_bytes(&envelope[0..8], ENVELOPE_MAGIC) {
        return Err(HwcaError::StorageCorrupt);
    }

    let nonce: &[u8; ENVELOPE_NONCE_LEN] = (&envelope[8..32])
        .try_into()
        .map_err(|_| HwcaError::StorageCorrupt)?;
    if is_blank_bytes(nonce) {
        return Err(HwcaError::StorageCorrupt);
    }

    let ct_in: &[u8; PT_LEN] = (&envelope[32..32 + PT_LEN])
        .try_into()
        .map_err(|_| HwcaError::StorageCorrupt)?;
    let tag_slice = &envelope[32 + PT_LEN..ENV_LEN];

    let (mut enc_key, mut mac_key) = derive_subkeys(crypto, wrapping_key, bank, nonce);
    let bank_b = [bank_id_byte(bank)];
    let mut expected_tag = hmac_sha384_4(crypto, &mac_key, ENVELOPE_MAGIC, &bank_b, nonce, ct_in);
    let mac_ok = ct_eq_bytes(&expected_tag[..ENVELOPE_TAG_LEN], tag_slice);

    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut expected_tag);

    if !mac_ok {
        zeroize_bytes(&mut enc_key);
        return Err(HwcaError::StorageCorrupt);
    }

    xor_keystream(crypto, &enc_key, ct_in, out);
    zeroize_bytes(&mut enc_key);
    Ok(())
}

/// Seal a 1024-byte Cold slot into a 1088-byte authenticated envelope bound to `(wrapping_key, bank)`.
#[inline]
pub fn seal_cold_envelope<C: CryptoBackend>(
    crypto: &C,
    wrapping_key: &[u8; COLLATERAL_KEY_LEN],
    bank: SlotBank,
    nonce: &[u8; ENVELOPE_NONCE_LEN],
    plaintext: &[u8; COLD_SLOT_SIZE],
    out: &mut [u8; COLD_ENVELOPE_SIZE],
) -> Result<(), HwcaError> {
    seal_envelope::<COLD_SLOT_SIZE, COLD_ENVELOPE_SIZE, C>(
        crypto,
        wrapping_key,
        bank,
        nonce,
        plaintext,
        out,
    )
}

/// Verify and decrypt a 1088-byte Cold envelope into a 1024-byte Cold slot.
///
/// Always verifies the HMAC-SHA384 authentication tag in constant time BEFORE decrypting,
/// and zeroes `out` on any failure.
#[inline]
pub fn open_cold_envelope<C: CryptoBackend>(
    crypto: &C,
    wrapping_key: &[u8; COLLATERAL_KEY_LEN],
    bank: SlotBank,
    envelope: &[u8; COLD_ENVELOPE_SIZE],
    out: &mut [u8; COLD_SLOT_SIZE],
) -> Result<(), HwcaError> {
    open_envelope::<COLD_SLOT_SIZE, COLD_ENVELOPE_SIZE, C>(
        crypto,
        wrapping_key,
        bank,
        envelope,
        out,
    )
}

#[cfg(all(test, feature = "real-crypto"))]
mod tests {
    use super::*;
    use crate::RealCrypto;

    fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        crate::wire::decode_hex_exact(s.as_bytes(), &mut out).unwrap();
        out
    }

    #[test]
    fn rfc4231_hmac_sha384_test_vectors() {
        // RFC 4231 Test Case 1: Key = 20 bytes of 0x0b, Data = "Hi There"
        let key1 = [0x0bu8; 20];
        let got1 = hmac_sha384(&RealCrypto, &key1, &[b"Hi There"]).unwrap();
        let exp1: [u8; 48] = hex_to_bytes(
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        );
        assert_eq!(got1, exp1);

        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let got2 = hmac_sha384(
            &RealCrypto,
            b"Jefe",
            &[b"what do ya ", b"want for nothing?"],
        )
        .unwrap();
        let exp2: [u8; 48] = hex_to_bytes(
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
        );
        assert_eq!(got2, exp2);

        // RFC 4231 Test Case 6: Key > block size (131 bytes of 0xaa)
        let key6 = [0xaau8; 131];
        let got6 = hmac_sha384(
            &RealCrypto,
            &key6,
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
        )
        .unwrap();
        let exp6: [u8; 48] = hex_to_bytes(
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
        );
        assert_eq!(got6, exp6);

        // Reject >4 chunks explicitly instead of silent truncation.
        assert_eq!(
            hmac_sha384(&RealCrypto, &key1, &[b"a", b"b", b"c", b"d", b"e"]),
            Err(HwcaError::BadWireCommand)
        );
    }

    #[test]
    fn cold_envelope_roundtrip_and_tamper_checks() {
        let mut key = [0u8; COLLATERAL_KEY_LEN];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(5);
        }
        let mut pt = [0u8; COLD_SLOT_SIZE];
        for (i, b) in pt.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(0x42);
        }

        let mut env = [0u8; COLD_ENVELOPE_SIZE];
        seal_cold_envelope(&RealCrypto, &key, SlotBank::A, &nonce, &pt, &mut env).unwrap();

        // Ciphertext must not leak plaintext.
        assert_ne!(&env[32..32 + COLD_SLOT_SIZE], &pt[..]);

        // Exact roundtrip succeeds.
        let mut out = [0xAAu8; COLD_SLOT_SIZE];
        open_cold_envelope(&RealCrypto, &key, SlotBank::A, &env, &mut out).unwrap();
        assert_eq!(out, pt);

        // Bank swap (A -> B) is rejected and zeroes `out`.
        out = [0xAAu8; COLD_SLOT_SIZE];
        assert_eq!(
            open_cold_envelope(&RealCrypto, &key, SlotBank::B, &env, &mut out),
            Err(HwcaError::StorageCorrupt)
        );
        assert_eq!(out, [0u8; COLD_SLOT_SIZE]);

        // Wrong key (e.g., regenerated COLLATERAL_SECRET) is rejected.
        let mut bad_key = key;
        bad_key[95] ^= 0x01;
        assert_eq!(
            open_cold_envelope(&RealCrypto, &bad_key, SlotBank::A, &env, &mut out),
            Err(HwcaError::StorageCorrupt)
        );

        // Blank/erased key (e.g., boot0 wiped COLLATERAL_SECRET to 0x03 or ACL denied -> 0x00) fails closed.
        assert_eq!(
            open_cold_envelope(
                &RealCrypto,
                &[0x03u8; COLLATERAL_KEY_LEN],
                SlotBank::A,
                &env,
                &mut out
            ),
            Err(HwcaError::StorageIoError)
        );
        assert_eq!(
            seal_cold_envelope(
                &RealCrypto,
                &[0x00u8; COLLATERAL_KEY_LEN],
                SlotBank::A,
                &nonce,
                &pt,
                &mut env
            ),
            Err(HwcaError::StorageIoError)
        );
        assert_eq!(
            seal_cold_envelope(
                &RealCrypto,
                &key,
                SlotBank::A,
                &[0xFFu8; ENVELOPE_NONCE_LEN],
                &pt,
                &mut env
            ),
            Err(HwcaError::StorageIoError)
        );

        // Single-bit flips across magic, nonce, ciphertext, and tag all fail closed.
        for pos in [0usize, 7, 8, 31, 32, 512, 1007, 1008, 1055, 1056, 1087] {
            let mut tampered = env;
            tampered[pos] ^= 0x80;
            assert_eq!(
                open_cold_envelope(&RealCrypto, &key, SlotBank::A, &tampered, &mut out),
                Err(HwcaError::StorageCorrupt),
                "tamper at offset {pos} was not rejected"
            );
            assert_eq!(out, [0u8; COLD_SLOT_SIZE]);
        }
    }
}
