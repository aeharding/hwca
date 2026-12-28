#![deny(unsafe_code)]

//! Baochip Dabao (`Baochip-1x` RISC-V) hardened target glue for `hwca-core` v0.4.0.
//!
//! Hardware primitives wired to the Kani-verified `#![no_std]` / `#![forbid(unsafe_code)]` core:
//! - **Crypto:** Delegates directly to `hwca_core::RealCrypto` (pure-Rust P-384 + SHA-384 +
//!   SHA-256 + hedged RFC 6979 §3.6 + low-`s` + verify-after-sign + zero MMIO DMA residue).
//!   CA signing executes inside `critical_section::with` followed by a 2 KiB stack scrubber.
//! - **Health-Tested RO-TRNG:** Baochip-1x ring-oscillator TRNG (`utra::trng`) with 50 ms warmup
//!   + 32-word discard, bounded poll timeout, `SFR_BUF` guardband reads, continuous NIST SP 800-90B
//!   Repetition Count & bit-balance checks, and chip `UUID` mixing through SHA-384.
//! - **Hardware Monotonic Uptime:** Baochip-1x 64-bit crystal-locked `ticktimer` (`0xE001_B000`,
//!   `CLOCKS_PER_TICK = (SYSTEM_CLOCK_FREQUENCY / 2) / 1000` = 1 ms/tick, divided by 1000) drives
//!   60 s Protocol v2 SSH nonce expiry, 10 s TLS rate limiting, and 10 s cold-boot TLS cooldown.
//!   (PL031 RTC is intentionally not used because Baochip-1x clocks it at 1/1024 s / ~760 Hz on
//!   Dabao's internal LPO RC.)
//! - **Zero-Jumper Sealed + YubiKey-Authenticated Admin:**
//!   - While unsealed AND `BootWaitCoding::Enable` (initial provisioning / recovery mode):
//!     admin mutations are allowed without a physical GPIO jumper.
//!   - Once `hwca-seal` is burned into Cold A/B (`FLAG_SEALED`), OR once `BootWaitCoding::Disable`:
//!     all unauthenticated admin mutations are permanently refused (`ProdLock::Lock`), even if
//!     `bootwait` is later re-enabled. Every post-seal admin mutation MUST pass through
//!     `hwca-admin` with a fresh TRNG nonce and an enrolled `DirectCtap2` YubiKey `ES384`
//!     PIN+touch assertion (binding `rp_id_hash || nonce || inner_cmd`).
//!   - Once sealed, SSH and TLS signing are refused while `BootWaitCoding::Enable`
//!     (`ERR BootWaitEnabled`) until `bootwait disable` is set in `boot1`.
//! - **Power-Loss-Safe Split Cold A/B + 16-Slot Hot Ring RRAM Persistence:**
//!   - Cold Bank A: offset `0x3B_E000` (`0x603B_E000..0x603B_E400`, 1024 B)
//!   - Cold Bank B: offset `0x3B_F000` (`0x603B_F000..0x603B_F400`, 1024 B)
//!   - Hot Ring (16 x 64 B = 1024 B): offset `0x3C_0000` (`0x603C_0000..0x603C_0400`)
//!   All writes run inside `critical_section::with` and read-back verify after `cache_flush()`.

#[cfg(any(
    feature = "dabao-selftest",
    feature = "bao1x-bio",
    feature = "bao1x-trng",
    feature = "factory-utils",
    feature = "ci-security",
    feature = "spim-tests",
    feature = "redteam",
    feature = "trng-debug",
    feature = "verbose-debug",
    feature = "verilator-only",
))]
compile_error!("hwca production firmware forbids debug, selftest, redteam, or verilator features");

use alloc::string::String;
use bao1x_api::offsets::SlotIndex;
#[cfg(feature = "collateral-wrap")]
use bao1x_api::COLLATERAL_SECRET;
use bao1x_api::{BootWaitCoding, COLLATERAL_PUBLIC, OEM_MODE, UUID};
use bao1x_hal::acram::{OneWayCounter, SlotManager};
use bao1x_hal::rram::Reram;
use bao1x_hal::sce::trng::{Analog, Config, EntropySource, Status};
use base64::{engine::general_purpose, Engine as _};
use digest::Digest;
#[cfg(feature = "collateral-wrap")]
use hwca_core::envelope::{
    open_cold_envelope, seal_cold_envelope, COLD_ENVELOPE_SIZE, COLLATERAL_KEY_LEN,
    ENVELOPE_NONCE_LEN,
};
use hwca_core::ssh_cert::encode_p384_pubkey_blob;
#[cfg(feature = "collateral-wrap")]
use hwca_core::storage::{is_blank_bytes, ERASE_BYTE};
use hwca_core::storage::{
    SlotBank, StorageBackend, COLD_SLOT_SIZE, HOT_RING_SLOTS, HOT_SLOT_SIZE,
};
use hwca_core::wire::{
    decode_hex_exact, decode_hex_var, encode_hex, parse_ipv4, parse_ipv4_cidr, parse_ipv6,
    parse_ipv6_cidr, parse_u32_dec, parse_u64_dec, parse_usize_dec,
};
use hwca_core::x509::LeafPublicKey;
use hwca_core::{
    check_tls_leaf_sans_policy, ChallengeMode, CryptoBackend, HwcaCore, HwcaError, IpSan,
    KeyScope, ProdLock, RealCrypto, SshCertRequest, SshPrincipal, DEFAULT_RP_ID,
    DEFAULT_TLS_ISSUER_CN, DEFAULT_TLS_SUFFIX, MAX_PINNED_KEYS, MAX_TLS_DNS_SANS, MAX_TLS_IP_SANS,
    MAX_WEBAUTHN_CLIENT_DATA_LEN, P384_PUBKEY_LEN, P384_SECRET_LEN, P384_SIG_LEN,
};
use sha2::Sha384;
use utralib::{utra, CSR};
use zeroize::Zeroizing;

/// Dedicated split Cold A/B + Hot 16-slot Ring RRAM offsets (relative to `HW_RERAM_MEM = 0x6000_0000`).
/// Safely outside `boot0`/`boot1`/`baremetal` (`0x6000_0000..0x600A_0000`) and outside
/// `ONEWAY`/ACRAM/DATA slots (`0x603D_A000+`), all strictly 32-byte aligned.
const RRAM_COLD_A_OFFSET: usize = 0x3B_E000;
const RRAM_COLD_B_OFFSET: usize = 0x3B_F000;
const RRAM_HOT_RING_OFFSET: usize = 0x3C_0000;

/// Cold-boot cooldown before locked TLS leaf issuance (seconds). Ensures rapid host-driven
/// power-cycling can never outpace `hwca_core::MIN_TLS_ISSUE_INTERVAL_SECS` (10 s).
const COLD_BOOT_TLS_COOLDOWN_SECS: u64 = 10;

/// Bounded TRNG `BUFREADY` poll iterations (~30 ms ceiling at 350 MHz).
const MAX_TRNG_POLL_ITERS: u32 = 1_000_000;

/// Maximum scalar rejection-sampling draws for P-384 (probability of failure < 2^-10000).
const MAX_SCALAR_DRAWS: usize = 64;

/// Hardened Baochip-1x crypto backend delegating to `hwca_core::RealCrypto` with
/// interrupt masking and stack scrubbing around CA private-key signing.
#[derive(Clone, Copy, Default)]
pub struct Bao1xCrypto;

#[inline(never)]
#[allow(unsafe_code)]
fn scrub_stack_2k() {
    // SAFETY: volatile-writes zero to a local stack array so compiler dead-store elimination
    // cannot elide clearing residual scalar/nonce bytes from the recent CA signing stack frame.
    let mut pad = [0u8; 2048];
    let ptr = pad.as_mut_ptr();
    for i in 0..pad.len() {
        unsafe {
            ptr.add(i).write_volatile(0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

impl CryptoBackend for Bao1xCrypto {
    fn sha256(&self, chunks: &[&[u8]]) -> [u8; 32] {
        RealCrypto.sha256(chunks)
    }

    fn sha384(&self, chunks: &[&[u8]]) -> [u8; 48] {
        RealCrypto.sha384(chunks)
    }

    fn validate_p384_pubkey(&self, pubkey_sec1: &[u8; P384_PUBKEY_LEN]) -> bool {
        RealCrypto.validate_p384_pubkey(pubkey_sec1)
    }

    fn validate_ed25519_pubkey(&self, pubkey: &[u8; 32]) -> bool {
        RealCrypto.validate_ed25519_pubkey(pubkey)
    }

    fn verify_p384_es384(
        &self,
        pubkey_sec1: &[u8; P384_PUBKEY_LEN],
        message_chunks: &[&[u8]],
        sig_rs: &[u8; P384_SIG_LEN],
    ) -> bool {
        RealCrypto.verify_p384_es384(pubkey_sec1, message_chunks, sig_rs)
    }

    fn sign_p384_ca(
        &self,
        ca_secret: &[u8; P384_SECRET_LEN],
        cached_ca_pub: &[u8; P384_PUBKEY_LEN],
        message: &[u8],
        hedg_ad: &[u8; 48],
    ) -> Result<[u8; P384_SIG_LEN], HwcaError> {
        let res = critical_section::with(|_cs| {
            RealCrypto.sign_p384_ca(ca_secret, cached_ca_pub, message, hedg_ad)
        });
        scrub_stack_2k();
        res
    }

    fn p384_ca_pubkey(
        &self,
        ca_secret: &[u8; P384_SECRET_LEN],
    ) -> Result<[u8; P384_PUBKEY_LEN], HwcaError> {
        let res = critical_section::with(|_cs| RealCrypto.p384_ca_pubkey(ca_secret));
        scrub_stack_2k();
        res
    }
}

/// Read one raw 32-bit RO-TRNG word with `BUFREADY` polling before EVERY `SFR_BUF` read
/// (including both guardband discard words, avoiding stale-FIFO reads on Baochip-1x).
fn read_trng_raw_word_checked(csr: &CSR<u32>) -> Result<u32, HwcaError> {
    let mut iters = 0u32;
    while (csr.r(utra::trng::SFR_SR) & Status::BUFREADY.bits()) == 0 {
        iters += 1;
        if iters >= MAX_TRNG_POLL_ITERS {
            return Err(HwcaError::CaSignFailed);
        }
        core::hint::spin_loop();
    }
    let word = csr.r(utra::trng::SFR_BUF);
    for _ in 0..2 {
        let mut g = 0u32;
        while (csr.r(utra::trng::SFR_SR) & Status::BUFREADY.bits()) == 0 {
            g += 1;
            if g >= MAX_TRNG_POLL_ITERS {
                return Err(HwcaError::CaSignFailed);
            }
            core::hint::spin_loop();
        }
        let _ = csr.r(utra::trng::SFR_BUF);
    }
    Ok(word)
}

#[allow(unsafe_code)]
fn read_acram_slot_unchecked<'a>(slot_mgr: &'a SlotManager, slot: &SlotIndex) -> &'a [u8] {
    // SAFETY: On Baochip-1x (`rrc.sv:815`), `PM_CFGD_REGION` (`0x603D_C000..0x603D_FFFF`, read by
    // `SlotManager::get_acl` / `SlotManager::read`) is hardware-restricted to `Boot0`/`Boot1`
    // only; reading it from `Fw0` forces `hrdata = 0` and latches `SFR_RRCFR[3]`
    // (`cfg_access_error` -> `rrcnmi` -> `IRQARRAY13` bit 0). `SlotManager::read_unchecked` reads
    // `DATA_SLOT_START` (`0x603E_0000`) directly while the silicon RRC (`rrc.sv:722`) still
    // enforces each slot's hardware ACL (`Fw0`, `core_rd_dis`, `vex_mm`) on every read. All
    // callers pass valid static `bao1x_api` slot constants (`UUID`, `COLLATERAL_PUBLIC`,
    // `COLLATERAL_SECRET`).
    unsafe { slot_mgr.read_unchecked(slot) }
}

/// Baochip-1x internal RRAM driver for Cold A/B banks and the 16-slot Hot Circular Ring.
///
/// When built with `--features collateral-wrap`, Cold A/B banks (`0x603B_E000` / `0x603B_F000`)
/// are stored inside 1088-byte `HWCAW001` authenticated envelopes encrypted under the chip's
/// 96-byte hardware `COLLATERAL_SECRET` (ACRAM slots `261..263`), which factory `boot0` wipes
/// automatically before any unauthorized or foreign-signed `boot1`/`alt-boot1` executes.
pub struct Bao1xRramStorage {
    rram: Reram,
    #[cfg(feature = "collateral-wrap")]
    nonce_counter: u64,
    #[cfg(feature = "collateral-wrap")]
    last_trng_word: u32,
}

impl Bao1xRramStorage {
    pub fn new() -> Self {
        Self {
            rram: Reram::new(),
            #[cfg(feature = "collateral-wrap")]
            nonce_counter: 0,
            #[cfg(feature = "collateral-wrap")]
            last_trng_word: 0,
        }
    }

    #[cfg(feature = "collateral-wrap")]
    fn read_collateral_secret() -> Result<Zeroizing<[u8; COLLATERAL_KEY_LEN]>, HwcaError> {
        // Flush D-cache before inspecting Coreuser/RRC registers and reading ACRAM slots so no
        // stale Boot1-mode zero line can persist across the boot1 -> baremetal transition.
        bao1x_hal::cache_flush();

        // Verify hardware Coreuser isolation lock (`PROTECT=1`, `ENABLE=1`, `INVERT_PRIV=0`,
        // `LUT7=0 -> Fw0`) and RRC security mode before trusting COLLATERAL_SECRET.
        let cu = CSR::new(utra::coreuser::HW_COREUSER_BASE as *mut u32);
        if cu.rf(utra::coreuser::PROTECT_PROTECT) != 1
            || cu.rf(utra::coreuser::CONTROL_ENABLE) != 1
            || cu.rf(utra::coreuser::CONTROL_INVERT_PRIV) != 0
            || cu.rf(utra::coreuser::MAP_HI_LUT7) != 0
            || cu.rf(utra::coreuser::USERVALUE_USER7)
                != bao1x_hal::coreuser::CoreuserId::Fw0.as_dense()
        {
            return Err(HwcaError::StorageIoError);
        }
        let rrc = CSR::new(utra::rrc::HW_RRC_BASE as *mut u32);
        if (rrc.r(utra::rrc::SFR_RRCCR) & bao1x_hal::rram::SECURITY_MODE)
            != bao1x_hal::rram::SECURITY_MODE
        {
            return Err(HwcaError::StorageIoError);
        }

        let owc = OneWayCounter::new();
        let oem = owc.get(OEM_MODE).map_err(|_| HwcaError::StorageIoError)?;
        if oem == 0 {
            return Err(HwcaError::StorageIoError);
        }
        let slot_mgr = SlotManager::new();
        let pub_bytes = read_acram_slot_unchecked(&slot_mgr, &COLLATERAL_PUBLIC);
        if pub_bytes.len() != 32 || is_blank_bytes(pub_bytes) {
            return Err(HwcaError::StorageIoError);
        }
        let sec_bytes = read_acram_slot_unchecked(&slot_mgr, &COLLATERAL_SECRET);
        if sec_bytes.len() != COLLATERAL_KEY_LEN
            || is_blank_bytes(sec_bytes)
            || sec_bytes.chunks_exact(32).any(is_blank_bytes)
        {
            return Err(HwcaError::StorageIoError);
        }
        let mut key = Zeroizing::new([0u8; COLLATERAL_KEY_LEN]);
        key.copy_from_slice(sec_bytes);
        Ok(key)
    }

    #[cfg(feature = "collateral-wrap")]
    fn read_trng_nonce_24(
        &mut self,
        prev_bank_bytes: Option<&[u8]>,
    ) -> Result<[u8; ENVELOPE_NONCE_LEN], HwcaError> {
        let csr = CSR::new(utra::trng::HW_TRNG_BASE as *mut u32);
        let mut h = Sha384::new();
        h.update(b"hwca-dabao-envelope-nonce-v2");
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        h.update(self.nonce_counter.to_le_bytes());

        // Mix chip UUID, hardware ticktimer, and prior bank bytes (defense-in-depth against
        // cross-reboot nonce reuse) alongside 16 BUFREADY-gated, health-tested RO-TRNG words.
        let slot_mgr = SlotManager::new();
        h.update(read_acram_slot_unchecked(&slot_mgr, &UUID));
        let tt = CSR::new(utra::ticktimer::HW_TICKTIMER_BASE as *mut u32);
        h.update(tt.r(utra::ticktimer::TIME0).to_le_bytes());
        h.update(tt.r(utra::ticktimer::TIME1).to_le_bytes());
        if let Some(prev) = prev_bank_bytes {
            h.update(prev);
        }

        let mut words = [0u32; 16];
        let mut ones = 0u32;
        let mut repeats = 0u32;
        let mut stuck = 0u32;
        for slot in words.iter_mut() {
            let w = read_trng_raw_word_checked(&csr).map_err(|_| HwcaError::StorageIoError)?;
            if w == 0 || w == u32::MAX {
                stuck += 1;
            }
            if w == self.last_trng_word {
                repeats += 1;
            }
            self.last_trng_word = w;
            ones += w.count_ones();
            *slot = w;
            h.update(w.to_le_bytes());
        }
        let all_equal = words.iter().all(|&w| w == words[0]);
        for w in words.iter_mut() {
            *w = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        // Continuous NIST SP 800-90B style RCT + adaptive proportion bounds on 512 raw bits.
        if all_equal || repeats >= 3 || stuck >= 3 || !(128..=384).contains(&ones) {
            return Err(HwcaError::StorageIoError);
        }
        let mut digest = [0u8; 48];
        digest.copy_from_slice(&h.finalize());
        let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
        nonce.copy_from_slice(&digest[..ENVELOPE_NONCE_LEN]);
        hwca_core::zeroize_bytes(&mut digest);
        if is_blank_bytes(&nonce) {
            hwca_core::zeroize_bytes(&mut nonce);
            return Err(HwcaError::StorageIoError);
        }
        Ok(nonce)
    }

    #[inline]
    fn cold_offset(bank: SlotBank) -> usize {
        match bank {
            SlotBank::A => RRAM_COLD_A_OFFSET,
            SlotBank::B => RRAM_COLD_B_OFFSET,
        }
    }

    #[inline]
    fn hot_offset(idx: usize) -> Result<usize, HwcaError> {
        if idx >= HOT_RING_SLOTS {
            return Err(HwcaError::InvalidSlot);
        }
        Ok(RRAM_HOT_RING_OFFSET + idx * HOT_SLOT_SIZE)
    }

    #[allow(unsafe_code)]
    fn read_rram_volatile(offset: usize, out: &mut [u8]) -> Result<(), HwcaError> {
        let end = offset
            .checked_add(out.len())
            .ok_or(HwcaError::StorageIoError)?;
        if offset < RRAM_COLD_A_OFFSET || end > RRAM_HOT_RING_OFFSET + HOT_RING_SLOTS * HOT_SLOT_SIZE
        {
            return Err(HwcaError::StorageIoError);
        }
        bao1x_hal::cache_flush();
        let base = (utralib::HW_RERAM_MEM + offset) as *const u8;
        // SAFETY: `offset..end` is strictly within the dedicated `hwca` RRAM partition
        // (`0x603B_E000..0x603C_0400`) inside Baochip-1x mapped RRAM.
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = unsafe { base.add(i).read_volatile() };
        }
        Ok(())
    }

    fn write_rram_verified(&mut self, offset: usize, data: &[u8]) -> Result<(), HwcaError> {
        let end = offset
            .checked_add(data.len())
            .ok_or(HwcaError::StorageIoError)?;
        if (offset & 0x1F) != 0
            || (data.len() & 0x1F) != 0
            || offset < RRAM_COLD_A_OFFSET
            || end > RRAM_HOT_RING_OFFSET + HOT_RING_SLOTS * HOT_SLOT_SIZE
        {
            return Err(HwcaError::StorageIoError);
        }

        // Mask interrupts while `SFR_RRCCR` switches into `RRC_CR_WRITE_CMD` mode during XIP.
        let write_ok = critical_section::with(|_cs| self.rram.write_slice(offset, data).is_ok());
        if !write_ok {
            return Err(HwcaError::StorageIoError);
        }

        // Cache-flushed volatile read-back verify to catch write-disturb or power droop.
        let mut verify = [0u8; 64];
        for (chunk_idx, expected) in data.chunks(verify.len()).enumerate() {
            let chunk_off = offset + chunk_idx * verify.len();
            Self::read_rram_volatile(chunk_off, &mut verify[..expected.len()])?;
            if verify[..expected.len()] != *expected {
                hwca_core::zeroize_bytes(&mut verify);
                return Err(HwcaError::StorageIoError);
            }
        }
        hwca_core::zeroize_bytes(&mut verify);
        Ok(())
    }
}

impl StorageBackend for Bao1xRramStorage {
    fn read_cold(&self, bank: SlotBank, out: &mut [u8; COLD_SLOT_SIZE]) -> Result<(), HwcaError> {
        #[cfg(not(feature = "collateral-wrap"))]
        {
            Self::read_rram_volatile(Self::cold_offset(bank), out)
        }
        #[cfg(feature = "collateral-wrap")]
        {
            // Always verify hardware COLLATERAL_SECRET availability up front (fail-closed if
            // boot0 wiped collateral or Coreuser/boot1 is misconfigured).
            let key = Self::read_collateral_secret()?;
            let mut env = [0u8; COLD_ENVELOPE_SIZE];
            Self::read_rram_volatile(Self::cold_offset(bank), &mut env)?;
            if is_blank_bytes(&env) {
                hwca_core::zeroize_bytes(&mut env);
                out.fill(ERASE_BYTE);
                return Ok(());
            }
            let res = critical_section::with(|_cs| {
                open_cold_envelope(&Bao1xCrypto, &key, bank, &env, out)
            });
            hwca_core::zeroize_bytes(&mut env);
            scrub_stack_2k();
            res
        }
    }

    fn write_cold(&mut self, bank: SlotBank, data: &[u8; COLD_SLOT_SIZE]) -> Result<(), HwcaError> {
        #[cfg(not(feature = "collateral-wrap"))]
        {
            self.write_rram_verified(Self::cold_offset(bank), data)
        }
        #[cfg(feature = "collateral-wrap")]
        {
            // Factory wipe writes raw ERASE_BYTE across the full 1088-byte envelope slot so the
            // bank is cleanly erased on RRAM even when recovering from a wiped collateral state.
            if data.iter().all(|&b| b == ERASE_BYTE) {
                let blank = [ERASE_BYTE; COLD_ENVELOPE_SIZE];
                return self.write_rram_verified(Self::cold_offset(bank), &blank);
            }
            let key = Self::read_collateral_secret()?;
            let mut prev_hdr = [0u8; 64];
            let prev_slice = if Self::read_rram_volatile(Self::cold_offset(bank), &mut prev_hdr)
                .is_ok()
                && !is_blank_bytes(&prev_hdr)
            {
                Some(&prev_hdr[..])
            } else {
                None
            };
            let mut nonce = self.read_trng_nonce_24(prev_slice)?;
            hwca_core::zeroize_bytes(&mut prev_hdr);
            let mut env = [0u8; COLD_ENVELOPE_SIZE];
            let seal_res = critical_section::with(|_cs| {
                seal_cold_envelope(&Bao1xCrypto, &key, bank, &nonce, data, &mut env)
            });
            hwca_core::zeroize_bytes(&mut nonce);
            scrub_stack_2k();
            seal_res?;
            let write_res = self.write_rram_verified(Self::cold_offset(bank), &env);
            hwca_core::zeroize_bytes(&mut env);
            write_res
        }
    }

    fn read_hot(&self, idx: usize, out: &mut [u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError> {
        let off = Self::hot_offset(idx)?;
        Self::read_rram_volatile(off, out)
    }

    fn write_hot(&mut self, idx: usize, data: &[u8; HOT_SLOT_SIZE]) -> Result<(), HwcaError> {
        let off = Self::hot_offset(idx)?;
        self.write_rram_verified(off, data)
    }
}

/// Direct health-tested Baochip-1x RO-TRNG driver with NIST SP 800-90B continuous checks,
/// bounded polling, proper `SFR_BUF` guardband reads, and chip `UUID` conditioning.
struct Bao1xTrng {
    csr: CSR<u32>,
    chip_uuid: [u8; 32],
    counter: u64,
    last_word: u32,
    healthy: bool,
}

impl Bao1xTrng {
    fn new() -> Self {
        let mut csr = CSR::new(utra::trng::HW_TRNG_BASE as *mut u32);
        csr.wo(
            utra::trng::SFR_CRSRC,
            (EntropySource::LOW_FREQ_EN
                | EntropySource::HIGH_FREQ_EN
                | EntropySource::LOW_FREQ_SRC_MASK)
                .bits(),
        );
        csr.wo(
            utra::trng::SFR_CRANA,
            (Analog::ENABLE_MASK | Analog::VALID_MASK).bits(),
        );
        csr.wo(utra::trng::SFR_PP, Config::PARITY_FILTER_EN.bits());
        csr.wo(utra::trng::SFR_OPT, 0x1_0000); // TrngB raw mode
        csr.wo(utra::trng::SFR_CHAIN_RNGCHAINEN0, 0xFFFF_FFFF);
        csr.wo(utra::trng::SFR_CHAIN_RNGCHAINEN1, 0xFFFF_FFFF);
        csr.wo(utra::trng::SFR_CHAIN_RNGCHAINEN2, 0xFFFF_FFFF);
        csr.wo(utra::trng::SFR_CHAIN_RNGCHAINEN3, 0xFFFF_FFFF);
        csr.wo(utra::trng::SFR_AR_GEN, 0x5A); // START_CODE

        // Allow ring oscillators to warm up before sampling.
        crate::platform::delay(50);

        let mut chip_uuid = [0u8; 32];
        let slot_mgr = SlotManager::new();
        let raw_uuid = read_acram_slot_unchecked(&slot_mgr, &UUID);
        let n = raw_uuid.len().min(32);
        chip_uuid[..n].copy_from_slice(&raw_uuid[..n]);

        let mut this = Self {
            csr,
            chip_uuid,
            counter: 0,
            last_word: 0,
            healthy: true,
        };

        // Discard 32 initial warmup words and run startup health test (uniqueness + bit balance).
        let mut warmup_ok = true;
        for _ in 0..32 {
            if this.read_raw_word().is_err() {
                warmup_ok = false;
                break;
            }
        }
        if warmup_ok {
            let mut probe = [0u32; 8];
            let mut ones = 0u32;
            for slot in probe.iter_mut() {
                match this.read_raw_word() {
                    Ok(w) => {
                        ones += w.count_ones();
                        *slot = w;
                    }
                    Err(_) => {
                        warmup_ok = false;
                        break;
                    }
                }
            }
            // Reject stuck/duplicate startup outputs or extreme bias (< 48 or > 208 ones in 256 bits).
            if warmup_ok {
                if !(48..=208).contains(&ones) {
                    warmup_ok = false;
                }
                for i in 0..probe.len() {
                    for j in (i + 1)..probe.len() {
                        if probe[i] == probe[j] {
                            warmup_ok = false;
                        }
                    }
                }
            }
        }
        this.healthy = warmup_ok;
        this
    }

    fn read_raw_word(&mut self) -> Result<u32, HwcaError> {
        match read_trng_raw_word_checked(&self.csr) {
            Ok(w) => Ok(w),
            Err(e) => {
                self.healthy = false;
                Err(e)
            }
        }
    }

    /// Condition 1024 health-tested raw RO-TRNG bits + chip UUID + monotonic counter through SHA-384.
    fn fill_48(&mut self) -> Result<Zeroizing<[u8; 48]>, HwcaError> {
        if !self.healthy {
            return Err(HwcaError::CaSignFailed);
        }
        self.counter = self.counter.wrapping_add(1);
        let mut h = Sha384::new();
        h.update(b"hwca-dabao-trng-v2");
        h.update(self.chip_uuid);
        h.update(self.counter.to_le_bytes());

        let mut ones = 0u32;
        let mut repeats = 0u32;
        let mut stuck = 0u32;
        for _ in 0..32 {
            let w = self.read_raw_word()?;
            if w == 0 || w == u32::MAX {
                stuck += 1;
            }
            if w == self.last_word {
                repeats += 1;
            }
            self.last_word = w;
            ones += w.count_ones();
            h.update(w.to_le_bytes());
        }
        // Continuous NIST SP 800-90B style RCT + adaptive proportion sanity bounds on 1024 raw bits.
        if repeats >= 3 || stuck >= 3 || !(256..=768).contains(&ones) {
            self.healthy = false;
            return Err(HwcaError::CaSignFailed);
        }

        let digest = h.finalize();
        let mut out = Zeroizing::new([0u8; 48]);
        out.copy_from_slice(&digest);
        Ok(out)
    }

    fn fill_32(&mut self) -> Result<Zeroizing<[u8; 32]>, HwcaError> {
        let full = self.fill_48()?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&full[..32]);
        Ok(out)
    }

    fn fill_8(&mut self) -> Result<Zeroizing<[u8; 8]>, HwcaError> {
        let full = self.fill_48()?;
        let mut out = Zeroizing::new([0u8; 8]);
        out.copy_from_slice(&full[..8]);
        Ok(out)
    }

    fn gen_p384_scalar(&mut self) -> Result<Zeroizing<[u8; P384_SECRET_LEN]>, HwcaError> {
        for _ in 0..MAX_SCALAR_DRAWS {
            let candidate = self.fill_48()?;
            if Bao1xCrypto.p384_ca_pubkey(&candidate).is_ok() {
                return Ok(candidate);
            }
        }
        Err(HwcaError::CaSignFailed)
    }
}

/// Hardware 1 Hz monotonic uptime counter backed by Baochip-1x 64-bit `ticktimer` (`0xE001_B000`).
///
/// Clocked from crystal-stabilized `SYSTEM_CLOCK_FREQUENCY / 2` (350 MHz on Dabao) with
/// `CLOCKS_PER_TICK = 350_000` (1 ms/tick, identical to `xous-ticktimer`). PL031 RTC is NOT used
/// because Baochip-1x clocks PL031 at 1/1024 s (~760 Hz on Dabao's uncalibrated internal LPO RC).
struct TickTimerUptime;

impl TickTimerUptime {
    fn new() -> Self {
        let mut csr = CSR::new(utra::ticktimer::HW_TICKTIMER_BASE as *mut u32);
        csr.wfo(utra::ticktimer::EV_ENABLE_ALARM, 0);
        csr.wfo(utra::ticktimer::EV_PENDING_ALARM, 1);
        csr.wo(
            utra::ticktimer::CLOCKS_PER_TICK,
            (crate::platform::SYSTEM_CLOCK_FREQUENCY / 2) / 1_000,
        );
        csr.wfo(utra::ticktimer::CONTROL_RESET, 1);
        csr.wo(utra::ticktimer::CONTROL, 0);
        Self
    }

    fn elapsed_ms(&self) -> u64 {
        let csr = CSR::new(utra::ticktimer::HW_TICKTIMER_BASE as *mut u32);
        loop {
            let hi1 = csr.r(utra::ticktimer::TIME1) as u64;
            let lo = csr.r(utra::ticktimer::TIME0) as u64;
            let hi2 = csr.r(utra::ticktimer::TIME1) as u64;
            if hi1 == hi2 {
                return (hi1 << 32) | lo;
            }
        }
    }

    fn uptime_secs(&mut self) -> u64 {
        self.elapsed_ms() / 1_000
    }
}

#[allow(unsafe_code)]
fn wipe_ram_and_hw_reset() -> ! {
    // SAFETY: masks all interrupts, volatile-zeroes HW crypto MMIO buffers and baremetal
    // heap/data SRAM below the active stack, then triggers Baochip-1x hardware reset.
    unsafe {
        riscv::register::mstatus::clear_mie();
        for &(base, len) in &[
            (utralib::HW_SEG_MSG_MEM, utralib::HW_SEG_MSG_MEM_LEN),
            (utralib::HW_SEG_HOUT_MEM, utralib::HW_SEG_HOUT_MEM_LEN),
            (crate::platform::HEAP_START, crate::platform::HEAP_LEN),
        ] {
            let p = base as *mut u32;
            for i in 0..(len / 4) {
                p.add(i).write_volatile(0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let mut csr = CSR::new(utra::sysctrl::HW_SYSCTRL_BASE as *mut u32);
        csr.wo(utra::sysctrl::SFR_RCURST0, 0x0000_55aa);
    }
    loop {
        core::hint::spin_loop();
    }
}

pub struct DabaoHwca {
    trng: Bao1xTrng,
    uptime: TickTimerUptime,
    core: Option<HwcaCore<Bao1xCrypto, Bao1xRramStorage>>,
    storage_corrupt: bool,
    collateral_err: bool,
    #[cfg(feature = "collateral-wrap")]
    collateral_ok: bool,
    bootwait_enabled: bool,
}

impl DabaoHwca {
    pub fn new() -> Self {
        let trng = Bao1xTrng::new();
        let uptime = TickTimerUptime::new();
        let bootwait_enabled = Self::query_bootwait_enabled();

        // Check hardware COLLATERAL_SECRET status ONCE at boot so unauthenticated `hwca-info`
        // never triggers repeated reads of secret ACRAM slots.
        #[cfg(feature = "collateral-wrap")]
        let collateral_ok = Bao1xRramStorage::read_collateral_secret().is_ok();

        let (core, storage_corrupt, collateral_err) =
            match HwcaCore::load(Bao1xCrypto, Bao1xRramStorage::new()) {
                Ok(c) => (Some(c), false, false),
                Err(HwcaError::StorageIoError) => (None, false, true),
                Err(_) => (None, true, false),
            };

        Self {
            trng,
            uptime,
            core,
            storage_corrupt,
            collateral_err,
            #[cfg(feature = "collateral-wrap")]
            collateral_ok,
            bootwait_enabled,
        }
    }

    fn check_storage_ready(&self) -> bool {
        if self.collateral_err {
            crate::println!("ERR {:?}", HwcaError::StorageIoError);
            return false;
        }
        if self.storage_corrupt {
            crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
            return false;
        }
        true
    }

    fn query_bootwait_enabled() -> bool {
        let owc = OneWayCounter::new();
        match owc.get_decoded::<BootWaitCoding>() {
            Ok(BootWaitCoding::Disable) => false,
            _ => true, // Fail-closed: Enable or read error treated as unsafe bootwait!
        }
    }

    fn is_sealed(&self) -> bool {
        self.core.as_ref().map(|c| c.is_sealed()).unwrap_or(false)
    }

    /// Zero-jumper admin lock state for unauthenticated commands.
    ///
    /// - While unsealed AND `bootwait == ENABLED` (provisioning mode): returns `ProdLock::Arm`.
    /// - Once `hwca-seal` is burned into Cold A/B (`FLAG_SEALED`), OR once `bootwait == DISABLED`:
    ///   ALWAYS returns `ProdLock::Lock`. Post-seal admin mutations MUST authenticate via
    ///   `hwca-admin` with an enrolled `DirectCtap2` YubiKey `ES384` PIN+touch assertion.
    fn unauthenticated_admin_lock(&mut self) -> ProdLock {
        self.bootwait_enabled = Self::query_bootwait_enabled();
        if self.bootwait_enabled && !self.is_sealed() {
            ProdLock::Arm
        } else {
            ProdLock::Lock
        }
    }

    fn admin_lock_for(&mut self, verified_admin: Option<ProdLock>) -> ProdLock {
        verified_admin.unwrap_or_else(|| self.unauthenticated_admin_lock())
    }

    fn hex_string(bytes: &[u8]) -> String {
        let mut buf = alloc::vec![0u8; bytes.len() * 2];
        let n = encode_hex(bytes, &mut buf).unwrap_or(0);
        String::from_utf8(buf[..n].to_vec()).unwrap_or_default()
    }

    fn openssh_p384_pubkey_line(ca_pub: &[u8; P384_PUBKEY_LEN]) -> String {
        let mut blob = [0u8; 160];
        let n = encode_p384_pubkey_blob(ca_pub, &mut blob).unwrap_or(0);
        let b64 = general_purpose::STANDARD.encode(&blob[..n]);
        alloc::format!("ecdsa-sha2-nistp384 {} hwca-ssh-ca-p384", b64)
    }

    /// Enforce that production signing is refused when `BootWaitCoding::Enable` once sealed
    /// (allows pre-seal bench/ceremony bring-up, blocks locked USB-host `boot1` attack).
    fn check_signing_posture(&mut self) -> Result<ProdLock, &'static str> {
        let lock = self.unauthenticated_admin_lock();
        if self.bootwait_enabled && lock != ProdLock::Arm {
            return Err("BootWaitEnabled");
        }
        Ok(lock)
    }

    pub fn handle_line(&mut self, line: &str) -> bool {
        self.handle_line_inner(line, None)
    }

    fn handle_line_inner(&mut self, line: &str, verified_admin: Option<ProdLock>) -> bool {
        let mut it = line.split_ascii_whitespace();
        let Some(cmd) = it.next() else {
            return true;
        };
        if !cmd.starts_with("hwca-") {
            return false;
        }

        if cmd == "hwca-admin" {
            // Forbid recursive hwca-admin wrapping.
            if verified_admin.is_some() {
                crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                return true;
            }
            if !self.check_storage_ready() {
                return true;
            }
            if !self.trng.healthy {
                crate::println!("ERR TrngFault");
                return true;
            }
            let (Some(a0), Some(a1), Some(a2), Some(a3)) =
                (it.next(), it.next(), it.next(), it.next())
            else {
                crate::println!(
                    "ERR usage: hwca-admin <nonce_id> <slot> <auth_data_hex_74> <p384_sig_rs_hex_192> <inner_cmd...>"
                );
                return true;
            };
            let Some(inner_bytes) = Self::tail_after_tokens(line, 5) else {
                crate::println!(
                    "ERR usage: hwca-admin <nonce_id> <slot> <auth_data_hex_74> <p384_sig_rs_hex_192> <inner_cmd...>"
                );
                return true;
            };
            let Ok(inner_cmd) = core::str::from_utf8(inner_bytes) else {
                crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                return true;
            };
            // Strict allowlist of administrative mutations permitted via hwca-admin.
            let inner_op = inner_cmd.split_ascii_whitespace().next().unwrap_or("");
            if !matches!(
                inner_op,
                "hwca-enroll"
                    | "hwca-revoke"
                    | "hwca-set-policy"
                    | "hwca-config"
                    | "hwca-set-ski"
                    | "hwca-tls-csr"
                    | "hwca-wipe"
                    | "hwca-reset"
                    | "hwca-seal"
            ) {
                crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                return true;
            }
            let Ok(nonce_id) = parse_u32_dec(a0.as_bytes()) else {
                crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                return true;
            };
            let Ok(slot) = parse_usize_dec(a1.as_bytes()) else {
                crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                return true;
            };
            let mut auth_buf = [0u8; 64];
            let auth_len = match decode_hex_var(a2.as_bytes(), &mut auth_buf) {
                Ok(n) => n,
                Err(e) => {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
            };
            let mut sig_rs = [0u8; P384_SIG_LEN];
            if let Err(e) = decode_hex_exact(a3.as_bytes(), &mut sig_rs) {
                crate::println!("ERR {:?}", e);
                return true;
            }
            let up = self.uptime.uptime_secs();
            let Some(core) = self.core.as_mut() else {
                crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                return true;
            };
            let admin_lock = match core.verify_admin_assertion(
                nonce_id,
                slot,
                &auth_buf[..auth_len],
                &sig_rs,
                inner_bytes,
                up,
            ) {
                Ok(lock) => lock,
                Err(e) => {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
            };
            return self.handle_line_inner(inner_cmd, Some(admin_lock));
        }

        // Collect up to 10 fixed token slices on the stack (zero heap Vec<String> churn!).
        let mut args: [&str; 10] = [""; 10];
        let mut argc = 0usize;
        let mut too_many = false;
        for tok in it {
            if argc < args.len() {
                args[argc] = tok;
                argc += 1;
            } else {
                too_many = true;
                break;
            }
        }

        match cmd {
            "hwca-info" => {
                let lock = self.unauthenticated_admin_lock();
                let sealed = self.is_sealed();
                let up = self.uptime.uptime_secs();
                crate::println!(
                    "HWCA_VERSION hwca-dabao/0.4.1 (kani-verified, P-384/SHA-384, Protocol-v2, Multi-SAN/IP-CIDR/RSA-Leaf, WebAuthn-Agent, Dev-SSH-OIDC, Cold-A/B+Hot-Ring)"
                );
                if sealed {
                    crate::println!(
                        "PROD_LOCK SEALED (zero-jumper: post-seal admin requires enrolled CTAP2 YubiKey ES384)"
                    );
                } else if lock == ProdLock::Arm {
                    crate::println!(
                        "PROD_LOCK UNSEALED (provisioning mode: bootwait=ENABLED; run 'hwca-seal' after enroll)"
                    );
                } else {
                    crate::println!(
                        "PROD_LOCK LOCK (bootwait=DISABLED while unsealed; admin refused)"
                    );
                }
                crate::println!("ADMIN_SEALED {}", if sealed { "true" } else { "false" });
                if self.bootwait_enabled {
                    crate::println!(
                        "BOOTWAIT ENABLED (WARNING: run 'bootwait disable' in boot1 before production; sealed signing refused)"
                    );
                } else {
                    crate::println!("BOOTWAIT DISABLED (production secure boot)");
                }
                let oem_mode = OneWayCounter::new().get(OEM_MODE).unwrap_or(0);
                let slot_mgr = SlotManager::new();
                let col_pub = read_acram_slot_unchecked(&slot_mgr, &COLLATERAL_PUBLIC);
                let col_pub_ok =
                    col_pub.len() == 32 && !hwca_core::storage::is_blank_bytes(col_pub);
                #[cfg(feature = "collateral-wrap")]
                {
                    crate::println!(
                        "COLLATERAL_WRAP ENABLED (oem_mode={} collateral_pub={} state={})",
                        oem_mode,
                        if col_pub_ok { "SET" } else { "ERASED" },
                        if self.collateral_ok { "OK" } else { "ERR" }
                    );
                }
                #[cfg(not(feature = "collateral-wrap"))]
                {
                    crate::println!(
                        "COLLATERAL_WRAP DISABLED (oem_mode={} collateral_pub={})",
                        oem_mode,
                        if col_pub_ok { "SET" } else { "ERASED" }
                    );
                }
                crate::println!("TRNG_HEALTH {}", if self.trng.healthy { "OK" } else { "FAULT" });
                crate::println!("UPTIME_SECS {}", up);

                if self.collateral_err {
                    crate::println!(
                        "STATE COLLATERAL_UNAVAILABLE (hardware COLLATERAL_SECRET erased or custom boot1 missing; do NOT wipe unless re-provisioning — run 'hwca-wipe FORCE' in provisioning mode)"
                    );
                    return true;
                }
                if self.storage_corrupt {
                    crate::println!(
                        "STATE CORRUPT (run 'hwca-wipe CONFIRM' in provisioning mode to recover)"
                    );
                    return true;
                }
                let Some(core) = self.core.as_ref() else {
                    crate::println!("STATE UNINITIALIZED");
                    return true;
                };
                let st = core.status();
                if !st.initialized {
                    crate::println!(
                        "STATE UNINITIALIZED (run 'hwca-init' or 'hwca-init-import' in provisioning mode)"
                    );
                    return true;
                }
                let bank_s = match st.cold_bank {
                    Some(SlotBank::A) => "A",
                    Some(SlotBank::B) => "B",
                    None => "NONE",
                };
                crate::println!(
                    "STATE INITIALIZED cold_bank={} cold_gen={} hot_gen={} boot_epoch={}",
                    bank_s,
                    st.cold_generation,
                    st.hot_generation,
                    st.boot_epoch
                );
                crate::println!("CA_ALG ecdsa-sha2-nistp384 / ecdsa-with-SHA384");
                crate::println!("FIDO2_ALG ES384 (P-384 / SHA-384, COSE -35)");
                if let Some(ssh_pub) = st.ssh_ca_pub {
                    crate::println!("SSH_CA_PUB_HEX {}", Self::hex_string(&ssh_pub));
                    crate::println!("SSH_CA_PUB_SSH {}", Self::openssh_p384_pubkey_line(&ssh_pub));
                }
                if let Some(tls_pub) = st.tls_ca_pub {
                    crate::println!("TLS_CA_PUB_HEX {}", Self::hex_string(&tls_pub));
                }
                if let Ok(rp) = core.rp_id() {
                    crate::println!("RP_ID {}", core::str::from_utf8(rp).unwrap_or("?"));
                }
                if let Ok(rph) = core.rp_id_hash() {
                    crate::println!("RP_ID_HASH {}", Self::hex_string(&rph));
                }
                if let Ok(suf) = core.tls_suffix() {
                    crate::println!("TLS_SUFFIX {}", core::str::from_utf8(suf).unwrap_or("?"));
                }
                if let Ok(cn) = core.tls_issuer_cn() {
                    crate::println!("TLS_ISSUER_CN {}", core::str::from_utf8(cn).unwrap_or("?"));
                }
                match core.pinned_ipv4_cidr() {
                    Ok(Some(v4)) => crate::println!(
                        "PINNED_IPV4_CIDR {}.{}.{}.{}/{}",
                        v4.network[0],
                        v4.network[1],
                        v4.network[2],
                        v4.network[3],
                        v4.prefix_len
                    ),
                    _ => crate::println!("PINNED_IPV4_CIDR none"),
                }
                match core.pinned_ipv6_cidr() {
                    Ok(Some(v6)) => {
                        let g = |i: usize| u16::from_be_bytes([v6.network[i * 2], v6.network[i * 2 + 1]]);
                        crate::println!(
                            "PINNED_IPV6_CIDR {:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}/{}",
                            g(0), g(1), g(2), g(3), g(4), g(5), g(6), g(7), v6.prefix_len
                        );
                    }
                    _ => crate::println!("PINNED_IPV6_CIDR none"),
                }
                match core.agent_source_cidr() {
                    Ok(Some(s)) => crate::println!(
                        "AGENT_SOURCE_CIDR {}",
                        core::str::from_utf8(s).unwrap_or("?")
                    ),
                    _ => crate::println!("AGENT_SOURCE_CIDR none"),
                }
                match core.webauthn_origin() {
                    Ok(Some(o)) => crate::println!(
                        "WEBAUTHN_ORIGIN {}",
                        core::str::from_utf8(o).unwrap_or("?")
                    ),
                    _ => crate::println!("WEBAUTHN_ORIGIN none"),
                }
                crate::println!("SSH_SERIAL {}", st.ssh_cert_serial);
                crate::println!("TLS_SESSION_SERIAL {}", st.tls_session_serial);
                if let (Ok(keys), Ok(scs)) = (core.pinned_keys(), core.sign_counts()) {
                    for i in 0..MAX_PINNED_KEYS {
                        if keys[i].active {
                            crate::println!(
                                "KEY_SLOT {} scope={} sign_count={} allow_zero={}",
                                i,
                                keys[i].scope.as_str(),
                                scs[i],
                                if keys[i].allow_zero_sign_count { 1 } else { 0 }
                            );
                        }
                    }
                }
                crate::println!("PINNED_KEYS {}", st.pinned_key_count);
                true
            }
            "hwca-seal" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                if too_many || argc != 0 {
                    crate::println!("ERR usage: hwca-seal");
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.seal_admin(lock) {
                    Ok(admin_keys) => crate::println!(
                        "OK SEALED admin_keys={} cold_gen={}",
                        admin_keys,
                        core.status().cold_generation
                    ),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-admin-nonce" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || argc != 0 {
                    crate::println!("ERR usage: hwca-admin-nonce");
                    return true;
                }
                let Ok(nonce) = self.trng.fill_32() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let up = self.uptime.uptime_secs();
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.issue_ssh_nonce(*nonce, up) {
                    Ok((id, n)) => crate::println!("OK NONCE {} {}", id, Self::hex_string(&n)),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-wipe" => {
                if too_many || argc != 1 || (args[0] != "CONFIRM" && args[0] != "FORCE") {
                    crate::println!(
                        "ERR usage: hwca-wipe CONFIRM|FORCE (unsealed provisioning or hwca-admin)"
                    );
                    return true;
                }
                if self.collateral_err && args[0] != "FORCE" {
                    crate::println!("ERR CollateralUnavailableUseForce");
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                if lock != ProdLock::Arm {
                    crate::println!("ERR {:?}", HwcaError::ProdLocked);
                    return true;
                }
                if let Some(core) = self.core.as_mut() {
                    match core.factory_wipe(lock) {
                        Ok(()) => {
                            self.storage_corrupt = false;
                            self.collateral_err = false;
                            crate::println!("OK WIPED");
                        }
                        Err(e) => crate::println!("ERR {:?}", e),
                    }
                } else {
                    // Storage was corrupt or collateral was unavailable on boot: erase directly
                    // via hwca_core::storage::wipe_all and reload state cleanly.
                    let mut st = Bao1xRramStorage::new();
                    match hwca_core::storage::wipe_all(&mut st) {
                        Ok(()) => {
                            #[cfg(feature = "collateral-wrap")]
                            {
                                self.collateral_ok =
                                    Bao1xRramStorage::read_collateral_secret().is_ok();
                            }
                            match HwcaCore::load(Bao1xCrypto, st) {
                                Ok(fresh) => {
                                    self.core = Some(fresh);
                                    self.storage_corrupt = false;
                                    self.collateral_err = false;
                                    crate::println!("OK WIPED");
                                }
                                Err(HwcaError::StorageIoError) => {
                                    self.core = None;
                                    self.storage_corrupt = false;
                                    self.collateral_err = true;
                                    crate::println!("OK WIPED (collateral still unavailable)");
                                }
                                Err(e) => crate::println!("ERR {:?}", e),
                            }
                        }
                        Err(e) => crate::println!("ERR {:?}", e),
                    }
                }
                true
            }
            "hwca-reset" => {
                if too_many || argc != 0 {
                    crate::println!("ERR usage: hwca-reset (unsealed provisioning or hwca-admin)");
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                if lock != ProdLock::Arm {
                    crate::println!("ERR {:?}", HwcaError::ProdLocked);
                    return true;
                }
                // Drop HwcaCore immediately so CaSecrets::ZeroizeOnDrop runs before hardware reset.
                self.core = None;
                scrub_stack_2k();
                crate::println!("OK RESETTING");
                crate::platform::delay(50);
                wipe_ram_and_hw_reset();
            }
            "hwca-init" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                let lock = self.unauthenticated_admin_lock();
                if lock != ProdLock::Arm {
                    crate::println!("ERR {:?}", HwcaError::ProdLocked);
                    return true;
                }
                let rp_id = if argc >= 1 {
                    args[0].as_bytes()
                } else {
                    DEFAULT_RP_ID
                };
                let tls_suffix = if argc >= 2 {
                    args[1].as_bytes()
                } else {
                    DEFAULT_TLS_SUFFIX
                };
                // Preserve exact trailing TLS Issuer CN substring (spaces allowed, no Vec needed).
                let tls_cn_bytes: &[u8] = if argc >= 3 {
                    Self::tail_after_tokens(line, 3).unwrap_or(DEFAULT_TLS_ISSUER_CN)
                } else {
                    DEFAULT_TLS_ISSUER_CN
                };
                let Ok(mut ssh_sk) = self.trng.gen_p384_scalar() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Ok(mut tls_sk) = self.trng.gen_p384_scalar() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.init_provision(
                    lock,
                    &mut ssh_sk,
                    &mut tls_sk,
                    rp_id,
                    tls_suffix,
                    tls_cn_bytes,
                ) {
                    Ok(()) => crate::println!("OK INITIALIZED cold_bank=A cold_gen=1"),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-init-import" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                if argc < 5 {
                    crate::println!(
                        "ERR usage: hwca-init-import <ssh_sk_hex_96> <init_serial> <rp_id> <tls_suffix> <tls_issuer_cn...>"
                    );
                    return true;
                }
                let lock = self.unauthenticated_admin_lock();
                if lock != ProdLock::Arm {
                    crate::println!("ERR {:?}", HwcaError::ProdLocked);
                    return true;
                }
                let mut ssh_sk = Zeroizing::new([0u8; P384_SECRET_LEN]);
                if let Err(e) = decode_hex_exact(args[0].as_bytes(), &mut *ssh_sk) {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
                let init_serial = match parse_u64_dec(args[1].as_bytes()) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let rp_id = args[2].as_bytes();
                let tls_suffix = args[3].as_bytes();
                let Some(tls_cn_bytes) = Self::tail_after_tokens(line, 5) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                // TLS Intermediate CA key is ALWAYS generated freshly on-chip via RO-TRNG.
                let Ok(mut tls_sk) = self.trng.gen_p384_scalar() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.init_provision_with_serial(
                    lock,
                    &mut ssh_sk,
                    &mut tls_sk,
                    init_serial,
                    rp_id,
                    tls_suffix,
                    tls_cn_bytes,
                ) {
                    Ok(()) => crate::println!(
                        "OK INITIALIZED cold_bank=A cold_gen=1 ssh_serial={}",
                        init_serial
                    ),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-set-policy" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                if too_many || argc != 4 {
                    crate::println!(
                        "ERR usage: hwca-set-policy <ipv4_cidr|none> <ipv6_cidr|none> <agent_src_cidr|none> <webauthn_origin|none>"
                    );
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                let ipv4 = if args[0] == "none" {
                    None
                } else {
                    match parse_ipv4_cidr(args[0].as_bytes()) {
                        Ok(c) => Some(c),
                        Err(e) => {
                            crate::println!("ERR {:?}", e);
                            return true;
                        }
                    }
                };
                let ipv6 = if args[1] == "none" {
                    None
                } else {
                    match parse_ipv6_cidr(args[1].as_bytes()) {
                        Ok(c) => Some(c),
                        Err(e) => {
                            crate::println!("ERR {:?}", e);
                            return true;
                        }
                    }
                };
                let agent_src = if args[2] == "none" {
                    None
                } else {
                    Some(args[2].as_bytes())
                };
                let origin = if args[3] == "none" {
                    None
                } else {
                    Some(args[3].as_bytes())
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.set_extended_policy(lock, ipv4, ipv6, agent_src, origin) {
                    Ok(()) => crate::println!(
                        "OK POLICY_UPDATED cold_gen={}",
                        core.status().cold_generation
                    ),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-config" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                if argc < 3 {
                    crate::println!(
                        "ERR usage: hwca-config <rp_id> <tls_suffix> <tls_issuer_cn...>"
                    );
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                let Some(cn_bytes) = Self::tail_after_tokens(line, 3) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.update_policy_config(
                    lock,
                    args[0].as_bytes(),
                    args[1].as_bytes(),
                    cn_bytes,
                ) {
                    Ok(()) => crate::println!(
                        "OK CONFIG_UPDATED cold_gen={}",
                        core.status().cold_generation
                    ),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-set-ski" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                if too_many || argc != 1 {
                    crate::println!("ERR usage: hwca-set-ski <ski_hex_40|none>");
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                let ski = if args[0] == "none" {
                    None
                } else {
                    let mut buf = [0u8; 20];
                    if let Err(e) = decode_hex_exact(args[0].as_bytes(), &mut buf) {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                    Some(buf)
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.set_tls_ca_ski(lock, ski) {
                    Ok(()) => {
                        crate::println!("OK SKI_UPDATED cold_gen={}", core.status().cold_generation)
                    }
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-enroll" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                if too_many || !(3..=5).contains(&argc) {
                    crate::println!(
                        "ERR usage: hwca-enroll <slot> <p384_sec1_hex_194> <init_sign_count> [allow_zero_sc 0|1] [scope ctap2|webauthn]"
                    );
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                let slot = match parse_usize_dec(args[0].as_bytes()) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let mut pk = [0u8; P384_PUBKEY_LEN];
                if let Err(e) = decode_hex_exact(args[1].as_bytes(), &mut pk) {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
                let sc = match parse_u32_dec(args[2].as_bytes()) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let allow_zero = if argc >= 4 {
                    match args[3] {
                        "0" => false,
                        "1" => true,
                        _ => {
                            crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                            return true;
                        }
                    }
                } else {
                    false
                };
                let scope = if argc == 5 {
                    match KeyScope::from_bytes(args[4].as_bytes()) {
                        Some(s) => s,
                        None => {
                            crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                            return true;
                        }
                    }
                } else {
                    KeyScope::DirectCtap2
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.enroll_yubikey_scoped(lock, slot, pk, sc, allow_zero, scope) {
                    Ok(()) => crate::println!(
                        "OK ENROLLED slot={} scope={} init_sign_count={} cold_gen={}",
                        slot,
                        scope.as_str(),
                        sc,
                        core.status().cold_generation
                    ),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-revoke" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if !self.trng.healthy {
                    crate::println!("ERR TrngFault");
                    return true;
                }
                if too_many || argc != 1 {
                    crate::println!("ERR usage: hwca-revoke <slot>");
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                let slot = match parse_usize_dec(args[0].as_bytes()) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.revoke_yubikey(lock, slot) {
                    Ok(()) => crate::println!(
                        "OK REVOKED slot={} cold_gen={}",
                        slot,
                        core.status().cold_generation
                    ),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-nonce" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || argc != 0 {
                    crate::println!("ERR usage: hwca-nonce");
                    return true;
                }
                if let Err(msg) = self.check_signing_posture() {
                    crate::println!("ERR {}", msg);
                    return true;
                }
                let Ok(nonce) = self.trng.fill_32() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let up = self.uptime.uptime_secs();
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.issue_ssh_nonce(*nonce, up) {
                    Ok((id, n)) => crate::println!("OK NONCE {} {}", id, Self::hex_string(&n)),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-sign" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || argc != 8 {
                    crate::println!(
                        "ERR usage: hwca-sign <nonce_id> <user_ed25519_hex_64> <principal> <valid_after> <valid_before> <slot> <auth_data_hex_74> <p384_sig_rs_hex_192>"
                    );
                    return true;
                }
                if let Err(msg) = self.check_signing_posture() {
                    crate::println!("ERR {}", msg);
                    return true;
                }
                let Ok(nonce_id) = parse_u32_dec(args[0].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let mut user_pub = [0u8; 32];
                if let Err(e) = decode_hex_exact(args[1].as_bytes(), &mut user_pub) {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
                let Some(principal) = SshPrincipal::from_bytes(args[2].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::UnknownPrincipal);
                    return true;
                };
                let Ok(va) = parse_u64_dec(args[3].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(vb) = parse_u64_dec(args[4].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(slot) = parse_usize_dec(args[5].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let mut auth_buf = [0u8; 64];
                let auth_len = match decode_hex_var(args[6].as_bytes(), &mut auth_buf) {
                    Ok(n) => n,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let mut sig_rs = [0u8; P384_SIG_LEN];
                if let Err(e) = decode_hex_exact(args[7].as_bytes(), &mut sig_rs) {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
                let Ok(cert_nonce) = self.trng.fill_32() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Ok(hedg_ad) = self.trng.fill_48() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let up = self.uptime.uptime_secs();
                let req = SshCertRequest {
                    user_ed25519_pub: user_pub,
                    principal,
                    valid_after: va,
                    valid_before: vb,
                };
                let mut cert_buf = [0u8; 1024];
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.verify_and_sign_ssh(
                    nonce_id,
                    req,
                    slot,
                    &auth_buf[..auth_len],
                    &sig_rs,
                    *cert_nonce,
                    &hedg_ad,
                    up,
                    None,
                    &mut cert_buf,
                ) {
                    Ok((cert_len, serial)) => {
                        let b64 = general_purpose::STANDARD.encode(&cert_buf[..cert_len]);
                        crate::println!(
                            "OK CERT_SSH {} ssh-ed25519-cert-v01@openssh.com {} hwca#{}",
                            serial,
                            b64,
                            serial
                        );
                    }
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-sign-webauthn" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || argc != 9 {
                    crate::println!(
                        "ERR usage: hwca-sign-webauthn <nonce_id> <user_ed25519_hex_64> <principal> <valid_after> <valid_before> <slot> <auth_data_hex_74> <p384_sig_rs_hex_192> <client_data_json_hex>"
                    );
                    return true;
                }
                if let Err(msg) = self.check_signing_posture() {
                    crate::println!("ERR {}", msg);
                    return true;
                }
                let Ok(nonce_id) = parse_u32_dec(args[0].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let mut user_pub = [0u8; 32];
                if let Err(e) = decode_hex_exact(args[1].as_bytes(), &mut user_pub) {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
                let Some(principal) = SshPrincipal::from_bytes(args[2].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::UnknownPrincipal);
                    return true;
                };
                let Ok(va) = parse_u64_dec(args[3].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(vb) = parse_u64_dec(args[4].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(slot) = parse_usize_dec(args[5].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let mut auth_buf = [0u8; 64];
                let auth_len = match decode_hex_var(args[6].as_bytes(), &mut auth_buf) {
                    Ok(n) => n,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let mut sig_rs = [0u8; P384_SIG_LEN];
                if let Err(e) = decode_hex_exact(args[7].as_bytes(), &mut sig_rs) {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
                let mut cdj_buf = [0u8; MAX_WEBAUTHN_CLIENT_DATA_LEN];
                let cdj_len = match decode_hex_var(args[8].as_bytes(), &mut cdj_buf) {
                    Ok(n) => n,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let Ok(cert_nonce) = self.trng.fill_32() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Ok(hedg_ad) = self.trng.fill_48() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let up = self.uptime.uptime_secs();
                let req = SshCertRequest {
                    user_ed25519_pub: user_pub,
                    principal,
                    valid_after: va,
                    valid_before: vb,
                };
                let mut cert_buf = [0u8; 1024];
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.verify_and_sign_ssh_ex(
                    nonce_id,
                    req,
                    slot,
                    ChallengeMode::WebAuthn {
                        client_data_json: &cdj_buf[..cdj_len],
                    },
                    &auth_buf[..auth_len],
                    &sig_rs,
                    *cert_nonce,
                    &hedg_ad,
                    up,
                    None,
                    &mut cert_buf,
                ) {
                    Ok((cert_len, serial)) => {
                        let b64 = general_purpose::STANDARD.encode(&cert_buf[..cert_len]);
                        crate::println!(
                            "OK CERT_SSH {} ssh-ed25519-cert-v01@openssh.com {} hwca#{}",
                            serial,
                            b64,
                            serial
                        );
                    }
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-sign-dev" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || argc != 3 {
                    crate::println!(
                        "ERR usage: hwca-sign-dev <user_ed25519_hex_64> <valid_after> <valid_before>"
                    );
                    return true;
                }
                if let Err(msg) = self.check_signing_posture() {
                    crate::println!("ERR {}", msg);
                    return true;
                }
                let mut user_pub = [0u8; 32];
                if let Err(e) = decode_hex_exact(args[0].as_bytes(), &mut user_pub) {
                    crate::println!("ERR {:?}", e);
                    return true;
                }
                let Ok(va) = parse_u64_dec(args[1].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(vb) = parse_u64_dec(args[2].as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(cert_nonce) = self.trng.fill_32() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Ok(hedg_ad) = self.trng.fill_48() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let up = self.uptime.uptime_secs();
                let mut cert_buf = [0u8; 1024];
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                match core.sign_dev_ssh(
                    user_pub,
                    va,
                    vb,
                    *cert_nonce,
                    &hedg_ad,
                    up,
                    None,
                    &mut cert_buf,
                ) {
                    Ok((cert_len, serial)) => {
                        let b64 = general_purpose::STANDARD.encode(&cert_buf[..cert_len]);
                        crate::println!(
                            "OK CERT_SSH {} ssh-ed25519-cert-v01@openssh.com {} hwca#{}",
                            serial,
                            b64,
                            serial
                        );
                    }
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-tls-csr" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || argc != 0 {
                    crate::println!("ERR usage: hwca-tls-csr (unsealed provisioning or hwca-admin)");
                    return true;
                }
                let lock = self.admin_lock_for(verified_admin);
                if lock != ProdLock::Arm {
                    crate::println!("ERR {:?}", HwcaError::ProdLocked);
                    return true;
                }
                let Ok(hedg_ad) = self.trng.fill_48() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Some(core) = self.core.as_ref() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                let mut csr_buf = [0u8; 768];
                match core.generate_tls_ca_csr(lock, &hedg_ad, &mut csr_buf) {
                    Ok(n) => {
                        let b64 = general_purpose::STANDARD.encode(&csr_buf[..n]);
                        crate::println!("OK TLS_CSR_B64 {}", b64);
                    }
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-tls-sign" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || (argc != 5 && argc != 6) {
                    crate::println!(
                        "ERR usage: hwca-tls-sign <dns_csv> [ip_csv|none] <not_before> <not_after> <p384|ed25519|rsa> <leaf_pub_hex>"
                    );
                    return true;
                }
                let lock = match self.check_signing_posture() {
                    Ok(l) => l,
                    Err(msg) => {
                        crate::println!("ERR {}", msg);
                        return true;
                    }
                };
                let up = self.uptime.uptime_secs();
                if lock != ProdLock::Arm && up < COLD_BOOT_TLS_COOLDOWN_SECS {
                    crate::println!("ERR {:?}", HwcaError::RateLimited);
                    return true;
                }
                let (dns_arg, ip_arg, nb_arg, na_arg, alg_arg, pub_arg) = if argc == 5 {
                    (args[0], "none", args[1], args[2], args[3], args[4])
                } else {
                    (args[0], args[1], args[2], args[3], args[4], args[5])
                };
                let (dns_sans, dns_n) = match Self::parse_dns_csv(dns_arg) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let (ip_sans, ip_n) = match Self::parse_ip_csv(ip_arg) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let Ok(nb) = parse_u64_dec(nb_arg.as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(na) = parse_u64_dec(na_arg.as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(serial_rand) = self.trng.fill_8() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Ok(hedg_ad) = self.trng.fill_48() else {
                    crate::println!("ERR TrngFault");
                    return true;
                };
                let Some(core) = self.core.as_mut() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                let mut cert_buf = [0u8; 2304];
                let res = match alg_arg {
                    "p384" => {
                        let mut pk = [0u8; P384_PUBKEY_LEN];
                        if let Err(e) = decode_hex_exact(pub_arg.as_bytes(), &mut pk) {
                            crate::println!("ERR {:?}", e);
                            return true;
                        }
                        core.sign_tls_leaf_multi(
                            &dns_sans[..dns_n],
                            &ip_sans[..ip_n],
                            nb,
                            na,
                            LeafPublicKey::P384(&pk),
                            *serial_rand,
                            &hedg_ad,
                            None,
                            up,
                            &mut cert_buf,
                        )
                    }
                    "ed25519" => {
                        let mut pk = [0u8; 32];
                        if let Err(e) = decode_hex_exact(pub_arg.as_bytes(), &mut pk) {
                            crate::println!("ERR {:?}", e);
                            return true;
                        }
                        core.sign_tls_leaf_multi(
                            &dns_sans[..dns_n],
                            &ip_sans[..ip_n],
                            nb,
                            na,
                            LeafPublicKey::Ed25519(&pk),
                            *serial_rand,
                            &hedg_ad,
                            None,
                            up,
                            &mut cert_buf,
                        )
                    }
                    "rsa" => {
                        let mut mod_buf = [0u8; 512];
                        let mod_len = match decode_hex_var(pub_arg.as_bytes(), &mut mod_buf) {
                            Ok(n) if n == 256 || n == 512 => n,
                            Ok(_) => {
                                crate::println!("ERR {:?}", HwcaError::InvalidPublicKey);
                                return true;
                            }
                            Err(e) => {
                                crate::println!("ERR {:?}", e);
                                return true;
                            }
                        };
                        core.sign_tls_leaf_multi(
                            &dns_sans[..dns_n],
                            &ip_sans[..ip_n],
                            nb,
                            na,
                            LeafPublicKey::RsaE65537(&mod_buf[..mod_len]),
                            *serial_rand,
                            &hedg_ad,
                            None,
                            up,
                            &mut cert_buf,
                        )
                    }
                    _ => {
                        crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                        return true;
                    }
                };
                match res {
                    Ok((len, serial)) => {
                        let b64 = general_purpose::STANDARD.encode(&cert_buf[..len]);
                        crate::println!("OK CERT_TLS {} {}", serial, b64);
                    }
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            "hwca-tls-check" => {
                if !self.check_storage_ready() {
                    return true;
                }
                if too_many || (argc != 4 && argc != 5) {
                    crate::println!(
                        "ERR usage: hwca-tls-check <is_ca 0|1> <dns_csv> [ip_csv|none] <not_before> <not_after>"
                    );
                    return true;
                }
                let is_ca = match args[0] {
                    "0" => false,
                    "1" => true,
                    _ => {
                        crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                        return true;
                    }
                };
                let (dns_arg, ip_arg, nb_arg, na_arg) = if argc == 4 {
                    (args[1], "none", args[2], args[3])
                } else {
                    (args[1], args[2], args[3], args[4])
                };
                let (dns_sans, dns_n) = match Self::parse_dns_csv(dns_arg) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let (ip_sans, ip_n) = match Self::parse_ip_csv(ip_arg) {
                    Ok(v) => v,
                    Err(e) => {
                        crate::println!("ERR {:?}", e);
                        return true;
                    }
                };
                let Ok(nb) = parse_u64_dec(nb_arg.as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Ok(na) = parse_u64_dec(na_arg.as_bytes()) else {
                    crate::println!("ERR {:?}", HwcaError::BadWireCommand);
                    return true;
                };
                let Some(core) = self.core.as_ref() else {
                    crate::println!("ERR {:?}", HwcaError::StorageCorrupt);
                    return true;
                };
                let Ok(suffix) = core.tls_suffix() else {
                    crate::println!("ERR {:?}", HwcaError::NotInitialized);
                    return true;
                };
                let ipv4 = core.pinned_ipv4_cidr().ok().flatten();
                let ipv6 = core.pinned_ipv6_cidr().ok().flatten();
                match check_tls_leaf_sans_policy(
                    is_ca,
                    &dns_sans[..dns_n],
                    &ip_sans[..ip_n],
                    suffix,
                    ipv4,
                    ipv6,
                    nb,
                    na,
                ) {
                    Ok(()) => crate::println!("OK TLS_POLICY_ALLOWED {}", dns_arg),
                    Err(e) => crate::println!("ERR {:?}", e),
                }
                true
            }
            _ => false,
        }
    }

    fn parse_dns_csv(s: &str) -> Result<([&[u8]; MAX_TLS_DNS_SANS], usize), HwcaError> {
        let mut out: [&[u8]; MAX_TLS_DNS_SANS] = [&[]; MAX_TLS_DNS_SANS];
        let mut n = 0usize;
        if s.is_empty() {
            return Err(HwcaError::TlsInvalidDomain);
        }
        for tok in s.split(',') {
            if tok.is_empty() || n >= MAX_TLS_DNS_SANS {
                return Err(HwcaError::TlsInvalidDomain);
            }
            out[n] = tok.as_bytes();
            n += 1;
        }
        Ok((out, n))
    }

    fn parse_ip_csv(s: &str) -> Result<([IpSan; MAX_TLS_IP_SANS], usize), HwcaError> {
        let mut out: [IpSan; MAX_TLS_IP_SANS] = [IpSan::V4([0; 4]); MAX_TLS_IP_SANS];
        if s.is_empty() || s == "none" || s == "-" {
            return Ok((out, 0));
        }
        let mut n = 0usize;
        for tok in s.split(',') {
            if tok.is_empty() || n >= MAX_TLS_IP_SANS {
                return Err(HwcaError::TlsInvalidIpSan);
            }
            let b = tok.as_bytes();
            let ip = if let Ok(v4) = parse_ipv4(b) {
                IpSan::V4(v4)
            } else if let Ok(v6) = parse_ipv6(b) {
                IpSan::V6(v6)
            } else {
                return Err(HwcaError::TlsInvalidIpSan);
            };
            out[n] = ip;
            n += 1;
        }
        Ok((out, n))
    }

    /// Return the trimmed tail of `line` starting at the `skip`-th whitespace-separated token
    /// (0-indexed: `skip == 3` returns everything from token 3 onward, preserving interior spaces).
    fn tail_after_tokens(line: &str, skip: usize) -> Option<&[u8]> {
        let b = line.as_bytes();
        let mut i = 0usize;
        let mut tok = 0usize;
        while i < b.len() {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= b.len() {
                return None;
            }
            if tok == skip {
                let mut end = b.len();
                while end > i && b[end - 1].is_ascii_whitespace() {
                    end -= 1;
                }
                return Some(&b[i..end]);
            }
            while i < b.len() && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            tok += 1;
        }
        None
    }
}
