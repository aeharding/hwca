# `hwca` — Formally Verified Hardware Certificate Authority

A hardware-agnostic, `#![no_std]`, `#![forbid(unsafe_code)]`, **AWS Kani-verified** policy-enforcing hardware Certificate Authority, with **Baochip Dabao (`Baochip-1x` RISC-V)** as the flagship open-silicon reference target.

## Why `hwca` Exists

Standard HSMs (YubiHSM2, PKCS#11 tokens, TPM 2.0) prevent private-key **extraction**, not private-key **misuse** — they act as blind signing oracles. If the router or CA host is compromised, an attacker asks the HSM to sign a rogue `cA=true` sub-CA, a wildcard cert, or a long-lived `ssh-prod` cert, and the HSM blindly signs it.

`hwca` constructs both **OpenSSH user certificates** and **DER X.509 v3 TLS leaf certificates** strictly **on-chip** behind formally proved invariants:

- **100% P-384 / SHA-384 (`ES384` + `ecdsa-sha2-nistp384` + `ecdsa-with-SHA384`), zero P-256 anywhere** — hedged RFC 6979 §3.6 signing (`ad` from hardware RO-TRNG), low-`s` normalization, verify-after-sign glitch detection, and an algorithm-agnostic core ready for future post-quantum ML-DSA/SLH-DSA upgrades.
- **Protocol v2 zero-trust relay & on-chip CTAP2 `ES384` verification:**
  1. `hwca` mints a raw single-use 256-bit TRNG nonce (`hwca-nonce`, 4-slot ring, 60 s hardware `ticktimer` uptime expiry).
  2. The user's workstation (`yubikey_hwca.py`) **independently computes** `clientDataHash = SHA256("hwca-v2:ssh-user:es384" || SHA256(pinned_rp_id) || nonce || local_ed25519_pub || u16_be(len) || policy_name || valid_after_be || valid_before_be)` and signs it on a physical YubiKey (`UP=1`, `UV=1`, strict 37-byte CTAP2 `authenticatorData`, `AT=0`, `BS=0`, `ED=0`).
  3. `hwca` recomputes the exact same hash on-chip, verifies `ES384` against a pinned YubiKey public key, enforces strictly monotonic `signCount` + `SshPrincipal` TTL/extension rules (including distinct `agent-home`/`agent-prod` zero-extension classes), commits the updated counter to the hot ring **before** signing, and emits the P-384 OpenSSH cert. A rooted host router acting as transport relay **cannot** swap the user key, principal, or TTL!
- **Structural non-bypassable X.509 v3 TLS leaf policy:** Automated TLS leaf renewals hard-code critical `BasicConstraints: CA:FALSE`, support `1..=16` explicit ASCII DNS SANs inside the pinned suffix (zero wildcards, zero R-LDH/Punycode `--`, zero all-numeric TLDs) plus `0..=4` IPv4/IPv6 SANs strictly inside pinned CIDRs (fail-closed if unpinned), validate P-384, Ed25519, and leaf-only RSA-2048/4096 (`e=65537`) SPKIs (CA signing stays 100% P-384/SHA-384), emit RFC 5280 Appendix A.1 compliant empty `Subject {}` + critical `SAN` when `SAN > 64` bytes, enforce `TTL <= 14d` and rate limiting (`>= 10 s` + cold-boot cooldown), and generate globally unique 128-bit serials (`boot_epoch || session_seq || trng_rand`) with **zero per-cert RRAM wear**.
- **WebAuthn `ES384` Agent JIT + `source-address` pinning:** Scoped `webauthn` YubiKey slots verify strict WebAuthn `clientDataJSON` (`type`, `challenge`, pinned `origin`, `crossOrigin:false`) on-chip, restricted strictly to `agent-home`/`agent-prod` (`<= 15m`, zero SSH extensions, optional pinned `source-address` critical option). Human certs (`ssh-dev`/`ssh-home`/`ssh-prod`/`ssh-backup`) emit strictly `permit-port-forwarding` + `permit-pty` (zero agent forwarding, zero X11, zero `permit-user-rc`).
- **Zero-export deterministic SSH User CA recovery:** `hwca-init-import` (blank-only in unsealed provisioning mode, USB echo suppressed) loads an offline HKDF-SHA384-derived SSH User CA scalar onto a fresh/replacement board with an explicit starting serial while keeping the TLS Intermediate CA strictly non-exportable and generated fresh on-chip via RO-TRNG. Zero key-export command exists in firmware.
- **Zero-jumper sealed + YubiKey-authenticated admin (v0.4.0):**
  - While unsealed AND `bootwait=ENABLED` (initial provisioning / recovery): `hwca-init`, `hwca-init-import`, `hwca-set-policy`, `hwca-tls-csr`, `hwca-set-ski`, `hwca-enroll`, and `hwca-seal` run cleanly with zero physical GPIO jumper required.
  - Once `hwca-seal` is burned into Cold A/B (`FLAG_SEALED`, requiring ≥ 1 enrolled `DirectCtap2` YubiKey), unauthenticated admin is **permanently refused** (`ERR ProdLocked`) — even if `bootwait` is later re-enabled. Every post-seal mutation (`hwca-enroll`, `hwca-revoke`, `hwca-set-policy`, `hwca-config`, `hwca-set-ski`, `hwca-tls-csr`, `hwca-wipe`, `hwca-reset`) MUST pass through `hwca-admin` with a fresh TRNG nonce (`hwca-admin-nonce`) and a live enrolled `DirectCtap2` YubiKey `ES384` PIN+touch assertion (`hwca-v2:admin:es384 || rp_id_hash || nonce || u16_be(len) || inner_cmd`). Last-key lockout guards forbid revoking or downgrading the final remaining `DirectCtap2` key while sealed.
- **Hardware-bound Cold A/B encryption (`COLLATERAL_SECRET` + custom YubiKey-locked `boot1`, v0.4.0):**
  - Optional `--collateral-wrap` wraps Cold A/B CA banks (`0x603B_E000` / `0x603B_F000`, 1088 B each) inside formally verified `HWCAW001` Encrypt-then-MAC envelopes (`HMAC-SHA384` + 192-bit TRNG nonce + `SHA-384`-CTR) keyed by Baochip-1x's 96-byte hardware `COLLATERAL_SECRET` (ACRAM slots `261..263`).
  - Pair with our YubiKey-locked custom `boot1` (`targets/dabao/build-boot1.sh`, `scripts/fido_sign_bao1x.py` — uses your existing FIDO2 Ed25519 YubiKeys with zero raw signing keys or PINs on disk, zero Baochip/dev keys in `boot1`). Factory `boot0` (`mutual_distrust` + `BOOT1_RECEIPT_SLOTS`) **automatically wipes `COLLATERAL_SECRET` before any unauthorized `boot1`/`alt-boot1` runs a single instruction**.
- **Power-loss-safe Split Cold A/B + 16-Slot Hot Ring RRAM persistence:**
  - Cold Bank A (`0x603B_E000`) & Bank B (`0x603B_F000`), 1024 B (or 1088 B `HWCAW001` wrapped) each with SHA-384 integrity MAC — written **only** during provisioning or YubiKey-authenticated `hwca-admin` (zero daily wear on CA private keys).
  - Hot Circular Ring (`0x603C_0000`, 16 × 64 B slots with 128-bit SHA-384 tags) — wear-leveled across ~160,000 SSH cert / boot-epoch updates with torn-write rollback protection.
- **Hardened bare-metal firmware:** Replaces upstream `xous-core/baremetal` REPL with a strict `hwca-*`-only static-buffer allowlist (verified by post-build ELF & symbol audits — zero `peek`, `poke`, `rram`, `clocks`, `sensor`, `mesh`, `actest`, or `PM_CFGD_REGION` `0x603D_C000` `Fw0` NMI calls; 4-byte aligned `_start_trap_aligned` for RV32 `mtvec`), wraps the allocator in a `critical_section` lock, enables Baochip-1x `IRQARRAY13` hardware glitch/ECC detection, wipes SRAM on panic, and enforces `BootWaitCoding::Disable` on-chip once sealed.

## Security Model & Honest Threat Boundaries

| Threat | Defense |
| :--- | :--- |
| **Rooted router / relay host** (attempts to mint rogue SSH cert, swap key/principal/TTL, mint `cA=true` or wildcard TLS cert, or flood RRAM wear) | **Blocked:** Protocol v2 client-recomputed `clientDataHash` + YubiKey `ES384` + monotonic `signCount`; structural `CA:FALSE` + suffix/TTL/rate-limit policy; zero-RRAM-wear TLS serials; stripped `hwca-*`-only REPL; all post-seal admin (`hwca-enroll`/`revoke`/`wipe`/`reset`) gated behind YubiKey-authenticated `hwca-admin`. |
| **Rooted USB host attempting to power-cycle Dabao into `boot1` to flash a key dumper** | **Blocked in production:** (1) Disable `bootwait` (`bootwait disable` in `boot1`) so `boot1` jumps directly to `hwca` before initializing USB (cannot hold physical `BOOT` button over USB); (2) Once sealed, `hwca` reads `BootWaitCoding` on-chip and **refuses SSH/TLS signing** while `bootwait` is enabled; (3) For full transport airgap, connect the router over a dedicated UART (`PC11`/`PC10`) + power-only USB cable rather than USB data. |
| **Physical theft / evil-maid with physical `BOOT` button access** | **Blocked with custom YubiKey-locked `boot1` + `--collateral-wrap` + `hwca-seal`:** (1) Custom `boot1` strips all Baochip/`dev` keys and only boots `hwca` images signed by your physical YubiKeys (FIDO2 Ed25519). If a thief flashes *any* other `boot1` or toggles `altboot`, immutable factory `boot0` detects the key/countersig mismatch and **wipes `COLLATERAL_SECRET` before their code executes**, leaving only unbreakable `HWCAW001` ciphertext on RRAM; (2) Because admin is permanently sealed (`FLAG_SEALED`) to your enrolled YubiKeys (zero jumper bypass), a thief **cannot** enroll a rogue YubiKey or mint SSH certs even with full physical possession of the live board. |
| **CA availability / hardware loss recovery** | Provision **two** `hwca` boards (active + cold spare) plus an offline air-gapped recovery CA key in your safe, and list all three public keys in `TrustedUserCAKeys`. |

## Workspace Layout

| Path | Description |
| :--- | :--- |
| `crates/hwca-core/` | Hardware-agnostic `#![no_std]` / `#![forbid(unsafe_code)]` CA engine, `HWCAW001` authenticated Cold envelope (`envelope.rs`), split Cold A/B + Hot Ring storage, OpenSSH cert encoder, DER X.509 v3 leaf & PKCS#10 CSR encoder, and **30 AWS Kani proofs** |
| `targets/dabao/` | Hardened Baochip Dabao (`Baochip-1x`) firmware glue (`hsm.rs`), stripped `hwca-*`-only REPL (`repl.rs`), `xous-core` baremetal & custom-`boot1` overlays (`patch_xous_baremetal.py`, `patch_xous_boot1.py`), and builders (`build-dabao.sh`, `build-boot1.sh`, `build-boot-updater.sh`) |
| `targets/dabao/case/` | Parametric, support-free snap-fit 3D-printable Baochip Dabao `v3c` enclosure (`build_case.py`, print-ready STLs, STEP) |
| `scripts/fido_sign_bao1x.py` | Zero-PIN-on-disk FIDO2 YubiKey Ed25519 firmware signer & offline `boot0`/`boot1` verifier (`enroll`, `sign-boot1`, `sign-app`, `verify-boot1`, `verify-app`) |
| `scripts/flash_uf2.py` | Pre-flight-validated synchronous ACK-checked UF2 serial flasher over `boot1` |
| `scripts/yubikey_hwca.py` | Protocol v2 zero-trust host CLI (`info`, `init`, `init-import`, `set-policy`, `enroll-yubikey`, `revoke-yubikey`, `seal`, `wipe`, `sign-ssh`, `tls-csr`, `set-ski`, `tls-leaf`, `reset`; supports `--url` HTTPS gateway, fallback YubiKey slot, and `--admin-slot` YubiKey-authenticated `hwca-admin`) |
| `scripts/test_scripts.py` | Unit tests verifying Protocol v2 hash vector parity, OpenSSH/DER/SPKI parsers, and UF2 pre-flight checks |

## Quick Verification (Host)

```bash
# 1. Unit tests (including real OpenSSH `ssh-keygen -L` & 3-tier OpenSSL `verify` + >64B SAN)
cargo test --locked -p hwca-core

# 2. Clippy + #![no_std] RISC-V checks
cargo clippy --locked -p hwca-core --all-targets -- -D warnings
cargo check --locked -p hwca-core --target riscv32imac-unknown-none-elf

# 3. Host script unit tests
python3 -m unittest discover -s scripts -p 'test_*.py' -v

# 4. Formal verification (all 30 AWS Kani bounded model-checking proofs)
cargo kani -p hwca-core --no-default-features -j --output-format terse
```

## Dabao Hardware Build & Bring-Up

### 1. Build Hardened Firmware
```bash
# Hardened production build with hardware COLLATERAL_SECRET wrapping (recommended, requires custom boot1 below)
XOUS_CORE_DIR=/path/to/xous-core ./targets/dabao/build-dabao.sh --collateral-wrap

# Unwrapped bench build (no custom boot1 required)
XOUS_CORE_DIR=/path/to/xous-core ./targets/dabao/build-dabao.sh
```
`build-dabao.sh` automatically validates every UF2 block (`0x6006_0000..0x600A_0000`, family `0xa7d76373`), runs a post-build ELF audit failing if any upstream debug command remains linked, and runs a symbol audit verifying 4-byte aligned `_start_trap_aligned` and zero `PM_CFGD_REGION` (`0x603D_C000`) `Fw0` NMI calls.

### 1b. YubiKey-Locked Custom `boot1` + `COLLATERAL_SECRET` Auto-Wipe
Uses your existing physical YubiKeys (**YubiKey 5.5+ / CTAP 2.1 with a FIDO2 PIN set**, FIDO2 Ed25519) — **zero raw private keys or PINs stored on disk**:

```bash
# 1. Enroll Main YubiKey (slot 0) and Backup YubiKey (slot 1) -> public keys + cred IDs only
python3 scripts/fido_sign_bao1x.py enroll --out ~/.config/hwca-boot1-keys.json --slot 0 --tag hw01 --name main
python3 scripts/fido_sign_bao1x.py enroll --out ~/.config/hwca-boot1-keys.json --slot 1 --tag hw02 --name backup

# 2. Build generic thirdparty boot1 template + collateral-wrapped hwca-dabao
#    (Optionally pass `--anti-rollback <N>` to `build-boot1.sh` when upgrading an existing custom boot1.)
XOUS_CORE_DIR=/path/to/xous-core ./targets/dabao/build-boot1.sh
XOUS_CORE_DIR=/path/to/xous-core ./targets/dabao/build-dabao.sh --collateral-wrap

# 3. Inject your YubiKey pubkeys into boot1 & countersign by tapping Main YubiKey
python3 scripts/fido_sign_bao1x.py sign-boot1 \
  --in target/dabao/hwca-boot1-template.img \
  --keys ~/.config/hwca-boot1-keys.json --slot 0 \
  --dev-key /path/to/xous-core/devkey/dev.key \
  --out target/dabao/hwca-boot1-signed.img

# 4. Sign hwca-dabao-collateral.img by tapping Main (or Backup) YubiKey & verify against boot1
python3 scripts/fido_sign_bao1x.py sign-app \
  --in target/dabao/hwca-dabao-collateral.img \
  --keys ~/.config/hwca-boot1-keys.json --slot 0 \
  --boot1 target/dabao/hwca-boot1-signed.img \
  --out target/dabao/hwca-dabao-signed.img

# 5. Build A1-safe boot-updater.uf2 (zero boot0 touch, dual offline + on-chip verification)
XOUS_CORE_DIR=/path/to/xous-core ./targets/dabao/build-boot-updater.sh \
  --boot1 target/dabao/hwca-boot1-signed.img

# 6. Flash sequence on Dabao:
#    a) Hold BOOT + tap RESET -> flash target/dabao/hwca-boot-updater.uf2 (USB mass storage or
#       `flash_uf2.py --allow-updater`). DO NOT tap RESET or unplug USB! Wait ~10 s while
#       `boot-updater` verifies, flashes custom `boot1`, and auto-reboots cleanly into it.
#    b) Your custom `boot1` boots, provisions 96 B hardware `COLLATERAL_SECRET`, and stays at the
#       UF2 prompt (rejecting the old unsigned `boot-updater`). Flash `target/dabao/hwca-dabao-signed.uf2`.
#    c) Run `bootwait disable` + `boot` -> `boot1` verifies your YubiKey signature and launches
#       `hwca` with `COLLATERAL_WRAP ENABLED (oem_mode=1 collateral_pub=SET state=OK)`!
#
# Future `boot1` upgrades once locked down: sign the new `hwca-boot-updater.img` with
# `fido_sign_bao1x.py sign-app --allow-updater --boot1 <current-boot1.img>` before flashing.
```

### 2. Provision (Unsealed Mode, Zero Jumper)
Boot `hwca` with `bootwait` still enabled (`PROD_LOCK UNSEALED`, `ADMIN_SEALED false`), then run:

```bash
# 1. Initialize CA keys (or use `init-import --root-key ...` for deterministic HKDF-SHA384 SSH CA recovery)
python3 scripts/yubikey_hwca.py init \
  --rp-id ca.home.arpa \
  --tls-suffix .home.arpa \
  --tls-cn "hwca Intermediate CA"

# 2. Save the SSH CA pubkey locally (pin for zero-trust relay verification!)
python3 scripts/yubikey_hwca.py info | awk '/^SSH_CA_PUB_SSH /{$1=""; print substr($0,2)}' > ~/.config/hwca-ssh-ca.pub

# 3. Enroll Main YubiKey (ES384 / P-384, fw 5.6+) in slot 0 and Backup YubiKey in slot 1
python3 scripts/yubikey_hwca.py enroll-yubikey 0 --rp-id ca.home.arpa --scope ctap2 --cred-out ~/.config/hwca-cred-main.b64
python3 scripts/yubikey_hwca.py enroll-yubikey 1 --rp-id ca.home.arpa --scope ctap2 --cred-out ~/.config/hwca-cred-backup.b64

# 4. Export TLS Intermediate CA CSR, sign with offline Root CA, pin 20B SKI
python3 scripts/yubikey_hwca.py tls-csr --out /dev/shm/hwca-inter.csr.pem
# ... sign /dev/shm/hwca-inter.csr.pem with offline Root CA ...
python3 scripts/yubikey_hwca.py set-ski <40-hex-ski>

# 5. Permanently seal admin mode to your enrolled DirectCtap2 YubiKeys (one-way!)
python3 scripts/yubikey_hwca.py seal
```

### 3. Lock Down `boot1` & Mint Certificates
1. Reboot into `boot1` (before `bootwait` is disabled, a USB power-cycle enters `boot1` cleanly; afterward physical `BOOT`+`RESET` is required) and disable `bootwait`:
   ```text
   bootwait disable
   ```
2. Power-cycle Dabao — it auto-boots straight into `hwca`. Confirm `hwca-info` shows `PROD_LOCK SEALED`, `ADMIN_SEALED true`, `BOOTWAIT DISABLED`, `COLLATERAL_WRAP ENABLED (... state=OK)`, and `TRNG_HEALTH OK`.
3. Mint SSH user certificates via Protocol v2 + YubiKey ES384 tap (or manage keys/policy post-seal by adding `--admin-slot 0 --admin-cred-id-file ~/.config/hwca-cred-main.b64` to `enroll-yubikey`/`revoke-yubikey`/`set-policy`/`wipe`):

```bash
# Mint a 1-hour ssh-prod OpenSSH cert via Protocol v2 zero-trust relay + YubiKey ES384 tap
python3 scripts/yubikey_hwca.py sign-ssh 0 ssh-prod \
  --rp-id ca.home.arpa \
  --ca-pub ~/.config/hwca-ssh-ca.pub \
  --cred-id-file ~/.config/hwca-cred-main.b64 \
  --fallback-slot 1 --fallback-cred-id-file ~/.config/hwca-cred-backup.b64 \
  --user-pub ~/.ssh/id_ed25519.pub \
  --out ~/.ssh/id_ed25519-cert.pub
```
