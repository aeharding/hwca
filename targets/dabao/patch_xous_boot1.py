#!/usr/bin/env python3
"""Idempotent hardening overlay for upstream `xous-core/bao1x-boot/boot1` + `boot-updater`.

Applies the minimal, red-team-hardened changes needed for a YubiKey-locked third-party `hwca`
`boot1` leveraging Baochip-1x `boot0` mutual-distrust `COLLATERAL_SECRET` auto-wipe:
  1. Adds feature `hwca-baremetal-collateral = ["thirdparty"]` to `bao1x-boot/boot1/Cargo.toml`
     (enables `thirdparty_init()` to set `OEM_MODE` and provision 96-byte TRNG
     `COLLATERAL_SECRET` on first boot or after a `boot0` wipe).
  2. In `bao1x-boot/boot1/src/secboot.rs` (`seal_boot1_keys()`), under
     `hwca-baremetal-collateral`, locks `Coreuser` (`PROTECT = 1`) with `ASID 0 -> Fw0`
     (NOT `Boot0`, so `boot0` RRAM remains hardware write-protected!), `CONTROL_INVERT_PRIV = 0`,
     and `bao1x_hal::cache_flush()` so YubiKey-verified baremetal `hwca-dabao` reads clean
     uncached `COLLATERAL_SECRET` (ACRAM slots `261..263`).
  3. Enforces a strict allowlist on `boot1/src/repl.rs` under `hwca-baremetal-collateral`
     (`uf2`, `boot`, `bootwait`, `audit`, `localecho`, `reset`, `usb_speed`, `echo` ONLY) —
     stripping `altboot`, permanent-brick commands (`require-pq`, `self_destruct`, `lockdown`,
     `paranoid`), and hardware-pin-driving commands (`ate`, `atecheck`, `baosec-init`, `boardtype`).
  4. Clamps ALL `boot1` UF2 write upper bounds (USB mass storage + serial `uf2` REPL, including
     the `uf2-spim` branch) strictly to `0x603B_E000` (right below `hwca` Cold Bank A).
  5. Silences `libs/bao1x-hal/src/acram.rs` `rbk:` console dump (which otherwise prints the
     first 64 bits of `COLLATERAL_SECRET` to UART during provisioning) and volatile-zeroes the
     `keys` buffer in `boot1/src/main.rs::thirdparty_init()` immediately after commit.
  6. Wires `HWCA_CUSTOM_BOOT1=1` and `HWCA_BOOT_UPDATER_NO_BOOT0=1` env hooks into
     `xtask/src/main.rs` (NO `force-stage`, eliminating the `Boot1DeveloperState::Bad`
     no-CDC soft-brick trap; zero `boot0` touch on A1 silicon!).
"""

import argparse
import sys
from pathlib import Path


def patch_once(path: Path, marker: str, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if marker in text:
        return
    if old not in text:
        raise RuntimeError(f"Expected anchor not found in {path} for patch {marker!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--xous-dir", type=Path, required=True)
    args = ap.parse_args()

    xous_dir = args.xous_dir.resolve()
    boot1_dir = xous_dir / "bao1x-boot/boot1"
    if not (boot1_dir / "Cargo.toml").is_file():
        sys.exit(f"Invalid XOUS_CORE_DIR: {boot1_dir / 'Cargo.toml'} not found")

    # 1. boot1/Cargo.toml: add `hwca-baremetal-collateral = ["thirdparty"]`.
    patch_once(
        boot1_dir / "Cargo.toml",
        "hwca-baremetal-collateral",
        "thirdparty = []",
        'thirdparty = []\nhwca-baremetal-collateral = ["thirdparty"]',
    )

    # 2. boot1/src/secboot.rs: baremetal Fw0 Coreuser lock + cache_flush (boot0 stays write-protected!).
    secboot_rs = boot1_dir / "src/secboot.rs"
    patch_once(
        secboot_rs,
        "hwca-baremetal-collateral",
        """#[inline(always)]
fn seal_boot1_keys() {
    // This is a security-critical initialization. Failure to do this correctly totally breaks
    // the hardware access control scheme for key/data slots.
    //
    // However, this does not offer unbreakable security. Rather, it prevents someone with an arbitrary read
    // primitive from accessing secret keys. An arbitrary-exec primitive can, of course, forge the ASID
    // and work around the coreuser mechanism.
    let mut cu = bao1x_hal::coreuser::Coreuser::new();
    cu.set(); // re-sets the coreuser settings. Just in case they got modified along the way...
    // locks out future modifications to the Coreuser setting. Also inverts mm sense, which means you must
    // enter a virtual memory user state to access sealed keys.
    cu.protect();
    bollard!(bao1x_hal::sigcheck::die_no_std, 4);
    // call twice, in case someone tries to glitch past this. The second call should essentially be
    // a no-op if the protection is active.
    cu.protect();
    bollard!(bao1x_hal::sigcheck::die_no_std, 4);
}""",
        """#[inline(always)]
fn seal_boot1_keys() {
    #[cfg(not(feature = "hwca-baremetal-collateral"))]
    {
        let mut cu = bao1x_hal::coreuser::Coreuser::new();
        cu.set();
        cu.protect();
        bollard!(bao1x_hal::sigcheck::die_no_std, 4);
        cu.protect();
        bollard!(bao1x_hal::sigcheck::die_no_std, 4);
    }
    #[cfg(feature = "hwca-baremetal-collateral")]
    {
        // hwca custom boot1: lock Coreuser with ASID 0 -> Fw0 (NOT Boot0, so boot0 RRAM
        // remains hardware write-protected!) and CONTROL_INVERT_PRIV = 0 so YubiKey-verified
        // baremetal hwca-dabao running in M-mode can read COLLATERAL_SECRET (slots 261..263).
        let mut cu = bao1x_hal::coreuser::Coreuser::new();
        cu.set();
        let mut csr = utralib::CSR::new(utralib::utra::coreuser::HW_COREUSER_BASE as *mut u32);
        csr.rmwf(utralib::utra::coreuser::MAP_HI_LUT7, 0);
        csr.rmwf(
            utralib::utra::coreuser::USERVALUE_USER7,
            bao1x_hal::coreuser::CoreuserId::Fw0.as_dense(),
        );
        csr.rmwf(utralib::utra::coreuser::CONTROL_INVERT_PRIV, 0);
        csr.wo(utralib::utra::coreuser::PROTECT, 1);
        let mut rrc = utralib::CSR::new(utralib::utra::rrc::HW_RRC_BASE as *mut u32);
        rrc.wo(utralib::utra::rrc::SFR_RRCCR, bao1x_hal::rram::SECURITY_MODE);
        bollard!(bao1x_hal::sigcheck::die_no_std, 4);
        // Second lock pass + D-cache flush so no stale Boot1-mode zero line persists across jump.
        csr.wo(utralib::utra::coreuser::PROTECT, 1);
        rrc.wo(utralib::utra::rrc::SFR_RRCCR, bao1x_hal::rram::SECURITY_MODE);
        bao1x_hal::cache_flush();
        bollard!(bao1x_hal::sigcheck::die_no_std, 4);
    }
}""",
    )
    # Upgrade earlier patched secboot.rs lacking cache_flush().
    sec_text = secboot_rs.read_text(encoding="utf-8")
    if "hwca-baremetal-collateral" in sec_text and "bao1x_hal::cache_flush();" not in sec_text:
        secboot_rs.write_text(
            sec_text.replace(
                "        rrc.wo(utralib::utra::rrc::SFR_RRCCR, bao1x_hal::rram::SECURITY_MODE);\n        bollard!(bao1x_hal::sigcheck::die_no_std, 4);\n    }",
                "        rrc.wo(utralib::utra::rrc::SFR_RRCCR, bao1x_hal::rram::SECURITY_MODE);\n        bao1x_hal::cache_flush();\n        bollard!(bao1x_hal::sigcheck::die_no_std, 4);\n    }",
                1,
            ),
            encoding="utf-8",
        )

    # 3. Clamp ALL boot1 UF2 writes strictly below hwca Cold Bank A (0x603B_E000), and enforce
    #    a strict minimal REPL allowlist (eliminates altboot, require-pq, self_destruct, etc.).
    patch_once(
        boot1_dir / "src/platform/bao1x/usb/handlers.rs",
        "hwca-baremetal-collateral",
        """                #[cfg(not(feature = "alt-boot1"))]
                const END_RANGE: usize = STORAGE_END_ADDR;""",
        """                #[cfg(all(not(feature = "alt-boot1"), not(feature = "hwca-baremetal-collateral")))]
                const END_RANGE: usize = STORAGE_END_ADDR;
                #[cfg(all(not(feature = "alt-boot1"), feature = "hwca-baremetal-collateral"))]
                const END_RANGE: usize = utralib::HW_RERAM_MEM + 0x3B_E000;""",
    )
    repl_rs = boot1_dir / "src/repl.rs"
    patch_once(
        repl_rs,
        "hwca: strict boot1 REPL allowlist",
        """        let mut parts = self.cmdline.split_whitespace();
        let cmd = parts.next().unwrap_or("").to_string();
        let args: Vec<String> = parts.map(|s| s.to_string()).collect();

        // process two-phase lockdown command
        if self.lockdown_armed {""",
        """        let mut parts = self.cmdline.split_whitespace();
        let cmd = parts.next().unwrap_or("").to_string();
        let args: Vec<String> = parts.map(|s| s.to_string()).collect();

        // hwca: strict boot1 REPL allowlist (eliminates altboot, require-pq, self_destruct, lockdown, paranoid, ate)
        #[cfg(feature = "hwca-baremetal-collateral")]
        if !matches!(
            cmd.as_str(),
            "" | "uf2" | "boot" | "bootwait" | "audit" | "localecho" | "reset" | "usb_speed" | "echo"
        ) {
            crate::println!("Command disabled in hwca boot1: {}", cmd);
            self.abort_cmd();
            return Ok(());
        }

        // process two-phase lockdown command
        #[cfg(not(feature = "hwca-baremetal-collateral"))]
        if self.lockdown_armed {""",
    )
    # Compile-time strip permanent-brick / altboot arms from boot1 ELF so LLVM DCE removes
    # rram.self_destruct(), REQUIRE_PQ, lockdown, and AltBootCoding completely.
    for _arm_name, arm_anchor in [
        ("altboot", '            "altboot" => {'),
        ("lockdown", '            "lockdown" => {'),
        ("self_destruct", '            "self_destruct" => {'),
        ("require-pq", '            "require-pq" => {'),
    ]:
        arm_new = f'            #[cfg(not(feature = "hwca-baremetal-collateral"))]\n{arm_anchor}'
        patch_once(repl_rs, arm_new, arm_anchor, arm_new)
    patch_once(
        repl_rs,
        "hwca-baremetal-collateral",
        """                            #[cfg(not(feature = "alt-boot1"))]
                            let high_limit = utralib::HW_RERAM_MEM + bao1x_api::RRAM_STORAGE_LEN;""",
        """                            #[cfg(all(not(feature = "alt-boot1"), not(feature = "hwca-baremetal-collateral")))]
                            let high_limit = utralib::HW_RERAM_MEM + bao1x_api::RRAM_STORAGE_LEN;
                            #[cfg(all(not(feature = "alt-boot1"), feature = "hwca-baremetal-collateral"))]
                            let high_limit = utralib::HW_RERAM_MEM + 0x3B_E000;""",
    )
    # Also clamp the uf2-spim branch if present.
    repl_text = repl_rs.read_text(encoding="utf-8")
    old_spim = (
        '                            #[cfg(not(feature = "alt-boot1"))]\n'
        "                            let high_limit = utralib::HW_RERAM_MEM + bao1x_api::RRAM_STORAGE_LEN;"
    )
    if old_spim in repl_text:
        repl_rs.write_text(
            repl_text.replace(
                old_spim,
                '                            #[cfg(all(not(feature = "alt-boot1"), not(feature = "hwca-baremetal-collateral")))]\n'
                "                            let high_limit = utralib::HW_RERAM_MEM + bao1x_api::RRAM_STORAGE_LEN;\n"
                '                            #[cfg(all(not(feature = "alt-boot1"), feature = "hwca-baremetal-collateral"))]\n'
                "                            let high_limit = utralib::HW_RERAM_MEM + 0x3B_E000;",
            ),
            encoding="utf-8",
        )

    # 4. Prevent 64-bit COLLATERAL_SECRET UART leak in acram.rs & volatile-zero keys in thirdparty_init().
    patch_once(
        xous_dir / "libs/bao1x-hal/src/acram.rs",
        "hwca: redacted rbk readback",
        '            crate::println!("rbk: {:x?}", &readback[..8]);',
        "            let _ = &readback[..8]; // hwca: redacted rbk readback (prevents secret UART leak)",
    )
    patch_once(
        boot1_dir / "src/main.rs",
        "hwca: volatile-zero collateral keys",
        """        slot_mgr
            .write(&mut rram, &COLLATERAL_ERASURE_ALIAS, &keys)
            .expect("couldn't commit fresh collateral");""",
        """        slot_mgr
            .write(&mut rram, &COLLATERAL_ERASURE_ALIAS, &keys)
            .expect("couldn't commit fresh collateral");
        // hwca: volatile-zero collateral keys in heap SRAM immediately after RRAM commit
        for b in keys.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);""",
    )

    # 5. xtask/src/main.rs: env-gated feature wiring for custom boot1 & A1-safe boot-updater
    #    (NO force-stage: avoids Boot1DeveloperState::Bad no-CDC soft-brick trap!).
    xtask_main = xous_dir / "xtask/src/main.rs"
    patch_once(
        xtask_main,
        "HWCA_CUSTOM_BOOT1",
        """            if env::args().filter(|x| x == "--thirdparty-test").count() != 0 {
                builder.set_thirdparty_test(true);
            }
        }

        Some("bao1x-alt-boot1") => {""",
        """            if env::args().filter(|x| x == "--thirdparty-test").count() != 0 {
                builder.set_thirdparty_test(true);
            }
            if env::var("HWCA_CUSTOM_BOOT1").as_deref() == Ok("1") {
                builder.add_loader_feature("hwca-baremetal-collateral");
            }
        }

        Some("bao1x-alt-boot1") => {""",
    )
    patch_once(
        xtask_main,
        "HWCA_BOOT_UPDATER_NO_BOOT0",
        """        Some("bao1x-boot-updater") => {
            let sigblock_size = bao1x_api::signatures::SIGBLOCK_LEN;
            update_flash_origin(
                "bao1x-boot/boot-updater/src/platform/bao1x/link.x",
                (bao1x_api::BAREMETAL_START + sigblock_size + STATICS_LEN) as u32,
            )?;
            builder
                .set_baremetal(true)
                .target_baremetal_bao1x("boot-updater")
                .set_sigblock_size(sigblock_size)
                .is_updater(true, true);

            if let Some(target) = &boot1_path {
                builder.set_boot1(target.to_owned());
            }
        }""",
        """        Some("bao1x-boot-updater") => {
            let sigblock_size = bao1x_api::signatures::SIGBLOCK_LEN;
            update_flash_origin(
                "bao1x-boot/boot-updater/src/platform/bao1x/link.x",
                (bao1x_api::BAREMETAL_START + sigblock_size + STATICS_LEN) as u32,
            )?;
            builder
                .set_baremetal(true)
                .target_baremetal_bao1x("boot-updater")
                .set_sigblock_size(sigblock_size);
            if env::var("HWCA_BOOT_UPDATER_NO_BOOT0").as_deref() == Ok("1") {
                builder.is_updater(false, true);
            } else {
                builder.is_updater(true, true);
            }

            if let Some(target) = &boot1_path {
                builder.set_boot1(target.to_owned());
            }
        }""",
    )
    # Upgrade earlier patched xtask/src/main.rs that had `.add_loader_feature("force-stage")`.
    xtask_text = xtask_main.read_text(encoding="utf-8")
    old_fs = '                builder\n                    .add_loader_feature("force-stage")\n                    .is_updater(false, true);'
    if old_fs in xtask_text:
        xtask_main.write_text(
            xtask_text.replace(old_fs, "                builder.is_updater(false, true);", 1),
            encoding="utf-8",
        )

    # 6. Skip unused xous-elf std toolchain check during baremetal/boot1 builds.
    xtask_builder = xous_dir / "xtask/src/builder.rs"
    if xtask_builder.is_file():
        patch_once(
            xtask_builder,
            "if !self.baremetal {\n            crate::utils::ensure_compiler",
            "        crate::utils::ensure_compiler(&self.target.as_deref(), false, false)?;",
            "        if !self.baremetal {\n            crate::utils::ensure_compiler(&self.target.as_deref(), false, false)?;\n        }",
        )

    print(f"[OK] Patched {xous_dir} for hardened custom hwca boot1 + A1-safe boot-updater.")


if __name__ == "__main__":
    main()
