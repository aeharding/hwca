#!/usr/bin/env python3
"""Idempotent hardening overlay for upstream `xous-core/baremetal` when building `hwca` for Dabao.

Applies all red-team bare-metal runtime hardening fixes:
  1. Replaces `baremetal/src/repl.rs` with the stripped `hwca-*`-only allowlist REPL
     (removes `peek`, `poke`, `rram`, `clocks`, `sensor`, `mesh`, `glue`, `actest`, `reset`).
  2. Installs `targets/dabao/hsm.rs` and wires `hwca-core` (with `real-crypto`) + `zeroize`
     + optional `carrier-v16` feature into `baremetal/Cargo.toml`.
  3. Fixes 16-byte RV32 psABI stack alignment (`addi sp, sp, -16`) in `baremetal/src/asm.rs`.
  4. Wraps `LockedHeap` in a `critical_section`-masked `CsHeap` in `platform/bao1x/bao1x.rs`
     (eliminates interrupt-reentrant heap spinlock deadlocks from USB/UART ISRs).
  5. Enables `IRQARRAY13_IRQ` hardware glitch/ECC sensor handling in `bao1x.rs` + `irq.rs`
     and hardens `handle_panic` to wipe HW crypto MMIO + heap SRAM and trigger hardware reset.
  6. Fixes USB EP3 OUT `residual` underflow, caps `USB_RX`/`UART_RX` at 4096 B, bounds
     `flush_tx` spin wait, and stops draining RX queues once `repl.has_cmd()` is true.
  7. Fixes `libs/bao1x-hal/src/sce/trng.rs` guardband register read (`SFR_BUF` vs `SFR_SR`).
"""

import argparse
import re
import shutil
import sys
from pathlib import Path


def patch_once(path: Path, marker: str, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if marker in text:
        return
    if old not in text:
        raise RuntimeError(f"Expected anchor not found in {path} for patch {marker!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def patch_cargo_toml(
    cargo_toml: Path, hwca_core_dir: Path, carrier_v16: bool, collateral_wrap: bool
) -> None:
    text = cargo_toml.read_text(encoding="utf-8")
    core_line = f'hwca-core = {{ path = "{hwca_core_dir}" }}'
    zeroize_line = 'zeroize = { version = "1.8", default-features = false }'

    if re.search(r"^hwca-core\s*=.*$", text, re.MULTILINE):
        text = re.sub(r"^hwca-core\s*=.*$", core_line, text, flags=re.MULTILINE)
    else:
        anchor = 'hex = { version = "0.4.3", default-features = false }'
        if anchor not in text:
            raise RuntimeError(f"Anchor {anchor!r} not found in {cargo_toml}")
        text = text.replace(anchor, f"{anchor}\n{core_line}", 1)

    if not re.search(r"^zeroize\s*=.*$", text, re.MULTILINE):
        text = text.replace(core_line, f"{core_line}\n{zeroize_line}", 1)

    # Remove direct p384 override if present (hwca-core brings p384 + ecdsa cleanly).
    text = re.sub(
        r'^p384\s*=\s*\{\s*version\s*=\s*"0\.13".*\}\n?',
        "",
        text,
        flags=re.MULTILINE,
    )

    if "carrier-v16 = []" not in text:
        text = text.replace(
            "verilator-only = []",
            "carrier-v16 = []\nverilator-only = []",
            1,
        )
    if "collateral-wrap = []" not in text:
        text = text.replace(
            "verilator-only = []",
            "collateral-wrap = []\nverilator-only = []",
            1,
        )

    dabao_feats = ['"bao1x-hal/board-dabao"']
    if carrier_v16:
        dabao_feats.append('"carrier-v16"')
    if collateral_wrap:
        dabao_feats.append('"collateral-wrap"')
    board_dabao_line = f'board-dabao = [{", ".join(dabao_feats)}]'
    text = re.sub(r"^board-dabao\s*=\s*\[.*\]$", board_dabao_line, text, flags=re.MULTILINE)

    # Enable optional `base64` and `sha2` crates under the `bao1x` feature (used by `hsm.rs`).
    if '"base64",\n    "sha2",' not in text:
        text = text.replace(
            '    "digest",\n    "sha2-bao1x",',
            '    "digest",\n    "sha2-bao1x",\n    "base64",\n    "sha2",',
            1,
        )
    cargo_toml.write_text(text, encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hwca-root", type=Path, required=True)
    ap.add_argument("--xous-dir", type=Path, required=True)
    ap.add_argument("--carrier-v16", action="store_true")
    ap.add_argument(
        "--collateral-wrap",
        action="store_true",
        help="Encrypt Cold A/B CA keys at rest under hardware COLLATERAL_SECRET (requires custom thirdparty boot1)",
    )
    args = ap.parse_args()

    hwca_root = args.hwca_root.resolve()
    xous_dir = args.xous_dir.resolve()
    bm_dir = xous_dir / "baremetal"
    if not (bm_dir / "Cargo.toml").is_file():
        sys.exit(f"Invalid XOUS_CORE_DIR: {bm_dir / 'Cargo.toml'} not found")

    # 1. Install hardened hsm.rs and strict-allowlist repl.rs.
    shutil.copy2(hwca_root / "targets/dabao/hsm.rs", bm_dir / "src/hsm.rs")
    shutil.copy2(hwca_root / "targets/dabao/repl.rs", bm_dir / "src/repl.rs")

    # 2. Wire Cargo.toml.
    patch_cargo_toml(
        bm_dir / "Cargo.toml",
        hwca_root / "crates/hwca-core",
        args.carrier_v16,
        args.collateral_wrap,
    )

    # 3. 16-byte RV32 psABI stack alignment in asm.rs.
    asm_rs = bm_dir / "src/asm.rs"
    asm_text = asm_rs.read_text(encoding="utf-8")
    if "addi        sp, sp, -4" in asm_text:
        asm_rs.write_text(
            asm_text.replace("addi        sp, sp, -4", "addi        sp, sp, -16"),
            encoding="utf-8",
        )

    # 4. main.rs: declare `mod hsm;`, cap UART_RX, stop draining queues when `repl.has_cmd()`.
    main_rs = bm_dir / "src/main.rs"
    patch_once(
        main_rs,
        "mod hsm;",
        "mod platform;",
        '#[cfg(feature = "bao1x")]\nmod hsm;\nmod platform;',
    )
    patch_once(
        main_rs,
        "hwca: capped UART_RX",
        """                critical_section::with(|cs| {
                    UART_RX.borrow(cs).borrow_mut().push_back(c);
                });""",
        """                critical_section::with(|cs| {
                    // hwca: capped UART_RX
                    let mut q = UART_RX.borrow(cs).borrow_mut();
                    if q.len() < 4096 {
                        q.push_back(c);
                    }
                });""",
    )
    # Upgrade older 2048 B cap in already-patched xous-core checkouts.
    main_text = main_rs.read_text(encoding="utf-8")
    if "// hwca: capped UART_RX" in main_text and "if q.len() < 2048 {" in main_text:
        main_rs.write_text(
            main_text.replace("if q.len() < 2048 {", "if q.len() < 4096 {", 1),
            encoding="utf-8",
        )
    patch_once(
        main_rs,
        "hwca: 1-cmd-per-iter USB_RX",
        """            critical_section::with(|cs| {
                let mut queue = USB_RX.borrow(cs).borrow_mut();
                while let Some(byte) = queue.pop_front() {
                    repl.rx_char(byte);
                }
            });""",
        """            critical_section::with(|cs| {
                // hwca: 1-cmd-per-iter USB_RX
                let mut queue = USB_RX.borrow(cs).borrow_mut();
                while !repl.has_cmd() {
                    if let Some(byte) = queue.pop_front() {
                        repl.rx_char(byte);
                    } else {
                        break;
                    }
                }
            });""",
    )
    patch_once(
        main_rs,
        "hwca: 1-cmd-per-iter UART_RX",
        """            critical_section::with(|cs| {
                let mut queue = UART_RX.borrow(cs).borrow_mut();
                while let Some(byte) = queue.pop_front() {
                    repl.rx_char(byte);
                }
            });""",
        """            critical_section::with(|cs| {
                // hwca: 1-cmd-per-iter UART_RX
                let mut queue = UART_RX.borrow(cs).borrow_mut();
                while !repl.has_cmd() {
                    if let Some(byte) = queue.pop_front() {
                        repl.rx_char(byte);
                    } else {
                        break;
                    }
                }
            });""",
    )

    # 5. bao1x.rs: critical-section-masked CsHeap, IRQARRAY13_IRQ, hardened SRAM-wiping panic.
    bao1x_rs = bm_dir / "src/platform/bao1x/bao1x.rs"
    patch_once(
        bao1x_rs,
        "struct CsHeap",
        """#[global_allocator]
static ALLOCATOR: linked_list_allocator::LockedHeap = linked_list_allocator::LockedHeap::empty();""",
        """struct CsHeap(linked_list_allocator::LockedHeap);

unsafe impl core::alloc::GlobalAlloc for CsHeap {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        critical_section::with(|_cs| self.0.alloc(layout))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        critical_section::with(|_cs| self.0.dealloc(ptr, layout))
    }
}

#[global_allocator]
static ALLOCATOR: CsHeap = CsHeap(linked_list_allocator::LockedHeap::empty());""",
    )
    patch_once(
        bao1x_rs,
        "ALLOCATOR.0.lock()",
        "ALLOCATOR.lock().init(HEAP_START as *mut u8, HEAP_LEN);",
        "ALLOCATOR.0.lock().init(HEAP_START as *mut u8, HEAP_LEN);",
    )
    patch_once(
        bao1x_rs,
        "hwca: enable IRQARRAY13",
        """    irq_setup();
    enable_irq(utra::irqarray5::IRQARRAY5_IRQ);""",
        """    irq_setup();
    enable_irq(utra::irqarray5::IRQARRAY5_IRQ);
    // hwca: enable IRQARRAY13 hardware glitch/tamper/ECC sensor interrupt (mirrors boot1)
    let mut irq13 = CSR::new(utra::irqarray13::HW_IRQARRAY13_BASE as *mut u32);
    irq13.wo(utra::irqarray13::EV_EDGE_TRIGGERED, 0xFFFF_FFFF);
    irq13.wo(utra::irqarray13::EV_POLARITY, 0xFFFF_FFFF);
    irq13.wo(utra::irqarray13::EV_ENABLE, 0xFFFF_FFFF);
    enable_irq(utra::irqarray13::IRQARRAY13_IRQ);""",
    )
    patch_once(
        bao1x_rs,
        "hwca: wipe SRAM on panic",
        """mod panic_handler {
    use core::panic::PanicInfo;
    #[panic_handler]
    fn handle_panic(_arg: &PanicInfo) -> ! {
        crate::println!("{}", _arg);
        loop {}
    }
}""",
        """mod panic_handler {
    use core::panic::PanicInfo;
    #[panic_handler]
    fn handle_panic(_arg: &PanicInfo) -> ! {
        // hwca: wipe SRAM on panic and trigger hardware reset
        unsafe {
            riscv::register::mstatus::clear_mie();
            for &(base, len) in &[
                (utralib::HW_SEG_MSG_MEM, utralib::HW_SEG_MSG_MEM_LEN),
                (utralib::HW_SEG_HOUT_MEM, utralib::HW_SEG_HOUT_MEM_LEN),
                (super::HEAP_START, super::HEAP_LEN),
            ] {
                let p = base as *mut u32;
                for i in 0..(len / 4) {
                    p.add(i).write_volatile(0);
                }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            let mut csr = utralib::CSR::new(utralib::utra::sysctrl::HW_SYSCTRL_BASE as *mut u32);
            csr.wo(utralib::utra::sysctrl::SFR_RCURST0, 0x0000_55aa);
        }
        loop {}
    }
}""",
    )

    # 6. irq.rs: handle IRQARRAY13_IRQ via bao1x_hal::hardening::glitch_handler.
    irq_rs = bm_dir / "src/platform/bao1x/irq.rs"
    patch_once(
        irq_rs,
        "ATTACKS_SINCE_BOOT",
        "pub fn irq_setup() {",
        """static ATTACKS_SINCE_BOOT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

pub fn irq_setup() {""",
    )
    patch_once(
        irq_rs,
        "hwca: IRQARRAY13 glitch handler",
        """        } else if (irqs_pending & (1 << utra::irqarray5::IRQARRAY5_IRQ)) != 0 {
            crate::uart_irq_handler();""",
        """        } else if (irqs_pending & (1 << utra::irqarray5::IRQARRAY5_IRQ)) != 0 {
            crate::uart_irq_handler();
        } else if (irqs_pending & (1 << utra::irqarray13::IRQARRAY13_IRQ)) != 0 {
            // hwca: IRQARRAY13 glitch handler (mirrors boot1)
            bao1x_hal::hardening::glitch_handler(
                ATTACKS_SINCE_BOOT.fetch_add(1, core::sync::atomic::Ordering::SeqCst),
            );""",
    )

    # 7. usb/handlers.rs: residual bounds check, 4096 B USB_RX cap, bounded flush_tx spin.
    usb_handlers = bm_dir / "src/platform/bao1x/usb/handlers.rs"
    patch_once(
        usb_handlers,
        "hwca: guard residual and cap USB_RX",
        """    let actual = CRG_UDC_APP_BUF_LEN - residual as usize;

    if actual == 0 {
        return; // zero-length packet, ignore
    }

    // Slice of received data
    let buf = unsafe { core::slice::from_raw_parts(buf_addr as *const u8, actual as usize) };

    // For now: just print, or push into a ring buffer for your "virtual terminal"
    // crate::println_d!("CDC OUT received {} bytes: {:?}", actual, &buf);

    critical_section::with(|cs| {
        let mut queue = crate::USB_RX.borrow(cs).borrow_mut();
        for &d in buf {
            queue.push_back(d);
        }
    });""",
        """    // hwca: guard residual and cap USB_RX
    let actual = CRG_UDC_APP_BUF_LEN.saturating_sub(residual as usize);

    if actual > 0 {
        let buf = unsafe { core::slice::from_raw_parts(buf_addr as *const u8, actual) };
        critical_section::with(|cs| {
            let mut queue = crate::USB_RX.borrow(cs).borrow_mut();
            for &d in buf {
                if queue.len() < 4096 {
                    queue.push_back(d);
                } else {
                    break;
                }
            }
        });
    }""",
    )
    usb_text = usb_handlers.read_text(encoding="utf-8")
    if "// hwca: guard residual and cap USB_RX" in usb_text and "if queue.len() < 2048 {" in usb_text:
        usb_handlers.write_text(
            usb_text.replace("if queue.len() < 2048 {", "if queue.len() < 4096 {", 1),
            encoding="utf-8",
        )
    patch_once(
        usb_handlers,
        "hwca: bounded flush_tx spin",
        """    while !crate::platform::usb::TX_IDLE.swap(false, core::sync::atomic::Ordering::SeqCst) {
        // wait for tx to go idle
    }""",
        """    // hwca: bounded flush_tx spin
    let mut spins = 0u32;
    while !crate::platform::usb::TX_IDLE.swap(false, core::sync::atomic::Ordering::SeqCst) {
        spins += 1;
        if spins >= 500_000 {
            return;
        }
        core::hint::spin_loop();
    }""",
    )
    patch_once(
        usb_handlers,
        "hwca: USB CDC short-packet termination",
        "let to_copy = queue.len().min(CRG_UDC_APP_BUF_LEN);",
        """// hwca: USB CDC short-packet termination (never end a burst on a 64B/512B MPS multiple)
        let mut to_copy = queue.len().min(CRG_UDC_APP_BUF_LEN);
        if to_copy == queue.len() && to_copy >= 64 && (to_copy % 64) == 0 {
            to_copy -= 1;
        }""",
    )

    # 8. Fix upstream bao1x-hal TRNG guardband register bug (SFR_SR -> SFR_BUF).
    trng_rs = xous_dir / "libs/bao1x-hal/src/sce/trng.rs"
    patch_once(
        trng_rs,
        "hwca: fixed guardband SFR_BUF read",
        "let _ = Some(self.csr.r(utra::trng::SFR_SR));",
        "let _ = Some(self.csr.r(utra::trng::SFR_BUF)); // hwca: fixed guardband SFR_BUF read",
    )

    # 9. Skip unused xous-elf std toolchain check during baremetal builds.
    xtask_builder = xous_dir / "xtask/src/builder.rs"
    if xtask_builder.is_file():
        patch_once(
            xtask_builder,
            "if !self.baremetal {\n            crate::utils::ensure_compiler",
            "        crate::utils::ensure_compiler(&self.target.as_deref(), false, false)?;",
            "        if !self.baremetal {\n            crate::utils::ensure_compiler(&self.target.as_deref(), false, false)?;\n        }",
        )

    print(
        f"[patch_xous_baremetal] Applied hardened hwca overlay to {xous_dir} "
        f"(carrier_v16={args.carrier_v16})"
    )


if __name__ == "__main__":
    main()
