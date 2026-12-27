#!/usr/bin/env python3
"""Flash a validated `hwca` Baochip Dabao UF2 image over `boot1` TCP serial bridge."""

from __future__ import annotations

import argparse
import base64
import re
import socket
import struct
import sys
import time
from pathlib import Path

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4321
BAREMETAL_START = 0x60060000
BAREMETAL_END = 0x600A0000
UPDATER_END = 0x603BE000  # strictly below hwca Cold Bank A (0x603B_E000)
EXPECTED_UF2_FAMILY = 0xA7D76373
WROTE_RE = re.compile(r"Wrote\s+(\d+)\s+to\s+(0x[0-9a-fA-F]+)")


def drain(sock: socket.socket, wait: float = 0.25) -> bytes:
    sock.settimeout(wait)
    out = bytearray()
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            out.extend(chunk)
    except socket.timeout:
        pass
    return bytes(out)


def send_cmd(sock: socket.socket, cmd: str, wait: float = 0.4) -> str:
    sock.sendall((cmd + "\r").encode("ascii"))
    return drain(sock, wait).decode("utf-8", errors="replace")


def parse_and_validate_uf2(
    data: bytes, allow_updater: bool = False
) -> list[tuple[bytes, int, int]]:
    """Validate EVERY 512-byte UF2 block strictly in memory before touching hardware."""
    max_end = UPDATER_END if allow_updater else BAREMETAL_END
    if not data or (len(data) % 512) != 0:
        raise ValueError(f"Invalid UF2 byte length: {len(data)} (must be non-empty multiple of 512)")
    total = len(data) // 512
    blocks: list[tuple[bytes, int, int]] = []
    for i in range(total):
        blk = data[i * 512 : (i + 1) * 512]
        m0, m1, flags, addr, size, blkno, numblks, fam = struct.unpack("<IIIIIIII", blk[:32])
        (m2,) = struct.unpack("<I", blk[508:512])
        if (m0, m1, m2) != (0x0A324655, 0x9E5D5157, 0x0AB16F30):
            raise ValueError(f"Bad UF2 magic in block {i}")
        if (flags & 0x00002000) == 0 or (flags & 0x00000001) != 0:
            raise ValueError(
                f"Bad UF2 flags 0x{flags:08x} in block {i} (expected FAMILY_ID_PRESENT and !NOT_MAIN_FLASH)"
            )
        if blkno != i or numblks != total:
            raise ValueError(f"Bad UF2 block numbering {blkno}/{numblks} at index {i}/{total}")
        if size == 0 or size > 476:
            raise ValueError(f"Invalid UF2 payload size {size} in block {i}")
        if fam != EXPECTED_UF2_FAMILY:
            raise ValueError(
                f"Unexpected UF2 family 0x{fam:08x} in block {i} (expected 0x{EXPECTED_UF2_FAMILY:08x})"
            )
        if addr < BAREMETAL_START or addr + size > max_end:
            raise ValueError(
                f"UF2 block {i} out of allowed partition: 0x{addr:08x}..0x{addr+size:08x} "
                f"(allowed 0x{BAREMETAL_START:08x}..0x{max_end:08x})"
            )
        blocks.append((blk, addr, size))
    return blocks


def is_boot1_bootwait_response(raw_resp: str) -> bool:
    """Confirm boot1 replied (not merely echoed the 'bootwait' command)."""
    lines = [
        ln.strip().lower()
        for ln in raw_resp.replace("\r", "\n").splitlines()
        if ln.strip() and ln.strip().lower() != "bootwait"
    ]
    return any("bootwait" in ln or "enabled" in ln or "disabled" in ln for ln in lines)


def flash(
    uf2_path: Path,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    boot_after: bool = True,
    allow_hwca_reset: bool = True,
    allow_updater: bool = False,
) -> None:
    data = uf2_path.read_bytes()
    blocks = parse_and_validate_uf2(data, allow_updater=allow_updater)
    total = len(blocks)

    def open_sock() -> socket.socket:
        s = socket.create_connection((host, port), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        drain(s, 0.3)
        return s

    sock = open_sock()
    try:
        # If running hwca baremetal and PROD_LOCK is armed, `hwca-reset` enters boot1 cleanly.
        if allow_hwca_reset:
            probe = send_cmd(sock, "hwca-info", 0.6)
            if "HWCA_VERSION" in probe:
                print("[hwca] Device running hwca; attempting PROD_LOCK-gated 'hwca-reset'...")
                r = send_cmd(sock, "hwca-reset", 0.5)
                if "OK RESETTING" not in r:
                    raise RuntimeError(
                        f"Device refused 'hwca-reset' ({r.strip()}). Arm PROD_LOCK or hold BOOT + tap RESET physically."
                    )
                sock.close()
                time.sleep(2.0)
                sock = open_sock()

        resp = send_cmd(sock, "bootwait", 0.6)
        if not is_boot1_bootwait_response(resp):
            raise RuntimeError(
                f"Not at boot1 prompt (hold BOOT + tap RESET on Dabao first). Got: {resp!r}"
            )
        print(f"[boot1] Confirmed bootloader ({resp.strip()})")

        send_cmd(sock, "localecho off", 0.25)
        print(
            f"[flash] Pre-flight OK. Streaming {total} UF2 blocks ({len(data)} bytes) from {uf2_path.name}..."
        )

        t0 = time.time()
        retries_total = 0
        for i, (blk, addr, size) in enumerate(blocks):
            b64 = base64.b64encode(blk).decode("ascii")
            msg = f"uf2 {b64}\r".encode("ascii")

            ok = False
            last_buf = ""
            for _attempt in range(1, 5):
                sock.sendall(msg)
                deadline = time.time() + 1.5
                buf = bytearray()
                while time.time() < deadline:
                    sock.settimeout(max(0.05, deadline - time.time()))
                    try:
                        chunk = sock.recv(4096)
                        if not chunk:
                            raise ConnectionError("Serial bridge closed during flash")
                        buf.extend(chunk)
                        text = buf.decode("utf-8", errors="ignore")
                        m = WROTE_RE.search(text)
                        if m and int(m.group(1)) == size and int(m.group(2), 16) == addr:
                            ok = True
                            break
                        if any(
                            err in text
                            for err in ("Invalid write address", "Corrupt base64", "Write error")
                        ):
                            last_buf = text.strip()
                            break
                    except socket.timeout:
                        last_buf = f"timeout (partial={buf!r})"
                        break
                if ok:
                    break
                retries_total += 1
                time.sleep(0.15)
                drain(sock, 0.15)

            if not ok:
                send_cmd(sock, "localecho on", 0.2)
                raise RuntimeError(f"Failed at block {i}/{total} @ 0x{addr:08x}: {last_buf}")

            if (i + 1) % 50 == 0 or i + 1 == total:
                dt = time.time() - t0
                rate = (i + 1) / max(dt, 0.001)
                print(
                    f"  [{i+1:4d}/{total}] 0x{addr:08x} ({100*(i+1)/total:5.1f}%, {rate:.1f} blk/s, retries={retries_total})",
                    flush=True,
                )

        send_cmd(sock, "localecho on", 0.2)
        print(
            f"[flash] ALL {total} BLOCKS WRITTEN (ACK-checked) in {time.time() - t0:.1f}s "
            f"(retries={retries_total})."
        )

        if boot_after:
            print("[boot1] Sending 'boot' to launch hwca...")
            sock.sendall(b"boot\r")
            drain(sock, 1.5)
    finally:
        sock.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Pre-flight-validated boot1 UF2 flasher for hwca")
    ap.add_argument("uf2", type=Path, help="Path to hwca-dabao.uf2")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--no-boot", action="store_true", help="Stay at boot1 prompt after flashing")
    ap.add_argument("--no-reset", action="store_true", help="Do not attempt hwca-reset probe")
    ap.add_argument(
        "--allow-updater",
        action="store_true",
        help="Allow larger boot-updater UF2 images up to 0x603BE000 (still strictly below Cold Bank A)",
    )
    args = ap.parse_args()
    flash(
        args.uf2,
        host=args.host,
        port=args.port,
        boot_after=not args.no_boot,
        allow_hwca_reset=not args.no_reset,
        allow_updater=args.allow_updater,
    )


if __name__ == "__main__":
    main()
