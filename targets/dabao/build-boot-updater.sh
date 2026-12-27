#!/usr/bin/env bash
set -euo pipefail

HWCA_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${HWCA_ROOT}/target/dabao"
BOOT1_SIGNED=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --boot1)
      BOOT1_SIGNED="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: XOUS_CORE_DIR=/path/to/xous-core $0 --boot1 /path/to/hwca-boot1-signed.img"
      echo "Verifies the YubiKey-countersigned boot1 image offline, then builds"
      echo "target/dabao/hwca-boot-updater.uf2 (A1-safe, zero boot0 touch, force-stage=OFF)."
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "${XOUS_CORE_DIR:-}" ]]; then
  echo "ERROR: Set XOUS_CORE_DIR to your local checkout of betrusted-io/xous-core." >&2
  exit 1
fi
if [[ -z "${BOOT1_SIGNED}" || ! -f "${BOOT1_SIGNED}" ]]; then
  echo "ERROR: Pass --boot1 /path/to/hwca-boot1-signed.img" >&2
  exit 1
fi

BOOT1_ABS="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${BOOT1_SIGNED}")"
mkdir -p "${OUT_DIR}"

# 1. Pre-flight cryptographic audit of the boot1 image BEFORE embedding it in boot-updater!
python3 "${HWCA_ROOT}/scripts/fido_sign_bao1x.py" verify-boot1 \
  --boot1 "${BOOT1_ABS}" \
  --dev-key "${XOUS_CORE_DIR}/devkey/dev.key"

# 2. Patch xous-core xtask (zero boot0 touch, force-stage=OFF to avoid Boot1DeveloperState::Bad trap).
python3 "${HWCA_ROOT}/targets/dabao/patch_xous_boot1.py" --xous-dir "${XOUS_CORE_DIR}"

(
  cd "${XOUS_CORE_DIR}"
  HWCA_BOOT_UPDATER_NO_BOOT0=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
    cargo xtask bao1x-boot-updater --boot1 "${BOOT1_ABS}"
)

IMG="${XOUS_CORE_DIR}/target/riscv32imac-unknown-none-elf/release/boot-updater.img"
UF2="${XOUS_CORE_DIR}/target/riscv32imac-unknown-none-elf/release/boot-updater.uf2"
OUT_IMG="${OUT_DIR}/hwca-boot-updater.img"
OUT_UF2="${OUT_DIR}/hwca-boot-updater.uf2"

cp "${IMG}" "${OUT_IMG}"
cp "${UF2}" "${OUT_UF2}"

# 3. Verify UF2 bounds stay strictly below Cold Bank A (0x603B_E000)!
python3 - "${OUT_UF2}" <<'EOF'
import struct, sys

data = open(sys.argv[1], "rb").read()
if len(data) == 0 or len(data) % 512 != 0:
    raise SystemExit(f"FAIL: bad UF2 length {len(data)}")
n = len(data) // 512
first_addr = None
last_end = 0
for i in range(n):
    blk = data[i * 512 : (i + 1) * 512]
    m0, m1, _flags, addr, size, blkno, numblks, fam = struct.unpack("<IIIIIIII", blk[:32])
    (m2,) = struct.unpack("<I", blk[508:512])
    if (m0, m1, m2) != (0x0A324655, 0x9E5D5157, 0x0AB16F30):
        raise SystemExit(f"FAIL: bad UF2 magic at block {i}")
    if blkno != i or numblks != n or fam != 0xA7D76373:
        raise SystemExit(f"FAIL: bad UF2 metadata at block {i}")
    if addr < 0x60060000 or addr + size > 0x603BE000:
        raise SystemExit(
            f"FAIL: boot-updater block {i} out of safe range 0x60060000..0x603BE000: "
            f"0x{addr:08x}..0x{addr+size:08x}"
        )
    if first_addr is None:
        first_addr = addr
    last_end = max(last_end, addr + size)

print(
    f"[BOOT-UPDATER OK] {sys.argv[1]}: {n} blocks ({(last_end - first_addr)/1024:.1f} KiB), "
    f"0x{first_addr:08x}..0x{last_end:08x} (safely below Cold Bank A 0x603be000, force-stage=OFF, boot0=OFF)"
)
EOF
