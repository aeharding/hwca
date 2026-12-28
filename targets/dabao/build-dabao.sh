#!/usr/bin/env bash
set -euo pipefail

HWCA_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${HWCA_ROOT}/target/dabao"
CARRIER_V16=0
COLLATERAL_WRAP=0

for arg in "$@"; do
  case "$arg" in
    --carrier-v16) CARRIER_V16=1 ;;
    --collateral-wrap) COLLATERAL_WRAP=1 ;;
    -h|--help)
      echo "Usage: XOUS_CORE_DIR=/path/to/xous-core $0 [--carrier-v16] [--collateral-wrap]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ -z "${XOUS_CORE_DIR:-}" ]]; then
  echo "ERROR: Set XOUS_CORE_DIR to your local checkout of betrusted-io/xous-core." >&2
  echo "Example: XOUS_CORE_DIR=~/src/xous-core $0" >&2
  exit 1
fi

if [[ ! -f "${XOUS_CORE_DIR}/baremetal/Cargo.toml" ]]; then
  echo "ERROR: ${XOUS_CORE_DIR}/baremetal/Cargo.toml not found." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"

PATCH_ARGS=(--hwca-root "${HWCA_ROOT}" --xous-dir "${XOUS_CORE_DIR}")
if [[ "${CARRIER_V16}" -eq 1 ]]; then
  PATCH_ARGS+=(--carrier-v16)
fi
if [[ "${COLLATERAL_WRAP}" -eq 1 ]]; then
  PATCH_ARGS+=(--collateral-wrap)
fi
python3 "${HWCA_ROOT}/targets/dabao/patch_xous_baremetal.py" "${PATCH_ARGS[@]}"

(
  cd "${XOUS_CORE_DIR}"
  # Disable LLVM RISCVMachineOutliner (`OUTLINED_FUNCTION_*` `t0` stubs) so codegen matches
  # upstream xous-core (`opt-level="s"` has no outliner) while still fitting inside 256 KiB FLASH.
  CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
    RUSTFLAGS="${RUSTFLAGS:-} -Cllvm-args=--enable-machine-outliner=never" \
    cargo xtask bao1x-baremetal-dabao
)

ELF="${XOUS_CORE_DIR}/target/riscv32imac-unknown-none-elf/release/baremetal"
IMG="${XOUS_CORE_DIR}/target/riscv32imac-unknown-none-elf/release/baremetal.img"
UF2="${XOUS_CORE_DIR}/target/riscv32imac-unknown-none-elf/release/baremetal.uf2"
BASE_NAME="hwca-dabao"
if [[ "${CARRIER_V16}" -eq 1 ]]; then
  BASE_NAME="${BASE_NAME}-carrier-v16"
fi
if [[ "${COLLATERAL_WRAP}" -eq 1 ]]; then
  BASE_NAME="${BASE_NAME}-collateral"
fi
OUT_IMG="${OUT_DIR}/${BASE_NAME}.img"
OUT_UF2="${OUT_DIR}/${BASE_NAME}.uf2"

cp "${IMG}" "${OUT_IMG}"
cp "${UF2}" "${OUT_UF2}"

# 1. Strict UF2 pre-flight integrity & partition-bounds verification.
python3 - "${OUT_UF2}" <<'EOF'
import struct, sys

data = open(sys.argv[1], "rb").read()
if len(data) == 0 or len(data) % 512 != 0:
    raise SystemExit(f"FAIL: bad UF2 byte length {len(data)}")
n = len(data) // 512
prev_end = None
fams = set()
first_addr = None
for i in range(n):
    blk = data[i * 512 : (i + 1) * 512]
    m0, m1, _flags, addr, size, blkno, numblks, fam = struct.unpack("<IIIIIIII", blk[:32])
    (m2,) = struct.unpack("<I", blk[508:512])
    if (m0, m1, m2) != (0x0A324655, 0x9E5D5157, 0x0AB16F30):
        raise SystemExit(f"FAIL: bad UF2 magic at block {i}")
    if blkno != i or numblks != n:
        raise SystemExit(f"FAIL: bad UF2 block sequence {blkno}/{numblks} != {i}/{n}")
    if size == 0 or size > 476:
        raise SystemExit(f"FAIL: invalid UF2 payload size {size} at block {i}")
    if fam != 0xA7D76373:
        raise SystemExit(f"FAIL: unexpected UF2 family 0x{fam:08x} (expected 0xa7d76373)")
    if addr < 0x60060000 or addr + size > 0x600A0000:
        raise SystemExit(f"FAIL: block {i} out of baremetal partition: 0x{addr:08x}..0x{addr+size:08x}")
    if first_addr is None:
        first_addr = addr
    prev_end = addr + size
    fams.add(fam)

print(
    f"[UF2 OK] {sys.argv[1]}: {n} blocks ({len(data)} bytes), "
    f"0x{first_addr:08x}..0x{prev_end:08x} ({(prev_end - first_addr) / 1024:.1f} KiB / 256.0 KiB), "
    f"family={[hex(f) for f in fams]}"
)
EOF

# 2. Post-build ELF security audit: guarantee zero upstream debug commands remain linked!
python3 - "${ELF}" "${COLLATERAL_WRAP}" <<'EOF'
import sys

blob = open(sys.argv[1], "rb").read()
collateral_wrap = sys.argv[2] == "1"
forbidden = [
    b"Peek address is in hex",
    b"Poke address is in hex",
    b"Poked ",
    b"Help: peek ",
    b"Help: poke ",
    b"clock set done",
    b"hwca-trng",
    b"The quick brown fox jumps over the lazy dog",
    b"Warning: bad char received",
]
hits = [s.decode("ascii") for s in forbidden if s in blob]
if hits:
    raise SystemExit(f"FAIL: Forbidden debug strings found in baremetal ELF: {hits}")

required = [
    b"HWCA_VERSION hwca-dabao/0.4.1",
    b"BOOTWAIT",
    b"COLLATERAL_WRAP",
    b"ADMIN_SEALED",
    b"hwca-init-import",
    b"hwca-set-policy",
    b"hwca-seal",
    b"hwca-admin-nonce",
    b"hwca-admin",
    b"hwca-nonce",
    b"hwca-sign",
    b"hwca-sign-webauthn",
    b"hwca-sign-dev",
    b"hwca-reset",
]
if collateral_wrap:
    required.append(b"HWCAW001")
missing = [s.decode("ascii") for s in required if s not in blob]
if missing:
    raise SystemExit(f"FAIL: Expected hwca v0.4.1 markers missing from ELF: {missing}")

print(
    f"[ELF AUDIT OK] Zero forbidden debug commands; all hwca v0.4.1 markers verified "
    f"(collateral_wrap={collateral_wrap}, {len(blob)} B ELF)"
)
EOF

# 3. Post-build symbol & alignment audit: verify 4-byte mtvec alignment and zero Fw0-forbidden
#    PM_CFGD_REGION (`0x603D_C000`) SlotManager::read / SlotManager::get_acl calls from baremetal.
python3 - "${ELF}" "${XOUS_CORE_DIR}/baremetal/src" <<'EOF'
import pathlib, re, subprocess, sys

nm_out = subprocess.check_output(["nm", "-n", sys.argv[1]], text=True)
trap_addr = None
for line in nm_out.splitlines():
    parts = line.split()
    if len(parts) >= 3 and parts[2] == "_start_trap_aligned":
        trap_addr = int(parts[0], 16)
        break

if trap_addr is None or (trap_addr % 4) != 0:
    raise SystemExit(f"FAIL: _start_trap_aligned missing or misaligned: {trap_addr!r}")

bm_src = pathlib.Path(sys.argv[2])
bad_calls = []
for rs in bm_src.rglob("*.rs"):
    txt = rs.read_text(encoding="utf-8")
    for m in re.finditer(r"(\.read\s*\(|\.get_acl\s*\(|derive_usb_serial_number\s*\()", txt):
        line_no = txt.count("\n", 0, m.start()) + 1
        line = txt.splitlines()[line_no - 1]
        if "slot_mgr" in line or "SlotManager" in line or "derive_usb_serial_number" in line:
            bad_calls.append(f"{rs.relative_to(bm_src)}:{line_no}: {line.strip()}")

if bad_calls:
    raise SystemExit(
        "FAIL: Fw0-forbidden PM_CFGD_REGION (0x603D_C000) calls in baremetal:\n  "
        + "\n  ".join(bad_calls)
    )

print(
    f"[SYMBOL AUDIT OK] _start_trap_aligned=0x{trap_addr:08x} (mod4=0); "
    "zero baremetal PM_CFGD_REGION (0x603D_C000) calls"
)
EOF
