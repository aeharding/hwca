#!/usr/bin/env bash
set -euo pipefail

HWCA_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${HWCA_ROOT}/target/dabao"
ARB_OVERRIDE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --anti-rollback)
      ARB_OVERRIDE="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: XOUS_CORE_DIR=/path/to/xous-core $0 [--anti-rollback <N>]"
      echo "Builds hardened generic hwca-boot1-template.img (thirdparty + Fw0 Coreuser seal + strict REPL)."
      echo "Next step: inject your YubiKey pubkeys and countersign with scripts/fido_sign_bao1x.py sign-boot1."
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

mkdir -p "${OUT_DIR}"

python3 "${HWCA_ROOT}/targets/dabao/patch_xous_boot1.py" --xous-dir "${XOUS_CORE_DIR}"

XTASK_ARGS=(bao1x-boot1)
if [[ -n "${ARB_OVERRIDE}" ]]; then
  XTASK_ARGS+=(--antirollback-override "${ARB_OVERRIDE}")
fi

(
  cd "${XOUS_CORE_DIR}"
  HWCA_CUSTOM_BOOT1=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_OPT_LEVEL=z cargo xtask "${XTASK_ARGS[@]}"
)

ELF="${XOUS_CORE_DIR}/target/riscv32imac-unknown-none-elf/release/bao1x-boot1"
IMG="${XOUS_CORE_DIR}/target/riscv32imac-unknown-none-elf/release/bao1x-boot1.img"
OUT_IMG="${OUT_DIR}/hwca-boot1-template.img"

cp "${IMG}" "${OUT_IMG}"

# Audit ELF & boot1 image bounds (must fit strictly inside 0x6002_0000..0x6006_0000 = 256 KiB).
python3 - "${ELF}" "${OUT_IMG}" <<'EOF'
import struct, sys

elf = open(sys.argv[1], "rb").read()
img = open(sys.argv[2], "rb").read()

required = [
    b"Generating collateral keys...",
    b"Collateral public value is all non-zero, non-erase",
    b"Command disabled in hwca boot1:",
]
missing = [s.decode("ascii") for s in required if s not in elf]
if missing:
    raise SystemExit(f"FAIL: required hardened boot1 markers missing from ELF: {missing}")

forbidden = [
    b"void_my_warrantee",
    b"This will permanently disable developer mode",
    b"rbk: ",
]
hits = [s.decode("ascii") for s in forbidden if s in elf]
if hits:
    raise SystemExit(f"FAIL: forbidden dangerous/leaking strings still in boot1 ELF: {hits}")

if len(img) > 256 * 1024:
    raise SystemExit(f"FAIL: boot1 image {len(img)} bytes exceeds 256 KiB partition!")

# Verify Baochip signature header magic and boot1 appendix reservation.
magic = struct.unpack_from("<II", img, 136)
signed_len, fc = struct.unpack_from("<II", img, 144)
if magic != (int.from_bytes(b"yumy", "big"), int.from_bytes(b"Bao3", "big")):
    raise SystemExit(f"FAIL: unexpected boot1 magic {magic!r}")
if fc != 2:
    raise SystemExit(f"FAIL: expected FunctionCode::Boot1 (2), got {fc}")
if (132 + signed_len) % 4 != 0:
    raise SystemExit(f"FAIL: sealed_end {132 + signed_len} is not 4-byte aligned")
expected_min = 132 + signed_len + 3856 + 128
if len(img) < expected_min:
    raise SystemExit(f"FAIL: boot1 image {len(img)} < {expected_min} (missing PQ+appendix slot!)")

print(
    f"[BOOT1 TEMPLATE OK] {sys.argv[2]}: {len(img)} bytes "
    f"({len(img)/1024:.1f} KiB / 256.0 KiB), thirdparty_init + strict REPL + zero rbk/brick strings verified."
)
print("Next: run scripts/fido_sign_bao1x.py sign-boot1 to inject your YubiKey pubkeys and countersign.")
EOF
