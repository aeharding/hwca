#!/usr/bin/env python3
"""Zero-PIN-on-disk FIDO2 YubiKey firmware signer & offline verifier for Baochip Dabao (`hwca`).

Implements Baochip-1x's native FIDO2 Ed25519 firmware trust chain (`boot0` -> custom `boot1`
-> `hwca-dabao`) using stdlib Python + `fido2-tools` (`fido2-cred` / `fido2-assert`, requires
YubiKey 5.5+ / CTAP 2.1 with a FIDO2 PIN set).
Zero pip dependencies, zero plaintext PIN files on disk, and full offline cryptographic
verification replicating `boot0` (`validate_image` + `mutual_distrust` + `check_counter_sig`)
and `boot1` (`validate_image`) before a single byte touches your Dabao!

Subcommands:
  enroll       Enroll a physical YubiKey (FIDO2 Ed25519 / eddsa) into `boot1-keys.json` (slots 0..2)
  sign-boot1   Inject `boot1-keys.json` into `hwca-boot1-template.img` (filling unused slots with
               a provably non-decompressable Curve25519 sentinel to block weak-key forgery in
               `boot0::check_counter_sig`), outer-sign with `dev.key`, and countersign via YubiKey
  sign-app     Strip throwaway `dev-pq` tail, sign `hwca-dabao-collateral.img` (or future
               `hwca-boot-updater.img`) via physical YubiKey tap, and verify against `boot1`
  verify-boot1 Offline `boot0` audit (`validate_image` + `mutual_distrust` + `check_counter_sig`)
  verify-app   Offline `boot1` audit (`validate_image` against your custom `boot1`'s pubkey slots)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Baochip-1x signature block constants (exact match to bao1x-api/src/signatures.rs)
# ---------------------------------------------------------------------------
SIGBLOCK_LEN = 768
UNSIGNED_LEN = 132  # jal(4) + sig(64) + aad_len(4) + aad(60)
SIGNATURE_LEN = 64
PUBKEY_LEN = 32
AAD_LEN = 60
SIGNATURE_PQ_LEN = 3856
MANIFEST_APPENDIX_LEN = SIGNATURE_LEN + AAD_LEN + 4  # 128

MAGIC_0 = int.from_bytes(b"yumy", "big")
MAGIC_1 = int.from_bytes(b"Bao3", "big")
BAOCHIP_SIG_VERSION = 0x100
BAOCHIP_SIG_MAJ_VER = 0x01
BAOCHIP_SIG_MIN_VER = 0x00
BAOCHIP_SIG_REV_VER = 0x0000

FC_BOOT0 = 1
FC_BOOT1 = 2
FC_UPDATED_BOOT1 = 3
FC_LOADER = 4
FC_UPDATED_LOADER = 5
FC_BAREMETAL = 6
FC_UPDATED_BAREMETAL = 7

UF2_MAGIC_0 = 0x0A324655
UF2_MAGIC_1 = 0x9E5D5157
UF2_MAGIC_2 = 0x0AB16F30
UF2_FLAG_FAMILY = 0x00002000
BAOCHIP_1X_UF2_FAMILY = 0xA7D76373

BOOT1_START = 0x6002_0000
BAREMETAL_START = 0x6006_0000
BAREMETAL_MAX_SIZE = 0x600A_0000 - BAREMETAL_START  # 256 KiB
UPDATER_MAX_SIZE = 0x603B_E000 - BAREMETAL_START  # strictly below hwca Cold Bank A
DEVELOPER_KEY_SLOT = 3

# Provably non-decompressable Curve25519 non-point sentinel (`y = 2`, `x^2` is non-residue mod p).
# Filling unused boot1 slots (0..=3) with this sentinel forces `VerifyingKey::from_bytes()` in
# immutable factory `boot0::check_counter_sig()` to return `Err` and skip the slot, closing the
# order-4 weak-key forgery on `[0u8; 32]` (since `boot0::check_counter_sig` does NOT skip `tag==0`
# and calls non-strict `verify_prehashed`).
UNUSED_NON_CURVE_SENTINEL = bytes([2]) + bytes(31)

# Exact Ed25519 SPKI DER prefix: SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING (33 B, 0 unused) }
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

# Exact Baochip factory IFR keys (`bao1`, `bao2`, `beta`, `dev `) from xous-core/libs/bao1x-api/src/pubkeys/.
# `boot0::mutual_distrust()` erases COLLATERAL_SECRET if ANY boot1 manifest slot matches these!
BAOCHIP_FACTORY_IFR_KEYS: dict[str, bytes] = {
    "bao1": bytes.fromhex("a87a5f98daabfb512fc3c2e5749b3beb192388d20160a7dd5888fb9da409523a"),
    "bao2": bytes.fromhex("79135dc667aff4f7d352b90328788ebf92c786782138b377370b15194e312888"),
    "beta": bytes.fromhex("80979929edd04e40124b52cae9ae54b24bdff72a7b8a004c41065bd1402078a7"),
    "dev ": bytes.fromhex("1c9beae32aeac87507c18094387eff1c74614282affd8152d871352edf3f58bb"),
}

# ---------------------------------------------------------------------------
# Pure-Python stdlib RFC 8032 Ed25519 + Ed25519ph (strict verification)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_DOM2_PH_EMPTY = b"SigEd25519 no Ed25519 collisions\x01\x00"


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = ((y * y - 1) * pow((_D * y * y + 1) % _P, _P - 2, _P)) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _ed_point_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_point_mul(s: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)  # identity
    while s > 0:
        if s & 1:
            q = _ed_point_add(q, p)
        p = _ed_point_add(p, p)
        s >>= 1
    return q


def _ed_point_eq(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % _P != 0:
        return False
    if (p[1] * q[2] - q[1] * p[2]) % _P != 0:
        return False
    return True


def _ed_encode_point(p: tuple[int, int, int, int]) -> bytes:
    zi = pow(p[2], _P - 2, _P)
    x = (p[0] * zi) % _P
    y = (p[1] * zi) % _P
    enc = y | ((x & 1) << 255)
    return enc.to_bytes(32, "little")


def _ed_decode_point(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    v = int.from_bytes(b, "little")
    y = v & ((1 << 255) - 1)
    sign = (v >> 255) & 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_recover_x(_BY, 0)
assert _BX is not None
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID = (0, 1, 1, 0)

# Self-check at import time: our unused-slot sentinel MUST NEVER decompress on Curve25519!
assert _ed_decode_point(UNUSED_NON_CURVE_SENTINEL) is None


def is_valid_strong_ed25519_pubkey(pk: bytes) -> bool:
    """Return True iff `pk` decodes cleanly on Curve25519 and is NOT a small-order torsion point."""
    pt = _ed_decode_point(pk)
    if pt is None:
        return False
    return not _ed_point_eq(_ed_point_mul(8, pt), _ID)


def is_small_order_ed25519_point(pk: bytes) -> bool:
    """Return True iff `pk` decompresses on Curve25519 to a small-order weak point (e.g. `[0; 32]`)."""
    pt = _ed_decode_point(pk)
    if pt is None:
        return False
    return _ed_point_eq(_ed_point_mul(8, pt), _ID)


def ed25519_pubkey_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode_point(_ed_point_mul(a, _B))


def ed25519_sign_raw(seed: bytes, message: bytes, prehash_dom: bytes = b"") -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pk = _ed_encode_point(_ed_point_mul(a, _B))

    r_hash = hashlib.sha512(prehash_dom + prefix + message).digest()
    r = int.from_bytes(r_hash, "little") % _L
    r_enc = _ed_encode_point(_ed_point_mul(r, _B))

    k_hash = hashlib.sha512(prehash_dom + r_enc + pk + message).digest()
    k = int.from_bytes(k_hash, "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519ph_sign(seed: bytes, message: bytes) -> bytes:
    ph = hashlib.sha512(message).digest()
    return ed25519_sign_raw(seed, ph, prehash_dom=_DOM2_PH_EMPTY)


def ed25519_verify_strict(pubkey: bytes, message: bytes, sig: bytes, prehash_dom: bytes = b"") -> bool:
    """Strict RFC 8032 / ed25519-dalek verify_strict (rejects non-canonical S, R, A & small-order A/R)."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    a_pt = _ed_decode_point(pubkey)
    r_pt = _ed_decode_point(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    if _ed_point_eq(_ed_point_mul(8, a_pt), _ID) or _ed_point_eq(_ed_point_mul(8, r_pt), _ID):
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k_hash = hashlib.sha512(prehash_dom + sig[:32] + pubkey + message).digest()
    k = int.from_bytes(k_hash, "little") % _L
    lhs = _ed_point_mul(s, _B)
    rhs = _ed_point_add(r_pt, _ed_point_mul(k, a_pt))
    return _ed_point_eq(lhs, rhs)


def ed25519ph_verify_strict(pubkey: bytes, message: bytes, sig: bytes) -> bool:
    ph = hashlib.sha512(message).digest()
    return ed25519_verify_strict(pubkey, ph, sig, prehash_dom=_DOM2_PH_EMPTY)


def read_pkcs8_ed25519_seed(path: Path) -> bytes:
    text = path.read_text(encoding="utf-8")
    body = "".join(
        ln.strip() for ln in text.splitlines() if not ln.lstrip().startswith("-----")
    )
    der = base64.b64decode(body)
    if len(der) < 34 or der[-34] != 0x04 or der[-33] != 0x20:
        raise ValueError(f"{path} is not a valid PKCS#8 Ed25519 private key PEM")
    return der[-32:]


# ---------------------------------------------------------------------------
# Baochip-1x SignatureInFlash & UF2 helpers
# ---------------------------------------------------------------------------
def baochip_sig_compat(corrected_version: int) -> bool:
    """Exact match to `bao1x_api::signatures::baochip_sig_compat`."""
    if corrected_version == 0:
        return True
    maj = (corrected_version >> 24) & 0xFF
    mn = (corrected_version >> 16) & 0xFF
    rev = corrected_version & 0xFFFF
    if maj != BAOCHIP_SIG_MAJ_VER:
        return False
    return (BAOCHIP_SIG_MIN_VER > mn) or (BAOCHIP_SIG_MIN_VER == mn and BAOCHIP_SIG_REV_VER >= rev)


def validate_slot_tag(tag_bytes: bytes, slot: int) -> None:
    if len(tag_bytes) != 4 or tag_bytes == b"\x00\x00\x00\x00":
        raise ValueError(f"Slot {slot} tag must be 4 non-zero printable ASCII bytes")
    if any(b < 0x20 or b > 0x7E for b in tag_bytes):
        raise ValueError(f"Slot {slot} tag {tag_bytes!r} contains non-printable ASCII")
    if tag_bytes == b"dev ":
        raise ValueError(
            f"Slot {slot} tag 'dev ' is FORBIDDEN: hardened_erase_policy() erases secrets whenever tag == 'dev '!"
        )


def parse_sig_header(img: bytes) -> dict:
    if len(img) < SIGBLOCK_LEN:
        raise ValueError(f"Image too short ({len(img)} < {SIGBLOCK_LEN})")
    jal = struct.unpack_from("<I", img, 0)[0]
    sig = img[4 : 4 + SIGNATURE_LEN]
    aad_len = struct.unpack_from("<I", img, 68)[0]
    aad = img[72 : 72 + AAD_LEN]
    version, magic0, magic1, signed_len, fc, arb = struct.unpack_from("<IIIIII", img, 132)
    if (magic0, magic1) != (MAGIC_0, MAGIC_1):
        raise ValueError(f"Invalid Baochip signature magic: ({magic0:#x}, {magic1:#x})")
    if version != BAOCHIP_SIG_VERSION:
        raise ValueError(f"Unsupported signature version: {version:#x}")
    corrected_version, pq_enabled = struct.unpack_from("<II", img, 352)
    if not baochip_sig_compat(corrected_version):
        raise ValueError(f"Incompatible corrected_version: {corrected_version:#x}")
    sealed_end = UNSIGNED_LEN + signed_len
    if sealed_end > len(img):
        raise ValueError(f"signed_len {signed_len} exceeds image length {len(img)}")

    pubkeys: list[tuple[bytes, bytes]] = []
    for i in range(4):
        off = 188 + i * 36
        pubkeys.append((img[off : off + 32], img[off + 32 : off + 36]))

    return {
        "jal": jal,
        "signature": sig,
        "aad_len": aad_len,
        "aad": aad,
        "version": version,
        "signed_len": signed_len,
        "sealed_end": sealed_end,
        "function_code": fc,
        "anti_rollback": arb,
        "pubkeys": pubkeys,
        "corrected_version": corrected_version,
        "pq_enabled": pq_enabled,
    }


def img_to_uf2(img: bytes, base_addr: int) -> bytes:
    """Convert a signed Baochip-1x .img to UF2 (256-byte payloads, family 0xa7d76373)."""
    chunk_size = 256
    num_blocks = (len(img) + chunk_size - 1) // chunk_size
    out = bytearray()
    for blkno in range(num_blocks):
        chunk = img[blkno * chunk_size : (blkno + 1) * chunk_size]
        padded = chunk + bytes(476 - len(chunk))
        hdr = struct.pack(
            "<IIIIIIII",
            UF2_MAGIC_0,
            UF2_MAGIC_1,
            UF2_FLAG_FAMILY,
            base_addr + blkno * chunk_size,
            len(chunk),
            blkno,
            num_blocks,
            BAOCHIP_1X_UF2_FAMILY,
        )
        out.extend(hdr)
        out.extend(padded)
        out.extend(struct.pack("<I", UF2_MAGIC_2))
    return bytes(out)


def check_no_factory_keys(pubkeys: list[tuple[bytes, bytes]]) -> None:
    """Mirror `boot0::mutual_distrust()` IFR key check: ZERO slots may match Baochip factory keys."""
    for idx, (pk, tag) in enumerate(pubkeys):
        for name, factory_pk in BAOCHIP_FACTORY_IFR_KEYS.items():
            if pk == factory_pk:
                raise ValueError(
                    f"Manifest slot {idx} ({tag!r}) matches Baochip factory IFR key {name!r}! "
                    "boot0 would erase COLLATERAL_SECRET on every boot."
                )


def verify_sig_against_keys(
    pubkeys: list[tuple[bytes, bytes]],
    protected: bytes,
    sig: bytes,
    aad_len: int,
    aad: bytes,
    *,
    forbid_dev_slot: bool = True,
) -> tuple[int, str, str]:
    """Replicate `bao1x_hal::sigcheck::validate_image` Ed25519ph / FIDO2 verification."""
    if aad_len > AAD_LEN:
        raise ValueError(f"aad_len {aad_len} exceeds {AAD_LEN}")
    if any(b != 0 for b in aad[aad_len:]):
        raise ValueError("aad trailing padding is non-zero (rejected by boot0/boot1)")

    for i, (pk, tag) in enumerate(pubkeys):
        if tag == b"\x00\x00\x00\x00":
            continue
        # Exact match to sigcheck.rs:169-170: `VerifyingKey::from_bytes(&key.pk)?` aborts the
        # entire validation loop if ANY active slot holds an invalid Curve25519 encoding!
        if not is_valid_strong_ed25519_pubkey(pk):
            raise ValueError(
                f"Active manifest slot {i} ({tag!r}) is NOT a valid strong Ed25519 pubkey "
                "(boot1 validate_image would abort with 'invalid public key'!)"
            )
        if aad_len == 0:
            ok = ed25519ph_verify_strict(pk, protected, sig)
            mode = "Ed25519ph"
        else:
            sha512_h = hashlib.sha512(protected).digest()
            hashed_hash = hashlib.sha256(sha512_h).digest()
            msg = aad[:aad_len] + hashed_hash
            ok = ed25519_verify_strict(pk, msg, sig)
            mode = "FIDO2"
        if ok:
            if forbid_dev_slot and (i == DEVELOPER_KEY_SLOT or tag == b"dev "):
                raise ValueError(
                    f"Signature matched forbidden dev slot/tag (slot={i}, tag={tag!r}), which erases secrets!"
                )
            return i, tag.decode("ascii", errors="replace"), mode
    raise ValueError("Signature failed verification against all active manifest pubkeys")


def verify_boot1_image(boot1_img: bytes, dev_key_path: Path | None = None) -> dict:
    """Replicate factory `boot0` verification (`validate_image` + `mutual_distrust` + `check_counter_sig`)."""
    hdr = parse_sig_header(boot1_img)
    if hdr["function_code"] not in (FC_BOOT1, FC_UPDATED_BOOT1):
        raise ValueError(f"Expected FunctionCode::Boot1 (2), got {hdr['function_code']}")
    if len(boot1_img) > 256 * 1024:
        raise ValueError(f"boot1 image {len(boot1_img)} B exceeds 256 KiB partition")
    if (hdr["sealed_end"] % 4) != 0:
        raise ValueError(
            f"boot1 sealed_end ({hdr['sealed_end']}) is not 4-byte aligned (required for RV32 manifest_aad_len load)"
        )

    # 1. Verify outer signature against boot0's dev key (or supplied dev.key).
    dev_pub = BAOCHIP_FACTORY_IFR_KEYS["dev "]
    if dev_key_path is not None:
        seed = read_pkcs8_ed25519_seed(dev_key_path)
        derived = ed25519_pubkey_from_seed(seed)
        if derived != dev_pub:
            raise ValueError(f"{dev_key_path} pubkey does not match Baochip factory dev key!")
    protected = boot1_img[UNSIGNED_LEN : hdr["sealed_end"]]
    _outer_slot, outer_tag, outer_mode = verify_sig_against_keys(
        [(dev_pub, b"dev ")],
        protected,
        hdr["signature"],
        hdr["aad_len"],
        hdr["aad"],
        forbid_dev_slot=False,
    )

    # 2. Verify mutual_distrust IFR check + ZERO weak/small-order slots (blocks C1 forgery!).
    check_no_factory_keys(hdr["pubkeys"])
    if hdr["pubkeys"][DEVELOPER_KEY_SLOT][1] != b"\x00\x00\x00\x00":
        raise ValueError("boot1 slot 3 (DEVELOPER_KEY_SLOT) tag must be empty!")

    active_slots: list[tuple[int, bytes, bytes]] = []
    for i, (pk, tag) in enumerate(hdr["pubkeys"]):
        if is_small_order_ed25519_point(pk):
            raise ValueError(
                f"CRITICAL: boot1 slot {i} ({pk.hex()}) decompresses to a weak/small-order "
                "Curve25519 torsion point (e.g. [0; 32])! Immutable boot0::check_counter_sig() "
                "does NOT skip tag==0 and uses non-strict Ed25519ph, allowing trivial forgery "
                "without wiping COLLATERAL_SECRET. Fill unused slots with UNUSED_NON_CURVE_SENTINEL."
            )
        if tag == b"\x00\x00\x00\x00":
            if _ed_decode_point(pk) is not None:
                raise ValueError(
                    f"Unused boot1 slot {i} MUST contain a non-decompressable Curve25519 sentinel!"
                )
        else:
            validate_slot_tag(tag, i)
            if not is_valid_strong_ed25519_pubkey(pk):
                raise ValueError(f"Active boot1 slot {i} ({tag!r}) is not a valid Ed25519 pubkey!")
            active_slots.append((i, pk, tag))

    if not active_slots:
        raise ValueError("boot1 manifest has ZERO active YubiKey slots!")

    # 3. Verify boot0 `check_counter_sig` appendix (`sealed_end + SIGNATURE_PQ_LEN`).
    #    Note: boot0 iterates ALL 4 slots without skipping tag==0, using VerifyingKey::from_bytes().
    app_off = hdr["sealed_end"] + SIGNATURE_PQ_LEN
    if len(boot1_img) < app_off + MANIFEST_APPENDIX_LEN:
        raise ValueError(
            f"boot1 image ({len(boot1_img)} B) missing manifest appendix at offset {app_off}"
        )
    app = boot1_img[app_off : app_off + MANIFEST_APPENDIX_LEN]
    manifest_sig = app[:SIGNATURE_LEN]
    manifest_aad = app[SIGNATURE_LEN : SIGNATURE_LEN + AAD_LEN]
    manifest_aad_len = struct.unpack_from("<I", app, SIGNATURE_LEN + AAD_LEN)[0]
    if manifest_aad_len > AAD_LEN:
        raise ValueError(f"manifest_aad_len {manifest_aad_len} > {AAD_LEN}")
    if any(b != 0 for b in manifest_aad[manifest_aad_len:]):
        raise ValueError("manifest_aad padding is non-zero (boot0 rejects this)")

    csig_slot = None
    csig_mode = None
    for i, (pk, _tag) in enumerate(hdr["pubkeys"]):
        if _ed_decode_point(pk) is None:
            continue  # matches VerifyingKey::from_bytes(&pk.pk) returning Err -> continue
        if manifest_aad_len == 0:
            ok = ed25519ph_verify_strict(pk, hdr["signature"], manifest_sig)
            mode = "Ed25519ph"
        else:
            digest = hashlib.sha256(hdr["signature"]).digest()
            msg = manifest_aad[:manifest_aad_len] + digest
            ok = ed25519_verify_strict(pk, msg, manifest_sig)
            mode = "FIDO2"
        if ok:
            if i == DEVELOPER_KEY_SLOT:
                raise ValueError("Counter-signature matched slot 3 (erases collateral in boot0)!")
            csig_slot = i
            csig_mode = mode
            break
    if csig_slot is None:
        raise ValueError("Counter-signature failed verification against boot1's own key manifest!")

    return {
        "outer_mode": outer_mode,
        "outer_tag": outer_tag,
        "csig_slot": csig_slot,
        "csig_mode": csig_mode,
        "active_slots": [(i, tag.decode("ascii", errors="replace"), pk.hex()) for i, pk, tag in active_slots],
        "size": len(boot1_img),
    }


def verify_app_image(boot1_img: bytes, app_img: bytes, allow_updater: bool = False) -> dict:
    """Replicate custom `boot1` `validate_image(BOOT1_TO_LOADER_OR_BAREMETAL)`."""
    b1_hdr = parse_sig_header(boot1_img)
    check_no_factory_keys(b1_hdr["pubkeys"])

    app_hdr = parse_sig_header(app_img)
    if app_hdr["function_code"] not in (FC_BAREMETAL, FC_UPDATED_BAREMETAL, FC_LOADER, FC_UPDATED_LOADER):
        raise ValueError(f"Unexpected app function_code {app_hdr['function_code']}")
    max_sz = UPDATER_MAX_SIZE if allow_updater else BAREMETAL_MAX_SIZE
    if len(app_img) > max_sz:
        raise ValueError(
            f"App image size {len(app_img)} B exceeds allowed partition ceiling {max_sz} B "
            "(pass --allow-updater for boot-updater images)"
        )
    protected = app_img[UNSIGNED_LEN : app_hdr["sealed_end"]]
    slot, tag, mode = verify_sig_against_keys(
        b1_hdr["pubkeys"],
        protected,
        app_hdr["signature"],
        app_hdr["aad_len"],
        app_hdr["aad"],
        forbid_dev_slot=True,
    )
    return {
        "slot": slot,
        "tag": tag,
        "mode": mode,
        "function_code": app_hdr["function_code"],
        "size": len(app_img),
    }


# ---------------------------------------------------------------------------
# FIDO2 hardware helpers (`fido2-tools` — zero PIN stored on disk!)
# ---------------------------------------------------------------------------
def unwrap_cbor_bstr(b: bytes) -> bytes:
    if len(b) >= 2 and b[0] == 0x58 and len(b) == 2 + b[1]:
        return b[2:]
    if len(b) >= 3 and b[0] == 0x59:
        ln = (b[1] << 8) | b[2]
        if len(b) == 3 + ln:
            return b[3:]
    if len(b) >= 1 and 0x40 <= b[0] <= 0x57 and len(b) == 1 + (b[0] - 0x40):
        return b[1:]
    return b


def parse_ed25519_spki_pem(pem_text: str) -> bytes:
    body = "".join(
        ln.strip() for ln in pem_text.splitlines() if not ln.lstrip().startswith("-----")
    )
    der = base64.b64decode(body)
    if len(der) != len(ED25519_SPKI_PREFIX) + 32 or not der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError(f"Unexpected Ed25519 SPKI DER ({len(der)} bytes): {der.hex()}")
    return der[len(ED25519_SPKI_PREFIX) :]


def parse_fido_token_list(raw_output: str) -> list[str]:
    """Parse `fido2-token -L` output safely on both Linux (`/dev/hidrawX`) and macOS (`ioreg://...`)."""
    devs: list[str] = []
    for ln in raw_output.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        devs.append(ln.split(": ", 1)[0].strip())
    return devs


def pick_fido(explicit_dev: str | None) -> str:
    if explicit_dev:
        return explicit_dev
    out = subprocess.check_output(["fido2-token", "-L"], text=True).strip()
    devs = parse_fido_token_list(out)
    if not devs:
        raise RuntimeError("No FIDO2 token detected! Plug in your YubiKey (check `fido2-token -L`).")
    if len(devs) > 1:
        raise RuntimeError(
            f"Multiple FIDO2 tokens detected ({devs}); unplug extra keys or pass --device explicitly."
        )
    return devs[0]


def validate_single_line_ascii(val: str, name: str) -> str:
    if not val or any(ord(c) < 0x20 or ord(c) > 0x7E for c in val):
        raise ValueError(f"{name} must be non-empty single-line printable ASCII (no CR/LF)")
    return val


def fido2_enroll_eddsa(dev: str, rp_id: str, user_name: str) -> tuple[bytes, str]:
    """Create a non-resident FIDO2 Ed25519 credential on a YubiKey 5.5+ (interactive PIN + touch)."""
    validate_single_line_ascii(rp_id, "rp_id")
    validate_single_line_ascii(user_name, "user_name")
    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        cin, cout, vout = td / "c.in", td / "c.out", td / "c.ver"
        cin.write_text(
            f"{base64.b64encode(os.urandom(32)).decode()}\n{rp_id}\n{user_name}\n"
            f"{base64.b64encode(user_name.encode('utf-8')).decode()}\n"
        )
        print(f"[YubiKey] Touch your YubiKey (and enter PIN if prompted) to enroll {user_name!r} (eddsa)...")
        subprocess.run(
            ["fido2-cred", "-M", "-v", "-i", str(cin), "-o", str(cout), dev, "eddsa"],
            check=True,
        )
        subprocess.run(
            ["fido2-cred", "-V", "-v", "-i", str(cout), "-o", str(vout), "eddsa"],
            check=True,
        )
        vlines = vout.read_text().splitlines()
        if len(vlines) < 3:
            raise RuntimeError(f"Unexpected short fido2-cred -V output ({len(vlines)} lines)")
        cred_id_b64 = vlines[0].strip()
        pubkey = parse_ed25519_spki_pem("\n".join(vlines[1:]))
        if not is_valid_strong_ed25519_pubkey(pubkey):
            raise RuntimeError("Token returned invalid or small-order Ed25519 pubkey")
        return pubkey, cred_id_b64


def fido2_assert_eddsa(
    dev: str, rp_id: str, cred_id_b64: str, client_data_hash_32: bytes
) -> tuple[bytes, bytes]:
    """Request a hardware FIDO2 Ed25519 assertion over a 32-byte hash (interactive PIN + touch)."""
    validate_single_line_ascii(rp_id, "rp_id")
    validate_single_line_ascii(cred_id_b64, "cred_id_b64")
    if len(client_data_hash_32) != 32:
        raise ValueError("clientDataHash must be exactly 32 bytes")
    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        ain, aout = td / "a.in", td / "a.out"
        ain.write_text(
            f"{base64.b64encode(client_data_hash_32).decode()}\n{rp_id}\n{cred_id_b64}\n"
        )
        print("[YubiKey] Enter PIN (if prompted) and TOUCH your YubiKey to sign firmware...")
        subprocess.run(
            ["fido2-assert", "-G", "-p", "-v", "-i", str(ain), "-o", str(aout), dev],
            check=True,
        )
        alines = aout.read_text().splitlines()
        if len(alines) < 4:
            raise RuntimeError(f"Unexpected short fido2-assert output ({len(alines)} lines)")
        auth_data = unwrap_cbor_bstr(base64.b64decode(alines[2].strip()))
        # fido2-assert emits raw 64-byte Ed25519 signatures (NOT CBOR-wrapped).
        sig = base64.b64decode(alines[3].strip())
        if len(auth_data) == 0 or len(auth_data) > AAD_LEN:
            raise ValueError(f"Unexpected authData length {len(auth_data)} (must be 1..={AAD_LEN})")
        if len(sig) != SIGNATURE_LEN:
            raise ValueError(f"Expected 64-byte Ed25519 signature from token, got {len(sig)} bytes")
        return auth_data, sig


# ---------------------------------------------------------------------------
# Core image-mutation operations (reusable in unit tests & CLI)
# ---------------------------------------------------------------------------
def load_keys_file(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    slots = data.get("slots", [])
    if not isinstance(slots, list) or not slots:
        raise ValueError(f"{path} has no enrolled slots")
    seen: set[int] = set()
    for entry in slots:
        s = int(entry["slot"])
        if s < 0 or s > 2:
            raise ValueError(f"Slot {s} invalid (must be 0..=2; slot 3 is reserved/forbidden)")
        if s in seen:
            raise ValueError(f"Duplicate slot {s} in {path}")
        seen.add(s)
        pk = bytes.fromhex(entry["pubkey_hex"])
        if not is_valid_strong_ed25519_pubkey(pk):
            raise ValueError(f"Slot {s} pubkey_hex is not a valid strong Curve25519 Ed25519 pubkey")
        tag = entry["tag"].encode("ascii")
        validate_slot_tag(tag, s)
    return sorted(slots, key=lambda e: int(e["slot"]))


def build_signed_boot1(
    template_img: bytes,
    slots: list[dict],
    dev_seed: bytes,
    csig_fn,
) -> bytes:
    """Inject custom pubkeys into boot1 template, outer-sign with dev.key, and countersign."""
    hdr = parse_sig_header(template_img)
    if hdr["function_code"] != FC_BOOT1:
        raise ValueError(f"Expected FunctionCode::Boot1 (2), got {hdr['function_code']}")
    if (hdr["sealed_end"] % 4) != 0:
        raise ValueError(f"boot1 sealed_end ({hdr['sealed_end']}) is not 4-byte aligned")
    app_off = hdr["sealed_end"] + SIGNATURE_PQ_LEN
    if len(template_img) < app_off + MANIFEST_APPENDIX_LEN:
        raise ValueError("Template boot1 image missing reserved PQ + manifest appendix space")

    buf = bytearray(template_img)

    # 1. Fill ALL 4 classic pubkey slots with UNUSED_NON_CURVE_SENTINEL + zero tag so any
    #    unenrolled slot (including slot 2 and slot 3) is provably unforgeable in factory
    #    boot0::check_counter_sig(). Also zero pq_enabled and all 4 PQ pubkey slots.
    manifest_pubkeys: list[tuple[bytes, bytes]] = [(UNUSED_NON_CURVE_SENTINEL, bytes(4))] * 4
    for i in range(4):
        off = 188 + i * 36
        buf[off : off + 32] = UNUSED_NON_CURVE_SENTINEL
        buf[off + 32 : off + 36] = bytes(4)
    struct.pack_into("<I", buf, 356, 0)  # pq_enabled = 0
    buf[360 : 360 + 4 * 36] = bytes(4 * 36)

    # 2. Populate slots 0..=2 from user manifest (slot 3 stays strictly sentinel + zero tag!).
    for entry in slots:
        s = int(entry["slot"])
        if s < 0 or s > 2:
            raise ValueError(f"Invalid boot1 slot {s} (must be 0..=2)")
        pk = bytes.fromhex(entry["pubkey_hex"])
        if not is_valid_strong_ed25519_pubkey(pk):
            raise ValueError(f"Slot {s} pubkey is not a valid strong Ed25519 pubkey")
        tag = entry["tag"].encode("ascii")
        validate_slot_tag(tag, s)
        off = 188 + s * 36
        buf[off : off + 32] = pk
        buf[off + 32 : off + 36] = tag
        manifest_pubkeys[s] = (pk, tag)

    check_no_factory_keys(manifest_pubkeys)

    # 3. Explicitly zero the reserved 3856-byte PQ signature slot (removes stale dev-pq residue
    #    while preserving exact appendix offset `sealed_end + 3856` required by boot0).
    buf[hdr["sealed_end"] : app_off] = bytes(SIGNATURE_PQ_LEN)

    # 4. Outer-sign `protected` with Baochip's public dev.key (Ed25519ph, aad_len = 0)
    #    so factory boot0 accepts our custom boot1 while preserving COLLATERAL_SECRET.
    protected = bytes(buf[UNSIGNED_LEN : hdr["sealed_end"]])
    outer_sig = ed25519ph_sign(dev_seed, protected)
    buf[4 : 4 + SIGNATURE_LEN] = outer_sig
    struct.pack_into("<I", buf, 68, 0)  # aad_len = 0
    buf[72 : 72 + AAD_LEN] = bytes(AAD_LEN)

    # 5. Counter-sign `outer_sig` via YubiKey FIDO2 (or PEM callback) and write 128-byte appendix.
    manifest_aad, manifest_sig = csig_fn(outer_sig)
    if len(manifest_sig) != SIGNATURE_LEN or len(manifest_aad) > AAD_LEN:
        raise ValueError("Invalid countersignature dimensions")
    appendix = bytearray(MANIFEST_APPENDIX_LEN)
    appendix[:SIGNATURE_LEN] = manifest_sig
    appendix[SIGNATURE_LEN : SIGNATURE_LEN + len(manifest_aad)] = manifest_aad
    struct.pack_into("<I", appendix, SIGNATURE_LEN + AAD_LEN, len(manifest_aad))
    buf[app_off : app_off + MANIFEST_APPENDIX_LEN] = appendix

    return bytes(buf)


def build_signed_app(app_img: bytes, sign_fn, allow_updater: bool = False) -> bytes:
    """Strip factory PQ residue, sign a baremetal/updater image with YubiKey (or PEM), and bound-check."""
    hdr = parse_sig_header(app_img)
    if hdr["function_code"] not in (FC_BAREMETAL, FC_UPDATED_BAREMETAL, FC_LOADER, FC_UPDATED_LOADER):
        raise ValueError(f"Expected baremetal/loader function_code, got {hdr['function_code']}")

    # Strip trailing 3856-byte throwaway dev-pq signature if present, and zero factory pubkeys /
    # pq_enabled / pubkeys_pq inside sealed_data BEFORE computing the YubiKey signature!
    buf = bytearray(app_img[: hdr["sealed_end"]])
    buf[188 : 188 + 4 * 36] = bytes(4 * 36)
    struct.pack_into("<I", buf, 356, 0)  # pq_enabled = 0
    buf[360 : 360 + 4 * 36] = bytes(4 * 36)

    max_sz = UPDATER_MAX_SIZE if allow_updater else BAREMETAL_MAX_SIZE
    if len(buf) > max_sz:
        raise ValueError(
            f"Signed app image size {len(buf)} B exceeds partition limit {max_sz} B "
            "(pass --allow-updater for boot-updater images)"
        )

    protected = bytes(buf[UNSIGNED_LEN : hdr["sealed_end"]])
    aad, sig = sign_fn(protected)
    if len(sig) != SIGNATURE_LEN or len(aad) > AAD_LEN:
        raise ValueError("Invalid app signature dimensions")
    buf[4 : 4 + SIGNATURE_LEN] = sig
    struct.pack_into("<I", buf, 68, len(aad))
    buf[72 : 72 + AAD_LEN] = bytes(AAD_LEN)
    buf[72 : 72 + len(aad)] = aad
    return bytes(buf)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(
        description="Zero-PIN-on-disk FIDO2 YubiKey firmware signer & verifier for Baochip Dabao"
    )
    ap.add_argument("--device", help="Explicit FIDO2 HID device (e.g. /dev/hidraw3)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_enr = sub.add_parser("enroll", help="Enroll a YubiKey (FIDO2 Ed25519) into boot1-keys.json")
    p_enr.add_argument("--out", required=True, type=Path, help="Path to boot1-keys.json (public keys + cred IDs)")
    p_enr.add_argument("--slot", required=True, type=int, choices=[0, 1, 2])
    p_enr.add_argument("--tag", required=True, help="4-char ASCII slot tag (e.g. hw01, hw02; 'dev ' forbidden)")
    p_enr.add_argument("--rp", default="ssh:", help="FIDO2 RP ID (default: 'ssh:', compatible with xous fido-signer)")
    p_enr.add_argument("--name", default="hwca-fw", help="Friendly label for this YubiKey")

    p_b1 = sub.add_parser("sign-boot1", help="Inject YubiKey pubkeys into boot1 template and countersign")
    p_b1.add_argument("--in", dest="infile", required=True, type=Path)
    p_b1.add_argument("--keys", required=True, type=Path, help="Path to boot1-keys.json")
    p_b1.add_argument("--slot", required=True, type=int, choices=[0, 1, 2], help="Which YubiKey slot to countersign with")
    p_b1.add_argument("--dev-key", required=True, type=Path, help="Path to xous-core/devkey/dev.key")
    p_b1.add_argument("--out", required=True, type=Path, help="Output signed boot1 .img (also emits .uf2)")
    p_b1.add_argument("--pem", type=Path, help="Optional Ed25519 PKCS#8 PEM for headless CI/testing instead of YubiKey")

    p_app = sub.add_parser("sign-app", help="Sign hwca-dabao .img with YubiKey and verify against boot1")
    p_app.add_argument("--in", dest="infile", required=True, type=Path)
    p_app.add_argument("--keys", required=True, type=Path, help="Path to boot1-keys.json")
    p_app.add_argument("--slot", required=True, type=int, choices=[0, 1, 2], help="Which YubiKey slot to sign with")
    p_app.add_argument("--boot1", required=True, type=Path, help="Signed boot1 .img to verify against")
    p_app.add_argument("--out", required=True, type=Path, help="Output signed app .img (also emits .uf2)")
    p_app.add_argument("--allow-updater", action="store_true", help="Allow larger boot-updater images up to Cold Bank A")
    p_app.add_argument("--pem", type=Path, help="Optional Ed25519 PKCS#8 PEM for headless CI/testing instead of YubiKey")

    p_vb1 = sub.add_parser("verify-boot1", help="Offline boot0 verification of a signed boot1 .img")
    p_vb1.add_argument("--boot1", required=True, type=Path)
    p_vb1.add_argument("--dev-key", type=Path, help="Optional path to xous-core/devkey/dev.key")

    p_vapp = sub.add_parser("verify-app", help="Offline boot1 verification of a signed app .img")
    p_vapp.add_argument("--boot1", required=True, type=Path)
    p_vapp.add_argument("--app", required=True, type=Path)
    p_vapp.add_argument("--allow-updater", action="store_true")

    args = ap.parse_args()

    if args.cmd == "enroll":
        tag_b = args.tag.encode("ascii")
        validate_slot_tag(tag_b, args.slot)
        validate_single_line_ascii(args.rp, "--rp")
        validate_single_line_ascii(args.name, "--name")
        dev = pick_fido(args.device)
        pubkey, cred_id_b64 = fido2_enroll_eddsa(dev, args.rp, f"{args.name}-slot{args.slot}")
        check_no_factory_keys([(pubkey, tag_b)])
        doc = {"version": 1, "slots": []}
        if args.out.is_file():
            doc = json.loads(args.out.read_text(encoding="utf-8"))
        slots = [s for s in doc.get("slots", []) if int(s["slot"]) != args.slot]
        slots.append(
            {
                "slot": args.slot,
                "tag": args.tag,
                "name": args.name,
                "rp": args.rp,
                "pubkey_hex": pubkey.hex(),
                "cred_id_b64": cred_id_b64,
            }
        )
        doc["slots"] = sorted(slots, key=lambda e: int(e["slot"]))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(f"[OK] Enrolled YubiKey slot {args.slot} (tag={args.tag!r}, pub={pubkey.hex()}) -> {args.out}")
        print("     Note: boot1-keys.json holds ONLY public keys + credential IDs (zero private keys, zero PINs).")

    elif args.cmd == "sign-boot1":
        slots = load_keys_file(args.keys)
        signer_entry = next((s for s in slots if int(s["slot"]) == args.slot), None)
        if signer_entry is None:
            sys.exit(f"Slot {args.slot} not found in {args.keys}")
        dev_seed = read_pkcs8_ed25519_seed(args.dev_key)
        template_img = args.infile.read_bytes()

        if args.pem:
            pem_seed = read_pkcs8_ed25519_seed(args.pem)
            csig_fn = lambda outer_sig: (b"", ed25519ph_sign(pem_seed, outer_sig))
        else:
            dev = pick_fido(args.device)
            rp_id = signer_entry.get("rp", "ssh:")
            cred_id_b64 = signer_entry["cred_id_b64"]
            csig_fn = lambda outer_sig: fido2_assert_eddsa(
                dev, rp_id, cred_id_b64, hashlib.sha256(outer_sig).digest()
            )

        signed_img = build_signed_boot1(template_img, slots, dev_seed, csig_fn)
        info = verify_boot1_image(signed_img, args.dev_key)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(signed_img)
        uf2_path = args.out.with_suffix(".uf2")
        uf2_path.write_bytes(img_to_uf2(signed_img, BOOT1_START))
        print(f"[BOOT1 SIGNED & VERIFIED] {args.out} ({info['size']} B) + {uf2_path}")
        print(
            f"  outer={info['outer_mode']} ({info['outer_tag']}), "
            f"countersig={info['csig_mode']} (slot {info['csig_slot']}), "
            f"active_slots={[(s, t) for s, t, _ in info['active_slots']]}"
        )

    elif args.cmd == "sign-app":
        slots = load_keys_file(args.keys)
        signer_entry = next((s for s in slots if int(s["slot"]) == args.slot), None)
        if signer_entry is None:
            sys.exit(f"Slot {args.slot} not found in {args.keys}")
        boot1_img = args.boot1.read_bytes()
        app_img = args.infile.read_bytes()

        # Preflight check BEFORE prompting operator for PIN + YubiKey touch!
        b1_hdr = parse_sig_header(boot1_img)
        b1_slot_pk, b1_slot_tag = b1_hdr["pubkeys"][args.slot]
        if b1_slot_pk != bytes.fromhex(signer_entry["pubkey_hex"]) or b1_slot_tag == b"\x00\x00\x00\x00":
            sys.exit(
                f"Preflight failed: slot {args.slot} in {args.keys} does NOT match "
                f"{args.boot1}'s embedded manifest slot {args.slot}!"
            )

        if args.pem:
            pem_seed = read_pkcs8_ed25519_seed(args.pem)
            sign_fn = lambda protected: (b"", ed25519ph_sign(pem_seed, protected))
        else:
            dev = pick_fido(args.device)
            rp_id = signer_entry.get("rp", "ssh:")
            cred_id_b64 = signer_entry["cred_id_b64"]

            def _fido_app_sign(protected: bytes) -> tuple[bytes, bytes]:
                ch = hashlib.sha256(hashlib.sha512(protected).digest()).digest()
                return fido2_assert_eddsa(dev, rp_id, cred_id_b64, ch)

            sign_fn = _fido_app_sign

        signed_app = build_signed_app(app_img, sign_fn, allow_updater=args.allow_updater)
        info = verify_app_image(boot1_img, signed_app, allow_updater=args.allow_updater)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(signed_app)
        if info["function_code"] in (FC_BAREMETAL, FC_LOADER):
            uf2_path = args.out.with_suffix(".uf2")
            uf2_path.write_bytes(img_to_uf2(signed_app, BAREMETAL_START))
            print(f"[APP SIGNED & VERIFIED] {args.out} ({info['size']} B) + {uf2_path}")
        else:
            print(f"[APP SIGNED & VERIFIED] {args.out} ({info['size']} B; no .uf2 emitted for Updated* payload)")
        print(f"  verified against {args.boot1.name}: slot={info['slot']} ({info['tag']}), mode={info['mode']}")

    elif args.cmd == "verify-boot1":
        info = verify_boot1_image(args.boot1.read_bytes(), args.dev_key)
        print(f"[VERIFY BOOT1 OK] {args.boot1} ({info['size']} B)")
        print(
            f"  boot0 outer={info['outer_mode']} ({info['outer_tag']}), "
            f"mutual_distrust=PASS (0 factory IFR keys, 0 weak/torsion slots), "
            f"countersig={info['csig_mode']} (slot {info['csig_slot']})"
        )
        for s, t, pk_hex in info["active_slots"]:
            print(f"  slot {s} ({t}): {pk_hex}")

    elif args.cmd == "verify-app":
        info = verify_app_image(args.boot1.read_bytes(), args.app.read_bytes(), allow_updater=args.allow_updater)
        print(f"[VERIFY APP OK] {args.app} ({info['size']} B)")
        print(
            f"  boot1 verified: slot={info['slot']} ({info['tag']}), "
            f"mode={info['mode']}, function_code={info['function_code']}"
        )


if __name__ == "__main__":
    main()
