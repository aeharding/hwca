#!/usr/bin/env python3
"""Hardened host client for `hwca` (Protocol v2 zero-trust relay, 100% P-384 / SHA-384 / ES384).

Subcommands:
  info              Query live `hwca-info` (PROD_LOCK, BOOTWAIT, TRNG health, CA pubkeys)
  init              Initialize fresh P-384 SSH + TLS CA keys (requires PROD_LOCK armed)
  enroll-yubikey    Enroll physical YubiKey (ES384 / P-384, fw 5.6+) into a slot (PROD_LOCK armed)
  revoke-yubikey    Revoke an enrolled YubiKey slot (PROD_LOCK armed)
  sign-ssh          Mint an OpenSSH user cert via Protocol v2 zero-trust relay + YubiKey ES384 tap
  tls-csr           Export TLS Intermediate CA PKCS#10 CSR (requires PROD_LOCK armed)
  set-ski           Pin offline-signed TLS Intermediate CA 20-byte SKI (PROD_LOCK armed)
  tls-leaf          Mint an X.509 v3 TLS leaf certificate (cA=FALSE, <=14d, pinned suffix)
  reset             Wipe SRAM and reset Dabao into boot1 (requires PROD_LOCK armed)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

CHALLENGE_DOMAIN_V2 = b"hwca-v2:ssh-user:es384"
ADMIN_DOMAIN_V2 = b"hwca-v2:admin:es384"

# NIST P-384 group order n (FIPS 186-5).
P384_ORDER = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
    "C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
    16,
)
HKDF_SSH_CA_SALT = b"hwca-ssh-ca-hkdf-v1"
DEFAULT_SSH_CA_HKDF_DOMAIN = b"harding-home-hwca-ssh-user-ca-v1"

# Exact ASN.1 DER SubjectPublicKeyInfo prefix for NIST P-384 (1.2.840.10045.2.1 / 1.3.132.0.34)
# followed by BIT STRING of length 98 (0x00 unused bits + 97-byte uncompressed 0x04||X||Y point).
P384_SPKI_PREFIX = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200")

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

WIRE_PRINCIPAL_MAP = {
    "ssh-dev": "ssh-dev",
    "ssh-home": "ssh-home",
    "ssh-prod": "ssh-prod",
    "ssh-backup": "ssh-backup",
    "agent-home": "ssh-home",
    "agent-prod": "ssh-prod",
}


def validate_printable_ascii(val: str, name: str, max_len: int = 64) -> str:
    if not val or len(val) > max_len:
        raise ValueError(f"{name} must be 1..={max_len} printable ASCII characters")
    for ch in val:
        code = ord(ch)
        if code < 0x20 or code > 0x7E:
            raise ValueError(f"{name} contains forbidden control or non-ASCII byte 0x{code:02x}")
    return val


def validate_dns_name(val: str, name: str, max_len: int = 253) -> str:
    validate_printable_ascii(val, name, max_len=max_len)
    if val.startswith(".") or val.endswith("."):
        raise ValueError(f"{name} must not start or end with '.'")
    for label in val.split("."):
        if not DNS_LABEL_RE.match(label):
            raise ValueError(f"{name} has invalid DNS label: {label!r}")
        if len(label) >= 4 and label[2:4] == "--":
            raise ValueError(f"{name} rejects R-LDH/Punycode label: {label!r}")
    return val


def validate_tls_suffix(val: str) -> str:
    validate_printable_ascii(val, "tls-suffix", max_len=64)
    if not val.startswith(".") or len(val) < 2:
        raise ValueError("tls-suffix must start with '.' (e.g. '.home.arpa')")
    rest = validate_dns_name(val[1:], "tls-suffix", max_len=63)
    tld = rest.rsplit(".", 1)[-1]
    if not any("a" <= c <= "z" for c in tld):
        raise ValueError("tls-suffix TLD must not be all-numeric")
    return val


def validate_hex(val: str, expected_bytes: int, name: str) -> bytes:
    validate_printable_ascii(val, name, max_len=expected_bytes * 2)
    if len(val) != expected_bytes * 2:
        raise ValueError(f"{name} must be exactly {expected_bytes * 2} hex chars")
    try:
        return bytes.fromhex(val)
    except ValueError as exc:
        raise ValueError(f"{name} is not valid hex") from exc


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


def _read_der_len(buf: bytes, idx: int) -> tuple[int, int]:
    if idx >= len(buf):
        raise ValueError("Truncated DER length")
    first = buf[idx]
    idx += 1
    if first < 0x80:
        return first, idx
    nbytes = first & 0x7F
    if nbytes == 0 or nbytes > 2 or idx + nbytes > len(buf):
        raise ValueError("Unsupported or truncated DER length")
    length = int.from_bytes(buf[idx : idx + nbytes], "big")
    return length, idx + nbytes


def der_ecdsa_to_raw_rs(der: bytes, size: int = 48) -> bytes:
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("Invalid DER ECDSA signature: expected SEQUENCE")
    seq_len, idx = _read_der_len(der, 1)
    if idx + seq_len != len(der):
        raise ValueError("Invalid DER ECDSA signature: trailing bytes or truncation")

    if idx >= len(der) or der[idx] != 0x02:
        raise ValueError("Invalid DER ECDSA signature: expected INTEGER r")
    r_len, idx = _read_der_len(der, idx + 1)
    if r_len == 0 or idx + r_len > len(der):
        raise ValueError("Invalid DER ECDSA signature: bad r length")
    r = der[idx : idx + r_len]
    idx += r_len

    if idx >= len(der) or der[idx] != 0x02:
        raise ValueError("Invalid DER ECDSA signature: expected INTEGER s")
    s_len, idx = _read_der_len(der, idx + 1)
    if s_len == 0 or idx + s_len != len(der):
        raise ValueError("Invalid DER ECDSA signature: bad s length")
    s = der[idx : idx + s_len]

    r_strip = r.lstrip(b"\x00")
    s_strip = s.lstrip(b"\x00")
    if len(r_strip) > size or len(s_strip) > size:
        raise ValueError(f"DER ECDSA integer exceeds {size} bytes")
    return r_strip.rjust(size, b"\x00") + s_strip.rjust(size, b"\x00")


def parse_p384_spki_pem(pem_text: str) -> bytes:
    lines = [
        ln.strip()
        for ln in pem_text.splitlines()
        if ln.strip() and not ln.strip().startswith("-----")
    ]
    if not lines:
        raise ValueError("Empty PEM public key")
    der = base64.b64decode("".join(lines), validate=True)
    if len(der) != len(P384_SPKI_PREFIX) + 97:
        raise ValueError(f"Expected 120-byte P-384 SPKI DER, got {len(der)} bytes")
    if der[: len(P384_SPKI_PREFIX)] != P384_SPKI_PREFIX:
        raise ValueError("SPKI is not an uncompressed NIST P-384 public key")
    point = der[len(P384_SPKI_PREFIX) :]
    if point[0] != 0x04:
        raise ValueError("P-384 public key is not uncompressed SEC1 (0x04)")
    return point


def parse_openssh_ed25519_pubkey(line: str) -> bytes:
    parts = line.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValueError("Expected an OpenSSH 'ssh-ed25519' public key file")
    blob = base64.b64decode(parts[1], validate=True)
    if len(blob) != 51:
        raise ValueError(f"Invalid ssh-ed25519 blob length {len(blob)} (expected 51)")
    if blob[:15] != b"\x00\x00\x00\x0bssh-ed25519" or blob[15:19] != b"\x00\x00\x00\x20":
        raise ValueError("Malformed ssh-ed25519 wire blob")
    return blob[19:51]


def parse_openssh_pubkey_blob(line: str) -> tuple[str, bytes]:
    parts = line.strip().split()
    if len(parts) < 2:
        raise ValueError("Invalid OpenSSH public key line")
    return parts[0], base64.b64decode(parts[1], validate=True)


def _read_ssh_str(buf: bytes, off: int) -> tuple[bytes, int]:
    if off + 4 > len(buf):
        raise ValueError("Truncated OpenSSH string length")
    (ln,) = struct.unpack_from(">I", buf, off)
    off += 4
    if off + ln > len(buf):
        raise ValueError("Truncated OpenSSH string body")
    return buf[off : off + ln], off + ln


def verify_returned_ssh_cert(
    cert_line: str,
    expected_user_pub: bytes,
    expected_principal: str,
    expected_va: int,
    expected_vb: int,
    pinned_ca_blob: bytes | None = None,
) -> None:
    key_type, blob = parse_openssh_pubkey_blob(cert_line)
    if key_type != "ssh-ed25519-cert-v01@openssh.com":
        raise ValueError(f"Unexpected cert type: {key_type!r}")
    off = 0
    ct, off = _read_ssh_str(blob, off)
    if ct != b"ssh-ed25519-cert-v01@openssh.com":
        raise ValueError("Mismatched inner cert type")
    _nonce, off = _read_ssh_str(blob, off)
    user_pk, off = _read_ssh_str(blob, off)
    if user_pk != expected_user_pub:
        raise ValueError("Returned cert user Ed25519 pubkey does not match request!")
    if off + 12 > len(blob):
        raise ValueError("Truncated cert serial/type")
    _serial, cert_type_num = struct.unpack_from(">QI", blob, off)
    off += 12
    if cert_type_num != 1:
        raise ValueError(f"Expected SSH_CERT_TYPE_USER (1), got {cert_type_num}")
    _key_id, off = _read_ssh_str(blob, off)
    princ_blob, off = _read_ssh_str(blob, off)
    principals = []
    poff = 0
    while poff < len(princ_blob):
        p, poff = _read_ssh_str(princ_blob, poff)
        principals.append(p.decode("ascii"))
    expected_wire_p = WIRE_PRINCIPAL_MAP[expected_principal]
    if principals != [expected_wire_p]:
        raise ValueError(f"Returned cert principals {principals!r} != [{expected_wire_p!r}]")
    if off + 16 > len(blob):
        raise ValueError("Truncated validity window")
    va, vb = struct.unpack_from(">QQ", blob, off)
    off += 16
    if va != expected_va or vb != expected_vb:
        raise ValueError(f"Returned cert validity ({va}..{vb}) != requested ({expected_va}..{expected_vb})")
    _crit, off = _read_ssh_str(blob, off)
    exts, off = _read_ssh_str(blob, off)
    if expected_principal.startswith("agent-") and exts:
        raise ValueError("Agent certificate unexpectedly contains OpenSSH extensions!")
    _reserved, off = _read_ssh_str(blob, off)
    sig_key_blob, off = _read_ssh_str(blob, off)
    if pinned_ca_blob is not None and sig_key_blob != pinned_ca_blob:
        raise ValueError("Returned cert CA signing key does NOT match locally pinned --ca-pub!")


def compute_ssh_challenge_hash_v2(
    rp_id: str,
    nonce: bytes,
    user_ed25519_pub: bytes,
    principal: str,
    valid_after: int,
    valid_before: int,
) -> bytes:
    if len(nonce) != 32:
        raise ValueError("nonce must be 32 bytes")
    if len(user_ed25519_pub) != 32:
        raise ValueError("user_ed25519_pub must be 32 bytes")
    if principal not in WIRE_PRINCIPAL_MAP:
        raise ValueError(f"Unknown principal: {principal!r}")
    rp_id_hash = hashlib.sha256(rp_id.encode("ascii")).digest()
    pname = principal.encode("ascii")
    h = hashlib.sha256()
    h.update(CHALLENGE_DOMAIN_V2)
    h.update(rp_id_hash)
    h.update(nonce)
    h.update(user_ed25519_pub)
    h.update(struct.pack(">H", len(pname)))
    h.update(pname)
    h.update(struct.pack(">QQ", valid_after, valid_before))
    return h.digest()


def compute_admin_challenge_hash_v2(
    rp_id: str,
    nonce: bytes,
    action: str,
) -> bytes:
    if len(nonce) != 32:
        raise ValueError("nonce must be 32 bytes")
    action_b = validate_printable_ascii(action, "admin-action", max_len=1024).encode("ascii")
    rp_id_hash = hashlib.sha256(rp_id.encode("ascii")).digest()
    h = hashlib.sha256()
    h.update(ADMIN_DOMAIN_V2)
    h.update(rp_id_hash)
    h.update(nonce)
    h.update(struct.pack(">H", len(action_b)))
    h.update(action_b)
    return h.digest()


def hwca_admin_cmd(
    sock: socket.socket,
    inner_cmd: str,
    wait_prefix: str | tuple[str, ...],
    args: argparse.Namespace,
    max_time: float = 12.0,
) -> list[str]:
    """Run an admin command directly (unsealed provisioning) or wrapped in `hwca-admin` (YubiKey ES384)."""
    if getattr(args, "admin_slot", None) is None:
        return hwca_cmd(sock, inner_cmd, wait_prefix=wait_prefix, max_time=max_time)
    if not args.admin_cred_id_file or not args.admin_rp_id:
        sys.exit("--admin-slot requires --admin-cred-id-file and --admin-rp-id")
    admin_rp_id = validate_dns_name(args.admin_rp_id, "admin-rp-id", max_len=64)
    cred_id_b64 = Path(args.admin_cred_id_file).read_text().strip()
    r_nonce = hwca_cmd(sock, "hwca-admin-nonce", wait_prefix="OK NONCE")
    n_line = next((ln for ln in r_nonce if ln.startswith("OK NONCE ")), None)
    if not n_line:
        sys.exit(f"Admin nonce request failed: {r_nonce}")
    parts = n_line.split()
    if len(parts) != 4:
        sys.exit(f"Malformed admin nonce response: {n_line!r}")
    nonce_id = int(parts[2])
    nonce = validate_hex(parts[3], 32, "nonce")
    ch_hash = compute_admin_challenge_hash_v2(admin_rp_id, nonce, inner_cmd)
    dev = pick_fido(args.device)
    used_slot, ad, sig_rs = run_fido2_assert_with_fallback(
        dev, admin_rp_id, ch_hash, [(args.admin_slot, cred_id_b64)]
    )
    wrapped = f"hwca-admin {nonce_id} {used_slot} {ad.hex()} {sig_rs.hex()} {inner_cmd}"
    return hwca_cmd(sock, wrapped, wait_prefix=wait_prefix, max_time=max_time)


def to_pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    body = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"


def write_private_file(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def derive_ssh_ca_scalar_hkdf_sha384(
    root_key_der: bytes,
    domain: bytes = DEFAULT_SSH_CA_HKDF_DOMAIN,
) -> bytes:
    """Deterministically derive a valid NIST P-384 scalar (48 B) from offline Root CA DER via HKDF-SHA384."""
    if not root_key_der:
        raise ValueError("root_key_der must be non-empty")
    if not domain or len(domain) > 128:
        raise ValueError("HKDF domain must be 1..=128 bytes")
    ikm = hashlib.sha384(root_key_der).digest()
    prk = hmac.new(HKDF_SSH_CA_SALT, ikm, hashlib.sha384).digest()
    for attempt in range(256):
        candidate = hmac.new(prk, domain + bytes([attempt, 1]), hashlib.sha384).digest()
        scalar = int.from_bytes(candidate, "big")
        if 1 <= scalar < P384_ORDER:
            return candidate
    raise RuntimeError("HKDF-SHA384 P-384 scalar derivation exhausted attempts")


def extract_root_key_pkcs8_der(root_key_path: Path) -> bytes:
    """Read an offline Root CA key (prompts via TTY if encrypted) into canonical PKCS#8 DER in RAM."""
    return subprocess.check_output(
        ["openssl", "pkey", "-in", str(root_key_path), "-outform", "DER"],
    )


def validate_cidr_or_none(val: str, version: int, name: str) -> str:
    if val == "none":
        return "none"
    net = ipaddress.ip_network(val, strict=True)
    if net.version != version or net.prefixlen == 0:
        raise ValueError(f"{name} must be a valid non-zero IPv{version} CIDR (no host bits)")
    return str(net)


def validate_webauthn_origin_or_none(val: str) -> str:
    if val == "none":
        return "none"
    validate_printable_ascii(val, "webauthn-origin", max_len=64)
    if not val.startswith("https://"):
        raise ValueError("webauthn-origin must start with https://")
    host = val[len("https://") :]
    validate_dns_name(host, "webauthn-origin host", max_len=56)
    return val


def validate_ip_csv_or_none(val: str) -> str:
    if val in ("", "none", "-"):
        return "none"
    parts = val.split(",")
    if len(parts) > 4:
        raise ValueError("At most 4 IP SANs are allowed")
    cleaned = []
    for p in parts:
        cleaned.append(str(ipaddress.ip_address(p)))
    return ",".join(cleaned)


def http_json_request(
    base_url: str,
    path: str,
    payload: dict | None = None,
    ca_cert: str | None = None,
    timeout: float = 15.0,
) -> dict:
    url = base_url.rstrip("/") + path
    ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
    data = None
    headers = {"Accept": "application/json"}
    method = "GET"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"HTTP {exc.code} from {path}: {body}") from exc


def hwca_cmd(
    sock: socket.socket,
    line: str,
    wait_prefix: str | tuple[str, ...] = "",
    max_time: float = 12.0,
) -> list[str]:
    validate_printable_ascii(line, "wire-command", max_len=2040)
    prefixes = (wait_prefix,) if isinstance(wait_prefix, str) else wait_prefix
    prefixes = tuple(p for p in prefixes if p)
    raw = (line + "\r").encode("ascii")
    for off in range(0, len(raw), 48):
        sock.sendall(raw[off : off + 48])
        time.sleep(0.01)

    buf = bytearray()
    deadline = time.time() + max_time
    got = False
    while time.time() < deadline:
        sock.settimeout(0.25 if got else 0.5)
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            text = buf.decode("utf-8", errors="replace")
            if prefixes and (any(p in text for p in prefixes) or "ERR " in text):
                got = True
        except socket.timeout:
            if got or (not prefixes and buf):
                break
    lines = [
        ln.strip()
        for ln in buf.decode("utf-8", errors="replace").replace("\r", "\n").splitlines()
        if ln.strip()
    ]
    return [ln for ln in lines if ln != line]


def pick_fido(explicit_device: str | None = None) -> str:
    if explicit_device:
        return explicit_device
    out = subprocess.check_output(["fido2-token", "-L"], text=True).strip()
    devs = [ln.split(":", 1)[0].strip() for ln in out.splitlines() if ":" in ln]
    if not devs:
        sys.exit("No FIDO2 token detected (`fido2-token -L` empty).")
    if len(devs) > 1:
        sys.exit(
            f"Multiple FIDO2 tokens detected ({', '.join(devs)}); pass --device explicitly."
        )
    return devs[0]


def connect(host: str, port: int) -> socket.socket:
    s = socket.create_connection((host, port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(0.25)
    try:
        while s.recv(4096):
            pass
    except socket.timeout:
        pass
    return s


def run_fido2_assert_with_fallback(
    dev: str,
    rp_id: str,
    ch_hash: bytes,
    candidates: list[tuple[int, str]],
) -> tuple[int, bytes, bytes]:
    """Run `fido2-assert -G -p -v` across primary/fallback (slot, cred_id_b64) pairs."""
    last_err: subprocess.CalledProcessError | None = None
    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        for idx, (slot, cred_id_b64) in enumerate(candidates):
            ain, aout = td / f"a{idx}.in", td / f"a{idx}.out"
            ain.write_text(f"{base64.b64encode(ch_hash).decode()}\n{rp_id}\n{cred_id_b64}\n")
            res = subprocess.run(
                ["fido2-assert", "-G", "-p", "-v", "-i", str(ain), "-o", str(aout), dev],
                stderr=subprocess.PIPE,
                text=True,
            )
            if res.returncode == 0:
                alines = aout.read_text().splitlines()
                ad = unwrap_cbor_bstr(base64.b64decode(alines[2].strip()))
                sig_rs = der_ecdsa_to_raw_rs(base64.b64decode(alines[3].strip()), 48)
                return slot, ad, sig_rs
            if res.stderr:
                sys.stderr.write(res.stderr)
            if "FIDO_ERR_NO_CREDENTIALS" in (res.stderr or "") and idx + 1 < len(candidates):
                continue
            last_err = subprocess.CalledProcessError(res.returncode, res.args, stderr=res.stderr)
            break
    if last_err is not None:
        raise last_err
    raise RuntimeError("No matching FIDO2 credential found")


def main() -> None:
    ap = argparse.ArgumentParser(description="hwca Protocol v2 host client")
    ap.add_argument("--host", default="127.0.0.1", help="Direct serial-TCP host (provisioning/bench)")
    ap.add_argument("--port", type=int, default=4321, help="Direct serial-TCP port")
    ap.add_argument("--url", help="HTTPS hwca-gateway URL (e.g. https://ca.home.arpa) for info/sign-ssh")
    ap.add_argument("--ca-cert", help="Custom Root CA PEM path for --url TLS verification")
    ap.add_argument("--device", help="Explicit FIDO2 HID device (e.g. /dev/hidraw3)")
    ap.add_argument("--admin-slot", type=int, help="Enrolled CTAP2 YubiKey slot to authorize sealed admin commands")
    ap.add_argument("--admin-cred-id-file", help="Credential ID file for --admin-slot")
    ap.add_argument("--admin-rp-id", default="ca.home.arpa", help="RP ID for --admin-slot (default: ca.home.arpa)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info")
    sub.add_parser("seal", help="Permanently seal admin mode to enrolled DirectCtap2 YubiKeys (zero jumper)")
    p_wipe = sub.add_parser("wipe", help="Factory wipe Cold A/B + Hot Ring RRAM")
    p_wipe.add_argument("--force", action="store_true", help="Use FORCE (required when collateral is unavailable)")

    p_init = sub.add_parser("init")
    p_init.add_argument("--rp-id", default="ca.home.arpa")
    p_init.add_argument("--tls-suffix", default=".home.arpa")
    p_init.add_argument("--tls-cn", default="Harding Home HWCA G2")

    p_imp = sub.add_parser(
        "init-import",
        help="Blank-only init: deterministically derive SSH User CA from offline Root CA key via HKDF-SHA384",
    )
    p_imp.add_argument("--root-key", required=True, help="Offline Root CA key PEM (read in RAM only)")
    p_imp.add_argument("--domain", default=DEFAULT_SSH_CA_HKDF_DOMAIN.decode("ascii"))
    p_imp.add_argument("--initial-serial", type=int, default=0)
    p_imp.add_argument("--rp-id", default="ca.home.arpa")
    p_imp.add_argument("--tls-suffix", default=".home.arpa")
    p_imp.add_argument("--tls-cn", default="Harding Home HWCA G2")

    p_pol = sub.add_parser("set-policy", help="Configure pinned IP CIDRs, agent source-address, WebAuthn origin")
    p_pol.add_argument("--ipv4-cidr", default="none")
    p_pol.add_argument("--ipv6-cidr", default="none")
    p_pol.add_argument("--agent-source-cidr", default="none")
    p_pol.add_argument("--webauthn-origin", default="none")

    p_enr = sub.add_parser("enroll-yubikey")
    p_enr.add_argument("slot", type=int)
    p_enr.add_argument("--rp-id", required=True, help="Pinned RP ID (must match hwca config or WebAuthn host)")
    p_enr.add_argument("--cred-out", required=True, help="Save base64 credential ID here (0600)")
    p_enr.add_argument("--scope", choices=["ctap2", "webauthn"], default="ctap2")
    p_enr.add_argument("--allow-zero-sign-count", action="store_true")

    p_rev = sub.add_parser("revoke-yubikey")
    p_rev.add_argument("slot", type=int)

    p_ssh = sub.add_parser("sign-ssh")
    p_ssh.add_argument("slot", type=int)
    p_ssh.add_argument("principal", choices=list(WIRE_PRINCIPAL_MAP.keys()))
    p_ssh.add_argument("--rp-id", required=True, help="Locally pinned RP ID (zero-trust relay)")
    p_ssh.add_argument("--cred-id-file", required=True)
    p_ssh.add_argument("--fallback-slot", type=int, help="Optional backup YubiKey slot to try on NO_CREDENTIALS")
    p_ssh.add_argument("--fallback-cred-id-file", help="Optional backup YubiKey credential ID file")
    p_ssh.add_argument("--user-pub", required=True, help="Path to user id_ed25519.pub")
    p_ssh.add_argument("--ca-pub", help="Locally pinned OpenSSH CA .pub to verify returned cert")
    p_ssh.add_argument("--ttl", type=int, default=3600)
    p_ssh.add_argument("--out", required=True)

    p_csr = sub.add_parser("tls-csr")
    p_csr.add_argument("--out", required=True)

    p_ski = sub.add_parser("set-ski")
    p_ski.add_argument("ski", help="40-char hex SHA-1/20-byte SKI or 'none'")

    p_leaf = sub.add_parser("tls-leaf")
    p_leaf.add_argument("san", help="Comma-separated DNS SANs (1..=16) inside pinned TLS suffix")
    p_leaf.add_argument("--ips", default="none", help="Comma-separated IPv4/IPv6 SANs (0..=4) inside pinned CIDRs")
    p_leaf.add_argument("--pub-type", choices=["p384", "ed25519", "rsa"], required=True)
    p_leaf.add_argument(
        "--pub-hex",
        required=True,
        help="194-char P-384 SEC1 hex, 64-char Ed25519 hex, or 512/1024-char RSA modulus hex (e=65537)",
    )
    p_leaf.add_argument("--ttl", type=int, default=86400)
    p_leaf.add_argument("--out", required=True)

    sub.add_parser("reset")

    args = ap.parse_args()

    # HTTPS gateway mode (`--url https://ca.home.arpa`) for operational client flows.
    if args.url:
        if args.cmd == "info":
            resp = http_json_request(args.url, "/hwca/info", ca_cert=args.ca_cert)
            lines = resp.get("lines")
            if isinstance(lines, list):
                print("\n".join(str(x) for x in lines))
            else:
                print(json.dumps(resp, indent=2))
            return
        if args.cmd == "sign-ssh":
            rp_id = validate_dns_name(args.rp_id, "rp-id", max_len=64)
            if args.ttl <= 0:
                sys.exit("--ttl must be positive")
            cred_id_b64 = Path(args.cred_id_file).read_text().strip()
            user_pub = parse_openssh_ed25519_pubkey(Path(args.user_pub).read_text())
            pinned_ca_blob = None
            if args.ca_pub:
                ca_type, pinned_ca_blob = parse_openssh_pubkey_blob(Path(args.ca_pub).read_text())
                if ca_type != "ecdsa-sha2-nistp384":
                    sys.exit(f"Pinned --ca-pub must be ecdsa-sha2-nistp384, got {ca_type!r}")
            nresp = http_json_request(args.url, "/hwca/nonce", payload={}, ca_cert=args.ca_cert)
            nonce_id = int(nresp["nonce_id"])
            nonce = validate_hex(str(nresp["nonce_hex"]), 32, "nonce")

            now = int(time.time())
            skew = min(60, args.ttl // 2)
            va, vb = now - skew, now - skew + args.ttl
            ch_hash = compute_ssh_challenge_hash_v2(rp_id, nonce, user_pub, args.principal, va, vb)
            dev = pick_fido(args.device)
            candidates = [(args.slot, cred_id_b64)]
            if args.fallback_slot is not None and args.fallback_cred_id_file:
                candidates.append((args.fallback_slot, Path(args.fallback_cred_id_file).read_text().strip()))
            used_slot, ad, sig_rs = run_fido2_assert_with_fallback(dev, rp_id, ch_hash, candidates)
            sresp = http_json_request(
                args.url,
                "/hwca/sign",
                payload={
                    "nonce_id": nonce_id,
                    "user_pub_hex": user_pub.hex(),
                    "principal": args.principal,
                    "valid_after": va,
                    "valid_before": vb,
                    "slot": used_slot,
                    "auth_data_hex": ad.hex(),
                    "sig_rs_hex": sig_rs.hex(),
                },
                ca_cert=args.ca_cert,
            )
            cert_openssh = str(sresp["cert"]).strip()
            verify_returned_ssh_cert(
                cert_openssh, user_pub, args.principal, va, vb, pinned_ca_blob=pinned_ca_blob
            )
            Path(args.out).write_text(cert_openssh + "\n")
            print(f"Verified and wrote OpenSSH certificate to {args.out}")
            if shutil.which("ssh-keygen"):
                print(subprocess.check_output(["ssh-keygen", "-L", "-f", args.out], text=True))
            return
        sys.exit(f"Subcommand {args.cmd!r} is provisioning-only and not supported via --url")

    with connect(args.host, args.port) as sock:
        if args.cmd == "info":
            res = hwca_cmd(
                sock,
                "hwca-info",
                wait_prefix=("PINNED_KEYS", "STATE UNINITIALIZED", "STATE CORRUPT"),
            )
            if not res:
                sys.exit("No response from hwca-info")
            print("\n".join(res))
            if any(ln.startswith("ERR ") for ln in res):
                sys.exit(1)

        elif args.cmd == "init":
            rp_id = validate_dns_name(args.rp_id, "rp-id", max_len=64)
            tls_suffix = validate_tls_suffix(args.tls_suffix)
            tls_cn = validate_printable_ascii(args.tls_cn, "tls-cn", max_len=64)
            res = hwca_cmd(
                sock, f"hwca-init {rp_id} {tls_suffix} {tls_cn}", wait_prefix="OK INITIALIZED"
            )
            print("\n".join(res))
            if not any(ln.startswith("OK INITIALIZED") for ln in res):
                sys.exit(1)

        elif args.cmd == "init-import":
            rp_id = validate_dns_name(args.rp_id, "rp-id", max_len=64)
            tls_suffix = validate_tls_suffix(args.tls_suffix)
            tls_cn = validate_printable_ascii(args.tls_cn, "tls-cn", max_len=64)
            if args.initial_serial < 0:
                sys.exit("--initial-serial must be non-negative")
            domain_b = validate_printable_ascii(args.domain, "domain", max_len=128).encode("ascii")
            root_der = extract_root_key_pkcs8_der(Path(args.root_key))
            ssh_sk = derive_ssh_ca_scalar_hkdf_sha384(root_der, domain=domain_b)
            del root_der
            res = hwca_cmd(
                sock,
                f"hwca-init-import {ssh_sk.hex()} {args.initial_serial} {rp_id} {tls_suffix} {tls_cn}",
                wait_prefix="OK INITIALIZED",
            )
            del ssh_sk
            # Never print echoed command line containing ssh_sk!
            filtered = [ln for ln in res if not ln.startswith("hwca-init-import")]
            print("\n".join(filtered))
            if not any(ln.startswith("OK INITIALIZED") for ln in filtered):
                sys.exit(1)

        elif args.cmd == "seal":
            res = hwca_admin_cmd(sock, "hwca-seal", "OK SEALED", args)
            print("\n".join(res))
            if not any(ln.startswith("OK SEALED") for ln in res):
                sys.exit(1)

        elif args.cmd == "wipe":
            tok = "FORCE" if args.force else "CONFIRM"
            res = hwca_admin_cmd(sock, f"hwca-wipe {tok}", "OK WIPED", args)
            print("\n".join(res))
            if not any(ln.startswith("OK WIPED") for ln in res):
                sys.exit(1)

        elif args.cmd == "set-policy":
            v4 = validate_cidr_or_none(args.ipv4_cidr, 4, "ipv4-cidr")
            v6 = validate_cidr_or_none(args.ipv6_cidr, 6, "ipv6-cidr")
            agent_src = (
                "none"
                if args.agent_source_cidr == "none"
                else str(ipaddress.ip_network(args.agent_source_cidr, strict=True))
            )
            origin = validate_webauthn_origin_or_none(args.webauthn_origin)
            res = hwca_admin_cmd(
                sock,
                f"hwca-set-policy {v4} {v6} {agent_src} {origin}",
                "OK POLICY_UPDATED",
                args,
            )
            print("\n".join(res))
            if not any(ln.startswith("OK POLICY_UPDATED") for ln in res):
                sys.exit(1)

        elif args.cmd == "enroll-yubikey":
            rp_id = validate_dns_name(args.rp_id, "rp-id", max_len=64)
            dev = pick_fido(args.device)
            with tempfile.TemporaryDirectory() as td_s:
                td = Path(td_s)
                cin, cout, vout = td / "c.in", td / "c.out", td / "c.ver"
                cin.write_text(
                    f"{base64.b64encode(os.urandom(32)).decode()}\n{rp_id}\nhwca-admin\n"
                    f"{base64.b64encode(b'hwca-admin').decode()}\n"
                )
                subprocess.run(
                    ["fido2-cred", "-M", "-v", "-i", str(cin), "-o", str(cout), dev, "es384"],
                    check=True,
                )
                subprocess.run(
                    ["fido2-cred", "-V", "-v", "-i", str(cout), "-o", str(vout), "es384"],
                    check=True,
                )
                vlines = vout.read_text().splitlines()
                cred_id_b64 = vlines[0].strip()
                yk_pub = parse_p384_spki_pem("\n".join(vlines[1:]))
                mc_auth = unwrap_cbor_bstr(
                    base64.b64decode(cout.read_text().splitlines()[3].strip())
                )
                if len(mc_auth) < 37:
                    sys.exit("Unexpected short authenticatorData from fido2-cred")
                init_sc = struct.unpack_from(">I", mc_auth, 33)[0]
                allow_zero = "1" if args.allow_zero_sign_count else "0"
                res = hwca_admin_cmd(
                    sock,
                    f"hwca-enroll {args.slot} {yk_pub.hex()} {init_sc} {allow_zero} {args.scope}",
                    "OK ENROLLED",
                    args,
                )
                print("\n".join(res))
                if not any(ln.startswith("OK ENROLLED") for ln in res):
                    sys.exit(1)
                write_private_file(Path(args.cred_out), cred_id_b64 + "\n")
                print(f"Saved credential ID (0600) to {args.cred_out}")

        elif args.cmd == "revoke-yubikey":
            res = hwca_admin_cmd(sock, f"hwca-revoke {args.slot}", "OK REVOKED", args)
            print("\n".join(res))
            if not any(ln.startswith("OK REVOKED") for ln in res):
                sys.exit(1)

        elif args.cmd == "sign-ssh":
            rp_id = validate_dns_name(args.rp_id, "rp-id", max_len=64)
            if args.ttl <= 0:
                sys.exit("--ttl must be positive")
            cred_id_b64 = Path(args.cred_id_file).read_text().strip()
            user_pub = parse_openssh_ed25519_pubkey(Path(args.user_pub).read_text())
            pinned_ca_blob = None
            if args.ca_pub:
                ca_type, pinned_ca_blob = parse_openssh_pubkey_blob(Path(args.ca_pub).read_text())
                if ca_type != "ecdsa-sha2-nistp384":
                    sys.exit(f"Pinned --ca-pub must be ecdsa-sha2-nistp384, got {ca_type!r}")

            # Protocol v2 Step 1: fetch raw single-use TRNG nonce from hwca.
            r_nonce = hwca_cmd(sock, "hwca-nonce", wait_prefix="OK NONCE")
            n_line = next((ln for ln in r_nonce if ln.startswith("OK NONCE ")), None)
            if not n_line:
                sys.exit(f"Nonce request failed: {r_nonce}")
            parts = n_line.split()
            if len(parts) != 4:
                sys.exit(f"Malformed nonce response: {n_line!r}")
            nonce_id = int(parts[2])
            nonce = validate_hex(parts[3], 32, "nonce")

            # Protocol v2 Step 2: compute clientDataHash LOCALLY from pinned rp_id + local request.
            now = int(time.time())
            skew = min(60, args.ttl // 2)
            va, vb = now - skew, now - skew + args.ttl
            ch_hash = compute_ssh_challenge_hash_v2(rp_id, nonce, user_pub, args.principal, va, vb)

            dev = pick_fido(args.device)
            candidates = [(args.slot, cred_id_b64)]
            if args.fallback_slot is not None and args.fallback_cred_id_file:
                candidates.append((args.fallback_slot, Path(args.fallback_cred_id_file).read_text().strip()))
            used_slot, ad, sig_rs = run_fido2_assert_with_fallback(dev, rp_id, ch_hash, candidates)

            # Protocol v2 Step 3: submit full request + YubiKey ES384 assertion for on-chip verify.
            sign_cmd = (
                f"hwca-sign {nonce_id} {user_pub.hex()} {args.principal} "
                f"{va} {vb} {used_slot} {ad.hex()} {sig_rs.hex()}"
            )
            r_sig = hwca_cmd(sock, sign_cmd, wait_prefix="OK CERT_SSH", max_time=15.0)
            cert_line = next((ln for ln in r_sig if ln.startswith("OK CERT_SSH ")), None)
            if not cert_line:
                sys.exit(f"Sign failed: {r_sig}")
            _, _, _serial, cert_openssh = cert_line.split(" ", 3)
            verify_returned_ssh_cert(
                cert_openssh, user_pub, args.principal, va, vb, pinned_ca_blob=pinned_ca_blob
            )
            Path(args.out).write_text(cert_openssh + "\n")
            print(f"Verified and wrote OpenSSH certificate to {args.out}")
            if shutil.which("ssh-keygen"):
                print(subprocess.check_output(["ssh-keygen", "-L", "-f", args.out], text=True))

        elif args.cmd == "tls-csr":
            res = hwca_admin_cmd(sock, "hwca-tls-csr", "OK TLS_CSR_B64", args)
            csr_line = next((ln for ln in res if ln.startswith("OK TLS_CSR_B64 ")), None)
            if not csr_line:
                sys.exit(f"CSR failed: {res}")
            der = base64.b64decode(csr_line.split(" ", 2)[2], validate=True)
            Path(args.out).write_text(to_pem("CERTIFICATE REQUEST", der))
            print(f"Wrote PKCS#10 CSR to {args.out}")

        elif args.cmd == "set-ski":
            ski_arg = "none" if args.ski == "none" else validate_hex(args.ski, 20, "ski").hex()
            res = hwca_admin_cmd(sock, f"hwca-set-ski {ski_arg}", "OK SKI_UPDATED", args)
            print("\n".join(res))
            if not any(ln.startswith("OK SKI_UPDATED") for ln in res):
                sys.exit(1)

        elif args.cmd == "tls-leaf":
            dns_list = [validate_dns_name(s, "san") for s in args.san.split(",")]
            if not (1 <= len(dns_list) <= 16):
                sys.exit("1..=16 DNS SANs required")
            ip_csv = validate_ip_csv_or_none(args.ips)
            if args.ttl <= 0:
                sys.exit("--ttl must be positive")
            if args.pub_type == "p384":
                pub_bytes = validate_hex(args.pub_hex, 97, "pub-hex")
            elif args.pub_type == "ed25519":
                pub_bytes = validate_hex(args.pub_hex, 32, "pub-hex")
            else:
                if len(args.pub_hex) not in (512, 1024):
                    sys.exit("RSA modulus hex must be 512 (2048-bit) or 1024 (4096-bit) chars")
                pub_bytes = validate_hex(args.pub_hex, len(args.pub_hex) // 2, "pub-hex")
            now = int(time.time())
            res = hwca_cmd(
                sock,
                f"hwca-tls-sign {','.join(dns_list)} {ip_csv} {now} {now + args.ttl} {args.pub_type} {pub_bytes.hex()}",
                wait_prefix="OK CERT_TLS",
                max_time=15.0,
            )
            cert_line = next((ln for ln in res if ln.startswith("OK CERT_TLS ")), None)
            if not cert_line:
                sys.exit(f"TLS leaf sign failed: {res}")
            der = base64.b64decode(cert_line.split(" ", 3)[3], validate=True)
            Path(args.out).write_text(to_pem("CERTIFICATE", der))
            print(f"Wrote X.509 v3 TLS leaf certificate to {args.out}")

        elif args.cmd == "reset":
            res = hwca_admin_cmd(sock, "hwca-reset", "OK RESETTING", args, max_time=3.0)
            print("\n".join(res))
            if not any(ln.startswith("OK RESETTING") for ln in res):
                sys.exit("Reset refused (pass --admin-slot when sealed)")


if __name__ == "__main__":
    main()
