#!/usr/bin/env python3
"""Unit tests for `hwca` host scripts (`yubikey_hwca.py` and `flash_uf2.py`)."""

import base64
import hashlib
import struct
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import flash_uf2
import yubikey_hwca


def make_uf2_block(addr: int, payload: bytes, blkno: int, numblks: int, fam: int = 0xA7D76373) -> bytes:
    hdr = struct.pack("<IIIIIIII", 0x0A324655, 0x9E5D5157, 0x2000, addr, len(payload), blkno, numblks, fam)
    body = payload.ljust(476, b"\x00")
    tail = struct.pack("<I", 0x0AB16F30)
    return hdr + body + tail


class TestYubikeyHwca(unittest.TestCase):
    def test_protocol_v2_hash_canonical_and_distinct_principals(self) -> None:
        nonce = bytes(range(32))
        pub = bytes([0xAA] * 32)
        h_ssh = yubikey_hwca.compute_ssh_challenge_hash_v2("ca.home.arpa", nonce, pub, "ssh-prod", 1000, 4600)
        h_agent = yubikey_hwca.compute_ssh_challenge_hash_v2("ca.home.arpa", nonce, pub, "agent-prod", 1000, 4600)
        self.assertEqual(len(h_ssh), 32)
        self.assertNotEqual(h_ssh, h_agent, "agent-prod and ssh-prod must have distinct challenge hashes")

        # Verify exact domain + layout match with `hwca_core::compute_ssh_challenge_hash`.
        expected = hashlib.sha256(
            b"hwca-v2:ssh-user:es384"
            + hashlib.sha256(b"ca.home.arpa").digest()
            + nonce
            + pub
            + struct.pack(">H", len(b"ssh-prod"))
            + b"ssh-prod"
            + struct.pack(">QQ", 1000, 4600)
        ).digest()
        self.assertEqual(h_ssh, expected)

    def test_strict_openssh_ed25519_parser(self) -> None:
        raw_pk = bytes(range(1, 33))
        blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + raw_pk
        line = f"ssh-ed25519 {base64.b64encode(blob).decode()} alice@atlas"
        self.assertEqual(yubikey_hwca.parse_openssh_ed25519_pubkey(line), raw_pk)

        with self.assertRaises(ValueError):
            yubikey_hwca.parse_openssh_ed25519_pubkey("ssh-rsa AAAAB3NzaC1yc2EA user@host")
        with self.assertRaises(ValueError):
            yubikey_hwca.parse_openssh_ed25519_pubkey(
                f"ssh-ed25519 {base64.b64encode(blob + b'X').decode()} extra"
            )

    def test_der_ecdsa_to_raw_rs(self) -> None:
        r = b"\x00" + bytes([0x80] + [0x11] * 47)  # 49-byte signed positive r
        s = bytes([0x22] * 48)
        seq = bytes([0x02, len(r)]) + r + bytes([0x02, len(s)]) + s
        der = bytes([0x30, len(seq)]) + seq
        raw = yubikey_hwca.der_ecdsa_to_raw_rs(der, 48)
        self.assertEqual(len(raw), 96)
        self.assertEqual(raw[:48], r[1:])
        self.assertEqual(raw[48:], s)

        with self.assertRaises(ValueError):
            yubikey_hwca.der_ecdsa_to_raw_rs(der + b"\x00", 48)
        with self.assertRaises(ValueError):
            yubikey_hwca.der_ecdsa_to_raw_rs(b"\x31\x00", 48)

    def test_p384_spki_pem_parser(self) -> None:
        point = b"\x04" + bytes([0x55] * 96)
        der = yubikey_hwca.P384_SPKI_PREFIX + point
        pem = yubikey_hwca.to_pem("PUBLIC KEY", der)
        self.assertEqual(yubikey_hwca.parse_p384_spki_pem(pem), point)

        with self.assertRaises(ValueError):
            yubikey_hwca.parse_p384_spki_pem(yubikey_hwca.to_pem("PUBLIC KEY", b"\x30\x00"))

    def test_control_char_and_dns_validation(self) -> None:
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_printable_ascii("ok\r\nhwca-wipe CONFIRM", "cmd")
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_dns_name("xn--evil.home.arpa", "san")
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_dns_name("*.home.arpa", "san")
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_tls_suffix(".1234")
        self.assertEqual(yubikey_hwca.validate_tls_suffix(".home.arpa"), ".home.arpa")

    def test_hkdf_sha384_ssh_ca_derivation_and_v03_validators(self) -> None:
        sk1 = yubikey_hwca.derive_ssh_ca_scalar_hkdf_sha384(b"mock-root-key-der-bytes")
        sk2 = yubikey_hwca.derive_ssh_ca_scalar_hkdf_sha384(b"mock-root-key-der-bytes")
        sk_diff = yubikey_hwca.derive_ssh_ca_scalar_hkdf_sha384(b"other-root-key-der-bytes")
        self.assertEqual(len(sk1), 48)
        self.assertEqual(sk1, sk2)
        self.assertNotEqual(sk1, sk_diff)
        self.assertTrue(1 <= int.from_bytes(sk1, "big") < yubikey_hwca.P384_ORDER)

        self.assertEqual(
            yubikey_hwca.validate_cidr_or_none("10.94.0.0/16", 4, "v4"),
            "10.94.0.0/16",
        )
        self.assertEqual(
            yubikey_hwca.validate_cidr_or_none("fd35:f965::/32", 6, "v6"),
            "fd35:f965::/32",
        )
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_cidr_or_none("10.94.0.1/16", 4, "v4")
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_cidr_or_none("0.0.0.0/0", 4, "v4")

        self.assertEqual(
            yubikey_hwca.validate_webauthn_origin_or_none("https://jump.home.arpa"),
            "https://jump.home.arpa",
        )
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_webauthn_origin_or_none("http://jump.home.arpa")
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_webauthn_origin_or_none("https://jump.home.arpa/path")

        self.assertEqual(
            yubikey_hwca.validate_ip_csv_or_none("10.94.10.1,fd35:f965::1"),
            "10.94.10.1,fd35:f965::1",
        )
        with self.assertRaises(ValueError):
            yubikey_hwca.validate_ip_csv_or_none("10.94.1.1,10.94.1.2,10.94.1.3,10.94.1.4,10.94.1.5")


class TestFlashUf2(unittest.TestCase):
    def test_uf2_preflight_accepts_valid_image(self) -> None:
        img = make_uf2_block(0x60060000, b"\xAA" * 256, 0, 2) + make_uf2_block(
            0x60060100, b"\xBB" * 256, 1, 2
        )
        blocks = flash_uf2.parse_and_validate_uf2(img)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0][1], 0x60060000)

    def test_uf2_preflight_rejects_bad_images(self) -> None:
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(b"")
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(b"\x00" * 511)
        # Wrong family
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(make_uf2_block(0x60060000, b"\x11" * 16, 0, 1, fam=0xDEADBEEF))
        # Out-of-partition address (trying to touch RRAM storage at 0x603B_E000!)
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(make_uf2_block(0x603BE000, b"\x11" * 16, 0, 1))
        # Overflow past 0x600A0000
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(make_uf2_block(0x6009FFF0, b"\x11" * 32, 0, 1))
        # Bad block sequence
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(make_uf2_block(0x60060000, b"\x11" * 16, 1, 1))

    def test_bootwait_echo_stripping(self) -> None:
        self.assertFalse(flash_uf2.is_boot1_bootwait_response("bootwait\r\n"))
        self.assertTrue(flash_uf2.is_boot1_bootwait_response("bootwait\r\nBootwait is enabled\r\n"))


if __name__ == "__main__":
    unittest.main()
