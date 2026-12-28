#!/usr/bin/env python3
"""Unit tests for `hwca` host scripts (`yubikey_hwca.py` and `flash_uf2.py`)."""

import base64
import hashlib
import struct
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fido_sign_bao1x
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

        # Verify exact domain + layout match with `hwca_core::compute_admin_challenge_hash`.
        action = "hwca-revoke 1"
        h_admin = yubikey_hwca.compute_admin_challenge_hash_v2("ca.home.arpa", nonce, action)
        expected_admin = hashlib.sha256(
            b"hwca-v2:admin:es384"
            + hashlib.sha256(b"ca.home.arpa").digest()
            + nonce
            + struct.pack(">H", len(action.encode("ascii")))
            + action.encode("ascii")
        ).digest()
        self.assertEqual(h_admin, expected_admin)
        self.assertNotEqual(h_admin, h_ssh)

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
        # Overflow past 0x600A0000 rejected by default, allowed with allow_updater=True (below 0x603BE000)
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(make_uf2_block(0x6009FFF0, b"\x11" * 32, 0, 1))
        self.assertEqual(
            len(
                flash_uf2.parse_and_validate_uf2(
                    make_uf2_block(0x600B0000, b"\x11" * 32, 0, 1), allow_updater=True
                )
            ),
            1,
        )
        # Even with allow_updater=True, Cold Bank A (0x603B_E000) MUST remain forbidden!
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(
                make_uf2_block(0x603BE000, b"\x11" * 16, 0, 1), allow_updater=True
            )
        # Bad block sequence
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(make_uf2_block(0x60060000, b"\x11" * 16, 1, 1))
        # Bad UF2 flags: missing FAMILY_ID_PRESENT (0x2000) or NOT_MAIN_FLASH (0x1) set
        bad_flags_blk = bytearray(make_uf2_block(0x60060000, b"\x11" * 16, 0, 1))
        struct.pack_into("<I", bad_flags_blk, 8, 0x00000000)
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(bytes(bad_flags_blk))
        struct.pack_into("<I", bad_flags_blk, 8, 0x00002001)
        with self.assertRaises(ValueError):
            flash_uf2.parse_and_validate_uf2(bytes(bad_flags_blk))

    def test_bootwait_echo_stripping(self) -> None:
        self.assertFalse(flash_uf2.is_boot1_bootwait_response("bootwait\r\n"))
        self.assertTrue(flash_uf2.is_boot1_bootwait_response("bootwait\r\nBootwait is enabled\r\n"))


class TestFidoSignBao1x(unittest.TestCase):
    def _make_template_img(self, fc: int, payload: bytes, with_appendix: bool) -> bytes:
        hdr = bytearray(fido_sign_bao1x.SIGBLOCK_LEN)
        struct.pack_into("<I", hdr, 0, 0x3000006F)  # dummy jal
        signed_len = len(payload) + fido_sign_bao1x.SIGBLOCK_LEN - fido_sign_bao1x.UNSIGNED_LEN
        struct.pack_into(
            "<IIIIII",
            hdr,
            132,
            fido_sign_bao1x.BAOCHIP_SIG_VERSION,
            fido_sign_bao1x.MAGIC_0,
            fido_sign_bao1x.MAGIC_1,
            signed_len,
            fc,
            1,
        )
        struct.pack_into("<II", hdr, 352, 0x01000000, 0)
        img = bytes(hdr) + payload
        if with_appendix:
            img += bytes(fido_sign_bao1x.SIGNATURE_PQ_LEN + fido_sign_bao1x.MANIFEST_APPENDIX_LEN)
        return img

    def test_rfc8032_ed25519_and_ed25519ph_vectors(self) -> None:
        # RFC 8032 §7.1 TEST 1 (empty message)
        seed1 = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        pub1 = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        sig1 = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(fido_sign_bao1x.ed25519_pubkey_from_seed(seed1), pub1)
        self.assertEqual(fido_sign_bao1x.ed25519_sign_raw(seed1, b""), sig1)
        self.assertTrue(fido_sign_bao1x.ed25519_verify_strict(pub1, b"", sig1))
        self.assertFalse(fido_sign_bao1x.ed25519_verify_strict(pub1, b"x", sig1))

        # RFC 8032 §7.3 Ed25519ph TEST (message = "abc")
        seed_ph = bytes.fromhex(
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
        )
        pub_ph = bytes.fromhex(
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
        )
        sig_ph = bytes.fromhex(
            "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41"
            "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406"
        )
        self.assertEqual(fido_sign_bao1x.ed25519_pubkey_from_seed(seed_ph), pub_ph)
        self.assertEqual(fido_sign_bao1x.ed25519ph_sign(seed_ph, b"abc"), sig_ph)
        self.assertTrue(fido_sign_bao1x.ed25519ph_verify_strict(pub_ph, b"abc", sig_ph))
        self.assertFalse(fido_sign_bao1x.ed25519ph_verify_strict(pub_ph, b"abd", sig_ph))

        # Baochip public dev.key seed matches BAOCHIP_FACTORY_IFR_KEYS["dev "]
        dev_der = base64.b64decode("MC4CAQAwBQYDK2VwBCIEIKindlyNoteThisIsADevKeyDontUseForProduction")
        dev_seed = dev_der[-32:]
        self.assertEqual(
            fido_sign_bao1x.ed25519_pubkey_from_seed(dev_seed),
            fido_sign_bao1x.BAOCHIP_FACTORY_IFR_KEYS["dev "],
        )

    def test_boot1_and_app_fido2_signing_roundtrip_and_security_gates(self) -> None:
        dev_seed = base64.b64decode(
            "MC4CAQAwBQYDK2VwBCIEIKindlyNoteThisIsADevKeyDontUseForProduction"
        )[-32:]
        yk1_seed = hashlib.sha256(b"synthetic-main-yubikey").digest()
        yk2_seed = hashlib.sha256(b"synthetic-backup-yubikey").digest()
        yk1_pub = fido_sign_bao1x.ed25519_pubkey_from_seed(yk1_seed)
        yk2_pub = fido_sign_bao1x.ed25519_pubkey_from_seed(yk2_seed)
        slots = [
            {"slot": 0, "tag": "hw01", "pubkey_hex": yk1_pub.hex(), "cred_id_b64": "AA=="},
            {"slot": 1, "tag": "hw02", "pubkey_hex": yk2_pub.hex(), "cred_id_b64": "AQ=="},
        ]
        fake_auth_data = hashlib.sha256(b"ssh:").digest() + bytes([0x05, 0, 0, 0, 7])

        # Build & FIDO2-countersign custom boot1 using Main YubiKey (slot 0).
        tmpl_b1 = self._make_template_img(fido_sign_bao1x.FC_BOOT1, b"\x13" * 512, with_appendix=True)

        def fido_csig_yk1(outer_sig: bytes) -> tuple[bytes, bytes]:
            msg = fake_auth_data + hashlib.sha256(outer_sig).digest()
            return fake_auth_data, fido_sign_bao1x.ed25519_sign_raw(yk1_seed, msg)

        signed_b1 = fido_sign_bao1x.build_signed_boot1(tmpl_b1, slots, dev_seed, fido_csig_yk1)
        b1_info = fido_sign_bao1x.verify_boot1_image(signed_b1)
        self.assertEqual(b1_info["csig_slot"], 0)
        self.assertEqual(b1_info["csig_mode"], "FIDO2")
        self.assertEqual(len(b1_info["active_slots"]), 2)

        # Tampering 1 byte of boot1 code or appendix fails verification.
        bad_b1 = bytearray(signed_b1)
        bad_b1[800] ^= 0x01
        with self.assertRaises(ValueError):
            fido_sign_bao1x.verify_boot1_image(bytes(bad_b1))

        # Injecting any Baochip factory IFR key (e.g. dev or bao1) MUST be rejected!
        bad_slots = [
            {
                "slot": 0,
                "tag": "bao1",
                "pubkey_hex": fido_sign_bao1x.BAOCHIP_FACTORY_IFR_KEYS["bao1"].hex(),
            }
        ]
        with self.assertRaises(ValueError):
            fido_sign_bao1x.build_signed_boot1(tmpl_b1, bad_slots, dev_seed, fido_csig_yk1)

        # Sign hwca-dabao app with Backup YubiKey (slot 1) via FIDO2 and verify against boot1!
        tmpl_app = self._make_template_img(fido_sign_bao1x.FC_BAREMETAL, b"\x42" * 1024, with_appendix=False)

        def fido_sign_yk2(protected: bytes) -> tuple[bytes, bytes]:
            ch = hashlib.sha256(hashlib.sha512(protected).digest()).digest()
            return fake_auth_data, fido_sign_bao1x.ed25519_sign_raw(yk2_seed, fake_auth_data + ch)

        signed_app = fido_sign_bao1x.build_signed_app(tmpl_app, fido_sign_yk2)
        app_info = fido_sign_bao1x.verify_app_image(signed_b1, signed_app)
        self.assertEqual(app_info["slot"], 1)
        self.assertEqual(app_info["tag"], "hw02")
        self.assertEqual(app_info["mode"], "FIDO2")

        # App signed by Baochip's public dev.key MUST be rejected by our custom boot1!
        dev_signed_app = fido_sign_bao1x.build_signed_app(
            tmpl_app,
            lambda protected: (b"", fido_sign_bao1x.ed25519ph_sign(dev_seed, protected)),
        )
        with self.assertRaises(ValueError):
            fido_sign_bao1x.verify_app_image(signed_b1, dev_signed_app)

        # Non-zero trailing aad padding MUST be rejected!
        bad_pad_app = bytearray(signed_app)
        bad_pad_app[72 + len(fake_auth_data) + 1] = 0x01
        with self.assertRaises(ValueError):
            fido_sign_bao1x.verify_app_image(signed_b1, bytes(bad_pad_app))

        # C1 regression: unused boot1 slots (2 and 3) MUST hold UNUSED_NON_CURVE_SENTINEL,
        # and injecting weak/small-order `[0; 32]` into slot 2 MUST be rejected by verify_boot1_image!
        b1_hdr = fido_sign_bao1x.parse_sig_header(signed_b1)
        self.assertEqual(b1_hdr["pubkeys"][2], (fido_sign_bao1x.UNUSED_NON_CURVE_SENTINEL, bytes(4)))
        self.assertEqual(b1_hdr["pubkeys"][3], (fido_sign_bao1x.UNUSED_NON_CURVE_SENTINEL, bytes(4)))
        weak_b1 = bytearray(signed_b1)
        weak_b1[188 + 2 * 36 : 188 + 2 * 36 + 32] = bytes(32)
        with self.assertRaises(ValueError):
            fido_sign_bao1x.verify_boot1_image(bytes(weak_b1))

    def test_signer_redteam_hardening_guards(self) -> None:
        dev_seed = base64.b64decode(
            "MC4CAQAwBQYDK2VwBCIEIKindlyNoteThisIsADevKeyDontUseForProduction"
        )[-32:]
        yk1_seed = hashlib.sha256(b"redteam-yk1").digest()
        yk1_pub = fido_sign_bao1x.ed25519_pubkey_from_seed(yk1_seed)

        # H3: build_signed_app strips trailing 3856-byte dev-pq tail and zeroes pubkeys/pq_enabled.
        raw_app = bytearray(
            self._make_template_img(fido_sign_bao1x.FC_BAREMETAL, b"\x42" * 512, with_appendix=False)
        )
        raw_app[188 : 188 + 32] = fido_sign_bao1x.BAOCHIP_FACTORY_IFR_KEYS["bao1"]
        raw_app[188 + 32 : 188 + 36] = b"bao1"
        struct.pack_into("<I", raw_app, 356, 1)  # pq_enabled = 1
        raw_app.extend(b"\xEE" * fido_sign_bao1x.SIGNATURE_PQ_LEN)
        signed_app = fido_sign_bao1x.build_signed_app(
            bytes(raw_app),
            lambda protected: (b"", fido_sign_bao1x.ed25519ph_sign(yk1_seed, protected)),
        )
        self.assertEqual(len(signed_app), fido_sign_bao1x.SIGBLOCK_LEN + 512)
        self.assertEqual(struct.unpack_from("<I", signed_app, 356)[0], 0)
        self.assertEqual(signed_app[188 : 188 + 4 * 36], bytes(4 * 36))

        # H3: build_signed_boot1 zeroes the 3856-byte reserved PQ tail before the appendix.
        raw_b1 = bytearray(
            self._make_template_img(fido_sign_bao1x.FC_BOOT1, b"\x13" * 512, with_appendix=True)
        )
        sealed_end = fido_sign_bao1x.SIGBLOCK_LEN + 512
        raw_b1[sealed_end : sealed_end + fido_sign_bao1x.SIGNATURE_PQ_LEN] = (
            b"\xDD" * fido_sign_bao1x.SIGNATURE_PQ_LEN
        )
        signed_b1 = fido_sign_bao1x.build_signed_boot1(
            bytes(raw_b1),
            [{"slot": 0, "tag": "hw01", "pubkey_hex": yk1_pub.hex()}],
            dev_seed,
            lambda outer_sig: (b"", fido_sign_bao1x.ed25519ph_sign(yk1_seed, outer_sig)),
        )
        self.assertEqual(
            signed_b1[sealed_end : sealed_end + fido_sign_bao1x.SIGNATURE_PQ_LEN],
            bytes(fido_sign_bao1x.SIGNATURE_PQ_LEN),
        )

        # H4: 'dev ' tag and non-curve / small-order active pubkeys are rejected.
        with self.assertRaises(ValueError):
            fido_sign_bao1x.validate_slot_tag(b"dev ", 0)
        with self.assertRaises(ValueError):
            fido_sign_bao1x.build_signed_boot1(
                bytes(raw_b1),
                [{"slot": 0, "tag": "hw01", "pubkey_hex": fido_sign_bao1x.UNUSED_NON_CURVE_SENTINEL.hex()}],
                dev_seed,
                lambda outer_sig: (b"", fido_sign_bao1x.ed25519ph_sign(yk1_seed, outer_sig)),
            )

        # H5: parse_fido_token_list preserves macOS ioreg:// paths and strips descriptions.
        mac_out = "ioreg://4294971234: vendor=0x1050, product=0x0406 (Yubico YubiKey)\n"
        self.assertEqual(fido_sign_bao1x.parse_fido_token_list(mac_out), ["ioreg://4294971234"])
        lin_out = "/dev/hidraw3: vendor=0x1050, product=0x0406 (Yubico)\n/dev/hidraw4: vendor=0x1050\n"
        self.assertEqual(
            fido_sign_bao1x.parse_fido_token_list(lin_out), ["/dev/hidraw3", "/dev/hidraw4"]
        )

        # M3: incompatible corrected_version rejected by parse_sig_header.
        bad_ver = bytearray(signed_app)
        struct.pack_into("<I", bad_ver, 352, 0x02000000)  # major 2 != 1
        with self.assertRaises(ValueError):
            fido_sign_bao1x.parse_sig_header(bytes(bad_ver))

        # Single-line ASCII validation rejects CR/LF injection into fido2-cred/assert stdin files.
        with self.assertRaises(ValueError):
            fido_sign_bao1x.validate_single_line_ascii("ssh:\nevil", "--rp")


if __name__ == "__main__":
    unittest.main()
