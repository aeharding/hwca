//! Minimal `#![no_std]`, `#![forbid(unsafe_code)]` DER ASN.1 X.509 v3 TLS Leaf
//! & PKCS#10 Intermediate CA CSR encoder (100% P-384 / SHA-384 CA signing).
//!
//! Security by construction:
//! - Leaf TBSCertificates are constructed strictly on-chip from policy-validated inputs.
//! - `BasicConstraints` is hard-coded `critical = TRUE, SEQUENCE {}` (`cA = FALSE`) —
//!   there is no code path capable of setting `cA = TRUE` on a leaf certificate.
//! - `KeyUsage` is hard-coded `critical = TRUE` (`digitalSignature` for P-384/Ed25519;
//!   `digitalSignature | keyEncipherment` for leaf-only RSA-2048/4096 SPKI pass-through).
//! - `ExtKeyUsage` is hard-coded `id-kp-serverAuth`.
//! - Multi-DNS SANs (`1..=8`, zero wildcards, strictly inside pinned suffix) + optional
//!   IPv4/IPv6 SANs (`0..=4`, strictly inside pinned CIDRs; fail-closed if unpinned).
//! - RFC 5280 Appendix A.1 compliance: when primary DNS SAN > 64 bytes, `Subject` is encoded
//!   empty (`SEQUENCE {}`) and `SubjectAltName` is marked `critical = TRUE`.

use crate::{
    check_tls_leaf_sans_policy, is_valid_config_ascii, HwcaError, IpSan, Ipv4Cidr, Ipv6Cidr,
    P384_PUBKEY_LEN, P384_SIG_LEN,
};

// ASN.1 DER tags
const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

// OIDs (value bytes only)
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70]; // 1.3.101.112
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]; // 1.2.840.10045.4.3.3
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E]; // 2.5.29.14
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15
const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19
const OID_EXT_AKI: &[u8] = &[0x55, 0x1D, 0x23]; // 2.5.29.35
const OID_EXT_EKU: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37
const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1

/// Supported leaf public key algorithms (strictly zero P-256).
///
/// `RsaE65537` performs leaf-only SPKI encoding for 2048-bit (256 B) or 4096-bit (512 B)
/// RSA moduli with fixed `e = 65537` (for RouterOS ACME & Synology DSM compatibility);
/// ZERO RSA arithmetic runs on-chip, and the CA signature remains 100% P-384 / SHA-384.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafPublicKey<'a> {
    P384(&'a [u8; P384_PUBKEY_LEN]),
    Ed25519(&'a [u8; 32]),
    RsaE65537(&'a [u8]),
}

/// Strictly validate an RSA leaf modulus: exact 2048-bit (256 B) or 4096-bit (512 B),
/// full bit-length (`MSB == 1`), and odd (`LSB == 1`).
#[inline]
pub fn validate_rsa_modulus(n: &[u8]) -> bool {
    (n.len() == 256 || n.len() == 512) && (n[0] & 0x80) != 0 && (n[n.len() - 1] & 1) == 1
}

/// Encode PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER(65537) }`
/// into `out`, returning written DER length (max 526 bytes for RSA-4096).
pub fn encode_rsa_pubkey_der(modulus_be: &[u8], out: &mut [u8]) -> Result<usize, HwcaError> {
    if !validate_rsa_modulus(modulus_be) {
        return Err(HwcaError::InvalidPublicKey);
    }
    let mut w = DerWriter::new(out);
    w.wrap_tag(TAG_SEQUENCE, |w| {
        w.write_tlv(TAG_INTEGER, &[0x01, 0x00, 0x01])?; // e = 65537
        w.write_rsa_modulus_int(modulus_be)
    })?;
    Ok(w.copy_to_front())
}

/// Reverse-fill DER writer — writes ASN.1 structures from the back of a fixed buffer so
/// exact TLV lengths are known in a single zero-allocation pass.
pub struct DerWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> DerWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        let len = buf.len();
        Self { buf, pos: len }
    }

    pub fn written_len(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    pub fn copy_to_front(self) -> usize {
        let len = self.buf.len() - self.pos;
        if self.pos > 0 && len > 0 {
            self.buf.copy_within(self.pos.., 0);
        }
        len
    }

    fn write_raw(&mut self, data: &[u8]) -> Result<(), HwcaError> {
        if data.len() > self.pos {
            return Err(HwcaError::EncodeBufferTooSmall);
        }
        self.pos -= data.len();
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn write_byte(&mut self, b: u8) -> Result<(), HwcaError> {
        if self.pos == 0 {
            return Err(HwcaError::EncodeBufferTooSmall);
        }
        self.pos -= 1;
        self.buf[self.pos] = b;
        Ok(())
    }

    fn write_len(&mut self, len: usize) -> Result<(), HwcaError> {
        if len < 0x80 {
            self.write_byte(len as u8)
        } else if len <= 0xFF {
            self.write_byte(len as u8)?;
            self.write_byte(0x81)
        } else if len <= 0xFFFF {
            self.write_byte((len & 0xFF) as u8)?;
            self.write_byte((len >> 8) as u8)?;
            self.write_byte(0x82)
        } else {
            Err(HwcaError::EncodeBufferTooSmall)
        }
    }

    fn wrap_tag<F>(&mut self, tag: u8, f: F) -> Result<(), HwcaError>
    where
        F: FnOnce(&mut Self) -> Result<(), HwcaError>,
    {
        let end_pos = self.pos;
        f(self)?;
        let content_len = end_pos - self.pos;
        self.write_len(content_len)?;
        self.write_byte(tag)
    }

    fn write_tlv(&mut self, tag: u8, val: &[u8]) -> Result<(), HwcaError> {
        self.write_raw(val)?;
        self.write_len(val.len())?;
        self.write_byte(tag)
    }

    fn write_oid(&mut self, oid: &[u8]) -> Result<(), HwcaError> {
        self.write_tlv(TAG_OID, oid)
    }

    fn write_null(&mut self) -> Result<(), HwcaError> {
        self.write_tlv(TAG_NULL, &[])
    }

    pub(crate) fn write_uint_be(&mut self, be: &[u8]) -> Result<(), HwcaError> {
        let mut start = 0usize;
        while start < be.len() && be[start] == 0 {
            start += 1;
        }
        if start == be.len() {
            return self.write_tlv(TAG_INTEGER, &[0]);
        }
        let trimmed = &be[start..];
        let need_pad = (trimmed[0] & 0x80) != 0;
        let total = trimmed.len() + usize::from(need_pad);
        self.write_raw(trimmed)?;
        if need_pad {
            self.write_byte(0x00)?;
        }
        self.write_len(total)?;
        self.write_byte(TAG_INTEGER)
    }

    fn write_small_uint(&mut self, v: u8) -> Result<(), HwcaError> {
        self.write_uint_be(&[v])
    }

    fn write_bit_string(&mut self, unused_bits: u8, bytes: &[u8]) -> Result<(), HwcaError> {
        self.write_raw(bytes)?;
        self.write_byte(unused_bits)?;
        self.write_len(bytes.len() + 1)?;
        self.write_byte(TAG_BIT_STRING)
    }

    fn write_ecdsa_sha384_alg_id(&mut self) -> Result<(), HwcaError> {
        // RFC 5758 §3.2: parameters MUST be omitted for ecdsa-with-SHA384.
        self.wrap_tag(TAG_SEQUENCE, |w| w.write_oid(OID_ECDSA_WITH_SHA384))
    }

    fn write_cn_name(&mut self, cn: &[u8]) -> Result<(), HwcaError> {
        self.wrap_tag(TAG_SEQUENCE, |w| {
            w.wrap_tag(TAG_SET, |w| {
                w.wrap_tag(TAG_SEQUENCE, |w| {
                    w.write_tlv(TAG_UTF8_STRING, cn)?;
                    w.write_oid(OID_COMMON_NAME)
                })
            })
        })
    }

    fn write_empty_name(&mut self) -> Result<(), HwcaError> {
        self.wrap_tag(TAG_SEQUENCE, |_| Ok(()))
    }

    fn write_rsa_modulus_int(&mut self, modulus_be: &[u8]) -> Result<(), HwcaError> {
        // `validate_rsa_modulus` guarantees `(modulus_be[0] & 0x80) != 0`, so canonical DER
        // positive INTEGER is ALWAYS `0x00 || modulus_be` (zero 256/512-byte scan!).
        self.wrap_tag(TAG_INTEGER, |w| {
            w.write_raw(modulus_be)?;
            w.write_byte(0x00)
        })
    }

    fn write_spki(&mut self, pk: LeafPublicKey<'_>) -> Result<(), HwcaError> {
        match pk {
            LeafPublicKey::P384(sec1) => self.wrap_tag(TAG_SEQUENCE, |w| {
                w.write_bit_string(0, sec1)?;
                w.wrap_tag(TAG_SEQUENCE, |w| {
                    w.write_oid(OID_SECP384R1)?;
                    w.write_oid(OID_EC_PUBLIC_KEY)
                })
            }),
            LeafPublicKey::Ed25519(raw) => self.wrap_tag(TAG_SEQUENCE, |w| {
                w.write_bit_string(0, raw)?;
                w.wrap_tag(TAG_SEQUENCE, |w| w.write_oid(OID_ED25519))
            }),
            LeafPublicKey::RsaE65537(modulus) => self.wrap_tag(TAG_SEQUENCE, |w| {
                // BIT STRING (0 unused bits) wrapping PKCS#1 RSAPublicKey SEQUENCE
                let end_pos = w.pos;
                w.wrap_tag(TAG_SEQUENCE, |w| {
                    w.write_tlv(TAG_INTEGER, &[0x01, 0x00, 0x01])?; // e = 65537
                    w.write_rsa_modulus_int(modulus)
                })?;
                let inner_len = end_pos - w.pos;
                w.write_byte(0)?; // 0 unused bits
                w.write_len(inner_len + 1)?;
                w.write_byte(TAG_BIT_STRING)?;
                w.wrap_tag(TAG_SEQUENCE, |w| {
                    w.write_null()?;
                    w.write_oid(OID_RSA_ENCRYPTION)
                })
            }),
        }
    }

    pub(crate) fn write_time(&mut self, unix_secs: u64) -> Result<(), HwcaError> {
        let (year, month, day, hour, min, sec) = unix_to_utc(unix_secs)?;
        if (1950..=2049).contains(&year) {
            let yy = (year % 100) as u8;
            let s = [
                b'0' + (yy / 10),
                b'0' + (yy % 10),
                b'0' + (month / 10),
                b'0' + (month % 10),
                b'0' + (day / 10),
                b'0' + (day % 10),
                b'0' + (hour / 10),
                b'0' + (hour % 10),
                b'0' + (min / 10),
                b'0' + (min % 10),
                b'0' + (sec / 10),
                b'0' + (sec % 10),
                b'Z',
            ];
            self.write_tlv(TAG_UTC_TIME, &s)
        } else if (2050..=9999).contains(&year) {
            let s = [
                b'0' + ((year / 1000) % 10) as u8,
                b'0' + ((year / 100) % 10) as u8,
                b'0' + ((year / 10) % 10) as u8,
                b'0' + (year % 10) as u8,
                b'0' + (month / 10),
                b'0' + (month % 10),
                b'0' + (day / 10),
                b'0' + (day % 10),
                b'0' + (hour / 10),
                b'0' + (hour % 10),
                b'0' + (min / 10),
                b'0' + (min % 10),
                b'0' + (sec / 10),
                b'0' + (sec % 10),
                b'Z',
            ];
            self.write_tlv(TAG_GENERALIZED_TIME, &s)
        } else {
            Err(HwcaError::InvalidValidityWindow)
        }
    }

    fn write_extension<F>(
        &mut self,
        oid: &[u8],
        critical: bool,
        value_fn: F,
    ) -> Result<(), HwcaError>
    where
        F: FnOnce(&mut Self) -> Result<(), HwcaError>,
    {
        self.wrap_tag(TAG_SEQUENCE, |w| {
            w.wrap_tag(TAG_OCTET_STRING, value_fn)?;
            if critical {
                w.write_tlv(TAG_BOOLEAN, &[0xFF])?;
            }
            w.write_oid(oid)
        })
    }

    fn write_ecdsa_sig_bit_string(&mut self, sig_rs: &[u8; P384_SIG_LEN]) -> Result<(), HwcaError> {
        let mut der_sig = [0u8; 112];
        let mut sw = DerWriter::new(&mut der_sig);
        sw.wrap_tag(TAG_SEQUENCE, |w| {
            w.write_uint_be(&sig_rs[48..96])?;
            w.write_uint_be(&sig_rs[0..48])
        })?;
        let dlen = sw.copy_to_front();
        self.write_bit_string(0, &der_sig[..dlen])
    }
}

/// Convert Unix epoch seconds (`0..=253_402_300_799`, years 1970..=9999) into
/// `(year, month, day, hour, min, sec)` using narrowed `u32` Howard Hinnant civil-from-days
/// (zero panics, fast Kani verification, exact leap-year calendar).
pub fn unix_to_utc(unix_secs: u64) -> Result<(u32, u8, u8, u8, u8, u8), HwcaError> {
    if unix_secs > 253_402_300_799 {
        return Err(HwcaError::InvalidValidityWindow);
    }
    let days = (unix_secs / 86_400) as u32; // [0, 2_932_896]
    let rem = (unix_secs - (days as u64) * 86_400) as u32; // [0, 86_399]
    let hour = (rem / 3_600) as u8;
    let rem_m = rem - (hour as u32) * 3_600;
    let min = (rem_m / 60) as u8;
    let sec = (rem_m - (min as u32) * 60) as u8;

    let z = days + 719_468; // [719_468, 3_652_364] — strictly positive
    let era = z / 146_097; // [4, 24]
    let doe = z - era * 146_097; // [0, 146_096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + u32::from(m <= 2);

    Ok((year, m as u8, d as u8, hour, min, sec))
}

/// Encode a 16-byte serial number ensuring it is non-zero (RFC 5280 §4.1.2.2).
/// Preserves all 128 bits (`write_uint_be` prepends `0x00` if MSB is set -> max 17 octets <= 20).
#[inline]
pub(crate) fn normalize_serial_16(serial_16: &[u8; 16]) -> [u8; 16] {
    let mut s = *serial_16;
    if s == [0u8; 16] {
        s[15] = 1;
    }
    s
}

/// Encode an X.509 v3 TBSCertificate for a single DNS SAN leaf certificate (convenience wrapper).
#[allow(clippy::too_many_arguments)]
pub fn encode_tls_leaf_tbs(
    serial_16: &[u8; 16],
    issuer_cn: &[u8],
    san: &[u8],
    tls_suffix: &[u8],
    not_before: u64,
    not_after: u64,
    leaf_pub: LeafPublicKey<'_>,
    leaf_ski_20: &[u8; 20],
    ca_aki_20: Option<&[u8; 20]>,
    out: &mut [u8],
) -> Result<usize, HwcaError> {
    encode_tls_leaf_tbs_multi(
        serial_16,
        issuer_cn,
        &[san],
        &[],
        tls_suffix,
        None,
        None,
        not_before,
        not_after,
        leaf_pub,
        leaf_ski_20,
        ca_aki_20,
        out,
    )
}

/// Encode an X.509 v3 TBSCertificate strictly for a non-CA TLS server leaf certificate with
/// bounded multi-DNS SANs (`1..=16`) and optional pinned-CIDR IPv4/IPv6 SANs (`0..=4`).
///
/// Enforces `check_tls_leaf_sans_policy(false, ...)` AND validates `issuer_cn` and `leaf_pub`
/// format *before* writing DER bytes.
#[allow(clippy::too_many_arguments)]
pub fn encode_tls_leaf_tbs_multi(
    serial_16: &[u8; 16],
    issuer_cn: &[u8],
    dns_sans: &[&[u8]],
    ip_sans: &[IpSan],
    tls_suffix: &[u8],
    pinned_ipv4_cidr: Option<Ipv4Cidr>,
    pinned_ipv6_cidr: Option<Ipv6Cidr>,
    not_before: u64,
    not_after: u64,
    leaf_pub: LeafPublicKey<'_>,
    leaf_ski_20: &[u8; 20],
    ca_aki_20: Option<&[u8; 20]>,
    out: &mut [u8],
) -> Result<usize, HwcaError> {
    // Hoist ALL validation before DerWriter to avoid partial writes & symbolic CBMC path explosion.
    if !is_valid_config_ascii(issuer_cn) {
        return Err(HwcaError::BadWireCommand);
    }
    match leaf_pub {
        LeafPublicKey::P384(sec1) => {
            if sec1[0] != 0x04 {
                return Err(HwcaError::InvalidPublicKey);
            }
        }
        LeafPublicKey::Ed25519(_) => {}
        LeafPublicKey::RsaE65537(modulus) => {
            if !validate_rsa_modulus(modulus) {
                return Err(HwcaError::InvalidPublicKey);
            }
        }
    }
    // Non-bypassable policy gate (is_ca = false ALWAYS).
    check_tls_leaf_sans_policy(
        false,
        dns_sans,
        ip_sans,
        tls_suffix,
        pinned_ipv4_cidr,
        pinned_ipv6_cidr,
        not_before,
        not_after,
    )?;

    let primary_san = dns_sans[0];
    let pos_serial = normalize_serial_16(serial_16);
    // RFC 5280 Appendix A.1: ub-common-name ::= 64. If primary SAN > 64 bytes, emit empty Subject + critical SAN.
    let san_critical = primary_san.len() > 64;
    let is_rsa = matches!(leaf_pub, LeafPublicKey::RsaE65537(_));

    let mut w = DerWriter::new(out);
    w.wrap_tag(TAG_SEQUENCE, |w| {
        // [3] EXPLICIT extensions (written in reverse order!)
        w.wrap_tag(0xA3, |w| {
            w.wrap_tag(TAG_SEQUENCE, |w| {
                // 6. SubjectAltName: SEQUENCE { [2] DNS ..., [7] IP ... } (written in reverse!)
                w.write_extension(OID_EXT_SAN, san_critical, |w| {
                    w.wrap_tag(TAG_SEQUENCE, |w| {
                        let mut j = ip_sans.len();
                        while j > 0 {
                            j -= 1;
                            match &ip_sans[j] {
                                IpSan::V4(v4) => w.write_tlv(0x87, v4)?,
                                IpSan::V6(v6) => w.write_tlv(0x87, v6)?,
                            }
                        }
                        let mut i = dns_sans.len();
                        while i > 0 {
                            i -= 1;
                            w.write_tlv(0x82, dns_sans[i])?;
                        }
                        Ok(())
                    })
                })?;
                // 5. AuthorityKeyIdentifier (when issuer SKI is pinned): SEQUENCE { [0] IMPLICIT aki }
                if let Some(aki) = ca_aki_20 {
                    w.write_extension(OID_EXT_AKI, false, |w| {
                        w.wrap_tag(TAG_SEQUENCE, |w| w.write_tlv(0x80, aki))
                    })?;
                }
                // 4. SubjectKeyIdentifier: OCTET STRING leaf_ski_20
                w.write_extension(OID_EXT_SKI, false, |w| {
                    w.write_tlv(TAG_OCTET_STRING, leaf_ski_20)
                })?;
                // 3. ExtKeyUsage: SEQUENCE { id-kp-serverAuth }
                w.write_extension(OID_EXT_EKU, false, |w| {
                    w.wrap_tag(TAG_SEQUENCE, |w| w.write_oid(OID_KP_SERVER_AUTH))
                })?;
                // 2. KeyUsage (critical): digitalSignature (EC/Ed25519) or digitalSignature|keyEncipherment (RSA)
                w.write_extension(OID_EXT_KEY_USAGE, true, |w| {
                    if is_rsa {
                        w.write_bit_string(5, &[0xA0])
                    } else {
                        w.write_bit_string(7, &[0x80])
                    }
                })?;
                // 1. BasicConstraints (critical): SEQUENCE {} => cA = FALSE ALWAYS!
                w.write_extension(OID_EXT_BASIC_CONSTRAINTS, true, |w| {
                    w.wrap_tag(TAG_SEQUENCE, |_| Ok(()))
                })
            })
        })?;
        // subjectPublicKeyInfo
        w.write_spki(leaf_pub)?;
        // subject: CN = primary_san (when <= 64) or empty SEQUENCE {} (RFC 5280 §4.1.2.6)
        if san_critical {
            w.write_empty_name()?;
        } else {
            w.write_cn_name(primary_san)?;
        }
        // validity
        w.wrap_tag(TAG_SEQUENCE, |w| {
            w.write_time(not_after)?;
            w.write_time(not_before)
        })?;
        // issuer (CN = issuer_cn)
        w.write_cn_name(issuer_cn)?;
        // signature AlgorithmIdentifier (ecdsa-with-SHA384)
        w.write_ecdsa_sha384_alg_id()?;
        // serialNumber
        w.write_uint_be(&pos_serial)?;
        // version [0] EXPLICIT INTEGER 2 (v3)
        w.wrap_tag(0xA0, |w| w.write_small_uint(2))
    })?;

    Ok(w.copy_to_front())
}

/// Maximum byte overhead appended by `assemble_x509_certificate` / `assemble_pkcs10_csr`.
pub const MAX_X509_P384_SIG_OVERHEAD: usize = 132;

/// Wrap `tbs` + `ecdsa-with-SHA384` + DER signature into a full X.509 `Certificate`.
pub fn assemble_x509_certificate(
    tbs: &[u8],
    sig_rs: &[u8; P384_SIG_LEN],
    out: &mut [u8],
) -> Result<usize, HwcaError> {
    let mut w = DerWriter::new(out);
    w.wrap_tag(TAG_SEQUENCE, |w| {
        w.write_ecdsa_sig_bit_string(sig_rs)?;
        w.write_ecdsa_sha384_alg_id()?;
        w.write_raw(tbs)
    })?;
    Ok(w.copy_to_front())
}

/// Encode PKCS#10 `CertificationRequestInfo` (RFC 2986) for the on-chip P-384 TLS Intermediate CA.
pub fn encode_pkcs10_cri(
    cn: &[u8],
    ca_pub_sec1: &[u8; P384_PUBKEY_LEN],
    out: &mut [u8],
) -> Result<usize, HwcaError> {
    if !is_valid_config_ascii(cn) {
        return Err(HwcaError::BadWireCommand);
    }
    if ca_pub_sec1[0] != 0x04 {
        return Err(HwcaError::InvalidPublicKey);
    }
    let mut w = DerWriter::new(out);
    w.wrap_tag(TAG_SEQUENCE, |w| {
        // attributes [0] IMPLICIT SET OF Attribute (empty)
        w.write_tlv(0xA0, &[])?;
        // subjectPKInfo (P-384)
        w.write_spki(LeafPublicKey::P384(ca_pub_sec1))?;
        // subject (CN = cn)
        w.write_cn_name(cn)?;
        // version INTEGER 0 (v1)
        w.write_small_uint(0)
    })?;
    Ok(w.copy_to_front())
}

/// Wrap `cri` + `ecdsa-with-SHA384` + DER signature into a full PKCS#10 `CertificationRequest`.
pub fn assemble_pkcs10_csr(
    cri: &[u8],
    sig_rs: &[u8; P384_SIG_LEN],
    out: &mut [u8],
) -> Result<usize, HwcaError> {
    let mut w = DerWriter::new(out);
    w.wrap_tag(TAG_SEQUENCE, |w| {
        w.write_ecdsa_sig_bit_string(sig_rs)?;
        w.write_ecdsa_sha384_alg_id()?;
        w.write_raw(cri)
    })?;
    Ok(w.copy_to_front())
}
