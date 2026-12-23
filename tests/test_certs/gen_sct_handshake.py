#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the SCT handshake fixtures (Config.trusted_ct_logs).

Needs pyca/cryptography. The signatures and the RFC 6962 structures are made
here, not by the library under test. All keys but the leaf's are discarded, so
the files change together.

  sct_hs_ca.der          P-256 CA
  sct_hs_leaf.der        Ed25519 leaf (DNS:sct-hs.example.com) with a valid
                         embedded SCT from the trusted log (precert_entry)
  sct_hs_leaf_key.der    its PKCS#8 key
  sct_hs_log_spki.der    the trusted log's public key, P-256

SCT lists for the TLS extension, without the outer length:
  sct_hs_good.sct        by the trusted log, for the leaf
  sct_hs_forged.sct      the trusted log's ID, another key's signature
  sct_hs_unknown.sct     by a log that is not trusted
  sct_hs_future.sct      by the trusted log, dated 2100
  sct_hs_other_cert.sct  by the trusted log, for the CA certificate
  sct_hs_embedded.sct    the SCT embedded in the leaf
  sct_hs_mixed.sct       unknown, forged, good

OCSP responses for the leaf, signed by the CA, status good:
  sct_hs_ocsp_none.der   no SCT
  sct_hs_ocsp_good.der   the good list in singleExtensions
  sct_hs_ocsp_forged.der the forged list in singleExtensions
"""

import datetime
import hashlib
import pathlib
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

OUT = pathlib.Path(__file__).resolve().parent
NOW = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
START = NOW - datetime.timedelta(days=1)
END = NOW + datetime.timedelta(days=36500)
SHA256 = ec.ECDSA(hashes.SHA256())
DER = serialization.Encoding.DER


def write(name, data):
    (OUT / f"sct_hs_{name}").write_bytes(data)


def spki(key):
    return key.public_key().public_bytes(
        DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def tlv(tag, *parts):
    body = b"".join(parts)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = (len(body).bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + len(body).to_bytes(size, "big") + body


def vec(size, data):
    return len(data).to_bytes(size, "big") + data


def make_sct(log_key, signer, entry, when=START):
    """RFC 6962 section 3.2; `entry` is entry_type and signed_entry."""
    timestamp = struct.pack(">Q", int(when.timestamp() * 1000))
    signed = b"\0\0" + timestamp + entry + vec(2, b"")
    sig = signer.sign(signed, SHA256)
    log_id = hashlib.sha256(spki(log_key)).digest()
    return b"\0" + log_id + timestamp + vec(2, b"") + b"\4\3" + vec(2, sig)


def sct_list(*scts):
    return b"".join(vec(2, sct) for sct in scts)


def x509_entry(cert):
    return struct.pack(">H", 0) + vec(3, cert.public_bytes(DER))


def key_bits_sha256(key):
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return hashlib.sha256(point).digest()


ca_key, log, other_log = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
leaf_key = ed25519.Ed25519PrivateKey.generate()

ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SCT Handshake CA")])
ca = (
    x509.CertificateBuilder()
    .subject_name(ca_name)
    .issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .serial_number(1)
    .not_valid_before(START)
    .not_valid_after(END)
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(True, False, False, False, False, True, True, False, False),
        critical=True,
    )
    .sign(ca_key, hashes.SHA256())
)
builder = (
    x509.CertificateBuilder()
    .subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sct-hs.example.com")])
    )
    .issuer_name(ca_name)
    .public_key(leaf_key.public_key())
    .serial_number(0x5C7)
    .not_valid_before(START)
    .not_valid_after(END)
    .add_extension(
        x509.SubjectAlternativeName([x509.DNSName("sct-hs.example.com")]),
        critical=False,
    )
    .add_extension(
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
    )
)
precert_tbs = builder.sign(ca_key, hashes.SHA256()).tbs_certificate_bytes
issuer_key_hash = hashlib.sha256(spki(ca_key)).digest()
embedded = sct_list(
    make_sct(log, log, struct.pack(">H", 1) + issuer_key_hash + vec(3, precert_tbs))
)
leaf = builder.add_extension(
    x509.UnrecognizedExtension(
        ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2"), tlv(0x04, vec(2, embedded))
    ),
    critical=False,
).sign(ca_key, hashes.SHA256())

good = make_sct(log, log, x509_entry(leaf))
forged = make_sct(log, other_log, x509_entry(leaf))
unknown = make_sct(other_log, other_log, x509_entry(leaf))
future = datetime.datetime(2100, 1, 1, tzinfo=datetime.UTC)


def ocsp(scts):
    """RFC 6960 section 4.2.1; pyca cannot add singleExtensions."""

    def time(when):
        return tlv(0x18, when.strftime("%Y%m%d%H%M%SZ").encode())

    sha256_alg = tlv(0x30, bytes.fromhex("0609608648016503040201"), b"\x05\x00")
    cert_id = tlv(
        0x30,
        sha256_alg,
        tlv(0x04, hashlib.sha256(ca_name.public_bytes()).digest()),
        tlv(0x04, key_bits_sha256(ca_key)),
        tlv(0x02, leaf.serial_number.to_bytes(2, "big")),
    )
    single = [cert_id, b"\x80\x00", time(START), tlv(0xA0, time(END))]
    if scts is not None:
        oid = bytes.fromhex("060a2b06010401d679020405")  # 1.3.6.1.4.1.11129.2.4.5
        extension = tlv(0x30, oid, tlv(0x04, tlv(0x04, vec(2, scts))))
        single.append(tlv(0xA1, tlv(0x30, extension)))
    data = tlv(
        0x30,
        tlv(0xA1, ca_name.public_bytes()),
        time(START),
        tlv(0x30, tlv(0x30, *single)),
    )
    basic = tlv(
        0x30,
        data,
        tlv(0x30, bytes.fromhex("06082a8648ce3d040302")),  # ecdsa-with-SHA256
        tlv(0x03, b"\0", ca_key.sign(data, SHA256)),
    )
    basic_oid = bytes.fromhex("06092b0601050507300101")
    return tlv(0x30, b"\x0a\x01\x00", tlv(0xA0, tlv(0x30, basic_oid, tlv(0x04, basic))))


write("ca.der", ca.public_bytes(DER))
write("leaf.der", leaf.public_bytes(DER))
write(
    "leaf_key.der",
    leaf_key.private_bytes(
        DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ),
)
write("log_spki.der", spki(log))
write("good.sct", sct_list(good))
write("forged.sct", sct_list(forged))
write("unknown.sct", sct_list(unknown))
write("future.sct", sct_list(make_sct(log, log, x509_entry(leaf), future)))
write("other_cert.sct", sct_list(make_sct(log, log, x509_entry(ca))))
write("embedded.sct", embedded)
write("mixed.sct", sct_list(unknown, forged, good))
write("ocsp_none.der", ocsp(None))
write("ocsp_good.der", ocsp(sct_list(good)))
write("ocsp_forged.der", ocsp(sct_list(forged)))
