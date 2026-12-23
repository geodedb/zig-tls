#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the rv_* fixtures: OCSP responses and CRLs with unusual contents.

Needs pyca/cryptography. The CA signs everything unless noted, so each refusal
is about the contents. All keys but the leaves' are discarded, so the files
change together. Everything is Ed25519.

  rv_ca.der, rv_leaf.der, rv_leaf_key.der (DNS:rv.example.com)
  rv_ms_leaf.der, rv_ms_leaf_key.der     the same with must-staple (RFC 7633)

OCSP responses for the leaf, status good unless noted:
  rv_wrongname.der        by a responder whose certificate the CA signed but
                          under another issuer name
  rv_recoded.der          by a responder whose certificate writes the CA's name
                          with another string type, case and spacing
  rv_second.der           by a responder listed after the CA certificate
  rv_many.der             by a responder listed after 20 other valid responders
  rv_other_first.der      another certificate of the CA is listed first
  rv_other_revoked.der    the same, and the leaf is revoked
  rv_good_revoked.der     the leaf is listed as good, then as revoked
  rv_sha1.der             the CertID uses SHA-1
  rv_sha1_revoked.der     the same, revoked
  rv_sha1_serial.der      the same, for another certificate
  rv_sha1_forged.der      the same as rv_sha1, signed by an unknown key
  rv_ms_sha1.der          SHA-1, for the must-staple leaf

CRLs that write the CA's name like rv_recoded.der:
  rv_crl_good.der            lists another certificate; the name is unchanged
  rv_crl_recoded_good.der    lists another certificate
  rv_crl_recoded_revoked.der revokes the leaf

CRLs that a relying party must not take for a statement that the leaf is good:
  rv_crl_delta.der        delta CRL, indicator not critical
  rv_crl_idp.der          CRL for CA certificates only, extension not critical
  rv_crl_ext_first.der    the list, which revokes the leaf, after the extensions
  rv_crl_two_lists.der    a second list, which revokes the leaf
"""

import datetime
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509 import ocsp
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = pathlib.Path(__file__).resolve().parent
NOW = datetime.datetime.now(datetime.UTC).replace(tzinfo=None, microsecond=0)
START = NOW - datetime.timedelta(days=1)
END = NOW + datetime.timedelta(days=36500)
DER = serialization.Encoding.DER
GOOD = ocsp.OCSPCertStatus.GOOD
REVOKED = ocsp.OCSPCertStatus.REVOKED
OCSP_SIGNING = x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING])


def write(name, data):
    (OUT / f"rv_{name}.der").write_bytes(data)


def tlv(tag, *parts):
    body = b"".join(parts)
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = (len(body).bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + len(body).to_bytes(size, "big") + body


def children(der):
    """The complete TLVs inside the first TLV of `der`."""

    def header(at):
        length, start = der[at + 1], at + 2
        if length & 0x80:
            start += length & 0x7F
            length = int.from_bytes(der[at + 2 : start], "big")
        return start, start + length

    at, end = header(0)
    found = []
    while at < end:
        after = header(at)[1]
        found.append(der[at:after])
        at = after
    return found


def named(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


CA_NAME = named("Revocation Cases CA")
# The same name under RFC 5280 section 7.1. pyca writes UTF8String by default.
RECODED_NAME = x509.Name(
    [
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "REVOCATION  Cases CA",
            _type=_ASN1Type.PrintableString,
        )
    ]
)
ca_key = Ed25519PrivateKey.generate()
serials = iter(range(100, 1000))


def issue(subject, key, *extensions, issuer=CA_NAME):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(next(serials))
        .not_valid_before(START)
        .not_valid_after(END)
    )
    for extension in extensions:
        critical = isinstance(extension, (x509.BasicConstraints, x509.KeyUsage))
        builder = builder.add_extension(extension, critical)
    return builder.sign(ca_key, None)


def issue_leaf(name, *extensions):
    key = Ed25519PrivateKey.generate()
    san = x509.SubjectAlternativeName([x509.DNSName("rv.example.com")])
    cert = issue(named("rv.example.com"), key, san, *extensions)
    write(name, cert.public_bytes(DER))
    pkcs8 = serialization.PrivateFormat.PKCS8
    no_password = serialization.NoEncryption()
    write(f"{name}_key", key.private_bytes(DER, pkcs8, no_password))
    return cert


def responder(name, **kwargs):
    key = Ed25519PrivateKey.generate()
    return issue(named(name), key, OCSP_SIGNING, **kwargs), key


def single(cert, status=GOOD, algorithm=None):
    """One SingleResponse, taken from a response that pyca builds."""
    revoked_at = START if status == REVOKED else None
    response = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert,
            ca,
            algorithm or hashes.SHA256(),
            status,
            START,
            END,
            revoked_at,
            None,
        )
        .responder_id(ocsp.OCSPResponderEncoding.NAME, ca)
        .sign(ca_key, None)
    )
    return children(children(response.tbs_response_bytes)[-1])[0]


def respond(name, *singles, key=ca_key, signer=None, certs=()):
    signer = signer or ca
    data = tlv(
        0x30,
        tlv(0xA1, signer.subject.public_bytes()),
        tlv(0x18, START.strftime("%Y%m%d%H%M%SZ").encode()),
        tlv(0x30, *singles),
    )
    basic = [data, tlv(0x30, b"\x06\x03\x2b\x65\x70"), tlv(3, b"\0" + key.sign(data))]
    if certs:
        basic.append(tlv(0xA0, tlv(0x30, *(c.public_bytes(DER) for c in certs))))
    basic_oid = bytes.fromhex("06092b0601050507300101")
    octets = tlv(0x04, tlv(0x30, *basic))
    write(name, tlv(0x30, b"\x0a\x01\x00", tlv(0xA0, tlv(0x30, basic_oid, octets))))


def make_crl(*serial_numbers, extension=None):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(CA_NAME)
        .last_update(START)
        .next_update(END)
    )
    for number in serial_numbers:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(number)
            .revocation_date(START)
            .build()
        )
    if extension:
        builder = builder.add_extension(extension, critical=False)
    return builder.sign(ca_key, None).public_bytes(DER)


def write_crl(name, fields):
    tbs = tlv(0x30, *fields)
    signature = tlv(0x03, b"\0" + ca_key.sign(tbs))
    write(name, tlv(0x30, tbs, tlv(0x30, b"\x06\x03\x2b\x65\x70"), signature))


ca = issue(
    CA_NAME,
    ca_key,
    x509.BasicConstraints(ca=True, path_length=None),
    x509.KeyUsage(True, False, False, False, False, True, True, False, False),
)
write("ca", ca.public_bytes(DER))
leaf = issue_leaf("leaf")
ms_leaf = issue_leaf("ms_leaf", x509.TLSFeature([x509.TLSFeatureType.status_request]))
other = issue(named("other.example.com"), Ed25519PrivateKey.generate())

wrong, wrong_key = responder("Responder", issuer=named("Somebody Else"))
recoded, recoded_key = responder("Responder", issuer=RECODED_NAME)
respond("recoded", single(leaf), key=recoded_key, signer=recoded, certs=[recoded])
right, right_key = responder("Responder")
crowd = [responder("Responder")[0] for _ in range(20)]
respond("wrongname", single(leaf), key=wrong_key, signer=wrong, certs=[wrong])
respond("second", single(leaf), key=right_key, signer=right, certs=[ca, right])
respond("many", single(leaf), key=right_key, signer=right, certs=[*crowd, right])
respond("other_first", single(other), single(leaf))
respond("other_revoked", single(other), single(leaf, REVOKED))
respond("good_revoked", single(leaf), single(leaf, REVOKED))
SHA1 = hashes.SHA1()
respond("sha1", single(leaf, algorithm=SHA1))
respond("sha1_revoked", single(leaf, REVOKED, SHA1))
respond("sha1_serial", single(other, algorithm=SHA1))
respond("sha1_forged", single(leaf, algorithm=SHA1), key=Ed25519PrivateKey.generate())
respond("ms_sha1", single(ms_leaf, algorithm=SHA1))

write("crl_delta", make_crl(extension=x509.DeltaCRLIndicator(1)))
for_cas = x509.IssuingDistributionPoint(
    full_name=None,
    relative_name=None,
    only_contains_user_certs=False,
    only_contains_ca_certs=True,
    only_some_reasons=None,
    indirect_crl=False,
    only_contains_attribute_certs=False,
)
write("crl_idp", make_crl(extension=for_cas))
revoking = children(children(make_crl(leaf.serial_number))[0])
unrelated = children(children(make_crl(other.serial_number))[0])
# version, signature, issuer, thisUpdate, nextUpdate, revokedCertificates
extensions = tlv(0xA0, tlv(0x30))
write_crl("crl_ext_first", [*revoking[:5], extensions, revoking[5]])
write_crl("crl_two_lists", [*unrelated, revoking[5]])
write_crl("crl_good", unrelated)
recoded_name = RECODED_NAME.public_bytes()
write_crl("crl_recoded_good", [*unrelated[:2], recoded_name, *unrelated[3:]])
write_crl("crl_recoded_revoked", [*revoking[:2], recoded_name, *revoking[3:]])
