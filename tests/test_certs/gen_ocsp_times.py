#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the ocsp_tm_* fixtures. Needs pyca/cryptography.

  ocsp_tm_ca.der, ocsp_tm_leaf.der  Ed25519; the CA signs everything
  ocsp_tm_future.der                status good, thisUpdate 2050-01-01, long
                                    after producedAt, which is now
  ocsp_tm_unknown.der               status unknown

The keys are discarded, so the files change together.
"""

import datetime
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

OUT = pathlib.Path(__file__).resolve().parent
START = datetime.datetime(2026, 1, 1)
FUTURE = datetime.datetime(2050, 1, 1)
END = datetime.datetime(2100, 1, 1)
DER = serialization.Encoding.DER

ca_key = Ed25519PrivateKey.generate()


def write(name, item):
    (OUT / f"ocsp_tm_{name}.der").write_bytes(item.public_bytes(DER))


def certificate(common_name, key, serial, is_ca):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OCSP Times CA")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(START)
        .not_valid_after(END)
        .add_extension(x509.BasicConstraints(is_ca, None), True)
        .sign(ca_key, None)
    )


ca = certificate("OCSP Times CA", ca_key, 1, True)
leaf = certificate("ocsp-tm.example.com", Ed25519PrivateKey.generate(), 2, False)
write("ca", ca)
write("leaf", leaf)
for name, status, this_update in (
    ("future", ocsp.OCSPCertStatus.GOOD, FUTURE),
    ("unknown", ocsp.OCSPCertStatus.UNKNOWN, START),
):
    response = (
        ocsp.OCSPResponseBuilder()
        .add_response(leaf, ca, hashes.SHA256(), status, this_update, END, None, None)
        .responder_id(ocsp.OCSPResponderEncoding.NAME, ca)
        .sign(ca_key, None)
    )
    write(name, response)
