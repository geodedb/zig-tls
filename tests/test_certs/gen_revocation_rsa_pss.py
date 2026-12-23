#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the rvp_* fixtures: CRLs and OCSP responses signed with RSA-PSS.

Needs only the openssl command, which makes every signature. The CA key is
discarded, so the files change together.

  rvp_ca.der, rvp_leaf.der       RSA-2048 CA, leaf with serial 0x4040

rvp_crl_<name>.der and rvp_ocsp_<name>.der, correctly signed:
  sha256_salt32, sha384_salt48, sha512_salt64, sha256_salt20
  sha384_revoked                 the same as sha384_salt48, leaf revoked
  sha1                           (CRL only) SHA-1, which has no parameters to name

Signed with SHA-256 and a 32-byte salt, but the AlgorithmIdentifier differs:
  named_sha1                     empty parameters, which mean SHA-1
  no_params                      parameters missing

CRLs whose two AlgorithmIdentifiers differ (RFC 5280 section 5.1.1.2). The
outer one is right:
  rvp_crl_inner_salt.der         the inner one names a 20-byte salt
  rvp_crl_inner_oid.der          PKCS#1 v1.5: inner SHA-384, outer SHA-256
"""

import pathlib
import subprocess
import tempfile

OUT = pathlib.Path(__file__).resolve().parent
PSS_OID = bytes.fromhex("06092a864886f70d01010a")
PKCS1_SHA256 = bytes.fromhex("300d06092a864886f70d01010b0500")
PKCS1_SHA384 = bytes.fromhex("300d06092a864886f70d01010c0500")
CONFIG = """
[ca]
default_ca = c
[c]
database = index.txt
new_certs_dir = .
serial = serial
default_md = sha256
policy = p
crl_extensions = crl
[crl]
authorityKeyIdentifier = keyid:always
[p]
commonName = supplied
[leaf]
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:rvp.example.com
"""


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


def write(name, data):
    (OUT / f"rvp_{name}.der").write_bytes(data)


def generate(work):
    def openssl(*args, data=None):
        done = subprocess.run(
            ["openssl", *args], cwd=work, input=data, check=True, stdout=subprocess.PIPE
        )
        return done.stdout

    def pss(option, salt):
        return [option, "rsa_padding_mode:pss", option, f"rsa_pss_saltlen:{salt}"]

    def sign(tbs, *options):
        return tlv(
            3, b"\0", openssl("dgst", "-sha256", *options, "-sign", "ca.key", data=tbs)
        )

    def crl(digest, salt, index="good"):
        (work / "index.txt").write_text(indexes[index])
        made = openssl(
            "ca", "-config", "ca.cnf", "-gencrl", "-crldays", "36500",
            "-cert", "ca.pem", "-keyfile", "ca.key", "-md", digest,
            *pss("-sigopt", salt),
        )  # fmt: skip
        return openssl("crl", "-outform", "DER", data=made)

    def ocsp(digest, salt, index="good"):
        (work / "index.txt").write_text(indexes[index])
        openssl(
            "ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", "ca.pem",
            "-rkey", "ca.key", "-reqin", "req.der", "-respout", "out.der",
            "-ndays", "36500", "-no_nonce", "-resp_no_certs", "-rmd", digest,
            *pss("-rsigopt", salt),
        )  # fmt: skip
        return (work / "out.der").read_bytes()

    def crl_with(inner, outer, *options):
        """The SHA-256 CRL again with other AlgorithmIdentifiers."""
        fields = children(children(crl("sha256", 32))[0])
        tbs = tlv(0x30, fields[0], inner, *fields[2:])
        return tlv(0x30, tbs, outer, sign(tbs, *options))

    def ocsp_with(algorithm):
        """The SHA-256 response; its signature does not cover the identifier."""
        status, response_bytes = children(ocsp("sha256", 32))
        oid, octets = children(children(response_bytes)[0])
        data, _, signature = children(children(octets)[0])
        octets = tlv(4, tlv(0x30, data, algorithm, signature))
        return tlv(0x30, status, tlv(0xA0, tlv(0x30, oid, octets)))

    (work / "ca.cnf").write_text(CONFIG)
    (work / "index.txt").write_text("")
    (work / "serial").write_text("4040\n")
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key",
        "-subj", "/CN=RSA-PSS Revocation CA", "-set_serial", "1", "-days", "36500",
        "-sha256", "-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature",
        "-out", "ca.pem",
    )  # fmt: skip
    openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", "leaf.key", "-subj", "/CN=rvp.example.com", "-out", "leaf.csr",
    )  # fmt: skip
    openssl(
        "ca", "-batch", "-notext", "-config", "ca.cnf", "-cert", "ca.pem",
        "-keyfile", "ca.key", "-days", "36500", "-extensions", "leaf",
        "-in", "leaf.csr", "-out", "leaf.pem",
    )  # fmt: skip
    # SHA-256 CertID: the library rejects SHA-1 by default (CWE-328).
    openssl(
        "ocsp", "-issuer", "ca.pem", "-sha256", "-cert", "leaf.pem",
        "-reqout", "req.der", "-no_nonce",
    )  # fmt: skip
    entry = "\t21260101000000Z\t{}\t4040\tunknown\t/CN=rvp.example.com\n"
    indexes = {
        "good": "V" + entry.format(""),
        "revoked": "R" + entry.format("260101000000Z"),
    }

    for name in ("ca", "leaf"):
        write(name, openssl("x509", "-in", f"{name}.pem", "-outform", "DER"))
    for kind, make in (("crl", crl), ("ocsp", ocsp)):
        for digest, salt in (("256", 32), ("384", 48), ("512", 64), ("256", 20)):
            write(f"{kind}_sha{digest}_salt{salt}", make(f"sha{digest}", salt))
        write(f"{kind}_sha384_revoked", make("sha384", 48, "revoked"))
    write("crl_sha1", crl("sha1", 20))

    pss32 = pss("-sigopt", 32)
    named_sha1 = tlv(0x30, PSS_OID, tlv(0x30))
    no_params = tlv(0x30, PSS_OID)
    for name, algorithm in (("named_sha1", named_sha1), ("no_params", no_params)):
        write(f"crl_{name}", crl_with(algorithm, algorithm, *pss32))
        write(f"ocsp_{name}", ocsp_with(algorithm))
    salt32 = children(crl("sha256", 32))[1]
    salt20 = children(crl("sha256", 20))[1]
    write("crl_inner_salt", crl_with(salt20, salt32, *pss32))
    write("crl_inner_oid", crl_with(PKCS1_SHA384, PKCS1_SHA256))


with tempfile.TemporaryDirectory() as directory:
    generate(pathlib.Path(directory))
