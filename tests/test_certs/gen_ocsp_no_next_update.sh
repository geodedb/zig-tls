#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate an OCSP response WITHOUT nextUpdate (RFC 6960 §4.2.2.1), for the
# maximum-age tests in tests/ocsp_unit_tests.zig.
#
#   ocsp_nnu_ca.der       - issuing CA cert, also the response signer
#   ocsp_nnu_leaf.der     - leaf cert the response is about
#   ocsp_nnu_response.der - status good, no nextUpdate
#
# `openssl ocsp` omits nextUpdate when neither -nmin nor -ndays is given.
#
# DO NOT USE THESE IN PRODUCTION.
set -euo pipefail

cd "$(dirname "$0")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" \
    -subj "/CN=OCSP No nextUpdate CA" -set_serial 1 -days 3650 -sha256 \
    -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" \
    -out "$WORK/ca.pem"
openssl req -newkey rsa:2048 -nodes -keyout "$WORK/leaf.key" \
    -subj "/CN=ocsp-nnu.example.com" -out "$WORK/leaf.csr"
openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" \
    -set_serial 0x2020 -days 3650 -sha256 -out "$WORK/leaf.pem"

printf 'V\t360607000000Z\t\t2020\tunknown\t/CN=ocsp-nnu.example.com\n' > "$WORK/index.txt"
# SHA-256 CertID: the library rejects SHA-1 (CWE-328).
openssl ocsp -issuer "$WORK/ca.pem" -sha256 -cert "$WORK/leaf.pem" \
    -reqout "$WORK/req.der" -no_nonce
openssl ocsp -index "$WORK/index.txt" -CA "$WORK/ca.pem" \
    -rsigner "$WORK/ca.pem" -rkey "$WORK/ca.key" -reqin "$WORK/req.der" \
    -respout ocsp_nnu_response.der -no_nonce -resp_no_certs

openssl x509 -in "$WORK/ca.pem" -outform DER -out ocsp_nnu_ca.der
openssl x509 -in "$WORK/leaf.pem" -outform DER -out ocsp_nnu_leaf.der
