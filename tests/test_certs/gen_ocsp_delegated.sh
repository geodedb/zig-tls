#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate OCSP responses from delegated responders (RFC 6960 §4.2.2.2) and
# from the CA itself, all for one leaf and all with status good.
#
#   ocsp_dg_ca.der             - the leaf's issuer
#   ocsp_dg_imposter_ca.der    - another CA with the same name
#   ocsp_dg_leaf.der           - Ed25519 server leaf (DNS:ocsp-dg.example.com)
#   ocsp_dg_leaf_key.der       - its PKCS#8 key
#   ocsp_dg_direct.der         - signed by the CA
#   ocsp_dg_direct_cert.der    - signed by the CA, CA certificate included
#   ocsp_dg_imposter.der       - signed by the imposter CA
#   ocsp_dg_imposter_cert.der  - signed by the imposter CA, its certificate
#                                included
#   ocsp_dg_ok.der             - responder issued by the CA, with OCSPSigning
#   ocsp_dg_no_eku.der         - responder issued by the CA, serverAuth only
#   ocsp_dg_foreign.der        - responder issued by the imposter CA
#   ocsp_dg_expired.der        - responder certificate expired in 2025
#
# DO NOT USE THESE IN PRODUCTION. Keys are public.
set -euo pipefail

cd "$(dirname "$0")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

p256() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }

for name in ca imposter_ca; do
    p256 "$WORK/$name.key"
    openssl req -x509 -new -key "$WORK/$name.key" -set_serial 1 -days 36500 \
        -subj "/CN=OCSP Delegation CA" -sha256 \
        -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" \
        -out "$WORK/$name.pem"
    openssl x509 -in "$WORK/$name.pem" -outform DER -out "ocsp_dg_$name.der"
done

issue() { # <name> <ca> <serial> <extendedKeyUsage> <start> <end> [extra extension]
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n%s\n' \
        "$4" "${7:-}" > "$WORK/$1.ext"
    openssl req -new -key "$WORK/$1.key" -subj "/CN=$1" -out "$WORK/$1.csr"
    mkdir -p "$WORK/$1.new"
    : > "$WORK/$1.index"
    echo "$3" > "$WORK/$1.serial"
    printf '[ca]\ndefault_ca=c\n[c]\ndatabase=%s\nnew_certs_dir=%s\nserial=%s\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n' \
        "$WORK/$1.index" "$WORK/$1.new" "$WORK/$1.serial" > "$WORK/$1.cnf"
    openssl ca -batch -notext -config "$WORK/$1.cnf" -cert "$WORK/$2.pem" -keyfile "$WORK/$2.key" \
        -startdate "$5" -enddate "$6" -extfile "$WORK/$1.ext" -in "$WORK/$1.csr" -out "$WORK/$1.pem"
}

START=20260101000000Z
END=21260101000000Z
openssl genpkey -algorithm ed25519 -out "$WORK/leaf.key"
issue leaf ca 3030 serverAuth "$START" "$END" "subjectAltName=DNS:ocsp-dg.example.com"
for name in ok no_eku foreign expired; do p256 "$WORK/$name.key"; done
issue ok ca 3031 OCSPSigning "$START" "$END"
issue no_eku ca 3032 serverAuth "$START" "$END"
issue foreign imposter_ca 3033 OCSPSigning "$START" "$END"
issue expired ca 3034 OCSPSigning 20240101000000Z 20250101000000Z

# SHA-256 CertID: the library rejects SHA-1 (CWE-328).
openssl ocsp -issuer "$WORK/ca.pem" -sha256 -cert "$WORK/leaf.pem" -reqout "$WORK/req.der" -no_nonce
printf 'V\t21260101000000Z\t\t3030\tunknown\t/CN=leaf\n' > "$WORK/index.txt"

respond() { # <signer> <out.der> [option]
    openssl ocsp -index "$WORK/index.txt" -CA "$WORK/ca.pem" -rsigner "$WORK/$1.pem" \
        -rkey "$WORK/$1.key" -reqin "$WORK/req.der" -respout "$2" -ndays 36500 -no_nonce "${@:3}"
}
respond ca ocsp_dg_direct.der -resp_no_certs
respond imposter_ca ocsp_dg_imposter.der -resp_no_certs
# By default openssl includes the signer's certificate.
respond ca ocsp_dg_direct_cert.der
respond imposter_ca ocsp_dg_imposter_cert.der
for name in ok no_eku foreign expired; do respond "$name" "ocsp_dg_$name.der"; done

openssl x509 -in "$WORK/leaf.pem" -outform DER -out ocsp_dg_leaf.der
openssl pkcs8 -topk8 -nocrypt -in "$WORK/leaf.key" -outform DER -out ocsp_dg_leaf_key.der
