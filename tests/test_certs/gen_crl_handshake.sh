#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate the fixtures for crl.requireNotRevoked. One CA, one server leaf
# (DNS:crl-hs.example.com) and CRLs that must each be treated differently.
#
#   crl_hs_ca.der          - CA with keyCertSign and cRLSign
#   crl_hs_ca_no_sign.der  - same name and key, keyUsage without cRLSign
#   crl_hs_leaf.der        - leaf, serial 0x1000
#   crl_hs_leaf_key.der    - the leaf's PKCS#8 key (P-256)
#   crl_hs_good.der        - full CRL, nothing revoked
#   crl_hs_revoked.der     - full CRL, revokes the leaf
#   crl_hs_delta.der       - delta CRL (critical deltaCRLIndicator), empty
#   crl_hs_idp.der         - critical issuingDistributionPoint, CA certs only,
#                            empty
#
# DO NOT USE THESE IN PRODUCTION. Keys are public.
set -euo pipefail

cd "$(dirname "$0")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/newcerts"
: > "$WORK/index.txt"
echo 1000 > "$WORK/serial"
echo 1000 > "$WORK/crlnumber"

cat > "$WORK/ca.cnf" <<EOF
[ca]
default_ca = ca_default
[ca_default]
database         = $WORK/index.txt
new_certs_dir    = $WORK/newcerts
serial           = $WORK/serial
crlnumber        = $WORK/crlnumber
certificate      = $WORK/ca.pem
private_key      = $WORK/ca.key
default_md       = sha256
default_days     = 36500
default_crl_days = 36500
policy           = policy_any
x509_extensions  = v3_leaf
[policy_any]
commonName = supplied
[v3_leaf]
basicConstraints = critical, CA:FALSE
keyUsage         = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName   = DNS:crl-hs.example.com
[crl_full]
authorityKeyIdentifier = keyid:always
[crl_delta]
# deltaCRLIndicator, base CRL number 1 (older openssl has no name for it here).
2.5.29.27 = critical, DER:020101
[crl_idp]
issuingDistributionPoint = critical, @idp
[idp]
fullname = URI:http://crl.example.com/ca-certs.crl
onlyCA   = TRUE
[req]
distinguished_name = dn
prompt = no
[dn]
CN = CRL Handshake Test CA
EOF

p256() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"; }

ca_cert() { # <keyUsage> <out.pem>
    openssl req -x509 -new -key "$WORK/ca.key" -config "$WORK/ca.cnf" \
        -set_serial 1 -days 36500 -sha256 \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,$1" -out "$2"
}

crl() { # <extension section> <out.der>
    openssl ca -batch -config "$WORK/ca.cnf" -gencrl -crlexts "$1" -out "$WORK/crl.pem"
    openssl crl -in "$WORK/crl.pem" -outform DER -out "$2"
}

p256 "$WORK/ca.key"
p256 "$WORK/leaf.key"
ca_cert "keyCertSign,cRLSign" "$WORK/ca.pem"
ca_cert "keyCertSign" "$WORK/ca_no_sign.pem"
openssl req -new -key "$WORK/leaf.key" -subj "/CN=crl-hs.example.com" -out "$WORK/leaf.csr"
openssl ca -batch -config "$WORK/ca.cnf" -in "$WORK/leaf.csr" -out "$WORK/leaf.pem" -notext

crl crl_full crl_hs_good.der
crl crl_delta crl_hs_delta.der
crl crl_idp crl_hs_idp.der
openssl ca -batch -config "$WORK/ca.cnf" -revoke "$WORK/leaf.pem"
crl crl_full crl_hs_revoked.der

openssl x509 -in "$WORK/ca.pem" -outform DER -out crl_hs_ca.der
openssl x509 -in "$WORK/ca_no_sign.pem" -outform DER -out crl_hs_ca_no_sign.der
openssl x509 -in "$WORK/leaf.pem" -outform DER -out crl_hs_leaf.der
openssl pkcs8 -topk8 -nocrypt -in "$WORK/leaf.key" -outform DER -out crl_hs_leaf_key.der
