#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates src/tls13/context/renamed_*.der: one root key whose name the CA
# encoded as PrintableString in its self-signed certificate (the anchor) and as
# UTF8String in the certificates it issued and in the copy cross-signed by an
# older root. The keys are discarded.
set -euo pipefail
cd "$(dirname "$0")"
out=../../src/tls13/context
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat >"$work/ca.ext" <<'EXT'
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
EXT
cat >"$work/leaf.ext" <<'EXT'
basicConstraints = critical, CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = DNS:registry.example.test
EXT

# request <file> <string_mask> <CN> <key>: a request with the CN in that encoding.
request() {
	printf '[req]\ndistinguished_name = dn\nprompt = no\nstring_mask = %s\n[dn]\nCN = %s\n' "$2" "$3" >"$work/req.cnf"
	openssl req -new -config "$work/req.cnf" -key "$work/$4.key" -out "$work/$1.csr"
}
for key in root older leaf; do
	openssl ecparam -name prime256v1 -genkey -noout -out "$work/$key.key"
done
request anchor default "Renamed Root" root
request root utf8only "Renamed Root" root
request older utf8only "Older Root" older
request leaf utf8only "leaf" leaf

openssl x509 -req -in "$work/anchor.csr" -key "$work/root.key" -days 36500 -extfile "$work/ca.ext" -outform DER -out "$out/renamed_anchor.der"
openssl x509 -req -in "$work/root.csr" -key "$work/root.key" -days 36500 -extfile "$work/ca.ext" -out "$work/root.pem"
openssl x509 -req -in "$work/older.csr" -key "$work/older.key" -days 36500 -extfile "$work/ca.ext" -out "$work/older.pem"
openssl x509 -req -in "$work/root.csr" -CA "$work/older.pem" -CAkey "$work/older.key" -set_serial 2 -days 36500 -extfile "$work/ca.ext" -outform DER -out "$out/renamed_cross.der"
openssl x509 -req -in "$work/leaf.csr" -CA "$work/root.pem" -CAkey "$work/root.key" -set_serial 3 -days 36500 -extfile "$work/leaf.ext" -outform DER -out "$out/renamed_leaf.der"
