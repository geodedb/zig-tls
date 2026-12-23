#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate the trust anchor identity fixtures (DER) for the tests in
# src/tls13/context/cert_handlers.zig. An anchor is a name and a key
# (RFC 5280 section 6.1.1(d)), never a key alone.
#
#   anchor_root.der          - self-signed root "Anchor Test Root"
#   anchor_sub.der           - "Anchor Test Sub", issued by the root, may only
#                              issue for good.test
#   anchor_rogue.der         - "Anchor Test Rogue": self-signed with the key of
#                              the sub-CA, no constraints
#   anchor_leaf_good.der     - good.test, issued by the sub-CA
#   anchor_leaf_evil.der     - evil.test, issued by the sub-CA
#   anchor_leaf_rogue.der    - evil.test, issued by "Anchor Test Rogue"
#   anchor_solo.der          - self-signed server certificate for solo.test
#   anchor_solo_renewed.der  - the same name and key in another certificate
#
# The leaves have no extendedKeyUsage, so they serve both roles. Valid for 100
# years from generation; the tests pin a fixed clock.
#
# DO NOT USE THIS IN PRODUCTION. The keys are discarded.
set -euo pipefail

OUT="$(cd "$(dirname "$0")/../../src/tls13/context" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

ca_ext='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
serial=1

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"; }

issue() { # <file> <CN> <key> <issuer file or self> <extensions>
	printf '%b' "$5" >"$1.ext"
	openssl req -new -key "$3.key" -subj "/CN=$2" -out "$1.csr"
	local signer=(-signkey "$3.key")
	[ "$4" = self ] || signer=(-CA "$4.pem" -CAkey "$4.key")
	openssl x509 -req -in "$1.csr" "${signer[@]}" -set_serial "$serial" -days 36500 -sha256 \
		-extfile "$1.ext" -out "$1.pem"
	openssl x509 -in "$1.pem" -outform DER -out "$OUT/anchor_$1.der"
	serial=$((serial + 1))
}

leaf_ext() { printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectAltName=DNS:%s\n' "$1"; }
solo_ext='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign\nsubjectAltName=DNS:solo.test\n'

for name in root sub leaf solo; do key "$name"; done
cp sub.key rogue.key
issue root "Anchor Test Root" root self "$ca_ext"
issue sub "Anchor Test Sub" sub root "${ca_ext}nameConstraints=critical,permitted;DNS:good.test\n"
issue rogue "Anchor Test Rogue" rogue self "$ca_ext"
issue leaf_good "leaf" leaf sub "$(leaf_ext good.test)"
issue leaf_evil "leaf" leaf sub "$(leaf_ext evil.test)"
issue leaf_rogue "leaf" leaf rogue "$(leaf_ext evil.test)"
issue solo "solo.test" solo self "$solo_ext"
issue solo_renewed "solo.test" solo self "$solo_ext"
