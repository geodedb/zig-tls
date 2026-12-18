#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate the cross-signed-root fixtures (DER) for the chain-completion
# tests in src/tls13/context/cert_handlers.zig (SONNY-7881). Real WebPKI
# servers send their root cross-signed by an older root (Let's Encrypt Root
# YR by ISRG Root X1, Amazon Root CA 1 by Starfield, GTS Root R4 by
# GlobalSign); a client pinning the self-signed root must still verify.
#
#   cross_root_a.der   - self-signed P-256 root "Cross Test Root A"
#   cross_root_b.der   - self-signed P-256 root "Cross Test Root B"
#   cross_a_by_b.der   - Root A's name and key, issued by Root B
#   cross_imposter.der - Root A's name, a different key, issued by Root B
#   cross_inter.der    - intermediate (pathlen 0) issued by Root A
#   cross_leaf.der     - serverAuth leaf for registry.example.test, issued
#                        by the intermediate
#
# Valid for 100 years from generation; the tests pin a fixed clock.
#
# DO NOT USE THIS IN PRODUCTION. The keys are discarded.
set -euo pipefail

OUT="$(cd "$(dirname "$0")/../../src/tls13/context" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"; }
der() { openssl x509 -in "$1.pem" -outform DER -out "$OUT/$2.der"; }

printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > ca.ext
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,digitalSignature,keyCertSign,cRLSign\n' > inter.ext
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:registry.example.test\n' > leaf.ext

serial=1
for r in a b; do
    key "root_$r"
    up=$(echo "$r" | tr a-z A-Z)
    openssl req -x509 -new -key "root_$r.key" -days 36500 -set_serial "$serial" \
        -subj "/CN=Cross Test Root $up" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "root_$r.pem"
    der "root_$r" "cross_root_$r"
    serial=$((serial + 1))
done

# Root A re-issued by Root B: same subject and key as cross_root_a.
openssl req -new -key root_a.key -subj "/CN=Cross Test Root A" -out cross.csr
openssl x509 -req -in cross.csr -CA root_b.pem -CAkey root_b.key -set_serial 3 -days 36500 \
    -extfile ca.ext -out cross.pem
der cross cross_a_by_b

# Same name as Root A, different key, issued by Root B.
key imposter
openssl req -new -key imposter.key -subj "/CN=Cross Test Root A" -out imposter.csr
openssl x509 -req -in imposter.csr -CA root_b.pem -CAkey root_b.key -set_serial 4 -days 36500 \
    -extfile ca.ext -out imposter.pem
der imposter cross_imposter

key inter
openssl req -new -key inter.key -subj "/CN=Cross Test Intermediate" -out inter.csr
openssl x509 -req -in inter.csr -CA root_a.pem -CAkey root_a.key -set_serial 5 -days 36500 \
    -extfile inter.ext -out inter.pem
der inter cross_inter

key leaf
openssl req -new -key leaf.key -subj "/CN=registry.example.test" -out leaf.csr
openssl x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -set_serial 6 -days 36500 \
    -extfile leaf.ext -out leaf.pem
der leaf cross_leaf

echo "Wrote cross_*.der to $OUT"
