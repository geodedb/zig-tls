#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Generate a self-signed ML-DSA-65 certificate for
# tests/security/signature_choice.zig:
#
#   ml_dsa_65_cert.der  CN and DNS SAN mldsa.example.com
#   ml_dsa_65_key.der   its PKCS#8 key
#
# Needs OpenSSL 3.5 or later; set OPENSSL to its path.
#
# DO NOT USE THIS IN PRODUCTION. The key is public.
set -euo pipefail

cd "$(dirname "$0")"
OPENSSL="${OPENSSL:-openssl}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$WORK/key.pem"
"$OPENSSL" req -x509 -new -key "$WORK/key.pem" -days 36500 \
  -subj "/CN=mldsa.example.com" -addext "subjectAltName=DNS:mldsa.example.com" \
  -outform DER -out ml_dsa_65_cert.der
"$OPENSSL" pkcs8 -topk8 -nocrypt -in "$WORK/key.pem" -outform DER -out ml_dsa_65_key.der
