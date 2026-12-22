#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates rsa_pss_cert.der: a self-signed RSA-2048 CA whose certificate
# signature is RSASSA-PSS (SHA-256, MGF1-SHA-256, 32-byte salt). The private
# key is discarded: tests only verify the signature.
set -euo pipefail
cd "$(dirname "$0")"
key="$(mktemp)"
trap 'rm -f "$key"' EXIT
openssl genrsa -out "$key" 2048
openssl req -new -x509 -key "$key" -sha256 -days 36500 \
	-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \
	-subj "/CN=RSA-PSS Test CA" \
	-addext "basicConstraints=critical,CA:TRUE" \
	-addext "keyUsage=critical,keyCertSign,digitalSignature" \
	-outform DER -out rsa_pss_cert.der
