#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates rsa_pss_<digest>_salt<n>.der: self-signed RSA-2048 CAs whose
# RSASSA-PSS-params (RFC 4055) name different digests and salt lengths. The
# private key is discarded: tests only verify the signatures.
set -euo pipefail
cd "$(dirname "$0")"
key="$(mktemp)"
trap 'rm -f "$key"' EXIT
openssl genrsa -out "$key" 2048
for params in "sha256 0" "sha256 20" "sha256 222" "sha384 48" "sha512 64"; do
	read -r digest salt <<<"$params"
	openssl req -new -x509 -key "$key" "-$digest" -days 36500 \
		-sigopt rsa_padding_mode:pss -sigopt "rsa_pss_saltlen:$salt" \
		-subj "/CN=RSA-PSS Test CA" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-outform DER -out "rsa_pss_${digest}_salt${salt}.der"
done
