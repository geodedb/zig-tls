#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates rsa8192_*.der: genuine signatures by one RSA key that is larger
# than the library accepts. rsa8192_verify.sig signs a TLS 1.3 server
# CertificateVerify (RFC 8446 §4.4.3) for a transcript hash of 32 bytes 0x11.
# The private key is discarded: tests only verify the signatures.
set -euo pipefail
cd "$(dirname "$0")"
key="$(mktemp)"
trap 'rm -f "$key"' EXIT
openssl genrsa -out "$key" 8192
self_signed() {
	openssl req -new -x509 -key "$key" -sha256 -days 36500 \
		-subj "/CN=RSA-8192 Test CA" \
		-addext "basicConstraints=critical,CA:TRUE" -outform DER "$@"
}
self_signed -out rsa8192_pkcs1.der
self_signed -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -out rsa8192_pss.der
{
	printf ' %.0s' {1..64}
	printf 'TLS 1.3, server CertificateVerify\0'
	printf '\x11%.0s' {1..32}
} | openssl dgst -sha256 -sign "$key" -sigopt rsa_padding_mode:pss \
	-sigopt rsa_pss_saltlen:32 -out rsa8192_verify.sig
