#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates rsa<bits>_*.der and rsa<bits>_verify.sig: genuine signatures by
# RSA keys around the range the library accepts, 2048 to 4096 bits. A 2047-bit
# modulus fills as many bytes as a 2048-bit one. rsa2048e3 is an accepted key
# with the public exponent 3.
# rsa*_verify.sig signs a TLS 1.3 server CertificateVerify (RFC 8446 §4.4.3)
# for a transcript hash of 32 bytes 0x11.
# The private keys are discarded: tests only verify the signatures.
# usage: gen_rsa_key_sizes.sh [name...], default: all of them
set -euo pipefail
cd "$(dirname "$0")"
key="$(mktemp)"
trap 'rm -f "$key"' EXIT
self_signed() {
	openssl req -new -x509 -key "$key" -sha256 -days 36500 \
		-subj "/CN=RSA Key Size Test CA" \
		-addext "basicConstraints=critical,CA:TRUE" -outform DER "$@"
}
generate() {
	local name="$1" bits="$2" exponent="${3:-65537}"
	openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:$bits" \
		-pkeyopt "rsa_keygen_pubexp:$exponent" -out "$key" 2>/dev/null
	self_signed -out "${name}_pkcs1.der"
	self_signed -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -out "${name}_pss.der"
	{
		printf ' %.0s' {1..64}
		printf 'TLS 1.3, server CertificateVerify\0'
		printf '\x11%.0s' {1..32}
	} | openssl dgst -sha256 -sign "$key" -sigopt rsa_padding_mode:pss \
		-sigopt rsa_pss_saltlen:32 -out "${name}_verify.sig"
}
[ $# -gt 0 ] || set -- rsa1024 rsa2047 rsa2048e3 rsa4096 rsa8192
for name in "$@"; do
	case "$name" in
	rsa2048e3) generate "$name" 2048 3 ;;
	*) generate "$name" "${name#rsa}" ;;
	esac
done
