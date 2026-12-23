#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Regenerates rsa_issuer<bits>_*.der: a CA with an RSA key of 3072 or 4096
# bits, as most public roots have, and P-256 leaves that it signed:
#   rsa_issuer<bits>_ca.der     self-signed
#   rsa_issuer<bits>_pkcs1.der  leaf, sha256WithRSAEncryption
#   rsa_issuer<bits>_pss.der    leaf, RSASSA-PSS with SHA-256 and a 32-byte salt
# The leaves are for DNS:rsa-issuer.example.com. The private keys are discarded.
set -euo pipefail
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$work/leaf.key" -subj "/CN=rsa-issuer.example.com" -out "$work/leaf.csr"
cat >"$work/leaf.cnf" <<-EOF
	basicConstraints=critical,CA:FALSE
	keyUsage=critical,digitalSignature
	extendedKeyUsage=serverAuth
	subjectAltName=DNS:rsa-issuer.example.com
EOF
for bits in 3072 4096; do
	name="rsa_issuer${bits}"
	openssl req -new -x509 -newkey "rsa:$bits" -nodes -keyout "$work/ca.key" -sha256 \
		-days 36500 -subj "/CN=RSA $bits Test CA" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" -out "$work/ca.pem"
	openssl x509 -in "$work/ca.pem" -outform DER -out "${name}_ca.der"
	issue() {
		openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
			-sha256 -days 36500 -set_serial 2 -extfile "$work/leaf.cnf" -outform DER "$@"
	}
	issue -out "${name}_pkcs1.der"
	issue -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -out "${name}_pss.der"
done
