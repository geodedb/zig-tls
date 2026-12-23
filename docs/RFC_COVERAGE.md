# RFC Coverage Matrix

This document tracks which RFC sections are implemented, which are
conformance-tested, and which remain gaps. It is the canonical source
for "are we RFC 8446 / 9001 / 5280 compliant?".

The matrix is maintained alongside `tests/rfc<NNNN>/` test files. A
section is considered "tested" only when a named test case asserts the
MUST/SHOULD clauses of that section against production code.

Legend:

- `[x]` -- implemented and covered by at least one `tests/rfc*/` case
- `[p]` -- partially implemented or partially tested (see notes)
- `[ ]` -- gap: either unimplemented or untested
- `n/a` -- out of scope for this library (rationale below)

## RFC 8446 -- TLS 1.3

| Section | Clause                                   | Impl | Test |
|---------|------------------------------------------|------|------|
| 4.1.2   | ClientHello                              | [x]  | [x]  |
| 4.1.3   | ServerHello                              | [x]  | [x]  |
| 4.1.4   | HelloRetryRequest                        | [x]  | [x]  |
| 4.2.3   | SignatureAlgorithms extension            | [x]  | [x]  |
| 4.2.4   | CertificateAuthorities extension         | [x]  | [p]  |
| 4.2.7   | SupportedGroups extension                | [x]  | [x]  |
| 4.2.8   | KeyShare extension                       | [x]  | [x]  |
| 4.2.9   | PSK exchange modes                       | [x]  | [p]  |
| 4.2.10  | EarlyData extension                      | [x]  | [x]  |
| 4.2.11  | PreSharedKey extension                   | [x]  | [p]  |
| 4.3.1   | EncryptedExtensions                      | [x]  | [x]  |
| 4.3.2   | CertificateRequest (mTLS)                | [x]  | [x]  |
| 4.4.2   | Certificate                              | [x]  | [x]  |
| 4.4.3   | CertificateVerify                        | [x]  | [x]  |
| 4.4.4   | Finished                                 | [x]  | [x]  |
| 4.6.1   | NewSessionTicket                         | [p]  | [p]  |
| 4.6.3   | KeyUpdate                                | [x]  | [x]  |
| 5       | Record layer                             | [x]  | [x]  |
| 6       | Alert protocol                           | [x]  | [x]  |
| 7       | Key schedule                             | [x]  | [x]  |
| 8       | 0-RTT / anti-replay                      | [x]  | [x]  |
| B.4     | Cipher suite enum parity (QUAL-337)      | [x]  | [x]  |

## RFC 9001 -- TLS for QUIC

| Section | Clause                                   | Impl | Test |
|---------|------------------------------------------|------|------|
| 4       | Carrying TLS records in QUIC             | [x]  | [x]  |
| 5.1     | Packet protection keys                   | [x]  | [x]  |
| 5.2     | Initial secrets                          | [x]  | [x]  |
| 5.3     | AEAD usage                               | [x]  | [x]  |
| 5.4     | Header protection                        | n/a  | n/a  |
| 5.5     | Retry integrity                          | n/a  | n/a  |
| 6       | Key updates                              | [x]  | [x]  |
| 9       | Version negotiation                      | [x]  | [x]  |

## RFC 5280 -- X.509 PKIX

| Section | Clause                                   | Impl | Test |
|---------|------------------------------------------|------|------|
| 4.1     | Basic certificate fields                 | [x]  | [x]  |
| 4.2.1.3 | KeyUsage extension                       | [x]  | [x]  |
| 4.2.1.6 | SubjectAltName extension                 | [x]  | [x]  |
| 4.2.1.9 | BasicConstraints extension               | [x]  | [x]  |
| 4.2.1.10| NameConstraints extension                | [x]  | [x]  |
| 4.2.1.12| ExtKeyUsage extension                    | [x]  | [x]  |
| 5       | CRL processing                           | [p]  | [p]  |
| 6       | Certification path validation            | [x]  | [x]  |

Notes on `[p]` rows:

- **RFC 8446 §4.6.1:** `src/tls13/messages.zig` builds and parses the message,
  and a client delivers it through `on_session_ticket`. A server `Context` does
  not send tickets itself; the application builds and sends them.
- **RFC 5280 §5:** `src/crl.zig` is a standalone module to parse a CRL, verify
  its signature and look up a serial number.

## Follow-up

Sections marked `[ ]` or `[p]` are planned for the RFC test coverage
epic (see GAP-0119 / GAP-0120 / GAP-0121). Each gap should add one
test file under `tests/rfc<NNNN>/section_<clause>_<topic>.zig` and be
registered in `build.zig`.

## Resolved hardening cross-refs (verified 2026-06-10)

These rows are marked `[x]` for impl/test on the matrix. The
duplicate-extension hardening sub-findings previously tracked here are
now **implemented and closed** (landed in commit `b2e58ac`, GAP-0145):

- **RFC 8446 §4.4.2 (Certificate)** — GAP-0143 (#339): **RESOLVED.**
  Per-entry duplicate-extension gate now present on the Certificate-entry
  extension loop (`status_request` / `signed_certificate_timestamp`) at
  `src/tls13/messages/certificate.zig:217-234` — a fixed-size raw-`u16`
  `seen_extensions` list returns `error.DuplicateExtension` at `:228-230`.
  Twin of SEC-092 (closed). Cross-ref::SEC-094.
- **RFC 8446 §4.2 (HRR extensions)** — GAP-0144 (#336): **RESOLVED.**
  Duplicate-extension gate now present on `parseHelloRetryRequest`'s
  cookie / key_share loop at `src/tls13/context/hello_retry.zig:109-126`
  (rejects with `HandshakeError.DuplicateExtension` at `:124`). Tested in
  `tests/security/gap0144_hrr_dup_ext.zig`. Cross-ref::SEC-093.

The related ClientHello / EncryptedExtensions / CertificateRequest
duplicate-extension gates (GAP-0145) are likewise implemented at
`src/tls13/messages/client_hello.zig:359-384`,
`src/tls13/messages/encrypted_extensions.zig:222-245`, and
`src/tls13/messages/certificate_request.zig:202-219`. NEWGAP-05 extended the
same raw-`u16` tracking (rejecting duplicate **unknown** extension types, not
just known ones) to the ServerHello (`supported_versions` / `pre_shared_key`)
and HelloRetryRequest parsers, which previously used a known-types-only
`EnumSet`. All parsers cap distinct types at 64 with `error.TooManyExtensions`
(APPSEC-04).

## Signature algorithm support (RFC 8446 §4.2.3, RFC 5280 §6)

`verifySignedData` (`src/x509.zig`) verifies signatures on certificates, CRLs and
OCSP responses for:

| Scheme | Certificate sig | CertificateVerify | Notes |
|--------|-----------------|-------------------|-------|
| Ed25519 | [x] | [x] | |
| ECDSA P-256 / SHA-256 | [x] | [x] | |
| ECDSA P-384 / SHA-384 | [x] | [x] | |
| RSA-PSS (rsae) SHA-256 | [x] | [x] | Certificate signatures also with SHA-384/512, and with a salt shorter than the digest except in the FIPS build. |
| RSA PKCS#1 v1.5 SHA-256/384/512 | [x] (NEWGAP-01) | [ ] by design | Cert sigs only; RFC 8446 §4.2.3 bans PKCS#1 v1.5 for the CertificateVerify handshake message, which is still rejected. |
| ECDSA P-521 / SHA-512 | [ ] out-of-scope | [ ] out-of-scope | NEWGAP-02: no constant-time P-521 primitive in the Zig 0.16 stdlib (`std.crypto` ships P-256/P-384 only). The enum value exists to parse legacy advertisements; it is not advertised by default (`Config.supported_signature_schemes` defaults to `[ed25519]`) and is rejected fail-closed (`error.UnsupportedSignatureScheme` in `sig.zig`; `verifyCertSig` returns `false`). |

## Out of scope: RFC 9001 §5.4 and §5.5

Decided 2026-12-22 (GAP-0142, GAP-0136). Both belong to the QUIC transport.

- **§5.4 (Header protection):** the library derives the header protection key
  (`key_schedule.deriveKeyIvHp`). The mask is computed from a sample of the
  protected packet and applied to its first byte and packet number, which only
  the transport has.
- **§5.5 (Retry integrity):** the tag is AES-128-GCM over a Retry
  pseudo-packet, with a key and nonce fixed by the RFC. It uses no TLS state.

The files `tests/rfc9001/section_5_4_header_protection.zig` and
`tests/rfc9001/section_5_5_retry_integrity.zig` are placeholders that say so;
they test nothing. See also "Scope" in `docs/ARCHITECTURE.md`.
