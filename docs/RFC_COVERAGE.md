# RFC Coverage Matrix

This document tracks which RFC sections are implemented, which are
conformance-tested, and which remain gaps. It is the canonical source
for "are we RFC 8446 / 9001 / 5280 compliant?".

A section is considered "tested" only when a named test case asserts the
MUST/SHOULD clauses of that section against production code. A test that
compares its own constants does not count. The tests are in `tests/rfc<NNNN>/`,
in `tests/security/` and next to the code in `src/`.

Legend:

- `[x]` -- implemented and covered by at least one test that calls the library
- `[p]` -- partially implemented or partially tested (see notes)
- `[ ]` -- gap: either unimplemented or untested
- `n/a` -- out of scope for this library (rationale below)

## RFC 8446 -- TLS 1.3

| Section | Clause                                   | Impl | Test |
|---------|------------------------------------------|------|------|
| 4.1.2   | ClientHello                              | [x]  | [x]  |
| 4.1.3   | ServerHello                              | [x]  | [x]  |
| 4.1.4   | HelloRetryRequest                        | [x]  | [x]  |
| 4.2     | Duplicate and unsolicited extensions     | [x]  | [x]  |
| 4.2.1   | SupportedVersions extension              | [x]  | [x]  |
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
| 4.4.2.1 | OCSP status and SCT extensions           | [p]  | [p]  |
| 4.4.3   | CertificateVerify                        | [x]  | [x]  |
| 4.4.4   | Finished                                 | [x]  | [x]  |
| 4.6.1   | NewSessionTicket                         | [p]  | [p]  |
| 4.6.2   | Post-handshake authentication            | [ ]  | [ ]  |
| 4.6.3   | KeyUpdate                                | [x]  | [x]  |
| 5       | Record layer                             | [x]  | [x]  |
| 6       | Alert protocol                           | [x]  | [x]  |
| 7       | Key schedule                             | [x]  | [x]  |
| 7.5     | Exporters                                | [x]  | [x]  |
| 8       | 0-RTT / anti-replay                      | [x]  | [x]  |
| B.4     | Cipher suite enum parity (QUAL-337)      | [x]  | [x]  |

## RFC 9001 -- TLS for QUIC

| Section | Clause                                   | Impl | Test |
|---------|------------------------------------------|------|------|
| 4       | Carrying TLS messages in QUIC            | [x]  | [x]  |
| 5.1     | Packet protection keys                   | [x]  | [x]  |
| 5.2     | Initial secrets                          | [x]  | [x]  |
| 5.3     | AEAD usage                               | [p]  | [x]  |
| 5.4     | Header protection                        | n/a  | n/a  |
| 5.8     | Retry integrity                          | n/a  | n/a  |
| 6       | Key updates                              | [p]  | [p]  |
| 8.1     | ALPN is mandatory                        | [p]  | [p]  |
| 8.2     | Transport parameters extension           | [x]  | [x]  |

RFC 9369 (QUIC v2): §3.3.1 (initial salt) and §3.3.2 (labels) are implemented in
`src/key_schedule.zig`. Version negotiation belongs to the transport.

## RFC 5280 -- X.509 PKIX

| Section | Clause                                   | Impl | Test |
|---------|------------------------------------------|------|------|
| 4.1     | Basic certificate fields                 | [p]  | [x]  |
| 4.2     | Refusal of unknown critical extensions   | [x]  | [x]  |
| 4.2.1.3 | KeyUsage extension                       | [x]  | [x]  |
| 4.2.1.6 | SubjectAltName extension                 | [x]  | [x]  |
| 4.2.1.9 | BasicConstraints extension               | [x]  | [x]  |
| 4.2.1.10| NameConstraints extension                | [x]  | [x]  |
| 4.2.1.11| PolicyConstraints extension              | [p]  | [p]  |
| 4.2.1.12| ExtKeyUsage extension                    | [x]  | [x]  |
| 5       | CRL processing                           | [p]  | [p]  |
| 6       | Certification path validation            | [x]  | [x]  |

Notes on `[p]` rows:

- **RFC 8446 §4.6.1:** `src/tls13/messages.zig` builds and parses the message,
  and a client delivers it through `on_session_ticket`. A server `Context` does
  not send tickets itself; the application builds and sends them. A server
  applies the limit of seven days on `ticket_lifetime` when it selects a ticket
  that `on_ticket_info` describes, for 1-RTT resumption as well as for early
  data. Without that callback, `on_ticket_lookup` has to apply it. The limit is
  not checked when the message is built or parsed, and the extensions of the
  message, such as `max_early_data_size`, reach the application unparsed.
- **RFC 8446 §4.4.2.1:** a stapled OCSP response is verified, except that one
  which identifies the certificate by SHA-1 counts as absent. SCTs from the TLS
  extension and from the OCSP response are verified against
  `Config.trusted_ct_logs`. SCTs embedded in the certificate are not supported.
- **RFC 8446 §4.6.2:** `Config.post_handshake_auth` only makes a client tolerate
  the request. The client does not send the extension and does not answer.
- **RFC 8446 §8** is `[x]` because a server records ClientHellos (§8.2) and
  checks the age of tickets (§8.3). It does not limit a ticket to one use
  (§8.1): `TicketState` in `src/zero_rtt.zig` is only a type.
- **RFC 9001 §5.3:** the library has the AEAD ciphers and their limits
  (`record.AeadCipher`). Protecting QUIC packets belongs to the transport.
- **RFC 9001 §6:** the library derives the next secret and refuses a TLS
  KeyUpdate message in `.quic` mode. The Key Phase bit and the timing are the
  transport's.
- **RFC 9001 §8.1:** ALPN is negotiated and enforced if at least one side
  configures it. If neither does, the handshake goes on without a protocol.
- **RFC 5280 §4.1:** the version number is not evaluated, and serial numbers that
  §4.1.2.2 forbids to CAs (zero, negative, longer than 20 octets) are accepted.
- **RFC 5280 §4.2.1.11:** certificate policies are not evaluated. A chain in
  which `requireExplicitPolicy` takes effect is refused.
- **RFC 5280 §5:** with `Config.crls_der` the handshake checks the peer's leaf
  certificate against CRLs that the application supplies. Intermediates, delta
  and partitioned CRLs, and fetching are not supported.

## Other RFCs

| RFC  | Topic                              | Support |
|------|------------------------------------|---------|
| 6066 | SNI, status_request                | SNI is sent and parsed; staples are requested by clients only |
| 6960 | OCSP                               | Stapled responses only; no queries |
| 6962 | Certificate Transparency           | SCT signatures (x509_entry); no embedded SCTs |
| 7301 | ALPN                               | Yes |
| 7633 | TLS feature extension (must-staple)| Enforced by a client that requested a staple |

## Follow-up

Sections marked `[ ]` or `[p]` are planned for the RFC test coverage
epic (see GAP-0119 / GAP-0120 / GAP-0121). Each gap should add one
test file under `tests/rfc<NNNN>/section_<clause>_<topic>.zig` and be
registered in `build.zig`.

## Resolved hardening cross-refs

These rows are marked `[x]` for impl/test on the matrix. The
duplicate-extension hardening sub-findings previously tracked here are
now **implemented and closed** (landed in commit `b2e58ac`, GAP-0145):

- **RFC 8446 §4.4.2 (Certificate)** — GAP-0143 (#339): **RESOLVED.**
  Per-entry duplicate-extension gate now present on the Certificate-entry
  extension loop (`status_request` / `signed_certificate_timestamp`) in
  `src/tls13/messages/certificate.zig` — a fixed-size raw-`u16`
  `seen_extensions` list returns `error.DuplicateExtension`.
  Twin of SEC-092 (closed). Cross-ref::SEC-094.
- **RFC 8446 §4.2 (HRR extensions)** — GAP-0144 (#336): **RESOLVED.**
  Duplicate-extension gate now present on `parseHelloRetryRequest`'s
  cookie / key_share loop in `src/tls13/context/hello_retry.zig`
  (rejects with `HandshakeError.DuplicateExtension`). Tested in
  `tests/security/gap0144_hrr_dup_ext.zig`. Cross-ref::SEC-093.

The related ClientHello / EncryptedExtensions / CertificateRequest
duplicate-extension gates (GAP-0145) are likewise implemented in
`client_hello.zig`, `encrypted_extensions.zig` and `certificate_request.zig` in
`src/tls13/messages/`. NEWGAP-05 extended the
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
| ECDSA P-256 / SHA-256 | [x] | [x] | Certificate signatures also with SHA-384/512. |
| ECDSA P-384 / SHA-384 | [x] | [x] | Certificate signatures also with SHA-256/512. |
| RSA-PSS (rsae) SHA-256 | [x] | [x] | Certificate signatures also with SHA-384/512, and with a salt shorter than the digest except in the FIPS build. |
| RSA PKCS#1 v1.5 SHA-256/384/512 | [x] (NEWGAP-01) | [ ] by design | Cert sigs only; RFC 8446 §4.2.3 bans PKCS#1 v1.5 for the CertificateVerify handshake message, which is still rejected. |
| ML-DSA-44/65/87 | FIPS build only | [ ] | The handshake does not negotiate ML-DSA. See [FIPS.md](FIPS.md). |
| ECDSA P-521 / SHA-512 | [ ] out-of-scope | [ ] out-of-scope | NEWGAP-02: no constant-time P-521 primitive in the Zig 0.16 stdlib (`std.crypto` ships P-256/P-384 only). The enum value exists to parse legacy advertisements; it is not advertised by default (`Config.supported_signature_schemes` defaults to `[ed25519]`) and is rejected fail-closed (`error.UnsupportedSignatureScheme` in `sig.zig`; `verifyCertSig` returns `false`). |

## Out of scope: RFC 9001 §5.4 and §5.8

Decided 2026-12-22 (GAP-0142, GAP-0136). Both belong to the QUIC transport.

- **§5.4 (Header protection):** the library derives the header protection key
  (`key_schedule.deriveKeyIvHp`). The mask is computed from a sample of the
  protected packet and applied to its first byte and packet number, which only
  the transport has.
- **§5.8 (Retry integrity):** the tag is AES-128-GCM over a Retry
  pseudo-packet, with a key and nonce fixed by the RFC. It uses no TLS state.

See also "Scope" in `docs/ARCHITECTURE.md`.
