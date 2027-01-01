# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.32] - 2027-01-01

### Dependencies

- fips v0.1.5, which `-Dfips=true` needs for RSA-PSS salt verification.

### Security

- Over QUIC, a TLS KeyUpdate from the peer ends the connection, and
  `sendKeyUpdate` fails with `UnexpectedMessage` (RFC 9001 section 6).
- Handshake data left over when the peer changes keys is an error.
- A client refuses an ALPN protocol it did not offer. A server refuses
  malformed `server_name`, `signature_algorithms` and ALPN lists in a
  ClientHello instead of ignoring them.
- Every error alert from the peer is fatal, whatever its level.
- A server looks up at most 16 of the PSK identities a client offers.
- With `-Dfips=true`, RSA keys above 4096 bits are refused, as in the standard
  build. A peer could use larger ones to make verification expensive.
- `AeadCipher` stops working after `wipe()` and past its integrity limit: seal
  and open fail with `AeadLimitExceeded`. A wiped cipher used an all-zero key.
- Key schedule and handshake secrets, including `finished_key`, no longer stay
  behind on the stack.
- An OCSP response without nextUpdate expires 24 hours after thisUpdate. It
  never did, so one saved before a revocation could be stapled forever.
- "Revoked" in any entry of an OCSP response for the certificate counts, and a
  responder certificate must name the issuer.
- CRL checks fail closed: malformed and partial CRLs are refused instead of
  hiding revoked certificates. A CRL of another issuer is skipped without
  reading its entries, so an error in one of them does not matter.
- A server whose `on_handshake_metadata` callback called
  `setTransportParameters` sent freed memory to the client.
- A shared `AntiReplayWindowSized` as anti-replay store forgets by count: after
  enough other connections, or a restart, a recorded 0-RTT hello was accepted
  again. Use the new `AntiReplayStore`, which refuses 0-RTT instead.
- Over QUIC, both sides must agree on ALPN if either uses it (RFC 9001 section
  8.1). A client accepted a server that selected no protocol, and a server
  without protocols ignored those the client offered.
- A client refuses its PSK together with a cipher suite of another hash.
- The handshake secret is wiped when the handshake ends: on a server with the
  client's Finished, on a client when its own Finished is sent.
- A server keeps at most 64 ALPN names of a ClientHello.
- A client refuses an extension it did not ask for in ServerHello,
  HelloRetryRequest, EncryptedExtensions and Certificate with
  `UnsolicitedExtension`, and a known one in the wrong message with
  `ForbiddenExtension` (RFC 8446 section 4.2). It ignored them. The server checks
  a client's Certificate the same way.
- A client checks the server's QUIC transport parameters, as a server does the
  client's: `InvalidTransportParameters`.
- In `.tls` mode a peer that sends QUIC transport parameters is refused with
  `UnsolicitedExtension` (RFC 9001 section 8.2), and a client no longer sends
  its own. Both sides must use the same `transport_mode`.
- Documentation: what to store with a ticket. A resumed handshake checks no
  certificate, so a client that uses a ticket for another server name can be
  deceived by whoever issued it. See "Ticket PSK" in docs/API.md.
- Documentation: the Redis example for `PersistentAntiReplayStore` accepted
  replays after Redis was restarted or had not answered. If you copied it,
  replace it.

#### Certificate validation

Each of these can refuse a peer that was accepted before:

- RSA keys must have 2048 to 4096 bits to verify any signature. The standard
  build accepted 1024 bits on certificates, CRLs, OCSP responses, SCTs and in
  the handshake. A trust anchor with a shorter key can no longer issue anything.
- An empty `Config.trusted_ca_der` trusts nothing. It meant the process-wide
  trust store; use null for that.
- With `Config.trusted_ca_der`, the path must end in one of the listed
  certificates. Any certificate with the key of a listed one was trusted, so a
  listed sub-CA could sign itself under another name and escape its name
  constraints and those of its root.
- A self-signed peer must send the listed certificate itself. If it renews its
  certificate, even with the same key, add the new one to `trusted_ca_der`
  before the peer starts to use it, and remove the old one afterwards.
- Name constraints also cover names with a trailing dot, which match no server
  name, and IPv4-mapped IPv6 addresses, which must be allowed as IPv4 too.
- A BIT STRING whose unused bits are not zero is malformed. In a key usage they
  counted as granted.
- An IP address as server name must be in an iPAddress SAN. DNS names and the
  CN no longer match it; `*.0.2.1` matched 192.0.2.1.
- The CN is used only if the certificate has no SAN extension at all.
- Each certificate's issuer must be the next one's subject. Names compare by
  RFC 5280 section 7.1, ignoring ASCII case, extra spaces and the string type,
  also for trust anchors.
- Name constraints cover IP addresses, directory names, wildcard names and every
  SAN entry. A sub-CA cannot widen them. A name of a constrained form that is
  not evaluated, such as an email address, is refused.
- The work of checking name constraints is limited by the length of the names,
  not only by their number (`NameConstraintsTooComplex`). About a hundred
  ordinary host names against 450 subtrees fit. Every name costs something, even
  if no constraint has its form. Under name constraints, a DNS
  name over 253 bytes is refused.
- Two certificate names over 4096 bytes match only if they are byte for byte the
  same.
- At most 16 SCT signatures are checked in a handshake; more SCTs from trusted
  logs do not count.
- The peer's CertificateVerify is checked before its OCSP response, its SCTs and
  the CRLs. If several are wrong, the error is now `InvalidSignature`, and
  `on_sct_list` is called only for a server that has the certificate's key.
- Chain signatures are checked from the trust anchor down, and not at all if the
  anchor is not trusted. A chain with several defects can fail with another
  error than before, such as `UntrustedRoot` instead of `BadSignature`.
- An intermediate's extended key usage limits what it can issue, and the root's
  path length is enforced. Self-issued CAs do not count toward a path length.
- `requireExplicitPolicy` is refused (`ExplicitPolicyUnsupported`), because the
  policy tree is not computed. So are policy mappings to or from anyPolicy
  (`InvalidPolicyMapping`).
- An RSA-PSS signature whose parameters are missing, malformed or name something
  other than what was signed is refused. The parameters were ignored.
- A certificate or CRL whose inner and outer signature algorithms differ does
  not parse, nor does a certificate with a malformed extension that the library
  reads or without a readable signature.
- In FIPS mode an ML-DSA issuer key must hold a key of that algorithm.

### Changed

- **Builds with `-Dfips=true` need the shared OpenSSL libraries** (`libcrypto` and
  `libssl` as `.so`, `.dylib` or `.dll`). They used to link a static
  `libcrypto.a` if that was found first, which could differ from the validated
  provider module. If the prefix in `-Dopenssl_path` holds only static libraries, the
  build now fails; build OpenSSL with `enable-fips shared`. The shared libraries
  must also be present where the program runs.
- New errors. An exhaustive `switch` over these sets no longer compiles until it
  handles them:
  - `HandshakeError`: `UnsolicitedExtension`, `CertificateRevoked`,
    `CrlValidationFailed`, `SctVerificationFailed` and `NoSharedGroup`.
  - Functions of `record.AeadCipher`: `CryptoBackendFailure`. It is in the set in
    every build, but only a FIPS provider can cause it.
  - `ocsp.OcspError` and `ocsp.ComputeDigestError`: `DigestFailed`.
  - `ocsp.OcspError`: `Sha1CertId` and `OutOfMemory`.
  - `crl.CheckError`: `CrlIssuerNotAuthorized` and `CrlUnsupported`.
  - `sct.SctError`: `OutOfMemory`.
- `x509.parseCertSignature` also returns `algo`, the whole AlgorithmIdentifier.
- Two promises for later versions: the mapping from errors to alerts
  (`alert.fromHandshakeError`) stays public, and the callback
  `on_ticket_info` stays optional.
- Decoding transport parameters fails if one appears twice or if bytes follow an
  integer value (RFC 9000 section 7.4).
- Encoding and decoding transport parameters fails if `initial_max_streams_bidi`
  or `initial_max_streams_uni` is above 2^60 (RFC 9000 section 18.2).
- A parsed ClientHello keeps the first 16 PSK identities and binders, the only
  ones a server uses. It copied all, up to 0.7 MB for one message. The rest are
  still checked. `binders_len` in `tls13_full.PreSharedKey` and
  `ClientHelloPreSharedKeyView` counts the binders of all. It has no default, so
  code that builds one of these structs itself must set it.
- A ClientHello with bytes after the binders inside `pre_shared_key` is refused
  with `TooShort` (alert `decode_error`). It failed later, at the binder.
- An ECDSA private key must be a complete PKCS#8 or SEC1 structure and name the
  curve of the scheme (SEC1 may leave it out). Until now, the default build
  signed with the 32 bytes after the first `04 20` it found when it could not
  parse a P-256 key, for example with the seed of an Ed25519 key. The peer
  refused that signature. After the key only what the format allows may follow:
  curve and public key in SEC1; attributes and, in version 1, a public key in
  PKCS#8. The FIPS build no longer depends on which of these OpenSSL accepts, and
  does not compare that public key with the private one. Keys that GnuTLS wrote
  with a zero byte before the private value now work in the default build too.
- An endpoint whose own private key is malformed, or of another type or curve
  than its certificate, fails with `BadKey` and the alert `internal_error` in
  every build. The error was often one of the DER decoder, and the alert
  `decode_error` blamed the peer. `sig.signCertificateVerify` returns the same
  error to a direct caller.
- A CertificateVerify whose scheme does not fit the certificate's key fails with
  `InvalidSignature` (alert `decrypt_error`) in the standard build too. It was
  `UnexpectedAlgorithm`, `UnsupportedCurve` or `InvalidEcPoint` with
  `internal_error`. `sig.verifyCertificateVerify` returns `false` for such a key
  to a direct caller, not an error.
- A malformed NewSessionTicket fails with the parser's error, such as
  `TrailingBytes`, and the alert `decode_error`. It was `UnexpectedMessage`.
- Ed25519 private keys may be PKCS#8 version 1, which also carries the public
  key (RFC 5958). Bytes after the key are refused.
- An OCSP response with a truncated `nextUpdate`, `certs` or hash algorithm is
  refused as `MalformedResponse`. The field was taken for a missing one.
- `sendKeyUpdate` fails with `UnexpectedMessage` until the handshake is complete.
  It worked from `on_secret_available`, before our Finished was sent.
- A client refuses handshake input until its ClientHello is queued.
- Parsed ClientHellos are logged at debug level, not as errors.
- An external PSK is used with SHA-256 unless the new `Config.external_psk_hash`
  says otherwise (RFC 8446 section 4.2.11). It used to take the hash of the
  negotiated or first configured cipher suite. **If you use an external PSK with
  a SHA-384 suite**, set `external_psk_hash = .sha384` on client and server.
  Otherwise the PSK is not used: the handshake needs a certificate or fails. A
  server uses the PSK only if the first suite it shares with the client has that
  hash.
- A client no longer offers a ticket whose hash fits none of its cipher suites.
- In `.quic` mode alerts are no longer queued for `pollCrypto`: a CRYPTO stream
  carries none (RFC 9001 section 4.8). The new `Context.sentAlert` returns the
  description for CONNECTION_CLOSE. **If you send the output of `pollCrypto` over
  something other than QUIC**, set `transport_mode = .tls` to keep the alerts.
- `localTransportParameters` and `metadataView` return the parameters from
  `Config` before they are sent, and on a client.
- An endpoint no longer tries to sign with a key it cannot use: ML-DSA, or P-384
  and RSA without `-Dfips=true`. A client then sends an empty Certificate; its
  handshake failed even if the server only asked for a certificate. A server
  fails with `NoSignatureScheme` instead of `Unsupported` or
  `UnexpectedAlgorithm`, and still resumes sessions.
- A server without a key exchange group in common with the client fails with the
  new `HandshakeError.NoSharedGroup` and the alert `handshake_failure`.
- Refused ClientHellos, refused 0-RTT and installed secrets are logged at debug
  level only, so that nobody can fill a server's log. Log the error of
  `processCrypto` if you need them.
- With `Config.resumption_cipher_suite` set, a client offers 0-RTT only if it
  still has that suite, and refuses a server that accepts 0-RTT with another.
- The TLS record helpers apply the limits of RFC 8446 section 5.
  `packInnerPlaintext` and `unpackInnerPlaintext` take up to 2^14 bytes of
  content, one more than before, and only the types `alert`, `handshake` and
  `application_data`. `encodePlaintext` takes up to 2^14 + 256 bytes for
  `application_data`. `decodePlaintext` refuses larger records and accepts any
  legacy version, so `LegacyVersion` is now a non-exhaustive enum.
- The client asks for a stapled OCSP response (`status_request`) with
  `require_ocsp` or `trusted_ct_logs`, and for SCTs
  (`signed_certificate_timestamp`) with `require_scts`, `trusted_ct_logs` or
  `on_sct_list`. It never asked before, so servers that follow the RFCs sent
  neither. Other ClientHellos do not change.
- A staple or SCT list that nobody asked for ends the handshake with
  `UnsolicitedExtension` (RFC 8446 section 4.2). Clients used to accept them
  without any of these settings. Servers refuse them from clients, because they
  never ask.
- A client that asked for a staple refuses a must-staple certificate without
  one (`MissingOcspResponse`).
- A staple that identifies the certificate only by a SHA-1 hash counts as no
  staple instead of an error, unless a staple is mandatory.
- A server accepts 0-RTT only with a persistent anti-replay store and an
  `on_ticket_info` callback. Without them it uses 1-RTT.
- Alerts sent before the Handshake keys exist go out at Initial.
- An answer to an extension the client did not send gets the alert
  `unsupported_extension` instead of `illegal_parameter`. For ALPN and early
  data the error is the new `HandshakeError.UnsolicitedExtension`.

### Removed

- **The parameter `salt_len` of `sig.rsa_pss_verify_sha256`.** It was ignored: the
  salt always had to have 32 bytes, as in TLS 1.3. Delete the argument. For
  another salt length use `x509.verifySignedData`.
- `key_schedule.HkdfSha256` and `key_schedule.HkdfSha384`, aliases of standard
  library types. Use `std.crypto.kdf.hkdf`, or `extractHash` and
  `expandLabelHash`, which honor `-Dfips=true`.

### Fixed

- A server resumes with a client that sends no `signature_algorithms`, or none
  the server supports: it needs no signature then. Without a PSK a missing
  extension is now `MissingSignatureAlgorithms` (alert `missing_extension`)
  instead of `NoSignatureScheme` (RFC 8446 section 9.2).
- The first alert is final. A later `sendCloseNotify` or `sendFatalAlert` replaced
  `sentAlert` and, in `.tls` mode, queued a second alert.
- In `.tls` mode, `sendCloseNotify` during a handshake queues its alert at the
  current level instead of Application, where no key exists yet. A server that
  fails after the client's Finished queues its alert at Application instead of
  Handshake.
- A server with `server_cert_der` but no `server_key_der` fails a full handshake
  with `MismatchedCertificateAndKey` (alert `internal_error`), before it answers.
  It was `UnexpectedMessage`, which blames the client.
- Out of memory during certificate validation is `OutOfMemory`, not
  `CertificateValidationFailed`, `OcspValidationFailed` or `SctParsingFailed`.
- A client that offered a ticket failed with `InvalidSignature` when the server
  declined it and chose a cipher suite with another hash than the client's
  first. Tickets from a SHA-384 connection only worked with a SHA-384 suite
  listed first.
- A server refused honest clients: in `.tls` mode those without ALPN, and in
  both modes those with a ticket of another hash or an empty key share list.
- OCSP responses signed by a delegated responder were always refused, and so
  was any staple when the server sent only its leaf certificate.
- A failed allocation while a ClientHello or a certificate was parsed leaked
  memory. This concerns applications whose allocator has a limit: a peer could
  use the leaks to exhaust it.
- Valid tickets were refused because their obfuscated age was read as an age.
- Accepted early data was never confirmed, limited or ended.
- The signature scheme now fits the key type of the configured certificate.
- Calling `sendKeyUpdate` from `on_secret_available` corrupted the outer call.
- The phase becomes `post_handshake` when the peer sends a message after the
  handshake.
- Running out of memory while a signature on a certificate, CRL, OCSP response or
  SCT is checked no longer counts as a bad signature: the check needs no memory
  from the allocator.
- `expandLabelHash` returns an error for more than 65535 bytes of output. It
  panicked, or used a wrong length in ReleaseFast.

These valid peers were refused:

- RSA-PSS signatures on certificates, CRLs and OCSP responses may use SHA-384 or
  SHA-512, or a salt shorter than the digest. SHA-1 and longer salts stay
  refused.
- Certificates with more than 32 subject alternative names (SEC-101).
- A server name with a trailing dot, such as `example.com.`.
- Chains whose CA encodes its name differently in its own certificate.
- With several trust anchors of the same name, the one that signed the chain is
  used, not the first.

### Added

- `Config.server_intermediates_der` and `Config.client_intermediates_der`: the
  intermediates to send after the own certificate. Until now only that one was
  sent, and peers that know only the root refused a certificate issued by an
  intermediate. An unusable list makes `Context.init` return the new
  `ConfigError.InvalidIntermediates`.
- `x509.verifySignedData`, `Certificate.sig_algo`, `Certificate.tls_feature` and
  `crl.CertificateList.algo`.
  Prefer `verifySignedData` to `verifyCertSig` and `verifySignatureWithSpki`,
  which see only the algorithm's OID and take RSA-PSS to mean SHA-256 with a
  32-byte salt.
- `Config.crls_der`: check the peer's leaf certificate against CRLs you supply
  (`CertificateRevoked`, `CrlValidationFailed`).
- `Config.trusted_ct_logs`: verify SCT signatures (`SctVerificationFailed`).
  SCTs embedded in a certificate do not count yet. Most public CAs deliver SCTs
  only that way, so `require_scts` refuses their servers.
- `on_ticket_info`, `TicketInfo`, `resumption_ticket_age_ms`,
  `recordEarlyData`, `Context.early_data` and `EarlyDataStatus`.
- `zero_rtt.AntiReplayStore` and `replay_period_ms`: an anti-replay store for
  all connections of a server.
- `ClientHello.key_share_empty`.
- `record.AeadCipher.initInPlace`: like `init`, without another copy of the key.
- `crl.requireNotRevoked`: the CRL check of the handshake.
- `sct.verify` with `sct.LogKey` and `sct.SignedEntry`, `ocsp.findSctList` and
  `ocsp.mustStaple`.
- `x509.namesMatch`, `x509.checkIpNameConstraints`,
  `x509.NameConstraints.deinit` and `sig.rsaKeySizeAccepted`.
- `Config.external_psk_hash`, `Config.resumption_cipher_suite`, and
  `Context.earlyDataCipherSuite`: the suite that protects early data.
- `Context.resumptionPsk`: the PSK of a ticket (RFC 8446 section 4.6.1). Until now
  an application could not compute it.
- `Context.sentAlert` and `HandshakeError.NoSharedGroup`.
- `zero_rtt.AntiReplayStore(N).initWithClock`, `record.max_ciphertext_fragment`,
  and `sig.canSign`.
- Internal, though public: `tls13.insecureModePermitted` (since 0.1.32),
  `tls13_full.sniHostName` and `x509.findIssuingAnchor`.

### Security

- Length checks on peer data no longer overflow. One malformed ClientHello from
  an unauthenticated peer (`server_name`, `signature_algorithms`, ALPN or
  `pre_shared_key` with a length near 2^16) panicked a server in Debug and
  ReleaseSafe, and was undefined behavior in ReleaseFast and ReleaseSmall.
  EncryptedExtensions, CertificateVerify, the SCT list of a Certificate and
  `record.decodePlaintext` had the same mistake; ReleaseFast accepted a
  CertificateVerify whose signature reached past the message.
- `verifyCookie` checks the MAC before it uses the timestamp. A client that
  answered a HelloRetryRequest with a forged timestamp panicked a server in
  Debug and ReleaseSafe, before authentication.
- A certificate extension is matched by its complete OID. 2.5.29.17.1, for
  example, counted as subjectAltName: each such copy leaked the previous one
  for the life of the allocator, before the peer was authenticated, and a
  critical one was accepted although it is unknown.
- A HelloRetryRequest cookie too large to echo fails the handshake with
  `ClientHelloTooLarge`. It panicked the client, or produced a ClientHello with
  a wrong length in ReleaseFast and ReleaseSmall.
- Handshake messages are accepted only in the order of RFC 8446 App. A. A
  client accepted a server Finished without Certificate or CertificateVerify,
  and an mTLS server accepted a client Certificate without CertificateVerify
  or a second Certificate after it, so a peer could complete without proving
  its identity. Separately, a client, and a server that requested a
  certificate, refuse a Finished from a peer that skipped authentication.
- A server installs the 0-RTT key only when it selected the first offered PSK
  and sent no HelloRetryRequest. Before, an unknown ticket installed a key
  derived from public values.
- `Config.allow_insecure` in a build without `-Dtls-insecure-testing=true`
  panics in `Context.init`. mTLS servers skipped client-certificate
  validation without reaching the SEC-077 gate.
- Closing from inside a callback ends the handshake there. Before, the
  remaining secrets were still delivered, later callbacks still ran and
  `processCrypto` returned success.
- A fatal alert, sent or received, wipes all secrets. `exportSecret`,
  `exportKeyingMaterial`, `sendKeyUpdate`, `installTrafficSecret`,
  `markLocalFinished` and `confirmPeerFinished` fail with `UnexpectedMessage`
  on a terminated context, including after `sendCloseNotify`.
- `processCrypto` called from a callback for the encryption level being
  processed fails with `ReentrantCall`. It could read moved or freed memory.
- RSA-PSS certificate signatures are verified over the raw TBSCertificate.
  They went through the CertificateVerify helper, whose 512-byte stack buffer
  any realistic certificate overran before trust was evaluated (memory
  corruption in ReleaseFast and ReleaseSmall, a panic otherwise). Genuine
  RSA-PSS certificates never verified. FIPS builds use another path and were
  not affected.
- An RSA-PSS issuer key whose modulus has 8k+1 bits is rejected. It tripped an
  assertion in `std.crypto` and aborted the process, before trust was
  evaluated.

### Fixed

- NewSessionTicket and KeyUpdate are no longer added to the handshake
  transcript. A client that passed one on from `on_secret_available` or
  `on_peer_finished` sent a Finished that the server rejected.
- `sig.parseRsaSpki` no longer leaks the modulus when the exponent is malformed.
- `lib.version` matches the package version; it was still 0.1.7.

### Added

- `Config.require_client_cert`: refuse a client that answers a
  CertificateRequest with an empty Certificate (alert `certificate_required`).
- `Context.peer_authentication`: how the peer proved its identity
  (`tls13.PeerAuthentication`).
- `HandshakeError.ClientCertificateRequired`, `ConnectionClosed` and
  `ReentrantCall`, and `ConfigError.ClientCertificateNotRequested` from
  `Context.init`. An exhaustive `switch` over these errors no longer compiles
  until it handles them.

### Changed

- Every `processCrypto` error is terminal: secrets are wiped, the phase is
  `.terminated`, one fatal alert is queued, and `handshakeComplete()` returns
  false. This includes errors returned by callbacks.
- A server that selects a PSK no longer sends CertificateRequest, Certificate
  or CertificateVerify, and a client refuses them (RFC 8446 §4.3.2). Clients
  from this release cannot resume with a server from an earlier release that
  has a certificate configured or sets `request_client_cert`: it sends those
  messages in PSK handshakes too. Upgrade servers first.
- A caller must not pass the same handshake bytes to `processCrypto` twice. A
  repeat was already an error, but it now also wipes the secrets of a completed
  handshake. `quic` 0.1.60 and earlier can repeat bytes after a failed send:
  move to this release together with a `quic` release that requires it.
- A resumed mTLS session has no client certificate: on the server
  `peer_cert_chain` is null and `peer_authentication` is `.psk`. Keep the
  client's identity with the ticket if you need it.
- Out-of-order messages fail with `UnexpectedMessage` before they are parsed.
  A second ClientHello no longer gives `DuplicateClientHello`, and a
  CertificateVerify before Certificate no longer gives `MissingCertificate`.
- An unknown handshake type (`UnknownHandshakeType`) and EndOfEarlyData over QUIC
  (`ProtocolViolation`) give the alert `unexpected_message` instead of
  `internal_error`.
- `processCrypto` returns `HandshakeError.ConnectionClosed` when a callback
  closed the connection.
- After an error during the handshake, `pollCrypto` returns only the alert;
  unsent handshake messages are dropped. If they include a ClientHello or
  ServerHello, the alert is queued at Initial instead of Handshake.
- `sig.verifyCertificateVerify` and `sig.signCertificateVerify` return
  `error.InvalidLength` for a transcript hash over 64 bytes or a context over
  255 bytes.
- `startClientHandshake` returns `error.MismatchedCertificateAndKey` when only
  one of `client_cert_der` / `client_key_der` is set.

## [0.1.31] - 2026-12-21

### Changed

- Align thread-pool v0.2.12 for Geode (SONNY-6477).

## [0.1.30] - 2026-12-18

### Fixed

- The client now sends server_name (SNI, RFC 6066 §3) from
  `Config.server_name` in the first ClientHello and again after a
  HelloRetryRequest. The build handler was a no-op, so a server that picks
  its certificate by SNI served its default one and real WebPKI handshakes
  failed validation. IP literals are never sent, and a trailing dot is
  dropped (SONNY-7881).
- Validation pinned to `trusted_ca_der` now ends the path at a presented
  certificate that carries an anchor's subject and key. A server's root
  sent cross-signed by an older root (Let's Encrypt Root YR by ISRG Root X1,
  GTS Root R4 by GlobalSign) was checked against its own key, so pinning
  the self-signed root rejected the chain (SONNY-7881).
- The inline tests in `src/tls13/context/cert_handlers.zig` now run; no test
  binary reached them before.

## [0.1.29] - 2026-12-14

### Changed

- Publish the existing FIPS v0.1.4 dependency pin for the SONNY-6477
  dependency convergence; no TLS API changes.

## [0.1.28] - 2026-11-15

### Changed

- Converge on thread-pool v0.2.11, clearing the v0.2.9 vs v0.2.11 diamond
  in the otel dependency tree (SONNY-6630).

## [0.1.27] - 2026-11-13

### Fixed

- HKDF-Expand-Label wiped its whole 514-byte label buffer on every call
  since 0.1.26 (it was 128 bytes before), a 22% throughput loss measured
  by the quic performance gate. It now wipes only the bytes it wrote
  (SONNY-6457).

## [0.1.26] - 2026-11-13

### Security

- A server that rejected a client's certificate (mTLS: chain validation or
  CertificateVerify signature failed) freed the stored CertificateVerify
  signature but kept `peer_cert_verify_sig` pointing at it, so
  `Context.deinit` freed it a second time: a double free any client could
  trigger against a server with `request_client_cert`, and a non-null
  `peer_cert_verify_sig` after a failed verification. The field is now
  cleared on failure, as the server-certificate path already did
  (SONNY-6457).

### Fixed

- `Config.trusted_ca_der` also applies on the server, to client
  certificates (mTLS): a server that lists the CAs it trusts there trusts
  only them and completes a client chain sent without its CA
  (`cert_handlers.validateClientChainAndLeaf`, `.client_auth` EKU). It
  used to validate the chain as sent against the process-global trust
  store, so a client leaf signed by a trusted CA but sent alone was
  rejected. Without `trusted_ca_der` the server behaves as before.
- Chain completion from `trusted_ca_der` appends the anchors that issued
  the presented chain (subject/issuer match) instead of every anchor the
  peer did not send, so listing several unrelated anchors no longer makes
  the chain walk fail (SONNY-6457).
- HKDF-Expand-Label accepts every label and context RFC 8446 §7.1 allows
  (`"tls13 " + label` up to 255 bytes, so a label of up to 249 bytes, and a
  context of up to 255). The HkdfLabel was built in a fixed 128-byte buffer,
  so `expandLabelHash` and `Context.exportKeyingMaterial` / `exportSecret`
  failed with `error.BufferTooSmall` for a label longer than 115 bytes.
  Longer labels or contexts now fail with `error.LabelTooLong` /
  `error.ContextTooLong` instead of being truncated (SONNY-6457).

## [0.1.25] - 2026-11-12

### Fixed

- `Context.exportSecret` now computes the RFC 8446 §7.5 exporter, so the
  client and the server of one connection export the same value. It used to
  run Derive-Secret over the label and each side's own transcript hash
  (client: through its CertificateVerify, server: through server Finished),
  so the two ends disagreed, and it zero-filled output past the hash length.
  Requests longer than 255 * Hash.length now fail with
  `error.ExporterLengthTooLarge` (SONNY-6448).

### Added

- `Context.exportKeyingMaterial(label, context, out)`: the RFC 8446 §7.5
  exporter with a context value. `exportSecret(label, out)` is the
  empty-context form (SONNY-6448).

## [0.1.22] - 2026-10-11

### Fixed

- FIPS hybrid key exchange completes end to end. ClientHello key shares are
  exported, and peer shares imported, through the fips seam's provider-backed
  KEM public-key API (SONNY-4794).
- The FIPS provider pin and the strict TLS policy are aligned (SONNY-4779).

### Changed

- fips v0.1.3 (the first release with the KEM public-key wire API) and
  thread-pool v0.2.8. Replaces the interim pin to an unreleased fips branch
  commit.
- MR pipelines run the full TLS verification again (SONNY-4786). Pre-commit
  tool hooks isolate Git state (SONNY-4778).
- CI: create GitLab Releases with the job token.

## [0.1.21] - 2026-09-12

### Changed

- Converge thread_pool v0.2.7, fips v0.1.1, protobuf v0.1.5 (GAP-0838 diamond sync).

## [0.2.0] - 2026-04-27

### Removed (BREAKING)
- `src/parallel.zig` and the `pub const parallel = @import("parallel")` re-export on the `ztls` root module are gone. The thread-pool-backed batch helpers (`parallelCertificateValidate`, `parallelSignatureVerify`, `parallelAeadSeal`, `parallelKeyDerive`, plus `getPool` / `deinitPool`) are no longer part of the public API. Callers that need parallelism should drive batches against the per-op primitives in `sig`, `x509`, and `record`. The upstream `thread_pool` package remains available; only the `parallel` wrapper is removed (PERF-237b, GAP-0131).
- `tests/fuzz/rsa_pss_verify.zig` differential against `parallel.verifyRsaPssWithHash` is now a self-comparison against `sig.rsaPssVerifyGeneric`. Output is functionally equivalent (the prior wrapper delegated to the same generic helper) but the public hook is gone.
- `build.zig` no longer registers the `parallel` module; the `bench-threadpool` step still works because it depends only on the upstream `thread_pool` package.

### Migration
- Replace `ztls.parallel.verifyRsaPssWithHash(Sha256, in, alloc)` with `ztls.sig.rsaPssVerifyGeneric(Sha256, spki, msg, sig, alloc)` (single-shot) or hand-roll a thread pool driver around the same call.
- Replace `ztls.parallel.parallelCertificateValidate` with serial `ztls.x509.validateChain` calls or your own pool driver.
- `getPool` / `deinitPool` callers should remove the calls; there is no global pool to free anymore.

## [0.1.2] - 2026-04-21

### Removed (BREAKING)

- `tls13.Engine`, `TicketStore`, `TicketEntry`, `encodeMinimalClientHello` and
  `encodeMinimalServerHello`. Use `tls13.Context`; see
  `docs/ENGINE_TO_CONTEXT_MIGRATION.md`.

## [0.1.1] - 2026-04-27

### Security
- RNG fail-closed via new `src/entropy.zig` helper using `std.Io.randomSecure` + panic on `error.EntropyUnavailable`; 9 `std.os.linux.getrandom` sites in `src/tls13/context.zig` migrated. Also eliminates the Linux-only `getrandom` hardwiring (SEC-074, SEC-081).
- X.509 unknown critical extensions now rejected per RFC 5280 §4.2 — `parseExtensionsBlock` parses the BOOLEAN criticality flag and returns `error.UnknownCriticalExtension` on critical+unknown OIDs (SEC-075).
- OID matching canonicalized across OCSP and ECDSA/RSA SPKI parsers — new `asn1.oidEqual` helper replaces 11 suffix-match sites that previously accepted prefix-attack encodings (SEC-076).
- `x509.validateChainEx` / `validateChainReturnParsed` / `Config.allow_insecure` replaced raw `bool` with `x509.InsecureValidation` sentinel enum; the insecure variant requires `-Dtls-insecure-testing=true` build flag and panics otherwise (SEC-077).
- `Config.persistent_anti_replay_store` wired into 0-RTT accept path with fail-closed semantics (backend errors fall back to 1-RTT). Closes cross-connection and cross-restart replay windows for multi-server deployments (SEC-065/085).

### Added
- `Context.deliverAlert(level, payload)` decodes inbound TLS alert bytes, populates `HandshakeFlags.alert`, invokes the new `Callbacks.on_alert` hook, and terminates on fatal alerts (GAP-0133).
- `Context.sendCloseNotify()`, `Context.sendFatalAlert(desc)`, `sendInternalError()`, `sendHandshakeFailure()` write 2-byte alert payloads to the outbound stream at the current encryption level and transition the Context to `.terminated` (GAP-0134).
- New `HandshakePhase.terminated` variant for post-alert lifecycle.
- CI job `test-insecure-flag` exercises `zig build test -Dtls-insecure-testing=true` to cover both flag states.
- CI job `no-raw-getrandom` regression guard greps `src/` for re-introduction of raw `std.os.linux.getrandom` (SEC-074 structural guard).

### Changed
- `src/tls13.zig` 239-LOC compat shim removed; `build.zig` module `tls13` now roots at `src/tls13/mod.zig`. `cookie_mod` re-export ported to the canonical barrel (QUAL-358).
- `handleCertificateVerify` decomposed from 163 LOC monolith into a ~50-LOC orchestrator plus 3 per-concern validators in `src/tls13/context/cert_handlers.zig` (`validateChainAndLeaf`, `validateOcspStaple`, `validateSctList`); semantic behavior unchanged (oracle test byte-identical) (QUAL-357).
- Minimum supported Zig version raised to 0.16.0 (stdlib APIs used by the bench harness were removed after 0.15.x).
- Removed the `flake.nix` / `flake.lock` Nix derivation (it referenced a `nix/quic.nix` that was never committed; consumers build via `zig build` directly).

### Documented
- ADR-0002 — ECDSA-P256 performance strategy. `nistz256` port deferred; FFI to libcrypto rejected as zero-deps violation; guidance-first approach for P-256 workloads. `docs/RUNBOOK.md` §Performance and `README.md` performance note updated to flag the P-256 2-3 ms range vs the <2 ms Ed25519/RSA-2048 SLO (PERF-229).
- `docs/RUNBOOK.md` §0-RTT deployment (SEC-065): multi-server / load-balanced deployments MUST configure `Config.persistent_anti_replay_store`.
- `docs/API.md` §Alert protocol: inbound dispatch and outbound API usage (GAP-0133/0134).

## [0.1.0] - 2026-01-24

This release marks the initial open source release of ztls under the Apache-2.0 license.

### Added
- Merge request template for contributions
- Issue templates for bug reports, features, and questions

#### Core TLS 1.3 Implementation
- Complete TLS 1.3 handshake state machine (RFC 8446)
- HKDF-based key schedule implementation (RFC 8446 Section 7, RFC 9001 Section 5.1)
- AEAD record protection with AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305
- Alert protocol implementation
- 0-RTT anti-replay support

#### QUIC Integration
- Native QUIC-TLS support (RFC 9001)
- QUIC transport parameter handling
- Server transport parameter extraction from ClientHello
- QUIC extension interfaces

#### Certificate Handling
- X.509 certificate parsing and validation
- ASN.1 DER decoder
- SNI matching and validity checks
- Signature verification for ECDSA (P-256, P-384), RSA-PSS, and Ed25519

#### Testing Infrastructure
- 262 unit tests with RFC subsection references
- 148 RFC compliance tests (TLS 1.3, QUIC-TLS, X.509)
- 13 official RFC test vectors from RFC 8446 and RFC 9001 appendices
- 430 conformance tests for BoringSSL and OpenSSL parity
- Performance benchmarks (latency <2ms, memory <100KB)
- Security testing including fuzzing and input validation

#### Build System
- Makefile with convenient targets (build, test, dev, clean)
- build.zig for native Zig builds
- Support for Zig 0.15.1

#### CI/CD
- GitLab CI configuration with DevNW CI/CD Catalog
- Multi-platform builds (Linux, macOS, Windows)
- Security scanning (SAST, Dependency Scanning, Secret Detection)
- SBOM generation
- OpenSSL conformance test stage

#### Documentation
- Comprehensive README with usage examples
- BUILD_SYSTEM.md for build system documentation
- CONFORMANCE_TESTS.md for compatibility test documentation
- CLAUDE.md for AI assistance context
- RFC section citations throughout the codebase

### Fixed
- Updated gitleaks allowlist for false positives
- TLS 1.3 early secret derivation (RFC 8446 Section 7.1)
- Master secret derivation using empty slice instead of zero bytes
- Use Hash("") instead of empty slice for 'derived' secret context
- Crypto buffer data preservation when consuming
- Various memory leaks in OpenSSL conformance tests
- Windows CI compatibility issues
- Zig formatting compliance

### Changed
- Updated CI catalog components to v1.7.1
- Removed 'zig' prefix from library name (now `ztls`)
- Prepared repository for open source release
- Migrated to more stdlib implementations where possible

---

## Version History Summary

The project evolved through several development phases:

1. **Initial Implementation** - Core TLS 1.3 state machine and key schedule
2. **QUIC Extensions** - Native QUIC transport integration
3. **Conformance Testing** - BoringSSL and OpenSSL compatibility
4. **Modularization** - Code restructuring across 5 phases
5. **RFC Compliance** - Gap analysis and full RFC 8446/9001 coverage
6. **Open Source Release** - Apache-2.0 licensing and public documentation

[Unreleased]: https://gitlab.com/devnw/zig/tls/-/compare/v0.1.32...main
[0.1.32]: https://gitlab.com/devnw/zig/tls/-/tags/v0.1.32
[0.1.0]: https://gitlab.com/devnw/zig/tls/-/releases/v0.1.0
