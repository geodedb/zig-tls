# API Reference

This document provides an overview of the ztls API. The doc comments in the source hold the full details.

## Quick Reference

### Main Module: `ztls`

```zig
const ztls = @import("ztls");
```

## Core Types

### Context

Main TLS 1.3 connection state machine.

```zig
var ctx = try ztls.Context.init(config, callbacks);
defer ctx.deinit();

// Process incoming CRYPTO frame
try ctx.processCrypto(.Handshake, crypto_data);

// Take outgoing CRYPTO data, one encryption level at a time
const out = ctx.pollCrypto(allocator, .Handshake) catch |err| switch (err) {
    error.NothingToRead => return, // nothing queued at this level
    else => return err,
};
defer allocator.free(out);
try quic.sendCryptoFrame(.Handshake, out);
```

A client first calls `ctx.startClientHandshake()`, which queues the ClientHello
at the Initial level.

### Config

TLS 1.3 configuration parameters.

| Field | Type | Description |
|-------|------|-------------|
| `allocator` | `std.mem.Allocator` | Memory allocator for buffers |
| `role` | `Role` | `.Client` or `.Server` |
| `supported_cipher_suites` | `[]const CipherSuite` | Cipher suite preferences |
| `supported_groups` | `[]const NamedGroup` | Default `x25519`, the only group the default build accepts. `-Dfips=true`: `x25519_mlkem768`. `Context.init` rejects any other group with `UnsupportedKeyShareGroup` |
| `supported_signature_schemes` | `[]const SignatureScheme` | Accepted from the peer and used for signing; default `ed25519` only. See [Signing keys](#signing-keys) |
| `alpn_protocols` | `?[]const []const u8` | ALPN protocol list |
| `quic_transport_parameters` | `?[]const u8` | QUIC transport params |
| `transport_mode` | `TransportMode` | `.quic` (default) or `.tls`; see [Plain TLS](#plain-tls-over-tcp) |
| `server_name` | `?[]const u8` | Client: hostname or IP address the server certificate must match. A hostname is also sent as SNI. Without it a server certificate is refused with `MissingServerName` |
| `trusted_ca_der` | `?[]const []const u8` | Trust anchors for this connection, instead of the global [trust store](#trust-store) |
| `server_cert_der` | `?[]const u8` | DER certificate (server) |
| `server_intermediates_der` | `?[]const []const u8` | Server: DER intermediates to send after `server_cert_der`; see [Intermediate certificates](#intermediate-certificates) |
| `server_key_der` | `?[]const u8` | DER private key (server), PKCS#8 or for ECDSA also SEC1; see [Signing keys](#signing-keys) |
| `allow_insecure` | `x509.InsecureValidation` | Default `.secure`. `.testing_only_i_know_what_i_am_doing` skips certificate validation and needs a `-Dtls-insecure-testing=true` build |
| `enable_early_data` | `bool` | Allow 0-RTT, on both sides; see [0-RTT](#0-rtt) |
| `zero_rtt_limits` | `zero_rtt.ZeroRttLimits` | Server: most early data per connection, default 16 KB |
| `persistent_anti_replay_store` | `?zero_rtt.PersistentAntiReplayStore` | Server: without it 0-RTT is refused |
| `resumption_psk` | `?[]const u8` | Client: PSK that belongs to `resumption_ticket` |
| `resumption_ticket` | `?[]const u8` | Client: `ticket` of a NewSessionTicket |
| `resumption_ticket_age_add` | `u32` | Client: `ticket_age_add` of the same message |
| `resumption_ticket_age_ms` | `u32` | Client: milliseconds since the ticket arrived |
| `resumption_cipher_suite` | `?CipherSuite` | Client: suite of the ticket's connection; needed for 0-RTT |
| `external_psk` | `?[]const u8` | PSK agreed out of band, on both sides |
| `external_psk_hash` | `Hash` | Hash the external PSK is tied to; default SHA-256 |
| `external_psk_identity` | `?[]const u8` | Its identity |
| `server_secret` | `?[]const u8` | Server: key for HelloRetryRequest cookies; random if null |
| `require_ocsp` | `bool` | Refuse a peer without a valid stapled OCSP response |
| `crls_der` | `?[]const []const u8` | Check the peer's leaf against these CRLs; then a usable CRL is mandatory |
| `require_scts` | `bool` | Client: refuse a server without an SCT list. Proves something only with `trusted_ct_logs` |
| `trusted_ct_logs` | `?[]const sct.LogKey` | Client: verify SCT signatures with these logs |
| `on_sct_list` | function | Client: inspect the SCTs; an error ends the handshake |
| `request_client_cert` | `bool` | Server: request client cert (mTLS); a client may decline |
| `require_client_cert` | `bool` | Server: refuse a client that declines |
| `client_cert_der` | `?[]const u8` | Client: DER cert for mTLS |
| `client_intermediates_der` | `?[]const []const u8` | Client: DER intermediates to send after `client_cert_der` |
| `client_key_der` | `?[]const u8` | Client: private key for mTLS, in the same formats |
| `client_auth_ca_certs` | `?[]const []const u8` | Server: names of accepted CAs, a hint for the client. Trust is set with `trusted_ca_der` |
| `post_handshake_auth` | `bool` | Incomplete, leave it `false`; see [mTLS](#mutual-tls-mtls) |
| `max_peer_key_updates` | `u32` | KeyUpdates accepted per connection in `.tls` mode, default 32 |

The library fetches neither CRLs nor OCSP responses nor CT log lists. With the
defaults a revoked certificate is accepted. SCTs embedded in a certificate, the
usual way, are not supported. The doc comments in `src/tls13/config.zig` list
the exact conditions.

### Signing keys

`server_key_der` and `client_key_der` accept these key types:

| Key | Default build | `-Dfips=true` |
|-----|---------------|---------------|
| Ed25519 | yes | yes |
| ECDSA P-256 | yes | yes |
| ECDSA P-384 | no | yes |
| RSA-PSS | no | yes |

ECDSA keys may be PKCS#8 or SEC1 (ECPrivateKey, RFC 5915), Ed25519 keys
PKCS#8, as DER.

The certificate decides. With one whose key the build cannot sign with (another
key type, such as ML-DSA, or P-384 and RSA in the default build), a client sends an
empty `Certificate`, and a server fails with `HandshakeError.NoSignatureScheme`
(alert `handshake_failure`) unless it accepts a PSK. `Context.init` does not check
this. Verifying a peer's P-384 and RSA-PSS signatures works in both builds.

### Mutual TLS (mTLS)

The library supports RFC 8446 §4.3.2 client authentication during the
initial handshake. Post-handshake client authentication does not work: with
`Config.post_handshake_auth` the client accepts such a request, but it neither
announces the extension nor answers. RFC 9001 §4.4 forbids it for QUIC.

**Server-side (request a client certificate):**

```zig
const cfg = ztls.Config{
    .role = .Server,
    .server_cert_der = cert_der,
    .server_key_der = key_der,
    .request_client_cert = true,          // send CertificateRequest
    .require_client_cert = true,          // refuse an empty client Certificate
    .client_auth_ca_certs = &trusted_ca_dns, // optional DN list
    // ...
};
```

When `request_client_cert` is `true`, the server emits a
`CertificateRequest` message after `EncryptedExtensions`. The optional
`client_auth_ca_certs` field is a slice of DER-encoded X.509
distinguished names, which the server advertises in the
`certificate_authorities` extension to help the client pick a suitable
credential.

`request_client_cert` alone is a request: a client without a certificate
answers with an empty `Certificate` and the handshake completes. Set
`require_client_cert` to fail that handshake with
`HandshakeError.ClientCertificateRequired` (alert `certificate_required`).
Setting it without `request_client_cert` makes `Context.init` return
`error.ClientCertificateNotRequested`.

A PSK handshake carries no client certificate, with either setting: RFC 8446
§4.3.2 forbids `CertificateRequest` when a PSK is selected. On a resumed mTLS
session the server therefore sees `ctx.peer_cert_chain == null`. Store the
client's identity with the ticket; see [Ticket PSK](#ticket-psk).

After completion, `ctx.peer_authentication` (`ztls.tls13.PeerAuthentication`)
says how the peer proved its identity:

| Value | Meaning |
|-------|---------|
| `.certificate` | Certificate chain and CertificateVerify verified |
| `.psk` | The peer holds the selected PSK; no certificate was exchanged |
| `.declined` | Server: the client answered with an empty Certificate |
| `.none` | Server: no client certificate was requested |
| `.unverified_testing` | Not verified: `allow_insecure` in a `-Dtls-insecure-testing=true` build |

**Client-side (respond with a certificate):**

```zig
const cfg = ztls.Config{
    .role = .Client,
    .server_name = "example.com",
    .client_cert_der = my_cert_der, // DER X.509v3 certificate
    .client_key_der  = my_key_der,  // matching private key
    // ...
};
```

`client_cert_der` and `client_key_der` must both be set together; the
private key must correspond to the certificate's Subject Public Key
Info. If the server requests authentication but the client has no
credential, the client responds with an empty `Certificate` message
(per RFC 8446 §4.4.2.4), which the server accepts or refuses according to
its policy.

**Semantic constraints enforced by the context:**

- Setting `client_cert_der` without `client_key_der` (or vice versa)
  is rejected at handshake start: `startClientHandshake` returns
  `error.MismatchedCertificateAndKey` and no ClientHello is produced.
- Server-role contexts ignore `client_cert_der` / `client_key_der`.
- Client-role contexts ignore `request_client_cert` /
  `client_auth_ca_certs`.

#### Intermediate certificates

A peer that knows only the root needs the certificates between the root and
yours. Set them in `server_intermediates_der` or `client_intermediates_der`, the
issuer of your certificate first and the one below the root last. The default,
`null`, sends only your certificate.

You may leave out the root if every peer finds it in its own list, such as
`trusted_ca_der`. A peer that uses `x509.setTrustStore` has no list: it takes the
last certificate you send as the anchor. Add the root as the last entry for it.

```zig
const cfg = ztls.Config{
    .role = .Server,
    .server_cert_der = cert_der,
    .server_intermediates_der = &.{ issuing_ca_der, policy_ca_der },
    .server_key_der = key_der,
    // ...
};
```

`Context.init` checks only that no entry is empty and that all of them fit into
one Certificate message (2^24 - 1 bytes). Order, signatures and expiry are the
peer's to check. Peers set lower limits. This library takes messages of up to
64 KiB and verifies chains of up to 10 certificates, root included.

### Callbacks

Transport integration hooks. All are optional.

```zig
const callbacks = ztls.Callbacks{
    .on_secret_available = onSecretAvailable,
    .on_handshake_complete = onHandshakeComplete,
    .on_peer_finished = onPeerFinished,
    .on_handshake_metadata = onHandshakeMetadata,
};
```

| Callback | Description |
|----------|-------------|
| `on_secret_available` | Traffic secrets ready for key derivation. For each level the secret to send with comes first |
| `on_handshake_complete` | Handshake finished successfully |
| `on_peer_finished` | Peer Finished message verified |
| `on_handshake_metadata` | ALPN and transport params available |
| `on_ticket_lookup` | Server: return the PSK for a ticket identity |
| `on_ticket_info` | Server: describe that ticket (`tls13.TicketInfo`). Needed for 0-RTT. With it, the library also checks the lifetime and the hash of a ticket for 1-RTT; without it, `on_ticket_lookup` has to |
| `on_session_ticket` | Client: a NewSessionTicket arrived |
| `on_alert` | The peer sent an alert |
| `fetch_certificate_chain` | Not implemented: the library never calls it. Set `Config.server_cert_der` and `Config.server_intermediates_der` |

`on_ticket_info` stays optional in later versions: a server that does not set it
keeps 1-RTT resumption, and only 0-RTT is refused.

Every error is terminal, at the Initial level too. Initial packets are not
authenticated (RFC 9001 §7), so whoever can forge one for a connection can end
its handshake. Drop packets that fail packet protection, carry a wrong
connection ID or repeat received offsets before calling `processCrypto`, and
discard the connection after it fails.

#### What a callback may do

- **Return an error.** `processCrypto` fails with it, queues a fatal alert
  (`internal_error`, unless it is one of the library's own errors) and wipes the
  secrets. Errors from `on_handshake_metadata` are ignored, and any error from
  `on_sct_list` becomes `SctCallbackRejected`.
- **Close the connection** with `sendCloseNotify`, `sendFatalAlert` or a fatal
  `deliverAlert`. No other callback runs, the secrets are wiped, and
  `processCrypto` returns `HandshakeError.ConnectionClosed` (or the callback's
  own error). Poll and send what is queued.
- **Pass on data buffered for a later level** with `processCrypto`, once both
  keys of that level have arrived in `on_secret_available`, or from
  `on_peer_finished` and `on_handshake_complete`. A nested call for the level
  being processed fails with `HandshakeError.ReentrantCall`, which is terminal:
  queue the data and deliver it after the outer call returns.

### EncryptionLevel

QUIC encryption levels (RFC 9001 Section 4.1).

```zig
pub const EncryptionLevel = enum {
    Initial,      // ClientHello, ServerHello; also the 0-RTT traffic secret
    Handshake,    // EncryptedExtensions, Certificate, Finished
    Application,  // 1-RTT application data
};
```

### Plain TLS over TCP

`Config.transport_mode = .tls` runs the same handshake over TLS records
(RFC 8446 §5). The differences from `.quic`:

- No `quic_transport_parameters` are sent, and a peer that sends them is refused
  with `UnsolicitedExtension` (RFC 9001 §8.2). Both sides must use the same mode.
- The application builds and opens the records, for example with
  [`ztls.record`](#record-layer-module). `processCrypto` takes the content of
  handshake records, `deliverAlert` that of alert records.
- A payload from `pollCrypto` can end with a 2-byte alert after `sendCloseNotify`,
  `sendFatalAlert` or a failed `processCrypto`. Send it as an alert record.
- A handshake without a common ALPN protocol fails if both sides use ALPN. If
  only one does, it goes on, and `ctx.negotiatedAlpn()` is null.
- `sendKeyUpdate` and `checkAndTriggerKeyUpdate` work. Each KeyUpdate, sent or
  received, brings a new Application secret through `on_secret_available`.

### 0-RTT

0-RTT data can be replayed. Use it only for requests that may safely run twice.

**Server.** All of these are needed, otherwise 0-RTT is refused and the
handshake goes on as 1-RTT:

- `enable_early_data`, `persistent_anti_replay_store` and
  `Callbacks.on_ticket_info`
- `on_ticket_info` returns the ticket's data, the ticket is not expired and its
  `max_early_data_size` is not 0
- The new connection has the cipher suite and ALPN protocol of the ticket
- The ticket age the client claims is within 10 seconds of the server's
- The client's first PSK was selected, without a HelloRetryRequest

**Client.** Set `enable_early_data`, `resumption_psk`, `resumption_ticket`,
`resumption_ticket_age_add`, `resumption_ticket_age_ms` and
`resumption_cipher_suite`.

The 0-RTT traffic secret arrives in `on_secret_available` at level `.Initial`.
`ctx.early_data` (`tls13.EarlyDataStatus`) holds the outcome: `.not_offered`,
`.offered` (client, no answer yet), `.accepted` or `.rejected`. After
`.rejected` the client must send the data again. Read it after the handshake.

In `.tls` mode the server must call `ctx.recordEarlyData(len)` for each early
data record before it uses the data. The call fails, and ends the connection,
once the limit is exceeded. The client's EndOfEarlyData message is queued and
received at level `.Initial`. In `.quic` mode flow control limits early data.

If the server refuses early data in `.tls` mode, the client's 0-RTT records arrive
all the same, and the record layer has to skip them (RFC 8446 §4.2.10):

- After a HelloRetryRequest, drop records of type application_data until the
  second ClientHello.
- Otherwise drop records that do not open with the Handshake key, until the first
  one that does.

Stop at `zero_rtt_limits.max_early_data_size` bytes, and end the connection with
`bad_record_mac` if a record still does not open. Do not pass the skipped records
to `processCrypto` or `recordEarlyData`.

### Session tickets

The library does not issue tickets on its own. A server builds one with
`tls13.buildNewSessionTicket`, frames it with
`tls13.encodeHandshake` and sends it at the Application level. A client gets it
in `on_session_ticket`.

`ctx.resumptionPsk` gives both sides the PSK of a ticket; see
[Ticket PSK](#ticket-psk).

## Key Schedule Module

HKDF-based key derivation (RFC 8446 Section 7, RFC 9001 Section 5).

### Initial Secret Derivation

```zig
// QUIC v1 initial secret from DCID
const initial = ztls.key_schedule.deriveInitialSecretV1(&dcid);

// QUIC v2 initial secret
const initial_v2 = ztls.key_schedule.deriveInitialSecretV2(&dcid);

// Split into client/server secrets
const secrets = ztls.key_schedule.deriveClientServerInitial(initial);
// secrets.client, secrets.server
```

### Packet Protection Keys

```zig
// Derive key (16), IV (12), HP (16) from traffic secret
const keys = ztls.key_schedule.deriveKeyIvHp(traffic_secret);
// keys.key, keys.iv, keys.hp

// QUIC v2 labels
const keys_v2 = ztls.key_schedule.deriveKeyIvHpV2(traffic_secret);
```

### Key Update

```zig
// TLS 1.3 key update (RFC 8446 Section 7.2)
const next_secret = ztls.key_schedule.updateTrafficSecret(current_secret);
```

### HKDF Operations

```zig
// HKDF-Extract
const prk = ztls.key_schedule.extract(salt, ikm);

// HKDF-Expand-Label
var out: [32]u8 = undefined;
try ztls.key_schedule.expandLabel(&prk, "label", context, &out);

// HMAC-SHA256
const mac = ztls.key_schedule.hmacSha256(key, data);
```

## Record Layer Module

AEAD encryption and TLS record primitives.

### Cipher Suites

```zig
// ztls.record.CipherSuite. The wire-format enum is ztls.CipherSuite.
pub const CipherSuite = enum {
    TLS_AES_128_GCM_SHA256,       // 0x1301
    TLS_AES_256_GCM_SHA384,       // 0x1302
    TLS_CHACHA20_POLY1305_SHA256, // 0x1303
};
```

### AEAD Cipher

```zig
var cipher = try ztls.record.AeadCipher.init(
    .TLS_AES_128_GCM_SHA256,
    &key,
    &iv,
    null, // Optional usage limits
);
defer cipher.wipe();

// Seal (encrypt + authenticate). The cipher does not count: never use a
// sequence number twice with the same key.
var send_seq: u64 = 0;
const ciphertext = try cipher.seal(allocator, send_seq, aad, message);
defer allocator.free(ciphertext);
send_seq += 1;

// Open (decrypt + verify), here with a cipher for the peer's key and with the
// number of records received so far.
const plaintext = try peer_cipher.open(allocator, receive_seq, aad, received);
defer allocator.free(plaintext);
receive_seq += 1;
```

`init` returns the cipher by value, so copies of the key can stay on the stack.
`initInPlace` writes it straight to its destination:

```zig
var cipher: ztls.record.AeadCipher = undefined;
try cipher.initInPlace(.TLS_AES_128_GCM_SHA256, &key, &iv, null);
defer cipher.wipe();
```

After `wipe()`, and once the authentication failures exceed the integrity limit,
seal and open fail with `error.AeadLimitExceeded`. `initInPlace` installs a new
key.

### Nonce Derivation

```zig
var nonce: [12]u8 = undefined;
try ztls.record.xorNonce(&nonce, &base_iv, sequence_number);
```

### AEAD Usage Limits

RFC 8446 Section 5.5 limits to prevent key exhaustion. With `null`, `init`
allows 2^24 encryptions for AES-GCM and 2^32 for ChaCha20-Poly1305, and 2^36
authentication failures for both.

QUIC allows less: 2^23 packets with one AES-GCM key (RFC 9001 Section 6.6). A
QUIC endpoint must therefore set its own limits. That section also limits the
authentication failures of a connection across all its keys, to 2^52 for AES-GCM
and 2^36 for ChaCha20-Poly1305; a cipher only knows its own.

```zig
const limits = ztls.record.AeadUsageLimits{
    .confidentiality = 1 << 23, // Max encryptions (QUIC with AES-GCM)
    .integrity = 1 << 36,       // Max auth failures
};
```

## X.509 Certificate Module

Certificate parsing and validation (RFC 5280).

### Certificate Parsing

```zig
const cert = try ztls.x509.parseCert(allocator, der_bytes);
defer cert.deinit(allocator);
// cert.subject.cn - Common Name
// cert.san - Subject Alternative Names
// cert.spki - SubjectPublicKeyInfo
// cert.not_before_unix, cert.not_after_unix - Validity period
// cert.basic - BasicConstraints
// cert.ku - KeyUsage
// cert.eku - ExtendedKeyUsage
```

### Chain Validation

```zig
const chain = [_][]const u8{ leaf_der, intermediate_der, root_der };

try ztls.x509.validateChain(
    allocator,
    &chain,
    now_unix,      // current time, Unix seconds (i64)
    "example.com", // expected server name
    .secure,       // InsecureValidation
    .server_auth,  // EkuPurpose
);
```

### DNS Name Matching

```zig
const matches = ztls.x509.matchDnsName(&cert, "www.example.com");
```

One trailing dot of the name is ignored. An IP address matches only iPAddress
entries of the SAN. The Common Name is used only if the certificate has no SAN
extension.

### Signatures

`verifySignedData` checks the signature on a certificate, CRL or OCSP response.
It takes the whole AlgorithmIdentifier, such as `cert.sig_algo`:

```zig
const ok = ztls.x509.verifySignedData(issuer.spki, cert.tbs, cert.sig_algo, cert.sig_value, allocator);
```

Prefer it to `verifyCertSig`, which sees only the OID and assumes SHA-256 with a
32-byte salt for RSA-PSS.

### Trust Store

```zig
ztls.x509.setTrustStore(.{
    .isTrustedSpki = myTrustCallback,
});

// Callback signature
fn myTrustCallback(spki_der: []const u8) bool {
    // Return true if SPKI is a trusted root
}
```

The callback gets the key of the last certificate that the peer sent, so the peer
must send the root too. With `Config.trusted_ca_der` it may leave the root out.

The callback decides about a key only. It must trust only the keys of roots
without name constraints or a path length: the holder of a trusted key can sign
a new root with it, without the limits of the original. For everything else, use
`Config.trusted_ca_der`, which compares whole certificates.

### Name Constraints

```zig
const constraints = ztls.x509.NameConstraints{
    .permitted_dns = &.{".example.com"},
    .excluded_dns = &.{".forbidden.example.com"},
};

const allowed = ztls.x509.checkNameConstraints("www.example.com", constraints);
```

## Alert Module

TLS alert protocol (RFC 8446 Section 6).

### Alert Types

```zig
pub const AlertDescription = enum(u8) {
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    handshake_failure = 40,
    bad_certificate = 42,
    certificate_expired = 45,
    decode_error = 50,
    internal_error = 80,
    // ... and more
};

pub const AlertLevel = enum(u8) {
    warning = 1,
    fatal = 2,
};
```

### QUIC Error Mapping

```zig
// Map TLS alert to QUIC CRYPTO_ERROR (RFC 9001 Section 4.8)
const quic_error = ztls.alert.toQuicCryptoError(.handshake_failure);
// Returns 0x0100 + 40 = 0x0128
```

### Error to Alert Conversion

```zig
const alert = ztls.alert.fromHandshakeError(error.AlpnNegotiationFailed);
// Returns .no_application_protocol
```

This function and the mapping stay public. A transport can rely on them to
choose the close code for an error of `processCrypto`:

```zig
ctx.processCrypto(level, data) catch |err| {
    const desc = ztls.alert.fromHandshakeError(err);
    return closeQuicConnection(ztls.alert.toQuicCryptoError(desc));
};
```

## Alert protocol (GAP-0133, GAP-0134)

### Inbound alerts

A plain-TLS transport calls `Context.deliverAlert(level, payload)` with the
content of each alert record. QUIC has no alert messages (RFC 9001 §4.8): a peer
closes with CONNECTION_CLOSE and an error code from 0x0100 to 0x01ff. A QUIC
transport can pass that on as `&.{ 2, code - 0x0100 }`, with the difference as a
`u8`. The 2-byte payload is decoded,
`flags.alert` is populated with the `AlertDescription` numeric value, and
the `on_alert` callback is invoked (if configured). Fatal alerts
wipe all secrets, transition the Context to `.terminated` and return
`HandshakeError.PeerFatalAlert`. A `close_notify` warning closes only the
peer's sending direction, so the Context stays usable: answer with
`sendCloseNotify()` when you have nothing more to send.

```zig
const callbacks = ztls.Callbacks{
    .on_alert = &myAlertHandler,
};

fn myAlertHandler(ctx: *ztls.Context, desc: ztls.alert.AlertDescription) void {
    std.log.warn("peer alert: {}", .{desc});
    _ = ctx;
}

// For a TLS record with content type alert:
ctx.deliverAlert(level, two_byte_payload) catch |e| switch (e) {
    error.PeerFatalAlert => return closeSocket(), // send nothing more
    else => return e, // error.InvalidAlert: not 2 bytes
};
```

### Outbound alerts

- `Context.sendCloseNotify()` — RFC 8446 §6.1 orderly shutdown.
- `Context.sendFatalAlert(desc)` — end the connection with a fatal alert.
  Convenience wrappers: `sendInternalError()`, `sendHandshakeFailure()`.
- `Context.sentAlert()` — the alert this side closed with, also after an error of
  `processCrypto`, or null.

In `.tls` mode the 2 bytes of the alert are queued for `pollCrypto` at the current
encryption level: Application only after the handshake. Send them as an alert
record. A client that a server refuses after the server's Finished, for example
because of its certificate, cannot read the alert: it already expects Application
keys, which the server does not have before the client's Finished. In `.quic` mode nothing is queued, because a CRYPTO
stream carries no alerts (RFC 9001 §4.8). Close with a CONNECTION_CLOSE frame, for
a fatal alert of type 0x1c with the code `alert.toQuicCryptoError(desc)`.

`sendCloseNotify()` drops nothing that is still queued, and keeps the traffic
secrets until `deinit` so that the alert can be protected.
`sendFatalAlert()` wipes all secrets. During the handshake it also drops our own
handshake messages that were not polled yet, and queues the alert at Initial if
a ClientHello or ServerHello was among them. After completion it drops nothing,
because the peer needs our Finished and any KeyUpdate to read the alert.

After any alert send, `exportSecret`, `exportKeyingMaterial` and `sendKeyUpdate`
fail with `HandshakeError.UnexpectedMessage`. In `.quic` mode `sendKeyUpdate`
always does, because QUIC has its own key update (RFC 9001 §6).

After any alert send, the Context is `.terminated`. The first alert is final: later
calls change neither `sentAlert()` nor the queue, and none is sent after a fatal
alert from the peer.

```zig
// .tls mode: orderly shutdown.
try ctx.sendCloseNotify();
const bytes = try ctx.pollCrypto(allocator, .Application);
defer allocator.free(bytes);
// The last 2 bytes are the alert; send them as an alert record.

// .quic mode: after an error of processCrypto or sendFatalAlert.
if (ctx.sentAlert()) |desc| closeQuicConnection(ztls.alert.toQuicCryptoError(desc));
```

## Signature Module

Signature verification for CertificateVerify (RFC 8446 Section 4.4.3).

### Signature Schemes

```zig
pub const SignatureScheme = enum(u16) {
    ecdsa_secp256r1_sha256 = 0x0403,
    ecdsa_secp384r1_sha384 = 0x0503,
    rsa_pss_rsae_sha256 = 0x0804,
    ed25519 = 0x0807,
};
```

### SPKI Parsing

```zig
// Ed25519
const pubkey = try ztls.sig.parseEd25519Spki(spki_der);

// ECDSA
var spki = try ztls.sig.parseEcdsaSpki(spki_der, allocator);
defer spki.deinit();

// RSA
var rsa_spki = try ztls.sig.parseRsaSpki(spki_der, allocator);
defer rsa_spki.deinit();
```

## Zero-RTT Module

0-RTT session resumption support (RFC 8446 Section 8).

### Ticket PSK

`Context.resumptionPsk(ticket_nonce, out)` computes the PSK of a ticket (RFC 8446
§4.6.1) on either side once the handshake is complete. Do not use anything else as
the PSK of a ticket.

```zig
// Server: issue a ticket. Each one of a connection gets its own nonce.
var buf: [48]u8 = undefined;
const psk = try ctx.resumptionPsk(&nonce, &buf); // store it for on_ticket_lookup
const body = try ztls.tls13.buildNewSessionTicket(allocator, .{ .ticket_nonce = &nonce, ... });

// Client: in on_session_ticket.
const psk = try ctx.resumptionPsk(ticket.ticket_nonce, &buf);
// Store with it: the server name, port and service, ticket.ticket,
// ticket.ticket_age_add, ticket.ticket_lifetime, the time of arrival and
// ctx.negotiated_cipher_suite (Config.resumption_cipher_suite).
```

The PSK is a secret: wipe `buf` when it is stored.

**A resumed handshake checks no certificate.** Name, chain, CRL, OCSP and SCT
checks do not run: whoever knows the PSK is accepted. The library does not know
where a ticket came from, so the client must do the following.

- Use a ticket only for the server name it came from, and only for the same port
  or service. With one cache for several hosts, whoever controls one of them can
  impersonate the others to this client.
- Use it only with the same trust settings (`trusted_ca_der`, trust store,
  `crls_der`, `require_ocsp`, `require_scts`, `trusted_ct_logs`). Discard the
  tickets when these change: a ticket outlives the removal of an anchor and the
  revocation of the certificate.
- Store no ticket from a connection with `allow_insecure`. That server was never
  authenticated, but after resumption `ctx.peer_authentication` is `.psk`.
- Discard it after `ticket_lifetime` seconds, and after 7 days at the latest
  (RFC 8446 §4.6.1).

**On the server**, a ticket stands for the client that got it. A resumed
connection has no client certificate: `ctx.peer_cert_chain` is null and
`ctx.peer_authentication` is `.psk`, whether or not the first connection used mTLS.
Store with the PSK who the client was, or that it had no certificate, and check
that identity again after resumption. `require_client_cert` does not apply to a
resumed connection: if a certificate is mandatory, issue tickets only to clients
that had one (`.certificate`), and let `on_ticket_lookup` return null for a
client that has been revoked. Accept no ticket after the lifetime you gave it, 7
days at most.

### Cipher Suite

Early data is protected with the cipher suite of the ticket's connection. A
client stores the suite with the ticket and sets `Config.resumption_cipher_suite`.
`Context.earlyDataCipherSuite()` returns the suite for the secret that
`on_secret_available` announces at Initial. If the server chooses another suite,
it refuses the early data and the handshake goes on.

### Anti-Replay Store

A server accepts 0-RTT only with `Config.persistent_anti_replay_store`. If it is
one process, use one `AntiReplayStore` for all connections:

```zig
var replay_store = ztls.zero_rtt.AntiReplayStore(1024).init(); // once per process
config.persistent_anti_replay_store = replay_store.interface();
```

It holds every ClientHello for 30 seconds (`replay_period_ms`), longer than one
could be replayed. For the first 30 seconds after `init`, and for 30 seconds after
a ClientHello that found it full, it refuses 0-RTT and the handshake goes on as
1-RTT. Capacity: 0-RTT handshakes per second times 30.

One client with a valid ticket can fill the store by resuming often enough, and so
stop 0-RTT for everyone. That costs the others a round trip, nothing else. If it
matters, limit how often one ticket is accepted in `on_ticket_info`: null refuses
0-RTT without using the store.

Servers that accept each other's tickets have to share a store:
implement `PersistentAntiReplayStore` (see [RUNBOOK.md](RUNBOOK.md)).

`AntiReplayWindow` and `AntiReplayWindowSized(N)` drop their oldest entry by
count, whatever its age. Do not use them as the store.

## Constants

### Initial Salts

```zig
// QUIC v1 initial salt (RFC 9001 Section 5.2)
pub const initial_salt_v1: [20]u8 = .{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

// QUIC v2 initial salt (RFC 9369 Section 3.3.1)
pub const initial_salt_v2: [20]u8 = .{
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
};
```

### Record Layer Constants

```zig
pub const max_plaintext_fragment = 16384;  // RFC 8446 Section 5.1
pub const max_ciphertext_fragment = 16640; // RFC 8446 Section 5.2 (2^14 + 256)
pub const max_inner_padding = 16384;       // RFC 8446 Section 5.4
```

`encodePlaintext` and `decodePlaintext` apply the first limit, or the second to
records of type `application_data`, which are always protected. Content, type
byte and padding of `packInnerPlaintext` and `unpackInnerPlaintext` take at most
2^14 + 1 bytes, and the type must be `alert`, `handshake` or `application_data`.
`decodePlaintext` accepts any legacy version.

## Error Types

### HandshakeError

`ztls.tls13.HandshakeError`. The most common errors:

```zig
pub const HandshakeError = error{
    UnexpectedMessage,
    DuplicateClientHello,
    UnsupportedVersion,
    MissingKeyShare,
    UnsupportedKeyShareGroup,
    NoCipherSuite,
    MissingTransportParameters,
    AlpnNegotiationFailed,
    NoSignatureScheme,
    MissingSignatureAlgorithms, // a client that does not resume must send them
    FinishedVerifyFailed,
    DowngradeAttempt,
    EmptyCertificateChain,
    MissingCertificate,
    ClientCertificateRequired, // empty client Certificate with require_client_cert
    ConnectionClosed,          // a callback closed the connection
    ReentrantCall,             // processCrypto called for the level being processed
    CertificateValidationFailed,
    MissingServerName,         // server certificate, but no Config.server_name
    MissingOcspResponse,
    OcspValidationFailed,
    CertificateRevoked,        // listed in one of Config.crls_der
    CrlValidationFailed,       // no usable CRL in Config.crls_der
    MissingSctList,
    SctVerificationFailed,     // no SCT of a log in Config.trusted_ct_logs
    UnsolicitedExtension,      // the peer answered an extension that was not sent
    InvalidSignature,
    UnsupportedSignatureAlgorithm,
};
```

New versions may add errors. A `switch` over this set needs an `else` branch to
keep compiling.

### ConfigError

`ztls.tls13.ConfigError`: a mistake in the local `Config`.

| Error | Returned by |
|-------|-------------|
| `InvalidIntermediates` | `Context.init`: `server_intermediates_der` or `client_intermediates_der` has an empty entry, or is too long for one Certificate message |
| `ClientCertificateNotRequested` | `Context.init`: `require_client_cert` without `request_client_cert` |
| `MismatchedCertificateAndKey` | `startClientHandshake`: only one of `client_cert_der` / `client_key_der`. On a server `processCrypto`: `server_cert_der` without `server_key_der`, and the client does not resume. `Context.init` accepts that, because resuming needs no key |

### RecordError

`ztls.record.RecordError`, for the record framing functions:

```zig
pub const RecordError = error{
    FragmentTooLarge,
    RecordTooShort,
    LengthMismatch,
    InvalidContentType,
    MissingContentType,
    PaddingTooLarge,
    UnsupportedLegacyVersion,
    InvalidKeyLength,
    InvalidIvLength,
    CiphertextTooShort,
    AuthenticationFailed,
    AeadLimitExceeded,
    BufferTooSmall,
    OutOfMemory,
    UnsupportedCipherSuite,
};
```

The functions of `AeadCipher` can return one more error, `CryptoBackendFailure`:
the OpenSSL FIPS provider failed (`-Dfips=true` only). It says nothing about the
peer's data. A `switch` over their errors has to handle it in every build.
