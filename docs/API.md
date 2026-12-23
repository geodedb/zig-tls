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
| `server_name` | `?[]const u8` | SNI hostname (client) |
| `server_cert_der` | `?[]const u8` | DER certificate (server) |
| `server_key_der` | `?[]const u8` | PKCS#8 DER private key (server); see [Signing keys](#signing-keys) |
| `allow_insecure` | `x509.InsecureValidation` | Default `.secure`. `.testing_only_i_know_what_i_am_doing` skips certificate validation and needs a `-Dtls-insecure-testing=true` build |
| `enable_early_data` | `bool` | Enable 0-RTT |
| `resumption_cipher_suite` | `?CipherSuite` | Client: suite of the ticket's connection; needed for 0-RTT |
| `external_psk_hash` | `Hash` | Hash the external PSK is tied to; default SHA-256 |
| `request_client_cert` | `bool` | Server: request client cert (mTLS); a client may decline |
| `require_client_cert` | `bool` | Server: refuse a client that declines |
| `client_cert_der` | `?[]const u8` | Client: DER cert for mTLS |
| `client_key_der` | `?[]const u8` | Client: PKCS#8 private key for mTLS |
| `client_auth_ca_certs` | `?[]const []const u8` | Server: trusted CA DNs for mTLS |

### Signing keys

`server_key_der` and `client_key_der` accept these key types:

| Key | Default build | `-Dfips=true` |
|-----|---------------|---------------|
| Ed25519 | yes | yes |
| ECDSA P-256 | yes | yes |
| ECDSA P-384 | no | yes |
| RSA-PSS | no | yes |

In the default build, signing with a P-384 or RSA key fails with
`error.Unsupported`, so the handshake fails. Verifying a peer's P-384 and
RSA-PSS signatures works in both builds.

### Mutual TLS (mTLS)

The library supports RFC 8446 §4.3.2 client authentication during the
initial handshake. Post-handshake client auth is off by default and must stay
off for QUIC (RFC 9001 §4.4). A plain-TLS client can opt in with
`Config.post_handshake_auth`.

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
client's identity with the ticket if you need it after resumption.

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
    .client_key_der  = my_key_der,  // matching PKCS#8 private key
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

### Callbacks

QUIC integration callback hooks.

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
| `on_secret_available` | Traffic secrets ready for key derivation |
| `on_handshake_complete` | Handshake finished successfully |
| `on_peer_finished` | Peer Finished message verified |
| `on_handshake_metadata` | ALPN and transport params available |
| `on_ticket_lookup` | Server: return the PSK for a ticket identity |
| `on_session_ticket` | Client: a NewSessionTicket arrived |
| `on_alert` | The peer sent an alert |
| `fetch_certificate_chain` | Not implemented: the library never calls it. Set `Config.server_cert_der` |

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
    Initial,      // ClientHello, ServerHello
    Handshake,    // EncryptedExtensions, Certificate, Finished
    Application,  // 1-RTT application data
};
```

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

// Seal (encrypt + authenticate)
const ciphertext = try cipher.seal(allocator, seq_num, aad, plaintext);
defer allocator.free(ciphertext);

// Open (decrypt + verify)
const plaintext = try cipher.open(allocator, seq_num, aad, ciphertext);
defer allocator.free(plaintext);
```

### Nonce Derivation

```zig
var nonce: [12]u8 = undefined;
try ztls.record.xorNonce(&nonce, &base_iv, sequence_number);
```

### AEAD Usage Limits

RFC 8446 Section 5.5 limits to prevent key exhaustion. With `null`, `init`
allows 2^24 encryptions for AES-GCM and 2^32 for ChaCha20-Poly1305, and 2^36
authentication failures for both. To set your own:

```zig
const limits = ztls.record.AeadUsageLimits{
    .confidentiality = 1 << 23, // Max encryptions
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

## Alert protocol (GAP-0133, GAP-0134)

### Inbound alerts

The QUIC transport calls `Context.deliverAlert(level, payload)` when a TLS
alert payload is seen on the CRYPTO stream. The 2-byte payload is decoded,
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

// In QUIC CRYPTO-frame dispatch when content_type == alert:
ctx.deliverAlert(level, two_byte_payload) catch |e| switch (e) {
    error.PeerFatalAlert => closeQuicConnection(
        ztls.alert.toQuicCryptoError(@as(
            ztls.alert.AlertDescription,
            @enumFromInt(ctx.flags.alert.?),
        )),
    ),
    error.InvalidAlert => closeQuicConnection(0x010A), // unexpected_message
    else => return e,
};
```

### Outbound alerts

- `Context.sendCloseNotify()` — RFC 8446 §6.1 orderly shutdown.
- `Context.sendFatalAlert(desc)` — end the connection with a fatal alert.
  Convenience wrappers: `sendInternalError()`, `sendHandshakeFailure()`.
- `Context.sentAlert()` — the alert this side closed with, also after an error of
  `processCrypto`, or null.

In `.tls` mode the 2 bytes of the alert are queued for `pollCrypto`: a
`close_notify` at Application, a fatal alert at the current encryption level. Send
them as an alert record. In `.quic` mode nothing is queued, because a CRYPTO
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

After any alert send, the Context is `.terminated`.

```zig
// .tls mode: orderly shutdown. The last 2 bytes are the alert.
try ctx.sendCloseNotify();
const bytes = try ctx.pollCrypto(allocator, .Application);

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
// Store with it: ticket.ticket, ticket.ticket_age_add, ticket.ticket_lifetime, the
// time of arrival and ctx.negotiated_cipher_suite (Config.resumption_cipher_suite).
```

The PSK is a secret: wipe `buf` when it is stored.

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
1-RTT. Capacity: 0-RTT handshakes per second times 30. Servers that accept each other's tickets have to share a store:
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

// QUIC v2 initial salt (RFC 9369 Section A.1)
pub const initial_salt_v2: [20]u8 = .{
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
};
```

### Record Layer Constants

```zig
pub const max_plaintext_fragment = 16384;  // RFC 8446 Section 5.1
pub const max_inner_padding = 16384;       // RFC 8446 Section 5.4
```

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
    FinishedVerifyFailed,
    DowngradeAttempt,
    EmptyCertificateChain,
    MissingCertificate,
    ClientCertificateRequired, // empty client Certificate with require_client_cert
    ConnectionClosed,          // a callback closed the connection
    ReentrantCall,             // processCrypto called for the level being processed
    CertificateValidationFailed,
    InvalidSignature,
    UnsupportedSignatureAlgorithm,
};
```

### ConfigError

`ztls.tls13.ConfigError`: a mistake in the local `Config`.

| Error | Returned by |
|-------|-------------|
| `ClientCertificateNotRequested` | `Context.init`: `require_client_cert` without `request_client_cert` |
| `MismatchedCertificateAndKey` | `startClientHandshake`: only one of `client_cert_der` / `client_key_der` |

### RecordError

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
