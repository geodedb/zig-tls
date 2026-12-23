# Architecture

This document describes the architecture of the ztls TLS 1.3 library.

## Module Structure

```text
src/
├── lib.zig                 # Main library entry point and re-exports
├── tls13/                  # Modularized TLS 1.3 implementation (canonical root)
│   ├── mod.zig             # Module aggregation
│   ├── config.zig          # Config struct
│   ├── context.zig         # Context + Callbacks (main driver)
│   ├── context/            # Helpers of context.zig (ADR-0004)
│   │   ├── alpn_selection.zig
│   │   ├── cert_handlers.zig
│   │   ├── cipher_negotiation.zig
│   │   ├── early_data.zig  # 0-RTT conditions, ticket age
│   │   ├── hello_retry.zig
│   │   ├── key_update.zig
│   │   ├── peer_flight.zig # Legal order of the peer's messages
│   │   ├── psk_selection.zig
│   │   ├── server_flight_builders.zig
│   │   └── server_hello_parsers.zig
│   ├── types.zig           # Core types (Role, errors, metadata)
│   ├── transcript.zig      # Transcript hash management
│   ├── handshake_state.zig # State machine, CRYPTO buffering
│   ├── secrets.zig         # Traffic secret storage
│   ├── finished.zig        # Finished message verification
│   ├── key_derivation.zig  # Key schedule wrappers
│   ├── messages.zig        # Handshake framing, NewSessionTicket
│   └── messages/           # Message parsing/encoding
│       ├── client_hello.zig
│       ├── client_hello_handlers.zig
│       ├── server_hello.zig
│       ├── encrypted_extensions.zig
│       ├── certificate_request.zig
│       ├── certificate.zig
│       ├── certificate_verify.zig
│       ├── finished.zig
│       ├── core_types.zig  # Wire-format enums
│       ├── helpers.zig
│       └── extensions/
│           └── cookie.zig
├── key_schedule.zig        # HKDF-based key derivation
├── record.zig              # Record layer + AEAD operations
├── record/                 # Modularized record layer
│   ├── mod.zig
│   ├── plaintext.zig       # TLSPlaintext/TLSInnerPlaintext
│   └── aead.zig            # AEAD cipher operations
├── x509.zig                # Certificate parsing and validation
├── x509_pss.zig            # RSASSA-PSS parameters of a signature
├── sig.zig                 # CertificateVerify signing and verification
├── crypto_backend.zig      # Crypto seam: std_shim or the fips package
├── std_shim.zig            # std.crypto backend (default)
├── policy.zig              # FIPS algorithm allow-list
├── link.zig                # OpenSSL linking for -Dfips=true
├── asn1.zig                # ASN.1 DER decoder
├── alert.zig               # TLS alert protocol
├── entropy.zig             # Fail-closed RNG helper (SEC-074)
├── zero_rtt.zig            # 0-RTT anti-replay support (shipped)
├── ocsp.zig                # OCSP stapling
├── crl.zig                 # CRL parsing and checking (Config.crls_der)
├── sct.zig                 # Signed Certificate Timestamps
├── observability.zig       # Span calls; permanent no-op
├── observability_init.zig  # Unused while observability is off
├── testing/                # Test-only allocator
├── varint.zig              # QUIC/TLS variable-length integer codec
├── byteorder.zig           # Endianness helpers (big-endian writers)
├── quic_logger.zig         # Structured logger for QUIC/TLS events
├── tls13_full.zig          # Re-exports the message parsers and builders
├── rfc_compliance_test.zig # Aggregate RFC-compliance tests
└── quic_transport_params.zig # QUIC transport parameter encoding
```

## Core Concepts

### TLS 1.3 Context (`tls13/context.zig`)

The `Context` struct is the main driver for TLS 1.3 handshakes:

```zig
pub const Context = struct {
    config: Config,
    callbacks: Callbacks,
    state: HandshakeState,
    transcripts: TranscriptSet,
    secrets: SecretSchedule,
    // ...

    pub fn init(config: Config, callbacks: Callbacks) !Context;
    pub fn deinit(self: *Context) void;
    pub fn processCrypto(self: *Context, level: EncryptionLevel, data: []const u8) !void;
    pub fn startClientHandshake(self: *Context) !void;
    pub fn pollCrypto(self: *Context, allocator: Allocator, level: EncryptionLevel) ![]u8;
};
```

### Handshake State Machine

The handshake progresses through defined phases:

```zig
pub const HandshakePhase = enum {
    initial,           // No handshake message yet
    negotiating,       // ClientHello sent or received
    keys_installed,    // Handshake keys installed
    application_ready, // Both Finished verified
    post_handshake,    // Peer sent a message after that
    terminated,        // Closed or failed
};
```

`context/peer_flight.zig` separately tracks which message the peer may send
next (RFC 8446 Appendix A).

### Encryption Levels (RFC 9001 Section 4.1)

QUIC uses distinct encryption levels that map to handshake stages:

| Level | Messages | Keys Derived From |
|-------|----------|-------------------|
| `Initial` | ClientHello, ServerHello. The 0-RTT traffic secret is also delivered at this level | DCID (fixed algorithm); 0-RTT: PSK |
| `Handshake` | EncryptedExtensions, Certificate, CertificateVerify, Finished | ECDHE shared secret |
| `Application` | 1-RTT data | Handshake completion |

### Key Schedule (`key_schedule.zig`)

Implements RFC 8446 Section 7.1 key derivation:

```text
                            0
                            |
                            v
              PSK ->  HKDF-Extract = Early Secret
                            |
                            +-----> Derive-Secret(., "ext binder", "")
                            |                     = binder_key
                            +-----> Derive-Secret(., "res binder", "")
                            |                     = resumption_binder_key
                            +-----> Derive-Secret(., "c e traffic", ClientHello)
                            |                     = client_early_traffic_secret
                            +-----> Derive-Secret(., "e exp master", ClientHello)
                            |                     = early_exporter_master_secret
                            v
                      Derive-Secret(., "derived", "")
                            |
                            v
    (EC)DHE -> HKDF-Extract = Handshake Secret
                            |
                            +-----> Derive-Secret(., "c hs traffic", ClientHello...ServerHello)
                            |                     = client_handshake_traffic_secret
                            +-----> Derive-Secret(., "s hs traffic", ClientHello...ServerHello)
                            |                     = server_handshake_traffic_secret
                            v
                      Derive-Secret(., "derived", "")
                            |
                            v
               0 -> HKDF-Extract = Master Secret
                            |
                            +-----> Derive-Secret(., "c ap traffic", ClientHello...server Finished)
                            |                     = client_application_traffic_secret_0
                            +-----> Derive-Secret(., "s ap traffic", ClientHello...server Finished)
                            |                     = server_application_traffic_secret_0
                            +-----> Derive-Secret(., "exp master", ClientHello...server Finished)
                            |                     = exporter_master_secret
                            +-----> Derive-Secret(., "res master", ClientHello...client Finished)
                                                  = resumption_master_secret
```

### Transcript Hash Management (`tls13/transcript.zig`)

Maintains incremental hash of handshake messages:

```zig
pub const Transcript = struct {
    sha256: backend.HashStream,
    sha384: backend.HashStream,
    locked_hash: ?Hash, // set once the cipher suite is known

    pub fn lockHash(self: *Transcript, hash: Hash) void;
    pub fn update(self: *Transcript, msg: []const u8) void;
    pub fn finalize(self: *Transcript, hash: Hash) Secret;
};
```

The transcript hash is used for:

- Deriving traffic secrets
- Finished message verify_data
- CertificateVerify signature

### AEAD Protection (`record/aead.zig`)

Implements authenticated encryption for TLS records:

```zig
pub const AeadCipher = struct {
    suite: CipherSuite,
    key_material: KeyMaterial, // union: aes128, aes256 or chacha20
    base_iv: [12]u8,
    usage: Usage,

    pub fn seal(self: *AeadCipher, allocator: Allocator, seq: u64, aad: []const u8, plaintext: []const u8) ![]u8;
    pub fn open(self: *AeadCipher, allocator: Allocator, seq: u64, aad: []const u8, ciphertext: []const u8) ![]u8;
    pub fn wipe(self: *AeadCipher) void;
};
```

Nonce derivation (RFC 8446 Section 5.3):

```text
nonce = base_iv XOR pad64(sequence_number)
```

### X.509 Certificate Validation (`x509.zig`)

Validates certificate chains per RFC 5280:

```zig
pub fn validateChain(
    allocator: Allocator,
    chain_der: []const []const u8,
    now_unix: i64,
    server_name: []const u8,
    insecure: InsecureValidation,
    eku_purpose: EkuPurpose,
) !void;
```

Validation steps:

1. Parse all certificates in chain; unknown critical extensions are refused
2. Check validity period of every certificate (notBefore/notAfter)
3. Verify server_name matches the SAN, or the CN if there is no SAN
4. Check ExtendedKeyUsage of the leaf and the intermediates (serverAuth or clientAuth)
5. Check KeyUsage (leaf: digitalSignature, CAs: keyCertSign)
6. Verify that the other certificates have BasicConstraints CA=true
7. Enforce path length and name constraints
8. Refuse a chain that requires an explicit certificate policy
9. Verify signatures along chain, and that issuer and subject names match
10. Validate root against trust store

The handshake then checks the stapled OCSP response, the CRLs in
`Config.crls_der` and the SCTs, as configured (`tls13/context/cert_handlers.zig`).

## Data Flow

### Client Handshake Flow

```text
┌─────────┐                                           ┌─────────┐
│  QUIC   │                                           │   TLS   │
│ Layer   │                                           │ Context │
└────┬────┘                                           └────┬────┘
     │                                                     │
     │  1. Connection established                          │
     │────────────────────────────────────────────────────>│
     │                                                     │
     │  2. startClientHandshake(), pollCrypto(.Initial)    │
     │────────────────────────────────────────────────────>│
     │                                                     │
     │  3. Send CRYPTO frame (Initial)                     │
     │════════════════════════════════>                    │
     │                                                     │
     │  4. Receive ServerHello                             │
     │<════════════════════════════════                    │
     │                                                     │
     │  5. processCrypto(.Initial, server_hello)           │
     │────────────────────────────────────────────────────>│
     │                                                     │
     │  6. on_secret_available(.Handshake, ...)            │
     │<────────────────────────────────────────────────────│
     │                                                     │
     │  7. Receive EncryptedExtensions, Cert, CV, Finished │
     │<════════════════════════════════                    │
     │                                                     │
     │  8. processCrypto(.Handshake, ...)                  │
     │────────────────────────────────────────────────────>│
     │                                                     │
     │  9. on_secret_available(.Application, ...)          │
     │<────────────────────────────────────────────────────│
     │                                                     │
     │ 10. on_handshake_complete()                         │
     │<────────────────────────────────────────────────────│
     │                                                     │
```

### Secret Installation Flow

```text
┌──────────────────────────────────────────────────────────────────┐
│                    Secret Derivation Pipeline                     │
├──────────────────────────────────────────────────────────────────┤
│                                                                  │
│  DCID ─────> deriveInitialSecretV1() ─────> Initial Secret       │
│                      │                                           │
│                      v                                           │
│              deriveClientServerInitial()                         │
│                      │                                           │
│         ┌───────────┴───────────┐                               │
│         v                       v                                │
│  client_initial_secret   server_initial_secret                   │
│         │                       │                                │
│         v                       v                                │
│  deriveKeyIvHp()         deriveKeyIvHp()                        │
│         │                       │                                │
│    ┌────┼────┐             ┌────┼────┐                          │
│    v    v    v             v    v    v                          │
│   key  iv   hp            key  iv   hp                          │
│                                                                  │
├──────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ECDHE ─────> deriveHandshakeTraffic() ─────> Handshake Secrets  │
│                                                                  │
│  Transcript ─> deriveApplicationTraffic() ─> Application Secrets │
│                                                                  │
└──────────────────────────────────────────────────────────────────┘
```

## Design Principles

### 1. RFC-Driven Development

Every implementation block cites the relevant RFC section:

```zig
/// RFC 9001 Section 5.2 - Initial Secrets
/// initial_secret = HKDF-Extract(initial_salt, client_dst_connection_id)
pub fn deriveInitialSecretV1(dcid: []const u8) [32]u8 {
    return extract(&initial_salt_v1, dcid);
}
```

### 2. Standard Library Crypto

The default build does all cryptography with the Zig standard library.
`-Dfips=true` uses the OpenSSL FIPS provider instead ([FIPS.md](FIPS.md)).

- `std.crypto.kdf.hkdf` - HKDF operations
- `std.crypto.aead` - AEAD ciphers (AES-GCM, ChaCha20-Poly1305)
- `std.crypto.hash` - SHA-256, SHA-384
- `std.crypto.sign` - ECDSA, Ed25519
- `std.mem` - Memory operations

### 3. QUIC-Native Design

Designed for QUIC integration (RFC 9001):

- No traditional TLS record layer
- Direct CRYPTO frame processing
- Encryption level abstraction
- Transport parameter extension support

### 4. Interoperability First

Compatible with real-world implementations:

- quic-go
- quinn (Rust)
- msquic
- BoringSSL
- OpenSSL

### 5. Memory Safety

- Explicit allocator passing
- Deferred cleanup patterns
- Secret zeroization via `std.crypto.secureZero()`
- No global state (except optional trust store)

## Scope

This library supplies the TLS handshake and the key schedule. Two parts of
RFC 9001 §5 belong to the QUIC transport and are out of scope:

- **Header protection (§5.4).** `key_schedule.deriveKeyIvHp` derives the header
  protection key. Computing the mask and applying it needs the packet's sample
  and its packet number field, which only the transport has.
- **Retry integrity (§5.8).** The tag is computed over a Retry pseudo-packet
  with a fixed, published key. It uses no TLS state or secret.

## Security Considerations

### Constant-Time Operations

- Secret comparisons use `std.crypto.timing_safe.eql()`
- AEAD implementations use constant-time algorithms

### AEAD Usage Limits

RFC 8446 Section 5.5 limits enforced:

- AES-GCM: 2^24 messages before key rotation
- ChaCha20-Poly1305: 2^32 messages
- Both: 2^36 authentication failures

QUIC must set lower limits itself: 2^23 packets for AES-GCM (RFC 9001 Section 6.6).

### Transcript Integrity

- Every message of the handshake is included in the transcript hash; post-handshake messages are not
- Finished message provides cryptographic binding
- Tampering causes `FinishedVerifyFailed`

### Certificate Validation

- Validity period checked against current time
- Server name matched against the SAN; against the CN only if the certificate
  has no SAN extension, and never for an IP address
- Chain signatures verified, and each issuer name compared with the subject of
  the next certificate
- Path length and name constraints enforced
- Trust anchors: whole certificates in `Config.trusted_ca_der`, or a callback
  that sees only the key (`x509.setTrustStore`)
- Revocation: off by default; the leaf is checked with `Config.crls_der` and
  `Config.require_ocsp`

### Anti-Replay (0-RTT)

- `Config.persistent_anti_replay_store` is a store shared between connections;
  without one the server refuses 0-RTT
- `zero_rtt.AntiReplayStore` is such a store for a single process: bounded, keeps
  each ClientHello for 30 seconds, refuses 0-RTT when full or just started
- Each Context also has a window of 64 entries, which alone stops no replay

## Testing Strategy

### Unit Tests

Per-module tests in source files. The modules import each other by name, so
`zig test <file>` does not work; use the build steps:

```bash
zig build test          # all of them
zig build test-tls13    # one area; `zig build --help` lists the steps
zig build test-x509
```

### RFC Test Vectors

Official vectors from RFC appendices:

- RFC 8446 Appendix A - TLS 1.3 vectors
- RFC 9001 Appendix A.1 - QUIC initial secret vectors

### Conformance Tests

Parity testing against:

- BoringSSL (HKDF, AEAD, signatures)
- OpenSSL 3.x (EVP API, X.509)

```bash
make test-conformance
```

## Future Enhancements

- [ ] P-256 and P-384 key exchange (QUAL-351)
- [ ] P-384 and RSA-PSS signing in the default build
- [ ] AES-CCM cipher suites
- [ ] Migration to stdlib X.509 when stable

## Dependencies

Declared in `build.zig.zon`:

- `thread_pool` - used only by the `bench-threadpool` diagnostic
- `fips` - lazy, fetched only with `-Dfips=true`; links OpenSSL

In the default build all cryptographic operations use `std.crypto`:

- `std.crypto.kdf.hkdf` - Key derivation
- `std.crypto.aead.aes_gcm` - AES-GCM
- `std.crypto.aead.chacha_poly` - ChaCha20-Poly1305
- `std.crypto.hash.sha2` - SHA-256, SHA-384
- `std.crypto.sign.ecdsa` - ECDSA
- `std.crypto.sign.Ed25519` - EdDSA
