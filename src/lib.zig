// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! ztls: TLS 1.3 implementation
//!
//! A production-grade TLS 1.3 library strictly adhering to RFC 8446 (TLS 1.3)
//! and RFC 9001 (QUIC-TLS). Designed for integration into QUIC transport stacks;
//! `Config.transport_mode = .tls` selects plain TLS 1.3 over TCP instead.
//!
//! ## Features
//!
//! - **RFC-compliant**: Every implementation block cites RFC 8446/9001 sections
//! - **QUIC-native**: Works on CRYPTO frames; the caller sends the packets
//! - **Interop-first**: Auto-detects standard TLS 1.3 formats for compatibility
//!   with quic-go, quinn, msquic, and other real-world implementations
//! - **Few dependencies**: The default build uses `std.crypto`. Builds with
//!   `-Dfips=true` use the `fips` package and OpenSSL instead (docs/FIPS.md)
//! - **Modern crypto**: AES-GCM, ChaCha20-Poly1305, ECDSA, Ed25519, RSA-PSS
//! - **Full X.509 support**: Certificate parsing, chain validation, SNI matching
//! - **0-RTT**: Off by default; a server also needs an anti-replay store and
//!   `Callbacks.on_ticket_info`
//!
//! ## Quick Start
//!
//! ### Basic Client Handshake
//!
//! ```zig
//! const ztls = @import("ztls");
//! const std = @import("std");
//!
//! // Configure TLS context
//! const config = ztls.Config{
//!     .allocator = allocator,
//!     .role = .Client,
//!     .server_name = "example.com",
//!     .alpn_protocols = &.{"h3"}, // HTTP/3
//!     .quic_transport_parameters = try quic_params.encode(allocator),
//! };
//!
//! // Set up callbacks for QUIC integration
//! const callbacks = ztls.Callbacks{
//!     .on_secret_available = onSecretAvailable,
//!     .on_handshake_complete = onHandshakeComplete,
//!     .on_alert = onAlert,
//! };
//!
//! // Initialize TLS context
//! var ctx = try ztls.Context.init(config, callbacks);
//! defer ctx.deinit();
//!
//! // Client only: queue the ClientHello
//! try ctx.startClientHandshake();
//!
//! // Process incoming CRYPTO frames from QUIC
//! try ctx.processCrypto(encryption_level, crypto_data);
//!
//! // Send the outgoing CRYPTO data of each level, after every call above.
//! // The allocator must be `Config.allocator`.
//! for ([_]ztls.EncryptionLevel{ .Initial, .Handshake, .Application }) |level| {
//!     const data = ctx.pollCrypto(allocator, level) catch |err| switch (err) {
//!         error.NothingToRead => continue,
//!         else => return err,
//!     };
//!     defer allocator.free(data);
//!     try quic_conn.sendCryptoFrame(level, data);
//! }
//! ```
//!
//! ### Secret Installation Callback
//!
//! ```zig
//! fn onSecretAvailable(
//!     ctx: *ztls.Context,
//!     level: ztls.EncryptionLevel,
//!     secret: []const u8, // 32 or 48 bytes, valid only during the call
//! ) anyerror!void {
//!     // Install traffic secrets for QUIC packet protection
//! }
//! ```
//!
//! See `Callbacks.on_secret_available` for the order of the calls, which tells
//! the client secret from the server secret.
//!
//! ### Certificate Validation
//!
//! ```zig
//! const cert_config = ztls.Config{
//!     .allocator = allocator,
//!     .role = .Server,
//!     .server_cert_der = server_cert_der,
//!     .server_key_der = private_key_der,
//!     .request_client_cert = true, // Ask for a client certificate
//!     .require_client_cert = true, // Refuse clients that do not send one
//! };
//! ```
//!
//! ## RFC Compliance Matrix
//!
//! | RFC | Section | Feature | Status |
//! |-----|---------|---------|--------|
//! | RFC 8446 | §1-6 | TLS 1.3 core protocol | ✓ Implemented |
//! | RFC 8446 | §7 | Cryptographic computations (HKDF) | ✓ Implemented |
//! | RFC 8446 | §8 | 0-RTT session resumption | ✓ Implemented |
//! | RFC 9001 | §4 | QUIC-TLS integration | ✓ Implemented |
//! | RFC 9001 | §5 | Packet protection (AEAD) | ✓ Implemented |
//! | RFC 9001 | §6 | Key update for QUIC | Derivation only; a TLS KeyUpdate is refused, the transport runs the update |
//! | RFC 9001 | §8 | QUIC transport parameters | ✓ Implemented |
//! | RFC 9369 | §3.3 | QUIC v2 salt and labels | ✓ Implemented |
//! | RFC 5280 | §4 | X.509 certificate format | ✓ Core features |
//! | RFC 7301 | - | ALPN extension | ✓ Implemented |
//!
//! ## Integration Guide
//!
//! ### Integrating with a QUIC Stack
//!
//! This library is designed as the TLS component of a QUIC transport. The
//! integration points are:
//!
//! 1. **CRYPTO Frame Processing** (RFC 9001 §4.4):
//!    - QUIC receives CRYPTO frames → call `ctx.processCrypto(level, data)`
//!    - TLS produces messages → call `ctx.pollCrypto(allocator, level)` and send via QUIC
//!
//! 2. **Secret Installation** (RFC 9001 §5.1):
//!    - TLS derives traffic secrets → calls `callbacks.on_secret_available`
//!    - QUIC installs keys for packet encryption/decryption at specified level
//!
//! 3. **Transport Parameters** (RFC 9001 §8.2):
//!    - QUIC provides parameters → set `config.quic_transport_parameters`
//!    - TLS exchanges them in quic_transport_parameters extension (0x0039)
//!
//! 4. **Error Handling** (RFC 9001 §4.8):
//!    - A call fails → `alert.toQuicCryptoError(alert.fromHandshakeError(err))`
//!      is the error code for CONNECTION_CLOSE (0x0100 + alert code)
//!    - Do not send the alert itself: QUIC carries no TLS alerts in CRYPTO frames
//!
//! ### Encryption Levels (RFC 9001 §4.1)
//!
//! `EncryptionLevel` has three values:
//!
//! - `Initial`: ClientHello, ServerHello (fixed initial secrets from DCID). The
//!   0-RTT traffic secret is delivered at this level too
//! - `Handshake`: EncryptedExtensions, Certificate, CertificateVerify, Finished
//! - `Application`: 1-RTT traffic and NewSessionTicket
//!
//! ### Memory Management
//!
//! - All allocations use the provided `std.mem.Allocator`
//! - Secrets are zeroized after use (constant-time clearing)
//! - Call `ctx.deinit()` to clean up all resources
//! - Certificate buffers are caller-owned (library does not take ownership)
//!
//! ## Architecture Overview
//!
//! The library is organized into focused modules, each implementing a specific
//! aspect of the TLS 1.3 / QUIC-TLS protocol:
//!
//! ### Core Protocol Layer
//! - **tls13**: Main TLS context, handshake state machine, message processing
//! - **tls13_full**: Full TLS message parsing (ClientHello, extensions, etc.)
//! - **key_schedule**: HKDF-based key derivation (RFC 8446 §7, RFC 9001 §5.1)
//! - **record**: TLS record layer primitives, AEAD protection, nonce derivation
//!
//! ### Cryptographic Operations
//! - **x509**: X.509 certificate parsing and validation (RFC 5280 subset)
//! - **sig**: Signature scheme handling (ECDSA, RSA-PSS, Ed25519)
//! - **asn1**: Minimal ASN.1 DER decoder for certificate parsing
//!
//! ### Protocol Support
//! - **alert**: TLS alert protocol, QUIC error code mapping (RFC 9001 §4.8)
//! - **zero_rtt**: 0-RTT session tickets, anti-replay window (RFC 8446 §8)
//!
//! ## Supported Cipher Suites
//!
//! All three mandatory/recommended TLS 1.3 cipher suites (RFC 8446 §B.4):
//! - `TLS_AES_128_GCM_SHA256` (0x1301) - Fully implemented with comprehensive tests
//! - `TLS_AES_256_GCM_SHA384` (0x1302) - Fully implemented with SHA-384 key schedule
//! - `TLS_CHACHA20_POLY1305_SHA256` (0x1303) - Fully implemented with AEAD operations
//!
//! ## Supported Signature Schemes
//!
//! RFC 8446 §4.2.3:
//! - `ecdsa_secp256r1_sha256` - ECDSA with P-256 curve
//! - `ecdsa_secp384r1_sha384` - ECDSA with P-384 curve
//! - `rsa_pss_rsae_sha256` - RSA-PSS with SHA-256
//! - `ed25519` - EdDSA with Curve25519
//!
//! The default build signs with `ed25519` and `ecdsa_secp256r1_sha256` and only
//! verifies the other two. Builds with `-Dfips=true` sign with all four.
//!
//! ## Supported Named Groups
//!
//! Key exchange groups for ECDHE (RFC 8446 §4.2.7):
//! - `x25519` - Curve25519 (RFC 7748), the group of the default build
//! - `x25519_mlkem768` - the group of builds with `-Dfips=true`
//!
//! `NamedGroup` names other groups as well, but `Context.init` refuses a
//! configuration without the group of the build.
//!
//! ## Testing
//!
//! The modules import each other by name, so `zig test <file>` does not work.
//! Use the build steps:
//! ```bash
//! zig build test             # everything except the conformance suite
//! zig build test-tls13       # one area; `zig build --help` lists all steps
//! zig build test-conformance # needs the OpenSSL headers
//! ```
//!
//! ## Security Considerations
//!
//! - **Constant-time operations**: Secret comparisons use `std.crypto.timing_safe.eql()`
//! - **AEAD usage limits**: Enforced per RFC 8446 §5.5 (2^24 messages for AES-GCM)
//! - **Transcript integrity**: Tampering causes handshake failure (Finished verification)
//! - **Certificate validation**: Includes validity period, EKU, SNI matching
//! - **Anti-replay**: 0-RTT needs `Config.persistent_anti_replay_store` (RFC 8446 §8)
//! - **Downgrade protection**: ServerHello.random sentinel detection
//! - **Secret zeroization**: Keys cleared from memory via `std.crypto.secureZero()`
//!
//! ## Performance Notes
//!
//! - Transcript hashing is incremental (SHA-256/SHA-384)
//! - HKDF uses `std.crypto.kdf.hkdf.Hkdf` (optimized implementation)
//! - AEAD operations use hardware acceleration when available (AES-NI, etc.)
//! - Zero-copy parsing where possible (slices into received buffers)
//!
//! ## Known Limitations
//!
//! **Implemented:**
//! - X.509 parsing and certificate chain validation (RFC 5280)
//! - OCSP stapling (RFC 6960)
//! - SCT parsing and signature verification (RFC 6962), x509_entry only: SCTs
//!   embedded in a certificate are not supported. The handshake verifies SCTs
//!   only when `Config.trusted_ct_logs` is set.
//! - CRL checking (RFC 5280 §6.3) of the peer's leaf certificate, against the
//!   CRLs in `Config.crls_der`
//! - Advanced X.509 extensions (RFC 5280):
//!   - Name Constraints (§4.2.1.10): permitted and excluded subtrees of DNS
//!     names, IP addresses and directory names
//!   - Policy Mappings (§4.2.1.5) and Policy Constraints (§4.2.1.11): parsed.
//!     Policies are not evaluated, so a chain with `requireExplicitPolicy` is
//!     refused
//!
//! **Not yet implemented:**
//! - AES-128-CCM cipher suites (RFC 8446 §B.4, optional). They are never
//!   negotiated.
//! - **Fetching CRLs**, delta and partitioned CRLs, and CRL checks of
//!   intermediates. The application fetches CRLs and passes them in
//!   `Config.crls_der`.
//!
//! **Revocation checking is off by default:** revoked certificates are accepted
//! unless `Config.crls_der` or `Config.require_ocsp` is set. `validateChain` in
//! `x509.zig` never checks revocation itself.
//!
//! **Intentionally not supported:**
//! - Post-handshake authentication. RFC 9001 §4.4 forbids it for QUIC. In
//!   `.tls` mode see `Config.post_handshake_auth`, which is incomplete.
//!
//! ## Further Reading
//!
//! - docs/ARCHITECTURE.md and docs/API.md in the repository
//! - RFC 8446: https://www.rfc-editor.org/rfc/rfc8446.html (TLS 1.3)
//! - RFC 9001: https://www.rfc-editor.org/rfc/rfc9001.html (QUIC-TLS)
//! - RFC 9000: https://www.rfc-editor.org/rfc/rfc9000.html (QUIC Transport)
//!
//! ## License
//!
//! See LICENSE file in repository root.

const std = @import("std");

// ============================================================================
// Core TLS 1.3 Protocol Modules
// ============================================================================

/// Main TLS 1.3 context and handshake state machine (RFC 8446).
///
/// Provides:
/// - `Context`: TLS connection state management
/// - `Config`: Configuration for role, certificates, ALPN, transport params
/// - `Callbacks`: Integration hooks for secret installation and events
/// - Message processing: ClientHello, ServerHello, EncryptedExtensions, etc.
/// - Transcript hash management for Finished message verification
///
/// This is the primary module for TLS handshake orchestration.
pub const tls13 = @import("tls13");

/// HKDF-based key derivation for QUIC (RFC 8446 §7, RFC 9001 §5.1).
///
/// Provides:
/// - HKDF-Extract and HKDF-Expand operations
/// - Initial secrets from connection ID (DCID)
/// - Traffic secret derivation (Early, Handshake, Application)
/// - Key update support for forward secrecy
/// - QUIC header protection key derivation
///
/// Uses `std.crypto.kdf.hkdf.Hkdf` for cryptographic operations.
pub const key_schedule = @import("quic_tls");

/// TLS 1.3 record layer primitives and AEAD protection (RFC 8446 §5).
///
/// Provides:
/// - `TLSPlaintext` and `TLSInnerPlaintext` record framing
/// - AEAD encryption/decryption (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
/// - Nonce derivation (XOR of sequence number with IV)
/// - Usage limit tracking (2^24 messages for AES-GCM per RFC 8446 §5.5)
/// - Record padding and content type handling
///
/// Note: `Context` does not protect records or packets. The transport does,
/// with these primitives if it likes.
pub const record = @import("record");

// ============================================================================
// Certificate and Signature Handling
// ============================================================================

/// X.509 certificate parsing and validation (RFC 5280 subset).
///
/// Provides:
/// - DER-encoded certificate parsing
/// - Subject Alternative Name (SAN) extraction and SNI matching
/// - Validity period checking (notBefore, notAfter)
/// - Extended Key Usage (EKU) validation (serverAuth, clientAuth)
/// - Basic Constraints processing (CA flag, path length)
/// - SubjectPublicKeyInfo extraction for signature verification
///
/// Also includes:
/// - Full certificate chain validation with path length constraints
/// - OCSP stapling support (DER parsing, response verification)
///
/// **Revocation Checking (SEC-007):** `validateChain` does not check
/// revocation, so it accepts revoked certificates. The handshake checks the
/// peer's leaf when `Config.crls_der` (RFC 5280 §6.3) or `Config.require_ocsp`
/// is set. CRLs are never fetched. See the limitations in `x509.zig`.
///
/// Migration to `std.crypto.x509` planned when stdlib API stabilizes.
pub const x509 = @import("x509");

/// Signature scheme handling and verification (RFC 8446 §4.2.3, §4.4.3).
///
/// Provides:
/// - SignatureScheme enum (ECDSA, RSA-PSS, Ed25519)
/// - SubjectPublicKeyInfo (SPKI) parsing from certificates
/// - Signature verification for CertificateVerify messages
/// - Support for:
///   - `ecdsa_secp256r1_sha256` (P-256 + SHA-256)
///   - `ecdsa_secp384r1_sha384` (P-384 + SHA-384)
///   - `rsa_pss_rsae_sha256` (RSA-PSS + SHA-256)
///   - `ed25519` (EdDSA with Curve25519)
///
/// Uses `std.crypto.sign` for cryptographic operations.
pub const sig = @import("sig");

/// OCSP stapling validation helpers (RFC 6960).
///
/// Provides:
/// - DER parsing for OCSPResponse and BasicOCSPResponse
/// - Stapled response validation against certificate chains
/// - Responder certificate EKU enforcement
pub const ocsp = @import("ocsp");

/// Signed Certificate Timestamp (SCT) utilities (RFC 6962).
///
/// Provides:
/// - Parsing of the SignedCertificateTimestampList extension
/// - Lightweight view structs for SCT entries
/// - Signature verification against trusted logs (`sct.verify`), for SCTs from
///   the TLS extension or an OCSP response. A parsed SCT is unverified.
pub const sct = @import("sct");

/// Minimal ASN.1 DER decoder for X.509 certificate parsing.
///
/// Provides:
/// - Tag-Length-Value (TLV) parsing
/// - SEQUENCE, INTEGER, BIT STRING, OCTET STRING, OID decoding
/// - UTC Time and Generalized Time parsing
/// - Length encoding (definite form, up to 4 octets)
///
/// This is a focused subset of ASN.1 DER specifically for certificate
/// parsing. Migration to `std.crypto.asn1` planned when available.
pub const asn1 = @import("asn1");

// ============================================================================
// Protocol Support Modules
// ============================================================================

/// TLS alert protocol and QUIC error code mapping (RFC 8446 §6, RFC 9001 §4.8).
///
/// Provides:
/// - `AlertDescription`: All TLS 1.3 alert codes
/// - `AlertLevel`: warning (1) or fatal (2)
/// - `Alert`: Packed 2-byte alert message structure
/// - `toQuicCryptoError()`: Maps alerts to QUIC CRYPTO_ERROR (0x0100 + alert)
/// - `fromHandshakeError()`: Maps an error of the handshake to its alert. This
///   function stays public, so that transports can choose the close code
///
/// Examples:
/// - `decode_error` (50) → QUIC CRYPTO_ERROR 0x0132
/// - `certificate_expired` (45) → QUIC CRYPTO_ERROR 0x012D
pub const alert = @import("alert");

/// 0-RTT session ticket tracking and anti-replay (RFC 8446 §8).
///
/// Provides:
/// - `TicketState`: Session ticket management
/// - `AntiReplayStore`: anti-replay store for a server that is one process
/// - `PersistentAntiReplayStore`: interface for a store shared by several servers
/// - `AntiReplayWindow`: the window inside one connection
pub const zero_rtt = @import("zero_rtt");

/// Full TLS 1.3 message parsing and extension handling (RFC 8446 §4).
///
/// Provides:
/// - ClientHello, ServerHello message parsing
/// - Extension parsing: ALPN, SNI, key_share, supported_groups, etc.
/// - `ExtensionType`: All TLS 1.3 extensions including QUIC transport params
/// - `CipherSuite`: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, etc.
/// - `NamedGroup`: x25519, x25519_mlkem768 and others that are not usable
///
/// This is the "INTEROP FIRST" module that handles real-world TLS formats
/// for compatibility with quic-go, quinn, msquic.
pub const tls13_full = @import("tls13_full");

// PERF-237b: src/parallel.zig was removed in 0.2.0. The thread-pool-backed
// batch operations (`parallelCertificateValidate`, `parallelSignatureVerify`,
// `parallelAeadSeal`, `parallelKeyDerive`) and the global pool lifecycle
// helpers no longer ship as part of the public API. Callers that needed
// parallelism should drive batches with their own thread pool against the
// per-op primitives in `sig` / `x509` / `record`. See CHANGELOG.md 0.2.0.

// ============================================================================
// Convenience Type Re-exports
// ============================================================================
// These are the most commonly used types from the modules above, re-exported
// at the top level for ergonomic API usage.

/// TLS connection context (main state machine).
///
/// Usage:
/// ```zig
/// var ctx = try ztls.Context.init(config, callbacks);
/// defer ctx.deinit();
/// ```
pub const Context = tls13.Context;

/// Configuration for TLS context initialization.
///
/// Fields:
/// - `allocator`: Allocator for handshake buffers and transcript storage
/// - `role`: `.Client` or `.Server`
/// - `server_name`: SNI for certificate validation (client only)
/// - `alpn_protocols`: Supported application protocols (e.g., "h3" for HTTP/3)
/// - `quic_transport_parameters`: QUIC transport parameters (RFC 9001 §8.2)
/// - `server_cert_der` / `server_key_der`: Server leaf certificate and private key (server only)
/// - `request_client_cert`: Whether to request a client certificate (server only)
/// - `require_client_cert`: Whether to refuse a client that sends none (server only)
pub const Config = tls13.Config;

/// Callback functions for transport integration. All are optional.
///
/// - `on_secret_available`: Called when new encryption level secrets are ready;
///   without it the transport gets no keys
/// - `on_handshake_metadata`: ALPN or transport parameters became known
/// - `on_peer_finished`: The peer's Finished message verified
/// - `on_handshake_complete`: Called when handshake finishes successfully
/// - `on_alert`: Called when a TLS alert is received (`Context.deliverAlert`)
/// - `on_ticket_lookup`: Server: return the PSK of a session ticket
/// - `on_ticket_info`: Server: describe a session ticket. It stays optional;
///   without it 0-RTT is refused and resumption still works
/// - `on_session_ticket`: GAP-0132 — invoked on the client when a server
///   NewSessionTicket message arrives. Receives a `ParsedNewSessionTicket`
///   with borrowed slices into the inbound frame; copy if you need to
///   persist the ticket beyond the call.
pub const Callbacks = tls13.Callbacks;

/// TLS role: client or server.
pub const Role = tls13.Role;

/// Transport mode for the TLS 1.3 handshake: `.quic` (default, RFC 9001 §8.2
/// mandatory transport parameters) or `.tls` (RFC 8446 plain TLS over TCP,
/// transport parameters optional/absent). See `Config.transport_mode`.
pub const TransportMode = tls13.TransportMode;

/// QUIC encryption levels (RFC 9001 §4.1).
///
/// Values:
/// - `Initial`: ClientHello, ServerHello, and the 0-RTT traffic secret
/// - `Handshake`: EncryptedExtensions, Certificate, Finished
/// - `Application`: 1-RTT protected traffic
pub const EncryptionLevel = tls13.EncryptionLevel;

/// What the peers negotiated, passed to `Callbacks.on_handshake_metadata`.
///
/// Contains:
/// - Negotiated ALPN protocol
/// - Local and peer QUIC transport parameters
pub const HandshakeMetadata = tls13.HandshakeMetadata;

/// Signature algorithm identifiers (RFC 8446 §4.2.3).
///
/// Supported schemes:
/// - `ecdsa_secp256r1_sha256`
/// - `ecdsa_secp384r1_sha384`
/// - `rsa_pss_rsae_sha256`
/// - `ed25519`
pub const SignatureScheme = tls13.SignatureScheme;

/// TLS 1.3 cipher suite identifiers (RFC 8446 §B.4).
///
/// Values:
/// - `TLS_AES_128_GCM_SHA256` (0x1301)
/// - `TLS_AES_256_GCM_SHA384` (0x1302)
/// - `TLS_CHACHA20_POLY1305_SHA256` (0x1303)
pub const CipherSuite = tls13_full.CipherSuite;

/// ECDHE key exchange groups (RFC 8446 §4.2.7).
///
/// Usable groups:
/// - `x25519` in the default build
/// - `x25519_mlkem768` in builds with `-Dfips=true`
pub const NamedGroup = tls13_full.NamedGroup;

/// TLS extension type identifiers (RFC 8446 §4.2).
///
/// Includes:
/// - Standard extensions: server_name (0), ALPN (16), key_share (51)
/// - QUIC-specific: quic_transport_parameters (0x0039)
pub const ExtensionType = tls13_full.ExtensionType;

/// Hash algorithm abstraction for key derivation.
///
/// Provides:
/// - SHA-256 for TLS_AES_128_GCM_SHA256
/// - SHA-384 for TLS_AES_256_GCM_SHA384
pub const H = key_schedule.H;

/// Initial salt for QUIC v1 key derivation (RFC 9001 §5.2).
///
/// Fixed value: `0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`
pub const initial_salt_v1 = key_schedule.initial_salt_v1;

/// Initial salt for QUIC v2 key derivation (RFC 9369 §3.3.1).
///
/// Fixed value: `0x0dede3def700a6db819381be6e269dcbf9bd2ed9`
pub const initial_salt_v2 = key_schedule.initial_salt_v2;

/// TLS alert description codes (RFC 8446 §6.2).
///
/// Examples:
/// - `close_notify` (0)
/// - `handshake_failure` (40)
/// - `certificate_expired` (45)
/// - `decode_error` (50)
pub const AlertDescription = alert.AlertDescription;

/// TLS alert severity: warning or fatal.
pub const AlertLevel = alert.AlertLevel;

/// Encoded TLS alert message (2 bytes: level + description).
pub const Alert = alert.Alert;

// ============================================================================
// Observability (otel)
// ============================================================================

/// Observability seam (otel). `enabled` is always false in this version, and
/// there is no build option for it: every call is a comptime-known no-op
/// (verified by tests/observability_disabled_test.zig). Imported as a named
/// module so it lives in a single module tree across all consumers.
pub const observability = @import("observability");

/// Bootstrap helper for otel providers. An empty struct in this version,
/// because `observability.enabled` is false.
pub const observability_init = if (observability.enabled)
    @import("observability_init")
else
    struct {};

// Version information
pub const version = std.SemanticVersion{
    .major = 0,
    .minor = 1,
    .patch = 32,
};

test {
    // Run tests for all modules
    std.testing.refAllDecls(@This());
}

test "version matches build.zig.zon" {
    // QUAL-385: build.zig.zon is the source of truth for the package version.
    const package = try std.SemanticVersion.parse(@import("build_options").package_version);
    try std.testing.expectEqual(package, version);
}

// PERF-237b (0.2.0): the previous "parallel re-export is reachable" smoke
// test was removed alongside the deleted `src/parallel.zig`.
