// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! TLS 1.3 Configuration
//!
//! This module provides the Config struct for configuring TLS 1.3 handshake behavior.
//!
//! # RFC References
//! - **RFC 8446 §4.1.2**: ClientHello (cipher_suites, supported_groups, signature_algorithms)
//! - **RFC 8446 §4.2**: Extensions (ALPN, key_share)
//! - **RFC 8446 §4.4.2**: Certificate message
//! - **RFC 8446 §4.2.10**: 0-RTT early data extension
//! - **RFC 7301**: Application-Layer Protocol Negotiation (ALPN)
//! - **RFC 9001 §8.2**: QUIC transport parameters extension
//!
//! # Usage
//!
//! ```zig
//! const config = Config{
//!     .allocator = allocator,
//!     .role = .Client,
//!     .server_name = "example.com",
//!     .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
//!     .supported_groups = &.{.x25519},
//!     .supported_signature_schemes = &.{.ed25519},
//!     .alpn_protocols = &.{"h3"},
//!     .quic_transport_parameters = encoded_params,
//! };
//! ```

const std = @import("std");
const tls13_full = @import("tls13_full");
const cb = @import("crypto_backend");
const sct = @import("sct");
const zero_rtt = @import("zero_rtt");
const x509 = @import("x509");

// Import types from modularized tls13 package
const types = @import("types.zig");
const Hash = @import("quic_tls").Hash;
pub const Role = types.Role;
pub const TransportMode = types.TransportMode;

/// TLS 1.3 Configuration
///
/// Defines parameters for TLS 1.3 handshake negotiation including:
/// - Cipher suite preferences
/// - ECDHE group selection
/// - Signature algorithm support
/// - ALPN protocol list
/// - QUIC transport parameters
/// - Certificate and private key (server role)
/// - 0-RTT and OCSP/SCT requirements
///
/// RFC 8446 §4: Handshake Protocol
/// - §4.1.2: ClientHello message fields
/// - §4.2: Extensions (ALPN, supported_groups, signature_algorithms, key_share)
/// - §7: Cryptographic Computations (key schedule driven by negotiated suite)
///
/// # Usage
///
/// ```zig
/// const config = Config{
///     .allocator = allocator,
///     .role = .Client,
///     .server_name = "example.com",
///     .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
///     .supported_groups = &.{.x25519},
///     .supported_signature_schemes = &.{.ed25519},
///     .alpn_protocols = &.{"h3"},
///     .quic_transport_parameters = encoded_params,
/// };
/// ```
pub const Config = struct {
    /// Allocator used for handshake buffers, transcript storage, and temporary allocations.
    /// All Context operations use this allocator for memory management.
    allocator: std.mem.Allocator,

    /// Role of the local endpoint (Client or Server).
    /// Drives handshake flow direction and message generation logic.
    /// - Client: Initiates handshake with ClientHello, verifies server certificate
    /// - Server: Responds to ClientHello, provides certificate and Finished first
    role: Role,

    /// Cipher suites offered (client) or accepted (server) in preference order.
    /// RFC 8446 §4.1.2: ClientHello cipher_suites, §4.1.3: ServerHello cipher_suite.
    ///
    /// **Role:** Both (client offers, server selects).
    ///
    /// **Valid values:** TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
    /// TLS_CHACHA20_POLY1305_SHA256. Slice must be non-empty.
    ///
    /// Negotiation: First match between client offer and server preference wins.
    ///
    /// **Default (non-fips):** [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
    /// TLS_CHACHA20_POLY1305_SHA256]. **Default (-Dfips=true):** ChaCha is
    /// dropped (FIPS-140-3 allows only AES-GCM record protection).
    supported_cipher_suites: []const tls13_full.CipherSuite = if (cb.fips_enabled) &.{
        tls13_full.CipherSuite.TLS_AES_128_GCM_SHA256,
        tls13_full.CipherSuite.TLS_AES_256_GCM_SHA384,
    } else &.{
        tls13_full.CipherSuite.TLS_AES_128_GCM_SHA256,
        tls13_full.CipherSuite.TLS_AES_256_GCM_SHA384,
        tls13_full.CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    },

    /// Named groups advertised for ECDHE key agreement (RFC 8446 §4.2.7).
    /// Used in supported_groups and key_share extensions.
    ///
    /// **Role:** Both (client advertises, server selects).
    ///
    /// The active group must be configured: x25519 in standard mode, or
    /// x25519_mlkem768 in FIPS mode. Standalone X25519 is not a FIPS fallback.
    /// The client emits one key share for the active group.
    supported_groups: []const tls13_full.NamedGroup = if (cb.fips_enabled)
        &.{tls13_full.NamedGroup.x25519_mlkem768}
    else
        &.{tls13_full.NamedGroup.x25519},

    /// Signature algorithms allowed for certificate authentication (RFC 8446 §4.2.3).
    /// Sent in signature_algorithms extension, used to verify CertificateVerify.
    ///
    /// **Role:** Both (client advertises, server selects for signing).
    ///
    /// **Valid values:** ed25519, ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
    /// rsa_pss_rsae_sha256. Slice must be non-empty. The selected scheme must
    /// be compatible with the certificate key type (server_cert_der / client_cert_der).
    ///
    /// **Default:** [ed25519]
    supported_signature_schemes: []const tls13_full.SignatureScheme = &.{tls13_full.SignatureScheme.ed25519},

    /// Ordered list of ALPN protocol identifiers to negotiate (RFC 7301).
    /// Sent in application_layer_protocol_negotiation extension.
    ///
    /// **Role:** Both (client offers list, server selects one).
    ///
    /// **Valid values:** Each protocol name is 1-255 bytes (RFC 7301 length constraint).
    /// Common values: ["h3"] for HTTP/3, ["h2"] for HTTP/2.
    /// Server selects first match in its preference order from client's list, of
    /// which it considers the first 64 names.
    ///
    /// Without a common protocol the handshake fails (`AlpnNegotiationFailed`,
    /// no_application_protocol). If only one side uses ALPN it fails in `.quic`
    /// mode (RFC 9001 §8.1) and goes on without a protocol in `.tls` mode, where
    /// `Context.negotiatedAlpn` is then null.
    ///
    /// **Default:** null (ALPN not negotiated; acceptable for some QUIC applications).
    alpn_protocols: ?[]const []const u8 = null,

    /// Raw QUIC transport parameters to advertise (RFC 9001 §8.2).
    /// Carried in quic_transport_parameters extension (0x0039).
    ///
    /// **Role:** Both.
    /// - Client: Sent in ClientHello extensions.
    /// - Server: Sent in EncryptedExtensions.
    ///
    /// **Valid values:** Opaque binary blob in RFC 9000 §18 encoding.
    /// Contains max_idle_timeout, initial_max_data, etc.
    /// Maximum length bounded by ClientHello / EncryptedExtensions size limits.
    ///
    /// **Default:** null (no transport parameters; will cause handshake failure in QUIC).
    quic_transport_parameters: ?[]const u8 = null,

    /// Transport mode (RFC 8446 plain TLS vs RFC 9001 QUIC). See `TransportMode`.
    ///
    /// **Default `.quic`** preserves the historical mandatory-transport-parameters
    /// behavior for every existing QUIC consumer byte-for-byte. Set `.tls` for a
    /// pure-TCP TLS 1.3 endpoint: neither side may send
    /// `quic_transport_parameters`.
    ///
    /// **Role:** Both.
    /// **Interactions:** In `.tls` mode `quic_transport_parameters` is ignored (no
    /// 0x0039 extension is sent), and a peer that sends the extension is refused
    /// with `UnsolicitedExtension` (RFC 9001 §8.2). Both sides must therefore use
    /// the same mode, also with this library on both ends of a TCP connection.
    transport_mode: TransportMode = .quic,

    /// Allow 0-RTT early data (RFC 8446 §4.2.10).
    /// The client then offers it together with a resumption PSK, and the server
    /// may accept it. `Context.early_data` holds the outcome.
    ///
    /// **Role:** Both.
    ///
    /// **Requires:**
    /// - Client: `resumption_psk`, `resumption_ticket` and the two age fields. Set
    ///   `resumption_cipher_suite` too: `Context.earlyDataCipherSuite` is the
    ///   suite to encrypt with. An external PSK does not carry early data. Not
    ///   offered after a HelloRetryRequest
    /// - Server: `persistent_anti_replay_store` and `Callbacks.on_ticket_info`;
    ///   without either, 0-RTT is refused in favour of 1-RTT
    /// - Application-level replay safety
    /// - `zero_rtt_limits` should be configured to bound early data volume
    ///
    /// **Default:** false (0-RTT disabled)
    enable_early_data: bool = false,

    /// Limits for 0-RTT early data (RFC 8446 §4.2.10, CWE-400 prevention).
    ///
    /// Controls the maximum amount of 0-RTT data that can be accepted to prevent
    /// DoS attacks. In .tls mode the record layer reports early data through
    /// `Context.recordEarlyData`, which enforces the limit. In .quic mode the
    /// transport's flow control limits it instead (RFC 9001 §4.6.1). Zero refuses
    /// 0-RTT in both.
    ///
    /// ## Security Considerations
    ///
    /// - **Default 16KB**: Balances utility and DoS risk
    /// - **Higher limits**: Increase replay/amplification attack surface
    /// - **Lower limits**: Reduce attack surface but limit 0-RTT utility
    ///
    /// ## Example
    ///
    /// ```zig
    /// .zero_rtt_limits = .{ .max_early_data_size = 8192 }, // 8KB limit
    /// ```
    ///
    /// Default: 16KB max_early_data_size
    zero_rtt_limits: zero_rtt.ZeroRttLimits = .{},

    /// SEC-065/085: Optional persistent cross-connection anti-replay store.
    ///
    /// When non-null, the server checks every inbound 0-RTT ClientHello
    /// random against this backend before accepting early data. A backend
    /// error (BackendUnavailable / BackendError) is treated fail-closed —
    /// the 0-RTT attempt is rejected and the handshake falls back to 1-RTT.
    ///
    /// When null, 0-RTT is refused and every handshake is 1-RTT: the per-
    /// Context `AntiReplayWindow` does not outlive the connection, so it would
    /// accept every replay (RFC 8446 §8). For a server that is one process use
    /// one `zero_rtt.AntiReplayStore` for all connections; servers that share
    /// tickets MUST share the store.
    ///
    /// See `src/zero_rtt.zig:PersistentAntiReplayStore` for the interface
    /// and an example Redis implementation in the doc comments.
    persistent_anti_replay_store: ?zero_rtt.PersistentAntiReplayStore = null,

    /// DER-encoded server certificate (leaf) for authentication.
    /// RFC 8446 §4.4.2: Certificate message contains certificate_list.
    ///
    /// **Role:** Server only.
    ///
    /// **Requires:** `server_key_der` must also be set (the private key that
    /// corresponds to this certificate's public key). Without it the server can
    /// only resume: a full handshake fails with `MismatchedCertificateAndKey`.
    ///
    /// Must be valid X.509v3 certificate with:
    /// - digitalSignature key usage
    /// - serverAuth extended key usage
    /// - Valid subject alternative names matching peer's SNI
    ///
    /// **Default:** null (no certificate; client role or testing).
    server_cert_der: ?[]const u8 = null,

    /// DER certificates of the intermediate CAs that lead from
    /// `server_cert_der` to a root, sent after it in the same Certificate
    /// message (RFC 8446 §4.4.2). Without them a client that knows only the
    /// root refuses a certificate issued by an intermediate.
    ///
    /// The first one issued `server_cert_der`, and each of the others the one
    /// before it. The root may be left out if every peer has it in a list such
    /// as `trusted_ca_der`. For a peer that uses `x509.setTrustStore` add it as
    /// the last entry: there the last certificate sent is the anchor.
    ///
    /// The list is sent as it is: neither its order nor its signatures are
    /// checked. Only the leaf gets extensions.
    ///
    /// **Role:** Server only. Ignored without `server_cert_der`.
    ///
    /// **Valid values:** no empty entry, and at most 2^24 - 1 bytes in the whole
    /// message; otherwise `Context.init` returns
    /// `ConfigError.InvalidIntermediates`. Peers set lower limits. This
    /// library takes messages of up to 64 KiB and verifies chains of up to 10
    /// certificates, root included.
    ///
    /// **Default:** null (only the leaf is sent).
    server_intermediates_der: ?[]const []const u8 = null,

    /// DER-encoded private key for server authentication.
    /// Used to generate CertificateVerify signature over transcript hash (RFC 8446 §4.4.3).
    ///
    /// **Role:** Server only.
    ///
    /// **Requires:** `server_cert_der` must also be set (the certificate whose
    /// public key corresponds to this private key).
    ///
    /// **Valid values:** PKCS#8, for ECDSA also SEC1 (ECPrivateKey, RFC 5915).
    /// Supported key types: Ed25519 and ECDSA P-256; with `-Dfips=true` also
    /// ECDSA P-384 and RSA (RSA-PSS signatures). The scheme for it must be
    /// listed in `supported_signature_schemes`. With another key type the server
    /// can only resume: a full handshake fails with `NoSignatureScheme`. With a
    /// key that cannot be read or does not fit the certificate's type it fails
    /// with `BadKey`.
    ///
    /// **Default:** null (no private key; client role or testing).
    server_key_der: ?[]const u8 = null,

    /// Server secret for HelloRetryRequest cookie generation (Server role only).
    /// RFC 8446 §4.1.4: Used to create HMAC-authenticated cookies.
    ///
    /// The cookie is HMAC-SHA256(server_secret, client_random || transcript_hash || timestamp)
    /// followed by the timestamp. It is valid for 10 seconds.
    ///
    /// The HelloRetryRequest is not stateless: the Context keeps the hash of the
    /// first ClientHello, so the second one must reach the same Context. Sharing
    /// the secret between servers therefore gains nothing.
    ///
    /// If you set it, use 32 or more random bytes and keep them secret.
    /// If null, the Context generates a random secret on its first HelloRetryRequest.
    ///
    /// Default: null (auto-generated)
    server_secret: ?[]const u8 = null,

    /// Require the peer to present a stapled OCSP response (RFC 6960, RFC 6066 §8).
    ///
    /// When `true`:
    /// - Handshake aborts if Certificate message omits OCSP data
    /// - Handshake aborts if OCSP response validation fails
    /// - Provides revocation checking without client-side OCSP queries
    ///
    /// When `false` (default):
    /// - Certificates are accepted without revocation status verification
    /// - Revoked certificates may be accepted if attacker controls the connection
    /// - Suitable only when revocation checking is handled externally or
    ///   for environments where OCSP stapling is not universally deployed
    ///
    /// ## Security Warning
    ///
    /// **Default `false` accepts certificates without revocation checking!**
    ///
    /// Compromised or revoked certificates will be accepted unless OCSP stapling
    /// is required. This is a security trade-off for compatibility:
    /// - Many servers don't support OCSP stapling
    /// - Requiring stapling would break connections to those servers
    ///
    /// ## Recommendations
    ///
    /// - **High-security environments**: Set `require_ocsp = true`
    /// - **General use**: Leave as `false`, but monitor for revocation issues
    /// - **Internal/trusted networks**: May leave as `false` if CA controls revocation
    ///
    /// ## RFC References
    /// - RFC 6960: Online Certificate Status Protocol (OCSP)
    /// - RFC 6066 §8: Certificate Status Request extension (status_request)
    /// - RFC 8446 §4.4.2.1: OCSP status in TLS 1.3 Certificate message
    ///
    /// ## Limitations
    ///
    /// This implementation only validates OCSP responses stapled by the server.
    /// Active OCSP queries (client-side fetching) are not implemented.
    /// For CRL checking, see `crls_der`.
    ///
    /// A staple that is present is always checked, and the handshake aborts if
    /// it is bad. One exception: many CAs still identify the certificate by a
    /// SHA-1 hash of its issuer, which the library does not accept. If that is
    /// all that is wrong with a staple, it counts as absent. The handshake then
    /// aborts only with `require_ocsp`, or if the certificate demands a staple
    /// (must-staple, RFC 7633).
    ///
    /// The client asks for a staple (status_request, RFC 6066 §8) if this field
    /// or `trusted_ct_logs` is set. Then a must-staple certificate without a
    /// staple is refused. Otherwise the server had no chance to staple: such a
    /// certificate is accepted, and a staple sent all the same ends the
    /// handshake with `UnsolicitedExtension` (RFC 8446 §4.2). A server never
    /// asks, so it refuses a staple with a client certificate and does not
    /// enforce must-staple.
    require_ocsp: bool = false,

    /// Check the peer's leaf certificate against these DER CRLs (RFC 5280 §6.3).
    ///
    /// **Role:** Client (server certificate) and Server (client certificate).
    ///
    /// Setting this makes a CRL mandatory: the handshake aborts unless one of
    /// the CRLs is from the leaf's issuer, correctly signed, current, and does
    /// not list the leaf. An empty slice therefore rejects every certificate.
    /// Intermediates are not checked, and a resumed (PSK) handshake has no
    /// certificate to check. CRLs with a critical extension, such as delta and
    /// partitioned CRLs, are not supported and count as unusable.
    ///
    /// The library never fetches CRLs. The slices are borrowed and must outlive
    /// the Context; refresh them before their nextUpdate. They are parsed and
    /// verified again on every handshake.
    ///
    /// **Default:** null (no CRL checking).
    crls_der: ?[]const []const u8 = null,

    /// Require Signed Certificate Timestamps (SCTs) (RFC 6962).
    ///
    /// **Without `trusted_ct_logs` this checks only that an SCT list is
    /// present in the TLS extension and well-formed. No signature is verified,
    /// so a made-up SCT passes, and it proves nothing about Certificate
    /// Transparency.**
    ///
    /// With `trusted_ct_logs`, the handshake aborts unless at least one SCT
    /// verifies.
    ///
    /// The client asks for SCTs (signed_certificate_timestamp, RFC 6962 §3.3.1)
    /// if this field, `trusted_ct_logs` or `on_sct_list` is set. Otherwise an
    /// SCT list ends the handshake with `UnsolicitedExtension` (RFC 8446 §4.2).
    ///
    /// SCTs embedded in the certificate never count, and most public CAs
    /// deliver them only that way: this field refuses such servers.
    ///
    /// **Role:** Client only (validates server certificate transparency).
    ///
    /// **Interactions:** When `on_sct_list` is also set, the callback is invoked
    /// for additional validation or logging. If `on_sct_list` returns an error,
    /// the handshake aborts regardless of this field's value.
    ///
    /// **Default:** false (SCTs not required).
    require_scts: bool = false,

    /// Certificate Transparency logs whose SCTs the client trusts.
    ///
    /// When set, the SCTs from the TLS extension and from the stapled OCSP
    /// response are verified against the server's validated leaf certificate
    /// (RFC 6962 §5.2). Only an SCT that a log in this list signed counts for
    /// `require_scts` or reaches `on_sct_list`; any other SCT is ignored. An
    /// empty slice trusts no log.
    ///
    /// SCTs embedded in the certificate are not supported and never count.
    /// Most public CAs deliver SCTs only that way, so with `require_scts` such
    /// servers are refused.
    ///
    /// On its own this field does not demand an SCT: set
    /// `require_scts`, which demands one SCT, or a stricter policy in
    /// `on_sct_list` as well. It also makes the client ask for a staple, with
    /// the effects described at `require_ocsp`. A resumed (PSK) handshake has no
    /// certificate and checks no SCTs.
    ///
    /// The library does not fetch or update log lists. The slices are borrowed
    /// and must outlive the Context.
    ///
    /// **Role:** Client only.
    ///
    /// **Default:** null (SCT signatures are not verified).
    trusted_ct_logs: ?[]const sct.LogKey = null,

    /// Optional callback invoked with the SCT list for additional validation or
    /// telemetry. The SCTs are UNVERIFIED unless `trusted_ct_logs` is set; then
    /// the callback gets those that verified, possibly none. One SCT may appear
    /// twice, so count distinct log IDs. The callback must not retain references
    /// to the provided slice beyond its lifetime.
    ///
    /// **Role:** Client only.
    ///
    /// **Interactions:** Called when SCT data is present in the Certificate message,
    /// regardless of `require_scts` setting. If the callback returns an error,
    /// the handshake aborts.
    ///
    /// **Default:** null (no SCT callback).
    on_sct_list: ?*const fn ([]const sct.SignedCertificateTimestamp) anyerror!void = null,

    /// Server name (SNI) for certificate hostname validation.
    /// RFC 6066 §3: Server Name Indication extension.
    ///
    /// **Role:** Client only.
    ///
    /// When set, the client will:
    /// - Include SNI extension in ClientHello
    /// - Validate server certificate against this hostname (RFC 5280 §4.2.1.6)
    ///
    /// **Valid values:** DNS hostname (e.g., "example.com") or IP address. An IP
    /// address is not sent as SNI and matches only an iPAddress SAN.
    /// Supports wildcard matching against certificate SANs (e.g., "*.example.com").
    ///
    /// **Default:** null. No SNI is sent, and a handshake in which the server
    /// authenticates with a certificate fails with `MissingServerName`, unless
    /// `allow_insecure` turns validation off.
    server_name: ?[]const u8 = null,

    /// Per-connection trust anchors: DER-encoded CA certificate(s) the client
    /// trusts for THIS connection when verifying the peer's chain. Used instead
    /// of the process-global trust store so a caller can
    /// pin a specific CA per connection without affecting other TLS clients in
    /// the same process.
    ///
    /// When set, peer-chain validation (a) requires the path to end in one of
    /// these certificates, compared as a whole and not by key, and (b) appends
    /// any missing anchor to the presented chain so a peer that sends only its
    /// leaf (no intermediates / root) still builds a complete path to the
    /// anchor. This is what makes a
    /// CA-issued cluster peer cert verify when the server presents leaf-only
    /// (geode GAP-0838: GEODE_CLUSTER_CA_CERT plumbed here).
    ///
    /// A presented CA certificate with the name and key of a listed one, such as
    /// a cross-signed or renewed copy, is replaced by the listed one. A peer
    /// whose own certificate is self-signed must send a listed certificate.
    ///
    /// A path ends only at a self-signed certificate. To list a sub-CA, list its
    /// root as well; the name constraints, path length and validity of both then
    /// apply. The root alone is enough if peers send the sub-CA.
    ///
    /// **Role:** Client (verifying the server's certificate) and Server
    /// (verifying a client certificate when `request_client_cert` is set;
    /// SONNY-6457): the anchors that issued the presented chain are appended
    /// by subject/issuer match, so several unrelated anchors may be listed.
    /// **Default:** null (fall back to the global trust store). An empty list
    /// trusts nothing: every peer certificate is refused.
    trusted_ca_der: ?[]const []const u8 = null,

    /// SEC-077: Certificate-validation mode. Defaults to full validation.
    /// To use `.testing_only_i_know_what_i_am_doing`, the library must be
    /// built with `-Dtls-insecure-testing=true`; otherwise `Context.init`
    /// panics, for clients and servers alike.
    ///
    /// **Role:** Both (affects validation of peer's certificate).
    ///
    /// When `.testing_only_i_know_what_i_am_doing`:
    /// - Certificate chain validation is skipped
    /// - Hostname/SNI validation is skipped
    /// - Expiry checks are skipped
    /// - EKU and KeyUsage checks are skipped
    ///
    /// **Security:** This is a **DANGEROUS** option. Production builds
    /// (where `-Dtls-insecure-testing` is absent / false) will `@panic`
    /// in `Context.init` if this variant is set, preventing accidental use.
    ///
    /// **Default:** `.secure` (full validation required).
    allow_insecure: x509.InsecureValidation = .secure,

    /// Server: request client certificate during handshake (RFC 8446 §4.3.2).
    /// When true, the server sends a CertificateRequest message after
    /// EncryptedExtensions, and the client responds with Certificate +
    /// CertificateVerify before Finished.
    ///
    /// This is a request, not a requirement: a client without a certificate
    /// answers with an empty Certificate and the handshake completes with an
    /// unidentified client (`Context.peer_authentication == .declined`). Set
    /// `require_client_cert` to refuse such clients. A certificate that is
    /// sent must always verify.
    ///
    /// A PSK handshake carries no client certificate: RFC 8446 §4.3.2 forbids
    /// CertificateRequest when a PSK is selected, so the client is identified
    /// by the PSK alone (`.psk`). Servers that need the certificate identity
    /// must bind it to the ticket or offer no PSKs.
    ///
    /// Note: RFC 9001 forbids *post-handshake* client auth in QUIC, but
    /// *initial handshake* client auth (CertificateRequest before server
    /// Finished) is fully supported.
    ///
    /// Default: false (no client certificate requested)
    request_client_cert: bool = false,

    /// Server: refuse a client that answers the CertificateRequest with an
    /// empty Certificate. The handshake fails with
    /// `HandshakeError.ClientCertificateRequired` and a `certificate_required`
    /// alert (RFC 8446 §4.4.2.4).
    ///
    /// **Role:** Server only.
    ///
    /// **Requires:** `request_client_cert`; `Context.init` otherwise returns
    /// `error.ClientCertificateNotRequested`.
    ///
    /// Does not apply to PSK handshakes, which carry no client certificate
    /// (see `request_client_cert`).
    ///
    /// **Default:** false (an empty client Certificate is accepted).
    require_client_cert: bool = false,

    /// GAP-0139 / RFC 8446 §4.6.2: Post-handshake client authentication.
    ///
    /// **Incomplete, leave it `false`.** When `true`, a CertificateRequest at the
    /// Application level after the handshake is accepted instead of refused, but
    /// the client never answers it. The `post_handshake_auth` extension (0x0031)
    /// is not sent either, so a conforming server sends no such request.
    ///
    /// When `false` (the default), a CertificateRequest received at the
    /// Application level is rejected with `HandshakeError.UnexpectedMessage`
    /// (alert `unexpected_message` per RFC 8446 §6.2).
    ///
    /// **Role:** Client only.
    ///
    /// **Note:** RFC 9001 §4.4 forbids post-handshake client authentication
    /// for QUIC; QUIC stacks should keep this `false`.
    ///
    /// **Default:** false (post-handshake auth disabled; CertReq accepted
    /// only on the Handshake encryption level during the initial handshake).
    post_handshake_auth: bool = false,

    /// DER-encoded client certificate for mutual TLS authentication.
    /// Sent in the Certificate message when the server requests client auth.
    /// Must be valid X.509v3 certificate.
    ///
    /// **Role:** Client only (sent in response to server's CertificateRequest).
    ///
    /// **Requires:** `client_key_der` must also be set (the private key that
    /// corresponds to this certificate's public key).
    ///
    /// **Default:** null (no client certificate; will send empty Certificate if requested).
    client_cert_der: ?[]const u8 = null,

    /// DER certificates of the intermediate CAs that lead from
    /// `client_cert_der` to a root, sent after it. The rules are those of
    /// `server_intermediates_der`.
    ///
    /// **Role:** Client only. Ignored without `client_cert_der`.
    ///
    /// **Default:** null (only the leaf is sent).
    client_intermediates_der: ?[]const []const u8 = null,

    /// DER-encoded private key for client authentication.
    /// Used to generate CertificateVerify signature when server requests client auth.
    ///
    /// **Role:** Client only.
    ///
    /// **Requires:** `client_cert_der` must also be set (the certificate whose
    /// public key corresponds to this private key).
    ///
    /// **Valid values:** the key types listed at `server_key_der`. With another
    /// one the client sends an empty Certificate.
    ///
    /// **Default:** null (no client private key).
    client_key_der: ?[]const u8 = null,

    /// Names of the CAs the server accepts client certificates from (optional).
    /// If set, included in the certificate_authorities extension of CertificateRequest.
    /// This is a hint for the client; it does not restrict validation. The
    /// trusted CAs are set with `trusted_ca_der`.
    ///
    /// **Role:** Server only (sent in CertificateRequest message).
    ///
    /// **Interactions:** Only relevant when `request_client_cert` is true.
    /// Each entry is a DER-encoded X.509 distinguished name.
    ///
    /// **Default:** null (no certificate_authorities extension sent).
    client_auth_ca_certs: ?[]const []const u8 = null,

    /// External pre-shared key bytes for out-of-band PSK authentication (RFC 8446 §4.2.11).
    /// The client offers this PSK in the ClientHello using the "ext binder" label; the server
    /// accepts it if the client offers `external_psk_identity`.
    /// External PSKs are provisioned out-of-band (not via NewSessionTicket).
    ///
    /// **Role:** Both.
    ///
    /// **Requires:** `external_psk_identity` must also be set, and
    /// `external_psk_hash` unless the PSK is for SHA-256.
    ///
    /// **Valid values:** Arbitrary byte slice. The length says nothing about the hash.
    /// RFC 8446 §7.1: External PSKs use "ext binder" label for binder key derivation,
    /// while resumption PSKs use "res binder". This distinction is critical for security.
    ///
    /// **Interactions:** If both `external_psk` and `resumption_psk` are set,
    /// `resumption_psk` takes priority (resumption is preferred over external PSK),
    /// unless no configured cipher suite has the hash of the ticket.
    ///
    /// **Default:** null (no external PSK configured).
    external_psk: ?[]const u8 = null,

    /// Identity of the external PSK (RFC 8446 §4.2.11).
    /// The client sends it in the pre_shared_key extension of the ClientHello;
    /// the server compares it with the identities the client offers.
    ///
    /// **Role:** Both.
    ///
    /// **Requires:** `external_psk` must also be set.
    /// For external PSKs, the identity format is application-defined (not a ticket).
    ///
    /// **Default:** null (no external PSK identity).
    external_psk_identity: ?[]const u8 = null,

    /// Hash the external PSK is tied to (RFC 8446 §4.2.11). Set it where the PSK
    /// was provisioned for SHA-384, on both sides.
    ///
    /// The PSK is used only with cipher suites of this hash. A client without
    /// such a suite does not offer it, and a server that chose another suite
    /// passes over it: put a suite of this hash first in the server's
    /// `supported_cipher_suites`.
    ///
    /// **Role:** Both.
    ///
    /// **Default:** SHA-256, which the RFC prescribes if no hash is stated.
    external_psk_hash: Hash = .sha256,

    /// Pre-shared key for session resumption (RFC 8446 §4.2.11).
    /// If set, the client will offer this PSK in the ClientHello.
    ///
    /// **Role:** Client only.
    ///
    /// **Requires:** `resumption_ticket` and `resumption_ticket_age_add` must also be set.
    ///
    /// **Valid values:** The PSK `Context.resumptionPsk` returns for the nonce of the NewSessionTicket:
    /// 32 bytes if the ticket came from a connection with a SHA-256 suite, 48 bytes for SHA-384.
    /// The length tells which hash the PSK belongs to, unless `resumption_cipher_suite` is set.
    /// Without a suite of that hash in `supported_cipher_suites` it is not offered.
    ///
    /// **Security:** a resumed handshake checks no certificate, name, CRL, OCSP
    /// response or SCT. Whoever knows the PSK is accepted as `server_name`, and
    /// the library cannot tell where the ticket came from. Set it only if the
    /// ticket
    /// - came from the same server name, port and service,
    /// - came from a connection with the same trust settings, and not from one
    ///   with `allow_insecure`,
    /// - is not older than its lifetime, 7 days at most (RFC 8446 §4.6.1).
    ///
    /// **Interactions:** Takes priority over `external_psk` if both are set.
    ///
    /// **Default:** null (no resumption PSK).
    resumption_psk: ?[]const u8 = null,

    /// Session ticket identity for resumption (RFC 8446 §4.6.1).
    /// This is the opaque ticket value received from the server in NewSessionTicket.
    ///
    /// **Role:** Client only.
    ///
    /// **Requires:** `resumption_psk` must also be set.
    ///
    /// **Default:** null (no resumption ticket).
    resumption_ticket: ?[]const u8 = null,

    /// Cipher suite of the connection the ticket came from. Store it with the
    /// ticket, and set it when `enable_early_data` is on: early data is
    /// protected with this suite (RFC 8446 §4.2.10).
    ///
    /// With it the client offers 0-RTT only if `supported_cipher_suites` has the
    /// suite, and refuses a server that accepts 0-RTT with another one.
    ///
    /// **Role:** Client only.
    ///
    /// **Default:** null: only the hash is known, from the length of the PSK.
    resumption_cipher_suite: ?tls13_full.CipherSuite = null,

    /// Obfuscated ticket age add value from NewSessionTicket (RFC 8446 §4.6.1).
    ///
    /// **Role:** Client only.
    ///
    /// **Requires:** `resumption_psk` and `resumption_ticket` must also be set.
    ///
    /// **Valid range:** 0 to 2^32-1 (u32). Value received from server's NewSessionTicket.
    ///
    /// **Default:** 0 (no obfuscated ticket age).
    resumption_ticket_age_add: u32 = 0,

    /// Milliseconds since the NewSessionTicket was received (RFC 8446 §4.2.11.1).
    /// A server compares it with its own clock and refuses 0-RTT if they
    /// disagree, so set it when `enable_early_data` is on.
    ///
    /// **Role:** Client only.
    ///
    /// **Default:** 0.
    resumption_ticket_age_ms: u32 = 0,

    /// Maximum number of inbound KeyUpdate messages accepted per connection.
    /// Defends against CPU exhaustion (CWE-400) from rapid key rotation (GAP-0135).
    /// Matters only in `.tls` mode; in `.quic` mode every KeyUpdate is refused.
    ///
    /// **Default:** 32 KeyUpdates per connection.
    max_peer_key_updates: u32 = 32,
};

test "FIPS config defaults exclude ChaCha and prefer hybrid group" {
    const cb_local = @import("crypto_backend");
    const cfg = Config{ .allocator = std.testing.allocator, .role = .Client };
    if (comptime cb_local.fips_enabled) {
        for (cfg.supported_cipher_suites) |s|
            try std.testing.expect(s != .TLS_CHACHA20_POLY1305_SHA256);
        try std.testing.expectEqual(tls13_full.NamedGroup.x25519_mlkem768, cfg.supported_groups[0]);
    } else {
        // default behavior preserved when fips off
        try std.testing.expect(cfg.supported_cipher_suites.len == 3);
        try std.testing.expectEqual(tls13_full.NamedGroup.x25519, cfg.supported_groups[0]);
    }
}
