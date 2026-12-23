// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! X.509 Certificate Parsing and Validation for TLS 1.3
//!
//! Implements a minimal X.509 v3 certificate parser and validator for TLS 1.3
//! handshake processing in QUIC environments. Supports the certificate validation
//! requirements specified in:
//! - RFC 5280 (X.509 Public Key Infrastructure Certificate and CRL Profile)
//! - RFC 7468 (PEM Textual Encodings)
//! - RFC 6818 (Updates to RFC 5280)
//! - RFC 8446 §4.4.2 (TLS 1.3 Certificate message)
//! - RFC 8446 §4.4.3 (TLS 1.3 CertificateVerify)
//!
//! This module provides the certificate processing subset needed for TLS 1.3
//! QUIC handshakes, including:
//! - DER-encoded certificate parsing (ASN.1 structures via asn1.zig)
//! - X.509 v3 extension handling (SAN, Basic Constraints, Key Usage, EKU)
//! - Certificate chain validation with path length constraints
//! - Time-based validity checking with Unix timestamp support
//! - Server identity verification via Subject Alternative Names and Common Name
//! - Signature algorithm inference from SubjectPublicKeyInfo
//! - Certificate signature verification for chain validation
//!
//! ## Supported Features
//! - **Certificate Extensions**: SubjectAltName (DNS names), BasicConstraints,
//!   KeyUsage, ExtendedKeyUsage (serverAuth)
//! - **Signature Algorithms**: ECDSA (P-256/P-384 SHA-256/SHA-384), RSA-PSS SHA-256,
//!   Ed25519 (via sig.zig integration)
//! - **Validation Modes**: Full chain validation with trust store integration,
//!   or insecure bypass for testing
//! - **Time Format Support**: GeneralizedTime (YYYYMMDDHHMMSSZ) and UTCTime
//!   (YYMMDDHHMMSSZ) per RFC 5280 §4.1.2.5
//! - **Wildcard Matching**: Left-label wildcard matching for DNS names (*.example.com)
//!
//! ## RFC 5280 Compliance
//! This implementation focuses on the server certificate validation requirements
//! from RFC 5280 §6 (Certification Path Validation) with TLS-specific constraints:
//! - Leaf certificate MUST have ExtendedKeyUsage with id-kp-serverAuth
//! - Leaf certificate MUST have KeyUsage with digitalSignature bit when present
//! - Intermediate certificates MUST have BasicConstraints with cA=TRUE
//! - Path length constraints are enforced per RFC 5280 §4.2.1.9
//! - Certificate validity period is checked against current time
//!
//! ## TLS 1.3 Integration (RFC 8446 §4.4.2)
//! The TLS 1.3 Certificate message carries a certificate_list where:
//! - Each certificate is a DER-encoded X.509v3 certificate
//! - The sender's certificate must be first (leaf certificate)
//! - Each following certificate should certify the one immediately preceding it
//! - The self-signed root certificate MAY be omitted
//!
//! This module validates chains received in TLS Certificate messages and provides
//! public key extraction for CertificateVerify signature verification.
//!
//! ## Signature Algorithm Support
//! Supported signature algorithms for certificate chain validation:
//! - ECDSA with P-256 curve and SHA-256 (id-ecdsa-with-SHA256)
//! - ECDSA with P-384 curve and SHA-384 (id-ecdsa-with-SHA384)
//! - RSASSA-PSS with SHA-256 (id-RSASSA-PSS)
//! - Ed25519 (id-Ed25519)
//!
//! ## Security Considerations
//! - **Trust Store**: Root certificates must be validated via pluggable TrustStore
//!   callback when `insecure == .secure`
//! - **Name Validation**: Server name (SNI) must match SubjectAltName or CN
//! - **Time Validation**: Certificates are rejected if expired or not yet valid
//! - **Path Validation**: Full chain validation enforces CA constraints and path limits
//! - **Insecure Mode**: `InsecureValidation.testing_only_i_know_what_i_am_doing`
//!   bypasses ALL validation (testing only; requires -Dtls-insecure-testing=true
//!   build flag, panics otherwise — SEC-077)!
//!
//! ## Design Notes
//! - Uses minimal ASN.1 decoder (asn1.zig) for DER parsing
//! - Zero-copy parsing where possible (certificates reference input buffer)
//! - Signature verification delegates to sig.zig for algorithm-specific operations
//! - Time calculations use Unix epoch (seconds since 1970-01-01T00:00:00Z)
//! - Wildcard matching follows CA/Browser Forum Baseline Requirements
//!
//! ## Future Work
//! - OCSP stapling support (RFC 6960)
//! - Signed Certificate Timestamp validation (RFC 6962)
//! - Name constraints enforcement (RFC 5280 §4.2.1.10)
//! - Policy constraints and mappings (RFC 5280 §4.2.1.11-12)
//! - CRL distribution points (RFC 5280 §4.2.1.13)
//! - Migration to std.crypto.x509 when available in Zig stdlib
const std = @import("std");
const asn1 = @import("asn1");
const sigmod = @import("sig");
const pss = @import("x509_pss.zig");
const build_options = @import("build_options");
const fips_cb = @import("crypto_backend");
// fips-exempt: consumer-owned escape hatch — Ed25519 cert-chain verify via
// std.crypto runs ONLY under -Dfips=false; under -Dfips=true Ed25519 routes
// through the FIPS provider in fipsVerifyCertSig.
const Ed25519 = std.crypto.sign.Ed25519;

/// SEC-077: Replaces the raw `allow_insecure: bool` flag with a
/// lexically-obvious sentinel. The `.testing_only_i_know_what_i_am_doing`
/// variant is additionally gated by `-Dtls-insecure-testing=true`; at
/// runtime it panics if the build flag is false. Accidental production
/// misuse is therefore impossible.
pub const InsecureValidation = enum {
    /// Full chain validation (production default).
    secure,
    /// Skip all chain validation. MUST NOT be used in production.
    /// Requires `-Dtls-insecure-testing=true` build flag; panics otherwise.
    testing_only_i_know_what_i_am_doing,
};

/// SEC-077: Runtime guard — panic if `.testing_only_i_know_what_i_am_doing`
/// is passed without `-Dtls-insecure-testing=true`. This makes misuse
/// impossible to deploy: both explicit code intent AND an explicit build
/// flag are required.
fn enforceInsecureBuildGate(mode: InsecureValidation) void {
    if (mode == .testing_only_i_know_what_i_am_doing and !build_options.tls_insecure_testing) {
        @panic("SEC-077: InsecureValidation.testing_only_i_know_what_i_am_doing requires -Dtls-insecure-testing=true. This build is NOT authorized to bypass cert validation.");
    }
}

/// Pluggable trust store for root certificate validation.
///
/// Provides a callback mechanism to validate root certificate trust anchors
/// during chain validation. The callback receives the SubjectPublicKeyInfo
/// (SPKI) of the root certificate and returns true if it's trusted.
///
/// This design allows integration with system trust stores, custom trust
/// anchors, or pinned public keys without embedding trust policy in this module.
///
/// ## RFC Reference
/// RFC 5280 §6.1.1 - Trust anchor information includes public key
///
/// ## Usage Example
/// ```
/// const ts = TrustStore {
///     .isTrustedSpki = myTrustStoreCallback,
/// };
/// setTrustStore(ts);
/// // Now validateChain() will invoke callback for root validation
/// ```
///
/// ## Security Considerations
/// The trust store callback is invoked ONLY for self-signed root certificates
/// after signature verification succeeds. The callback must implement appropriate
/// trust policy (e.g., match against known root SPKI hashes).
///
/// The callback decides about a key only and must trust only the keys of
/// unconstrained roots; see `setTrustStore`.
pub const TrustStore = struct {
    /// Callback to check if a root certificate's SPKI is trusted.
    ///
    /// ## Parameters
    /// - `spki_der`: DER-encoded SubjectPublicKeyInfo from root certificate
    ///
    /// ## Returns
    /// `true` if the SPKI matches a trusted root, `false` otherwise
    isTrustedSpki: *const fn (spki_der: []const u8) bool,
};

/// Global trust store state with thread-safe access.
///
/// ## Thread Safety
/// Access to the global trust store is protected by a read-write lock to prevent
/// data races in multi-threaded TLS handshake processing.
///
/// ## Design Rationale
/// A RwLock is used instead of atomics because TrustStore contains a function
/// pointer and we need to ensure the entire struct is read consistently.
const TrustStoreState = struct {
    store: ?TrustStore = null,
    lock: std.Io.RwLock = std.Io.RwLock.init,

    /// Read the current trust store value with lock protection.
    fn get(self: *TrustStoreState) ?TrustStore {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.lock.lockSharedUncancelable(io);
        defer self.lock.unlockShared(io);
        return self.store;
    }

    /// Set the trust store value with lock protection.
    fn set(self: *TrustStoreState, ts: ?TrustStore) void {
        const io = std.Io.Threaded.global_single_threaded.io();
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        self.store = ts;
    }
};

/// Global trust store instance with thread-safe access.
/// Use setTrustStore() to modify and getTrustStore() to read.
var g_trust_store_state: TrustStoreState = .{};

/// Install or clear the global trust store hook (thread-safe).
///
/// Sets the trust store callback used by validateChain() for root certificate
/// validation. Pass null to disable trust store validation (useful for testing).
/// The callback gets the key of the last certificate in the chain, so a peer has
/// to send its root too.
///
/// ## Thread Safety
/// This function is safe to call from multiple threads. Concurrent writes are
/// serialized by an internal lock. However, applications should typically set
/// the trust store once during initialization.
///
/// ## Parameters
/// - `ts`: Trust store instance with callback, or null to disable
///
/// ## RFC Reference
/// RFC 5280 §6.1.1 - Trust anchor information
///
/// ## Security Considerations
/// The callback decides about a key only. It must trust only the keys of roots
/// without name constraints or a path length; for everything else, use
/// `Config.trusted_ca_der`. The holder of a trusted key can sign a new root with
/// it, under any name and without the limits of the original certificate.
///
/// Without a trust store, validateChain() will reject all chains unless
/// `InsecureValidation.testing_only_i_know_what_i_am_doing` is used (SEC-077).
/// Always set a trust store in production.
pub fn setTrustStore(ts: ?TrustStore) void {
    g_trust_store_state.set(ts);
}

/// Get the current global trust store (thread-safe).
///
/// Returns the currently configured trust store, or null if none is set.
/// This function is safe to call from multiple threads concurrently with
/// setTrustStore().
pub fn getTrustStore() ?TrustStore {
    return g_trust_store_state.get();
}

/// Distinguished Name subset containing only Common Name field.
///
/// Simplified representation of the X.509 Distinguished Name structure.
/// Only extracts the Common Name (CN) attribute, which is sufficient for
/// server identity validation when SubjectAltName is not present.
///
/// ## RFC Reference
/// RFC 5280 §4.1.2.4 - Issuer and Subject name structures
/// RFC 5280 §4.1.2.6 - Subject field (deprecated for identity in favor of SAN)
///
/// ## Design Note
/// Full DN parsing (O, OU, C, ST, L) is omitted as modern certificates use
/// SubjectAltName for identity and CN is only a fallback per RFC 6125.
pub const Name = struct {
    /// Common Name (CN) attribute from the RDNSequence, or null if not present.
    /// RFC 5280 §4.1.2.4 - Common Name is of type DirectoryString
    cn: ?[]const u8 = null,
};

/// Subject Alternative Name extension containing DNS names.
///
/// Represents the id-ce-subjectAltName extension (OID 2.5.29.17) containing
/// DNS name entries. This is the primary mechanism for server identity in
/// TLS 1.3 per RFC 6125 §6.4.4.
///
/// ## RFC References
/// - RFC 5280 §4.2.1.6 - Subject Alternative Name extension
/// - RFC 6125 §6.4.4 - Checking DNS-ID identities
/// - RFC 8446 §4.4.2.2 - Server Certificate Selection
///
/// ## Design Note
/// Only DNS names (GeneralName choice [2]) are extracted. Other name forms
/// (email, URI, IP address) are ignored as they're not used for TLS server identity.
pub const SubjectAltName = struct {
    /// List of DNS names from the SubjectAltName extension.
    /// RFC 5280 §4.2.1.6 - dNSName is IA5String
    dns: []const []const u8,
    /// List of iPAddress entries from the SubjectAltName extension, each as
    /// raw network-order bytes (4 for IPv4, 16 for IPv6).
    /// RFC 5280 §4.2.1.6 - iPAddress is OCTET STRING. Required so a peer
    /// addressed by an IP literal (e.g. a Raft cluster member dialed by IP)
    /// can be verified against an iPAddress SAN per RFC 6125 §6.4 / RFC 2818;
    /// previously these were dropped during parsing, so any IP-literal
    /// server_name failed with NameMismatch even with a correct IP SAN
    /// (GAP-0838).
    ip: []const []const u8 = &.{},
};

/// Basic Constraints extension indicating CA status and path length limit.
///
/// Represents the id-ce-basicConstraints extension (OID 2.5.29.19) which
/// indicates whether a certificate is a CA certificate and constrains the
/// maximum depth of valid certification paths.
///
/// ## RFC References
/// - RFC 5280 §4.2.1.9 - Basic Constraints extension
/// - RFC 5280 §6.1.4 - Preparation for Certificate Processing (path length)
///
/// ## Fields
/// - `ca`: If true, certificate may sign other certificates (CA certificate)
/// - `path_len`: Maximum number of intermediate CA certificates that may follow
///   this certificate in a valid certification path. None means no limit.
///
/// ## Validation Rules
/// - Leaf certificates: basicConstraints should have cA=FALSE or be absent
/// - Intermediate/Root CAs: basicConstraints MUST be present with cA=TRUE
/// - Path length: Each intermediate CA decrements the path length constraint
pub const BasicConstraints = struct {
    /// CA flag: true if this certificate can sign other certificates.
    /// RFC 5280 §4.2.1.9 - cA boolean value
    ca: bool = false,
    /// Maximum number of intermediate CAs that may follow in the path.
    /// RFC 5280 §4.2.1.9 - pathLenConstraint INTEGER (0..MAX) OPTIONAL
    path_len: ?u32 = null,
};

/// Key Usage extension defining cryptographic purposes for the public key.
///
/// Represents the id-ce-keyUsage extension (OID 2.5.29.15) which restricts
/// the operations that may be performed with the certificate's public key.
///
/// ## RFC References
/// - RFC 5280 §4.2.1.3 - Key Usage extension
/// - RFC 8446 §4.4.2.2 - Certificate MUST allow digitalSignature for TLS 1.3
///
/// ## Bit Positions (RFC 5280 §4.2.1.3)
/// - Bit 0 (0x8000): digitalSignature - Required for TLS leaf certificates
/// - Bit 1 (0x4000): nonRepudiation / contentCommitment
/// - Bit 2 (0x2000): keyEncipherment - Used in RSA key exchange (TLS 1.2)
/// - Bit 3 (0x1000): dataEncipherment
/// - Bit 4 (0x0800): keyAgreement
/// - Bit 5 (0x0400): keyCertSign - Required for CA certificates
/// - Bit 6 (0x0200): cRLSign
/// - Bit 7 (0x0100): encipherOnly
/// - Bit 8 (0x0080): decipherOnly
///
/// ## Validation for TLS
/// - Leaf certificates: digitalSignature (bit 0) MUST be set when KeyUsage present
/// - CA certificates: keyCertSign (bit 5) MUST be set
pub const KeyUsage = struct {
    /// Bitmask with MSB-first encoding (bit 0 is 0x8000, bit 7 is 0x0100).
    /// RFC 5280 §4.2.1.3 - BIT STRING with named bits
    bits: u16,
};

const key_usage_digital_signature: u16 = 0x8000;
const key_usage_key_cert_sign: u16 = 0x0400;

fn keyUsageHas(ku: KeyUsage, bit: u16) bool {
    return (ku.bits & bit) != 0;
}

/// Extended Key Usage extension indicating certificate purposes.
///
/// Represents the id-ce-extKeyUsage extension (OID 2.5.29.37) which indicates
/// one or more purposes for which the certified public key may be used.
///
/// ## RFC References
/// - RFC 5280 §4.2.1.12 - Extended Key Usage extension
/// - RFC 5280 §4.2.1.12 - id-kp-serverAuth OID 1.3.6.1.5.5.7.3.1
/// - RFC 8446 §4.4.2.2 - Server certificate MUST be valid for id-kp-serverAuth
///
/// ## Design Note
/// Only tracks id-kp-serverAuth (TLS web server authentication) as this is
/// the only EKU purpose relevant for TLS 1.3 server certificates.
pub const ExtKeyUsage = struct {
    /// True if id-kp-serverAuth (1.3.6.1.5.5.7.3.1) is present.
    /// RFC 5280 §4.2.1.12 - TLS WWW server authentication
    server_auth: bool = false,

    /// True if id-kp-clientAuth (1.3.6.1.5.5.7.3.2) is present.
    /// RFC 5280 §4.2.1.12 - TLS WWW client authentication (mTLS)
    client_auth: bool = false,

    /// True if id-kp-OCSPSigning (1.3.6.1.5.5.7.3.9) is present.
    /// RFC 6960 §4.2.2.2 - Delegated OCSP responder signing
    ocsp_signing: bool = false,

    /// True if anyExtendedKeyUsage (2.5.29.37.0) is present. Lifts the
    /// restriction on an issuing CA; a leaf must name its purpose.
    any: bool = false,
};

/// SEC-031: EKU purpose for certificate validation.
/// Allows callers to specify which EKU purpose to check (server or client auth).
pub const EkuPurpose = enum {
    /// id-kp-serverAuth (1.3.6.1.5.5.7.3.1) - TLS server certificates
    server_auth,
    /// id-kp-clientAuth (1.3.6.1.5.5.7.3.2) - TLS client certificates (mTLS)
    client_auth,
};

/// SEC-031: Check if an ExtKeyUsage satisfies the given purpose.
pub fn checkEkuPurpose(eku: ExtKeyUsage, purpose: EkuPurpose) bool {
    return switch (purpose) {
        .server_auth => eku.server_auth,
        .client_auth => eku.client_auth,
    };
}

/// Returns true if the certificate asserts `oid_value` (a policyIdentifier OID
/// value byte string) in its certificatePolicies, or asserts anyPolicy.
///
/// NOTE: this is a single-cert presence check, NOT full RFC 5280 §6.1
/// policy-tree processing (which is intentionally out of scope).
pub fn certHasPolicy(cert: *const Certificate, oid_value: []const u8) bool {
    if (cert.certificate_policies) |cp| {
        if (cp.hasAnyPolicy()) return true;
        return cp.has(oid_value);
    }
    return false;
}

/// Name Constraints extension restricting valid subject names.
///
/// Represents the id-ce-nameConstraints extension (OID 2.5.29.30) which
/// indicates a namespace within which all subject names in subsequent
/// certificates in a certification path must be located.
///
/// ## RFC References
/// - RFC 5280 §4.2.1.10 - Name Constraints extension
///
/// ## Validation Rules
/// - MUST be marked critical when present
/// - Applies to all certificates following the issuing CA in the path
/// - Permitted subtrees define ALLOWED names
/// - Excluded subtrees define FORBIDDEN names
/// - Exclusions take precedence over permissions
///
/// ## Design Note
/// dNSName, iPAddress and directoryName subtrees are enforced. The other
/// GeneralName forms (email, URI, ...) are only recorded: a certificate that
/// carries a name of such a form is rejected, as RFC 5280 §4.2.1.10 requires
/// of an implementation that does not process the constraint.
pub const NameConstraints = struct {
    /// Permitted DNS name constraints (e.g., [".example.com", ".test.org"])
    /// RFC 5280 §4.2.1.10 - Names MUST be within permitted subtrees
    permitted_dns: []const []const u8 = &[_][]const u8{},

    /// Excluded DNS name constraints (e.g., [".forbidden.example.com"])
    /// RFC 5280 §4.2.1.10 - Names MUST NOT be within excluded subtrees
    excluded_dns: []const []const u8 = &[_][]const u8{},

    /// iPAddress subtrees: the address followed by its mask, so 8 bytes for
    /// IPv4 and 32 for IPv6.
    permitted_ip: []const []const u8 = &[_][]const u8{},
    excluded_ip: []const []const u8 = &[_][]const u8{},

    /// directoryName subtrees as DER-encoded Names.
    permitted_dn: []const []const u8 = &[_][]const u8{},
    excluded_dn: []const []const u8 = &[_][]const u8{},

    /// Bit N is set when a subtree has GeneralName choice [N] that this
    /// library does not evaluate.
    unsupported_forms: u32 = 0,

    /// Free the lists allocated by `parseCert`.
    pub fn deinit(self: NameConstraints, alloc: std.mem.Allocator) void {
        alloc.free(self.permitted_dns);
        alloc.free(self.excluded_dns);
        alloc.free(self.permitted_ip);
        alloc.free(self.excluded_ip);
        alloc.free(self.permitted_dn);
        alloc.free(self.excluded_dn);
    }
};

/// Policy Mappings extension for cross-domain policy equivalence.
///
/// Represents the id-ce-policyMappings extension (OID 2.5.29.33) which
/// indicates that two certificate policies are considered equivalent by
/// the issuing CA.
///
/// ## RFC References
/// - RFC 5280 §4.2.1.5 - Policy Mappings extension
///
/// ## Validation Rules
/// - MUST be marked critical when present
/// - MUST NOT be present in end-entity certificates
/// - Each mapping consists of issuer-domain-policy and subject-domain-policy OIDs
/// - anyPolicy (2.5.29.32.0) MUST NOT appear in either field
///
/// ## Design Note
/// Stores raw OID pairs without interpretation. Policy validation logic
/// is left to the caller based on their policy requirements.
pub const PolicyMappings = struct {
    /// Policy mapping pairs (issuer OID -> subject OID)
    /// RFC 5280 §4.2.1.5 - SEQUENCE OF policy mapping pairs
    mappings: []const PolicyMapping = &[_]PolicyMapping{},
};

pub const PolicyMapping = struct {
    /// Issuer domain policy OID (DER-encoded)
    issuer_policy: []const u8,
    /// Subject domain policy OID (DER-encoded)
    subject_policy: []const u8,
};

/// Policy Constraints extension restricting policy mapping and anyPolicy.
///
/// Represents the id-ce-policyConstraints extension (OID 2.5.29.36) which
/// constrains path validation by prohibiting policy mapping or requiring
/// that each certificate in the path contain an acceptable policy identifier.
///
/// ## RFC References
/// - RFC 5280 §4.2.1.11 - Policy Constraints extension
///
/// ## Validation Rules
/// - MUST be marked critical when present
/// - requireExplicitPolicy indicates number of additional certificates that may
///   appear before an explicit policy is required
/// - inhibitPolicyMapping indicates number of additional certificates that may
///   appear before policy mapping is no longer permitted
///
/// ## Design Note
/// Values are optional; if absent, no constraint is imposed for that field.
pub const PolicyConstraints = struct {
    /// Certificates remaining before explicit policy required
    /// RFC 5280 §4.2.1.11 - requireExplicitPolicy [0]
    require_explicit_policy: ?u32 = null,

    /// Certificates remaining before policy mapping inhibited
    /// RFC 5280 §4.2.1.11 - inhibitPolicyMapping [1]
    inhibit_policy_mapping: ?u32 = null,
};

/// Certificate Policies extension (OID 2.5.29.32).
///
/// Represents the id-ce-certificatePolicies extension (RFC 5280 §4.2.1.4),
/// a SEQUENCE OF PolicyInformation. Stores each PolicyInformation's
/// `policyIdentifier` OID *value* bytes (zero-copy slices into the
/// certificate DER). The special anyPolicy identifier is {2 5 29 32 0},
/// whose OID value bytes are `55 1D 20 00`.
///
/// ## Design Note
/// PolicyQualifiers are intentionally ignored — only the policy OIDs are
/// retained. This is a presence model, not full RFC 5280 §6.1 policy-tree
/// processing.
pub const CertificatePolicies = struct {
    /// policyIdentifier OID value bytes for each PolicyInformation.
    /// Zero-copy slices into the certificate DER; only the array itself is
    /// allocator-owned.
    oids: []const []const u8,

    /// Returns true if anyPolicy ({2 5 29 32 0}, value `55 1D 20 00`) is asserted.
    pub fn hasAnyPolicy(self: CertificatePolicies) bool {
        const any = [_]u8{ 0x55, 0x1D, 0x20, 0x00 };
        for (self.oids) |o| if (std.mem.eql(u8, o, &any)) return true;
        return false;
    }

    /// Returns true if `oid_value` (policyIdentifier OID value bytes) is asserted.
    pub fn has(self: CertificatePolicies, oid_value: []const u8) bool {
        for (self.oids) |o| if (std.mem.eql(u8, o, oid_value)) return true;
        return false;
    }
};

/// CRL Distribution Points extension (OID 2.5.29.31).
///
/// Represents the id-ce-cRLDistributionPoints extension (RFC 5280 §4.2.1.13).
/// Extracts only `fullName [0]` `uniformResourceIdentifier [6]` URIs; the
/// `nameRelativeToCRLIssuer [1]` form and non-URI GeneralName forms are not
/// retained. URIs are zero-copy slices into the certificate DER.
pub const CrlDistributionPoints = struct {
    /// Distribution-point URIs (zero-copy slices into the certificate DER).
    /// Only the array itself is allocator-owned.
    uris: []const []const u8,
};

/// Authority Information Access extension (OID 1.3.6.1.5.5.7.1.1).
///
/// Represents the id-pe-authorityInfoAccess extension (RFC 5280 §4.2.2.1) —
/// note this is id-pe (1.3.6.1.5.5.7.1.1), NOT id-ce. Buckets each
/// AccessDescription's `accessLocation` URI by `accessMethod`:
/// id-ad-ocsp (1.3.6.1.5.5.7.48.1) and id-ad-caIssuers (1.3.6.1.5.5.7.48.2).
/// Only the `uniformResourceIdentifier [6]` accessLocation form is retained.
pub const AuthorityInfoAccess = struct {
    /// OCSP responder URIs (id-ad-ocsp). Zero-copy slices into the cert DER;
    /// only the array itself is allocator-owned.
    ocsp_uris: []const []const u8,

    /// CA issuer URIs (id-ad-caIssuers). Zero-copy slices into the cert DER;
    /// only the array itself is allocator-owned.
    ca_issuer_uris: []const []const u8,
};

/// Parsed X.509 certificate with extracted fields for TLS validation.
///
/// Zero-copy view over a DER-encoded X.509 certificate with parsed extension
/// data. All slices reference the original DER buffer passed to parseCert().
///
/// ## RFC References
/// - RFC 5280 §4.1 - Basic Certificate Fields
/// - RFC 5280 §4.2 - Standard Extensions
/// - RFC 8446 §4.4.2 - TLS 1.3 Certificate message
///
/// ## Lifetime
/// The Certificate struct borrows from the input DER buffer. The buffer must
/// remain valid for the lifetime of the Certificate struct. Extension data
/// (SAN DNS names) also reference the original buffer.
///
/// ## Validation Flow
/// 1. Parse DER certificate -> Certificate struct
/// 2. Check validity period (not_before_unix to not_after_unix)
/// 3. Verify server name matches SAN or CN
/// 4. Check ExtendedKeyUsage contains serverAuth
/// 5. Check KeyUsage contains digitalSignature (if present)
/// 6. Verify signature using issuer's SPKI
pub const Certificate = struct {
    /// Raw TBSCertificate bytes for signature verification.
    /// RFC 5280 §4.1.2 - TBSCertificate ::= SEQUENCE { ... }
    tbs: []const u8,

    /// DER-encoded issuer Name structure (RFC 5280 §4.1.2.4).
    issuer_der: []const u8,

    /// DER-encoded subject Name structure (RFC 5280 §4.1.2.6).
    subject_der: []const u8,

    /// CertificateSerialNumber raw bytes (RFC 5280 §4.1.2.2).
    serial_number: []const u8,

    /// Distinguished Name from Subject field (Common Name only).
    /// RFC 5280 §4.1.2.6 - Subject field (fallback for identity)
    subject: Name,

    /// Subject Alternative Name extension (DNS names only).
    /// RFC 5280 §4.2.1.6 - Primary identity mechanism
    san: ?SubjectAltName = null,

    /// GeneralNames DER of the SubjectAltName extension; empty when absent.
    /// Unlike `san` it holds every name of every form.
    san_der: []const u8 = &.{},

    /// Basic Constraints extension (CA flag and path length).
    /// RFC 5280 §4.2.1.9 - Required for CA certificates
    basic: ?BasicConstraints = null,

    /// Key Usage extension (cryptographic purpose bits).
    /// RFC 5280 §4.2.1.3 - Constrains key operations
    ku: ?KeyUsage = null,

    /// Extended Key Usage extension (certificate purposes).
    /// RFC 5280 §4.2.1.12 - Must include serverAuth for TLS servers
    eku: ?ExtKeyUsage = null,

    /// Name Constraints extension (namespace restrictions).
    /// RFC 5280 §4.2.1.10 - Restricts valid subject names in subsequent certificates
    name_constraints: ?NameConstraints = null,

    /// Policy Mappings extension (cross-domain policy equivalence).
    /// RFC 5280 §4.2.1.5 - Indicates equivalent certificate policies
    policy_mappings: ?PolicyMappings = null,

    /// Policy Constraints extension (policy validation constraints).
    /// RFC 5280 §4.2.1.11 - Constrains policy mapping and explicit policy requirements
    policy_constraints: ?PolicyConstraints = null,

    /// Certificate Policies extension (asserted policy OIDs).
    /// RFC 5280 §4.2.1.4 - SEQUENCE OF PolicyInformation
    certificate_policies: ?CertificatePolicies = null,

    /// CRL Distribution Points extension (CRL fetch URIs).
    /// RFC 5280 §4.2.1.13 - fullName [0] uniformResourceIdentifier [6]
    crl_distribution_points: ?CrlDistributionPoints = null,

    /// Authority Information Access extension (OCSP / caIssuers URIs).
    /// RFC 5280 §4.2.2.1 - id-pe-authorityInfoAccess
    authority_info_access: ?AuthorityInfoAccess = null,

    /// Inhibit anyPolicy extension (SkipCerts value).
    /// RFC 5280 §4.2.1.14 - inhibitAnyPolicy ::= SkipCerts (INTEGER)
    inhibit_any_policy: ?u32 = null,

    /// Whether the certificate has the TLS feature extension (RFC 7633), which
    /// `ocsp.mustStaple` reports. Its contents are not read.
    tls_feature: bool = false,

    /// Validity period start (Unix timestamp seconds since 1970-01-01T00:00:00Z).
    /// RFC 5280 §4.1.2.5 - notBefore field
    not_before_unix: i64,

    /// Validity period end (Unix timestamp seconds since 1970-01-01T00:00:00Z).
    /// RFC 5280 §4.1.2.5 - notAfter field
    not_after_unix: i64,

    /// SubjectPublicKeyInfo DER bytes for signature verification and key extraction.
    /// RFC 5280 §4.1.2.7 - Subject Public Key Info
    spki: []const u8,

    /// PERF-017: Outer signatureAlgorithm OID bytes, extracted during parseCert
    /// to avoid re-parsing in validateChain. Zero-copy slice into DER buffer.
    /// RFC 5280 §4.1.1.2 - signatureAlgorithm
    sig_algo_oid: []const u8 = &[_]u8{},

    /// Content of the outer signatureAlgorithm: the OID and its parameters.
    sig_algo: []const u8 = &[_]u8{},

    /// PERF-017: Outer signatureValue BIT STRING bytes, extracted during parseCert
    /// to avoid re-parsing in validateChain. Zero-copy slice into DER buffer.
    /// RFC 5280 §4.1.1.3 - signatureValue
    sig_value: []const u8 = &[_]u8{},

    /// Free heap-allocated extension data (SAN DNS list, NameConstraints, PolicyMappings).
    ///
    /// Must be called when the Certificate is no longer needed if it was created
    /// by parseCert(). The allocator must be the same one passed to parseCert().
    ///
    /// The individual DNS name slices and OID slices are NOT freed because they
    /// reference the original DER buffer (zero-copy parsing). Only the metadata
    /// arrays ([][]const u8 and []PolicyMapping) are heap-allocated.
    pub fn deinit(self: Certificate, alloc: std.mem.Allocator) void {
        if (self.san) |san| {
            if (san.dns.len > 0) alloc.free(san.dns);
            if (san.ip.len > 0) alloc.free(san.ip);
        }
        if (self.name_constraints) |nc| nc.deinit(alloc);
        if (self.policy_mappings) |pm| {
            if (pm.mappings.len > 0) alloc.free(pm.mappings);
        }
        if (self.certificate_policies) |cp| {
            if (cp.oids.len > 0) alloc.free(cp.oids);
        }
        if (self.crl_distribution_points) |dp| {
            if (dp.uris.len > 0) alloc.free(dp.uris);
        }
        if (self.authority_info_access) |aia| {
            if (aia.ocsp_uris.len > 0) alloc.free(aia.ocsp_uris);
            if (aia.ca_issuer_uris.len > 0) alloc.free(aia.ca_issuer_uris);
        }
    }
};

/// Check if a year is a leap year (Gregorian calendar).
///
/// ## Algorithm
/// A year is a leap year if:
/// - Divisible by 4 AND not divisible by 100, OR
/// - Divisible by 400
///
/// ## Examples
/// - 2000: leap (divisible by 400)
/// - 1900: not leap (divisible by 100 but not 400)
/// - 2024: leap (divisible by 4, not by 100)
/// - 2023: not leap
fn isLeap(year: u16) bool {
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0);
}

/// Calculate total days elapsed before a given month in a year.
///
/// Returns the number of days from January 1st to the start of the specified
/// month, accounting for leap years in February.
///
/// ## Parameters
/// - `year`: Year for leap year calculation
/// - `month`: Month (1-12, where 1=January, 12=December)
///
/// ## Returns
/// Number of days before the start of `month` (0 for January)
fn daysBeforeMonth(year: u16, month: u8) i64 {
    const mdays = [_]u8{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    var d: i64 = 0;
    var m: u8 = 1;
    while (m < month) : (m += 1) {
        if (m == 2 and isLeap(year)) d += 29 else d += mdays[m - 1];
    }
    return d;
}

fn unixSecondsFromYMDHMS(year: u16, month: u8, day: u8, hh: u8, mm: u8, ss: u8) i64 {
    if (year < 1970) return 0; // clamp for simplicity
    var days: i64 = 0;
    var y: u16 = 1970;
    while (y < year) : (y += 1) days += if (isLeap(y)) 366 else 365;
    days += daysBeforeMonth(year, month);
    days += (@as(i64, day) - 1);
    return days * 86400 + @as(i64, hh) * 3600 + @as(i64, mm) * 60 + @as(i64, ss);
}

pub fn parseDerTime(bytes: []const u8) !i64 {
    // Accept the subset: YYYYMMDDHHMMSSZ or YYMMDDHHMMSSZ; return unix seconds
    if (bytes.len == 13 and bytes[12] == 'Z') {
        const yy = try std.fmt.parseInt(u8, bytes[0..2], 10);
        const year: u16 = if (yy >= 50) (@as(u16, 1900) + @as(u16, yy)) else (@as(u16, 2000) + @as(u16, yy));
        const month = try std.fmt.parseInt(u8, bytes[2..4], 10);
        const day = try std.fmt.parseInt(u8, bytes[4..6], 10);
        const hh = try std.fmt.parseInt(u8, bytes[6..8], 10);
        const mm = try std.fmt.parseInt(u8, bytes[8..10], 10);
        const ss = try std.fmt.parseInt(u8, bytes[10..12], 10);
        // SEC-032: Validate field ranges to prevent OOB on mdays array and
        // reject nonsensical dates (RFC 5280 §4.1.2.5).
        try validateTimeFields(month, day, hh, mm, ss);
        return unixSecondsFromYMDHMS(year, month, day, hh, mm, ss);
    }
    if (bytes.len == 15 and bytes[14] == 'Z') {
        const year = try std.fmt.parseInt(u16, bytes[0..4], 10);
        const month = try std.fmt.parseInt(u8, bytes[4..6], 10);
        const day = try std.fmt.parseInt(u8, bytes[6..8], 10);
        const hh = try std.fmt.parseInt(u8, bytes[8..10], 10);
        const mm = try std.fmt.parseInt(u8, bytes[10..12], 10);
        const ss = try std.fmt.parseInt(u8, bytes[12..14], 10);
        // SEC-032: Validate field ranges to prevent OOB on mdays array and
        // reject nonsensical dates (RFC 5280 §4.1.2.5).
        try validateTimeFields(month, day, hh, mm, ss);
        return unixSecondsFromYMDHMS(year, month, day, hh, mm, ss);
    }
    return error.UnsupportedTimeFormat;
}

/// SEC-032: Validate month/day/hour/minute/second ranges for DER time fields.
/// Prevents out-of-bounds access on the mdays array in daysBeforeMonth and
/// rejects nonsensical date values per RFC 5280 §4.1.2.5.
fn validateTimeFields(month: u8, day: u8, hh: u8, mm: u8, ss: u8) !void {
    if (month < 1 or month > 12) return error.UnsupportedTimeFormat;
    if (day < 1 or day > 31) return error.UnsupportedTimeFormat;
    if (hh > 23) return error.UnsupportedTimeFormat;
    if (mm > 59) return error.UnsupportedTimeFormat;
    if (ss > 59) return error.UnsupportedTimeFormat;
}

/// Error unless `d` has been read to its end.
fn expectEnd(d: *const asn1.Decoder) !void {
    if (d.off != d.buf.len) return error.TrailingData;
}

/// Value of a non-negative INTEGER given its content bytes. Values above
/// `maxInt(u32)` saturate: every such count means "no practical limit".
fn countFromInteger(content: []const u8) !u32 {
    if (content.len == 0 or content[0] >= 0x80) return error.InvalidInteger;
    var v: u32 = 0;
    for (content) |octet| {
        const shifted = std.math.mul(u32, v, 256) catch return std.math.maxInt(u32);
        v = shifted | octet;
    }
    return v;
}

/// Parse Subject Alternative Name extension (OID 2.5.29.17).
/// Extracts dNSName entries (GeneralName choice [2]) from the SAN extension.
/// RFC 5280 §4.2.1.6
/// Keeps every entry: public CAs issue certificates with a hundred names and
/// more, so a cap would refuse valid servers (SEC-101). A SAN with neither DNS
/// names nor addresses yields empty lists, not null: its presence alone rules
/// out the CN fallback (RFC 6125 §6.4.4).
fn parseExtSan(alloc: std.mem.Allocator, inner: []const u8) !SubjectAltName {
    var outer = asn1.Decoder.init(inner);
    var names = asn1.Decoder.init(try outer.readSequence());
    var dns = std.ArrayList([]const u8).empty;
    defer dns.deinit(alloc);
    var ip = std.ArrayList([]const u8).empty;
    defer ip.deinit(alloc);
    while (names.off < names.buf.len) {
        const gn = try names.readTLV();
        if (asn1.tagClass(gn.tag) != .context) return error.UnexpectedTag;
        switch (asn1.tagNumber(gn.tag)) {
            // dNSName [2] IA5String
            2 => try dns.append(alloc, gn.val),
            // iPAddress [7] OCTET STRING (4 bytes IPv4, 16 bytes IPv6)
            7 => {
                if (gn.val.len != 4 and gn.val.len != 16) return error.InvalidAddress;
                try ip.append(alloc, gn.val);
            },
            else => {},
        }
    }
    const dns_owned = try dns.toOwnedSlice(alloc);
    errdefer alloc.free(dns_owned);
    return .{ .dns = dns_owned, .ip = try ip.toOwnedSlice(alloc) };
}

/// Parse Basic Constraints extension (OID 2.5.29.19).
/// Extracts CA flag and optional pathLenConstraint.
/// RFC 5280 §4.2.1.9
fn parseExtBasicConstraints(inner: []const u8) !BasicConstraints {
    var outer = asn1.Decoder.init(inner);
    var body = asn1.Decoder.init(try outer.readSequence());
    var out = BasicConstraints{};
    if (body.off == body.buf.len) return out;
    var field = try body.readTLV();
    if (field.tag == 0x01) {
        if (field.val.len != 1) return error.InvalidBoolean;
        out.ca = switch (field.val[0]) {
            0x00 => false, // DER omits the default, but some CAs encode it
            0xFF => true,
            else => return error.InvalidBoolean,
        };
        if (body.off == body.buf.len) return out;
        field = try body.readTLV();
    }
    if (field.tag != 0x02) return error.UnexpectedTag;
    out.path_len = try countFromInteger(field.val);
    try expectEnd(&body);
    return out;
}

/// Parse Key Usage extension (OID 2.5.29.15).
/// Extracts the key usage bit string as a u16 bitmask (MSB-first).
/// RFC 5280 §4.2.1.3
fn parseExtKeyUsage(inner: []const u8) !KeyUsage {
    var kd = asn1.Decoder.init(inner);
    const bits = try kd.readBitString();
    var mask: u16 = 0;
    if (bits.len >= 1) {
        mask |= @as(u16, bits[0]) << 8;
    }
    if (bits.len >= 2) {
        mask |= @as(u16, bits[1]);
    }
    return .{ .bits = mask };
}

/// Parse Extended Key Usage extension (OID 2.5.29.37).
/// Extracts serverAuth, clientAuth, and OCSPSigning purpose flags.
/// RFC 5280 §4.2.1.12
fn parseExtExtKeyUsage(inner: []const u8) !ExtKeyUsage {
    var ed2 = asn1.Decoder.init(inner);
    const seq2 = try ed2.readSequence();
    var e2 = asn1.Decoder.init(seq2);
    var server_auth = false;
    var client_auth = false;
    var ocsp_signing = false;
    // SEC-076 followup: canonical full-slice OID equality. Prior suffix-match
    // accepted prefix-attack encodings (same class as SEC-076 ocsp.zig/sig.zig
    // fix, initially out of that stage's scope).
    const id_kp_server_auth = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 }; // 1.3.6.1.5.5.7.3.1
    const id_kp_client_auth = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 }; // 1.3.6.1.5.5.7.3.2 (SEC-031)
    const id_kp_ocsp_signing = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 }; // 1.3.6.1.5.5.7.3.9
    const any_eku = [_]u8{ 0x55, 0x1D, 0x25, 0x00 }; // 2.5.29.37.0
    var any = false;
    while (e2.off < e2.buf.len) {
        const oid2 = try e2.readOID();
        if (asn1.oidEqual(oid2, &any_eku)) any = true;
        if (asn1.oidEqual(oid2, &id_kp_server_auth)) server_auth = true;
        if (asn1.oidEqual(oid2, &id_kp_client_auth)) client_auth = true;
        if (asn1.oidEqual(oid2, &id_kp_ocsp_signing)) ocsp_signing = true;
    }
    return .{ .server_auth = server_auth, .client_auth = client_auth, .ocsp_signing = ocsp_signing, .any = any };
}

/// Parse Name Constraints extension (OID 2.5.29.30), RFC 5280 §4.2.1.10.
/// Keeps every subtree; anything that cannot be represented is an error, so a
/// constraint is never dropped silently. Null when there are no subtrees.
fn parseExtNameConstraints(alloc: std.mem.Allocator, inner: []const u8) !?NameConstraints {
    return parseNameConstraints(alloc, inner) catch |e| switch (e) {
        error.OutOfMemory => e,
        else => error.InvalidNameConstraints,
    };
}

fn parseNameConstraints(alloc: std.mem.Allocator, inner: []const u8) !?NameConstraints {
    const List = std.ArrayList([]const u8);
    const Subtrees = struct { dns: List = .empty, ip: List = .empty, dn: List = .empty };
    var sides = [_]Subtrees{ .{}, .{} }; // permitted, excluded
    defer for (&sides) |*side| {
        side.dns.deinit(alloc);
        side.ip.deinit(alloc);
        side.dn.deinit(alloc);
    };
    var nc = NameConstraints{};
    errdefer nc.deinit(alloc);

    var outer = asn1.Decoder.init(inner);
    var body = asn1.Decoder.init(try outer.readSequence());
    while (body.off < body.buf.len) {
        const list = try body.readTLV();
        const side = switch (list.tag) {
            0xA0 => &sides[0], // permittedSubtrees
            0xA1 => &sides[1], // excludedSubtrees
            else => return error.UnexpectedTag,
        };
        var trees = asn1.Decoder.init(list.val);
        while (trees.off < trees.buf.len) {
            var tree = asn1.Decoder.init(try trees.readSequence());
            const base = try tree.readTLV();
            // minimum [0] must be its default 0 and maximum [1] absent.
            while (tree.off < tree.buf.len) {
                const bound = try tree.readTLV();
                if (bound.tag != 0x80 or !std.mem.eql(u8, bound.val, &.{0})) return error.UnsupportedSubtreeBounds;
            }
            switch (base.tag) {
                0x82 => try side.dns.append(alloc, base.val),
                0x87 => {
                    if (base.val.len != 8 and base.val.len != 32) return error.InvalidAddressRange;
                    try side.ip.append(alloc, base.val);
                },
                0xA4 => {
                    var dn = asn1.Decoder.init(base.val);
                    _ = try dn.readSequence();
                    try side.dn.append(alloc, base.val);
                },
                else => {
                    if (asn1.tagClass(base.tag) != .context) return error.UnexpectedTag;
                    nc.unsupported_forms |= generalNameBit(asn1.tagNumber(base.tag));
                },
            }
        }
    }

    nc.permitted_dns = try sides[0].dns.toOwnedSlice(alloc);
    nc.excluded_dns = try sides[1].dns.toOwnedSlice(alloc);
    nc.permitted_ip = try sides[0].ip.toOwnedSlice(alloc);
    nc.excluded_ip = try sides[1].ip.toOwnedSlice(alloc);
    nc.permitted_dn = try sides[0].dn.toOwnedSlice(alloc);
    nc.excluded_dn = try sides[1].dn.toOwnedSlice(alloc);

    const subtrees = nc.permitted_dns.len + nc.excluded_dns.len + nc.permitted_ip.len +
        nc.excluded_ip.len + nc.permitted_dn.len + nc.excluded_dn.len;
    if (subtrees == 0 and nc.unsupported_forms == 0) return null;
    return nc;
}

/// Bit for a GeneralName choice number in `NameConstraints.unsupported_forms`.
fn generalNameBit(form: u8) u32 {
    return @as(u32, 1) << @as(u5, @truncate(form));
}

/// Parse the certificatePolicies extension value (OID 2.5.29.32).
///
/// RFC 5280 §4.2.1.4: certificatePolicies ::= SEQUENCE OF PolicyInformation,
/// PolicyInformation ::= SEQUENCE { policyIdentifier OID, policyQualifiers ... OPTIONAL }.
/// Collects each policyIdentifier OID *value* bytes (zero-copy into `inner`),
/// ignoring policyQualifiers. Returns null when no policies are present.
fn parseExtCertificatePolicies(alloc: std.mem.Allocator, inner: []const u8) !?CertificatePolicies {
    var d = asn1.Decoder.init(inner);
    const seq = try d.readSequence(); // SEQUENCE OF PolicyInformation
    var it = asn1.Decoder.init(seq);
    var buf: [32][]const u8 = undefined;
    var n: usize = 0;
    while (it.off < it.buf.len) {
        const pinfo = try it.readSequence(); // PolicyInformation SEQUENCE
        var pd = asn1.Decoder.init(pinfo);
        const oid = try pd.readOID(); // policyIdentifier
        if (n < buf.len) {
            buf[n] = oid;
            n += 1;
        }
        // policyQualifiers OPTIONAL -> intentionally ignored.
    }
    if (n == 0) return null;
    const heap = try alloc.alloc([]const u8, n);
    @memcpy(heap, buf[0..n]);
    return CertificatePolicies{ .oids = heap };
}

/// Parse the cRLDistributionPoints extension value (OID 2.5.29.31).
///
/// RFC 5280 §4.2.1.13: SEQUENCE OF DistributionPoint, each
/// DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName OPTIONAL, ... }
/// where DistributionPointName ::= CHOICE { fullName [0] GeneralNames, ... }.
/// Extracts only fullName [0] uniformResourceIdentifier [6] URIs (zero-copy
/// into `inner`). Returns null when no URIs are found.
fn parseExtCrlDistributionPoints(alloc: std.mem.Allocator, inner: []const u8) !?CrlDistributionPoints {
    var d = asn1.Decoder.init(inner);
    const seq = try d.readSequence(); // SEQUENCE OF DistributionPoint
    var it = asn1.Decoder.init(seq);
    var buf: [32][]const u8 = undefined;
    var n: usize = 0;
    while (it.off < it.buf.len) {
        var dpd = asn1.Decoder.init(try it.readSequence()); // DistributionPoint
        if (dpd.buf.len == 0) continue; // every field is OPTIONAL
        const dp0 = try dpd.readTLV(); // distributionPoint [0] (0xA0) OPTIONAL
        if (dp0.tag != 0xA0) continue;
        var nd = asn1.Decoder.init(dp0.val); // DistributionPointName CHOICE
        const fullname = try nd.readTLV();
        if (fullname.tag != 0xA0) continue; // fullName [0]; nameRelativeToCRLIssuer [1] unsupported
        var gd = asn1.Decoder.init(fullname.val); // GeneralNames
        while (gd.off < gd.buf.len) {
            const gn = try gd.readTLV();
            if (gn.tag == 0x86 and n < buf.len) { // [6] uniformResourceIdentifier
                buf[n] = gn.val;
                n += 1;
            }
        }
    }
    if (n == 0) return null;
    const heap = try alloc.alloc([]const u8, n);
    @memcpy(heap, buf[0..n]);
    return CrlDistributionPoints{ .uris = heap };
}

/// Parse the authorityInfoAccess extension value (OID 1.3.6.1.5.5.7.1.1).
///
/// RFC 5280 §4.2.2.1: SEQUENCE OF AccessDescription, each
/// AccessDescription ::= SEQUENCE { accessMethod OID, accessLocation GeneralName }.
/// Buckets accessLocation [6] URIs by accessMethod (id-ad-ocsp / id-ad-caIssuers),
/// zero-copy into `inner`. Returns null when neither bucket has any URI.
fn parseExtAuthorityInfoAccess(alloc: std.mem.Allocator, inner: []const u8) !?AuthorityInfoAccess {
    const oid_ocsp = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01 }; // 1.3.6.1.5.5.7.48.1
    const oid_caissuers = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02 }; // 1.3.6.1.5.5.7.48.2
    var d = asn1.Decoder.init(inner);
    const seq = try d.readSequence(); // SEQUENCE OF AccessDescription
    var it = asn1.Decoder.init(seq);
    var ob: [16][]const u8 = undefined;
    var on: usize = 0;
    var cb: [16][]const u8 = undefined;
    var cn: usize = 0;
    while (it.off < it.buf.len) {
        const ad = try it.readSequence(); // AccessDescription SEQUENCE
        var add = asn1.Decoder.init(ad);
        const method = try add.readOID(); // accessMethod
        const loc = try add.readTLV(); // accessLocation GeneralName
        if (loc.tag == 0x86) { // uniformResourceIdentifier
            if (std.mem.eql(u8, method, &oid_ocsp) and on < ob.len) {
                ob[on] = loc.val;
                on += 1;
            } else if (std.mem.eql(u8, method, &oid_caissuers) and cn < cb.len) {
                cb[cn] = loc.val;
                cn += 1;
            }
        }
    }
    if (on == 0 and cn == 0) return null;
    var oheap: []const []const u8 = &[_][]const u8{};
    if (on > 0) {
        const h = try alloc.alloc([]const u8, on);
        @memcpy(h, ob[0..on]);
        oheap = h;
    }
    errdefer if (on > 0) alloc.free(oheap);
    var cheap: []const []const u8 = &[_][]const u8{};
    if (cn > 0) {
        const h = try alloc.alloc([]const u8, cn);
        @memcpy(h, cb[0..cn]);
        cheap = h;
    }
    return AuthorityInfoAccess{ .ocsp_uris = oheap, .ca_issuer_uris = cheap };
}

/// Parse the inhibitAnyPolicy extension value (OID 2.5.29.54).
///
/// RFC 5280 §4.2.1.14: inhibitAnyPolicy ::= SkipCerts (INTEGER). Returns the
/// SkipCerts value, saturated to u32.
fn parseExtInhibitAnyPolicy(inner: []const u8) !u32 {
    var d = asn1.Decoder.init(inner);
    const skip_certs = try d.readTLV();
    if (skip_certs.tag != 0x02) return error.UnexpectedTag;
    return countFromInteger(skip_certs.val);
}

/// Parse Policy Constraints (OID 2.5.29.36) and Policy Mappings (OID 2.5.29.33).
/// Returns both parsed values as a tuple struct.
/// RFC 5280 §4.2.1.5 (Policy Mappings) and §4.2.1.11 (Policy Constraints)
const PolicyExtResult = struct {
    mappings: ?PolicyMappings = null,
    constraints: ?PolicyConstraints = null,
};

fn parseExtPolicyMappings(alloc: std.mem.Allocator, inner: []const u8) !?PolicyMappings {
    var outer = asn1.Decoder.init(inner);
    var seq = asn1.Decoder.init(try outer.readSequence());
    var mappings = std.ArrayList(PolicyMapping).empty;
    defer mappings.deinit(alloc);
    while (seq.off < seq.buf.len) {
        var pair = asn1.Decoder.init(try seq.readSequence());
        const issuer_policy = try pair.readOID();
        const subject_policy = try pair.readOID();
        try mappings.append(alloc, .{ .issuer_policy = issuer_policy, .subject_policy = subject_policy });
    }
    if (mappings.items.len == 0) return null;
    return .{ .mappings = try mappings.toOwnedSlice(alloc) };
}

fn parseExtPolicyConstraints(inner: []const u8) !?PolicyConstraints {
    var pcd = asn1.Decoder.init(inner);
    const pc_seq = try pcd.readSequence();
    var pc_dec = asn1.Decoder.init(pc_seq);

    var req_exp_policy: ?u32 = null;
    var inh_pol_map: ?u32 = null;

    while (pc_dec.off < pc_dec.buf.len) {
        const field_tlv = try pc_dec.readTLV();
        switch (field_tlv.tag) {
            0x80 => req_exp_policy = try countFromInteger(field_tlv.val), // requireExplicitPolicy [0]
            0x81 => inh_pol_map = try countFromInteger(field_tlv.val), // inhibitPolicyMapping [1]
            else => return error.UnexpectedTag,
        }
    }

    if (req_exp_policy != null or inh_pol_map != null) {
        return .{
            .require_explicit_policy = req_exp_policy,
            .inhibit_policy_mapping = inh_pol_map,
        };
    }
    return null;
}

/// Parse a DER-encoded X.509 certificate and extract fields for TLS validation.
///
/// Parses the ASN.1 DER encoding of an X.509 v3 certificate and extracts:
/// - TBSCertificate for signature verification
/// - Subject Distinguished Name (Common Name only)
/// - Validity period (notBefore, notAfter) as Unix timestamps
/// - SubjectPublicKeyInfo for key extraction
/// - X.509 v3 extensions: SubjectAltName, BasicConstraints, KeyUsage, ExtendedKeyUsage
///
/// ## Certificate Structure (RFC 5280 §4.1)
/// ```
/// Certificate  ::=  SEQUENCE  {
///     tbsCertificate       TBSCertificate,
///     signatureAlgorithm   AlgorithmIdentifier,
///     signatureValue       BIT STRING  }
///
/// TBSCertificate  ::=  SEQUENCE  {
///     version         [0]  EXPLICIT Version DEFAULT v1,
///     serialNumber         CertificateSerialNumber,
///     signature            AlgorithmIdentifier,
///     issuer               Name,
///     validity             Validity,
///     subject              Name,
///     subjectPublicKeyInfo SubjectPublicKeyInfo,
///     issuerUniqueID  [1]  IMPLICIT UniqueIdentifier OPTIONAL,
///     subjectUniqueID [2]  IMPLICIT UniqueIdentifier OPTIONAL,
///     extensions      [3]  EXPLICIT Extensions OPTIONAL  }
/// ```
///
/// ## Parameters
/// - `alloc`: Allocator for temporary buffers (currently unused, for future extension data)
/// - `der`: Complete DER-encoded X.509 certificate bytes
///
/// ## Returns
/// Certificate struct with borrowed slices referencing `der` buffer. The `der` buffer
/// MUST remain valid for the lifetime of the returned Certificate.
///
/// ## Errors
/// Returns errors from asn1.Decoder for malformed DER encoding:
/// - Invalid ASN.1 structure
/// - Missing required fields
/// - Malformed extension data
/// - Unsupported time formats
///
/// ## RFC References
/// - RFC 5280 §4.1 - Basic Certificate Fields
/// - RFC 5280 §4.2 - Certificate Extensions
/// - RFC 5280 §4.1.2.5 - Validity period encoding
/// - RFC 5280 §4.2.1.6 - SubjectAltName extension (OID 2.5.29.17)
/// - RFC 5280 §4.2.1.9 - BasicConstraints extension (OID 2.5.29.19)
/// - RFC 5280 §4.2.1.3 - KeyUsage extension (OID 2.5.29.15)
/// - RFC 5280 §4.2.1.12 - ExtendedKeyUsage extension (OID 2.5.29.37)
///
/// ## Design Notes
/// - Zero-copy: All slices in Certificate reference the input `der` buffer
/// - Shallow Subject parsing: Only extracts Common Name (CN), ignores O/OU/C/etc
/// - SAN filtering: Only extracts dNSName entries (GeneralName [2]), ignores others
/// - Extension limit: at most 32 extensions; SubjectAltName entries are not limited
/// - Malformed extensions: an extension processed here that does not decode rejects the certificate
///
/// ## Security Considerations
/// This function only parses the certificate structure. It does NOT:
/// - Verify signatures (use validateChain for full validation)
/// - Check validity period (use checkValidity)
/// - Validate name constraints
/// - Enforce policy constraints
/// QUAL-338 helpers: parseCert is split into step-wise helpers that follow
/// the RFC 5280 §4.1 TBSCertificate field order (version, serial, signature
/// algorithm, issuer, validity, subject, SPKI, extensions). Each helper
/// advances a shared `asn1.Decoder` positioned inside the TBSCertificate
/// content. The orchestrator `parseCert` handles the outer Certificate
/// SEQUENCE, TBS slice capture, outer signature algorithm/value extraction,
/// and result construction.
const TbsHeaderInfo = struct {
    /// AlgorithmIdentifier content of the inner signature field.
    sig_algo: []const u8,
    serial_bytes: []const u8,
};

/// Parse the optional [0] version tag and the serialNumber INTEGER. Also
/// consumes and discards the inner signature AlgorithmIdentifier SEQUENCE
/// (the outer one is captured separately by `parseCert`). Leaves `ti`
/// positioned at the issuer SEQUENCE.
fn parseTbsHeader(ti: *asn1.Decoder) !TbsHeaderInfo {
    const first_tlv = try ti.readTLV();
    var serial_tlv = first_tlv;
    if (asn1.tagClass(first_tlv.tag) == .context and asn1.tagNumber(first_tlv.tag) == 0) {
        var vdec = asn1.Decoder.init(first_tlv.val);
        _ = vdec.readInteger() catch return error.UnexpectedTag;
        serial_tlv = try ti.readTLV();
    }
    if (!(asn1.tagClass(serial_tlv.tag) == .universal and asn1.tagNumber(serial_tlv.tag) == 2))
        return error.UnexpectedTag;

    const sig_algo = try ti.readSequence();

    return .{ .serial_bytes = serial_tlv.val, .sig_algo = sig_algo };
}

const IssuerValidityInfo = struct {
    issuer_der: []const u8,
    not_before_unix: i64,
    not_after_unix: i64,
};

/// Parse the issuer Name SEQUENCE and the Validity SEQUENCE (notBefore,
/// notAfter). Leaves `ti` positioned at the subject Name SEQUENCE.
///
/// `issuer_der` captures the FULL Name TLV (tag + length + content), not just
/// the SEQUENCE content. RFC 6960 §4.1.1 defines the OCSP CertID
/// `issuerNameHash` as the hash of the DER-encoded issuer Name *including* its
/// outer SEQUENCE header; returning only the content bytes here previously
/// produced a wrong hash and broke OCSP CertID matching (every SingleResponse
/// was skipped → MissingSingleResponse). Mirrors `parseSpki`'s full-DER capture.
fn parseIssuerValidity(ti: *asn1.Decoder, tbs_seq: []const u8) !IssuerValidityInfo {
    const name_hdr = try ti.nextHeader();
    if (asn1.tagClass(name_hdr.tag) != .universal or asn1.tagNumber(name_hdr.tag) != 16) {
        return error.UnexpectedTag;
    }
    const name_start = ti.off - name_hdr.hdr_len;
    // APPSEC-2026-06-10-01: bound the attacker-controlled length against the
    // remaining bytes before the `off + len` add, which would otherwise wrap
    // and bypass the `> tbs_seq.len` guard (inverted-slice OOB / panic).
    if (name_hdr.len > tbs_seq.len - ti.off) return error.Truncated;
    const name_end = ti.off + name_hdr.len;
    const issuer_full = tbs_seq[name_start..name_end];
    ti.off = name_end;

    const validity_seq = try ti.readSequence();
    var vd = asn1.Decoder.init(validity_seq);
    const not_before_tlv = try vd.readTLV();
    const not_after_tlv = try vd.readTLV();
    return .{
        .issuer_der = issuer_full,
        .not_before_unix = try parseDerTime(not_before_tlv.val),
        .not_after_unix = try parseDerTime(not_after_tlv.val),
    };
}

const SubjectInfo = struct {
    subject_der: []const u8,
    cn: ?[]const u8,
};

/// Parse the subject Name SEQUENCE and extract the Common Name attribute
/// value (OID 2.5.4.3) if present. Leaves `ti` positioned at the SPKI.
///
/// `subject_der` captures the FULL Name TLV (tag + length + content) to stay
/// consistent with `issuer_der` (see `parseIssuerValidity`); the self-signed
/// detection in `validateChain` compares the two and must use the same
/// encoding on both sides.
fn parseSubjectAndCN(ti: *asn1.Decoder, tbs_seq: []const u8) !SubjectInfo {
    const subj_hdr = try ti.nextHeader();
    if (asn1.tagClass(subj_hdr.tag) != .universal or asn1.tagNumber(subj_hdr.tag) != 16) {
        return error.UnexpectedTag;
    }
    const subj_start = ti.off - subj_hdr.hdr_len;
    // APPSEC-2026-06-10-01: bound the attacker-controlled length against the
    // remaining bytes before the `off + len` add (inverted-slice OOB / panic).
    if (subj_hdr.len > tbs_seq.len - ti.off) return error.Truncated;
    const subj_end = ti.off + subj_hdr.len;
    const subject_full = tbs_seq[subj_start..subj_end];
    const subject_seq = tbs_seq[ti.off..subj_end];
    ti.off = subj_end;

    // RFC 5280 §4.1.2.6 - Name ::= SEQUENCE OF RelativeDistinguishedName
    // RelativeDistinguishedName ::= SET OF AttributeTypeAndValue
    // AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY }
    var subj_cn: ?[]const u8 = null;
    var sdec = asn1.Decoder.init(subject_seq);
    // Iterate through RDNs (SETs)
    while (true) {
        const rdn_tlv = sdec.readTLV() catch break;
        // Check it's a SET (tag 17 = 0x11)
        if (asn1.tagClass(rdn_tlv.tag) != .universal or asn1.tagNumber(rdn_tlv.tag) != 17) continue;

        var rdn_dec = asn1.Decoder.init(rdn_tlv.val);
        // Iterate through AttributeTypeAndValue pairs in this RDN
        while (true) {
            const attr_seq = rdn_dec.readSequence() catch break;
            var attr_dec = asn1.Decoder.init(attr_seq);

            // Read OID
            const oid_tlv = attr_dec.readTLV() catch break;
            if (asn1.tagClass(oid_tlv.tag) != .universal or asn1.tagNumber(oid_tlv.tag) != 6) continue;

            // Check if this is the CN OID (2.5.4.3)
            // DER encoding: 06 03 55 04 03
            if (oid_tlv.val.len == 3 and oid_tlv.val[0] == 0x55 and
                oid_tlv.val[1] == 0x04 and oid_tlv.val[2] == 0x03)
            {
                // Read the value (can be UTF8String, PrintableString, etc.)
                const value_tlv = attr_dec.readTLV() catch break;
                subj_cn = value_tlv.val;
                break;
            }
        }
        if (subj_cn != null) break;
    }

    return .{ .subject_der = subject_full, .cn = subj_cn };
}

/// Parse the SubjectPublicKeyInfo SEQUENCE and return its full DER
/// (including tag + length header), as required by the signature
/// verification path which hashes the entire SPKI. Advances `ti` past
/// the SPKI.
fn parseSpki(ti: *asn1.Decoder, tbs_seq: []const u8) ![]const u8 {
    const spki_hdr = try ti.nextHeader();
    if (asn1.tagClass(spki_hdr.tag) != .universal or asn1.tagNumber(spki_hdr.tag) != 16) {
        return error.UnexpectedTag;
    }
    const spki_start = ti.off - spki_hdr.hdr_len;
    // APPSEC-2026-06-10-01: bound the attacker-controlled length against the
    // remaining bytes before the `off + len` add, which would otherwise wrap
    // and bypass the `> tbs_seq.len` guard (inverted-slice OOB / panic).
    if (spki_hdr.len > tbs_seq.len - ti.off) return error.Truncated;
    const spki_end = ti.off + spki_hdr.len;
    const spki_bytes = tbs_seq[spki_start..spki_end];
    ti.off = spki_end;
    return spki_bytes;
}

const ParsedExtensions = struct {
    san: ?SubjectAltName,
    san_der: []const u8,
    basic: ?BasicConstraints,
    ku: ?KeyUsage,
    eku: ?ExtKeyUsage,
    name_constraints: ?NameConstraints,
    policy_mappings: ?PolicyMappings,
    policy_constraints: ?PolicyConstraints,
    certificate_policies: ?CertificatePolicies,
    crl_distribution_points: ?CrlDistributionPoints,
    authority_info_access: ?AuthorityInfoAccess,
    inhibit_any_policy: ?u32,
    tls_feature: bool,
};

/// Parse the optional Extensions block ([3] EXPLICIT SEQUENCE OF Extension)
/// and dispatch each recognised id-ce-* OID to the existing `parseExt*`
/// helpers. Unknown extensions are skipped (non-critical handling is
/// delegated to the caller if needed).
///
/// Allocation ownership: SAN `dns`, nameConstraints `permitted_dns` /
/// `excluded_dns`, and policyMappings `mappings` are allocator-owned by
/// the inner `parseExt*` helpers. This function's `errdefer` blocks
/// release them if a later `parseExt*` call fails, preserving the
/// pre-refactor error-path ownership contract.
///
/// SEC-079: RFC 5280 §4.2 forbids more than one instance of any extension
/// in a certificate. The seen-OID gate below rejects duplicates with
/// `error.DuplicateExtension` before the second occurrence reaches an
/// allocating helper, which (together with the existing `errdefer`
/// chain) eliminates the dual-SAN impersonation class as well as the
/// last-wins allocation leak that SEC-NEW-E flagged on the same
/// `errdefer` chain. The bound on `MAX_X509_EXTENSIONS` caps memory at a
/// fixed table; real-world certificates rarely exceed a dozen
/// extensions, so 32 is generous.
fn parseExtensionsBlock(alloc: std.mem.Allocator, ti: *asn1.Decoder) !ParsedExtensions {
    var out: ParsedExtensions = .{
        .san = null,
        .san_der = &.{},
        .basic = null,
        .ku = null,
        .eku = null,
        .name_constraints = null,
        .policy_mappings = null,
        .policy_constraints = null,
        .certificate_policies = null,
        .crl_distribution_points = null,
        .authority_info_access = null,
        .inhibit_any_policy = null,
        .tls_feature = false,
    };

    // The dup-detection gate guarantees these slots are written at most
    // once, so the per-slot `errdefer` blocks below cannot leak an
    // earlier overwrite (CWE-401 corollary tracked under SEC-NEW-E).
    errdefer if (out.san) |san| {
        if (san.dns.len > 0) alloc.free(san.dns);
        if (san.ip.len > 0) alloc.free(san.ip);
    };
    errdefer if (out.name_constraints) |nc| nc.deinit(alloc);
    errdefer if (out.policy_mappings) |pm| {
        if (pm.mappings.len > 0) alloc.free(pm.mappings);
    };
    errdefer if (out.certificate_policies) |cp| {
        if (cp.oids.len > 0) alloc.free(cp.oids);
    };
    errdefer if (out.crl_distribution_points) |dp| {
        if (dp.uris.len > 0) alloc.free(dp.uris);
    };
    errdefer if (out.authority_info_access) |aia| {
        if (aia.ocsp_uris.len > 0) alloc.free(aia.ocsp_uris);
        if (aia.ca_issuer_uris.len > 0) alloc.free(aia.ca_issuer_uris);
    };

    // SEC-079: track every OID encountered in this Extensions block to
    // reject duplicates per RFC 5280 §4.2 ("A certificate MUST NOT
    // include more than one instance of a particular extension."). 32
    // slots covers the union of every extension referenced by RFC 5280
    // §4.2 and PKIX with comfortable headroom.
    const MAX_X509_EXTENSIONS = 32;
    var seen_oids: [MAX_X509_EXTENSIONS][]const u8 = undefined;
    var seen_count: usize = 0;

    while (ti.off < ti.buf.len) {
        const tlv = try ti.readTLV();
        switch (tlv.tag) {
            0x81, 0x82 => continue, // issuerUniqueID [1], subjectUniqueID [2]
            0xA3 => {},
            else => return error.UnexpectedTag,
        }

        var ed = asn1.Decoder.init(tlv.val);
        var exd = asn1.Decoder.init(try ed.readSequence());
        try expectEnd(&ed);
        while (exd.off < exd.buf.len) {
            const ext = try parseExtensionEntry(try exd.readSequence());

            // SEC-079: reject duplicates before the OID dispatcher
            // allocates anything — this both honours RFC 5280 §4.2 and
            // closes the SEC-NEW-E errdefer leak (an overwrite would
            // strand the previously-allocated slice).
            for (seen_oids[0..seen_count]) |prev_oid| {
                if (std.mem.eql(u8, prev_oid, ext.oid)) return error.DuplicateExtension;
            }
            if (seen_count >= MAX_X509_EXTENSIONS) return error.TooManyExtensions;
            seen_oids[seen_count] = ext.oid;
            seen_count += 1;

            const handled = parseKnownExtension(alloc, &out, ext.oid, ext.value) catch |e| switch (e) {
                error.OutOfMemory, error.InvalidNameConstraints => return e,
                else => return error.InvalidExtensionValue,
            };

            // SEC-075: RFC 5280 §4.2 MUST reject critical unknown extensions.
            if (ext.critical and !handled) return error.UnknownCriticalExtension;
        }
    }

    return out;
}

const ExtensionEntry = struct { oid: []const u8, critical: bool, value: []const u8 };

/// Split one Extension, given its SEQUENCE content (RFC 5280 §4.1):
///   SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
fn parseExtensionEntry(entry: []const u8) !ExtensionEntry {
    var d = asn1.Decoder.init(entry);
    const oid = try d.readOID();
    var critical = false;
    var field = try d.readTLV();
    if (field.tag == 0x01) {
        if (field.val.len != 1) return error.InvalidExtensionCritical;
        critical = switch (field.val[0]) {
            0x00 => false,
            0xFF => true,
            else => return error.InvalidExtensionCritical, // DER requires 0x00 or 0xFF
        };
        field = try d.readTLV();
    }
    if (field.tag != 0x04) return error.InvalidExtensionValue;
    try expectEnd(&d);
    return .{ .oid = oid, .critical = critical, .value = field.val };
}

/// Decode an extension this library processes into `out`. Returns false for
/// any other extension. A value that does not decode in full is an error:
/// reading it as absent would drop the restriction it carries.
fn parseKnownExtension(alloc: std.mem.Allocator, out: *ParsedExtensions, oid: []const u8, value: []const u8) !bool {
    // id-pe-authorityInfoAccess (1.3.6.1.5.5.7.1.1) — id-pe, not id-ce.
    const oid_aia = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 };
    if (asn1.oidEqual(oid, &oid_aia)) {
        try expectOneValue(value);
        out.authority_info_access = try parseExtAuthorityInfoAccess(alloc, value);
        return true;
    }
    // id-pe-tlsfeature (1.3.6.1.5.5.7.1.24). Only its presence is recorded, so it
    // does not count as processed and a critical one is refused.
    const oid_tls_feature = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18 };
    if (asn1.oidEqual(oid, &oid_tls_feature)) {
        out.tls_feature = true;
        return false;
    }
    // id-ce: 2.5.29.x
    if (oid.len != 3 or oid[0] != 0x55 or oid[1] != 0x1d) return false;
    switch (oid[2]) {
        0x11, 0x13, 0x0f, 0x25, 0x1e, 0x21, 0x24, 0x20, 0x1f, 0x36 => try expectOneValue(value),
        else => return false,
    }
    switch (oid[2]) {
        0x11 => {
            out.san = try parseExtSan(alloc, value);
            out.san_der = value;
        },
        0x13 => out.basic = try parseExtBasicConstraints(value),
        0x0f => out.ku = try parseExtKeyUsage(value),
        0x25 => out.eku = try parseExtExtKeyUsage(value),
        0x1e => out.name_constraints = try parseExtNameConstraints(alloc, value),
        0x21 => out.policy_mappings = try parseExtPolicyMappings(alloc, value),
        0x24 => out.policy_constraints = try parseExtPolicyConstraints(value),
        0x20 => out.certificate_policies = try parseExtCertificatePolicies(alloc, value),
        0x1f => out.crl_distribution_points = try parseExtCrlDistributionPoints(alloc, value),
        0x36 => out.inhibit_any_policy = try parseExtInhibitAnyPolicy(value),
        else => unreachable,
    }
    return true;
}

/// Error unless `value` is exactly one TLV.
fn expectOneValue(value: []const u8) !void {
    var d = asn1.Decoder.init(value);
    _ = try d.readTLV();
    try expectEnd(&d);
}

pub fn parseCert(alloc: std.mem.Allocator, der: []const u8) !Certificate {
    // QUAL-338: Orchestrator for the RFC 5280 §4.1 parse. Handles the
    // outer Certificate SEQUENCE, TBS slice capture for signature
    // verification, and outer signatureAlgorithm/signatureValue
    // extraction (PERF-017); delegates TBS field parsing to per-boundary
    // helpers (`parseTbsHeader`, `parseIssuerValidity`, `parseSubjectAndCN`,
    // `parseSpki`, `parseExtensionsBlock`).
    var d = asn1.Decoder.init(der);
    const cert_seq = try d.readSequence();
    var ci = asn1.Decoder.init(cert_seq);

    // RFC 5280 §4.1 - Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    // Capture full DER-encoded TBSCertificate (tag + length + value) for signature verification.
    const tbs_hdr = try ci.nextHeader();
    if (asn1.tagClass(tbs_hdr.tag) != .universal or asn1.tagNumber(tbs_hdr.tag) != 16) {
        return error.UnexpectedTag;
    }
    const tbs_start = ci.off - tbs_hdr.hdr_len;
    // APPSEC-2026-06-10-01: bound the attacker-controlled length against the
    // remaining bytes before the `off + len` add, which would otherwise wrap
    // and bypass the `> cert_seq.len` guard (inverted-slice OOB / panic).
    if (tbs_hdr.len > cert_seq.len - ci.off) return error.Truncated;
    const tbs_end = ci.off + tbs_hdr.len;
    const tbs_seq = cert_seq[ci.off..tbs_end];
    const tbs_bytes = cert_seq[tbs_start..tbs_end];
    ci.off = tbs_end;

    // PERF-017 / PERF-214: signatureAlgorithm OID and signatureValue. Both are
    // mandatory, so chain validation never has to parse the certificate again.
    const outer_sig_algo = try ci.readSequence();
    var sa_dec = asn1.Decoder.init(outer_sig_algo);
    const outer_sig_algo_oid = try sa_dec.readOID();
    const outer_sig_value = try ci.readBitString();
    if (outer_sig_value.len == 0) return error.Truncated;

    var ti = asn1.Decoder.init(tbs_seq);

    const hdr_info = try parseTbsHeader(&ti);
    // RFC 5280 §4.1.1.2: both MUST be the same, parameters included. Only the
    // inner one is covered by the signature.
    if (!std.mem.eql(u8, hdr_info.sig_algo, outer_sig_algo)) return error.SignatureAlgorithmMismatch;
    const iv_info = try parseIssuerValidity(&ti, tbs_seq);
    const subj_info = try parseSubjectAndCN(&ti, tbs_seq);
    const spki_bytes = try parseSpki(&ti, tbs_seq);
    const ext = try parseExtensionsBlock(alloc, &ti);

    return .{
        .tbs = tbs_bytes,
        .issuer_der = iv_info.issuer_der,
        .subject_der = subj_info.subject_der,
        .serial_number = hdr_info.serial_bytes,
        .subject = .{ .cn = subj_info.cn },
        .san = ext.san,
        .san_der = ext.san_der,
        .basic = ext.basic,
        .ku = ext.ku,
        .eku = ext.eku,
        .name_constraints = ext.name_constraints,
        .policy_mappings = ext.policy_mappings,
        .policy_constraints = ext.policy_constraints,
        .certificate_policies = ext.certificate_policies,
        .crl_distribution_points = ext.crl_distribution_points,
        .authority_info_access = ext.authority_info_access,
        .inhibit_any_policy = ext.inhibit_any_policy,
        .tls_feature = ext.tls_feature,
        .not_before_unix = iv_info.not_before_unix,
        .not_after_unix = iv_info.not_after_unix,
        .spki = spki_bytes,
        .sig_algo_oid = outer_sig_algo_oid,
        .sig_algo = outer_sig_algo,
        .sig_value = outer_sig_value,
    };
}

/// Infer the TLS signature algorithm from a DER-encoded certificate's SubjectPublicKeyInfo.
/// Detects Ed25519, ECDSA P-256, and RSA-PSS (SHA-256). Returns error.UnsupportedKeyAlgorithm
/// for unsupported or unknown key types.
pub fn inferSignatureAlgorithm(cert_der: []const u8, alloc: std.mem.Allocator) !sigmod.SigAlg {
    const cert = try parseCert(alloc, cert_der);
    defer cert.deinit(alloc);

    if (sigmod.parseEd25519Spki(cert.spki)) |_| {
        return .ed25519;
    } else |err| switch (err) {
        error.UnexpectedAlgorithm => {},
        else => return err,
    }

    if (sigmod.parseEcdsaSpki(cert.spki, alloc)) |spki_val| {
        var spki = spki_val;
        defer spki.deinit();
        if (!spki.curve_p256) return error.UnsupportedKeyAlgorithm;
        return .ecdsa_secp256r1_sha256;
    } else |err| switch (err) {
        error.UnexpectedAlgorithm => {},
        error.UnsupportedCurve, error.InvalidEcPoint => return error.UnsupportedKeyAlgorithm,
        else => return err,
    }

    if (sigmod.parseRsaSpki(cert.spki, alloc)) |spki_val| {
        var spki = spki_val;
        defer spki.deinit();
        return .rsa_pss_sha256;
    } else |err| switch (err) {
        error.UnexpectedAlgorithm => {},
        else => return err,
    }

    // ML-DSA SPKI (draft-ietf-lamps-dilithium-certificates). The parse is
    // backend-agnostic (pure DER); only verification (Task 8 verifyCertSig)
    // is fips-only. Reachable when a server presents an ML-DSA certificate.
    if (sigmod.parseMlDsaSpki(cert.spki)) |parsed| {
        return parsed.alg;
    } else |err| switch (err) {
        error.UnexpectedAlgorithm => {},
        else => return err,
    }

    return error.UnsupportedKeyAlgorithm;
}

/// Check if the current time is within the certificate's validity period.
///
/// Validates that a certificate is currently valid by comparing the current time
/// against the notBefore and notAfter fields from RFC 5280 §4.1.2.5.
///
/// ## Parameters
/// - `now_unix`: Current time as Unix timestamp (seconds since 1970-01-01T00:00:00Z)
/// - `cert`: Certificate to validate
///
/// ## Errors
/// - `error.NotYetValid`: Current time is before certificate's notBefore
/// - `error.Expired`: Current time is after certificate's notAfter
///
/// ## RFC References
/// - RFC 5280 §4.1.2.5 - Validity period: notBefore and notAfter fields
/// - RFC 5280 §6.1.3(a) - Path validation requires validity period check
/// - RFC 8446 §4.4.2.2 - Certificate MUST be valid at the time it is received
///
/// ## Security Considerations
/// - Use a trusted time source for `now_unix` to prevent time-based attacks
/// - Check validity BEFORE verifying signatures to avoid wasted computation
/// - Validity is checked at TLS handshake time, not packet arrival time
pub fn checkValidity(now_unix: i64, cert: *const Certificate) !void {
    // RFC 5280 §4.1.2.5 - notBefore: certificate is not valid before this time
    if (now_unix < cert.not_before_unix) return error.NotYetValid;
    // RFC 5280 §4.1.2.5 - notAfter: certificate is not valid after this time
    if (now_unix > cert.not_after_unix) return error.Expired;
}

/// Convert ASCII uppercase letter to lowercase (A-Z -> a-z).
/// Non-ASCII and non-letter bytes are returned unchanged.
/// Used for RFC 4343 DNS case-insensitive comparisons.
fn toLowerAscii(b: u8) u8 {
    return if (b >= 'A' and b <= 'Z') b + 32 else b;
}

/// Case-insensitive ASCII string equality check per RFC 4343.
/// DNS hostnames are case-insensitive for ASCII letters (A-Z == a-z).
/// Returns true if strings are equal ignoring ASCII case differences.
fn eqlAsciiCI(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ac, bc| {
        if (toLowerAscii(ac) != toLowerAscii(bc)) return false;
    }
    return true;
}

fn endsWithAsciiCI(hay: []const u8, suf: []const u8) bool {
    if (hay.len < suf.len) return false;
    const off = hay.len - suf.len;
    var i: usize = 0;
    while (i < suf.len) : (i += 1) {
        if (toLowerAscii(hay[off + i]) != toLowerAscii(suf[i])) return false;
    }
    return true;
}

fn trimTrailingDots(s: []const u8) []const u8 {
    return std.mem.trimEnd(u8, s, ".");
}

fn containsDot(s: []const u8) bool {
    for (s) |c| if (c == '.') return true;
    return false;
}

fn wildcardMatch(host: []const u8, pattern: []const u8) bool {
    // Only support "*.example.com" with exactly one extra label on the left.
    if (pattern.len < 3 or pattern[0] != '*' or pattern[1] != '.') return false;
    const suffix = pattern[1..]; // includes leading '.'
    if (!endsWithAsciiCI(host, suffix)) return false;
    const prefix_len = host.len - suffix.len;
    if (prefix_len == 0) return false;
    const prefix = host[0..prefix_len];
    // Exactly one label on the left: no additional dots allowed in prefix
    if (containsDot(prefix)) return false;
    return true;
}

/// Check if a DNS name matches a name constraint pattern.
///
/// Name constraints use a subdomain matching algorithm per RFC 5280 §4.2.1.10:
/// - Constraint ".example.com" matches "www.example.com", "api.example.com", etc.
/// - Constraint "example.com" matches ONLY "example.com" exactly
/// - Leading dot indicates subdomain constraint
///
/// ## Parameters
/// - `name`: DNS name to check (e.g., "www.example.com")
/// - `constraint`: Name constraint pattern (e.g., ".example.com" or "example.com")
///
/// ## Returns
/// `true` if `name` is within the namespace defined by `constraint`
///
/// ## RFC References
/// - RFC 5280 §4.2.1.10 - Name Constraints extension semantics
///
/// ## Examples
/// ```zig
/// matchesNameConstraint("www.example.com", ".example.com") // true
/// matchesNameConstraint("example.com", ".example.com")     // false (no subdomain)
/// matchesNameConstraint("example.com", "example.com")      // true (apex)
/// matchesNameConstraint("sub.example.com", "example.com")  // true (subdomain, RFC 5280 subtree)
/// matchesNameConstraint("notexample.com", "example.com")   // false (no dot boundary)
/// ```
///
/// Trailing dots are ignored in both. RFC 5280 does not allow them, but a relying
/// party might read "x.example.com." as the same host.
pub fn matchesNameConstraint(name_as_given: []const u8, constraint_as_given: []const u8) bool {
    return trimmedNameWithin(trimTrailingDots(name_as_given), constraint_as_given);
}

/// `matchesNameConstraint` for a name without trailing dots, so that a caller
/// with many constraints trims it once.
fn trimmedNameWithin(name: []const u8, constraint_as_given: []const u8) bool {
    const constraint = trimTrailingDots(constraint_as_given);
    // Constraint with leading dot: subdomain matching
    // SEC-033: Use case-insensitive comparison per RFC 5280 §4.2.1.10
    // and RFC 4343 (DNS case insensitivity).
    if (constraint.len > 0 and constraint[0] == '.') {
        // name must end with constraint (case-insensitive)
        // e.g., "www.example.com" ends with ".example.com"
        if (name.len < constraint.len) return false;
        const suffix = name[name.len - constraint.len ..];
        return eqlAsciiCI(suffix, constraint);
    } else {
        // RFC 5280 §4.2.1.10: dotless dNSName constraint matches the apex and
        // any subdomain (label added to the left across a dot boundary), but
        // NOT a name that merely shares a suffix without a dot boundary
        // (e.g. "notexample.com" vs "example.com").
        if (constraint.len == 0) return true; // empty constraint matches all names (RFC 5280)
        if (eqlAsciiCI(name, constraint)) return true; // apex
        if (name.len > constraint.len + 1 and name[name.len - constraint.len - 1] == '.') {
            const suffix = name[name.len - constraint.len ..];
            return eqlAsciiCI(suffix, constraint);
        }
        return false;
    }
}

/// Check if a DNS name satisfies name constraints.
///
/// Validates a DNS name against permitted and excluded name constraints per
/// RFC 5280 §4.2.1.10. Exclusions take precedence over permissions.
///
/// ## Validation Rules
/// 1. If excluded subtrees exist: name MUST NOT match any excluded constraint
/// 2. If permitted subtrees exist: name MUST match at least one permitted constraint
/// 3. If both exist: exclusion check happens first (exclusions take precedence)
///
/// ## Parameters
/// - `name`: DNS name to validate
/// - `constraints`: NameConstraints with permitted/excluded DNS subtrees
///
/// ## Returns
/// `true` if the name satisfies the constraints, `false` otherwise
///
/// ## RFC References
/// - RFC 5280 §4.2.1.10 - Name Constraints extension
/// - RFC 5280 §6.1.4(g) - Name constraints processing
///
/// ## Examples
/// ```zig
/// const nc = NameConstraints{
///     .permitted_dns = &.{".example.com"},
///     .excluded_dns = &.{".forbidden.example.com"},
/// };
/// checkNameConstraints("www.example.com", nc)              // true
/// checkNameConstraints("test.forbidden.example.com", nc)   // false (excluded)
/// checkNameConstraints("www.other.com", nc)                // false (not permitted)
/// ```
pub fn checkNameConstraints(name_as_given: []const u8, constraints: NameConstraints) bool {
    const name = trimTrailingDots(name_as_given);
    // RFC 5280 §4.2.1.10: Check exclusions first (they take precedence)
    for (constraints.excluded_dns) |excluded| {
        if (trimmedNameWithin(name, excluded)) {
            return false; // Name is explicitly excluded
        }
    }

    // If permitted subtrees exist, name MUST be in at least one
    if (constraints.permitted_dns.len > 0) {
        var found_match = false;
        for (constraints.permitted_dns) |permitted| {
            if (trimmedNameWithin(name, permitted)) {
                found_match = true;
                break;
            }
        }
        if (!found_match) return false; // Name not in any permitted subtree
    }

    return true; // Name satisfies constraints (or no constraints present)
}

/// ::ffff:0:0/96, the IPv4-mapped IPv6 addresses (RFC 4291 §2.5.5.2).
const ipv4_mapped_prefix = [_]u8{0} ** 10 ++ [_]u8{0xFF} ** 2;

/// Whether `constraint` holds only IPv4-mapped addresses, `ip` among them.
fn matchesMappedConstraint(ip: []const u8, constraint: []const u8) bool {
    if (ip.len != 4 or constraint.len != 32) return false;
    if (!std.mem.allEqual(u8, constraint[16..28], 0xFF)) return false;
    var mapped: [16]u8 = undefined;
    mapped[0..12].* = ipv4_mapped_prefix;
    mapped[12..16].* = ip[0..4].*;
    return matchesIpConstraint(&mapped, constraint);
}

fn matchesIpConstraint(ip: []const u8, constraint: []const u8) bool {
    if (constraint.len != ip.len * 2) return false;
    for (ip, constraint[0..ip.len], constraint[ip.len..]) |octet, net, mask| {
        if ((octet ^ net) & mask != 0) return false;
    }
    return true;
}

/// Like `checkNameConstraints`, for an IP address in network byte order
/// (4 or 16 bytes). When only one address family is permitted, the other is
/// not (RFC 5280 §4.2.1.10: both are the iPAddress name form).
///
/// An IPv4-mapped IPv6 address reaches the IPv4 host, so it must be allowed as
/// either. Likewise, excluded subtrees of mapped addresses exclude IPv4 ones.
pub fn checkIpNameConstraints(ip: []const u8, constraints: NameConstraints) bool {
    if (constraints.permitted_ip.len == 0 and constraints.excluded_ip.len == 0) return true;
    if (ip.len != 4 and ip.len != 16) return false;
    if (ip.len == 16 and std.mem.startsWith(u8, ip, &ipv4_mapped_prefix)) {
        if (!checkIpNameConstraints(ip[12..], constraints)) return false;
    }
    for (constraints.excluded_ip) |excluded| {
        if (matchesIpConstraint(ip, excluded) or matchesMappedConstraint(ip, excluded)) return false;
    }
    for (constraints.permitted_ip) |permitted| {
        if (matchesIpConstraint(ip, permitted)) return true;
    }
    return constraints.permitted_ip.len == 0;
}

/// Decode an IP-literal reference identity (`name`) into its raw network-order
/// octets (4 for IPv4, 16 for IPv6), written into `buf`. Returns the byte slice,
/// or null when `name` is not a valid IP literal (i.e. it is a DNS hostname).
fn ipLiteralBytes(name: []const u8, buf: *[16]u8) ?[]const u8 {
    const net = std.Io.net;
    if (net.Ip4Address.parse(name, 0)) |a4| {
        @memcpy(buf[0..4], &a4.bytes);
        return buf[0..4];
    } else |_| {}
    if (net.Ip6Address.parse(name, 0)) |a6| {
        @memcpy(buf[0..16], &a6.bytes);
        return buf[0..16];
    } else |_| {}
    return null;
}

/// Match a server name against certificate identity (SAN or CN with wildcard support).
///
/// Validates that a DNS hostname matches the certificate's identity by checking:
/// 1. SubjectAltName dNSName entries (preferred, RFC 6125 §6.4.4)
/// 2. Subject Common Name as fallback if no SAN present (deprecated but supported)
///
/// Supports left-label wildcard matching (*.example.com) per CA/Browser Forum
/// Baseline Requirements. Wildcards only match a single DNS label.
///
/// ## Parameters
/// - `cert`: Certificate to check
/// - `reference`: DNS host name (e.g., "www.example.com") or IP address
///
/// ## Returns
/// `true` if `reference` matches any SAN DNS entry or the CN (when no SAN present)
///
/// ## Matching Rules
/// 1. Case-insensitive ASCII match per RFC 4343 (DNS is case-insensitive)
/// 2. Wildcard match: "*.example.com" matches "www.example.com" but NOT:
///    - "example.com" (needs at least one label before wildcard)
///    - "sub.www.example.com" (wildcard matches only one label)
/// 3. SAN takes precedence: If SAN is present, CN is ignored per RFC 6125 §6.4.4
///
/// ## RFC References
/// - RFC 4343 - Domain Name System (DNS) Case Insensitivity Clarification
/// - RFC 6125 §6.4.4 - Subject Alternative Name is authoritative for identity
/// - RFC 5280 §4.2.1.6 - SubjectAltName extension
/// - RFC 5280 §4.1.2.6 - Subject CN is deprecated for identity
/// - RFC 8446 §4.4.2.2 - Server identity MUST be validated
/// - CA/Browser Forum Baseline Requirements §3.2.2.4 - Wildcard certificate validation
///
/// ## Security Considerations
/// - SAN is checked first; CN is only checked if SAN is absent
/// - Wildcard certificates are limited to left-most label only
/// - No support for multiple wildcards or mid-label wildcards
/// - Case-insensitive comparison per RFC 4343 (A-Z treated as a-z)
///
/// One trailing dot of `reference` is ignored, as in SNI (RFC 6066 §3). A
/// certificate name with a trailing dot matches nothing.
pub fn matchDnsName(cert: *const Certificate, reference: []const u8) bool {
    const name = if (std.mem.endsWith(u8, reference, ".")) reference[0 .. reference.len - 1] else reference;
    if (name.len == 0 or name[name.len - 1] == '.') return false;
    // RFC 2818 §3.1: an IP address matches iPAddress SANs only (GAP-0838).
    // Falling back to DNS names let "*.0.2.1" match 192.0.2.1.
    var ip_buf: [16]u8 = undefined;
    if (ipLiteralBytes(name, &ip_buf)) |want| {
        if (cert.san) |san| {
            for (san.ip) |ip| {
                if (std.mem.eql(u8, ip, want)) return true;
            }
        }
        return false;
    }
    // Case-insensitive match per RFC 4343; wildcard support for leading label.
    if (cert.san) |san| {
        for (san.dns) |d| {
            if (eqlAsciiCI(d, name)) return true;
            if (d.len >= 2 and d[0] == '*' and d[1] == '.') {
                if (wildcardMatch(name, d)) return true;
            }
        }
        return false;
    }
    if (cert.subject.cn) |cn| {
        if (eqlAsciiCI(cn, name)) return true;
        if (cn.len >= 2 and cn[0] == '*' and cn[1] == '.') return wildcardMatch(name, cn);
        return false;
    }
    return false;
}

/// Extract the signatureAlgorithm OID and signatureValue bytes from a DER blob
/// with the X.509 Certificate / CRL CertificateList outer shape:
/// `SEQUENCE { tbs, signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING }`.
/// `readBitString()` strips the BIT STRING unused-bits byte, so `sig_der` is the
/// raw signature. Pass `algo` and `sig_der` to `verifySignedData`.
pub fn parseCertSignature(der: []const u8) !struct { algo_oid: []const u8, algo: []const u8, sig_der: []const u8 } {
    var d = asn1.Decoder.init(der);
    const cert_seq = try d.readSequence();
    var c = asn1.Decoder.init(cert_seq);
    _ = try c.readSequence(); // tbs
    // signatureAlgorithm
    const algo = try c.readSequence();
    var sa = asn1.Decoder.init(algo);
    const oid = try sa.readOID();
    // signatureValue BIT STRING
    const sig_bits = try c.readBitString();
    return .{ .algo_oid = oid, .algo = algo, .sig_der = sig_bits };
}

// SEC-069: Use canonical full-length equality on the DER-encoded OID content
// bytes. Previously these checks accepted any OID whose suffix matched the
// known algorithm tail, which is over-permissive. The parsed `oid` slice is
// the ObjectIdentifier content (no tag/length header), so exact equality is
// the correct semantics.
fn oidIsEcdsaSha256(oid: []const u8) bool {
    // 1.2.840.10045.4.3.2
    const expected = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    return std.mem.eql(u8, oid, &expected);
}
fn oidIsEcdsaSha384(oid: []const u8) bool {
    // 1.2.840.10045.4.3.3
    const expected = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    return std.mem.eql(u8, oid, &expected);
}
fn oidIsEcdsaSha512(oid: []const u8) bool {
    // 1.2.840.10045.4.3.4
    const expected = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
    return std.mem.eql(u8, oid, &expected);
}

/// Verify an ECDSA certificate signature with an explicit (curve, hash) pair.
/// In ECDSA the curve is determined by the issuer's public key (SPKI) and the
/// hash by the signatureAlgorithm OID — they are INDEPENDENT (e.g. a P-384 key
/// may sign with ecdsa-with-SHA256). Conflating them rejects valid certs that
/// OpenSSL accepts.
fn verifyEcdsaWith(comptime Curve: type, comptime Hash: type, sec1_uncompressed: []const u8, tbs: []const u8, sig_der: []const u8) bool {
    // fips-exempt: consumer-owned escape hatch — only the non-canonical
    // (curve,hash) ECDSA cert-chain combos reach here under -Dfips=true; the
    // canonical pairings route through the FIPS provider in fipsVerifyCertSig.
    const E = std.crypto.sign.ecdsa.Ecdsa(Curve, Hash);
    const signature = E.Signature.fromDer(sig_der) catch return false;
    const pubkey = E.PublicKey.fromSec1(sec1_uncompressed) catch return false;
    signature.verify(tbs, pubkey) catch return false;
    return true;
}
fn oidIsRsaPss(oid: []const u8) bool {
    // 1.2.840.113549.1.1.10
    const expected = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    return std.mem.eql(u8, oid, &expected);
}
fn oidIsRsaPkcs1Sha256(oid: []const u8) bool {
    // sha256WithRSAEncryption 1.2.840.113549.1.1.11
    const expected = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
    return std.mem.eql(u8, oid, &expected);
}
fn oidIsRsaPkcs1Sha384(oid: []const u8) bool {
    // sha384WithRSAEncryption 1.2.840.113549.1.1.12
    const expected = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
    return std.mem.eql(u8, oid, &expected);
}
fn oidIsRsaPkcs1Sha512(oid: []const u8) bool {
    // sha512WithRSAEncryption 1.2.840.113549.1.1.13
    const expected = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };
    return std.mem.eql(u8, oid, &expected);
}
fn oidIsEd25519(oid: []const u8) bool {
    // Ed25519 1.3.101.112
    const expected = [_]u8{ 0x2B, 0x65, 0x70 };
    return std.mem.eql(u8, oid, &expected);
}

/// FIPS-only: verify a certificate-CHAIN signature over `tbs` through the
/// OpenSSL FIPS provider (the crypto_backend seam), so the classical
/// ECDSA/RSA/Ed25519 cert-chain verification does not silently fall back to
/// bare std.crypto under -Dfips=true (security primitives MUST route through
/// the seam). Returns:
///   - `true`/`false`  : the provider's verification verdict for a routed combo
///   - `null`          : the OID is unknown / unsupported by this dispatch;
///                       the caller reaches its final `return false` (under
///                       -Dfips=true NO classical std.crypto arm executes —
///                       every known (alg,hash) combo is routed below).
///
/// The extended seam exposes digest-aware verifies — `Sig.verifyEcdsa(alg,
/// digest, ...)` for any (curve ∈ {P-256,P-384}, digest ∈ {SHA-256/384/512})
/// pairing, and `Sig.verifyRsa(scheme, digest, ...)` for RSASSA-PKCS1-v1_5 /
/// RSASSA-PSS with an explicit digest — so the off-diagonal (curve,hash) and
/// RSA-PKCS#1 SHA-384/512 combinations that previously fell through to
/// std.crypto now route through the FIPS module. Ed25519 and the canonical
/// pinned-digest pairings route through `Sig.verify`. The only curves tls
/// parses are P-256 and P-384 (P-521 -> error.UnsupportedCurve -> false), so
/// every reachable classical cert-chain combo is FIPS-routed here; nothing
/// falls back to std under fips.
fn fipsVerifyCertSig(issuer_spki_der: []const u8, tbs: []const u8, algo_oid: []const u8, sig_der: []const u8, alloc: std.mem.Allocator) ?bool {
    // ML-DSA (PQC): provider-only; raw SPKI public key.
    if (sigmod.oidIsMlDsa(algo_oid)) |alg| {
        // Decode the whole SPKI: given raw key bytes, the provider first tries to
        // decode them as an SPKI of any type, which would drop the ML-DSA binding.
        const parsed = sigmod.parseMlDsaSpki(issuer_spki_der) catch return false;
        if (parsed.alg != alg) return false;
        var kp = fips_cb.Sig.KeyPair.fromPublicBytes(sigmod.policySigAlg(alg), issuer_spki_der) catch return false;
        defer kp.deinit();
        fips_cb.Sig.verify(sigmod.policySigAlg(alg), &kp, tbs, sig_der) catch return false;
        return true;
    }
    // ECDSA: the digest comes from the signatureAlgorithm OID and the curve
    // from the issuer SPKI — these are INDEPENDENT (a P-384 key may sign with
    // ecdsa-with-SHA256). Route the explicit (curve, digest) pair through
    // `Sig.verifyEcdsa`, which selects the EVP_MD under fips=yes, so the
    // off-diagonal combinations no longer fall back to std.crypto.
    const ecdsa_digest: ?fips_cb.policy.Hash =
        if (oidIsEcdsaSha256(algo_oid)) .sha256 else if (oidIsEcdsaSha384(algo_oid)) .sha384 else if (oidIsEcdsaSha512(algo_oid)) .sha512 else null;
    if (ecdsa_digest) |digest| {
        var spki = sigmod.parseEcdsaSpki(issuer_spki_der, alloc) catch return false;
        defer spki.deinit();
        // tls parses only P-256 and P-384 (P-521 -> UnsupportedCurve above).
        const curve_alg: fips_cb.policy.SigAlg = if (spki.curve_p256) .ecdsa_p256 else .ecdsa_p384;
        var kp = fips_cb.Sig.KeyPair.fromPublicBytes(curve_alg, issuer_spki_der) catch return false;
        defer kp.deinit();
        fips_cb.Sig.verifyEcdsa(curve_alg, digest, &kp, tbs, sig_der) catch return false;
        return true;
    }
    // RSA-PKCS#1 v1.5: route the explicit digest (SHA-256/384/512) through
    // `Sig.verifyRsa(.pkcs1, digest, ...)`, so SHA-384/512 — which the pinned
    // `Sig.verify` could not express — now route through the FIPS module
    // instead of falling back to std.crypto's RSA verifier.
    const rsa_pkcs1_digest: ?fips_cb.policy.Hash =
        if (oidIsRsaPkcs1Sha256(algo_oid)) .sha256 else if (oidIsRsaPkcs1Sha384(algo_oid)) .sha384 else if (oidIsRsaPkcs1Sha512(algo_oid)) .sha512 else null;
    if (rsa_pkcs1_digest) |digest| {
        if (!sigmod.rsaKeySizeAccepted(issuer_spki_der)) return false;
        var kp = fips_cb.Sig.KeyPair.fromRsaSpki(issuer_spki_der) catch return false;
        defer kp.deinit();
        fips_cb.Sig.verifyRsa(.pkcs1, digest, &kp, tbs, sig_der) catch return false;
        return true;
    }
    // Ed25519 (pure) -> provider ed25519.
    if (oidIsEd25519(algo_oid)) {
        const pubkey_bytes = sigmod.parseEd25519Spki(issuer_spki_der) catch return false;
        var kp = fips_cb.Sig.KeyPair.fromPublicBytes(.ed25519, &pubkey_bytes) catch return false;
        defer kp.deinit();
        if (sig_der.len != 64) return false;
        fips_cb.Sig.verify(.ed25519, &kp, tbs, sig_der) catch return false;
        return true;
    }
    // Unknown algorithm OID: let the std dispatch reach its final `return false`.
    return null;
}

/// Verify ANY DER `tbs` blob (TBSCertificate or tbsCertList from an RFC 5280
/// §5.1 CRL) signed by the holder of `issuer_spki_der` under signatureAlgorithm
/// `algo_oid`. Dispatches across RSA-PKCS#1/RSA-PSS, ECDSA (incl. the P-384 vs
/// SHA-256 independent curve/hash CONF-01 fix) and Ed25519. Returns false on any
/// parse or verification failure.
///
/// The caller's allocator is not used: the parsed key goes into a buffer on the
/// stack, so running out of memory cannot pass for a bad signature. This holds
/// for all functions here that verify a signature.
pub fn verifyCertSig(issuer_spki_der: []const u8, tbs: []const u8, algo_oid: []const u8, sig_der: []const u8, _: std.mem.Allocator) bool {
    // Without its parameters, RSA-PSS can only mean the TLS 1.3 profile.
    if (oidIsRsaPss(algo_oid)) return verifyPss(.{ .digest = .sha256, .salt_len = 32 }, issuer_spki_der, tbs, sig_der);
    var key_buffer: [max_parsed_key_len]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&key_buffer);
    const alloc = fixed.allocator();
    // FIPS: under -Dfips=true the classical certificate-CHAIN signature
    // verification (ECDSA / RSA-PKCS#1 / RSA-PSS / Ed25519) MUST route through
    // the OpenSSL FIPS provider via the crypto_backend seam, NOT bare
    // std.crypto. fipsVerifyCertSig covers every supported algorithm,
    // including ML-DSA and the unusual (curve, hash) pairs.
    if (comptime fips_cb.fips_enabled) {
        if (fipsVerifyCertSig(issuer_spki_der, tbs, algo_oid, sig_der, alloc)) |routed| {
            return routed;
        }
        // null => the algorithm OID is unknown / unsupported by the FIPS
        // dispatch. FAIL CLOSED: under -Dfips=true NO std.crypto signature
        // arm may execute in this security path, so reject the certificate
        // rather than falling through to the std verifiers below (which run
        // only under -Dfips=false).
        return false;
    }
    // ECDSA: the hash comes from the signatureAlgorithm OID; the curve comes
    // from the issuer's SubjectPublicKeyInfo. Dispatch on the (curve, hash)
    // pair rather than assuming P-256↔SHA-256 / P-384↔SHA-384 (a P-384 key
    // signing with ecdsa-with-SHA256 is valid and accepted by OpenSSL).
    //
    // fips-exempt: -Dfips=false ONLY. Under -Dfips=true EVERY (curve, hash)
    // ECDSA cert-chain combination — including the off-diagonal pairings
    // (e.g. P-384 key + SHA-256 sig) and ECDSA-with-SHA-512 — is routed
    // through the FIPS provider by fipsVerifyCertSig above via the digest-
    // aware Sig.verifyEcdsa seam, and the fips branch returns before reaching
    // here. These std.crypto arms run only when fips is compiled out.
    const EcdsaHash = enum { sha256, sha384, sha512 };
    const ecdsa_hash: ?EcdsaHash =
        if (oidIsEcdsaSha256(algo_oid)) .sha256 else if (oidIsEcdsaSha384(algo_oid)) .sha384 else if (oidIsEcdsaSha512(algo_oid)) .sha512 else null;
    if (ecdsa_hash) |h| {
        var spki = sigmod.parseEcdsaSpki(issuer_spki_der, alloc) catch return false;
        defer spki.deinit();
        const P256 = std.crypto.ecc.P256; // fips-exempt: non-canonical ECDSA cert-chain combo (seam pins one digest/curve)
        const P384 = std.crypto.ecc.P384; // fips-exempt: non-canonical ECDSA cert-chain combo (seam pins one digest/curve)
        const Sha256 = std.crypto.hash.sha2.Sha256; // fips-exempt: non-canonical ECDSA cert-chain hash param
        const Sha384 = std.crypto.hash.sha2.Sha384; // fips-exempt: non-canonical ECDSA cert-chain hash param
        const Sha512 = std.crypto.hash.sha2.Sha512; // fips-exempt: non-canonical ECDSA cert-chain hash param
        const sec1 = spki.sec1_uncompressed;
        return switch (h) {
            .sha256 => if (spki.curve_p256) verifyEcdsaWith(P256, Sha256, sec1, tbs, sig_der) else verifyEcdsaWith(P384, Sha256, sec1, tbs, sig_der),
            .sha384 => if (spki.curve_p256) verifyEcdsaWith(P256, Sha384, sec1, tbs, sig_der) else verifyEcdsaWith(P384, Sha384, sec1, tbs, sig_der),
            .sha512 => if (spki.curve_p256) verifyEcdsaWith(P256, Sha512, sec1, tbs, sig_der) else verifyEcdsaWith(P384, Sha512, sec1, tbs, sig_der),
        };
    }
    // NEWGAP-01: RSASSA-PKCS#1 v1.5 certificate signatures (RFC 5280 §6;
    // RFC 8446 §4.2.3 bans these only for the CertificateVerify handshake
    // message, not for signatures on certificates). Dominant in the Web PKI.
    if (oidIsRsaPkcs1Sha256(algo_oid)) {
        // fips-exempt: -Dfips=false ONLY. Under -Dfips=true rsa_pkcs1↔SHA-256
        // routes through Sig.verifyRsa(.pkcs1, .sha256) in fipsVerifyCertSig.
        return sigmod.rsaPkcs1VerifyGeneric(std.crypto.hash.sha2.Sha256, issuer_spki_der, tbs, sig_der, alloc) catch false;
    }
    // fips-exempt: RSA-PKCS#1 v1.5 cert sigs with SHA-384/512, -Dfips=false
    // ONLY. Under -Dfips=true all three digests (SHA-256/384/512) route
    // through the digest-aware Sig.verifyRsa(.pkcs1, digest) seam in
    // fipsVerifyCertSig, and the fips branch returns before reaching here.
    if (oidIsRsaPkcs1Sha384(algo_oid)) {
        return sigmod.rsaPkcs1VerifyGeneric(std.crypto.hash.sha2.Sha384, issuer_spki_der, tbs, sig_der, alloc) catch false; // fips-exempt: RSA-PKCS#1 SHA-384 cert sig (-Dfips=false only)
    }
    if (oidIsRsaPkcs1Sha512(algo_oid)) {
        return sigmod.rsaPkcs1VerifyGeneric(std.crypto.hash.sha2.Sha512, issuer_spki_der, tbs, sig_der, alloc) catch false; // fips-exempt: RSA-PKCS#1 SHA-512 cert sig (-Dfips=false only)
    }
    if (oidIsEd25519(algo_oid)) {
        // fips-exempt: unreachable under -Dfips=true — Ed25519 cert-chain
        // verification is routed through the FIPS provider by fipsVerifyCertSig
        // above. This std.crypto arm only runs under -Dfips=false.
        const pubkey_bytes = sigmod.parseEd25519Spki(issuer_spki_der) catch return false;
        const pubkey = Ed25519.PublicKey.fromBytes(pubkey_bytes) catch return false;
        if (sig_der.len != 64) return false;
        var sig_arr: [64]u8 = undefined;
        @memcpy(&sig_arr, sig_der[0..64]);
        const signature = Ed25519.Signature.fromBytes(sig_arr);
        signature.verify(tbs, pubkey) catch return false;
        return true;
    }
    if (sigmod.oidIsMlDsa(algo_oid)) |_| {
        // ML-DSA certificate-signature verification is fips-only and is routed
        // through the FIPS provider by fipsVerifyCertSig above under
        // -Dfips=true (so this arm is unreachable in that mode). Under
        // -Dfips=false std has no ML-DSA, so reject.
        return false;
    }
    return false;
}

/// Verify a signature given the whole AlgorithmIdentifier.
///
/// `algorithm` is the content of its SEQUENCE, such as `Certificate.sig_algo`.
/// Prefer this to `verifyCertSig`: an RSASSA-PSS signature is defined by its
/// parameters, which `verifyCertSig` does not see and assumes to be SHA-256
/// with a 32-byte salt.
pub fn verifySignedData(issuer_spki_der: []const u8, signed: []const u8, algorithm: []const u8, signature: []const u8, alloc: std.mem.Allocator) bool {
    var d = asn1.Decoder.init(algorithm);
    const oid = d.readOID() catch return false;
    if (!oidIsRsaPss(oid)) return verifyCertSig(issuer_spki_der, signed, oid, signature, alloc);
    const params = pss.parseParams(algorithm) catch return false;
    return verifyPss(params, issuer_spki_der, signed, signature);
}

/// Room for the public key that the parsers in sig.zig copy: a P-384 point, or
/// the modulus of the longest RSA key accepted, 512 bytes and a sign byte.
const max_parsed_key_len = 1024;

fn verifyPss(params: pss.Params, issuer_spki_der: []const u8, signed: []const u8, signature: []const u8) bool {
    if (!sigmod.rsaKeySizeAccepted(issuer_spki_der)) return false;
    if (comptime fips_cb.fips_enabled) {
        const digest: fips_cb.policy.Hash = switch (params.digest) {
            .sha256 => .sha256,
            .sha384 => .sha384,
            .sha512 => .sha512,
        };
        var kp = fips_cb.Sig.KeyPair.fromRsaSpki(issuer_spki_der) catch return false;
        defer kp.deinit();
        fips_cb.Sig.verifyRsaPss(digest, params.salt_len, &kp, signed, signature) catch return false;
        return true;
    }
    var key_buffer: [max_parsed_key_len]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&key_buffer);
    var spki = sigmod.parseRsaSpki(issuer_spki_der, fixed.allocator()) catch return false;
    defer spki.deinit();
    return pss.verify(params, spki.modulus, spki.exponent, signed, signature);
}

/// Extract the subjectPublicKey BIT STRING bytes from a DER-encoded SPKI structure.
///
/// Returns a slice referencing `spki_der` containing the raw subjectPublicKey
/// value (without the unused-bits prefix byte). The caller must ensure the
/// lifetime of `spki_der` covers the returned slice.
pub fn subjectPublicKeyBytes(spki_der: []const u8) ![]const u8 {
    var d = asn1.Decoder.init(spki_der);
    const seq = try d.readSequence();
    var inner = asn1.Decoder.init(seq);
    _ = try inner.readSequence(); // AlgorithmIdentifier
    return inner.readBitString();
}

/// Verify that `cert_der` is signed by `issuer` using the issuer SPKI.
///
/// Requires the parsed `Certificate` view for the subject so that TBSCertificate
/// bytes can be supplied without re-parsing. Returns false on any parsing or
/// signature verification failure.
pub fn verifyCertificateSignedBy(cert: *const Certificate, cert_der: []const u8, issuer: *const Certificate, alloc: std.mem.Allocator) bool {
    const parsed = parseCertSignature(cert_der) catch return false;
    return verifySignedData(issuer.spki, cert.tbs, parsed.algo, parsed.sig_der, alloc);
}

/// Verify a signature given only the algorithm's OID, as SCTs do. See
/// `verifySignedData` for certificates, CRLs and OCSP responses.
pub fn verifySignatureWithSpki(spki_der: []const u8, signed: []const u8, algo_oid: []const u8, sig_der: []const u8, alloc: std.mem.Allocator) bool {
    return verifyCertSig(spki_der, signed, algo_oid, sig_der, alloc);
}

/// Validate a complete X.509 certificate chain for TLS server authentication.
///
/// Performs full RFC 5280 §6 certification path validation for a TLS server
/// certificate chain. This is the primary entry point for certificate validation
/// during TLS 1.3 handshakes.
///
/// ## Validation Steps (RFC 5280 §6.1)
/// 1. Parse all certificates in the chain
/// 2. **Leaf Certificate Checks**:
///    - Validity period (notBefore <= now <= notAfter)
///    - Server name matches the SubjectAltName, or the CN if there is none
///    - ExtendedKeyUsage contains id-kp-serverAuth
///    - KeyUsage contains digitalSignature bit (if present)
/// 3. **Intermediate Certificate Checks** (for each cert in positions 1..N-1):
///    - BasicConstraints present with cA=TRUE
///    - Validity period check
///    - Path length constraints enforced (RFC 5280 §4.2.1.9)
/// 4. **Chain Signature Verification**:
///    - Each certificate's signature verified by the next certificate's SPKI
///    - Each certificate's issuer name matches the next one's subject (`namesMatch`)
///    - Root certificate is self-signed (verified by its own SPKI)
/// 5. **Root Trust Validation**:
///    - Root must have BasicConstraints with cA=TRUE
///    - Root SPKI validated by trust store callback (if set)
///
/// ## Parameters
/// - `alloc`: Allocator for temporary Certificate structures
/// - `chain_der`: Array of DER-encoded certificates [leaf, intermediate(s), root]
/// - `now_unix`: Current time as Unix timestamp for validity checking
/// - `server_name`: Expected DNS hostname for server identity (SNI value)
/// - `insecure`: `.testing_only_i_know_what_i_am_doing` bypasses ALL validation
///   (testing only; requires `-Dtls-insecure-testing=true`, panics otherwise).
///   Default production value is `.secure`.
///
/// ## Errors
/// - `EmptyChain`: chain_der has no certificates
/// - `NotYetValid`/`Expired`: Certificate validity period violation
/// - `NameMismatch`: Server name doesn't match leaf certificate identity
/// - `EkuNotAllowed`: The leaf's or an intermediate's EKU lacks the purpose
/// - `KuNotAllowed`: Leaf certificate missing digitalSignature bit in KeyUsage
/// - `BasicConstraints`: CA certificate missing required basicConstraints
/// - `PathLenExceeded`: Intermediate cert violates path length constraint
/// - `BadSignature`: Certificate signature verification failed
/// - `InvalidNameConstraints`: Malformed nameConstraints extension
/// - `NameConstraintsViolation`: A name is outside its issuers' constraints
/// - `UnsupportedNameConstraint`: A name's form is constrained but not evaluated here
/// - `NameConstraintsTooComplex`: Too many names times subtrees to check
/// - `IssuerNameMismatch`: A certificate's issuer is not the subject of the next one
/// - `ExplicitPolicyUnsupported`: A CA requires an explicit policy
/// - `InvalidPolicyMapping`: A policy is mapped to or from anyPolicy
/// - `UntrustedRoot`: Root SPKI rejected by trust store callback
///
/// ## RFC References
/// - RFC 5280 §6 - Certification Path Validation algorithm
/// - RFC 5280 §6.1.3 - Basic Certificate Processing
/// - RFC 5280 §6.1.4 - Preparation for Certificate Processing
/// - RFC 5280 §4.2.1.9 - Basic Constraints and path length
/// - RFC 5280 §4.2.1.12 - Extended Key Usage (id-kp-serverAuth)
/// - RFC 5280 §4.2.1.3 - Key Usage (digitalSignature)
/// - RFC 8446 §4.4.2 - TLS 1.3 Certificate message and validation
/// - RFC 8446 §4.4.2.2 - Certificate requirements for TLS servers
///
/// ## Chain Structure
/// The chain_der array MUST be ordered from leaf to root:
/// - chain_der[0]: Leaf (end-entity) certificate
/// - chain_der[1..N-1]: Intermediate CA certificates (optional, may be empty)
/// - chain_der[N-1]: Trust anchor, the self-signed root. The trust store
///   decides about the key of this certificate, and the certificate must verify
///   with that key. A chain without its root fails, whatever the store trusts
///
/// ## Trust Anchor Handling
/// If a trust store is configured via setTrustStore(), the root certificate's
/// SPKI is validated by the callback. Without a trust store:
/// - If `insecure == .testing_only_i_know_what_i_am_doing`: Chain is accepted
///   without root validation (INSECURE! requires -Dtls-insecure-testing=true).
/// - If `insecure == .secure`: Chain is rejected with UntrustedRoot
///
/// ## Security Considerations
/// - **NEVER use `.testing_only_i_know_what_i_am_doing` in production** - it
///   disables ALL validation (also gated by -Dtls-insecure-testing=true build flag)
/// - Trust store callback MUST verify root SPKI against known trust anchors
/// - Server name (SNI) MUST match to prevent man-in-the-middle attacks
/// - Validity period MUST be checked to prevent using expired certificates
/// - Signature verification MUST succeed to prevent forged certificates
/// - Path length constraints prevent deep chains that could hide rogue CAs
///
/// ## Design Notes
/// - Validates the full chain: each certificate's signature is verified against
///   its issuer's SPKI, with basic-constraints CA flags and path-length limits
///   enforced on every intermediate (see `validateSignatureChain`)
/// - Self-signed roots are accepted (last cert signs itself)
/// - Name constraints enforced per RFC 5280 §4.2.1.10
/// - Policy mapping not supported (RFC 5280 §4.2.1.5)
///
/// ## Revocation Checking Limitations -- SEC-007 (IMPORTANT)
///
/// **This function does NOT perform certificate revocation checking.**
///
/// Specifically, this function does NOT:
/// - Check Certificate Revocation Lists (RFC 5280 §6.3). The TLS handshake
///   does that separately, for the peer's leaf, when `Config.crls_der` is set.
///   The library never fetches CRLs.
/// - Perform Online Certificate Status Protocol (OCSP) queries per RFC 6960
/// - Check OCSP stapled responses (that's done separately in TLS handshake processing)
///
/// **Security Impact:**
/// - Revoked certificates may pass validation (CWE-299: Improper Check for
///   Certificate Revocation)
/// - A certificate that has been revoked by its CA may still pass validation
/// - Compromised private keys that have been revoked will not be detected
/// - This is a known limitation tracked as SEC-007
///
/// **Mitigations:**
/// 1. Set `Config.require_ocsp = true` to require OCSP stapling (recommended).
///    This ensures the server provides a fresh OCSP response during the TLS
///    handshake, giving revocation coverage without client-side CRL fetches.
/// 2. Set `Config.crls_der` to CRLs the application fetched. The handshake then
///    fails unless a current CRL from the leaf's issuer clears the leaf.
///    Intermediates are not checked.
/// 3. Use short-lived certificates that expire before revocation would be needed
/// 4. Certificate Transparency (`Config.trusted_ct_logs`) helps detect misissued
///    certificates; it does not reveal revocation
///
/// **When revocation checking matters:**
/// - Long-lived certificates (validity > 30 days)
/// - High-value transactions (financial, healthcare, etc.)
/// - Environments where key compromise is a significant risk
///
/// **When it may be acceptable to skip:**
/// - Short-lived certificates (< 24 hours)
/// - Internal/controlled PKI with strong key protection
/// - Environments with other out-of-band revocation mechanisms
///
/// ## DoS Protection (PERF-027)
///
/// No explicit timeout mechanism is used. Instead, the `max_chain_depth=10` limit
/// (SEC-024) serves as the primary defense against pathological certificate chains.
/// ASN.1 DER parsing has bounded complexity per certificate (each field is length-
/// prefixed with no recursion beyond extension parsing), so the total work is
/// O(chain_length * cert_size) which is bounded by max_chain_depth * max_cert_size.
/// A timeout is unnecessary given these structural bounds.
pub fn validateChain(alloc: std.mem.Allocator, chain_der: []const []const u8, now_unix: i64, server_name: []const u8, insecure: InsecureValidation, eku_purpose: EkuPurpose) !void {
    // PERF-016: Delegate to validateChainEx, reading the global trust store once.
    return validateChainEx(alloc, chain_der, now_unix, server_name, insecure, eku_purpose, null);
}

/// PERF-207: Chain validation pipeline extracted from validateChainEx.
/// Operates on pre-parsed certs so the caller can either free them
/// (validateChainEx) or retain the leaf (validateChainReturnParsed).
/// QUAL-338: Validate leaf-only time-based validity (RFC 5280 §4.1.2.5).
/// Intermediate/root validity is checked inside
/// `validateBasicConstraintsAndKu` to preserve the pre-refactor error
/// priority (BasicConstraints / KU failures surface before expiry on a
/// given intermediate, matching the original loop order).
fn validateLeafValidity(certs: []Certificate, now_unix: i64) !void {
    try checkValidity(now_unix, &certs[0]);
}

/// QUAL-338: Validate leaf EKU purpose and hostname binding (RFC 5280
/// §4.2.1.12 + SEC-030). Applied to leaves regardless of self-signed
/// status so the hostname/EKU contract holds for anchor certs too.
fn validateEku(certs: []Certificate, server_name: []const u8, eku_purpose: EkuPurpose) !void {
    if (server_name.len != 0 and !matchDnsName(&certs[0], server_name)) return error.NameMismatch;
    if (certs[0].eku) |eku| {
        if (!checkEkuPurpose(eku, eku_purpose)) return error.EkuNotAllowed;
    }
    // An intermediate with an extKeyUsage may only issue for those purposes.
    // The last certificate is the trust anchor: RFC 5280 §6.1.1(d) takes a
    // name and a key from it, not its extKeyUsage.
    if (certs.len < 3) return;
    for (certs[1 .. certs.len - 1]) |ca| {
        const eku = ca.eku orelse continue;
        if (!eku.any and !checkEkuPurpose(eku, eku_purpose)) return error.EkuNotAllowed;
    }
}

/// QUAL-338: Validate BasicConstraints + KeyUsage + validity for leaf
/// and each intermediate/root. Preserves the pre-refactor loop order
/// (for each intermediate: BasicConstraints, then KU, then validity) so
/// error priority is identical to the original `runChainChecks`.
fn validateBasicConstraintsAndKu(
    certs: []Certificate,
    now_unix: i64,
    is_single_self_signed: bool,
) !void {
    if (!is_single_self_signed) {
        if (certs[0].ku) |ku| {
            // Require digitalSignature bit when KeyUsage present (RFC 5280 §4.2.1.3)
            if (!keyUsageHas(ku, key_usage_digital_signature)) return error.KuNotAllowed;
        }
        if (certs[0].basic) |b| {
            // End-entity certificates must not assert CA=true (RFC 5280 §4.2.1.9)
            if (b.ca) return error.BasicConstraints;
        }
    } else {
        // For self-signed roots, verify CA flag is set
        if (certs[0].basic) |b| {
            if (!b.ca) return error.BasicConstraints;
        }
    }

    // Intermediates must be CA and within pathLenConstraint; per-cert
    // validity is checked inside the same loop iteration so error
    // priority matches the pre-refactor behaviour.
    // RFC 5280 §6.1.4(l): self-issued certificates do not count. The anchor's
    // own limit is optional to enforce (§6.2); it is enforced, as in OpenSSL.
    var subordinate_cas: u32 = 0;
    var i: usize = 1;
    while (i < certs.len) : (i += 1) {
        const c = certs[i];
        // BasicConstraints CA required for all but leaf
        if (c.basic) |b| {
            if (!b.ca) return error.BasicConstraints;
            if (b.path_len) |pl| {
                if (subordinate_cas > pl) return error.PathLenExceeded;
            }
            if (!namesMatch(c.subject_der, c.issuer_der)) subordinate_cas += 1;
        } else return error.BasicConstraints;
        if (c.ku) |ku| {
            // CA certificates MUST assert keyCertSign when KeyUsage present (RFC 5280 §4.2.1.3)
            if (!keyUsageHas(ku, key_usage_key_cert_sign)) return error.KuNotAllowed;
        }
        try checkValidity(now_unix, &c);
    }
}

/// Upper bound on the work of comparing names with subtrees for one chain, in
/// bytes (see `charge`). It runs on unauthenticated input, and a
/// certificate can carry thousands of names, or a few very long ones. A hundred
/// ordinary host names against 450 subtrees fit.
const max_name_constraint_work: usize = 4_000_000;

/// The longest host name in text form, without a trailing dot (RFC 1035 §2.3.4).
const max_dns_name_len = 253;

/// QUAL-338: Enforce Name Constraints across the chain
/// (RFC 5280 §4.2.1.10, §6.1.3(b)-(c), §6.1.4(g)).
///
/// Every certificate is checked against each issuer above it separately. That
/// is the intersection of the permitted subtrees and the union of the excluded
/// ones, so an intermediate can narrow its issuer's constraints, never widen
/// them. Self-issued intermediates (CA key rollover) are exempt.
fn validateNameConstraints(certs: []const Certificate, is_single_self_signed: bool) !void {
    if (is_single_self_signed) return;
    var budget: usize = max_name_constraint_work;
    for (certs, 0..) |*cert, i| {
        if (i != 0 and namesMatch(cert.subject_der, cert.issuer_der)) continue;
        for (certs[i + 1 ..]) |*issuer| {
            const nc = issuer.name_constraints orelse continue;
            checkCertNames(cert, i == 0, nc, &budget) catch |e| switch (e) {
                error.NameConstraintsTooComplex, error.UnsupportedNameConstraint => return e,
                // A name that cannot be decoded cannot be shown to be allowed.
                else => return error.NameConstraintsViolation,
            };
        }
    }
}

fn checkCertNames(cert: *const Certificate, is_leaf: bool, nc: NameConstraints, budget: *usize) !void {
    // An empty subject (30 00) is not a name.
    if (cert.subject_der.len > 2) try checkGeneralName(4, cert.subject_der, nc, budget);

    var has_email = false;
    if (cert.san_der.len > 0) {
        var outer = asn1.Decoder.init(cert.san_der);
        var names = asn1.Decoder.init(try outer.readSequence());
        while (names.off < names.buf.len) {
            const gn = try names.readTLV();
            if (asn1.tagClass(gn.tag) != .context) return error.UnexpectedTag;
            // By tag number, as parseExtSan does, so both see the same names.
            const form = asn1.tagNumber(gn.tag);
            if (form == 1) has_email = true;
            try checkGeneralName(form, gn.val, nc, budget);
        }
    }
    // matchDnsName falls back to the leaf's CN when `san` is null. The CN of a
    // CA is never used as a host name.
    if (is_leaf and cert.san == null) {
        if (cert.subject.cn) |cn| try checkGeneralName(2, cn, nc, budget);
    }
    // RFC 5280 §4.2.1.10: without an rfc822Name, email constraints apply to
    // emailAddress attributes in the subject.
    if (!has_email and nc.unsupported_forms & generalNameBit(1) != 0 and try hasEmailAttribute(cert.subject_der)) {
        return error.UnsupportedNameConstraint;
    }
}

/// Take the cost of comparing a name of `name_len` bytes with both lists from
/// `budget`: the bytes looked at when each is read `passes` times, and a constant
/// for the comparison itself. `checkGeneralName` adds the constant once for the
/// name, which had to be read even if no constraint has its form.
fn charge(budget: *usize, passes: usize, name_len: usize, permitted: []const []const u8, excluded: []const []const u8) !void {
    var cost: usize = 0;
    for ([_][]const []const u8{ permitted, excluded }) |subtrees| {
        for (subtrees) |subtree| cost +|= flat_name_cost + passes *| (name_len + subtree.len);
    }
    return spend(budget, cost);
}

const flat_name_cost = 16;

fn spend(budget: *usize, cost: usize) !void {
    if (cost > budget.*) return error.NameConstraintsTooComplex;
    budget.* -= cost;
}

/// Check one GeneralName, given by its choice number and content, against `nc`.
/// Every form is charged to `budget` by length before it is compared.
fn checkGeneralName(form: u8, value: []const u8, nc: NameConstraints, budget: *usize) !void {
    if (nc.unsupported_forms & generalNameBit(form) != 0) return error.UnsupportedNameConstraint;
    try spend(budget, flat_name_cost);
    const allowed = switch (form) {
        2 => try checkDnsName(value, nc, budget),
        7 => blk: {
            try charge(budget, 1, value.len, nc.permitted_ip, nc.excluded_ip);
            break :blk checkIpNameConstraints(value, nc);
        },
        4 => blk: {
            // `rdnsMatch` compares each attribute with each one of the other RDN.
            try charge(budget, max_rdn_attributes, value.len, nc.permitted_dn, nc.excluded_dn);
            break :blk try checkDirectoryName(value, nc);
        },
        else => true,
    };
    if (!allowed) return error.NameConstraintsViolation;
}

fn checkDnsName(value: []const u8, nc: NameConstraints, budget: *usize) !bool {
    // Longer than any host name: it names no host, and trimming and comparing
    // it would cost as much as its sender likes (SEC-160).
    const without_dot = if (std.mem.endsWith(u8, value, ".")) value[0 .. value.len - 1] else value;
    if (without_dot.len > max_dns_name_len) return false;
    const host = trimTrailingDots(without_dot);

    // Callers may read an IP literal out of a DNS name themselves.
    var ip_buf: [16]u8 = undefined;
    if (ipLiteralBytes(host, &ip_buf)) |ip| {
        try charge(budget, 1, ip.len, nc.permitted_ip, nc.excluded_ip);
        if (!checkIpNameConstraints(ip, nc)) return false;
    }
    try charge(budget, 1, host.len, nc.permitted_dns, nc.excluded_dns);
    // "*.example.com" also stands for an excluded "host.example.com".
    for (nc.excluded_dns) |excluded| {
        if (wildcardMatch(trimTrailingDots(excluded), host)) return false;
    }
    return checkNameConstraints(host, nc);
}

fn checkDirectoryName(name_der: []const u8, nc: NameConstraints) !bool {
    for (nc.excluded_dn) |excluded| {
        if (try nameWithin(name_der, excluded)) return false;
    }
    for (nc.permitted_dn) |permitted| {
        if (try nameWithin(name_der, permitted)) return true;
    }
    return nc.permitted_dn.len == 0;
}

/// Whether the RDNs of `subtree_der` are the leading RDNs of `name_der`.
fn nameWithin(name_der: []const u8, subtree_der: []const u8) !bool {
    var outer_name = asn1.Decoder.init(name_der);
    var outer_tree = asn1.Decoder.init(subtree_der);
    var name = asn1.Decoder.init(try outer_name.readSequence());
    var tree = asn1.Decoder.init(try outer_tree.readSequence());
    while (try nextRdn(&tree)) |want| {
        const have = (try nextRdn(&name)) orelse return false;
        if (!try rdnsMatch(have, want)) return false;
    }
    return true;
}

fn hasEmailAttribute(name_der: []const u8) !bool {
    // pkcs-9-emailAddress: 1.2.840.113549.1.9.1
    const oid_email = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01 };
    var outer = asn1.Decoder.init(name_der);
    var name = asn1.Decoder.init(try outer.readSequence());
    while (try nextRdn(&name)) |rdn| {
        var attrs = asn1.Decoder.init(rdn);
        while (try nextNameAttr(&attrs)) |attr| {
            if (asn1.oidEqual(attr.oid, &oid_email)) return true;
        }
    }
    return false;
}

/// ASN.1 string types whose ASCII content is compared by RFC 5280 §7.1:
/// UTF8String, PrintableString, TeletexString, IA5String, VisibleString.
fn isTextTag(tag: u8) bool {
    return switch (tag) {
        0x0C, 0x13, 0x14, 0x16, 0x1A => true,
        else => false,
    };
}

/// Yields a string's bytes with leading and trailing spaces removed, runs of
/// spaces reduced to one, and ASCII letters in lower case.
const FoldedText = struct {
    rest: []const u8,

    fn init(s: []const u8) FoldedText {
        return .{ .rest = std.mem.trim(u8, s, " ") };
    }

    fn next(self: *FoldedText) ?u8 {
        if (self.rest.len == 0) return null;
        const c = self.rest[0];
        self.rest = if (c == ' ') std.mem.trimStart(u8, self.rest, " ") else self.rest[1..];
        return toLowerAscii(c);
    }
};

fn attrValuesMatch(a_tag: u8, a: []const u8, b_tag: u8, b: []const u8) bool {
    if (a_tag == b_tag and std.mem.eql(u8, a, b)) return true;
    if (!isTextTag(a_tag) or !isTextTag(b_tag)) return false;
    var ia = FoldedText.init(a);
    var ib = FoldedText.init(b);
    while (ia.next()) |ca| {
        const cb = ib.next() orelse return false;
        if (ca != cb) return false;
        // The same non-ASCII byte means different characters in different types.
        if (ca >= 0x80 and a_tag != b_tag) return false;
    }
    return ib.next() == null;
}

const NameAttr = struct { oid: []const u8, tag: u8, value: []const u8 };

/// Next AttributeTypeAndValue of an RDN, or null at its end.
fn nextNameAttr(d: *asn1.Decoder) !?NameAttr {
    if (d.off >= d.buf.len) return null;
    var seq = asn1.Decoder.init(try d.readSequence());
    const oid = try seq.readOID();
    const value = try seq.readTLV();
    return .{ .oid = oid, .tag = value.tag, .value = value.val };
}

/// Real RDNs hold one or two attributes; the bound keeps matching cheap.
const max_rdn_attributes = 16;

/// Compare two RelativeDistinguishedNames (SET contents), in any order.
fn rdnsMatch(a: []const u8, b: []const u8) !bool {
    if (std.mem.eql(u8, a, b)) return true;
    var b_attrs: [max_rdn_attributes]NameAttr = undefined;
    var b_len: usize = 0;
    var bd = asn1.Decoder.init(b);
    while (try nextNameAttr(&bd)) |attr| : (b_len += 1) {
        if (b_len == b_attrs.len) return error.TooManyNameAttributes;
        b_attrs[b_len] = attr;
    }
    var used = [_]bool{false} ** b_attrs.len;
    var a_len: usize = 0;
    var ad = asn1.Decoder.init(a);
    while (try nextNameAttr(&ad)) |attr| : (a_len += 1) {
        for (b_attrs[0..b_len], used[0..b_len]) |other, *taken| {
            if (taken.* or !std.mem.eql(u8, attr.oid, other.oid)) continue;
            if (!attrValuesMatch(attr.tag, attr.value, other.tag, other.value)) continue;
            taken.* = true;
            break;
        } else return false;
    }
    return a_len == b_len;
}

fn nextRdn(d: *asn1.Decoder) !?[]const u8 {
    if (d.off >= d.buf.len) return null;
    const tlv = try d.readTLV();
    if (tlv.tag != 0x31) return error.UnexpectedTag;
    return tlv.val;
}

/// Longest encoded Name that is compared other than byte for byte. Far above
/// what the upper bounds of RFC 5280 Appendix A.1 give for ordinary attributes.
const max_folded_name_len = 4096;

/// Compare two DER-encoded Names (RFC 5280 §7.1).
///
/// Equal encodings match. Otherwise the names match when they have the same
/// RDNs in the same order and every attribute value is equal ignoring ASCII
/// case, insignificant spaces and the string type. §7.1 requires this, and CAs
/// do re-encode their name (PrintableString in the issued certificate,
/// UTF8String in their own), so comparing the encodings alone would reject
/// valid chains. Non-ASCII text and other value types must be byte-equal.
/// Malformed names, and names over 4096 bytes, match only when their encodings
/// are equal.
pub fn namesMatch(a_der: []const u8, b_der: []const u8) bool {
    if (std.mem.eql(u8, a_der, b_der)) return true;
    // An issuer name from the peer is compared with every configured anchor.
    if (a_der.len > max_folded_name_len or b_der.len > max_folded_name_len) return false;
    return namesMatchNormalised(a_der, b_der) catch false;
}

fn namesMatchNormalised(a_der: []const u8, b_der: []const u8) !bool {
    var outer_a = asn1.Decoder.init(a_der);
    var outer_b = asn1.Decoder.init(b_der);
    var a = asn1.Decoder.init(try outer_a.readSequence());
    var b = asn1.Decoder.init(try outer_b.readSequence());
    while (try nextRdn(&a)) |rdn_a| {
        const rdn_b = (try nextRdn(&b)) orelse return false;
        if (!try rdnsMatch(rdn_a, rdn_b)) return false;
    }
    return (try nextRdn(&b)) == null;
}

/// QUAL-338: Walk the signature chain, verifying each certificate's
/// signature against its issuer's SPKI and enforcing the root-anchor
/// trust contract.
///
/// PERF-016: Trust-store resolution is hoisted out of the walk so the
/// override / global-store lookup runs once per chain.
///
/// PERF-017: Uses the `sig_algo_oid` / `sig_value` fields that `parseCert`
/// always fills in.
fn validateSignatureChain(
    alloc: std.mem.Allocator,
    certs: []Certificate,
    trust_store_override: ?TrustStore,
) !void {
    const resolved_trust_store: ?TrustStore = trust_store_override orelse getTrustStore();

    // Root must be CA and trusted if trust store provided
    const anchor = &certs[certs.len - 1];
    const basic = anchor.basic orelse return error.BasicConstraints;
    if (!basic.ca) return error.BasicConstraints;
    const ts = resolved_trust_store orelse return error.UntrustedRoot;
    if (!ts.isTrustedSpki(anchor.spki)) return error.UntrustedRoot;

    // From the anchor down (SEC-162). Every key is then vouched for before it
    // verifies anything, so a peer without a genuine certificate causes one
    // signature check more than the genuine ones it copied, not one for each
    // certificate it made up.
    var i = certs.len;
    while (i > 0) {
        i -= 1;
        const cert = &certs[i];
        const issuer = if (i + 1 < certs.len) &certs[i + 1] else cert; // root self-signed
        if (!verifySignedData(issuer.spki, cert.tbs, cert.sig_algo, cert.sig_value, alloc)) return error.BadSignature;
        // RFC 5280 §6.1.3(a)(4): the signer must also be the named issuer. The
        // last certificate is the trust anchor and has no issuer in the path.
        if (issuer != cert and !namesMatch(cert.issuer_der, issuer.subject_der)) {
            return error.IssuerNameMismatch;
        }
    }
}

/// Certificate policy checks for a library that does not compute the valid
/// policy tree of RFC 5280 §6.1.
///
/// The tree decides only whether a path is valid once an explicit policy is
/// required. Callers cannot require one, so only requireExplicitPolicy can, and
/// a path that contains it is refused, even if its skip count would make it
/// start too late to matter. Without it, certificatePolicies,
/// inhibitPolicyMapping and inhibitAnyPolicy cannot change the result and are
/// accepted even when critical; policyMappings must only not name anyPolicy.
fn validatePolicies(certs: []const Certificate) !void {
    const any_policy = [_]u8{ 0x55, 0x1D, 0x20, 0x00 }; // 2.5.29.32.0
    for (certs) |*cert| {
        if (cert.policy_constraints) |pc| {
            if (pc.require_explicit_policy != null) return error.ExplicitPolicyUnsupported;
        }
        const pm = cert.policy_mappings orelse continue;
        for (pm.mappings) |m| {
            if (asn1.oidEqual(m.issuer_policy, &any_policy) or asn1.oidEqual(m.subject_policy, &any_policy)) {
                return error.InvalidPolicyMapping;
            }
        }
    }
}

fn runChainChecks(
    alloc: std.mem.Allocator,
    certs: []Certificate,
    now_unix: i64,
    server_name: []const u8,
    eku_purpose: EkuPurpose,
    trust_store_override: ?TrustStore,
) !void {
    // QUAL-338: Thin orchestrator. Delegates each RFC 5280 check to a
    // single-purpose `validate*` helper; order preserves the
    // pre-refactor failure priority (leaf validity -> name/EKU ->
    // BasicConstraints+KU+intermediate validity -> name constraints ->
    // signature chain + anchor trust).
    const is_single_self_signed = certs.len == 1 and
        std.mem.eql(u8, certs[0].subject_der, certs[0].issuer_der);

    try validateLeafValidity(certs, now_unix);
    // SEC-030: Hostname and EKU validation apply to ALL leaf certs,
    // including self-signed. Only the chain-walk logic is skipped for
    // single self-signed certs.
    try validateEku(certs, server_name, eku_purpose);
    try validateBasicConstraintsAndKu(certs, now_unix, is_single_self_signed);
    try validateNameConstraints(certs, is_single_self_signed);
    try validatePolicies(certs);
    try validateSignatureChain(alloc, certs, trust_store_override);
}

/// PERF-016: Extended validateChain that accepts an optional pre-resolved TrustStore.
///
/// When `trust_store_override` is provided (`.{ .override = ... }`), it is used
/// directly without acquiring the global RwLock. When null, the global trust
/// store is read once via `getTrustStore()`.
///
/// This allows callers that cache the trust store at init time (e.g., Context)
/// to avoid RwLock contention on every handshake.
pub fn validateChainEx(alloc: std.mem.Allocator, chain_der: []const []const u8, now_unix: i64, server_name: []const u8, insecure: InsecureValidation, eku_purpose: EkuPurpose, trust_store_override: ?TrustStore) !void {
    enforceInsecureBuildGate(insecure);
    if (insecure == .testing_only_i_know_what_i_am_doing) return;
    if (chain_der.len == 0) return error.EmptyChain;

    // SEC-024: Hard cap on certificate chain depth before parsing.
    // Prevents resource exhaustion from pathologically deep chains.
    // 10 is generous; typical chains are 2-4 certificates.
    const max_chain_depth = 10;
    if (chain_der.len > max_chain_depth) return error.PathLenExceeded;

    // Parse all certs
    var certs = try alloc.alloc(Certificate, chain_der.len);
    var parsed_count: usize = 0;
    defer {
        for (certs[0..parsed_count]) |c| c.deinit(alloc);
        alloc.free(certs);
    }
    {
        var i: usize = 0;
        while (i < chain_der.len) : (i += 1) {
            certs[i] = try parseCert(alloc, chain_der[i]);
            parsed_count += 1;
        }
    }

    try runChainChecks(alloc, certs, now_unix, server_name, eku_purpose, trust_store_override);
}

/// PERF-207: Like `validateChainEx`, but returns the parsed leaf certificate
/// so callers (e.g. src/tls13/context.zig handshake handlers) do not re-invoke
/// `parseCert(chain[0])`.
///
/// On success, the caller owns the returned `Certificate` and must call
/// `deinit(alloc)` on it. On error, all internal parses are freed.
///
/// When `insecure == .testing_only_i_know_what_i_am_doing`, validation is
/// skipped BUT the leaf is still parsed and returned — callers still need it
/// for CertificateVerify. Runtime panic if that variant is used without the
/// `-Dtls-insecure-testing=true` build flag (SEC-077).
pub fn validateChainReturnParsed(
    alloc: std.mem.Allocator,
    chain_der: []const []const u8,
    now_unix: i64,
    server_name: []const u8,
    insecure: InsecureValidation,
    eku_purpose: EkuPurpose,
    trust_store_override: ?TrustStore,
) !Certificate {
    enforceInsecureBuildGate(insecure);
    if (chain_der.len == 0) return error.EmptyChain;

    // SEC-024: Hard cap on certificate chain depth before parsing.
    const max_chain_depth = 10;
    if (chain_der.len > max_chain_depth) return error.PathLenExceeded;

    var certs = try alloc.alloc(Certificate, chain_der.len);
    defer alloc.free(certs);

    // SEC-073: `parsed_count` is the state variable of a small 3-state
    // ownership machine. Prior code left the invariants implicit; spell
    // them out so future edits do not inadvertently break cleanup.
    //
    //   State A  parsed_count == 0                  nothing heap-owned by us.
    //   State B  0 < parsed_count <= chain_der.len  certs[0..parsed_count]
    //            are heap-owned; errdefer frees them.
    //   State C  parsed_count == 0 AFTER success    ownership of certs[0]
    //            transferred to caller; certs[1..] already freed. errdefer
    //            runs but is a no-op because the slice is empty.
    //
    // Transitions:
    //   A -> B: loop below parses each cert and increments parsed_count.
    //   B -> B: continues until the whole chain is parsed.
    //   B -> C: success path moves leaf out, frees intermediates, resets
    //           parsed_count to 0 so the errdefer above runs harmlessly if
    //           a later statement fails. Any fallible statement added
    //           AFTER the reset MUST NOT assume `certs[0]` is still owned.
    var parsed_count: usize = 0;
    errdefer {
        // On error, free all parsed certs including leaf. Guarded by
        // parsed_count which encodes the ownership state above.
        for (certs[0..parsed_count]) |c| c.deinit(alloc);
    }

    {
        var i: usize = 0;
        while (i < chain_der.len) : (i += 1) {
            certs[i] = try parseCert(alloc, chain_der[i]);
            parsed_count += 1;
        }
    }

    if (insecure == .secure) {
        try runChainChecks(alloc, certs, now_unix, server_name, eku_purpose, trust_store_override);
    }

    // Success: caller takes the leaf; free intermediate + root.
    const leaf = certs[0];
    {
        var i: usize = 1;
        while (i < parsed_count) : (i += 1) {
            certs[i].deinit(alloc);
        }
    }
    // SEC-073 state transition B -> C: mark that ownership of the remaining
    // (leaf-only) entry has transferred to the caller, so the errdefer above
    // treats the chain as cleanup-complete.
    parsed_count = 0;

    return leaf;
}

/// PERF-262: parsed leaf + issuer returned together. Owned by the caller.
pub const LeafAndIssuer = struct {
    leaf: Certificate,
    /// Parsed `chain_der[1]`; present iff the chain had >= 2 certificates.
    issuer: ?Certificate,

    pub fn deinit(self: *LeafAndIssuer, alloc: std.mem.Allocator) void {
        self.leaf.deinit(alloc);
        if (self.issuer) |*iss| iss.deinit(alloc);
    }
};

/// Index of the trust anchor in `anchors` that issued `child`, or null when no
/// anchor has the issuer's name.
///
/// Internal: public only for the handshake (`context/cert_handlers.zig`) and the
/// tests, and may change in any release. Applications set
/// `Config.trusted_ca_der`.
///
/// Several anchors can share a name, for example after a CA renewed its key or
/// its certificate. Then the one that is valid at `now_unix` and whose key
/// verifies `child` is chosen, preferably a self-issued one because the path
/// ends there. If none qualifies, the first match is returned; validating the
/// path then fails.
///
/// Limitation: anchors that share both name and key all verify `child`, and only
/// the chosen one is tried. If they differ in name constraints or path length,
/// the limits of the chosen one decide, so a path that only another one allows
/// is refused. Configure one anchor per name and key.
///
/// Each signature check takes one from `checks_left`, and none is made at zero.
/// Share one counter across a path so that a peer cannot multiply the work.
pub fn findIssuingAnchor(
    alloc: std.mem.Allocator,
    child: *const Certificate,
    anchors: []const Certificate,
    now_unix: i64,
    checks_left: *usize,
) ?usize {
    var first: ?usize = null;
    var several = false;
    for (anchors, 0..) |a, i| {
        if (!namesMatch(a.subject_der, child.issuer_der)) continue;
        if (first == null) first = i else several = true;
    }
    if (!several) return first;

    var cross_signed: ?usize = null;
    for (anchors, 0..) |*a, i| {
        if (!namesMatch(a.subject_der, child.issuer_der)) continue;
        checkValidity(now_unix, a) catch continue;
        if (checks_left.* == 0) break;
        checks_left.* -= 1;
        if (!verifySignedData(a.spki, child.tbs, child.sig_algo, child.sig_value, alloc)) continue;
        if (namesMatch(a.subject_der, a.issuer_der)) return i;
        if (cross_signed == null) cross_signed = i;
    }
    return cross_signed orelse first;
}

/// PERF-262: Like `validateChainReturnParsed`, but also hands back the parsed
/// issuer (`chain_der[1]`) so the OCSP-staple validator does not re-parse it
/// (`validateChainReturnParsed` parses and then frees every intermediate).
///
/// On success the caller owns the returned `LeafAndIssuer` and must call
/// `deinit(alloc)`. On error, all internal parses are freed. Mirrors the
/// SEC-073 ownership state machine of `validateChainReturnParsed`, except that
/// BOTH `certs[0]` (leaf) and, when present, `certs[1]` (issuer) transfer to
/// the caller; `certs[2..]` are freed before returning.
pub fn validateChainReturnLeafAndIssuer(
    alloc: std.mem.Allocator,
    chain_der: []const []const u8,
    now_unix: i64,
    server_name: []const u8,
    insecure: InsecureValidation,
    eku_purpose: EkuPurpose,
    trust_store_override: ?TrustStore,
) !LeafAndIssuer {
    enforceInsecureBuildGate(insecure);
    if (chain_der.len == 0) return error.EmptyChain;

    const max_chain_depth = 10;
    if (chain_der.len > max_chain_depth) return error.PathLenExceeded;

    var certs = try alloc.alloc(Certificate, chain_der.len);
    defer alloc.free(certs);

    var parsed_count: usize = 0;
    errdefer {
        for (certs[0..parsed_count]) |c| c.deinit(alloc);
    }

    {
        var i: usize = 0;
        while (i < chain_der.len) : (i += 1) {
            certs[i] = try parseCert(alloc, chain_der[i]);
            parsed_count += 1;
        }
    }

    if (insecure == .secure) {
        try runChainChecks(alloc, certs, now_unix, server_name, eku_purpose, trust_store_override);
    }

    // Success: transfer leaf (and issuer, if any) to the caller; free the rest.
    const leaf = certs[0];
    const issuer: ?Certificate = if (parsed_count >= 2) certs[1] else null;
    {
        var i: usize = if (parsed_count >= 2) 2 else 1;
        while (i < parsed_count) : (i += 1) {
            certs[i].deinit(alloc);
        }
    }
    // SEC-073 B -> C: ownership of the transferred entries has moved to the
    // caller; the errdefer above is now a no-op.
    parsed_count = 0;

    return .{ .leaf = leaf, .issuer = issuer };
}

// ============================================================================
// SEC-079: parseExtensionsBlock duplicate-extension regression tests
// ============================================================================

/// Encode a DER SEQUENCE wrapping `inner`. Length is constrained to short
/// form (<128 bytes) which is sufficient for the synthetic fixtures below.
fn derWrap(buf: *std.ArrayList(u8), alloc: std.mem.Allocator, tag: u8, inner: []const u8) !void {
    std.debug.assert(inner.len < 128);
    try buf.append(alloc, tag);
    try buf.append(alloc, @intCast(inner.len));
    try buf.appendSlice(alloc, inner);
}

/// Build a single Extension entry: SEQUENCE { OID, OCTET STRING extnValue }.
/// `oid_body` is the bytes after the OID tag/len (e.g. {0x55, 0x1d, 0x11}
/// for id-ce-subjectAltName). `value` is the raw extension value bytes
/// already wrapped in their own SEQUENCE/structure as appropriate.
fn buildExtension(alloc: std.mem.Allocator, oid_body: []const u8, value: []const u8) ![]u8 {
    var inner = std.ArrayList(u8).empty;
    defer inner.deinit(alloc);
    try inner.append(alloc, 0x06); // OID tag
    try inner.append(alloc, @intCast(oid_body.len));
    try inner.appendSlice(alloc, oid_body);
    try inner.append(alloc, 0x04); // OCTET STRING tag
    try inner.append(alloc, @intCast(value.len));
    try inner.appendSlice(alloc, value);

    var seq = std.ArrayList(u8).empty;
    errdefer seq.deinit(alloc);
    try derWrap(&seq, alloc, 0x30, inner.items);
    return try seq.toOwnedSlice(alloc);
}

/// Build the [3] EXPLICIT Extensions block expected by parseExtensionsBlock.
/// `entries` is the concatenation of one or more `buildExtension` outputs.
fn buildExtensionsBlock(alloc: std.mem.Allocator, entries: []const u8) ![]u8 {
    var seq = std.ArrayList(u8).empty;
    defer seq.deinit(alloc);
    try derWrap(&seq, alloc, 0x30, entries); // SEQUENCE OF Extension

    var explicit = std.ArrayList(u8).empty;
    errdefer explicit.deinit(alloc);
    try derWrap(&explicit, alloc, 0xA3, seq.items); // [3] EXPLICIT
    return try explicit.toOwnedSlice(alloc);
}

test "SEC-079: parseExtensionsBlock rejects duplicate id-ce-subjectAltName" {
    const alloc = std.testing.allocator;

    // Minimal SAN extension value: SEQUENCE { [2] dNSName "x" }.
    const san_value = [_]u8{ 0x30, 0x03, 0x82, 0x01, 'x' };
    const id_ce_san = [_]u8{ 0x55, 0x1d, 0x11 };

    const ext_one = try buildExtension(alloc, &id_ce_san, &san_value);
    defer alloc.free(ext_one);
    const ext_two = try buildExtension(alloc, &id_ce_san, &san_value);
    defer alloc.free(ext_two);

    var entries = std.ArrayList(u8).empty;
    defer entries.deinit(alloc);
    try entries.appendSlice(alloc, ext_one);
    try entries.appendSlice(alloc, ext_two);

    const block = try buildExtensionsBlock(alloc, entries.items);
    defer alloc.free(block);

    var ti = asn1.Decoder.init(block);
    try std.testing.expectError(error.DuplicateExtension, parseExtensionsBlock(alloc, &ti));
}

test "SEC-079: parseExtensionsBlock rejects duplicate id-ce-nameConstraints (errdefer leak guard)" {
    const alloc = std.testing.allocator;

    // Minimal NameConstraints: SEQUENCE { [0] permittedSubtrees SEQUENCE OF
    // GeneralSubtree } where the GeneralSubtree wraps a [2] dNSName "y".
    const nc_value = [_]u8{
        0x30, 0x09, // SEQUENCE NameConstraints
        0xA0, 0x07, // [0] permittedSubtrees
        0x30, 0x05, //   SEQUENCE GeneralSubtree
        0x82, 0x03, 'a', 'b', 'c', // [2] dNSName "abc"
    };
    const id_ce_nc = [_]u8{ 0x55, 0x1d, 0x1e };

    const ext_one = try buildExtension(alloc, &id_ce_nc, &nc_value);
    defer alloc.free(ext_one);
    const ext_two = try buildExtension(alloc, &id_ce_nc, &nc_value);
    defer alloc.free(ext_two);

    var entries = std.ArrayList(u8).empty;
    defer entries.deinit(alloc);
    try entries.appendSlice(alloc, ext_one);
    try entries.appendSlice(alloc, ext_two);

    const block = try buildExtensionsBlock(alloc, entries.items);
    defer alloc.free(block);

    // Pre-fix: the second parseExtNameConstraints call would overwrite
    // out.name_constraints, leaking the first allocation when the loop
    // eventually erred or exited. Post-fix: the dup-check returns
    // DuplicateExtension before the second allocation runs, and the
    // testing allocator (which detects leaks) confirms no slice escapes.
    var ti = asn1.Decoder.init(block);
    try std.testing.expectError(error.DuplicateExtension, parseExtensionsBlock(alloc, &ti));
}

test "SEC-079: parseExtensionsBlock accepts distinct extensions (regression guard)" {
    const alloc = std.testing.allocator;

    // SAN with one DNS entry "z".
    const san_value = [_]u8{ 0x30, 0x03, 0x82, 0x01, 'z' };
    const id_ce_san = [_]u8{ 0x55, 0x1d, 0x11 };
    // BasicConstraints: SEQUENCE { cA BOOLEAN TRUE }.
    const bc_value = [_]u8{ 0x30, 0x03, 0x01, 0x01, 0xff };
    const id_ce_bc = [_]u8{ 0x55, 0x1d, 0x13 };

    const ext_san = try buildExtension(alloc, &id_ce_san, &san_value);
    defer alloc.free(ext_san);
    const ext_bc = try buildExtension(alloc, &id_ce_bc, &bc_value);
    defer alloc.free(ext_bc);

    var entries = std.ArrayList(u8).empty;
    defer entries.deinit(alloc);
    try entries.appendSlice(alloc, ext_san);
    try entries.appendSlice(alloc, ext_bc);

    const block = try buildExtensionsBlock(alloc, entries.items);
    defer alloc.free(block);

    var ti = asn1.Decoder.init(block);
    const parsed = try parseExtensionsBlock(alloc, &ti);
    // The dup gate must not interfere with two distinct extensions.
    try std.testing.expect(parsed.san != null);
    try std.testing.expect(parsed.basic != null);
    if (parsed.san) |san| {
        if (san.dns.len > 0) alloc.free(san.dns);
        if (san.ip.len > 0) alloc.free(san.ip);
    }
    if (parsed.name_constraints) |nc| {
        if (nc.permitted_dns.len > 0) alloc.free(nc.permitted_dns);
        if (nc.excluded_dns.len > 0) alloc.free(nc.excluded_dns);
    }
    if (parsed.policy_mappings) |pm| {
        if (pm.mappings.len > 0) alloc.free(pm.mappings);
    }
}

// ============================================================================
// RFC 5280 extension parser tests: certificatePolicies (§4.2.1.4),
// cRLDistributionPoints (§4.2.1.13), authorityInfoAccess (§4.2.2.1),
// inhibitAnyPolicy (§4.2.1.14). Hand-built DER fixtures; the testing
// allocator asserts no leaks across the heap-array ownership path.
// ============================================================================

test "parseExtCertificatePolicies: extracts policy OIDs incl anyPolicy" {
    const a = std.testing.allocator;
    // SEQUENCE {
    //   PolicyInformation { OID anyPolicy 2.5.29.32.0 = 55 1D 20 00 },
    //   PolicyInformation { OID 1.3.6.1.4.1.99999.1 = 2B 06 01 04 01 86 8D 1F 01 }
    // }
    // zig fmt: off
    const inner = [_]u8{
        0x30, 0x15,
        0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00,
        0x30, 0x0B, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01,
    };
    // zig fmt: on
    const cp = (try parseExtCertificatePolicies(a, &inner)).?;
    defer a.free(cp.oids);
    try std.testing.expectEqual(@as(usize, 2), cp.oids.len);
    try std.testing.expect(cp.hasAnyPolicy());
    const custom = [_]u8{ 0x2B, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8D, 0x1F, 0x01 };
    try std.testing.expect(cp.has(&custom));
    const absent = [_]u8{ 0x2A, 0x86, 0x48 };
    try std.testing.expect(!cp.has(&absent));
}

test "parseExtCrlDistributionPoints: extracts fullName [0] [6] URI" {
    const a = std.testing.allocator;
    // SEQUENCE { DistributionPoint { [0] { [0] { [6] "http://crl.example/a.crl" } } } }
    // zig fmt: off
    const inner = [_]u8{
        0x30, 0x20, 0x30, 0x1E, 0xA0, 0x1C, 0xA0, 0x1A, 0x86, 0x18,
        0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x63, 0x72, 0x6C, 0x2E, 0x65,
        0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2F, 0x61, 0x2E, 0x63, 0x72, 0x6C,
    };
    // zig fmt: on
    const dp = (try parseExtCrlDistributionPoints(a, &inner)).?;
    defer a.free(dp.uris);
    try std.testing.expectEqual(@as(usize, 1), dp.uris.len);
    try std.testing.expectEqualStrings("http://crl.example/a.crl", dp.uris[0]);
}

test "parseExtAuthorityInfoAccess: buckets OCSP and caIssuers URIs" {
    const a = std.testing.allocator;
    // SEQUENCE {
    //   AccessDescription { OID id-ad-ocsp, [6] "http://ocsp.example/" },
    //   AccessDescription { OID id-ad-caIssuers, [6] "http://ca.example/x.der" }
    // }
    // zig fmt: off
    const inner = [_]u8{
        0x30, 0x47,
        0x30, 0x20, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
        0x86, 0x14, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x6F, 0x63, 0x73,
        0x70, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2F,
        0x30, 0x23, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02,
        0x86, 0x17, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x63, 0x61, 0x2E,
        0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2F, 0x78, 0x2E, 0x64, 0x65, 0x72,
    };
    // zig fmt: on
    const aia = (try parseExtAuthorityInfoAccess(a, &inner)).?;
    defer {
        if (aia.ocsp_uris.len > 0) a.free(aia.ocsp_uris);
        if (aia.ca_issuer_uris.len > 0) a.free(aia.ca_issuer_uris);
    }
    try std.testing.expectEqual(@as(usize, 1), aia.ocsp_uris.len);
    try std.testing.expectEqual(@as(usize, 1), aia.ca_issuer_uris.len);
    try std.testing.expectEqualStrings("http://ocsp.example/", aia.ocsp_uris[0]);
    try std.testing.expectEqualStrings("http://ca.example/x.der", aia.ca_issuer_uris[0]);
}

test "parseExtInhibitAnyPolicy: decodes SkipCerts INTEGER" {
    const zero = [_]u8{ 0x02, 0x01, 0x00 };
    const five = [_]u8{ 0x02, 0x01, 0x05 };
    try std.testing.expectEqual(@as(u32, 0), try parseExtInhibitAnyPolicy(&zero));
    try std.testing.expectEqual(@as(u32, 5), try parseExtInhibitAnyPolicy(&five));
}

test "parseExtensionsBlock: dispatches certificatePolicies, CRLDP, AIA, inhibitAnyPolicy" {
    const alloc = std.testing.allocator;

    // certificatePolicies: SEQ{ PolicyInformation{ OID anyPolicy } }
    const cp_value = [_]u8{ 0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x20, 0x00 };
    const id_ce_certpol = [_]u8{ 0x55, 0x1d, 0x20 };

    // cRLDistributionPoints: SEQ{ DP{ [0]{ [0]{ [6] "http://c/a" } } } }
    const crldp_value = [_]u8{
        0x30, 0x12, 0x30, 0x10, 0xA0, 0x0E, 0xA0, 0x0C, 0x86, 0x0A,
        'h',  't',  't',  'p',  ':',  '/',  '/',  'c',  '/',  'a',
    };
    const id_ce_crldp = [_]u8{ 0x55, 0x1d, 0x1f };

    // authorityInfoAccess (id-pe): SEQ{ AccessDescription{ OID id-ad-ocsp, [6] "http://o" } }
    const aia_value = [_]u8{
        0x30, 0x18, 0x30, 0x16, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
        0x86, 0x0A, 'h',  't',  't',  'p',  ':',  '/',  '/',  'o',  'c',  's',
    };
    const id_pe_aia = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 };

    // inhibitAnyPolicy: SkipCerts INTEGER 3
    const inhibit_value = [_]u8{ 0x02, 0x01, 0x03 };
    const id_ce_inhibit = [_]u8{ 0x55, 0x1d, 0x36 };

    const e_cp = try buildExtension(alloc, &id_ce_certpol, &cp_value);
    defer alloc.free(e_cp);
    const e_crldp = try buildExtension(alloc, &id_ce_crldp, &crldp_value);
    defer alloc.free(e_crldp);
    const e_aia = try buildExtension(alloc, &id_pe_aia, &aia_value);
    defer alloc.free(e_aia);
    const e_inhibit = try buildExtension(alloc, &id_ce_inhibit, &inhibit_value);
    defer alloc.free(e_inhibit);

    var entries = std.ArrayList(u8).empty;
    defer entries.deinit(alloc);
    try entries.appendSlice(alloc, e_cp);
    try entries.appendSlice(alloc, e_crldp);
    try entries.appendSlice(alloc, e_aia);
    try entries.appendSlice(alloc, e_inhibit);

    const block = try buildExtensionsBlock(alloc, entries.items);
    defer alloc.free(block);

    var ti = asn1.Decoder.init(block);
    const parsed = try parseExtensionsBlock(alloc, &ti);
    defer {
        if (parsed.certificate_policies) |cp| if (cp.oids.len > 0) alloc.free(cp.oids);
        if (parsed.crl_distribution_points) |dp| if (dp.uris.len > 0) alloc.free(dp.uris);
        if (parsed.authority_info_access) |aia| {
            if (aia.ocsp_uris.len > 0) alloc.free(aia.ocsp_uris);
            if (aia.ca_issuer_uris.len > 0) alloc.free(aia.ca_issuer_uris);
        }
    }

    try std.testing.expect(parsed.certificate_policies != null);
    try std.testing.expect(parsed.certificate_policies.?.hasAnyPolicy());
    try std.testing.expect(parsed.crl_distribution_points != null);
    try std.testing.expectEqual(@as(usize, 1), parsed.crl_distribution_points.?.uris.len);
    try std.testing.expectEqualStrings("http://c/a", parsed.crl_distribution_points.?.uris[0]);
    try std.testing.expect(parsed.authority_info_access != null);
    try std.testing.expectEqual(@as(usize, 1), parsed.authority_info_access.?.ocsp_uris.len);
    try std.testing.expectEqualStrings("http://ocs", parsed.authority_info_access.?.ocsp_uris[0]);
    try std.testing.expectEqual(@as(?u32, 3), parsed.inhibit_any_policy);
}

test "verifyCertSig accepts a valid ML-DSA-65 signature (fips)" {
    const cb_local = @import("crypto_backend");
    if (comptime !cb_local.fips_enabled) return error.SkipZigTest;
    // Generate ML-DSA-65 keypair, sign a synthetic TBS, wrap the public key
    // as an SPKI via the provider, and assert verifyCertSig returns true,
    // and false after tampering one TBS byte.
    var kp = try cb_local.Sig.generate(.ml_dsa_65);
    defer kp.deinit();
    var spki_buf: [4096]u8 = undefined;
    const spki = try sigmod.exportMlDsaSpki(&kp, &spki_buf);
    var tbs: [128]u8 = undefined;
    @memset(&tbs, 0x33);
    var sig_buf: [5120]u8 = undefined;
    const n = try cb_local.Sig.sign(.ml_dsa_65, &kp, &tbs, &sig_buf);
    const ml_dsa_65_oid_body = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
    try std.testing.expect(verifyCertSig(spki, &tbs, &ml_dsa_65_oid_body, sig_buf[0..n], std.testing.allocator));
    tbs[0] ^= 0xFF;
    try std.testing.expect(!verifyCertSig(spki, &tbs, &ml_dsa_65_oid_body, sig_buf[0..n], std.testing.allocator));
}
