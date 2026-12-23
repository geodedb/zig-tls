// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! QUAL-317: certificate-chain validation + CertificateVerify signature checks.
//!
//! Four flows unified behind shared state slices: server-cert, server-cert-verify,
//! client-cert, client-cert-verify. Per-role behavior branches on `Role` enum.
//!
//! Security invariants preserved verbatim (from the former inline handlers in
//! `src/tls13/context.zig`):
//!
//! - x509 chain depth bound (enforced inside `x509.validateChainReturnParsed`).
//! - EKU filter: `.server_auth` when verifying a server cert, `.client_auth`
//!   when verifying a client cert (SEC-031).
//! - SNI match on peer_role=.server only; for client certs the SNI field is
//!   passed as `""` — no hostname validation on mTLS (RFC 8446 §4.4.2).
//! - OCSP stapled-response validation (RFC 6960 + RFC 8446 §4.4.2.1).
//! - SCT presence + callback enforcement (RFC 6962 + RFC 8446 §4.4.2.1), and
//!   signature checks when Config.trusted_ct_logs is set.
//! - RFC 8446 §4.4.3 signature context-string selection:
//!     server cert → `"TLS 1.3, server CertificateVerify"`
//!     client cert → `"TLS 1.3, client CertificateVerify"`
//! - `allow_insecure` short-circuit (skip validation when explicitly opted in).
//! - `require_ocsp` / `require_scts` / `require_client_cert` gating.
//!
//! Architecture: the 4 original Context methods mutated many fields
//! (peer_cert_chain, peer_cert_chain_buf, peer_ocsp_response, peer_sct_list,
//! peer_cert_verify_sig, peer_cert_verify_alg). Rather than plumb every
//! mutable field through a single state-slice, this module exposes the
//! *algorithmic* pieces as pure functions, and Context.zig keeps thin
//! adapters that glue those pieces to its mutable state (free-old / store-new).
//! The pattern mirrors Task 5 (psk_selection) where the Context method
//! remained but delegated all security logic to the pure module.

const std = @import("std");
const ks = @import("quic_tls");
const x509 = @import("x509");
const sig = @import("sig");
const ocsp = @import("ocsp");
const sct = @import("sct");
const crl = @import("crl");
const tls13_full = @import("tls13_full");
const types = @import("../types.zig");

const HandshakeError = types.HandshakeError;

pub const Role = enum { client, server };

/// Whether this side can send `leaf` and `intermediates` in one Certificate
/// message: no entry is empty, and with the longest request context the body
/// fits into the 24-bit length of a handshake message.
pub fn canSendChain(leaf: []const u8, intermediates: []const []const u8) bool {
    const max_context_and_list_length = 1 + 255 + 3;
    // Of each entry: certificate length (3) and extensions length (2).
    var room: usize = std.math.maxInt(u24) - max_context_and_list_length;
    if (leaf.len + 5 > room) return false;
    room -= leaf.len + 5;
    for (intermediates) |der| {
        if (der.len == 0 or der.len + 5 > room) return false;
        room -= der.len + 5;
    }
    return true;
}

/// RFC 8446 §4.4.2: the body of the Certificate message this side sends, `leaf`
/// first and then `intermediates` in the order given, without extensions. The
/// caller owns the result.
pub fn buildOwnCertificate(
    alloc: std.mem.Allocator,
    request_context: []const u8,
    leaf: []const u8,
    intermediates: []const []const u8,
) ![]u8 {
    const entries = try alloc.alloc(tls13_full.CertificateEntryData, 1 + intermediates.len);
    defer alloc.free(entries);
    entries[0] = .{ .cert = leaf };
    for (entries[1..], intermediates) |*entry, der| entry.* = .{ .cert = der };
    return tls13_full.buildCertificate(alloc, request_context, entries);
}

pub const OwnKey = union(enum) {
    /// The one scheme this build signs with for the key.
    scheme: tls13_full.SignatureScheme,
    /// This build cannot sign a handshake with a key of this type.
    unusable,
    /// The certificate cannot be parsed, so the key type is unknown.
    unreadable,
};

/// What this build can sign with for the key in our own certificate.
pub fn ownKey(alloc: std.mem.Allocator, cert_der: []const u8) error{OutOfMemory}!OwnKey {
    const cert = x509.parseCert(alloc, cert_der) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => .unreadable,
    };
    defer cert.deinit(alloc);
    // SubjectPublicKeyInfo is SEQUENCE { AlgorithmIdentifier, BIT STRING }.
    if (cert.spki.len < 2) return .unreadable;
    const header_len: usize = if (cert.spki[1] < 0x80) 2 else 2 + @as(usize, cert.spki[1] & 0x7f);
    if (header_len > cert.spki.len) return .unreadable;
    for (key_schemes) |known| {
        if (!std.mem.startsWith(u8, cert.spki[header_len..], known.algorithm)) continue;
        return if (sig.canSign(known.signer)) .{ .scheme = known.scheme } else .unusable;
    }
    return .unusable;
}

/// DER AlgorithmIdentifiers (RFC 8410 §3, RFC 5480 §2.1.1, RFC 3279
/// §2.3.1). ECDSA schemes fix the curve (RFC 8446 §4.2.3).
const key_schemes = [_]struct { algorithm: []const u8, scheme: tls13_full.SignatureScheme, signer: sig.SigAlg }{
    .{ .algorithm = "\x30\x05\x06\x03\x2b\x65\x70", .scheme = .ed25519, .signer = .ed25519 },
    .{ .algorithm = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", .scheme = .ecdsa_secp256r1_sha256, .signer = .ecdsa_secp256r1_sha256 },
    .{ .algorithm = "\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22", .scheme = .ecdsa_secp384r1_sha384, .signer = .ecdsa_secp384r1_sha384 },
    .{ .algorithm = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00", .scheme = .rsa_pss_rsae_sha256, .signer = .rsa_pss_sha256 },
};

/// Owned storage for a parsed certificate chain.
///
/// Mirrors the `peer_cert_chain` + `peer_cert_chain_buf` pair on Context.
/// Caller takes ownership of both slices (free `buf` first if non-null, then
/// `chain`). OCSP response and SCT list are separately allocated dupes of
/// the leaf-cert extensions (may be null when absent).
pub const ChainStorage = struct {
    chain: [][]const u8,
    /// PERF-042: single contiguous backing buffer for all cert bytes.
    buf: []u8,
    /// RFC 8446 §4.4.2.1: OCSP response from leaf entry extension.
    ocsp_response: ?[]u8,
    /// RFC 8446 §4.4.2.1: SCT list from leaf entry extension.
    sct_list: ?[]u8,
};

/// Input to `parseAndStoreChain` — role-agnostic because chain parsing is
/// identical for server and client cert messages.
pub const ChainParseInput = struct {
    body: []const u8,
    /// When true (client-cert path), empty chain is allowed (mTLS — client
    /// sends empty Certificate to signal "no client cert"). Caller is then
    /// expected to enforce `require_client_cert` separately.
    ///
    /// When false (server-cert path), empty chain returns
    /// `HandshakeError.EmptyCertificateChain` per RFC 8446 §4.4.2.
    allow_empty: bool,
};

/// Result of `parseAndStoreChain`.
///
/// When `was_empty` is true (only possible on client-cert path when
/// `allow_empty=true`), `storage` is null and the caller should free any
/// existing chain and treat this as "peer sent no certificate".
pub const ChainParseResult = struct {
    storage: ?ChainStorage,
    was_empty: bool,
};

/// NEWGAP-10: extract the `certificate_request_context` length from a
/// Certificate message body (RFC 8446 §4.4.2: a 1-byte length prefix). Callers
/// validate it *before* `parseAndStoreChain` allocates, so a context violation
/// aborts without leaking a freshly-parsed chain. Returns the context length,
/// or `error.IllegalCertificateRequestContext` if the body is too short to
/// carry the prefix.
pub fn certificateRequestContextLen(body: []const u8) !usize {
    if (body.len < 1) return HandshakeError.IllegalCertificateRequestContext;
    return body[0];
}

/// Parse a Certificate handshake message body and allocate a ChainStorage.
///
/// Preserves the PERF-042 single-backing-buffer layout from the original
/// inline code (one cert_buf + one chain slice array = 2 allocations rather
/// than N+1). OCSP and SCT extensions on the leaf entry are dup'd into owned
/// slices (callers that already hold peer_ocsp_response / peer_sct_list must
/// free the old ones — this module never mutates Context state).
///
/// On any error, all intermediate allocations are released before return.
pub fn parseAndStoreChain(
    alloc: std.mem.Allocator,
    input: ChainParseInput,
) !ChainParseResult {
    const parsed = try tls13_full.parseCertificate(alloc, input.body);
    defer alloc.free(parsed.entries);

    if (parsed.entries.len == 0) {
        if (input.allow_empty) {
            return ChainParseResult{ .storage = null, .was_empty = true };
        }
        return HandshakeError.EmptyCertificateChain;
    }

    // PERF-042: single contiguous buffer.
    var total_cert_bytes: usize = 0;
    for (parsed.entries) |cert_entry| {
        total_cert_bytes += cert_entry.cert.len;
    }
    const cert_buf = try alloc.alloc(u8, total_cert_bytes);
    errdefer alloc.free(cert_buf);

    var chain = try alloc.alloc([]const u8, parsed.entries.len);
    errdefer alloc.free(chain);

    var offset: usize = 0;
    for (parsed.entries, 0..) |cert_entry, i| {
        @memcpy(cert_buf[offset..][0..cert_entry.cert.len], cert_entry.cert);
        chain[i] = cert_buf[offset..][0..cert_entry.cert.len];
        offset += cert_entry.cert.len;
    }

    // Dup OCSP + SCT (QUAL-128: dup before caller frees old to avoid dangling).
    var ocsp_copy: ?[]u8 = null;
    errdefer if (ocsp_copy) |o| alloc.free(o);
    if (parsed.entries[0].ocsp_response) |ocsp_data| {
        ocsp_copy = try alloc.dupe(u8, ocsp_data);
    }

    var sct_copy: ?[]u8 = null;
    errdefer if (sct_copy) |s| alloc.free(s);
    if (parsed.entries[0].sct_list) |sct_data| {
        sct_copy = try alloc.dupe(u8, sct_data);
    }

    return ChainParseResult{
        .storage = ChainStorage{
            .chain = chain,
            .buf = cert_buf,
            .ocsp_response = ocsp_copy,
            .sct_list = sct_copy,
        },
        .was_empty = false,
    };
}

/// RFC 8446 §4.4.3: select the signature context string for TLS 1.3
/// CertificateVerify construction.
///
/// These are the exact byte strings the spec requires — prefix of 64 space
/// bytes + this string + 0x00 + transcript hash is the TBS input.
pub fn contextStringForRole(role: Role) []const u8 {
    return switch (role) {
        .server => "TLS 1.3, server CertificateVerify",
        .client => "TLS 1.3, client CertificateVerify",
    };
}

/// RFC 8446 §4.2.3: check that a signature scheme announced in
/// CertificateVerify is in the locally-configured supported set.
/// Returns `error.UnsupportedSignatureAlgorithm` when not found.
pub fn validateSignatureAlgorithm(
    scheme: anytype,
    supported: []const @TypeOf(scheme),
) !void {
    for (supported) |s| {
        if (s == scheme) return;
    }
    return HandshakeError.UnsupportedSignatureAlgorithm;
}

/// Input to `verifyCertVerifySignature`. The leaf SPKI is sourced from the
/// x509 module's `validateChainReturnParsed` (SPKI DER, not the full cert).
pub const CertVerifyInput = struct {
    role: Role,
    leaf_spki: []const u8,
    signature: []const u8,
    signature_scheme: u16,
    transcript_hash: []const u8,
};

/// RFC 8446 §4.4.3: verify the CertificateVerify signature.
///
/// Wraps `sig.verifyCertificateVerify` with the role-appropriate context
/// string. Returns `HandshakeError.InvalidSignature` on signature mismatch,
/// or `HandshakeError.UnsupportedSignatureAlgorithm` if the scheme can't be
/// mapped to a `sig.SigAlg`.
pub fn verifyCertVerifySignature(
    input: CertVerifyInput,
    alloc: std.mem.Allocator,
) !void {
    const sig_alg = sig.fromTls13SignatureScheme(input.signature_scheme) catch {
        return HandshakeError.UnsupportedSignatureAlgorithm;
    };
    const verified = try sig.verifyCertificateVerify(
        sig_alg,
        input.leaf_spki,
        input.signature,
        contextStringForRole(input.role),
        input.transcript_hash,
        alloc,
    );
    if (!verified) return HandshakeError.InvalidSignature;
}

/// For a path whose end `validateWithAnchors` has already checked.
fn trustPathEnd(_: []const u8) bool {
    return true;
}

/// GAP-0838: leaf-only wrapper over `validateChainLeafAndIssuer` — validates
/// the chain (honoring per-connection `trusted_ca_der` anchors) and returns
/// just the parsed leaf.
pub fn validateChainAndLeaf(
    alloc: std.mem.Allocator,
    chain: [][]const u8,
    now_unix: i64,
    server_name: []const u8,
    insecure: x509.InsecureValidation,
    trust_store_override: ?x509.TrustStore,
    trusted_ca_der: ?[]const []const u8,
) !x509.Certificate {
    var parsed = try validateChainLeafAndIssuer(
        alloc,
        chain,
        now_unix,
        server_name,
        insecure,
        trust_store_override,
        trusted_ca_der,
    );
    if (parsed.issuer) |*iss| iss.deinit(alloc);
    return parsed.leaf;
}

/// QUAL-357 / PERF-262: Validates the chain and returns the parsed leaf AND
/// issuer (`chain[1]`), normalizing errors to
/// `HandshakeError.CertificateValidationFailed` for the alert dispatcher.
///
/// RFC 5280 §6: full chain validation — validity, hostname (SNI), EKU
/// (server_auth), basic constraints, and signature verification along the
/// chain. PERF-207: validate + parse leaf in one pass. PERF-016: cached trust
/// store avoids RwLock contention. SEC-077: in insecure testing mode the
/// underlying x509 call short-circuits validation but STILL returns the parsed
/// leaf (needed for downstream CertificateVerify).
///
/// With `trusted_ca_der` null the trust store decides. An empty list trusts
/// nothing.
///
/// GAP-0838: when `trusted_ca_der` is set, validation is pinned to those
/// caller-provided anchors — (a) the path must end in one of them,
/// and (b) the anchors that issued the presented chain are appended, so a
/// server that sends only its leaf still chains up to a trusted CA
/// (`validateWithAnchors`).
pub fn validateChainLeafAndIssuer(
    alloc: std.mem.Allocator,
    chain: [][]const u8,
    now_unix: i64,
    server_name: []const u8,
    insecure: x509.InsecureValidation,
    trust_store_override: ?x509.TrustStore,
    trusted_ca_der: ?[]const []const u8,
) !x509.LeafAndIssuer {
    const anchors = trusted_ca_der orelse {
        return x509.validateChainReturnLeafAndIssuer(
            alloc,
            chain,
            now_unix,
            server_name,
            insecure,
            .server_auth,
            trust_store_override,
        ) catch |e| switch (e) {
            error.OutOfMemory => return e,
            else => return HandshakeError.CertificateValidationFailed,
        };
    };

    return validateWithAnchors(alloc, chain, now_unix, server_name, insecure, .server_auth, anchors) catch |e| switch (e) {
        error.OutOfMemory => e,
        else => HandshakeError.CertificateValidationFailed,
    };
}

/// SONNY-6457: validate a client certificate chain (mTLS, `.client_auth`
/// EKU, no name check) against the server's configured anchors, completing
/// a leaf-only chain from them exactly as `validateChainLeafAndIssuer` does
/// for server certificates. Returns the parsed leaf (caller owns).
pub fn validateClientChainAndLeaf(
    alloc: std.mem.Allocator,
    chain: [][]const u8,
    now_unix: i64,
    trusted_ca_der: []const []const u8,
) !x509.Certificate {
    var parsed = try validateClientChainLeafAndIssuer(alloc, chain, now_unix, trusted_ca_der);
    if (parsed.issuer) |*iss| iss.deinit(alloc);
    return parsed.leaf;
}

/// `validateClientChainAndLeaf`, also returning the leaf's issuer, which
/// `checkCrls` needs (caller owns both).
pub fn validateClientChainLeafAndIssuer(
    alloc: std.mem.Allocator,
    chain: [][]const u8,
    now_unix: i64,
    trusted_ca_der: []const []const u8,
) !x509.LeafAndIssuer {
    if (trusted_ca_der.len == 0) return HandshakeError.CertificateValidationFailed;
    return validateWithAnchors(alloc, chain, now_unix, "", .secure, .client_auth, trusted_ca_der) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return HandshakeError.CertificateValidationFailed,
    };
}

/// SONNY-7881: the first non-leaf presented certificate that carries a
/// configured anchor's subject and key, with that anchor's DER; null when
/// none does. Unparseable certificates never match; running out of memory is
/// an error, because the certificate may be fine.
fn presentedAnchor(
    alloc: std.mem.Allocator,
    chain: []const []const u8,
    anchors: []const x509.Certificate,
    anchor_ders: []const []const u8,
    now_unix: i64,
) error{OutOfMemory}!?struct { index: usize, der: []const u8 } {
    var i: usize = 1;
    while (i < chain.len) : (i += 1) {
        var c = x509.parseCert(alloc, chain[i]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        defer c.deinit(alloc);
        // A renewed certificate can repeat the name and key; prefer a valid one.
        var match: ?[]const u8 = null;
        for (anchors, anchor_ders) |*a, der| {
            if (!std.mem.eql(u8, a.spki, c.spki) or !x509.namesMatch(a.subject_der, c.subject_der)) continue;
            if (match == null) match = der;
            x509.checkValidity(now_unix, a) catch continue;
            match = der;
            break;
        }
        if (match) |der| return .{ .index = i, .der = der };
    }
    return null;
}

/// Build a complete path to a caller-pinned trust anchor and validate it.
///
/// (a) The path must end in one of the configured certificates, byte for byte.
///     Comparing keys is not enough: an anchor is a name and a key (RFC 5280
///     §6.1.1(d)). A sub-CA that is itself configured could sign itself under
///     another name, without its constraints and those of its issuer.
/// (b) Complete the chain (RFC 5280 §6.1): starting from the last
///     certificate the peer sent, append the configured anchor whose subject
///     is that certificate's issuer, until the path ends in a self-issued
///     certificate or no anchor issued it. SONNY-6457: this used to append
///     EVERY anchor the peer had not sent, so the chain walk (each
///     certificate signed by the next) failed as soon as a second, unrelated
///     anchor was configured. Of several anchors with that name, the one
///     that signed the certificate is appended; the returned issuer is
///     therefore the anchor that was used. Choosing costs at most one
///     signature check per configured anchor for the whole path.
/// (c) SONNY-7881: a presented certificate (other than the leaf) with an
///     anchor's subject AND key is that trust anchor (RFC 5280 §6.1.1(d)), so
///     the path ends there and the anchor replaces it. WebPKI servers send
///     their root cross-signed by an older root (Let's Encrypt Root YR by
///     ISRG Root X1, GTS Root R4 by GlobalSign); the walk used to check that
///     cross-signed copy against its own key and reject the chain.
///
/// Every certificate on the path applies its own limits (name constraints, path
/// length, validity), configured or not. A configured certificate that is not
/// self-signed does not end a path: its issuer must be configured too, and the
/// limits of both apply.
fn validateWithAnchors(
    alloc: std.mem.Allocator,
    chain: [][]const u8,
    now_unix: i64,
    server_name: []const u8,
    insecure: x509.InsecureValidation,
    purpose: x509.EkuPurpose,
    trusted_ca_der: []const []const u8,
) !x509.LeafAndIssuer {
    if (chain.len == 0) return HandshakeError.CertificateValidationFailed;

    // Parallel lists; unparseable anchors are left out. Reserved up front so
    // that no append can fail halfway.
    var anchors = std.ArrayList(x509.Certificate).empty;
    defer {
        for (anchors.items) |a| a.deinit(alloc);
        anchors.deinit(alloc);
    }
    var anchor_ders = std.ArrayList([]const u8).empty;
    defer anchor_ders.deinit(alloc);
    try anchors.ensureTotalCapacity(alloc, trusted_ca_der.len);
    try anchor_ders.ensureTotalCapacity(alloc, trusted_ca_der.len);
    for (trusted_ca_der) |anchor_der| {
        const parsed = x509.parseCert(alloc, anchor_der) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        anchors.appendAssumeCapacity(parsed);
        anchor_ders.appendAssumeCapacity(anchor_der);
    }

    var effective = std.ArrayList([]const u8).empty;
    defer effective.deinit(alloc);
    if (try presentedAnchor(alloc, chain, anchors.items, anchor_ders.items, now_unix)) |hit| {
        // (c): end the path at the anchor itself.
        try effective.appendSlice(alloc, chain[0..hit.index]);
        try effective.append(alloc, hit.der);
    } else {
        try effective.appendSlice(alloc, chain);
    }
    var checks_left = anchors.items.len;
    var added: usize = 0;
    while (added < anchors.items.len) : (added += 1) {
        var last = x509.parseCert(alloc, effective.items[effective.items.len - 1]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => break,
        };
        defer last.deinit(alloc);
        if (x509.namesMatch(last.subject_der, last.issuer_der)) break; // path ends at a self-issued cert
        const next = x509.findIssuingAnchor(alloc, &last, anchors.items, now_unix, &checks_left) orelse break;
        const already = for (effective.items) |e| {
            if (std.mem.eql(u8, e, anchor_ders.items[next])) break true;
        } else false;
        if (already) break;
        try effective.append(alloc, anchor_ders.items[next]);
    }

    // (a)
    const path_end = effective.items[effective.items.len - 1];
    const ends_at_anchor = for (anchor_ders.items) |der| {
        if (std.mem.eql(u8, der, path_end)) break true;
    } else false;
    if (insecure == .secure and !ends_at_anchor) return HandshakeError.CertificateValidationFailed;

    return x509.validateChainReturnLeafAndIssuer(
        alloc,
        effective.items,
        now_unix,
        server_name,
        insecure,
        purpose,
        .{ .isTrustedSpki = trustPathEnd },
    );
}

/// QUAL-357: Validates an OCSP stapled response against the leaf certificate.
///
/// Behavior matrix:
///   - `ocsp_bytes == null` + `require_ocsp == true`  → MissingOcspResponse
///   - `ocsp_bytes == null` + `require_ocsp == false` → ok (no-op)
///   - Only a SHA-1 CertID, staple optional           → ok, as if absent
///   - Any other failure (for non-null bytes)         → OcspValidationFailed,
///     but OutOfMemory stays OutOfMemory
///
/// A staple is optional without `require_ocsp`, unless the certificate itself
/// demands one (must-staple). Accepting the SHA-1 case gives an attacker
/// nothing: leaving the staple out has the same effect.
///
/// RFC 6960 + RFC 8446 §4.4.2.1: OCSP stapling validation.
pub fn validateOcspStaple(
    alloc: std.mem.Allocator,
    ocsp_bytes: ?[]const u8,
    leaf_parsed: *x509.Certificate,
    chain: [][]const u8,
    now_unix: i64,
    require_ocsp: bool,
    /// The leaf's issuer as chosen by chain validation. It need not be
    /// `chain[1]`: a server may send only its leaf, and the path then
    /// continues with a configured anchor.
    issuer_parsed: ?*x509.Certificate,
) !void {
    if (ocsp_bytes == null) {
        if (require_ocsp) return HandshakeError.MissingOcspResponse;
        return;
    }

    // Without an issuer the validator fails with MissingIssuer.
    const issuer_info: ?ocsp.IssuerInfo = if (issuer_parsed) |iss| .{ .cert = iss } else null;

    ocsp.validateStapledResponse(
        alloc,
        ocsp_bytes.?,
        leaf_parsed,
        chain[0],
        issuer_info,
        now_unix,
    ) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (err == error.Sha1CertId and !require_ocsp and !ocsp.mustStaple(leaf_parsed)) return;
        return HandshakeError.OcspValidationFailed;
    };
}

/// Check a validated leaf against Config.crls_der (RFC 5280 §6.3). Null means
/// that CRL checking is off; anything else fails closed.
pub fn checkCrls(
    alloc: std.mem.Allocator,
    crls_der: ?[]const []const u8,
    leaf: *const x509.Certificate,
    issuer: ?*const x509.Certificate,
    now_unix: i64,
) !void {
    const crls = crls_der orelse return;
    crl.requireNotRevoked(alloc, leaf, issuer, crls, now_unix) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.CertificateRevoked => HandshakeError.CertificateRevoked,
        else => HandshakeError.CrlValidationFailed,
    };
}

/// QUAL-357: Parses the SCT list and invokes the user callback (if any).
///
/// RFC 6962 + RFC 8446 §4.4.2.1. This checks presence and encoding only, NOT
/// the signatures; `verifyScts` does that when Config.trusted_ct_logs is set.
///
/// Behavior matrix:
///   - `sct_bytes == null` + `require_scts == true`  → MissingSctList
///   - `sct_bytes == null` + `require_scts == false` → ok (no-op)
///   - Parse failure            → SctParsingFailed (OutOfMemory stays OutOfMemory)
///   - Empty list + required    → EmptySctList
///   - Callback rejects         → SctCallbackRejected
pub fn validateSctList(
    alloc: std.mem.Allocator,
    sct_bytes: ?[]const u8,
    require_scts: bool,
    on_sct_list: ?*const fn ([]sct.SignedCertificateTimestamp) anyerror!void,
) !void {
    if (sct_bytes == null) {
        if (require_scts) return HandshakeError.MissingSctList;
        return;
    }

    const parsed_scts = sct.parseList(alloc, sct_bytes.?) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => HandshakeError.SctParsingFailed,
    };
    defer alloc.free(parsed_scts);

    if (parsed_scts.len == 0 and require_scts) return HandshakeError.EmptySctList;

    if (on_sct_list) |cb| {
        cb(parsed_scts) catch return HandshakeError.SctCallbackRejected;
    }
}

/// What the server sent about its validated leaf, and what the caller asks.
pub const SctCheck = struct {
    leaf: *const x509.Certificate,
    leaf_der: []const u8,
    /// SCT list of the TLS extension, without the outer length.
    tls_list: ?[]const u8,
    /// Stapled OCSP response that passed `validateOcspStaple`.
    ocsp_response: ?[]const u8,
    trusted_logs: []const sct.LogKey,
    require_scts: bool,
    on_sct_list: ?*const fn ([]const sct.SignedCertificateTimestamp) anyerror!void,
    now_unix: i64,
};

/// SCT signatures checked in one handshake, over both lists. Servers send two to
/// five SCTs; an SCT list has room for hundreds (SEC-161).
const max_sct_checks = 16;

/// The SCT check when Config.trusted_ct_logs is set (RFC 6962 §3.3, §5.2).
///
/// Only SCTs that verify against a trusted log count or reach the callback.
/// Others are ignored one by one, because a list normally names several logs
/// and not all of them need to be trusted. SCTs embedded in the certificate
/// are not looked at. Only the first `max_sct_checks` SCTs from trusted logs are
/// verified; any after them do not count.
///
/// With `require_scts`: no list at all -> MissingSctList; no SCT that verifies
/// -> SctVerificationFailed. A malformed list -> SctParsingFailed always.
pub fn verifyScts(alloc: std.mem.Allocator, check: SctCheck) !void {
    const ocsp_list = if (check.ocsp_response) |response|
        ocsp.findSctList(response, check.leaf, check.now_unix) catch return HandshakeError.SctParsingFailed
    else
        null;
    if (check.tls_list == null and ocsp_list == null) {
        if (check.require_scts) return HandshakeError.MissingSctList;
        return;
    }

    // `now_unix` is in whole seconds: allow an SCT issued during this one.
    const now_ms = (std.math.cast(u64, check.now_unix) orelse 0) *| 1000 +| 999;
    var verified: std.ArrayList(sct.SignedCertificateTimestamp) = .empty;
    defer verified.deinit(alloc);
    var checks_left: usize = max_sct_checks;
    for ([_]?[]const u8{ check.tls_list, ocsp_list }) |maybe_list| {
        const parsed = sct.parseList(alloc, maybe_list orelse continue) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => HandshakeError.SctParsingFailed,
        };
        defer alloc.free(parsed);
        for (parsed) |item| {
            if (checks_left == 0) break;
            sct.verify(alloc, item, .{ .x509_entry = check.leaf_der }, check.trusted_logs, now_ms, x509.verifySignatureWithSpki) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.SctSignatureInvalid => {
                    checks_left -= 1;
                    continue;
                },
                else => continue, // refused before the signature
            };
            checks_left -= 1;
            try verified.append(alloc, item);
        }
    }

    if (verified.items.len == 0 and check.require_scts) return HandshakeError.SctVerificationFailed;
    if (check.on_sct_list) |cb| {
        cb(verified.items) catch return HandshakeError.SctCallbackRejected;
    }
}

// ------------------------------------------------------------
// Tests
// ------------------------------------------------------------

const testing = std.testing;

test "cert_handlers: contextStringForRole — server matches RFC 8446 §4.4.3 exactly" {
    // RFC 8446 §4.4.3 mandates the exact byte string
    // "TLS 1.3, server CertificateVerify" (33 bytes) for server-cert signatures.
    const expected = "TLS 1.3, server CertificateVerify";
    const actual = contextStringForRole(.server);
    try testing.expectEqualStrings(expected, actual);
    try testing.expectEqual(@as(usize, 33), actual.len);
}

test "cert_handlers: contextStringForRole — client matches RFC 8446 §4.4.3 exactly" {
    // RFC 8446 §4.4.3 mandates the exact byte string
    // "TLS 1.3, client CertificateVerify" (33 bytes) for client-cert signatures.
    const expected = "TLS 1.3, client CertificateVerify";
    const actual = contextStringForRole(.client);
    try testing.expectEqualStrings(expected, actual);
    try testing.expectEqual(@as(usize, 33), actual.len);
}

test "cert_handlers: contextStringForRole — server and client strings differ (not aliased)" {
    // Defence against accidentally returning the same string for both roles:
    // cross-role signature confusion would be catastrophic (a client could
    // replay a server's signature, etc.).
    const srv = contextStringForRole(.server);
    const cli = contextStringForRole(.client);
    try testing.expect(!std.mem.eql(u8, srv, cli));
}

test "cert_handlers: validateSignatureAlgorithm — accepts scheme in supported list" {
    const schemes = [_]u16{ 0x0403, 0x0804, 0x0807 };
    try validateSignatureAlgorithm(@as(u16, 0x0804), &schemes);
    try validateSignatureAlgorithm(@as(u16, 0x0403), &schemes);
    try validateSignatureAlgorithm(@as(u16, 0x0807), &schemes);
}

test "cert_handlers: validateSignatureAlgorithm — rejects scheme not in list" {
    const schemes = [_]u16{ 0x0403, 0x0804 };
    try testing.expectError(
        HandshakeError.UnsupportedSignatureAlgorithm,
        validateSignatureAlgorithm(@as(u16, 0x0807), &schemes),
    );
}

test "cert_handlers: validateSignatureAlgorithm — empty supported list rejects everything" {
    const schemes: [0]u16 = .{};
    try testing.expectError(
        HandshakeError.UnsupportedSignatureAlgorithm,
        validateSignatureAlgorithm(@as(u16, 0x0403), &schemes),
    );
}

test "cert_handlers: parseAndStoreChain — empty chain rejected when allow_empty=false" {
    // Valid Certificate message with empty cert list:
    //   request_context_len (1 byte) = 0
    //   cert_list_len (3 bytes) = 0
    const empty_cert_msg = [_]u8{ 0x00, 0x00, 0x00, 0x00 };
    try testing.expectError(
        HandshakeError.EmptyCertificateChain,
        parseAndStoreChain(testing.allocator, .{
            .body = &empty_cert_msg,
            .allow_empty = false,
        }),
    );
}

test "cert_handlers: parseAndStoreChain — empty chain allowed when allow_empty=true (mTLS no-cert)" {
    // RFC 8446 §4.4.2: client MAY send empty Certificate in mTLS when it has
    // no certificate to offer. Server-side parsing must accept this as a
    // "no cert" signal and defer the require_client_cert decision.
    const empty_cert_msg = [_]u8{ 0x00, 0x00, 0x00, 0x00 };
    const result = try parseAndStoreChain(testing.allocator, .{
        .body = &empty_cert_msg,
        .allow_empty = true,
    });
    try testing.expectEqual(@as(?ChainStorage, null), result.storage);
    try testing.expect(result.was_empty);
}

// GAP-0838: a CA-issued peer that presents only its leaf (no intermediates /
// root) must still verify when the verifier pins the issuing CA via
// trusted_ca_der — validateChainAndLeaf completes the path to that anchor.
test "cert_handlers: validateChainAndLeaf completes leaf-only chain via trusted_ca_der (GAP-0838)" {
    const leaf = @embedFile("gap838_leaf.der");
    const ca = @embedFile("gap838_ca.der");
    var leaf_only = [_][]const u8{leaf};
    const anchors = [_][]const u8{ca};
    const now: i64 = 1780185764;
    const sni = "geode-0.geode.divelife-qa.svc.cluster.local";

    // No trust anchor + leaf-only presentation: cannot build a path → fails.
    try std.testing.expectError(
        HandshakeError.CertificateValidationFailed,
        validateChainAndLeaf(std.testing.allocator, leaf_only[0..], now, sni, .secure, null, null),
    );

    // With the issuing CA pinned via trusted_ca_der: path is completed and the
    // anchor is trusted → verifies (this is the divelife cluster-peer case).
    var ok = try validateChainAndLeaf(std.testing.allocator, leaf_only[0..], now, sni, .secure, null, &anchors);
    ok.deinit(std.testing.allocator);

    // A pinned anchor that did NOT issue the leaf must not spuriously verify.
    var wrong_anchor = [_][]const u8{leaf}; // leaf is not a CA for itself
    try std.testing.expectError(
        HandshakeError.CertificateValidationFailed,
        validateChainAndLeaf(std.testing.allocator, leaf_only[0..], now, sni, .secure, null, &wrong_anchor),
    );
}

// SONNY-7881: real WebPKI servers send their root cross-signed by an older
// root (Let's Encrypt Root YR by ISRG Root X1, Amazon Root CA 1 by
// Starfield, GTS Root R4 by GlobalSign). A client pinning the self-signed
// root must verify: the presented certificate with the anchor's name and key
// IS the trust anchor, so the path ends there. Fixtures:
// tests/test_certs/gen_cross_signed.sh.
const cross = struct {
    const root_a = @embedFile("cross_root_a.der");
    const root_b = @embedFile("cross_root_b.der");
    const a_by_b = @embedFile("cross_a_by_b.der");
    const imposter = @embedFile("cross_imposter.der");
    const inter = @embedFile("cross_inter.der");
    const leaf = @embedFile("cross_leaf.der");
    const now: i64 = 1798761600; // 2027-01-01, inside the fixtures' validity
    const sni = "registry.example.test";

    fn check(chain: []const []const u8, anchors: []const []const u8) !void {
        var buf: [4][]const u8 = undefined;
        @memcpy(buf[0..chain.len], chain);
        var parsed = try validateChainLeafAndIssuer(std.testing.allocator, buf[0..chain.len], now, sni, .secure, null, anchors);
        parsed.deinit(std.testing.allocator);
    }
};

test "SONNY-7881: a presented cross-signed copy of the pinned root ends the path" {
    try cross.check(&.{ cross.leaf, cross.inter, cross.a_by_b }, &.{cross.root_a});
    // Several anchors, the matching one not first.
    try cross.check(&.{ cross.leaf, cross.inter, cross.a_by_b }, &.{ @embedFile("gap838_ca.der"), cross.root_a });
}

test "SONNY-7881: pinning the cross-signer still completes the path" {
    try cross.check(&.{ cross.leaf, cross.inter, cross.a_by_b }, &.{cross.root_b});
    try cross.check(&.{ cross.leaf, cross.inter }, &.{cross.root_a});
}

test "SONNY-7881: an anchor's name with another key is not the anchor" {
    try std.testing.expectError(
        HandshakeError.CertificateValidationFailed,
        cross.check(&.{ cross.leaf, cross.inter, cross.imposter }, &.{cross.root_a}),
    );
    try std.testing.expectError(
        HandshakeError.CertificateValidationFailed,
        cross.check(&.{ cross.leaf, cross.inter, cross.a_by_b }, &.{@embedFile("gap838_ca.der")}),
    );
}

// RFC 5280 §7.1: the anchor's name matches although the CA encoded it as
// PrintableString there and as UTF8String in what it issued. Fixtures:
// tests/test_certs/gen_renamed_anchor.sh.
test "an anchor whose name has another string type completes the path" {
    try cross.check(&.{@embedFile("renamed_leaf.der")}, &.{@embedFile("renamed_anchor.der")});
}

test "an anchor whose name has another string type ends the path" {
    try cross.check(&.{ @embedFile("renamed_leaf.der"), @embedFile("renamed_cross.der") }, &.{@embedFile("renamed_anchor.der")});
}

// RFC 5280 §6.1.1(d): a trust anchor is a name and a key. Fixtures:
// tests/test_certs/gen_anchor_identity.sh.
const identity = struct {
    const root = @embedFile("anchor_root.der");
    const sub = @embedFile("anchor_sub.der"); // may only issue for good.test
    const rogue = @embedFile("anchor_rogue.der"); // the key of `sub`, another name
    const leaf_good = @embedFile("anchor_leaf_good.der");
    const leaf_evil = @embedFile("anchor_leaf_evil.der");
    const leaf_rogue = @embedFile("anchor_leaf_rogue.der");
    const solo = @embedFile("anchor_solo.der");
    const solo_renewed = @embedFile("anchor_solo_renewed.der");
    const now: i64 = 1812585600; // 2027-06-10

    /// Validate as a client does for `host`, then as a server does for mTLS.
    fn accept(host: []const u8, chain: []const []const u8, anchors: []const []const u8) !void {
        const a = std.testing.allocator;
        var buf: [4][]const u8 = undefined;
        @memcpy(buf[0..chain.len], chain);
        var server = try validateChainLeafAndIssuer(a, buf[0..chain.len], now, host, .secure, null, anchors);
        server.deinit(a);
        var client = try validateClientChainLeafAndIssuer(a, buf[0..chain.len], now, anchors);
        client.deinit(a);
    }

    fn refuse(host: []const u8, chain: []const []const u8, anchors: []const []const u8) !void {
        const a = std.testing.allocator;
        var buf: [4][]const u8 = undefined;
        @memcpy(buf[0..chain.len], chain);
        const expected = HandshakeError.CertificateValidationFailed;
        try std.testing.expectError(expected, validateChainLeafAndIssuer(a, buf[0..chain.len], now, host, .secure, null, anchors));
        try std.testing.expectError(expected, validateClientChainLeafAndIssuer(a, buf[0..chain.len], now, anchors));
    }
};

test "an anchor's key under another name is not the anchor" {
    const both = [_][]const u8{ identity.root, identity.sub };
    try identity.refuse("evil.test", &.{ identity.leaf_rogue, identity.rogue }, &both);
    try identity.refuse("evil.test", &.{ identity.leaf_rogue, identity.rogue }, &.{identity.sub});
    try identity.refuse("evil.test", &.{ identity.leaf_rogue, identity.rogue, identity.root }, &both);
}

test "a sub-CA configured with its root: the constraints of both apply" {
    for ([_][]const []const u8{ &.{ identity.root, identity.sub }, &.{ identity.sub, identity.root } }) |anchors| {
        try identity.accept("good.test", &.{identity.leaf_good}, anchors);
        try identity.accept("good.test", &.{ identity.leaf_good, identity.sub }, anchors);
        try identity.accept("good.test", &.{ identity.leaf_good, identity.sub, identity.root }, anchors);
        try identity.refuse("evil.test", &.{identity.leaf_evil}, anchors);
        try identity.refuse("evil.test", &.{ identity.leaf_evil, identity.sub }, anchors);
    }
    try identity.accept("good.test", &.{ identity.leaf_good, identity.sub }, &.{identity.root});
}

test "a sub-CA configured without its root ends no path" {
    try identity.refuse("good.test", &.{identity.leaf_good}, &.{identity.sub});
    try identity.refuse("good.test", &.{ identity.leaf_good, identity.sub, identity.root }, &.{identity.sub});
}

test "a self-signed peer must send the configured certificate itself" {
    try identity.accept("solo.test", &.{identity.solo}, &.{ identity.root, identity.solo });
    try identity.accept("solo.test", &.{identity.solo_renewed}, &.{ identity.solo, identity.solo_renewed });
    try identity.refuse("solo.test", &.{identity.solo_renewed}, &.{identity.solo});
}

test "NEWGAP-10: certificateRequestContextLen reads the §4.4.2 length prefix" {
    // Empty context (server-auth Certificate).
    try testing.expectEqual(@as(usize, 0), try certificateRequestContextLen(&[_]u8{ 0x00, 0x00, 0x00, 0x00 }));
    // Non-empty context (length 4) — handlers reject this per RFC 8446 §4.4.2.
    try testing.expectEqual(@as(usize, 4), try certificateRequestContextLen(&[_]u8{ 0x04, 0xDE, 0xAD, 0xBE, 0xEF }));
    // Too short to even carry the length prefix.
    try testing.expectError(HandshakeError.IllegalCertificateRequestContext, certificateRequestContextLen(&[_]u8{}));
}
