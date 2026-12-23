// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! OCSP Stapling Validation (RFC 6960)
//!
//! This module validates stapled Online Certificate Status Protocol (OCSP)
//! responses delivered inside TLS 1.3 Certificate messages. It implements the
//! subset of RFC 6960 required for TLS 1.3 server authentication:
//! - Parses OCSPResponse and BasicOCSPResponse structures (ASN.1 DER)
//! - Validates response status (successful) and SingleResponse certStatus
//! - Matches CertID against the leaf certificate (issuer name/key hash, serial).
//!   A SHA-1 CertID is not checked and gives `Sha1CertId`
//! - Enforces freshness via producedAt / thisUpdate / nextUpdate; a response
//!   without nextUpdate expires 24 hours after thisUpdate
//! - Verifies BasicOCSPResponse signature with issuer or delegated responder
//! - Validates delegated responder certificate EKU (id-kp-OCSPSigning)
//!
//! The implementation focuses on the common deployment scenario where the OCSP
//! response is stapled by the TLS server. OCSP request generation and fetching
//! (client-driven OCSP) are out of scope.
const std = @import("std");
const asn1 = @import("asn1");
const backend = @import("crypto_backend");
// fips-exempt: non-security — constant-time comparison primitive, not a crypto algorithm.
const timing_safe = std.crypto.timing_safe;

const ocsp_trace_enabled = false;

// SEC-049: Compile-time safety: prevent OCSP trace logging in release builds.
// OCSP traces can leak certificate status details, responder info, and other
// metadata that aids attackers in fingerprinting the TLS implementation.
comptime {
    if (ocsp_trace_enabled and @import("builtin").mode != .Debug) {
        @compileError("SECURITY: ocsp_trace_enabled must be false in release builds — OCSP metadata would be logged");
    }
}

const x509 = @import("x509");

/// Maximum allowed clock skew (seconds) when validating OCSP timestamps.
const max_clock_skew: i64 = 300; // 5 minutes

/// Maximum tolerated age past nextUpdate before considering response stale.
const max_stale: i64 = 900; // 15 minutes grace period beyond nextUpdate

/// Maximum age (seconds since thisUpdate) of a response without nextUpdate.
/// RFC 6960 §4.2.2.1: an absent nextUpdate means newer status is available all
/// the time. It does not mean the response never expires; without a limit, a
/// "good" response saved before a revocation could be stapled forever.
pub const max_age_without_next_update: i64 = 24 * 60 * 60;

/// How many certificates in a response may be tried as its signer. Each costs up
/// to two signature checks, and the peer chooses how many it sends.
const max_signer_candidates = 4;

/// Errors that can arise during OCSP validation.
pub const OcspError = error{
    MalformedResponse,
    UnsupportedResponseType,
    UnsupportedHashAlgorithm,
    MissingSingleResponse,
    CertStatusRevoked,
    CertStatusUnknown,
    IssuerHashMismatch,
    SerialMismatch,
    FutureProducedAt,
    FutureThisUpdate,
    StaleResponse,
    SignatureInvalid,
    MissingIssuer,
    ResponderCertParse,
    ResponderCertInvalid,
    ResponderMissingEku,
    ResponderSignatureInvalid,
    /// The crypto backend could not compute a CertID hash.
    DigestFailed,
    /// The response is fine, but identifies the certificate only by a SHA-1
    /// CertID, which this module does not check. It says nothing about the
    /// certificate: treat it as if there were no response.
    Sha1CertId,
    /// The allocator failed. This says nothing about the response.
    OutOfMemory,
};

pub const HashAlg = enum { sha1, sha256, sha384, sha512 };

/// Issuer certificate information for OCSP validation.
pub const IssuerInfo = struct {
    cert: *const x509.Certificate,
    /// Not used by the validation; may be left empty.
    der: []const u8 = &.{},
};

pub fn hashAlgFromOid(oid: []const u8) OcspError!HashAlg {
    // SEC-076: canonical equality. Prior suffix-match accepted prefix-
    // attack encodings. Canonical DER OIDs are unique (RFC 5280 §4.1.1.2).
    const sha1 = [_]u8{ 0x2B, 0x0E, 0x03, 0x02, 0x1A };
    const sha256 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    const sha384 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    const sha512 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

    if (asn1.oidEqual(oid, &sha1)) return .sha1;
    if (asn1.oidEqual(oid, &sha256)) return .sha256;
    if (asn1.oidEqual(oid, &sha384)) return .sha384;
    if (asn1.oidEqual(oid, &sha512)) return .sha512;
    return OcspError.UnsupportedHashAlgorithm;
}

/// Error returned when SHA-1 hash is requested but not supported.
/// SHA-1 is deprecated (CWE-328) and removed from std.crypto.
pub const ComputeDigestError = error{
    Sha1NotSupported,
    /// The crypto backend failed, which a FIPS provider can do.
    DigestFailed,
};

pub fn computeDigest(alg: HashAlg, data: []const u8, out: *[64]u8) ComputeDigestError![]const u8 {
    switch (alg) {
        .sha1 => {
            // SHA-1 is deprecated (CWE-328) and not available in std.crypto.
            // RFC 6960 §4.3 recommends SHA-256 for OCSP responses.
            // Returning an error instead of an incorrect hash prevents silent
            // security failures when encountering legacy SHA-1 OCSP responses.
            // Servers should upgrade to SHA-256 per RFC 6960 recommendations.
            if (ocsp_trace_enabled) std.debug.print("[OCSP] SHA-1 hash algorithm encountered in OCSP response — rejected (CWE-328). Server should use SHA-256 per RFC 6960 §4.3.\n", .{});
            return ComputeDigestError.Sha1NotSupported;
        },
        // OCSP CertID digests routed through the crypto_backend seam. Byte-
        // identical to the prior std init/update/final under -Dfips=false;
        // validated provider under -Dfips=true. The seam's one-shot returns
        // the digest length, which equals the output-slice length we return.
        .sha256 => {
            const n = backend.Hash.digest(.sha256, data, out[0..]) catch return ComputeDigestError.DigestFailed;
            return out[0..n];
        },
        .sha384 => {
            const n = backend.Hash.digest(.sha384, data, out[0..]) catch return ComputeDigestError.DigestFailed;
            return out[0..n];
        },
        .sha512 => {
            const n = backend.Hash.digest(.sha512, data, out[0..]) catch return ComputeDigestError.DigestFailed;
            return out[0..n];
        },
    }
}

pub fn parseStatus(bytes: []const u8) OcspError!void {
    // OCSPResponseStatus ::= ENUMERATED { successful (0), ... }
    // SEC-070: ENUMERATED values in DER for the RFC 6960-defined statuses
    // (0..6) are always encoded as a single byte. Any other length
    // indicates a malformed (or BER-permissive) encoding we do not accept.
    // Strict single-byte equality also rules out leading-zero-padded
    // encodings that could otherwise hide a non-zero status behind a 0x00
    // prefix byte.
    if (bytes.len != 1) return OcspError.MalformedResponse;
    if (bytes[0] != 0) return OcspError.MalformedResponse;
}
pub fn normalizeInteger(bytes: []const u8) []const u8 {
    var idx: usize = 0;
    while (idx + 1 < bytes.len and bytes[idx] == 0) idx += 1;
    return bytes[idx..];
}

pub fn ensureResponseTypeBasic(oid: []const u8) OcspError!void {
    // SEC-076: canonical equality.
    const id_pkix_ocsp_basic = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
    if (!asn1.oidEqual(oid, &id_pkix_ocsp_basic)) {
        return OcspError.UnsupportedResponseType;
    }
}

/// The first certificate in the content of a `SEQUENCE OF Certificate`, as
/// complete DER (header included), ready for `x509.parseCert`.
pub fn extractCertFromSequence(seq: []const u8) OcspError!?[]const u8 {
    var dec = asn1.Decoder.init(seq);
    const cert_tlv = dec.readTLV() catch return OcspError.MalformedResponse;
    if (asn1.tagClass(cert_tlv.tag) != .universal or asn1.tagNumber(cert_tlv.tag) != 16) return OcspError.MalformedResponse;
    return seq[0..dec.off];
}

/// SEC-026: Defense-in-depth constant-time comparison for OCSP data matching.
/// While serial/issuer data is not secret, using constant-time comparison
/// prevents any potential timing oracle from leaking structural information.
pub fn compareSlices(expected: []const u8, actual: []const u8) bool {
    // Length difference is safe to check early -- lengths are not secret
    // and timing_safe.compare requires same-length slices.
    if (expected.len != actual.len) return false;
    return timing_safe.compare(u8, expected, actual, .big) == .eq;
}

/// Validate a stapled OCSP response for the provided certificate chain.
///
/// * `response`: DER-encoded OCSPResponse from CertificateEntry extension
/// * `leaf`: Parsed leaf certificate (`parsed_certs[0]`)
/// * `leaf_der`: DER bytes of the leaf certificate
/// * `issuer_opt`: Parsed issuer certificate and DER bytes (optional)
/// * `now_unix`: Current Unix timestamp for freshness validation
pub fn validateStapledResponse(
    allocator: std.mem.Allocator,
    response: []const u8,
    leaf: *const x509.Certificate,
    leaf_der: []const u8,
    issuer_opt: ?IssuerInfo,
    now_unix: i64,
) OcspError!void {
    // QUAL-340: Thin orchestrator. The four validators preserve RFC 6960
    // processing order and, critically, the CWE-328 SHA-1 skip inside
    // `matchSingleResponse`. Leaf DER kept in signature for future
    // enhancements (e.g. CertID-leaf cross-check).
    _ = leaf_der;
    const issuer = issuer_opt orelse return OcspError.MissingIssuer;

    const decoded = try decodeResponseBytes(response);
    const parsed = try parseResponseData(decoded.response_data_der, now_unix);
    matchSingleResponse(parsed.responses_seq, leaf, issuer, now_unix) catch |err| {
        // A caller may let `Sha1CertId` pass, so nothing else may be wrong.
        if (err == OcspError.Sha1CertId) try verifySignerChain(allocator, decoded, issuer, now_unix);
        return err;
    };
    try verifySignerChain(allocator, decoded, issuer, now_unix);
}

/// Whether the certificate demands a staple (RFC 7633, "must-staple").
///
/// Looks for the TLS feature extension without reading its contents, so any
/// feature counts. That errs on the strict side.
pub fn mustStaple(leaf: *const x509.Certificate) bool {
    const id_pe_tlsfeature = [_]u8{ 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18 };
    return std.mem.indexOf(u8, leaf.tbs, &id_pe_tlsfeature) != null;
}

/// The SCT list (RFC 6962 §3.3) that `response` carries for `leaf`, without
/// its outer length field, as `sct.parseList` takes it. Null if there is none.
///
/// This only finds the list. Call `validateStapledResponse` first: nothing in
/// the response is trustworthy before that. The SCTs are UNVERIFIED either way.
pub fn findSctList(response: []const u8, leaf: *const x509.Certificate, now_unix: i64) OcspError!?[]const u8 {
    const decoded = try decodeResponseBytes(response);
    const parsed = try parseResponseData(decoded.response_data_der, now_unix);
    var responses = asn1.Decoder.init(parsed.responses_seq);
    while (responses.off < parsed.responses_seq.len) {
        const single = responses.readSequence() catch return OcspError.MalformedResponse;
        if (try sctListOfSingleResponse(single, leaf)) |list| return list;
    }
    return null;
}

/// The SCT list in the singleExtensions of one SingleResponse for `leaf`.
fn sctListOfSingleResponse(single: []const u8, leaf: *const x509.Certificate) OcspError!?[]const u8 {
    var dec = asn1.Decoder.init(single);
    const cert_id = dec.readSequence() catch return OcspError.MalformedResponse;
    var id_dec = asn1.Decoder.init(cert_id);
    for (0..3) |_| _ = id_dec.readTLV() catch return OcspError.MalformedResponse; // hashes
    const serial = id_dec.readTLV() catch return OcspError.MalformedResponse;
    if (!compareSlices(normalizeInteger(leaf.serial_number), normalizeInteger(serial.val))) return null;

    for (0..2) |_| _ = dec.readTLV() catch return OcspError.MalformedResponse; // status, thisUpdate
    while (dec.off < single.len) {
        const field = dec.readTLV() catch return OcspError.MalformedResponse;
        if (asn1.tagClass(field.tag) != .context or asn1.tagNumber(field.tag) != 1) continue; // nextUpdate
        var explicit = asn1.Decoder.init(field.val);
        return sctListOfExtensions(explicit.readSequence() catch return OcspError.MalformedResponse);
    }
    return null;
}

fn sctListOfExtensions(extensions: []const u8) OcspError!?[]const u8 {
    const id_sct_list = [_]u8{ 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x05 }; // 1.3.6.1.4.1.11129.2.4.5
    var dec = asn1.Decoder.init(extensions);
    while (dec.off < extensions.len) {
        const extension = dec.readSequence() catch return OcspError.MalformedResponse;
        var ext_dec = asn1.Decoder.init(extension);
        const oid = ext_dec.readOID() catch return OcspError.MalformedResponse;
        if (!asn1.oidEqual(oid, &id_sct_list)) continue;

        var value = ext_dec.readTLV() catch return OcspError.MalformedResponse;
        if (value.tag == 0x01) value = ext_dec.readTLV() catch return OcspError.MalformedResponse; // critical
        if (value.tag != 0x04) return OcspError.MalformedResponse;
        var inner = asn1.Decoder.init(value.val);
        const list = inner.readOctetString() catch return OcspError.MalformedResponse;
        if (list.len < 2 or std.mem.readInt(u16, list[0..2], .big) != list.len - 2) return OcspError.MalformedResponse;
        return list[2..];
    }
    return null;
}

/// QUAL-340 helper: bundle of BasicOCSPResponse fields produced by
/// `decodeResponseBytes` and consumed by later validators.
const DecodedResponse = struct {
    /// Complete DER encoding of `tbsResponseData` (SEQUENCE TLV), used as
    /// the signature input by `verifySignerChain`.
    response_data_der: []const u8,
    /// Content of the AlgorithmIdentifier of the signature over
    /// `response_data_der`, parameters included.
    sig_algo: []const u8,
    /// Raw signature bit string value.
    signature_bits: []const u8,
    /// Content of the optional [0] `certs`: a SEQUENCE OF Certificate.
    certs: ?[]const u8,
};

/// QUAL-340 helper: fields extracted from `tbsResponseData` needed downstream.
const ParsedResponseData = struct {
    /// Content of the `responses` SEQUENCE OF SingleResponse (value bytes of
    /// the SEQUENCE, ready for `asn1.Decoder.init`).
    responses_seq: []const u8,
};

/// QUAL-340 validator 1: decode the outer OCSPResponse/responseBytes wrapper
/// and inner BasicOCSPResponse. Returns the `tbsResponseData` bytes, the
/// signature algorithm, the signature bit string, and the optional
/// embedded certificates. Preserves RFC 6960 §4.2.1 parsing
/// order and the universal/context tag assertions from the pre-refactor body.
fn decodeResponseBytes(response: []const u8) OcspError!DecodedResponse {
    var ocsp_dec = asn1.Decoder.init(response);
    const ocsp_seq = ocsp_dec.readSequence() catch |err| {
        if (ocsp_trace_enabled) std.debug.print("OCSP: OCSPResponse outer SEQUENCE decode failed: {}\n", .{err});
        return OcspError.MalformedResponse;
    };
    var ocsp_inner = asn1.Decoder.init(ocsp_seq);

    const response_status_tlv = ocsp_inner.readTLV() catch |err| {
        if (ocsp_trace_enabled) std.debug.print("OCSP: responseStatus TLV decode failed: {}\n", .{err});
        return OcspError.MalformedResponse;
    };
    if (asn1.tagClass(response_status_tlv.tag) != .universal or asn1.tagNumber(response_status_tlv.tag) != 10) {
        return OcspError.MalformedResponse;
    }
    try parseStatus(response_status_tlv.val);

    const response_bytes_tlv = ocsp_inner.readTLV() catch |err| {
        if (ocsp_trace_enabled) std.debug.print("OCSP: responseBytes TLV decode failed: {}\n", .{err});
        return OcspError.MalformedResponse;
    };
    if (asn1.tagClass(response_bytes_tlv.tag) != .context or asn1.tagNumber(response_bytes_tlv.tag) != 0) {
        return OcspError.MalformedResponse;
    }

    var rb_dec = asn1.Decoder.init(response_bytes_tlv.val);
    const rb_seq = rb_dec.readSequence() catch return OcspError.MalformedResponse;
    var rb_inner = asn1.Decoder.init(rb_seq);
    const response_type_oid = rb_inner.readOID() catch return OcspError.MalformedResponse;
    try ensureResponseTypeBasic(response_type_oid);
    const basic_der = rb_inner.readOctetString() catch return OcspError.MalformedResponse;

    var basic_dec = asn1.Decoder.init(basic_der);
    const basic_seq = basic_dec.readSequence() catch |err| {
        if (ocsp_trace_enabled) std.debug.print("OCSP: BasicOCSPResponse SEQUENCE decode failed: {}\n", .{err});
        return OcspError.MalformedResponse;
    };
    var basic_inner = asn1.Decoder.init(basic_seq);

    const response_data_tlv = basic_inner.readTLV() catch |err| {
        if (ocsp_trace_enabled) std.debug.print("OCSP: tbsResponseData TLV decode failed: {}\n", .{err});
        return OcspError.MalformedResponse;
    };
    const val_ptr = @intFromPtr(response_data_tlv.val.ptr);
    const base_ptr = @intFromPtr(basic_seq.ptr);
    const header_len = val_ptr - base_ptr;
    const response_data_der = basic_seq[0 .. header_len + response_data_tlv.val.len];

    const sig_algo = basic_inner.readSequence() catch return OcspError.MalformedResponse;
    var sig_algo_dec = asn1.Decoder.init(sig_algo);
    _ = sig_algo_dec.readOID() catch return OcspError.MalformedResponse;

    const signature_bits = basic_inner.readBitString() catch return OcspError.MalformedResponse;

    var certs: ?[]const u8 = null;
    if (basic_inner.off < basic_inner.buf.len) {
        const certs_tlv = basic_inner.readTLV() catch return OcspError.MalformedResponse;
        if (asn1.tagClass(certs_tlv.tag) != .context or asn1.tagNumber(certs_tlv.tag) != 0) return OcspError.MalformedResponse;
        var certs_seq_dec = asn1.Decoder.init(certs_tlv.val);
        certs = certs_seq_dec.readSequence() catch return OcspError.MalformedResponse;
    }

    return .{
        .response_data_der = response_data_der,
        .sig_algo = sig_algo,
        .signature_bits = signature_bits,
        .certs = certs,
    };
}

/// QUAL-340 validator 2: parse `tbsResponseData` up through `producedAt`,
/// skip the optional [0] version tag and the responderID byName/byKey, and
/// return the value bytes of the `responses` SEQUENCE. The `producedAt`
/// freshness check (within `max_clock_skew` of `now_unix`) is kept here
/// because it belongs to the ResponseData scope (RFC 6960 §4.2.2.1).
///
/// Takes the full `tbsResponseData` TLV and re-enters it so the caller can
/// pass `decoded.response_data_der` directly without knowing the header
/// offset computed in `decodeResponseBytes`.
fn parseResponseData(response_data_der: []const u8, now_unix: i64) OcspError!ParsedResponseData {
    var tbs_decoder = asn1.Decoder.init(response_data_der);
    const tbs_content = tbs_decoder.readSequence() catch return OcspError.MalformedResponse;
    var rd_dec = asn1.Decoder.init(tbs_content);

    var responder_id_tlv = rd_dec.readTLV() catch |err| {
        if (ocsp_trace_enabled) std.debug.print("OCSP: responderID TLV decode failed: {}\n", .{err});
        return OcspError.MalformedResponse;
    };
    if (asn1.tagClass(responder_id_tlv.tag) == .context and asn1.tagNumber(responder_id_tlv.tag) == 0) {
        // Version - skip value
        responder_id_tlv = rd_dec.readTLV() catch return OcspError.MalformedResponse;
    }

    // responderID (byName/byKey) - skip
    const produced_at_tlv = rd_dec.readTLV() catch return OcspError.MalformedResponse;
    if (asn1.tagClass(produced_at_tlv.tag) != .universal or asn1.tagNumber(produced_at_tlv.tag) != 24) {
        return OcspError.MalformedResponse;
    }
    const produced_at = x509.parseDerTime(produced_at_tlv.val) catch return OcspError.MalformedResponse;
    if (produced_at > now_unix + max_clock_skew) return OcspError.FutureProducedAt;

    const responses_seq = rd_dec.readSequence() catch |err| {
        if (ocsp_trace_enabled) std.debug.print("OCSP: tbsResponseData responses SEQUENCE decode failed: {}\n", .{err});
        return OcspError.MalformedResponse;
    };

    return .{ .responses_seq = responses_seq };
}

/// QUAL-340 validator 3: iterate the `responses` SEQUENCE OF SingleResponse,
/// match them to the leaf certificate via CertID (issuerNameHash,
/// issuerKeyHash, serialNumber), and enforce status / thisUpdate / nextUpdate.
///
/// CRITICAL (CWE-328): a CertID hashed with SHA-1 never makes the leaf good,
/// because its issuer hashes are not checked. Such an entry is still read, and
/// a bad status or time in it is an error like in any other. If it is all there
/// is for the leaf, the result is `Sha1CertId`.
fn matchSingleResponse(
    responses_seq: []const u8,
    leaf: *const x509.Certificate,
    issuer: IssuerInfo,
    now_unix: i64,
) OcspError!void {
    var responses_iter = asn1.Decoder.init(responses_seq);

    const issuer_spk = x509.subjectPublicKeyBytes(issuer.cert.spki) catch return OcspError.ResponderCertInvalid;

    // A response may cover several certificates, and list one of them twice.
    // Every entry is read: "revoked" anywhere wins, else the freshest counts.
    var expires_at: ?i64 = null;
    var sha1_expires_at: ?i64 = null;
    var other_serial = false;

    while (responses_iter.off < responses_seq.len) {
        const single_seq = responses_iter.readSequence() catch return OcspError.MalformedResponse;
        var single_dec = asn1.Decoder.init(single_seq);

        const cert_id_seq = single_dec.readSequence() catch |err| {
            if (ocsp_trace_enabled) std.debug.print("OCSP: SingleResponse certID SEQUENCE decode failed: {}\n", .{err});
            return OcspError.MalformedResponse;
        };
        var cert_id_dec = asn1.Decoder.init(cert_id_seq);
        const hash_algo_seq2 = cert_id_dec.readSequence() catch |err| {
            if (ocsp_trace_enabled) std.debug.print("OCSP: certID hashAlgorithm SEQUENCE decode failed: {}\n", .{err});
            return OcspError.MalformedResponse;
        };
        var hash_algo_dec = asn1.Decoder.init(hash_algo_seq2);
        const hash_algo_oid = hash_algo_dec.readOID() catch return OcspError.MalformedResponse;
        if (hash_algo_dec.off < hash_algo_seq2.len) _ = hash_algo_dec.readTLV() catch return OcspError.MalformedResponse; // parameters
        const hash_alg = try hashAlgFromOid(hash_algo_oid);

        const issuer_name_hash = cert_id_dec.readOctetString() catch return OcspError.MalformedResponse;
        const issuer_key_hash = cert_id_dec.readOctetString() catch return OcspError.MalformedResponse;
        const serial_tlv = cert_id_dec.readTLV() catch return OcspError.MalformedResponse;
        if (asn1.tagClass(serial_tlv.tag) != .universal or asn1.tagNumber(serial_tlv.tag) != 2) return OcspError.MalformedResponse;

        const hashes_match = certIdHashesMatch(hash_alg, leaf.issuer_der, issuer_spk, issuer_name_hash, issuer_key_hash) catch |err| switch (err) {
            error.Sha1NotSupported => null,
            error.DigestFailed => return OcspError.DigestFailed,
        };
        if (hashes_match == false) continue;

        if (!compareSlices(normalizeInteger(leaf.serial_number), normalizeInteger(serial_tlv.val))) {
            other_serial = true;
            continue;
        }

        const times = try parseSingleResponseTimes(&single_dec, now_unix);
        const entry_expires_at = if (times.next_update) |nu|
            nu + max_stale
        else
            times.this_update + max_age_without_next_update;
        const latest = if (hashes_match == null) &sha1_expires_at else &expires_at;
        latest.* = @max(latest.* orelse entry_expires_at, entry_expires_at);
    }

    const limit = expires_at orelse sha1_expires_at orelse
        return if (other_serial) OcspError.SerialMismatch else OcspError.MissingSingleResponse;
    if (now_unix > limit) return OcspError.StaleResponse;
    if (expires_at == null) return OcspError.Sha1CertId;
}

/// Whether a CertID's issuerNameHash and issuerKeyHash are those of the issuer.
fn certIdHashesMatch(
    alg: HashAlg,
    issuer_name: []const u8,
    issuer_key: []const u8,
    name_hash: []const u8,
    key_hash: []const u8,
) ComputeDigestError!bool {
    var buf: [64]u8 = undefined;
    if (!compareSlices(try computeDigest(alg, issuer_name, &buf), name_hash)) return false;
    return compareSlices(try computeDigest(alg, issuer_key, &buf), key_hash);
}

/// QUAL-340 helper: parse the status / thisUpdate / optional nextUpdate tail
/// of a SingleResponse after the CertID has been matched and verified.
/// `single_dec` is positioned immediately after the CertID SEQUENCE.
///
/// Returns thisUpdate and nextUpdate (if present); returns `OcspError` for
/// malformed encoding, bad status (revoked/unknown), or a future thisUpdate.
/// Caller owns the "good status" bookkeeping; reaching this helper without
/// an error implies `status == good`.
fn parseSingleResponseTimes(
    single_dec: *asn1.Decoder,
    now_unix: i64,
) OcspError!struct { this_update: i64, next_update: ?i64 } {
    const single_status_tlv = single_dec.readTLV() catch return OcspError.MalformedResponse;
    if (asn1.tagClass(single_status_tlv.tag) != .context) return OcspError.MalformedResponse;
    switch (asn1.tagNumber(single_status_tlv.tag)) {
        0 => {}, // good
        1 => return OcspError.CertStatusRevoked,
        2 => return OcspError.CertStatusUnknown,
        else => return OcspError.MalformedResponse,
    }

    const this_update_tlv = single_dec.readTLV() catch return OcspError.MalformedResponse;
    if (asn1.tagClass(this_update_tlv.tag) != .universal or (asn1.tagNumber(this_update_tlv.tag) != 24 and asn1.tagNumber(this_update_tlv.tag) != 23)) {
        return OcspError.MalformedResponse;
    }
    const single_this_update = x509.parseDerTime(this_update_tlv.val) catch return OcspError.MalformedResponse;
    if (single_this_update > now_unix + max_clock_skew) return OcspError.FutureThisUpdate;

    var next_update: ?i64 = null;
    if (single_dec.off < single_dec.buf.len) {
        const next_update_tlv = single_dec.readTLV() catch return OcspError.MalformedResponse;
        if (asn1.tagClass(next_update_tlv.tag) == .context and asn1.tagNumber(next_update_tlv.tag) == 0) {
            var inner_next = asn1.Decoder.init(next_update_tlv.val);
            const inner_time = inner_next.readTLV() catch return OcspError.MalformedResponse;
            if (asn1.tagClass(inner_time.tag) != .universal or (asn1.tagNumber(inner_time.tag) != 24 and asn1.tagNumber(inner_time.tag) != 23)) return OcspError.MalformedResponse;
            next_update = x509.parseDerTime(inner_time.val) catch return OcspError.MalformedResponse;
        }
    }

    return .{ .this_update = single_this_update, .next_update = next_update };
}

/// RFC 6960 §4.2.2.2: a delegated responder's certificate must be current,
/// carry id-kp-OCSPSigning, and be issued by the leaf's issuer itself: under
/// its name and with its key. The caller verifies the signature.
fn checkDelegatedResponder(responder: *const x509.Certificate, issuer: IssuerInfo, now_unix: i64) OcspError!void {
    x509.checkValidity(now_unix, responder) catch return OcspError.ResponderCertInvalid;
    const eku = responder.eku orelse return OcspError.ResponderMissingEku;
    if (!eku.ocsp_signing) return OcspError.ResponderMissingEku;
    // A CA key may be in use under several names; the certificate must be
    // from this one.
    if (!x509.namesMatch(responder.issuer_der, issuer.cert.subject_der)) return OcspError.ResponderSignatureInvalid;
}

/// QUAL-340 validator 4: find the signer (the issuer or a delegated responder)
/// and verify the BasicOCSPResponse signature over `tbsResponseData`.
///
/// Without `certs` the issuer must have signed. Otherwise the signer is one of
/// the certificates, in any order: the issuer's own or one that passes
/// `checkDelegatedResponder`. If none fits, the first one's error is returned.
fn verifySignerChain(
    allocator: std.mem.Allocator,
    decoded: DecodedResponse,
    issuer: IssuerInfo,
    now_unix: i64,
) OcspError!void {
    const certs = decoded.certs orelse return checkResponseSignature(allocator, decoded, issuer.cert.spki);

    var failure: ?OcspError = null;
    var candidates: usize = 0;
    var off: usize = 0;
    while (true) {
        const cert_der = try extractCertFromSequence(certs[off..]) orelse return OcspError.MalformedResponse;
        off += cert_der.len;
        if (verifySignerCandidate(allocator, decoded, cert_der, issuer, now_unix, &candidates)) |_| return else |err| {
            if (err == error.OutOfMemory) return err;
            if (failure == null) failure = err;
        }
        if (off == certs.len or candidates == max_signer_candidates) return failure.?;
    }
}

/// Check that the certificate `cert_der` may sign for `issuer` and did sign.
/// Adds one to `candidates` before the first signature check.
fn verifySignerCandidate(
    allocator: std.mem.Allocator,
    decoded: DecodedResponse,
    cert_der: []const u8,
    issuer: IssuerInfo,
    now_unix: i64,
    candidates: *usize,
) OcspError!void {
    const cert = x509.parseCert(allocator, cert_der) catch |err| return switch (err) {
        error.OutOfMemory => OcspError.OutOfMemory,
        else => OcspError.ResponderCertParse,
    };
    defer cert.deinit(allocator);
    // A CA that signs directly may include its own certificate. Its key decides
    // that, never its name.
    const is_issuer = std.mem.eql(u8, cert.spki, issuer.cert.spki);
    if (!is_issuer) try checkDelegatedResponder(&cert, issuer, now_unix);

    candidates.* += 1;
    if (!is_issuer and !x509.verifyCertificateSignedBy(&cert, cert_der, issuer.cert, allocator)) return OcspError.ResponderSignatureInvalid;
    return checkResponseSignature(allocator, decoded, cert.spki);
}

fn checkResponseSignature(allocator: std.mem.Allocator, decoded: DecodedResponse, signer_spki: []const u8) OcspError!void {
    if (!x509.verifySignedData(signer_spki, decoded.response_data_der, decoded.sig_algo, decoded.signature_bits, allocator)) {
        return OcspError.SignatureInvalid;
    }
}
