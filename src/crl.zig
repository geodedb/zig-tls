// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! RFC 5280 §5.1 Certificate Revocation List (CRL) parsing + provided-CRL
//! revocation checking.
//!
//! This module parses a DER-encoded `CertificateList` (RFC 5280 §5.1), verifies
//! its signature against an issuing CA certificate, and answers whether a given
//! certificate serial number is revoked by that CRL.
//!
//! ## Scope (intentional non-goals)
//! - **No network fetching.** CRLs are *provided* to this module as bytes. The
//!   application / QUIC layer is responsible for discovering CRL Distribution
//!   Points (RFC 5280 §4.2.1.13) and fetching the bytes over the wire. This
//!   module only parses + verifies + checks the bytes it is handed.
//! - **No delta CRLs, no indirect or partitioned CRLs, no reason-code
//!   filtering.** Those carry a critical extension that this module does not
//!   process, and RFC 5280 §5.2 forbids deciding from such a CRL, so
//!   `checkRevocation` returns `CrlUnsupported`. This includes every CRL with a
//!   critical issuingDistributionPoint, which several public CAs publish.
//!
//! ## Use in a handshake
//! `requireNotRevoked` takes the validated leaf, its issuer and the CRLs the
//! application configured. It checks the leaf only, not the intermediates.
//!
//! ## Signature reuse (no duplication)
//! A `CertificateList` shares the SAME outer DER shape as a `Certificate`:
//! `SEQUENCE { tbs, signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING }`.
//! Therefore `x509.parseCertSignature(crl_der)` extracts the algorithm and the
//! signature unchanged, and `x509.verifySignedData(issuer.spki, tbsCertList, ...)`
//! verifies the CRL signature. We deliberately reuse the x509 signature path (which
//! contains the CONF-01 P-384/SHA-256 independent curve/hash fix) rather than
//! re-implementing signature verification here.
//!
//! ## ASN.1 structure (RFC 5280 §5.1)
//! ```text
//! CertificateList ::= SEQUENCE {
//!     tbsCertList          TBSCertList,
//!     signatureAlgorithm   AlgorithmIdentifier,
//!     signatureValue       BIT STRING }
//!
//! TBSCertList ::= SEQUENCE {
//!     version              Version OPTIONAL,        -- if present, v2 (INTEGER)
//!     signature            AlgorithmIdentifier,
//!     issuer               Name,
//!     thisUpdate           Time,
//!     nextUpdate           Time OPTIONAL,
//!     revokedCertificates  SEQUENCE OF SEQUENCE {
//!         userCertificate      CertificateSerialNumber,
//!         revocationDate       Time,
//!         crlEntryExtensions   Extensions OPTIONAL } OPTIONAL,
//!     crlExtensions        [0] EXPLICIT Extensions OPTIONAL }
//! ```

const std = @import("std");
const asn1 = @import("asn1");
const x509 = @import("x509");

/// Errors produced by CRL DER parsing.
pub const CrlError = error{ Malformed, UnexpectedTag, Truncated };

/// A single `RevokedCertificate` entry (RFC 5280 §5.1.2.6).
pub const RevokedCert = struct {
    /// userCertificate serial number: raw INTEGER content bytes. Zero-copy slice
    /// into the input CRL DER (caller-owned buffer must outlive this struct).
    serial: []const u8,
    /// revocationDate as Unix seconds.
    revocation_date_unix: i64,
};

/// A parsed RFC 5280 §5.1 `CertificateList`.
///
/// All `[]const u8` fields are zero-copy slices into the `raw` input DER, which
/// the caller owns and MUST keep alive for the lifetime of this struct. Only the
/// `revoked` array itself is allocator-owned (free via `deinit`).
pub const CertificateList = struct {
    /// Full issuer `Name` TLV (tag+len+content). Zero-copy slice into input.
    issuer_der: []const u8,
    /// thisUpdate as Unix seconds (RFC 5280 §5.1.2.4).
    this_update_unix: i64,
    /// nextUpdate as Unix seconds, or null if absent (RFC 5280 §5.1.2.5).
    next_update_unix: ?i64,
    /// Revoked entries (allocator-owned array; serial slices into input).
    revoked: []RevokedCert,
    /// Full tbsCertList TLV (tag+len+content) — the EXACT bytes the issuer
    /// signed. Zero-copy slice into input.
    tbs: []const u8,
    /// signatureAlgorithm OID content bytes (from x509.parseCertSignature).
    algo_oid: []const u8,
    /// Content of the whole signatureAlgorithm, parameters included.
    algo: []const u8,
    /// signatureValue bytes, unused-bits byte already stripped.
    sig_der: []const u8,
    /// The whole CRL DER (caller-owned; must outlive this struct).
    raw: []const u8,
    /// The CRL or one of its entries has a critical extension, or one that
    /// limits what the CRL covers, critical or not. This module processes none,
    /// so it must not decide from this CRL (RFC 5280 §5.2, §5.3).
    has_unhandled_critical_extension: bool = false,

    /// Parse a DER-encoded `CertificateList`.
    ///
    /// Returns a `CertificateList` whose slices reference `der` (which must
    /// outlive the returned struct). The `revoked` array is allocated from
    /// `alloc` and must be released via `deinit`.
    pub fn parse(alloc: std.mem.Allocator, der: []const u8) !CertificateList {
        const outline = try Outline.parse(der);
        var revoked = std.ArrayList(RevokedCert).empty;
        errdefer revoked.deinit(alloc);
        var unsupported = false;
        var entries: EntryIterator = .{ .dec = asn1.Decoder.init(outline.entries) };
        while (try entries.next()) |entry| {
            if (entry.unsupported) unsupported = true;
            try revoked.append(alloc, entry.cert);
        }
        var out = outline.list;
        if (unsupported) out.has_unhandled_critical_extension = true;
        out.revoked = try revoked.toOwnedSlice(alloc);
        return out;
    }

    /// Release the allocator-owned `revoked` array. Zero-copy slices into the
    /// input DER are not freed (the caller owns the DER buffer).
    pub fn deinit(self: *CertificateList, alloc: std.mem.Allocator) void {
        alloc.free(self.revoked);
    }

    /// Returns true if `serial` (raw INTEGER content bytes) is listed as revoked.
    /// Serials are compared after stripping ALL leading 0x00 DER sign/padding
    /// bytes so that the caller's `cert.serial_number` and the CRL entry's serial
    /// match regardless of non-minimal encodings (consistent with OCSP).
    pub fn isRevoked(self: CertificateList, serial: []const u8) bool {
        for (self.revoked) |r| {
            if (sameSerial(r.serial, serial)) return true;
        }
        return false;
    }
};

/// Everything in a CRL but its entries, which are left encoded. A CRL can have a
/// hundred thousand of them, and most CRLs are of another issuer.
const Outline = struct {
    /// `revoked` is empty, and the flag for extensions leaves out the entries'.
    list: CertificateList,
    /// Content of revokedCertificates, for `EntryIterator`.
    entries: []const u8,

    fn parse(der: []const u8) !Outline {
        var top = asn1.Decoder.init(der);
        const cl_content = try top.readSequence(); // CertificateList content

        var d = asn1.Decoder.init(cl_content);

        // --- tbsCertList SEQUENCE: capture full TLV span ---
        const tbs_start = d.off;
        const tbs_hdr = try d.nextHeader();
        if (asn1.tagNumber(tbs_hdr.tag) != 16 or !asn1.isConstructed(tbs_hdr.tag))
            return CrlError.UnexpectedTag;
        // APPSEC bound: reject a length that exceeds the remaining buffer before
        // computing the end offset (mirrors x509.parseCert / asn1.readTLV).
        if (tbs_hdr.len > cl_content.len - d.off) return CrlError.Truncated;
        const tbs_content_start = d.off;
        const tbs_end = d.off + tbs_hdr.len;
        const tbs = cl_content[tbs_start..tbs_end]; // full tbsCertList TLV

        // --- parse tbsCertList content ---
        var t = asn1.Decoder.init(cl_content[tbs_content_start..tbs_end]);

        // version (INTEGER) OPTIONAL — present == v2. Peek the first TLV: if it
        // is a universal INTEGER it is the version; otherwise it is already the
        // signature AlgorithmIdentifier SEQUENCE and must NOT be consumed twice.
        {
            const save = t.off;
            const first = try t.readTLV();
            const is_version = asn1.tagClass(first.tag) == .universal and asn1.tagNumber(first.tag) == 2;
            if (!is_version) {
                // Not a version field — rewind so the signature AlgId is read below.
                t.off = save;
            }
        }

        // signature AlgorithmIdentifier (SEQUENCE)
        const inner_algo = try t.readTLV();
        if (asn1.tagNumber(inner_algo.tag) != 16) return CrlError.UnexpectedTag;

        // issuer Name (SEQUENCE) — capture full TLV (header + content) so it can
        // be compared / displayed. readTLV would drop the header, so span it.
        const iss_start = t.off;
        const iss_hdr = try t.nextHeader();
        if (asn1.tagNumber(iss_hdr.tag) != 16) return CrlError.UnexpectedTag;
        if (iss_hdr.len > t.buf.len - t.off) return CrlError.Truncated;
        const iss_end = t.off + iss_hdr.len;
        const issuer_der = t.buf[iss_start..iss_end];
        t.off = iss_end;

        // thisUpdate Time (REQUIRED): UTCTime (0x17) or GeneralizedTime (0x18).
        const this_update_unix = blk: {
            const tlv = try t.readTLV();
            if (!isTimeTag(tlv.tag)) return CrlError.UnexpectedTag;
            break :blk x509.parseDerTime(tlv.val) catch return CrlError.Malformed;
        };

        // Remaining optional fields: nextUpdate Time, revokedCertificates
        // SEQUENCE, crlExtensions [0].
        var next_update_unix: ?i64 = null;
        var entries: []const u8 = &.{};
        var unsupported = false;

        // Each at most once and in this order. Anything else is an error: a
        // list that is skipped would make every certificate in it look good.
        var next = try nextField(&t);
        if (next) |tlv| if (isTimeTag(tlv.tag)) {
            next_update_unix = x509.parseDerTime(tlv.val) catch return CrlError.Malformed;
            next = try nextField(&t);
        };
        if (next) |tlv| if (tlv.tag == 0x30) {
            // revokedCertificates ::= SEQUENCE OF SEQUENCE { serial, date, ... }
            entries = tlv.val;
            next = try nextField(&t);
        };
        if (next) |tlv| if (tlv.tag == 0xA0) {
            var ext = asn1.Decoder.init(tlv.val); // crlExtensions [0] EXPLICIT
            if (try hasUnsupportedExtension(try ext.readSequence())) unsupported = true;
            next = try nextField(&t);
        };
        if (next != null) return CrlError.UnexpectedTag;

        const sig = try x509.parseCertSignature(der); // same outer shape as a cert
        // RFC 5280 §5.1.1.2: both must be the same, parameters included. Only
        // the inner one is signed.
        if (!std.mem.eql(u8, inner_algo.val, sig.algo)) return error.SignatureAlgorithmMismatch;

        return .{ .entries = entries, .list = .{
            .issuer_der = issuer_der,
            .this_update_unix = this_update_unix,
            .next_update_unix = next_update_unix,
            .revoked = &.{},
            .tbs = tbs,
            .algo_oid = sig.algo_oid,
            .algo = sig.algo,
            .sig_der = sig.sig_der,
            .raw = der,
            .has_unhandled_critical_extension = unsupported,
        } };
    }
};

const Field = struct { tag: u8, val: []const u8 };

fn nextField(dec: *asn1.Decoder) !?Field {
    if (dec.off >= dec.buf.len) return null;
    const tlv = try dec.readTLV();
    return .{ .tag = tlv.tag, .val = tlv.val };
}

const Entry = struct {
    cert: RevokedCert,
    /// The entry has an extension that this module does not process.
    unsupported: bool,
};

/// Reads the content of `revokedCertificates`. Each entry is `SEQUENCE {
/// userCertificate INTEGER, revocationDate Time, crlEntryExtensions OPTIONAL }`.
const EntryIterator = struct {
    dec: asn1.Decoder,

    fn next(self: *EntryIterator) !?Entry {
        if (self.dec.off >= self.dec.buf.len) return null;
        const entry_tlv = try self.dec.readTLV();
        if (asn1.tagNumber(entry_tlv.tag) != 16 or !asn1.isConstructed(entry_tlv.tag))
            return CrlError.UnexpectedTag;
        var e = asn1.Decoder.init(entry_tlv.val);

        // userCertificate INTEGER — capture content bytes (zero-copy serial).
        const serial_tlv = try e.readTLV();
        if (asn1.tagClass(serial_tlv.tag) != .universal or asn1.tagNumber(serial_tlv.tag) != 2)
            return CrlError.UnexpectedTag;

        // revocationDate Time.
        const date_tlv = try e.readTLV();
        if (!isTimeTag(date_tlv.tag)) return CrlError.UnexpectedTag;
        const rev_date = x509.parseDerTime(date_tlv.val) catch return CrlError.Malformed;

        return .{
            .cert = .{ .serial = serial_tlv.val, .revocation_date_unix = rev_date },
            .unsupported = e.off < e.buf.len and try hasUnsupportedExtension(try e.readSequence()),
        };
    }
};

/// Extensions that limit what a CRL or entry covers: deltaCRLIndicator,
/// issuingDistributionPoint and certificateIssuer (RFC 5280 §5.2.4, §5.2.5,
/// §5.3.3). They must be critical, but a CA may get that wrong.
const limiting_extensions = [_][3]u8{ .{ 0x55, 0x1D, 27 }, .{ 0x55, 0x1D, 28 }, .{ 0x55, 0x1D, 29 } };

/// True if the content of an `Extensions` SEQUENCE has an extension that is
/// marked critical or is one of `limiting_extensions`:
/// `SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, ... }`.
fn hasUnsupportedExtension(exts: []const u8) !bool {
    var dec = asn1.Decoder.init(exts);
    while (dec.off < dec.buf.len) {
        var ext = asn1.Decoder.init(try dec.readSequence());
        const oid = try ext.readOID();
        for (&limiting_extensions) |*limiting| {
            if (asn1.oidEqual(oid, limiting)) return true;
        }
        const next = try ext.readTLV();
        if (next.tag != 0x01) continue; // no BOOLEAN: not critical
        if (next.val.len != 1) return CrlError.Malformed;
        if (next.val[0] != 0) return true;
    }
    return false;
}

/// Strip ALL leading 0x00 DER sign/padding bytes from an INTEGER content slice
/// (keeping at least one byte so serial 0 is preserved) so that two encodings of
/// the same serial compare equal. Mirrors `ocsp.normalizeInteger` exactly so the
/// CRL and OCSP revocation engines never disagree on a non-minimal serial
/// (CWE-1025); stripping only one zero would let a revoked serial be MISSED.
fn normalizeSerial(s: []const u8) []const u8 {
    var i: usize = 0;
    while (i + 1 < s.len and s[i] == 0x00) i += 1;
    return s[i..];
}

fn sameSerial(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, normalizeSerial(a), normalizeSerial(b));
}

/// True if `tag` is a DER Time: UTCTime (0x17) or GeneralizedTime (0x18).
fn isTimeTag(tag: u8) bool {
    return asn1.tagClass(tag) == .universal and (asn1.tagNumber(tag) == 23 or asn1.tagNumber(tag) == 24);
}

/// Verify the CRL's signature over its tbsCertList using the issuer cert's SPKI.
///
/// Reuses `x509.verifySignedData` (RSA-PKCS#1 / RSA-PSS / ECDSA incl. P-384 /
/// Ed25519 dispatch). `alloc` is required because RSA verification allocates.
pub fn verifySignedBy(alloc: std.mem.Allocator, cl: *const CertificateList, issuer: *const x509.Certificate) bool {
    return x509.verifySignedData(issuer.spki, cl.tbs, cl.algo, cl.sig_der, alloc);
}

/// Revocation status of a certificate against a CRL.
pub const RevocationStatus = enum { good, revoked };

/// Errors that block a revocation decision.
pub const CheckError = error{
    CrlBadSignature,
    CrlExpired,
    CrlIssuerMismatch,
    CrlStale,
    /// The issuer's keyUsage does not include cRLSign.
    CrlIssuerNotAuthorized,
    /// The CRL has a critical extension that this module does not process.
    CrlUnsupported,
};

/// keyUsage cRLSign (bit 6) in the encoding of `x509.KeyUsage.bits`.
const key_usage_crl_sign: u16 = 0x0200;

/// Maximum tolerated clock skew when judging a CRL's `thisUpdate` to be
/// implausibly future-dated (RFC 5280 §5.1.2.4). 5 minutes.
const max_clock_skew_secs: i64 = 300;

/// Check a cert against a PROVIDED CRL.
///
/// Decision order is strictly fail-closed:
///   1. Issuer-Name binding (RFC 5280 §6.3.3): the CRL's issuer `Name` MUST
///      match the certificate's issuer `Name` (`x509.namesMatch`); otherwise
///      `CrlIssuerMismatch`.
///      This prevents a confused-deputy bypass where a validly-signed CRL from
///      one trusted CA is applied to a certificate issued by a different CA
///      (CWE-441 / CWE-863).
///   2. Signature: `issuer` MUST be allowed to sign CRLs (RFC 5280 §6.3.3(f),
///      else `CrlIssuerNotAuthorized`) and MUST have signed this one (else
///      `CrlBadSignature`). A critical extension, or a mark of a delta
///      or partitioned CRL, makes it unusable (`CrlUnsupported`).
///   3. Freshness (RFC 5280 §5.1.2.4-5):
///        - reject a `thisUpdate` more than `max_clock_skew_secs` in the future
///          (`CrlStale`);
///        - if `nextUpdate` is present, reject `now_unix > nextUpdate`
///          (`CrlExpired`);
///        - if `nextUpdate` is ABSENT, the CRL's staleness cannot be bounded, so
///          it is rejected as `CrlStale` rather than trusted with unbounded age.
///   4. Status: return `.revoked` if the cert serial is listed, else `.good`.
///
/// Network fetching of CRLs (via the cert's CRLDistributionPoints) is
/// intentionally NOT performed here — that is the application / QUIC layer's
/// responsibility. `alloc` is required because RSA signature verification
/// allocates.
pub fn checkRevocation(
    alloc: std.mem.Allocator,
    cert: *const x509.Certificate,
    cl: *const CertificateList,
    issuer: *const x509.Certificate,
    now_unix: i64,
) CheckError!RevocationStatus {
    try checkUsable(alloc, cert, cl, issuer, now_unix);
    return if (cl.isRevoked(cert.serial_number)) .revoked else .good;
}

/// Steps 1 to 3 of `checkRevocation`: whether `cl` may decide about `cert`.
fn checkUsable(
    alloc: std.mem.Allocator,
    cert: *const x509.Certificate,
    cl: *const CertificateList,
    issuer: *const x509.Certificate,
    now_unix: i64,
) CheckError!void {
    // RFC 5280 §6.3.3: the CRL applies only when its issuer Name matches the
    // certificate's issuer Name. Bind first, fail closed (CWE-441/CWE-863).
    if (!x509.namesMatch(cl.issuer_der, cert.issuer_der)) return CheckError.CrlIssuerMismatch;

    if (issuer.ku) |ku| {
        if (ku.bits & key_usage_crl_sign == 0) return CheckError.CrlIssuerNotAuthorized;
    }
    if (!verifySignedBy(alloc, cl, issuer)) return CheckError.CrlBadSignature;
    if (cl.has_unhandled_critical_extension) return CheckError.CrlUnsupported;

    // Freshness. Reject implausibly future-dated CRLs (clock-skew tolerant).
    if (cl.this_update_unix > now_unix + max_clock_skew_secs) return CheckError.CrlStale;
    if (cl.next_update_unix) |nu| {
        if (now_unix > nu) return CheckError.CrlExpired;
    } else {
        // RFC 5280 §5.1.2.5 makes nextUpdate OPTIONAL; without it we cannot bound
        // staleness, so treat the CRL as stale (fail-closed) rather than trusting
        // an unbounded-age list.
        return CheckError.CrlStale;
    }
}

/// Errors of `requireNotRevoked`. Every one means: do not trust the certificate.
pub const RequireError = CheckError || error{
    CertificateRevoked,
    /// No CRL was given for the certificate's issuer.
    NoApplicableCrl,
    /// One of the given CRLs could not be parsed.
    CrlMalformed,
    /// The issuer certificate is not known, so no CRL can be verified.
    MissingIssuer,
    OutOfMemory,
};

/// Succeed only if a usable CRL shows that `leaf` is not revoked.
///
/// For the handshake, after chain validation: `leaf` and `issuer` are the
/// validated certificates, `crls_der` the DER CRLs the application configured.
/// Calling this means that a CRL is required, so an empty `crls_der` fails.
///
///   - A CRL from another issuer is skipped without reading its entries.
///   - `CertificateRevoked` if any usable CRL lists the leaf.
///   - An unusable CRL (expired, badly signed, unsupported) is tolerated only
///     if another CRL shows the leaf to be good; otherwise its error is
///     returned.
///   - A CRL that does not parse always fails, because it might have been the
///     one that lists the leaf. Only malformed entries in a CRL from another
///     issuer go unnoticed.
///
/// Every call reads the CRLs that apply and verifies their signatures. No list
/// of the entries is built.
pub fn requireNotRevoked(
    alloc: std.mem.Allocator,
    leaf: *const x509.Certificate,
    issuer: ?*const x509.Certificate,
    crls_der: []const []const u8,
    now_unix: i64,
) RequireError!void {
    const ca = issuer orelse return error.MissingIssuer;
    var good = false;
    var failure: RequireError = error.NoApplicableCrl;
    for (crls_der) |der| {
        const outline = Outline.parse(der) catch return error.CrlMalformed;
        var cl = outline.list;
        if (!x509.namesMatch(cl.issuer_der, leaf.issuer_der)) continue;

        var listed = false;
        var entries: EntryIterator = .{ .dec = asn1.Decoder.init(outline.entries) };
        while (entries.next() catch return error.CrlMalformed) |entry| {
            if (entry.unsupported) cl.has_unhandled_critical_extension = true;
            if (sameSerial(entry.cert.serial, leaf.serial_number)) listed = true;
        }
        checkUsable(alloc, leaf, &cl, ca, now_unix) catch |err| {
            failure = err;
            continue;
        };
        if (listed) return error.CertificateRevoked;
        good = true;
    }
    if (!good) return failure;
}

// ============================================================================
// Unit Tests
// ============================================================================

const testing = std.testing;
const test_certs = @import("test_certs");

test "normalizeSerial strips ALL leading zero sign bytes (matches OCSP)" {
    try testing.expectEqualSlices(u8, &[_]u8{ 0x10, 0x00 }, normalizeSerial(&[_]u8{ 0x10, 0x00 }));
    try testing.expectEqualSlices(u8, &[_]u8{ 0xFF, 0x01 }, normalizeSerial(&[_]u8{ 0x00, 0xFF, 0x01 }));
    // A lone 0x00 (serial == 0) is preserved.
    try testing.expectEqualSlices(u8, &[_]u8{0x00}, normalizeSerial(&[_]u8{0x00}));
    // F3: non-minimal encodings with >=2 leading zeros must be fully stripped,
    // matching ocsp.normalizeInteger so the two revocation engines agree.
    try testing.expectEqualSlices(u8, &[_]u8{ 0x10, 0x00 }, normalizeSerial(&[_]u8{ 0x00, 0x00, 0x10, 0x00 }));
    try testing.expectEqualSlices(u8, &[_]u8{0x00}, normalizeSerial(&[_]u8{ 0x00, 0x00, 0x00 })); // serial 0 preserved
    try testing.expectEqualSlices(u8, &[_]u8{0xFF}, normalizeSerial(&[_]u8{ 0x00, 0xFF }));
}

test "isRevoked matches across non-minimal serial encodings (F3)" {
    const a = testing.allocator;
    var cl = try CertificateList.parse(a, test_certs.crl_with_revoked);
    defer cl.deinit(a);
    // The CRL lists serial 0x1000 minimally; a cert serial padded with extra
    // leading zeros must still be recognised as revoked.
    const padded = [_]u8{ 0x00, 0x00, 0x10, 0x00 };
    try testing.expect(cl.isRevoked(&padded));
}

test "crl parse: revoked CRL exposes issuer, thisUpdate, one revoked serial" {
    const a = testing.allocator;
    var cl = try CertificateList.parse(a, test_certs.crl_with_revoked);
    defer cl.deinit(a);

    try testing.expect(cl.issuer_der.len > 0);
    try testing.expect(cl.this_update_unix > 0);
    try testing.expect(cl.next_update_unix != null);
    try testing.expect(cl.next_update_unix.? > cl.this_update_unix);

    try testing.expectEqual(@as(usize, 1), cl.revoked.len);
    const want = [_]u8{ 0x10, 0x00 }; // serial 0x1000
    try testing.expect(cl.isRevoked(&want));

    const absent = [_]u8{ 0x99, 0x99 };
    try testing.expect(!cl.isRevoked(&absent));
}

test "crl parse: empty CRL has no revoked entries" {
    const a = testing.allocator;
    var cl = try CertificateList.parse(a, test_certs.crl_empty);
    defer cl.deinit(a);

    try testing.expectEqual(@as(usize, 0), cl.revoked.len);
    try testing.expect(cl.next_update_unix != null);
    const want = [_]u8{ 0x10, 0x00 };
    try testing.expect(!cl.isRevoked(&want));
}

test "crl verifySignedBy: revoked CRL verifies under issuing CA SPKI" {
    const a = testing.allocator;
    var cl = try CertificateList.parse(a, test_certs.crl_with_revoked);
    defer cl.deinit(a);
    var ca = try x509.parseCert(a, test_certs.crl_ca);
    defer ca.deinit(a);

    try testing.expect(verifySignedBy(a, &cl, &ca));
}

test "checkRevocation: missing nextUpdate is fail-closed (CrlStale) (F2)" {
    const a = testing.allocator;
    var cl = try CertificateList.parse(a, test_certs.crl_with_revoked);
    defer cl.deinit(a);
    var ca = try x509.parseCert(a, test_certs.crl_ca);
    defer ca.deinit(a);
    var leaf = try x509.parseCert(a, test_certs.crl_leaf);
    defer leaf.deinit(a);

    // The signature still verifies (we kept tbs/sig fields), but a CRL with no
    // nextUpdate cannot bound its staleness and must be rejected fail-closed.
    cl.next_update_unix = null;
    const now: i64 = 1812585600; // inside thisUpdate window
    try testing.expectError(CheckError.CrlStale, checkRevocation(a, &leaf, &cl, &ca, now));
}

test "checkRevocation: future-dated thisUpdate beyond skew is rejected (CrlStale) (F2)" {
    const a = testing.allocator;
    var cl = try CertificateList.parse(a, test_certs.crl_with_revoked);
    defer cl.deinit(a);
    var ca = try x509.parseCert(a, test_certs.crl_ca);
    defer ca.deinit(a);
    var leaf = try x509.parseCert(a, test_certs.crl_leaf);
    defer leaf.deinit(a);

    // now well before thisUpdate (more than 5 min skew) => implausibly future CRL.
    const now: i64 = cl.this_update_unix - 3600;
    try testing.expectError(CheckError.CrlStale, checkRevocation(a, &leaf, &cl, &ca, now));
}

// Fixtures crl_hs_*: tests/test_certs/gen_crl_handshake.sh.
const hs_now: i64 = 1812585600; // 2027-06-10, inside every fixture's validity

fn checkHs(crls: []const []const u8, now: i64) !void {
    return checkHsWith(test_certs.crl_hs_leaf, test_certs.crl_hs_ca, crls, now);
}

fn checkHsWith(leaf_der: []const u8, ca_der: []const u8, crls: []const []const u8, now: i64) !void {
    const a = testing.allocator;
    const leaf = try x509.parseCert(a, leaf_der);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, ca_der);
    defer ca.deinit(a);
    return requireNotRevoked(a, &leaf, &ca, crls, now);
}

test "requireNotRevoked: a current CRL decides" {
    try checkHs(&.{test_certs.crl_hs_good}, hs_now);
    try testing.expectError(error.CertificateRevoked, checkHs(&.{test_certs.crl_hs_revoked}, hs_now));
}

test "requireNotRevoked: another CA's CRL is skipped, not trusted" {
    try testing.expectError(error.NoApplicableCrl, checkHs(&.{test_certs.crl_empty}, hs_now));
    try checkHs(&.{ test_certs.crl_empty, test_certs.crl_hs_good }, hs_now);
    try testing.expectError(error.CertificateRevoked, checkHs(&.{ test_certs.crl_empty, test_certs.crl_hs_revoked }, hs_now));
}

test "requireNotRevoked: revoked in any usable CRL wins, in either order" {
    try testing.expectError(error.CertificateRevoked, checkHs(&.{ test_certs.crl_hs_good, test_certs.crl_hs_revoked }, hs_now));
    try testing.expectError(error.CertificateRevoked, checkHs(&.{ test_certs.crl_hs_revoked, test_certs.crl_hs_good }, hs_now));
}

test "requireNotRevoked: fails closed without a usable CRL" {
    const a = testing.allocator;
    try testing.expectError(error.NoApplicableCrl, checkHs(&.{}, hs_now));
    // Expired: nextUpdate is in 2126.
    try testing.expectError(error.CrlExpired, checkHs(&.{test_certs.crl_hs_good}, 5_000_000_000));
    // Not yet valid.
    try testing.expectError(error.CrlStale, checkHs(&.{test_certs.crl_hs_good}, 1_700_000_000));
    // A changed signature.
    var forged = test_certs.crl_hs_good.*;
    forged[forged.len - 1] ^= 1;
    try testing.expectError(error.CrlBadSignature, checkHs(&.{&forged}, hs_now));
    // Unreadable input is an error even next to a good CRL.
    try testing.expectError(error.CrlMalformed, checkHs(&.{ test_certs.crl_hs_good, "junk" }, hs_now));
    // No issuer, so nothing can verify the CRL.
    const leaf = try x509.parseCert(a, test_certs.crl_hs_leaf);
    defer leaf.deinit(a);
    try testing.expectError(error.MissingIssuer, requireNotRevoked(a, &leaf, null, &.{test_certs.crl_hs_good}, hs_now));
}

test "requireNotRevoked: an issuer without cRLSign cannot vouch (RFC 5280 §6.3.3(f))" {
    try testing.expectError(
        error.CrlIssuerNotAuthorized,
        checkHsWith(test_certs.crl_hs_leaf, test_certs.crl_hs_ca_no_sign, &.{test_certs.crl_hs_good}, hs_now),
    );
}

test "requireNotRevoked: a CRL with an unhandled critical extension decides nothing (RFC 5280 §5.2)" {
    // Both are validly signed and list nothing: one is a delta, the other
    // covers CA certificates only. Neither says that the leaf is good.
    try testing.expectError(error.CrlUnsupported, checkHs(&.{test_certs.crl_hs_delta}, hs_now));
    try testing.expectError(error.CrlUnsupported, checkHs(&.{test_certs.crl_hs_idp}, hs_now));
    try checkHs(&.{ test_certs.crl_hs_delta, test_certs.crl_hs_good }, hs_now);
}

test "checkRevocation: a delta CRL is not reported as good" {
    const a = testing.allocator;
    var cl = try CertificateList.parse(a, test_certs.crl_hs_delta);
    defer cl.deinit(a);
    const ca = try x509.parseCert(a, test_certs.crl_hs_ca);
    defer ca.deinit(a);
    const leaf = try x509.parseCert(a, test_certs.crl_hs_leaf);
    defer leaf.deinit(a);
    try testing.expectError(error.CrlUnsupported, checkRevocation(a, &leaf, &cl, &ca, hs_now));
}

test "crl parse: an unknown field is an error, not the end of the list" {
    const a = testing.allocator;
    // Retag revokedCertificates (SEQUENCE OF, holding serial 0x1000) as a SET.
    var der = test_certs.crl_hs_revoked.*;
    const serial = std.mem.indexOf(u8, &der, &.{ 0x02, 0x02, 0x10, 0x00 }).?;
    try testing.expectEqual(@as(u8, 0x30), der[serial - 4]);
    der[serial - 4] = 0x31;
    try testing.expectError(error.UnexpectedTag, CertificateList.parse(a, &der));
}

fn checkCase(crl_der: []const u8) !void {
    return checkHsWith(test_certs.rv_leaf, test_certs.rv_ca, &.{crl_der}, hs_now);
}

test "requireNotRevoked: a partial CRL that is not marked critical decides nothing (RFC 5280 §5.2.4, §5.2.5)" {
    try testing.expectError(error.CrlUnsupported, checkCase(test_certs.rv_crl_delta));
    try testing.expectError(error.CrlUnsupported, checkCase(test_certs.rv_crl_idp));
}

test "requireNotRevoked: fields out of order are an error (RFC 5280 §5.1)" {
    // In both, the leaf is in a list that follows the last regular field.
    try testing.expectError(error.CrlMalformed, checkCase(test_certs.rv_crl_ext_first));
    try testing.expectError(error.CrlMalformed, checkCase(test_certs.rv_crl_two_lists));
}

test "requireNotRevoked: the issuer's name may be encoded differently (RFC 5280 §7.1)" {
    try checkCase(test_certs.rv_crl_recoded_good);
    try testing.expectError(error.CertificateRevoked, checkCase(test_certs.rv_crl_recoded_revoked));
}

test "requireNotRevoked: a revoking CRL is not skipped for its name encoding" {
    try testing.expectError(error.CertificateRevoked, checkHsWith(
        test_certs.rv_leaf,
        test_certs.rv_ca,
        &.{ test_certs.rv_crl_good, test_certs.rv_crl_recoded_revoked },
        hs_now,
    ));
}

test "requireNotRevoked: another issuer's CRL is skipped before its entries are read" {
    const a = testing.allocator;
    const leaf = try x509.parseCert(a, test_certs.crl_hs_leaf);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, test_certs.crl_hs_ca);
    defer ca.deinit(a);
    // An entry whose serial is a BOOLEAN. It matters only from the leaf's CA.
    var foreign = test_certs.crl_with_revoked.*;
    foreign[std.mem.indexOf(u8, &foreign, &.{ 0x02, 0x02, 0x10, 0x00 }).?] = 0x01;
    var own = test_certs.crl_hs_revoked.*;
    own[std.mem.indexOf(u8, &own, &.{ 0x02, 0x02, 0x10, 0x00 }).?] = 0x01;

    try requireNotRevoked(a, &leaf, &ca, &.{ &foreign, test_certs.crl_hs_good }, hs_now);
    try testing.expectError(error.CrlMalformed, requireNotRevoked(a, &leaf, &ca, &.{&own}, hs_now));

    // No list of entries is built: only the signature check needs memory.
    const none = testing.failing_allocator;
    try testing.expectError(error.NoApplicableCrl, requireNotRevoked(none, &leaf, &ca, &.{test_certs.crl_with_revoked}, hs_now));
    try testing.expectError(error.CrlBadSignature, requireNotRevoked(none, &leaf, &ca, &.{test_certs.crl_hs_revoked}, hs_now));
}
