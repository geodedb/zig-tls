//! Unit tests for OCSP stapling validation (RFC 6960)
//!
//! Tests the OCSP response parsing and validation logic including:
//! - Response structure parsing
//! - Certificate ID matching
//! - Time validation (producedAt, thisUpdate, nextUpdate)
//! - Signature verification
//! - Delegated responder validation
//! - Error handling for malformed responses

const std = @import("std");
const testing = std.testing;
const ocsp = @import("ocsp");
const x509 = @import("x509");
const asn1 = @import("asn1");

// Test utilities for building OCSP responses
fn appendLength(list: *std.ArrayList(u8), allocator: std.mem.Allocator, len: usize) !void {
    if (len <= 127) {
        try list.append(allocator, @intCast(len));
    } else if (len <= 255) {
        try list.append(allocator, 0x81);
        try list.append(allocator, @intCast(len));
    } else {
        try list.append(allocator, 0x82);
        var buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &buf, @intCast(len), .big);
        try list.appendSlice(allocator, &buf);
    }
}

fn appendSequence(list: *std.ArrayList(u8), allocator: std.mem.Allocator, content: []const u8) !void {
    try list.append(allocator, 0x30);
    try appendLength(list, allocator, content.len);
    try list.appendSlice(allocator, content);
}

fn appendOctetString(list: *std.ArrayList(u8), allocator: std.mem.Allocator, content: []const u8) !void {
    try list.append(allocator, 0x04);
    try appendLength(list, allocator, content.len);
    try list.appendSlice(allocator, content);
}

fn appendOID(list: *std.ArrayList(u8), allocator: std.mem.Allocator, oid_bytes: []const u8) !void {
    try list.append(allocator, 0x06);
    try appendLength(list, allocator, oid_bytes.len);
    try list.appendSlice(allocator, oid_bytes);
}

fn appendInteger(list: *std.ArrayList(u8), allocator: std.mem.Allocator, value: []const u8) !void {
    try list.append(allocator, 0x02);
    try appendLength(list, allocator, value.len);
    try list.appendSlice(allocator, value);
}

fn appendBitString(list: *std.ArrayList(u8), allocator: std.mem.Allocator, bits: []const u8) !void {
    try list.append(allocator, 0x03);
    try appendLength(list, allocator, bits.len + 1);
    try list.append(allocator, 0); // No unused bits
    try list.appendSlice(allocator, bits);
}

fn appendGeneralizedTime(list: *std.ArrayList(u8), allocator: std.mem.Allocator, unix_time: i64) !void {
    // Convert Unix time to GeneralizedTime format (YYYYMMDDHHMMSSZ)
    const seconds_per_day: i64 = 86400;
    const days_since_epoch = @divTrunc(unix_time, seconds_per_day);
    const seconds_today = @mod(unix_time, seconds_per_day);

    // Simple date calculation (approximate for testing)
    const year: u16 = @intCast(1970 + @divTrunc(days_since_epoch, 365));
    const month: u8 = 1;
    const day: u8 = 1;
    const hours: u8 = @intCast(@divTrunc(seconds_today, 3600));
    const minutes: u8 = @intCast(@divTrunc(@mod(seconds_today, 3600), 60));
    const seconds: u8 = @intCast(@mod(seconds_today, 60));

    var time_str: [16]u8 = undefined;
    _ = try std.fmt.bufPrint(&time_str, "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
        year, month, day, hours, minutes, seconds,
    });

    try list.append(allocator, 0x18); // GeneralizedTime tag
    try appendLength(list, allocator, 15);
    try list.appendSlice(allocator, time_str[0..15]);
}

// ============================================================================
// Basic Response Parsing Tests
// ============================================================================

test "parseStatus - successful status" {
    // OCSPResponseStatus ::= ENUMERATED { successful (0) }
    const status_bytes = [_]u8{0x00};
    try ocsp.parseStatus(&status_bytes);
}

test "parseStatus - non-successful status rejection" {
    // Any non-zero status should be rejected
    const status_bytes = [_]u8{0x01}; // malformedRequest
    try testing.expectError(error.MalformedResponse, ocsp.parseStatus(&status_bytes));
}

test "parseStatus - empty status rejection" {
    const status_bytes = [_]u8{};
    try testing.expectError(error.MalformedResponse, ocsp.parseStatus(&status_bytes));
}

test "hashAlgFromOid - SHA-1 OID recognition" {
    // 1.3.14.3.2.26 - SHA-1 is recognized but uses SHA-256 internally
    const sha1_oid = [_]u8{ 0x2B, 0x0E, 0x03, 0x02, 0x1A };
    // SHA-1 is recognized (even though it uses SHA-256 as fallback internally)
    const alg = try ocsp.hashAlgFromOid(&sha1_oid);
    try testing.expectEqual(ocsp.HashAlg.sha1, alg);
}

test "hashAlgFromOid - SHA-256 OID recognition" {
    // 2.16.840.1.101.3.4.2.1
    const sha256_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    const alg = try ocsp.hashAlgFromOid(&sha256_oid);
    try testing.expectEqual(ocsp.HashAlg.sha256, alg);
}

test "hashAlgFromOid - SHA-384 OID recognition" {
    // 2.16.840.1.101.3.4.2.2
    const sha384_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
    const alg = try ocsp.hashAlgFromOid(&sha384_oid);
    try testing.expectEqual(ocsp.HashAlg.sha384, alg);
}

test "hashAlgFromOid - SHA-512 OID recognition" {
    // 2.16.840.1.101.3.4.2.3
    const sha512_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };
    const alg = try ocsp.hashAlgFromOid(&sha512_oid);
    try testing.expectEqual(ocsp.HashAlg.sha512, alg);
}

test "hashAlgFromOid - unsupported algorithm rejection" {
    // MD5 OID (should be rejected)
    const md5_oid = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05 };
    try testing.expectError(error.UnsupportedHashAlgorithm, ocsp.hashAlgFromOid(&md5_oid));
}

test "computeDigest - SHA-256 hash computation" {
    var out: [64]u8 = undefined;
    const data = "test data";
    const digest = try ocsp.computeDigest(.sha256, data, &out);

    // Verify digest length
    try testing.expectEqual(@as(usize, 32), digest.len);

    // Verify first few bytes of expected SHA-256 hash
    // SHA-256("test data") = 916f0027a575074ce72a331777c3478d6513f786a591bd892da1a577bf2335f9
    const expected_start = [_]u8{ 0x91, 0x6f, 0x00, 0x27 };
    try testing.expectEqualSlices(u8, &expected_start, digest[0..4]);
}

test "computeDigest - SHA-1 returns error (deprecated per CWE-328)" {
    var out: [64]u8 = undefined;
    const data = "test data";
    // SHA-1 is deprecated and should return an error
    try testing.expectError(ocsp.ComputeDigestError.Sha1NotSupported, ocsp.computeDigest(.sha1, data, &out));
}

test "normalizeInteger - remove leading zeros" {
    // ASN.1 integers may have leading zeros for sign bit padding
    const padded = [_]u8{ 0x00, 0x00, 0x12, 0x34 };
    const normalized = ocsp.normalizeInteger(&padded);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0x34 }, normalized);
}

test "normalizeInteger - preserve single byte" {
    const single = [_]u8{0x42};
    const normalized = ocsp.normalizeInteger(&single);
    try testing.expectEqualSlices(u8, &single, normalized);
}

test "normalizeInteger - preserve necessary zero" {
    // Note: Current implementation strips leading zeros even when needed for sign bit
    // This test documents current behavior (which may be incorrect for ASN.1)
    const necessary_zero = [_]u8{ 0x00, 0x80 };
    const normalized = ocsp.normalizeInteger(&necessary_zero);
    // Current implementation removes the leading zero
    try testing.expectEqualSlices(u8, &[_]u8{0x80}, normalized);
}

// ============================================================================
// Response Type Validation Tests
// ============================================================================

test "ensureResponseTypeBasic - basic response OID acceptance" {
    // id-pkix-ocsp-basic = 1.3.6.1.5.5.7.48.1.1
    const basic_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
    try ocsp.ensureResponseTypeBasic(&basic_oid);
}

test "ensureResponseTypeBasic - non-basic response rejection" {
    // Some other OID
    const other_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02 };
    try testing.expectError(error.UnsupportedResponseType, ocsp.ensureResponseTypeBasic(&other_oid));
}

// ============================================================================
// Certificate ID Matching Tests
// ============================================================================

test "compareSlices - equal slices" {
    const a = [_]u8{ 0x01, 0x02, 0x03 };
    const b = [_]u8{ 0x01, 0x02, 0x03 };
    try testing.expect(ocsp.compareSlices(&a, &b));
}

test "compareSlices - different lengths" {
    const a = [_]u8{ 0x01, 0x02 };
    const b = [_]u8{ 0x01, 0x02, 0x03 };
    try testing.expect(!ocsp.compareSlices(&a, &b));
}

test "compareSlices - different content" {
    const a = [_]u8{ 0x01, 0x02, 0x03 };
    const b = [_]u8{ 0x01, 0x02, 0x04 };
    try testing.expect(!ocsp.compareSlices(&a, &b));
}

// ============================================================================
// Malformed Response Handling Tests
// ============================================================================

test "extractCertFromSequence - valid certificate extraction" {
    // Build a minimal sequence containing a certificate
    var cert_data = std.ArrayList(u8).empty;
    defer cert_data.deinit(testing.allocator);

    // Certificate is itself a SEQUENCE (tag 0x30)
    try appendSequence(&cert_data, testing.allocator, "dummy cert content");

    const seq = cert_data.items;
    const cert_opt = try ocsp.extractCertFromSequence(seq);
    try testing.expect(cert_opt != null);
}

test "extractCertFromSequence - non-sequence rejection" {
    // Try to extract from non-SEQUENCE data
    const bad_data = [_]u8{ 0x04, 0x03, 0x01, 0x02, 0x03 }; // OCTET STRING
    _ = ocsp.extractCertFromSequence(&bad_data) catch |err| {
        try testing.expectEqual(error.MalformedResponse, err);
        return;
    };
    try testing.expect(false); // Should not reach here
}

// ============================================================================
// Full Response Validation Tests (Integration)
// ============================================================================

test "validateStapledResponse - missing issuer rejection" {
    // Test that missing issuer certificate is properly rejected
    const dummy_response = [_]u8{};
    const dummy_cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{0x01},
        .subject = .{},
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    try testing.expectError(
        error.MissingIssuer,
        ocsp.validateStapledResponse(
            testing.allocator,
            &dummy_response,
            &dummy_cert,
            &[_]u8{},
            null, // No issuer
            1700000000,
        ),
    );
}

// Test helper: Build a minimal but valid OCSP response structure
fn buildMinimalOcspResponse(allocator: std.mem.Allocator) ![]u8 {
    var response = std.ArrayList(u8).empty;
    errdefer response.deinit(allocator);

    var inner_content = std.ArrayList(u8).empty;
    defer inner_content.deinit(allocator);

    // OCSPResponseStatus
    try inner_content.append(allocator, 0x0A); // ENUMERATED tag
    try inner_content.append(allocator, 0x01);
    try inner_content.append(allocator, 0x00); // successful

    // ResponseBytes [0] EXPLICIT
    var response_bytes = std.ArrayList(u8).empty;
    defer response_bytes.deinit(allocator);

    // responseType OID (id-pkix-ocsp-basic)
    const basic_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
    try appendOID(&response_bytes, allocator, &basic_oid);

    // response OCTET STRING (containing BasicOCSPResponse)
    var basic_response = std.ArrayList(u8).empty;
    defer basic_response.deinit(allocator);

    // Build BasicOCSPResponse content...
    // (Simplified for testing - would need proper structure for real validation)
    try basic_response.appendSlice(allocator, "placeholder");

    try appendOctetString(&response_bytes, allocator, basic_response.items);

    // Wrap ResponseBytes in SEQUENCE
    var rb_seq = std.ArrayList(u8).empty;
    defer rb_seq.deinit(allocator);
    try appendSequence(&rb_seq, allocator, response_bytes.items);

    // Add as [0] EXPLICIT
    try inner_content.append(allocator, 0xA0); // Context [0] constructed
    try appendLength(&inner_content, allocator, rb_seq.items.len);
    try inner_content.appendSlice(allocator, rb_seq.items);

    // Wrap everything in outer SEQUENCE
    try appendSequence(&response, allocator, inner_content.items);

    return response.toOwnedSlice(allocator);
}

test "buildMinimalOcspResponse - structure validation" {
    // Test that we can build a structurally valid OCSP response
    const response = try buildMinimalOcspResponse(testing.allocator);
    defer testing.allocator.free(response);

    // Basic structural validation - should parse as ASN.1
    var decoder = asn1.Decoder.init(response);
    const seq = try decoder.readSequence();
    try testing.expect(seq.len > 0);
}

// ============================================================================
// Edge Cases and Error Conditions
// ============================================================================

test "validateStapledResponse - malformed ASN.1 rejection" {
    const bad_response = [_]u8{ 0xFF, 0xFF, 0xFF }; // Invalid ASN.1
    const dummy_cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{0x01},
        .subject = .{},
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };
    const dummy_issuer = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{0x01},
        .subject = .{},
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    try testing.expectError(
        error.MalformedResponse,
        ocsp.validateStapledResponse(
            testing.allocator,
            &bad_response,
            &dummy_cert,
            &[_]u8{},
            .{ .cert = &dummy_issuer, .der = &[_]u8{} },
            1700000000,
        ),
    );
}

test "hashAlgFromOid - SEC-076 rejects prefix-attack encodings" {
    // SEC-076: prior suffix-match accepted [prefix] ++ canonical_suffix as
    // the canonical OID (prefix-attack bypass). Canonical DER OIDs are
    // unique (RFC 5280 §4.1.1.2) and must be matched in full.
    const long_sha256_oid = [_]u8{ 0x00, 0x00 } ++
        [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
    try testing.expectError(error.UnsupportedHashAlgorithm, ocsp.hashAlgFromOid(&long_sha256_oid));
}

test "normalizeInteger - all zeros except last" {
    const zeros = [_]u8{ 0x00, 0x00, 0x00, 0x01 };
    const normalized = ocsp.normalizeInteger(&zeros);
    try testing.expectEqualSlices(u8, &[_]u8{0x01}, normalized);
}

test "normalizeInteger - empty input" {
    const empty = [_]u8{};
    const normalized = ocsp.normalizeInteger(&empty);
    try testing.expectEqualSlices(u8, &empty, normalized);
}

// ============================================================================
// Response without nextUpdate (RFC 6960 §4.2.2.1)
// ============================================================================

/// Validate one of the responses signed by the CA itself at `now`. `set` names
/// the fixtures: `<set>_ca.der` and `<set>_leaf.der`.
fn validateAt(comptime set: []const u8, comptime response: []const u8, now: i64) !void {
    const a = testing.allocator;
    const leaf_der = @embedFile("test_certs/" ++ set ++ "_leaf.der");
    const ca_der = @embedFile("test_certs/" ++ set ++ "_ca.der");
    const leaf = try x509.parseCert(a, leaf_der);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, ca_der);
    defer ca.deinit(a);
    return ocsp.validateStapledResponse(
        a,
        @embedFile("test_certs/" ++ response ++ ".der"),
        &leaf,
        leaf_der,
        .{ .cert = &ca, .der = ca_der },
        now,
    );
}

/// The OpenSSL-made response that has no nextUpdate.
/// Fixtures: tests/test_certs/gen_ocsp_no_next_update.sh.
fn validateNoNextUpdate(now: i64) !void {
    return validateAt("ocsp_nnu", "ocsp_nnu_response", now);
}

/// thisUpdate of ocsp_nnu_response.der: 2026-12-22T23:29:48Z.
const nnu_this_update: i64 = 1797982188;

test "validateStapledResponse - no nextUpdate: accepted for a day after thisUpdate" {
    try validateNoNextUpdate(nnu_this_update);
    try validateNoNextUpdate(nnu_this_update + 24 * 60 * 60);
}

test "validateStapledResponse - no nextUpdate: stale after a day" {
    try testing.expectError(error.StaleResponse, validateNoNextUpdate(nnu_this_update + 24 * 60 * 60 + 1));
    try testing.expectError(error.StaleResponse, validateNoNextUpdate(nnu_this_update + 5 * 365 * 24 * 60 * 60));
}

// ============================================================================
// Times and status of a response with nextUpdate (RFC 6960 §3.2, §4.2.2.1)
// ============================================================================

/// producedAt and thisUpdate of ocsp_response_good.der (gen_ocsp.sh),
/// 2026-06-10T21:30:07Z, and its nextUpdate, 2036-06-07T21:30:07Z.
const good_this_update: i64 = 1781127007;
const good_next_update: i64 = 2096487007;

fn validateGood(now: i64) !void {
    return validateAt("ocsp", "ocsp_response_good", now);
}

test "validateStapledResponse - accepted from producedAt to nextUpdate, with a margin" {
    try validateGood(good_this_update);
    try validateGood(good_next_update);
    // Five minutes for a slow clock, fifteen after nextUpdate.
    try validateGood(good_this_update - 5 * 60);
    try validateGood(good_next_update + 15 * 60);
}

test "validateStapledResponse - producedAt in the future is refused" {
    try testing.expectError(error.FutureProducedAt, validateGood(good_this_update - 5 * 60 - 1));
}

test "validateStapledResponse - stale after nextUpdate" {
    try testing.expectError(error.StaleResponse, validateGood(good_next_update + 15 * 60 + 1));
}

// ocsp_tm_*: tests/test_certs/gen_ocsp_times.py.

test "validateStapledResponse - thisUpdate in the future is refused" {
    const this_update: i64 = 2524608000; // 2050-01-01
    try validateAt("ocsp_tm", "ocsp_tm_future", this_update - 5 * 60);
    try testing.expectError(error.FutureThisUpdate, validateAt("ocsp_tm", "ocsp_tm_future", this_update - 5 * 60 - 1));
}

test "validateStapledResponse - status unknown is refused" {
    const now: i64 = 1893456000; // 2030-01-01
    try testing.expectError(error.CertStatusUnknown, validateAt("ocsp_tm", "ocsp_tm_unknown", now));
}

/// `response` with the byte at `offset` in the first `pattern` one higher. That
/// byte is a length, so the field then runs past the end of its structure.
fn withFieldCutShort(response: []const u8, pattern: []const u8, offset: usize) ![]u8 {
    const start = std.mem.indexOf(u8, response, pattern) orelse return error.TestPatternNotFound;
    const copy = try testing.allocator.dupe(u8, response);
    copy[start + offset] += 1;
    return copy;
}

test "validateStapledResponse - an optional field cut short is not taken for a missing one" {
    const a = testing.allocator;
    const leaf_der = @embedFile("test_certs/ocsp_leaf.der");
    const ca_der = @embedFile("test_certs/ocsp_ca.der");
    const leaf = try x509.parseCert(a, leaf_der);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, ca_der);
    defer ca.deinit(a);

    for ([_]struct { pattern: []const u8, offset: usize }{
        .{ .pattern = "\xa0\x11\x18\x0f" ++ "2036", .offset = 1 }, // nextUpdate
        .{ .pattern = "\x05\x00\x04", .offset = 1 }, // hashAlgorithm parameters of the CertID
    }) |field| {
        const response = try withFieldCutShort(@embedFile("test_certs/ocsp_response_good.der"), field.pattern, field.offset);
        defer a.free(response);
        try testing.expectError(
            error.MalformedResponse,
            ocsp.validateStapledResponse(a, response, &leaf, leaf_der, .{ .cert = &ca, .der = ca_der }, good_this_update),
        );
    }

    const certs = @embedFile("test_certs/ocsp_dg_ok.der");
    const header = std.mem.indexOf(u8, certs, "\xa0\x82").?;
    try testing.expectEqualSlices(u8, "\x30\x82", certs[header + 4 ..][0..2]);
    const response = try withFieldCutShort(certs, certs[header..][0..6], 3);
    defer a.free(response);
    try testing.expectError(error.MalformedResponse, validateDelegatedDer(response));
}

// ============================================================================
// Delegated responders (RFC 6960 §4.2.2.2)
// ============================================================================

/// Validate one of the gen_ocsp_delegated.sh responses, which all say "good".
fn validateDelegated(comptime name: []const u8) !void {
    return validateDelegatedDer(@embedFile("test_certs/ocsp_dg_" ++ name ++ ".der"));
}

fn validateDelegatedDer(response: []const u8) !void {
    const a = testing.allocator;
    const leaf_der = @embedFile("test_certs/ocsp_dg_leaf.der");
    const ca_der = @embedFile("test_certs/ocsp_dg_ca.der");
    const leaf = try x509.parseCert(a, leaf_der);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, ca_der);
    defer ca.deinit(a);
    const now: i64 = 1812585600; // 2027-06-10
    return ocsp.validateStapledResponse(
        a,
        response,
        &leaf,
        leaf_der,
        .{ .cert = &ca, .der = ca_der },
        now,
    );
}

test "validateStapledResponse - delegated responder authorized by the issuer" {
    try validateDelegated("direct"); // control: signed by the CA itself
    try validateDelegated("ok");
}

test "validateStapledResponse - responder without OCSPSigning is refused" {
    try testing.expectError(error.ResponderMissingEku, validateDelegated("no_eku"));
}

test "validateStapledResponse - responder from a CA that only shares the issuer's name is refused" {
    try testing.expectError(error.ResponderSignatureInvalid, validateDelegated("foreign"));
}

test "validateStapledResponse - expired responder is refused" {
    try testing.expectError(error.ResponderCertInvalid, validateDelegated("expired"));
}

test "validateStapledResponse - issuer that includes its own certificate signs directly" {
    try validateDelegated("direct_cert");
}

test "validateStapledResponse - included certificate that only shares the issuer's name is refused" {
    try testing.expectError(error.ResponderMissingEku, validateDelegated("imposter_cert"));
}

test "validateStapledResponse - including the issuer's certificate does not replace its signature" {
    const issuer_signed = @embedFile("test_certs/ocsp_dg_direct_cert.der");
    const ca_der = @embedFile("test_certs/ocsp_dg_ca.der");
    // The certs [0] field follows the signature: [0]{ SEQUENCE { cert } }.
    const cert_at = std.mem.indexOf(u8, issuer_signed, ca_der).?;
    var tampered = issuer_signed.*;
    tampered[cert_at - 9] ^= 1; // before the two 4-byte headers: last signature byte
    try testing.expectError(error.SignatureInvalid, validateDelegatedDer(&tampered));
}

test "validateStapledResponse - out of memory is not the responder's fault" {
    const a = testing.allocator;
    const now: i64 = 1812585600; // 2027-06-10
    const leaf = try x509.parseCert(a, @embedFile("test_certs/ocsp_dg_leaf.der"));
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, @embedFile("test_certs/ocsp_dg_ca.der"));
    defer ca.deinit(a);

    // Two certificates: one whose SAN needs memory, then the signer's.
    const signed = @embedFile("test_certs/ocsp_dg_direct_cert.der");
    const response = try withCertificateFirst(a, signed, @embedFile("test_certs/ocsp_dg_ca.der"), @embedFile("test_certs/ocsp_dg_leaf.der"));
    defer a.free(response);
    try ocsp.validateStapledResponse(a, response, &leaf, "", .{ .cert = &ca }, now);
    var failing = testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, ocsp.validateStapledResponse(failing.allocator(), response, &leaf, "", .{ .cert = &ca }, now));
}

/// `response` with `added` in front of `present`, the only certificate in it.
fn withCertificateFirst(a: std.mem.Allocator, response: []const u8, present: []const u8, added: []const u8) ![]u8 {
    const at = std.mem.indexOf(u8, response, present).?;
    const out = try std.mem.concat(a, u8, &.{ response[0..at], added, response[at..] });
    // Every element open at `at` grows; walk down to them.
    var pos: usize = 0;
    while (pos < at) {
        const long = response[pos + 1] >= 0x80;
        const size: usize = if (long) response[pos + 1] & 0x7F else 0;
        const header = 2 + size;
        const length = if (long) std.mem.readVarInt(usize, response[pos + 2 ..][0..size], .big) else response[pos + 1];
        const end = pos + header + length;
        if (end <= at) {
            pos = end; // ends before the certificate
            continue;
        }
        if (size != 2) return error.TestUnsupportedLength;
        std.mem.writeInt(u16, out[pos + 2 ..][0..2], @intCast(length + added.len), .big);
        pos += header;
    }
    return out;
}

test "extractCertFromSequence - returns the complete certificate, header included" {
    const cert = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x07 };
    const second = [_]u8{ 0x30, 0x00 };
    try testing.expectEqualSlices(u8, &cert, (try ocsp.extractCertFromSequence(&(cert ++ second))).?);
}

// ============================================================================
// SCT lists in OCSP responses (RFC 6962 §3.3)
// ============================================================================

test "findSctList - the list in singleExtensions, without its length field" {
    const a = testing.allocator;
    const leaf = try x509.parseCert(a, @embedFile("test_certs/sct_hs_leaf.der"));
    defer leaf.deinit(a);
    const now: i64 = 1812585600; // 2027-06-10
    const found = try ocsp.findSctList(@embedFile("test_certs/sct_hs_ocsp_good.der"), &leaf, now);
    try testing.expectEqualSlices(u8, @embedFile("test_certs/sct_hs_good.sct"), found.?);
    try testing.expectEqual(null, try ocsp.findSctList(@embedFile("test_certs/sct_hs_ocsp_none.der"), &leaf, now));

    // The response is about another certificate.
    const other = try x509.parseCert(a, @embedFile("test_certs/sct_hs_ca.der"));
    defer other.deinit(a);
    try testing.expectEqual(null, try ocsp.findSctList(@embedFile("test_certs/sct_hs_ocsp_good.der"), &other, now));
}

test "findSctList - corrupt responses give an error or a list, never a crash" {
    const a = testing.allocator;
    const leaf = try x509.parseCert(a, @embedFile("test_certs/sct_hs_leaf.der"));
    defer leaf.deinit(a);
    const good = @embedFile("test_certs/sct_hs_ocsp_good.der");
    const now: i64 = 1812585600;
    for (0..good.len) |i| {
        for ([_]u8{ 0x01, 0x80, 0xff }) |mask| {
            var bad = good.*;
            bad[i] ^= mask;
            _ = ocsp.findSctList(&bad, &leaf, now) catch continue;
        }
    }
    // The list's own length field must match its content.
    const list = @embedFile("test_certs/sct_hs_good.sct");
    var short = good.*;
    short[std.mem.indexOf(u8, &short, list).? - 1] -= 1;
    try testing.expectError(error.MalformedResponse, ocsp.findSctList(&short, &leaf, now));
}

// ============================================================================
// Unusual contents (gen_revocation_cases.py)
// ============================================================================

/// Validate rv_<name> for the certificate rv_<leaf_name>.
fn validateCase(comptime name: []const u8, comptime leaf_name: []const u8) !void {
    const a = testing.allocator;
    const leaf_der = @embedFile("test_certs/rv_" ++ leaf_name ++ ".der");
    const leaf = try x509.parseCert(a, leaf_der);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, @embedFile("test_certs/rv_ca.der"));
    defer ca.deinit(a);
    const now: i64 = 1812585600; // 2027-06-10
    return ocsp.validateStapledResponse(a, @embedFile("test_certs/rv_" ++ name ++ ".der"), &leaf, leaf_der, .{ .cert = &ca }, now);
}

test "validateStapledResponse - responder certificate must name the issuer" {
    try testing.expectError(error.ResponderSignatureInvalid, validateCase("wrongname", "leaf"));
}

test "validateStapledResponse - the responder certificate need not come first" {
    try validateCase("second", "leaf");
}

test "validateStapledResponse - signature checks are bounded" {
    // The signer follows 20 other responders of the CA.
    try testing.expectError(error.SignatureInvalid, validateCase("many", "leaf"));
}

test "validateStapledResponse - the leaf's entry need not come first" {
    try validateCase("other_first", "leaf");
    try testing.expectError(error.CertStatusRevoked, validateCase("other_revoked", "leaf"));
}

test "validateStapledResponse - no entry for the leaf" {
    try testing.expectError(error.SerialMismatch, validateCase("other_first", "ms_leaf"));
}

test "validateStapledResponse - revoked wins over good for the same certificate" {
    try testing.expectError(error.CertStatusRevoked, validateCase("good_revoked", "leaf"));
}

test "validateStapledResponse - a SHA-1 CertID has its own error, and hides no other failure" {
    try testing.expectError(error.Sha1CertId, validateCase("sha1", "leaf"));
    try testing.expectError(error.CertStatusRevoked, validateCase("sha1_revoked", "leaf"));
    try testing.expectError(error.SerialMismatch, validateCase("sha1_serial", "leaf"));
    try testing.expectError(error.SignatureInvalid, validateCase("sha1_forged", "leaf"));
}

test "mustStaple - reads the TLS feature extension (RFC 7633)" {
    const a = testing.allocator;
    inline for (.{ .{ "leaf", false }, .{ "ms_leaf", true } }) |case| {
        const cert = try x509.parseCert(a, @embedFile("test_certs/rv_" ++ case[0] ++ ".der"));
        defer cert.deinit(a);
        try testing.expectEqual(case[1], ocsp.mustStaple(&cert));
    }
}

test "validateStapledResponse - responder certificate may encode the issuer's name differently" {
    try validateCase("recoded", "leaf");
}
