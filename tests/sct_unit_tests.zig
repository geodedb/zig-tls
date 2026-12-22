//! Unit tests for Signed Certificate Timestamp (SCT) parsing (RFC 6962)
//!
//! Tests the SCT list parsing functionality including:
//! - Basic SCT structure parsing
//! - Multiple SCT entries in a list
//! - Version validation
//! - Field extraction (log ID, timestamp, signature)
//! - Malformed data rejection
//! - Edge cases and boundary conditions

const std = @import("std");
const testing = std.testing;
const sct = @import("sct");

// Helper functions for building test SCTs
fn appendU16(list: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u16) !void {
    var buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &buf, value, .big);
    try list.appendSlice(allocator, &buf);
}

fn appendU64(list: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u64) !void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .big);
    try list.appendSlice(allocator, &buf);
}

fn buildMinimalSct(allocator: std.mem.Allocator) ![]u8 {
    var sct_data = std.ArrayList(u8).empty;
    errdefer sct_data.deinit(allocator);

    // Version (1 byte) = 0
    try sct_data.append(allocator, 0);

    // Log ID (32 bytes)
    try sct_data.appendSlice(allocator, &[_]u8{0x01} ** 32);

    // Timestamp (8 bytes) - Unix time in milliseconds
    try appendU64(&sct_data, allocator, 1609459200000); // 2021-01-01 00:00:00 UTC

    // Extensions length (2 bytes) = 0
    try appendU16(&sct_data, allocator, 0);

    // Hash algorithm (1 byte) = SHA-256 (4)
    try sct_data.append(allocator, 4);

    // Signature algorithm (1 byte) = ECDSA (3)
    try sct_data.append(allocator, 3);

    // Signature length (2 bytes) and signature data
    const sig_len: u16 = 71; // Typical ECDSA P-256 signature
    try appendU16(&sct_data, allocator, sig_len);
    try sct_data.appendSlice(allocator, &[_]u8{0xFF} ** sig_len);

    return sct_data.toOwnedSlice(allocator);
}

fn buildSctList(allocator: std.mem.Allocator, scts: []const []const u8) ![]u8 {
    var list = std.ArrayList(u8).empty;
    errdefer list.deinit(allocator);

    for (scts) |sct_bytes| {
        try appendU16(&list, allocator, @intCast(sct_bytes.len));
        try list.appendSlice(allocator, sct_bytes);
    }

    return list.toOwnedSlice(allocator);
}

// ============================================================================
// Basic SCT Parsing Tests
// ============================================================================

test "parseList - single minimal SCT" {
    const sct_bytes = try buildMinimalSct(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    const parsed = try sct.parseList(testing.allocator, list_bytes);
    defer testing.allocator.free(parsed);

    try testing.expectEqual(@as(usize, 1), parsed.len);
    try testing.expectEqual(@as(u8, 0), parsed[0].version);
    try testing.expectEqual(@as(usize, 32), parsed[0].log_id.len);
    try testing.expectEqual(@as(u64, 1609459200000), parsed[0].timestamp);
    try testing.expectEqual(@as(usize, 0), parsed[0].extensions.len);
    try testing.expectEqual(@as(u8, 4), parsed[0].hash_algorithm);
    try testing.expectEqual(@as(u8, 3), parsed[0].signature_algorithm);
    try testing.expectEqual(@as(usize, 71), parsed[0].signature.len);
}

test "parseList - empty list" {
    const empty_list = [_]u8{};
    const parsed = try sct.parseList(testing.allocator, &empty_list);
    defer testing.allocator.free(parsed);
    try testing.expectEqual(@as(usize, 0), parsed.len);
}

test "parseList - multiple SCTs" {
    var scts_array: [3][]u8 = undefined;

    // Create 3 different SCTs with unique log IDs
    for (0..3) |i| {
        var sct_data = std.ArrayList(u8).empty;
        defer sct_data.deinit(testing.allocator);

        try sct_data.append(testing.allocator, 0); // version

        // Unique log ID for each SCT
        var log_id: [32]u8 = undefined;
        @memset(&log_id, @intCast(i));
        try sct_data.appendSlice(testing.allocator, &log_id);

        try appendU64(&sct_data, testing.allocator, 1609459200000 + i); // unique timestamp
        try appendU16(&sct_data, testing.allocator, 0); // no extensions
        try sct_data.append(testing.allocator, 4); // SHA-256
        try sct_data.append(testing.allocator, 3); // ECDSA
        try appendU16(&sct_data, testing.allocator, 71); // signature length
        try sct_data.appendSlice(testing.allocator, &[_]u8{0xAA} ** 71); // signature

        scts_array[i] = try sct_data.toOwnedSlice(testing.allocator);
    }

    defer for (scts_array) |sct_bytes| {
        testing.allocator.free(sct_bytes);
    };

    const list_bytes = try buildSctList(testing.allocator, &scts_array);
    defer testing.allocator.free(list_bytes);

    const parsed = try sct.parseList(testing.allocator, list_bytes);
    defer testing.allocator.free(parsed);

    try testing.expectEqual(@as(usize, 3), parsed.len);

    // Verify each SCT has unique data
    for (0..3) |i| {
        try testing.expectEqual(@as(u8, @intCast(i)), parsed[i].log_id[0]);
        try testing.expectEqual(@as(u64, 1609459200000 + i), parsed[i].timestamp);
    }
}

// ============================================================================
// Field Extraction Tests
// ============================================================================

test "parseList - SCT with extensions" {
    var sct_data = std.ArrayList(u8).empty;
    defer sct_data.deinit(testing.allocator);

    try sct_data.append(testing.allocator, 0); // version
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x42} ** 32); // log ID
    try appendU64(&sct_data, testing.allocator, 1234567890000); // timestamp

    // Extensions with some data
    const ext_data = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    try appendU16(&sct_data, testing.allocator, ext_data.len);
    try sct_data.appendSlice(testing.allocator, &ext_data);

    try sct_data.append(testing.allocator, 4); // SHA-256
    try sct_data.append(testing.allocator, 3); // ECDSA
    try appendU16(&sct_data, testing.allocator, 71);
    try sct_data.appendSlice(testing.allocator, &[_]u8{0xBB} ** 71);

    const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    const parsed = try sct.parseList(testing.allocator, list_bytes);
    defer testing.allocator.free(parsed);

    try testing.expectEqual(@as(usize, 1), parsed.len);
    try testing.expectEqual(@as(usize, 4), parsed[0].extensions.len);
    try testing.expectEqualSlices(u8, &ext_data, parsed[0].extensions);
}

test "parseList - different signature algorithms" {
    const test_cases = [_]struct { hash: u8, sig: u8 }{
        .{ .hash = 4, .sig = 3 }, // SHA-256 + ECDSA
        .{ .hash = 5, .sig = 3 }, // SHA-384 + ECDSA
        .{ .hash = 6, .sig = 3 }, // SHA-512 + ECDSA
        .{ .hash = 4, .sig = 1 }, // SHA-256 + RSA
    };

    for (test_cases) |tc| {
        var sct_data = std.ArrayList(u8).empty;
        defer sct_data.deinit(testing.allocator);

        try sct_data.append(testing.allocator, 0); // version
        try sct_data.appendSlice(testing.allocator, &[_]u8{0x55} ** 32); // log ID
        try appendU64(&sct_data, testing.allocator, 1609459200000);
        try appendU16(&sct_data, testing.allocator, 0); // no extensions
        try sct_data.append(testing.allocator, tc.hash);
        try sct_data.append(testing.allocator, tc.sig);
        try appendU16(&sct_data, testing.allocator, 71);
        try sct_data.appendSlice(testing.allocator, &[_]u8{0xCC} ** 71);

        const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
        defer testing.allocator.free(sct_bytes);

        const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
        defer testing.allocator.free(list_bytes);

        const parsed = try sct.parseList(testing.allocator, list_bytes);
        defer testing.allocator.free(parsed);

        try testing.expectEqual(@as(u8, tc.hash), parsed[0].hash_algorithm);
        try testing.expectEqual(@as(u8, tc.sig), parsed[0].signature_algorithm);
    }
}

// ============================================================================
// Malformed Data Rejection Tests
// ============================================================================

test "parseList - truncated length field" {
    const bad_list = [_]u8{0x00}; // Only 1 byte of 2-byte length
    try testing.expectError(error.MalformedList, sct.parseList(testing.allocator, &bad_list));
}

test "parseList - length exceeds available data" {
    const bad_list = [_]u8{ 0x00, 0xFF, 0x00 }; // Claims 255 bytes but only has 1
    try testing.expectError(error.MalformedEntry, sct.parseList(testing.allocator, &bad_list));
}

test "parseList - zero-length SCT" {
    const bad_list = [_]u8{ 0x00, 0x00 }; // Zero-length entry
    try testing.expectError(error.MalformedEntry, sct.parseList(testing.allocator, &bad_list));
}

test "parseList - invalid version" {
    var sct_data = std.ArrayList(u8).empty;
    defer sct_data.deinit(testing.allocator);

    try sct_data.append(testing.allocator, 1); // Invalid version (must be 0)
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 32);
    try appendU64(&sct_data, testing.allocator, 1609459200000);
    try appendU16(&sct_data, testing.allocator, 0);
    try sct_data.append(testing.allocator, 4);
    try sct_data.append(testing.allocator, 3);
    try appendU16(&sct_data, testing.allocator, 71);
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 71);

    const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    try testing.expectError(error.MalformedEntry, sct.parseList(testing.allocator, list_bytes));
}

test "parseList - SCT too short" {
    // SCT must be at least 43 bytes (1 + 32 + 8 + 2)
    var sct_data = std.ArrayList(u8).empty;
    defer sct_data.deinit(testing.allocator);

    try sct_data.append(testing.allocator, 0); // version
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 32); // log ID
    // Missing rest of fields

    const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    try testing.expectError(error.MalformedEntry, sct.parseList(testing.allocator, list_bytes));
}

test "parseList - truncated signature" {
    var sct_data = std.ArrayList(u8).empty;
    defer sct_data.deinit(testing.allocator);

    try sct_data.append(testing.allocator, 0);
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 32);
    try appendU64(&sct_data, testing.allocator, 1609459200000);
    try appendU16(&sct_data, testing.allocator, 0);
    try sct_data.append(testing.allocator, 4);
    try sct_data.append(testing.allocator, 3);
    try appendU16(&sct_data, testing.allocator, 100); // Claims 100 bytes
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 50); // But only provides 50

    const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    try testing.expectError(error.MalformedEntry, sct.parseList(testing.allocator, list_bytes));
}

test "parseList - zero-length signature" {
    var sct_data = std.ArrayList(u8).empty;
    defer sct_data.deinit(testing.allocator);

    try sct_data.append(testing.allocator, 0);
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 32);
    try appendU64(&sct_data, testing.allocator, 1609459200000);
    try appendU16(&sct_data, testing.allocator, 0);
    try sct_data.append(testing.allocator, 4);
    try sct_data.append(testing.allocator, 3);
    try appendU16(&sct_data, testing.allocator, 0); // Zero-length signature

    const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    try testing.expectError(error.MalformedEntry, sct.parseList(testing.allocator, list_bytes));
}

test "parseList - extra data after SCT" {
    var sct_data = std.ArrayList(u8).empty;
    defer sct_data.deinit(testing.allocator);

    try sct_data.append(testing.allocator, 0);
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 32);
    try appendU64(&sct_data, testing.allocator, 1609459200000);
    try appendU16(&sct_data, testing.allocator, 0);
    try sct_data.append(testing.allocator, 4);
    try sct_data.append(testing.allocator, 3);
    try appendU16(&sct_data, testing.allocator, 71);
    try sct_data.appendSlice(testing.allocator, &[_]u8{0x00} ** 71);
    try sct_data.appendSlice(testing.allocator, &[_]u8{ 0xFF, 0xFF }); // Extra data

    const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    try testing.expectError(error.MalformedEntry, sct.parseList(testing.allocator, list_bytes));
}

// ============================================================================
// Edge Cases and Boundary Conditions
// ============================================================================

test "parseList - maximum size signature" {
    var sct_data = std.ArrayList(u8).empty;
    defer sct_data.deinit(testing.allocator);

    try sct_data.append(testing.allocator, 0);
    try sct_data.appendSlice(testing.allocator, &[_]u8{0xFF} ** 32);
    try appendU64(&sct_data, testing.allocator, 0xFFFFFFFFFFFFFFFF); // Max timestamp
    try appendU16(&sct_data, testing.allocator, 0);
    try sct_data.append(testing.allocator, 6); // SHA-512
    try sct_data.append(testing.allocator, 1); // RSA

    // Large RSA signature (e.g., 4096-bit RSA = 512 bytes)
    const sig_len: u16 = 512;
    try appendU16(&sct_data, testing.allocator, sig_len);
    var sig: [512]u8 = undefined;
    @memset(&sig, 0xEE);
    try sct_data.appendSlice(testing.allocator, &sig);

    const sct_bytes = try sct_data.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    const parsed = try sct.parseList(testing.allocator, list_bytes);
    defer testing.allocator.free(parsed);

    try testing.expectEqual(@as(usize, 1), parsed.len);
    try testing.expectEqual(@as(u64, 0xFFFFFFFFFFFFFFFF), parsed[0].timestamp);
    try testing.expectEqual(@as(usize, 512), parsed[0].signature.len);
}

test "parseList - list with trailing data" {
    const sct_bytes = try buildMinimalSct(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    var list = std.ArrayList(u8).empty;
    defer list.deinit(testing.allocator);

    try appendU16(&list, testing.allocator, @intCast(sct_bytes.len));
    try list.appendSlice(testing.allocator, sct_bytes);
    try list.append(testing.allocator, 0xFF); // Extra byte after list

    const list_bytes = try list.toOwnedSlice(testing.allocator);
    defer testing.allocator.free(list_bytes);

    try testing.expectError(error.MalformedList, sct.parseList(testing.allocator, list_bytes));
}

test "readU16 - endianness verification" {
    const bytes = [_]u8{ 0x12, 0x34 };
    const value = sct.readU16(&bytes);
    try testing.expectEqual(@as(u16, 0x1234), value);
}

test "readU64 - endianness verification" {
    const bytes = [_]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
    const value = sct.readU64(&bytes);
    try testing.expectEqual(@as(u64, 0x0123456789ABCDEF), value);
}

test "parseList - preserves reference to original buffer" {
    // Verify that returned SCTs reference the original buffer
    const sct_bytes = try buildMinimalSct(testing.allocator);
    defer testing.allocator.free(sct_bytes);

    const list_bytes = try buildSctList(testing.allocator, &[_][]const u8{sct_bytes});
    defer testing.allocator.free(list_bytes);

    const parsed = try sct.parseList(testing.allocator, list_bytes);
    defer testing.allocator.free(parsed);

    // Check that log_id points into the original buffer
    const log_id_ptr = @intFromPtr(parsed[0].log_id.ptr);
    const list_start = @intFromPtr(list_bytes.ptr);
    const list_end = @intFromPtr(list_bytes.ptr) + list_bytes.len;

    try testing.expect(log_id_ptr >= list_start);
    try testing.expect(log_id_ptr < list_end);
}

// ============================================================================
// Signature verification (RFC 6962 §3.2)
// ============================================================================
//
// sct_ct_*:  test-cert.pem, test-cert.proof and LogPublicKeyPEM from
//            github.com/google/certificate-transparency-go v1.3.1 testdata
//            (Apache-2.0): an x509_entry SCT signed by Google's CT log code.
// sct_rsa_*: an RSA log with SCT extensions over the same certificate, signed
//            with pyca/cryptography.

const ct_cert = @embedFile("test_certs/sct_ct_cert.der");
const ct_sct = @embedFile("test_certs/sct_ct_cert.sct");
const ct_spki = @embedFile("test_certs/sct_ct_log_spki.der");
const rsa_sct = @embedFile("test_certs/sct_rsa_cert.sct");
const rsa_spki = @embedFile("test_certs/sct_rsa_log_spki.der");

/// Timestamp of both SCTs, in milliseconds.
const sct_time: u64 = 1365181456089;

fn logKey(spki: []const u8) sct.LogKey {
    var id: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(spki, &id, .{});
    return .{ .log_id = id, .spki_der = spki };
}

/// Stands in for x509.verifySignatureWithSpki, which this module cannot import.
fn stdVerify(spki: []const u8, signed: []const u8, oid: []const u8, sig: []const u8, _: std.mem.Allocator) bool {
    return stdVerifyInner(spki, signed, oid, sig) catch false;
}

fn stdVerifyInner(spki: []const u8, signed: []const u8, oid: []const u8, sig: []const u8) !bool {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    if (std.mem.eql(u8, oid, &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 })) {
        const Scheme = std.crypto.sign.ecdsa.EcdsaP256Sha256;
        const key = try Scheme.PublicKey.fromSec1(spki[spki.len - 65 ..]);
        try (try Scheme.Signature.fromDer(sig)).verify(signed, key);
        return true;
    }
    if (std.mem.eql(u8, oid, &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B })) {
        const rsa = std.crypto.Certificate.rsa;
        // RSA-2048 SPKI: a 24-byte header, then the RSAPublicKey.
        const parts = try rsa.PublicKey.parseDer(spki[24..]);
        const key = try rsa.PublicKey.fromBytes(parts.exponent, parts.modulus);
        try rsa.PKCS1v1_5Signature.verify(256, sig[0..256].*, signed, key, Sha256);
        return true;
    }
    return false;
}

fn parseOne(raw: []const u8) !sct.SignedCertificateTimestamp {
    const a = testing.allocator;
    const list = try buildSctList(a, &.{raw});
    defer a.free(list);
    const parsed = try sct.parseList(a, list);
    defer a.free(parsed);
    // Point the views at `raw`, which outlives the list.
    var out = parsed[0];
    out.log_id = raw[1..33];
    out.extensions = raw[43..][0..out.extensions.len];
    out.signature = raw[raw.len - out.signature.len ..];
    return out;
}

fn verifyCt(entry: sct.SignedEntry, logs: []const sct.LogKey, now_ms: u64) !void {
    return sct.verify(testing.allocator, try parseOne(ct_sct), entry, logs, now_ms, stdVerify);
}

test "verify - ECDSA SCT from Google's CT test data" {
    try verifyCt(.{ .x509_entry = ct_cert }, &.{ logKey(rsa_spki), logKey(ct_spki) }, sct_time);
}

test "verify - RSA SCT with extensions" {
    const one = try parseOne(rsa_sct);
    try testing.expectEqual(@as(usize, 3), one.extensions.len);
    try sct.verify(testing.allocator, one, .{ .x509_entry = ct_cert }, &.{logKey(rsa_spki)}, sct_time, stdVerify);
}

test "verify - every signed field is covered by the signature" {
    const a = testing.allocator;
    const logs = [_]sct.LogKey{logKey(rsa_spki)};
    const good = try parseOne(rsa_sct);

    var other_cert = ct_cert.*;
    other_cert[other_cert.len - 1] ^= 1;
    try testing.expectError(error.SctSignatureInvalid, sct.verify(a, good, .{ .x509_entry = &other_cert }, &logs, sct_time, stdVerify));

    var changed = good;
    changed.timestamp -= 1;
    try testing.expectError(error.SctSignatureInvalid, sct.verify(a, changed, .{ .x509_entry = ct_cert }, &logs, sct_time, stdVerify));

    changed = good;
    changed.extensions = "";
    try testing.expectError(error.SctSignatureInvalid, sct.verify(a, changed, .{ .x509_entry = ct_cert }, &logs, sct_time, stdVerify));
}

test "verify - only the caller's logs are trusted" {
    try testing.expectError(error.UnknownLog, verifyCt(.{ .x509_entry = ct_cert }, &.{}, sct_time));
    try testing.expectError(error.UnknownLog, verifyCt(.{ .x509_entry = ct_cert }, &.{logKey(rsa_spki)}, sct_time));
    // The right log ID with another log's key.
    const wrong_key = sct.LogKey{ .log_id = logKey(ct_spki).log_id, .spki_der = rsa_spki };
    try testing.expectError(error.SctSignatureInvalid, verifyCt(.{ .x509_entry = ct_cert }, &.{wrong_key}, sct_time));
}

test "verify - timestamp in the future is rejected (RFC 6962 §5.2)" {
    try testing.expectError(error.SctTimestampInFuture, verifyCt(.{ .x509_entry = ct_cert }, &.{logKey(ct_spki)}, sct_time - 1));
}

test "verify - precertificate entries have their own error" {
    try testing.expectError(error.PrecertEntryUnsupported, verifyCt(.precert_entry, &.{logKey(ct_spki)}, sct_time));
}

test "verify - only v1 with SHA-256 and RSA or ECDSA (RFC 6962 §2.1.4)" {
    const a = testing.allocator;
    const logs = [_]sct.LogKey{logKey(ct_spki)};
    var changed = try parseOne(ct_sct);
    changed.hash_algorithm = 2; // sha1
    try testing.expectError(error.UnsupportedSctAlgorithm, sct.verify(a, changed, .{ .x509_entry = ct_cert }, &logs, sct_time, stdVerify));
    changed = try parseOne(ct_sct);
    changed.signature_algorithm = 2; // dsa
    try testing.expectError(error.UnsupportedSctAlgorithm, sct.verify(a, changed, .{ .x509_entry = ct_cert }, &logs, sct_time, stdVerify));
    changed = try parseOne(ct_sct);
    changed.version = 1;
    try testing.expectError(error.UnsupportedSctVersion, sct.verify(a, changed, .{ .x509_entry = ct_cert }, &logs, sct_time, stdVerify));
}
