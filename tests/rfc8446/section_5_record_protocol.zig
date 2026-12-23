//! RFC 8446 §5: Record Protocol Tests
//!
//! Tests for TLS 1.3 record layer implementation.
//!
//! ## RFC 8446 §5: Record Protocol
//!
//! The TLS record protocol takes messages to be transmitted, fragments the data
//! into manageable blocks, protects the records, and transmits the result.
//!
//! ```
//! struct {
//!     ContentType type;
//!     ProtocolVersion legacy_record_version;
//!     uint16 length;
//!     opaque fragment[TLSPlaintext.length];
//! } TLSPlaintext;
//!
//! struct {
//!     opaque content[TLSPlaintext.length];
//!     ContentType type;
//!     uint8 zeros[length_of_padding];
//! } TLSInnerPlaintext;
//!
//! struct {
//!     ContentType opaque_type = application_data; /* 23 */
//!     ProtocolVersion legacy_record_version = 0x0303; /* TLS v1.2 */
//!     uint16 length;
//!     opaque encrypted_record[TLSCiphertext.length];
//! } TLSCiphertext;
//! ```
//!
//! ## Test Coverage
//!
//! Sizes and types of records (§5.1, §5.4), protection and its limits (§5.2,
//! §5.5). More are inline in src/record.zig. Known answers for the nonce
//! (§5.3): tests/rfc9001/section_5_packet_protection.zig.

const std = @import("std");
const testing = std.testing;
const record = @import("record");
const fips = @import("tls13").fips_enabled;

// Helper to convert hex string to bytes
// QUAL-205: hexToBytes moved to tests/test_utils.zig.
const test_utils = @import("test_utils");
const hexToBytes = test_utils.hexToBytes;

// RFC 8446 §5.2: Record Payload Protection
//
// Tests AEAD encryption and decryption of TLS records.
//
// The AEAD algorithm takes as input:
// - Secret key (from traffic secret)
// - Nonce (derived per-record)
// - Plaintext
// - Additional data (TLS record header)
//
// Output: ciphertext || authentication tag
test "RFC 8446 §5.2: AEAD record protection (AES-128-GCM)" {
    // Test key and IV (16 bytes for AES-128, 12 bytes for GCM IV)
    const key_hex = "00112233445566778899aabbccddeeff";
    var key: [16]u8 = undefined;
    hexToBytes(key_hex, &key);

    const iv_hex = "000102030405060708090a0b";
    var iv: [12]u8 = undefined;
    hexToBytes(iv_hex, &iv);

    // Initialize AEAD cipher
    var cipher = try record.AeadCipher.init(.TLS_AES_128_GCM_SHA256, &key, &iv, null);
    defer cipher.wipe();

    // Plaintext to encrypt
    const plaintext = "Hello, TLS 1.3!";

    // Additional data (TLS record header)
    const ad = [_]u8{
        0x17, // ContentType: application_data
        0x03, 0x03, // legacy_record_version
        0x00, @intCast(plaintext.len), // length
    };

    // Seal (encrypt)
    const ciphertext = try cipher.seal(testing.allocator, 0, &ad, plaintext);
    defer testing.allocator.free(ciphertext);

    // Ciphertext should be longer than plaintext (includes auth tag)
    try testing.expect(ciphertext.len > plaintext.len);

    // Open (decrypt)
    const recovered = try cipher.open(testing.allocator, 0, &ad, ciphertext);
    defer testing.allocator.free(recovered);

    // Should recover original plaintext
    try testing.expectEqualSlices(u8, plaintext, recovered);
}

// RFC 8446 §5.2: AEAD Authentication Tag
//
// Tests that AEAD provides authenticated encryption.
//
// The authentication tag ensures:
// - Ciphertext integrity (modification detection)
// - Additional data integrity (header protection)
test "RFC 8446 §5.2: AEAD authentication tag verification" {
    const key_hex = "00112233445566778899aabbccddeeff";
    var key: [16]u8 = undefined;
    hexToBytes(key_hex, &key);

    const iv_hex = "000102030405060708090a0b";
    var iv: [12]u8 = undefined;
    hexToBytes(iv_hex, &iv);

    var cipher = try record.AeadCipher.init(.TLS_AES_128_GCM_SHA256, &key, &iv, null);
    defer cipher.wipe();

    const plaintext = "Authenticated data";
    const ad = [_]u8{ 0x17, 0x03, 0x03, 0x00, @intCast(plaintext.len) };

    // Encrypt
    const ciphertext = try cipher.seal(testing.allocator, 0, &ad, plaintext);
    defer testing.allocator.free(ciphertext);

    // Tamper with ciphertext (flip a bit)
    var tampered = try testing.allocator.dupe(u8, ciphertext);
    defer testing.allocator.free(tampered);
    tampered[0] ^= 0x01; // Flip one bit

    // Decryption should fail due to authentication tag mismatch
    const result = cipher.open(testing.allocator, 0, &ad, tampered);
    try testing.expectError(error.AuthenticationFailed, result);
}

const max_fragment = record.max_plaintext_fragment;

test "RFC 8446 §5.1: plaintext fragments hold at most 2^14 bytes, protected ones 2^14 + 256" {
    const a = testing.allocator;
    const bytes = [_]u8{0x41} ** (max_fragment + 257);
    for ([_]record.ContentType{ .handshake, .alert, .application_data }) |content_type| {
        // Application data is never sent unprotected (§5.1).
        const max: usize = if (content_type == .application_data) max_fragment + 256 else max_fragment;
        const largest = try record.encodePlaintext(a, content_type, bytes[0..max]);
        defer a.free(largest);
        try testing.expectEqual(max, (try record.decodePlaintext(largest)).fragment.len);

        try testing.expectError(error.FragmentTooLarge, record.encodePlaintext(a, content_type, bytes[0 .. max + 1]));
        var too_large = [_]u8{0x41} ** (5 + max_fragment + 257);
        too_large[0..3].* = .{ @intFromEnum(content_type), 3, 3 };
        std.mem.writeInt(u16, too_large[3..5], @intCast(max + 1), .big);
        try testing.expectError(error.FragmentTooLarge, record.decodePlaintext(too_large[0 .. 5 + max + 1]));
    }
}

test "RFC 8446 §5.1: legacy_record_version is ignored on receipt" {
    for ([_][2]u8{ .{ 3, 3 }, .{ 3, 1 }, .{ 3, 4 }, .{ 0, 0 }, .{ 0xff, 0xff } }) |version| {
        const view = try record.decodePlaintext(&.{ 22, version[0], version[1], 0, 1, 0xAB });
        try testing.expectEqual(record.ContentType.handshake, view.content_type);
        try testing.expectEqualSlices(u8, &.{0xAB}, view.fragment);
        try testing.expectEqual(std.mem.readInt(u16, &version, .big), @intFromEnum(view.legacy_version));
    }
}

test "RFC 8446 §5.4: 2^14 bytes of content fit in one record, more do not" {
    const a = testing.allocator;
    const content = [_]u8{0x41} ** (max_fragment + 1);
    const full = try record.packInnerPlaintext(a, .application_data, content[0..max_fragment], 0);
    defer a.free(full);
    try testing.expectEqual(@as(usize, max_fragment), (try record.unpackInnerPlaintext(full)).content.len);

    // The type byte and the padding count towards 2^14 + 1.
    try testing.expectError(error.FragmentTooLarge, record.packInnerPlaintext(a, .application_data, content[0..max_fragment], 1));
    try testing.expectError(error.FragmentTooLarge, record.packInnerPlaintext(a, .application_data, &content, 0));

    var too_large = [_]u8{0x41} ** (max_fragment + 2);
    too_large[max_fragment + 1] = 23;
    try testing.expectError(error.FragmentTooLarge, record.unpackInnerPlaintext(&too_large));
    too_large[1] = 23;
    @memset(too_large[2..], 0); // short content, too much padding
    try testing.expectError(error.FragmentTooLarge, record.unpackInnerPlaintext(&too_large));
}

test "RFC 8446 §5: only alert, handshake and application data are ever protected" {
    const a = testing.allocator;
    for ([_]record.ContentType{ .alert, .handshake, .application_data }) |content_type| {
        const inner = try record.packInnerPlaintext(a, content_type, "x", 2);
        defer a.free(inner);
        try testing.expectEqual(content_type, (try record.unpackInnerPlaintext(inner)).content_type);
    }
    for ([_]record.ContentType{ .invalid, .change_cipher_spec, .heartbeat }) |content_type| {
        try testing.expectError(error.InvalidContentType, record.packInnerPlaintext(a, content_type, "x", 0));
    }
    for ([_]u8{ 19, 20, 24, 255 }) |byte| {
        try testing.expectError(error.InvalidContentType, record.unpackInnerPlaintext(&.{ 'x', byte, 0 }));
    }
}

const aead_suites = [_]struct { suite: record.CipherSuite, key_len: usize }{
    .{ .suite = .TLS_AES_128_GCM_SHA256, .key_len = 16 },
    .{ .suite = .TLS_AES_256_GCM_SHA384, .key_len = 32 },
    .{ .suite = .TLS_CHACHA20_POLY1305_SHA256, .key_len = 32 },
};

/// The key can no longer be used, not even to open `sealed`, a valid record.
fn expectExhausted(cipher: *record.AeadCipher, seq: u64, sealed: []const u8) !void {
    const a = testing.allocator;
    var out = [_]u8{0xAA} ** 64;
    try testing.expectError(error.AeadLimitExceeded, cipher.seal(a, seq + 1, "", "data"));
    try testing.expectError(error.AeadLimitExceeded, cipher.sealBuf(&out, seq + 1, "", "data"));
    try testing.expectError(error.AeadLimitExceeded, cipher.open(a, seq, "", sealed));
    try testing.expectError(error.AeadLimitExceeded, cipher.openBuf(&out, seq, "", sealed));
    try testing.expectEqualSlices(u8, &([_]u8{0xAA} ** 64), &out);
}

test "RFC 8446 §5.2: a wiped cipher neither seals nor opens until it gets a new key" {
    const a = testing.allocator;
    const key = [_]u8{0x11} ** 32;
    const iv = [_]u8{0x22} ** 12;
    for (aead_suites) |case| {
        if (fips and case.suite == .TLS_CHACHA20_POLY1305_SHA256) continue;
        // What a cipher whose key is all zeros would open.
        var zero = try record.AeadCipher.init(case.suite, ([_]u8{0} ** 32)[0..case.key_len], &([_]u8{0} ** 12), null);
        defer zero.wipe();
        const under_zero_key = try zero.seal(a, 0, "", "data");
        defer a.free(under_zero_key);

        var cipher = try record.AeadCipher.init(case.suite, key[0..case.key_len], &iv, null);
        cipher.wipe();
        try expectExhausted(&cipher, 0, under_zero_key);

        try cipher.initInPlace(case.suite, key[0..case.key_len], &iv, null);
        defer cipher.wipe();
        a.free(try cipher.seal(a, 0, "", "data"));
    }
}

test "RFC 8446 §5.5: past the integrity limit a key neither seals nor opens" {
    const a = testing.allocator;
    const key = [_]u8{0x11} ** 32;
    const iv = [_]u8{0x22} ** 12;
    for (aead_suites) |case| {
        if (fips and case.suite == .TLS_CHACHA20_POLY1305_SHA256) continue;
        var cipher = try record.AeadCipher.init(case.suite, key[0..case.key_len], &iv, .{ .confidentiality = 0, .integrity = 2 });
        defer cipher.wipe();
        const sealed = try cipher.seal(a, 0, "", "data");
        defer a.free(sealed);
        const forged = [_]u8{0} ** 20;
        for (0..2) |_| try testing.expectError(error.AuthenticationFailed, cipher.open(a, 0, "", &forged));
        a.free(try cipher.open(a, 0, "", sealed)); // at the limit, not past it
        try testing.expectError(error.AeadLimitExceeded, cipher.open(a, 0, "", &forged));
        try expectExhausted(&cipher, 0, sealed);
    }
}
