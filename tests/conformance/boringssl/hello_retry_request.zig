//! HelloRetryRequest Conformance Tests
//!
//! This test suite validates the HelloRetryRequest (HRR) implementation against
//! RFC 8446 §4.1.4 requirements and BoringSSL behavior.
//!
//! ## RFC 8446 §4.1.4: HelloRetryRequest
//!
//! HelloRetryRequest is NOT a separate message type. It's a ServerHello with:
//! - Special random value: SHA-256("HelloRetryRequest")
//! - MUST include `supported_versions` extension
//! - MUST include one of: `key_share`, `cookie`, or `pre_shared_key`
//! - Cookie extension prevents DoS attacks
//!
//! ## Test Coverage
//!
//! 1. HRR detection via special random value
//! 2. Downgrade sentinels
//! 3. Cookie extension encoding/decoding
//!
//! The transcript after an HRR: tests/rfc8446/section_4_4_1_transcript.zig. How
//! client and server act on one: tests/context_hrr_tests.zig.

const std = @import("std");
const testing = std.testing;
const tls13_full = @import("tls13_full");
const tls13 = @import("tls13");

// ============================================================================
// Test 1: HRR Random Value Detection
// ============================================================================

test "HRR: random value detection (RFC 8446 §4.1.4)" {
    // RFC 8446 §4.1.4: HelloRetryRequest uses special random value
    // SHA-256("HelloRetryRequest")

    const hrr_random = tls13_full.HELLO_RETRY_REQUEST_RANDOM;

    // Verify the constant matches RFC specification
    // SHA-256("HelloRetryRequest") = cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c
    const expected: [32]u8 = .{
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
        0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
        0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
        0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    };

    try testing.expectEqualSlices(u8, &expected, &hrr_random);

    // Verify isHelloRetryRequest() correctly detects HRR
    try testing.expect(tls13_full.isHelloRetryRequest(hrr_random));

    // Verify normal ServerHello random is NOT detected as HRR
    var normal_random: [32]u8 = undefined;
    std.testing.io.random(&normal_random);
    // Ensure it's different from HRR random
    if (std.mem.eql(u8, &normal_random, &hrr_random)) {
        normal_random[0] ^= 0xFF; // Flip bits to make it different
    }
    try testing.expect(!tls13_full.isHelloRetryRequest(normal_random));
}

// ============================================================================
// Test 2: Downgrade Sentinel Detection
// ============================================================================

test "HRR: downgrade sentinel detection (RFC 8446 §4.1.3)" {
    // RFC 8446 §4.1.3: ServerHello.random contains sentinel for downgrade protection

    // TLS 1.2 downgrade sentinel (last 8 bytes)
    const tls12_sentinel: [8]u8 = .{
        0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01,
    };

    // TLS 1.1 or below downgrade sentinel
    const tls11_sentinel: [8]u8 = .{
        0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00,
    };

    // Create random with TLS 1.2 sentinel
    var random_tls12: [32]u8 = undefined;
    std.testing.io.random(&random_tls12);
    @memcpy(random_tls12[24..32], &tls12_sentinel);

    try testing.expect(tls13_full.containsDowngradeSentinel(random_tls12));

    // Create random with TLS 1.1 sentinel
    var random_tls11: [32]u8 = undefined;
    std.testing.io.random(&random_tls11);
    @memcpy(random_tls11[24..32], &tls11_sentinel);

    try testing.expect(tls13_full.containsDowngradeSentinel(random_tls11));

    // Normal random should not contain sentinel
    var normal_random: [32]u8 = undefined;
    std.testing.io.random(&normal_random);
    // Ensure last 8 bytes don't match sentinels
    if (std.mem.eql(u8, normal_random[24..32], &tls12_sentinel) or
        std.mem.eql(u8, normal_random[24..32], &tls11_sentinel))
    {
        normal_random[24] ^= 0xFF; // Make it different
    }

    try testing.expect(!tls13_full.containsDowngradeSentinel(normal_random));
}

// ============================================================================
// Test 3: Cookie Extension Encoding/Decoding
// ============================================================================

test "HRR: cookie extension round-trip" {
    // RFC 8446 §4.2.2: Cookie extension format

    const cookie_mod = @import("tls13").cookie_mod;

    // Test cookie encoding
    const test_cookie = "test_cookie_data_123";
    const encoded = try cookie_mod.encodeCookie(testing.allocator, test_cookie);
    defer testing.allocator.free(encoded);

    // Verify encoding format: uint16 length + opaque cookie
    try testing.expectEqual(@as(usize, 2 + test_cookie.len), encoded.len);

    const encoded_len = std.mem.readInt(u16, encoded[0..2], .big);
    try testing.expectEqual(@as(u16, test_cookie.len), encoded_len);
    try testing.expectEqualSlices(u8, test_cookie, encoded[2..]);

    // Test cookie decoding
    const decoded = try cookie_mod.parseCookie(encoded);
    try testing.expectEqualSlices(u8, test_cookie, decoded);
}

test "HRR: cookie extension empty cookie" {
    const cookie_mod = @import("tls13").cookie_mod;

    // Empty cookie is invalid per RFC 8446 §4.2.2
    const empty_cookie = "";

    // Encoding should fail
    const result = cookie_mod.encodeCookie(testing.allocator, empty_cookie);
    try testing.expectError(error.EmptyCookie, result);

    // Parsing empty cookie should also fail
    const empty_wire: [2]u8 = .{ 0x00, 0x00 }; // Length = 0
    const parse_result = cookie_mod.parseCookie(&empty_wire);
    try testing.expectError(error.EmptyCookie, parse_result);
}

test "HRR: cookie extension maximum size" {
    const cookie_mod = @import("tls13").cookie_mod;

    // RFC 8446 §4.2.2: cookie<1..2^16-1>
    // Test with a large but reasonable cookie size
    // (65535 bytes would cause u16 overflow in length calculations)
    const large_cookie_size = 16384; // 16 KB
    const large_cookie = try testing.allocator.alloc(u8, large_cookie_size);
    defer testing.allocator.free(large_cookie);
    @memset(large_cookie, 0xAB);

    const encoded = try cookie_mod.encodeCookie(testing.allocator, large_cookie);
    defer testing.allocator.free(encoded);

    try testing.expectEqual(@as(usize, 2 + large_cookie_size), encoded.len);

    const decoded = try cookie_mod.parseCookie(encoded);
    try testing.expectEqualSlices(u8, large_cookie, decoded);
}

test "HRR: cookie extension malformed (truncated)" {
    const cookie_mod = @import("tls13").cookie_mod;

    // Truncated cookie (length says 10 bytes, but only 5 provided)
    const truncated: [7]u8 = .{
        0x00, 0x0A, // Length = 10
        0x01, 0x02, 0x03, 0x04, 0x05, // Only 5 bytes
    };

    const result = cookie_mod.parseCookie(&truncated);
    try testing.expectError(error.Truncated, result);
}

test "HRR: cookie extension malformed (no length)" {
    const cookie_mod = @import("tls13").cookie_mod;

    // Cookie with only 1 byte (need at least 2 for length)
    const no_length: [1]u8 = .{0x00};

    const result = cookie_mod.parseCookie(&no_length);
    try testing.expectError(error.TooShort, result);
}
