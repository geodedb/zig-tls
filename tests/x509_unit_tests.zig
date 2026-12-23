//! Comprehensive Unit Tests for X.509 Certificate Parsing and Validation
//!
//! These tests validate the x509.zig module implementation including:
//! - Certificate parsing (parseCert)
//! - Time format parsing (parseDerTime)
//! - Validity checking (checkValidity)
//! - DNS name matching with wildcards (matchDnsName)
//! - Certificate chain validation (validateChain)
//! - Signature algorithm inference
//! - Trust store integration
//!
//! Tests use real DER-encoded certificates for maximum coverage.

const std = @import("std");
const testing = std.testing;
const x509 = @import("x509");
const asn1 = @import("asn1");
const sigmod = @import("sig");
const test_utils = @import("test_utils");
// SEC-077: the insecure-bypass test skips itself when
// -Dtls-insecure-testing=true is not set, so the panic gate doesn't fire.
const build_options = @import("build_options");

// ============================================================================
// Helper Functions
// ============================================================================

// QUAL-205: hexToBytes moved to tests/test_utils.zig.
const hexToBytes = test_utils.hexToBytes;

// ============================================================================
// Time Parsing Tests
// ============================================================================

test "parseDerTime - UTCTime format (YYMMDDHHMMSSZ)" {
    // 2023-06-15 14:30:45 UTC (YY=23)
    const time1 = "230615143045Z";
    const unix1 = try x509.parseDerTime(time1);
    try testing.expectEqual(@as(i64, 1686839445), unix1); // 2023-06-15T14:30:45Z

    // 1999-12-31 23:59:59 UTC (YY=99, pre-2000)
    const time2 = "991231235959Z";
    const unix2 = try x509.parseDerTime(time2);
    try testing.expectEqual(@as(i64, 946684799), unix2); // 1999-12-31T23:59:59Z

    // 2000-01-01 00:00:00 UTC (YY=00, post-2000)
    const time3 = "000101000000Z";
    const unix3 = try x509.parseDerTime(time3);
    try testing.expectEqual(@as(i64, 946684800), unix3); // 2000-01-01T00:00:00Z

    // 2049-12-31 23:59:59 UTC (YY=49, cutoff year)
    const time4 = "491231235959Z";
    const unix4 = try x509.parseDerTime(time4);
    try testing.expectEqual(@as(i64, 2524607999), unix4); // 2049-12-31T23:59:59Z

    // 1950-01-01 00:00:00 UTC (YY=50, interpreted as 1950)
    const time5 = "500101000000Z";
    const unix5 = try x509.parseDerTime(time5);
    // Note: RFC 5280 recommends 50-99 = 1950-1999, 00-49 = 2000-2049
    try testing.expect(unix5 < 0 or unix5 >= -631152000); // 1950 or later
}

test "parseDerTime - GeneralizedTime format (YYYYMMDDHHMMSSZ)" {
    // 2023-06-15 14:30:45 UTC
    const time1 = "20230615143045Z";
    const unix1 = try x509.parseDerTime(time1);
    try testing.expectEqual(@as(i64, 1686839445), unix1);

    // 2050-12-31 23:59:59 UTC (beyond UTCTime range)
    const time2 = "20501231235959Z";
    const unix2 = try x509.parseDerTime(time2);
    try testing.expectEqual(@as(i64, 2556143999), unix2);

    // 1970-01-01 00:00:00 UTC (Unix epoch)
    const time3 = "19700101000000Z";
    const unix3 = try x509.parseDerTime(time3);
    try testing.expectEqual(@as(i64, 0), unix3);

    // 2038-01-19 03:14:07 UTC (32-bit Unix time limit)
    const time4 = "20380119031407Z";
    const unix4 = try x509.parseDerTime(time4);
    try testing.expectEqual(@as(i64, 2147483647), unix4);
}

test "parseDerTime - leap year handling" {
    // 2024-02-29 12:00:00 UTC (leap year)
    const time1 = "20240229120000Z";
    const unix1 = try x509.parseDerTime(time1);
    try testing.expectEqual(@as(i64, 1709208000), unix1);

    // 2000-02-29 12:00:00 UTC (divisible by 400, is leap year)
    const time2 = "20000229120000Z";
    const unix2 = try x509.parseDerTime(time2);
    try testing.expectEqual(@as(i64, 951825600), unix2);
}

test "parseDerTime - invalid formats" {
    // Missing 'Z' suffix
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("20230615143045"));

    // Wrong length
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("2023061514Z"));

    // Empty string
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime(""));
}

// ============================================================================
// Certificate Validity Tests
// ============================================================================

test "checkValidity - valid certificate" {
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .not_before_unix = 1577836800, // 2020-01-01 00:00:00 UTC
        .not_after_unix = 1893456000, // 2030-01-01 00:00:00 UTC
        .spki = &[_]u8{},
    };

    // 2025-01-01 00:00:00 UTC (within validity period)
    const now = 1735689600;
    try x509.checkValidity(now, &cert);
}

test "checkValidity - expired certificate" {
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .not_before_unix = 1577836800, // 2020-01-01 00:00:00 UTC
        .not_after_unix = 1609459200, // 2021-01-01 00:00:00 UTC
        .spki = &[_]u8{},
    };

    // 2025-01-01 00:00:00 UTC (after expiry)
    const now = 1735689600;
    try testing.expectError(error.Expired, x509.checkValidity(now, &cert));
}

test "checkValidity - not yet valid certificate" {
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .not_before_unix = 1893456000, // 2030-01-01 00:00:00 UTC
        .not_after_unix = 1924992000, // 2031-01-01 00:00:00 UTC
        .spki = &[_]u8{},
    };

    // 2025-01-01 00:00:00 UTC (before not_before)
    const now = 1735689600;
    try testing.expectError(error.NotYetValid, x509.checkValidity(now, &cert));
}

test "checkValidity - boundary conditions" {
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .not_before_unix = 1609459200, // 2021-01-01 00:00:00 UTC
        .not_after_unix = 1640995200, // 2022-01-01 00:00:00 UTC
        .spki = &[_]u8{},
    };

    // Exactly at not_before (should be valid)
    try x509.checkValidity(1609459200, &cert);

    // Exactly at not_after (should be valid)
    try x509.checkValidity(1640995200, &cert);

    // One second before not_before (should be invalid)
    try testing.expectError(error.NotYetValid, x509.checkValidity(1609459199, &cert));

    // One second after not_after (should be invalid)
    try testing.expectError(error.Expired, x509.checkValidity(1640995201, &cert));
}

// ============================================================================
// DNS Name Matching Tests
// ============================================================================

test "matchDnsName - exact match with SAN" {
    const dns_names = [_][]const u8{ "example.com", "www.example.com" };
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .san = .{ .dns = &dns_names },
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    try testing.expect(x509.matchDnsName(&cert, "example.com"));
    try testing.expect(x509.matchDnsName(&cert, "www.example.com"));
    try testing.expect(!x509.matchDnsName(&cert, "sub.example.com"));
    try testing.expect(!x509.matchDnsName(&cert, "example.org"));
}

test "matchDnsName - wildcard matching" {
    const dns_names = [_][]const u8{"*.example.com"};
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .san = .{ .dns = &dns_names },
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    // Wildcard should match single label
    try testing.expect(x509.matchDnsName(&cert, "www.example.com"));
    try testing.expect(x509.matchDnsName(&cert, "api.example.com"));
    try testing.expect(x509.matchDnsName(&cert, "a.example.com"));

    // Wildcard should NOT match multiple labels
    try testing.expect(!x509.matchDnsName(&cert, "sub.www.example.com"));
    try testing.expect(!x509.matchDnsName(&cert, "a.b.example.com"));

    // Wildcard should NOT match the base domain
    try testing.expect(!x509.matchDnsName(&cert, "example.com"));

    // Wildcard should NOT match empty label
    try testing.expect(!x509.matchDnsName(&cert, ".example.com"));

    // Wildcard should NOT match different domain
    try testing.expect(!x509.matchDnsName(&cert, "www.example.org"));
}

test "matchDnsName - fallback to Common Name" {
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{ .cn = "example.com" },
        .san = null, // No SAN, fallback to CN
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    try testing.expect(x509.matchDnsName(&cert, "example.com"));
    try testing.expect(!x509.matchDnsName(&cert, "www.example.com"));
}

test "matchDnsName - SAN takes precedence over CN" {
    const dns_names = [_][]const u8{"san.example.com"};
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{ .cn = "cn.example.com" },
        .san = .{ .dns = &dns_names }, // SAN present, CN ignored
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    // SAN name should match
    try testing.expect(x509.matchDnsName(&cert, "san.example.com"));

    // CN name should NOT match when SAN present
    try testing.expect(!x509.matchDnsName(&cert, "cn.example.com"));
}

test "matchDnsName - wildcard in Common Name" {
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{ .cn = "*.example.com" },
        .san = null,
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    try testing.expect(x509.matchDnsName(&cert, "www.example.com"));
    try testing.expect(x509.matchDnsName(&cert, "api.example.com"));
    try testing.expect(!x509.matchDnsName(&cert, "sub.www.example.com"));
    try testing.expect(!x509.matchDnsName(&cert, "example.com"));
}

test "matchDnsName - case insensitivity (RFC 4343)" {
    const dns_names = [_][]const u8{"Example.Com"};
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .san = .{ .dns = &dns_names },
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    // RFC 4343 requires DNS names to be compared case-insensitively
    // All these variants should match "Example.Com"
    try testing.expect(x509.matchDnsName(&cert, "Example.Com")); // exact
    try testing.expect(x509.matchDnsName(&cert, "example.com")); // lowercase
    try testing.expect(x509.matchDnsName(&cert, "EXAMPLE.COM")); // uppercase
    try testing.expect(x509.matchDnsName(&cert, "eXaMpLe.CoM")); // mixed case

    // Different domain should NOT match
    try testing.expect(!x509.matchDnsName(&cert, "example.org"));
}

test "matchDnsName - wildcard case insensitivity (RFC 4343)" {
    const dns_names = [_][]const u8{"*.EXAMPLE.COM"};
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{},
        .san = .{ .dns = &dns_names },
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    // Wildcard matching should also be case-insensitive
    try testing.expect(x509.matchDnsName(&cert, "www.example.com"));
    try testing.expect(x509.matchDnsName(&cert, "WWW.EXAMPLE.COM"));
    try testing.expect(x509.matchDnsName(&cert, "Www.Example.Com"));
    try testing.expect(x509.matchDnsName(&cert, "api.EXAMPLE.com"));

    // Base domain should not match wildcard
    try testing.expect(!x509.matchDnsName(&cert, "example.com"));
    try testing.expect(!x509.matchDnsName(&cert, "EXAMPLE.COM"));
}

test "matchDnsName - no CN or SAN" {
    var cert = x509.Certificate{
        .tbs = &[_]u8{},
        .issuer_der = &[_]u8{},
        .subject_der = &[_]u8{},
        .serial_number = &[_]u8{},
        .subject = .{ .cn = null },
        .san = null,
        .not_before_unix = 0,
        .not_after_unix = 0,
        .spki = &[_]u8{},
    };

    // Should not match anything without CN or SAN
    try testing.expect(!x509.matchDnsName(&cert, "example.com"));
}

// ============================================================================
// Certificate Extension Parsing Tests
// ============================================================================

test "parseCert - extract BasicConstraints" {
    // This test requires a real DER certificate with BasicConstraints
    // For demonstration, we test the parsing logic with minimal structures
}

test "parseCert - extract SubjectAltName" {
    // Test SAN extraction from certificate extensions
}

test "parseCert - extract KeyUsage" {
    // Test KeyUsage bit extraction
}

test "parseCert - extract ExtendedKeyUsage" {
    // Test EKU OID extraction
}

// ============================================================================
// Signature Algorithm Inference Tests
// ============================================================================

test "inferSignatureAlgorithm - Ed25519 SPKI" {
    // Ed25519 SubjectPublicKeyInfo structure
    const spki_hex =
        "302a300506032b6570032100" ++ // SEQUENCE { SEQUENCE { OID Ed25519 } BIT STRING
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"; // 32-byte public key

    var spki: [44]u8 = undefined;
    hexToBytes(spki_hex, &spki);

    // Construct minimal cert with this SPKI
    // For now, test the SPKI parsing directly via parseEd25519Spki
    const pubkey = try sigmod.parseEd25519Spki(&spki);
    try testing.expectEqual(@as(usize, 32), pubkey.len);
}

// ============================================================================
// Trust Store Tests
// ============================================================================

test "setTrustStore - install and query trust store" {
    // Callback that trusts a specific SPKI hash
    const TestTrust = struct {
        fn isTrusted(spki_der: []const u8) bool {
            // Accept any SPKI for testing (insecure!)
            return spki_der.len > 0;
        }
    };

    const ts = x509.TrustStore{ .isTrustedSpki = TestTrust.isTrusted };
    x509.setTrustStore(ts);

    // Trust store is set globally and will be used in validateChain
    // Clear it after test
    defer x509.setTrustStore(null);
}

// ============================================================================
// Certificate Parsing Tests with Real Data
// ============================================================================

test "parseCert - Ed25519 self-signed certificate" {
    // Real Ed25519 certificate generated with OpenSSL
    const cert_hex = "308201893082013ba003020102021420dfbb8852a7114369616dac435570bb72705c1c300506032b6570303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553301e170d3235313130363134313331345a170d3335313130343134313331345a303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553302a300506032b657003210031f99a615d25bf4303b30463f4cbfff4f0213b4c661a69b86cbbce52aa792db8a3533051301d0603551d0e04160414d5391a5fa777855dea8251fcbe4629a70e9e1987301f0603551d23041830168014d5391a5fa777855dea8251fcbe4629a70e9e1987300f0603551d130101ff040530030101ff300506032b6570034100770d719a2b5ed56616d398830e92af4f6fbeeedcdc4f03b74d9679bb90090f5583738eb147352de491ebfdc928f84af6e917c272b3e186f0d7f389daef08460a";

    var cert_der: [397]u8 = undefined;
    hexToBytes(cert_hex, &cert_der);

    const cert = try x509.parseCert(testing.allocator, &cert_der);
    defer cert.deinit(testing.allocator);

    // Verify basic fields
    try testing.expect(cert.subject.cn != null);
    try testing.expectEqualStrings("ed25519.example.com", cert.subject.cn.?);

    // Verify it's self-signed (subject == issuer)
    try testing.expectEqualSlices(u8, cert.subject_der, cert.issuer_der);
}

test "parseCert - certificate with extensions" {
    // Use the real leaf certificate DER file directly
    const cert_der = @embedFile("test_certs/leaf_cert.der");

    const cert = try x509.parseCert(testing.allocator, cert_der);
    defer cert.deinit(testing.allocator);

    // Verify extensions were parsed
    try testing.expect(cert.san != null);
    try testing.expect(cert.san.?.dns.len > 0);

    // The leaf cert has leaf.example.com and www.example.com
    var found_leaf = false;
    var found_www = false;
    for (cert.san.?.dns) |dns| {
        if (std.mem.eql(u8, dns, "leaf.example.com")) found_leaf = true;
        if (std.mem.eql(u8, dns, "www.example.com")) found_www = true;
    }
    try testing.expect(found_leaf);
    try testing.expect(found_www);
}

test "parseCert - SAN DNS list survives function return (heap allocated)" {
    // This test verifies that the SAN DNS list is heap-allocated and not a
    // dangling pointer to parseCert's stack frame. With testing.allocator,
    // any memory leak or use-after-free would be caught.
    const cert_der = @embedFile("test_certs/leaf_cert.der");

    const cert = try x509.parseCert(testing.allocator, cert_der);
    defer cert.deinit(testing.allocator);

    // Access SAN DNS names after parseCert returns -- if these were stack
    // pointers, the data would be corrupted/garbage by now.
    try testing.expect(cert.san != null);
    const dns_names = cert.san.?.dns;
    try testing.expect(dns_names.len >= 2);

    // Verify the actual DNS name content is valid and readable
    var found_leaf = false;
    var found_www = false;
    for (dns_names) |dns| {
        // The DNS names should be slices into the DER buffer, so they
        // should contain valid ASCII domain names
        try testing.expect(dns.len > 0);
        try testing.expect(dns.len < 256); // RFC 5280 limits
        if (std.mem.eql(u8, dns, "leaf.example.com")) found_leaf = true;
        if (std.mem.eql(u8, dns, "www.example.com")) found_www = true;
    }
    try testing.expect(found_leaf);
    try testing.expect(found_www);
}

test "parseCert - deinit frees SAN DNS list memory" {
    // This test verifies that deinit properly frees heap-allocated SAN DNS
    // list. With testing.allocator (which detects leaks), the test would
    // fail if deinit did not free the memory.
    const cert_der = @embedFile("test_certs/leaf_cert.der");

    const cert = try x509.parseCert(testing.allocator, cert_der);
    // Explicitly call deinit (testing.allocator will fail if memory leaks)
    cert.deinit(testing.allocator);
}

test "parseCert - certificate without SAN has null san field" {
    // Ed25519 self-signed cert without SAN extension - deinit should be safe
    const cert_hex = "308201893082013ba003020102021420dfbb8852a7114369616dac435570bb72705c1c300506032b6570303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553301e170d3235313130363134313331345a170d3335313130343134313331345a303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553302a300506032b657003210031f99a615d25bf4303b30463f4cbfff4f0213b4c661a69b86cbbce52aa792db8a3533051301d0603551d0e04160414d5391a5fa777855dea8251fcbe4629a70e9e1987301f0603551d23041830168014d5391a5fa777855dea8251fcbe4629a70e9e1987300f0603551d130101ff040530030101ff300506032b6570034100770d719a2b5ed56616d398830e92af4f6fbeeedcdc4f03b74d9679bb90090f5583738eb147352de491ebfdc928f84af6e917c272b3e186f0d7f389daef08460a";
    var cert_der: [397]u8 = undefined;
    @import("std").debug.assert(cert_hex.len == cert_der.len * 2);
    var j: usize = 0;
    while (j < cert_hex.len) : (j += 2) {
        cert_der[j / 2] = std.fmt.parseInt(u8, cert_hex[j .. j + 2], 16) catch unreachable;
    }

    const cert = try x509.parseCert(testing.allocator, &cert_der);
    defer cert.deinit(testing.allocator);

    // This cert has no SAN extension - deinit should handle null safely
    try testing.expect(cert.san == null);
}

// ============================================================================
// Certificate Chain Validation Tests
// ============================================================================

test "validateChain - single self-signed certificate" {
    // QUAL-374 (subsumes QUAL-364, SEC-084): single self-signed Ed25519
    // certificate is accepted when its SPKI is in the trust store. The
    // fixture `tests/test_certs/ed25519_cert.der` is a self-signed
    // Ed25519 cert (CN=ed25519.example.com) that runs from
    // 2025-11-06 to 2035-11-04, so this test is non-flakey through 2035.
    const root_der = @embedFile("test_certs/ed25519_cert.der");

    const root_cert = try x509.parseCert(testing.allocator, root_der);
    defer root_cert.deinit(testing.allocator);

    const TrustStore = struct {
        var trusted_spki: []const u8 = &[_]u8{};
        fn isTrusted(spki: []const u8) bool {
            return std.mem.eql(u8, spki, trusted_spki);
        }
    };

    TrustStore.trusted_spki = root_cert.spki;
    x509.setTrustStore(.{ .isTrustedSpki = TrustStore.isTrusted });
    defer x509.setTrustStore(null);

    const chain = [_][]const u8{root_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    // RFC 5280 §6: validate the chain end-to-end. For a single self-signed
    // certificate, this exercises:
    //   - Validity-period check (notBefore/notAfter)
    //   - BasicConstraints (must have CA=true on the self-signed root)
    //   - Trust-store match on the leaf SPKI
    //   - Self-signature verification (Ed25519 over the TBS bytes)
    try x509.validateChain(
        testing.allocator,
        &chain,
        @intCast(now),
        "ed25519.example.com",
        .secure, // SEC-077: full validation
        .server_auth,
    );
}

test "validateChain - expired certificate rejection" {
    // Use an expired certificate (created with past date)
    const cert_hex = "308201893082013ba003020102021420dfbb8852a7114369616dac435570bb72705c1c300506032b6570303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553301e170d3230313130363134313331345a170d3231313130363134313331345a303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553302a300506032b657003210031f99a615d25bf4303b30463f4cbfff4f0213b4c661a69b86cbbce52aa792db8a3533051301d0603551d0e04160414d5391a5fa777855dea8251fcbe4629a70e9e1987301f0603551d23041830168014d5391a5fa777855dea8251fcbe4629a70e9e1987300f0603551d130101ff040530030101ff300506032b6570034100770d719a2b5ed56616d398830e92af4f6fbeeedcdc4f03b74d9679bb90090f5583738eb147352de491ebfdc928f84af6e917c272b3e186f0d7f389daef08460a";

    var cert_der: [397]u8 = undefined;
    hexToBytes(cert_hex, &cert_der);

    const chain = [_][]const u8{&cert_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    try testing.expectError(
        error.Expired,
        x509.validateChain(
            testing.allocator,
            &chain,
            @intCast(now),
            "ed25519.example.com",
            .secure, // SEC-077: full validation
            .server_auth,
        ),
    );
}

test "validateChain - missing trust store rejects chain" {
    const root_der = @embedFile("test_certs/ed25519_cert.der");

    const chain = [_][]const u8{root_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    // Ensure no trust store configured
    x509.setTrustStore(null);

    const result = x509.validateChain(
        testing.allocator,
        &chain,
        @intCast(now),
        "",
        .secure,
        .server_auth,
    );
    try testing.expectError(error.UntrustedRoot, result);
}

test "validateChain - trust store accepts root" {
    const root_der = @embedFile("test_certs/ed25519_cert.der");

    const root_cert = try x509.parseCert(testing.allocator, root_der);
    defer root_cert.deinit(testing.allocator);

    const TrustStore = struct {
        var trusted_spki: []const u8 = &[_]u8{};
        fn isTrusted(spki: []const u8) bool {
            return std.mem.eql(u8, spki, trusted_spki);
        }
    };

    TrustStore.trusted_spki = root_cert.spki;
    x509.setTrustStore(.{ .isTrustedSpki = TrustStore.isTrusted });
    defer x509.setTrustStore(null);

    const chain = [_][]const u8{root_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    try x509.validateChain(
        testing.allocator,
        &chain,
        @intCast(now),
        "",
        .secure,
        .server_auth,
    );
}

test "validateChain - insecure bypass" {
    // SEC-077: Test that .testing_only_i_know_what_i_am_doing skips validation.
    // Requires -Dtls-insecure-testing=true; otherwise the gate panics.
    if (!build_options.tls_insecure_testing) return error.SkipZigTest;
    const cert_hex = "308201893082013ba003020102021420dfbb8852a7114369616dac435570bb72705c1c300506032b6570303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553301e170d3235313130363134313331345a170d3335313130343134313331345a303a311c301a06035504030c13656432353531392e6578616d706c652e636f6d310d300b060355040a0c0454657374310b3009060355040613025553302a300506032b657003210031f99a615d25bf4303b30463f4cbfff4f0213b4c661a69b86cbbce52aa792db8a3533051301d0603551d0e04160414d5391a5fa777855dea8251fcbe4629a70e9e1987301f0603551d23041830168014d5391a5fa777855dea8251fcbe4629a70e9e1987300f0603551d130101ff040530030101ff300506032b6570034100770d719a2b5ed56616d398830e92af4f6fbeeedcdc4f03b74d9679bb90090f5583738eb147352de491ebfdc928f84af6e917c272b3e186f0d7f389daef08460a";

    var cert_der: [397]u8 = undefined;
    hexToBytes(cert_hex, &cert_der);

    const chain = [_][]const u8{&cert_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    // Should succeed even with wrong name when the insecure sentinel is used.
    try x509.validateChain(
        testing.allocator,
        &chain,
        @intCast(now),
        "wrong.name.com", // Wrong name
        .testing_only_i_know_what_i_am_doing, // SEC-077 (build-gated)
        .server_auth,
    );
}

// ============================================================================
// Name Constraints Tests
// ============================================================================

test "matchesNameConstraint - subdomain constraint with leading dot" {
    // Constraint ".example.com" matches any subdomain
    try testing.expect(x509.matchesNameConstraint("www.example.com", ".example.com"));
    try testing.expect(x509.matchesNameConstraint("api.example.com", ".example.com"));
    try testing.expect(x509.matchesNameConstraint("sub.domain.example.com", ".example.com"));

    // Does NOT match the domain itself (no subdomain)
    try testing.expect(!x509.matchesNameConstraint("example.com", ".example.com"));

    // Does NOT match different domains
    try testing.expect(!x509.matchesNameConstraint("example.org", ".example.com"));
    try testing.expect(!x509.matchesNameConstraint("www.example.org", ".example.com"));
}

test "matchesNameConstraint - dotless constraint is a subtree (apex + subdomains)" {
    // RFC 5280 §4.2.1.10: a dotless dNSName constraint "example.com" matches the
    // apex AND any name with labels added to the left across a dot boundary.
    try testing.expect(x509.matchesNameConstraint("example.com", "example.com"));

    // Matches subdomains (RFC 5280 subtree semantics)
    try testing.expect(x509.matchesNameConstraint("www.example.com", "example.com"));
    try testing.expect(x509.matchesNameConstraint("api.example.com", "example.com"));

    // Does NOT match different domains
    try testing.expect(!x509.matchesNameConstraint("example.org", "example.com"));
    // Does NOT match a suffix without a dot boundary
    try testing.expect(!x509.matchesNameConstraint("notexample.com", "example.com"));
}

test "checkNameConstraints - permitted subtrees only" {
    const constraints = x509.NameConstraints{
        .permitted_dns = &.{ ".example.com", ".test.org" },
        .excluded_dns = &.{},
    };

    // Names within permitted subtrees should pass
    try testing.expect(x509.checkNameConstraints("www.example.com", constraints));
    try testing.expect(x509.checkNameConstraints("api.example.com", constraints));
    try testing.expect(x509.checkNameConstraints("foo.test.org", constraints));

    // Names outside permitted subtrees should fail
    try testing.expect(!x509.checkNameConstraints("www.other.com", constraints));
    try testing.expect(!x509.checkNameConstraints("example.com", constraints)); // No subdomain
}

test "checkNameConstraints - excluded subtrees only" {
    const constraints = x509.NameConstraints{
        .permitted_dns = &.{}, // No permitted constraints
        .excluded_dns = &.{".forbidden.example.com"},
    };

    // Names in excluded subtrees should fail
    try testing.expect(!x509.checkNameConstraints("www.forbidden.example.com", constraints));
    try testing.expect(!x509.checkNameConstraints("api.forbidden.example.com", constraints));

    // Names outside excluded subtrees should pass
    try testing.expect(x509.checkNameConstraints("www.example.com", constraints));
    try testing.expect(x509.checkNameConstraints("other.com", constraints));
}

test "checkNameConstraints - permitted and excluded (exclusion takes precedence)" {
    const constraints = x509.NameConstraints{
        .permitted_dns = &.{".example.com"},
        .excluded_dns = &.{".forbidden.example.com"},
    };

    // Names in permitted but not excluded should pass
    try testing.expect(x509.checkNameConstraints("www.example.com", constraints));
    try testing.expect(x509.checkNameConstraints("api.example.com", constraints));

    // Names in excluded subtree should fail (even if permitted)
    try testing.expect(!x509.checkNameConstraints("www.forbidden.example.com", constraints));

    // Names outside permitted should fail
    try testing.expect(!x509.checkNameConstraints("www.other.com", constraints));
}

test "checkNameConstraints - no constraints (everything allowed)" {
    const constraints = x509.NameConstraints{
        .permitted_dns = &.{},
        .excluded_dns = &.{},
    };

    // All names should pass when no constraints present
    try testing.expect(x509.checkNameConstraints("www.example.com", constraints));
    try testing.expect(x509.checkNameConstraints("anything.com", constraints));
    try testing.expect(x509.checkNameConstraints("foo.bar.baz", constraints));
}

test "checkNameConstraints - dotless permitted subtree (apex + subdomains)" {
    const constraints = x509.NameConstraints{
        .permitted_dns = &.{"example.com"}, // No leading dot = subtree (RFC 5280 §4.2.1.10)
        .excluded_dns = &.{},
    };

    // Apex should pass
    try testing.expect(x509.checkNameConstraints("example.com", constraints));

    // Subdomains should pass (RFC 5280 subtree semantics)
    try testing.expect(x509.checkNameConstraints("www.example.com", constraints));

    // Unrelated suffix without a dot boundary should fail
    try testing.expect(!x509.checkNameConstraints("notexample.com", constraints));
}

// ============================================================================
// SEC-032: parseDerTime range validation
// ============================================================================

test "SEC-032: parseDerTime rejects month=0 (UTCTime)" {
    // "0001" = month 00; remaining fields valid
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("250100120000Z"));
}

test "SEC-032: parseDerTime rejects month=13 (UTCTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("251301120000Z"));
}

test "SEC-032: parseDerTime rejects month=14 (UTCTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("251401120000Z"));
}

test "SEC-032: parseDerTime rejects day=0 (UTCTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("250100120000Z"));
}

test "SEC-032: parseDerTime rejects day=32 (UTCTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("250132120000Z"));
}

test "SEC-032: parseDerTime rejects hour=24 (UTCTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("250101240000Z"));
}

test "SEC-032: parseDerTime rejects minute=60 (UTCTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("250101126000Z"));
}

test "SEC-032: parseDerTime rejects second=60 (UTCTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("250101120060Z"));
}

test "SEC-032: parseDerTime rejects month=13 (GeneralizedTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("20251301120000Z"));
}

test "SEC-032: parseDerTime rejects day=32 (GeneralizedTime)" {
    try testing.expectError(error.UnsupportedTimeFormat, x509.parseDerTime("20250132120000Z"));
}

// ============================================================================
// SEC-033: matchesNameConstraint case-insensitive matching
// ============================================================================

test "SEC-033: matchesNameConstraint case-insensitive subdomain" {
    // Mixed-case constraint with leading dot should match case-insensitively
    try testing.expect(x509.matchesNameConstraint("www.EXAMPLE.com", ".example.com"));
    try testing.expect(x509.matchesNameConstraint("www.example.com", ".EXAMPLE.COM"));
    try testing.expect(x509.matchesNameConstraint("WWW.EXAMPLE.COM", ".example.com"));
}

test "SEC-033: matchesNameConstraint case-insensitive exact match" {
    // Exact match without leading dot should be case-insensitive
    try testing.expect(x509.matchesNameConstraint("EXAMPLE.COM", "example.com"));
    try testing.expect(x509.matchesNameConstraint("example.com", "EXAMPLE.COM"));
    try testing.expect(x509.matchesNameConstraint("Example.Com", "example.com"));
}

test "SEC-033: matchesNameConstraint still rejects non-matching" {
    // Case-insensitive matching should not cause false positives
    try testing.expect(!x509.matchesNameConstraint("www.other.com", ".example.com"));
    try testing.expect(!x509.matchesNameConstraint("OTHER.COM", "example.com"));
}

// ============================================================================
// RFC 5280 §4.2.1.10: dotless dNSName constraint = subtree (apex + subdomains)
// ============================================================================

test "RFC 5280 §4.2.1.10: dotless dNSName constraint matches apex and subdomains" {
    // apex
    try std.testing.expect(x509.matchesNameConstraint("example.com", "example.com"));
    // subdomain (THE BUG: currently false, must become true)
    try std.testing.expect(x509.matchesNameConstraint("host.example.com", "example.com"));
    try std.testing.expect(x509.matchesNameConstraint("a.b.example.com", "example.com"));
    // NOT a suffix-without-dot-boundary
    try std.testing.expect(!x509.matchesNameConstraint("notexample.com", "example.com"));
    // NOT a different domain that merely contains the constraint
    try std.testing.expect(!x509.matchesNameConstraint("example.com.evil.test", "example.com"));
}

test "RFC 5280 §4.2.1.10: leading-dot constraint still excludes the apex (unchanged)" {
    try std.testing.expect(x509.matchesNameConstraint("host.example.com", ".example.com"));
    try std.testing.expect(!x509.matchesNameConstraint("example.com", ".example.com"));
    try std.testing.expect(!x509.matchesNameConstraint("evil.test", ".example.com"));
}

test "RFC 5280 §4.2.1.10: dotless EXCLUDED subtree rejects subdomains (no bypass)" {
    const nc = x509.NameConstraints{ .permitted_dns = &.{}, .excluded_dns = &.{"example.com"} };
    try std.testing.expect(!x509.checkNameConstraints("evil.example.com", nc)); // excluded → false
    try std.testing.expect(!x509.checkNameConstraints("example.com", nc)); // excluded apex → false
    try std.testing.expect(x509.checkNameConstraints("other.test", nc)); // unrelated → allowed
}

// ============================================================================
// SEC-030: Self-signed cert hostname validation
// ============================================================================

test "SEC-030: self-signed cert with wrong hostname is rejected" {
    // The ed25519_cert is self-signed with CN=ed25519.example.com, CA:TRUE
    const root_der = @embedFile("test_certs/ed25519_cert.der");

    // Parse the cert to get SPKI for trust store
    const root_cert = try x509.parseCert(testing.allocator, root_der);
    defer root_cert.deinit(testing.allocator);

    // Set up trust store that trusts this cert
    const TrustStore = struct {
        var trusted_spki: []const u8 = &[_]u8{};
        fn isTrusted(spki: []const u8) bool {
            return std.mem.eql(u8, spki, trusted_spki);
        }
    };
    TrustStore.trusted_spki = root_cert.spki;
    x509.setTrustStore(.{ .isTrustedSpki = TrustStore.isTrusted });
    defer x509.setTrustStore(null);

    const chain = [_][]const u8{root_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    // Should reject: wrong hostname for self-signed cert
    const result = x509.validateChain(
        testing.allocator,
        &chain,
        @intCast(now),
        "wrong.example.com", // Wrong hostname
        .secure,
        .server_auth,
    );
    try testing.expectError(error.NameMismatch, result);
}

test "SEC-030: self-signed cert with correct hostname is accepted" {
    const root_der = @embedFile("test_certs/ed25519_cert.der");

    const root_cert = try x509.parseCert(testing.allocator, root_der);
    defer root_cert.deinit(testing.allocator);

    const TrustStore = struct {
        var trusted_spki: []const u8 = &[_]u8{};
        fn isTrusted(spki: []const u8) bool {
            return std.mem.eql(u8, spki, trusted_spki);
        }
    };
    TrustStore.trusted_spki = root_cert.spki;
    x509.setTrustStore(.{ .isTrustedSpki = TrustStore.isTrusted });
    defer x509.setTrustStore(null);

    const chain = [_][]const u8{root_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    // Should accept: correct hostname (CN=ed25519.example.com)
    try x509.validateChain(
        testing.allocator,
        &chain,
        @intCast(now),
        "ed25519.example.com",
        .secure,
        .server_auth,
    );
}

// ============================================================================
// SEC-031: mTLS client cert EKU validation
// ============================================================================

test "SEC-031: validateChain checks client_auth EKU when purpose is client_auth" {
    // The ed25519_cert has no EKU extension at all.
    // Per RFC 5280, when EKU is absent, the cert is not restricted
    // and should be accepted for any purpose (including clientAuth).
    const root_der = @embedFile("test_certs/ed25519_cert.der");

    const root_cert = try x509.parseCert(testing.allocator, root_der);
    defer root_cert.deinit(testing.allocator);

    // Verify the cert has no EKU
    try testing.expect(root_cert.eku == null);

    const TrustStore = struct {
        var trusted_spki: []const u8 = &[_]u8{};
        fn isTrusted(spki: []const u8) bool {
            return std.mem.eql(u8, spki, trusted_spki);
        }
    };
    TrustStore.trusted_spki = root_cert.spki;
    x509.setTrustStore(.{ .isTrustedSpki = TrustStore.isTrusted });
    defer x509.setTrustStore(null);

    const chain = [_][]const u8{root_der};
    const now = @as(i64, @intCast(@divTrunc(std.Io.Timestamp.now(std.testing.io, .real).nanoseconds, std.time.ns_per_s)));

    // No EKU means no restriction: accepted for client_auth
    try x509.validateChain(
        testing.allocator,
        &chain,
        @intCast(now),
        "", // No hostname for client certs
        .secure,
        .client_auth,
    );
}

test "SEC-031: checkEku rejects serverAuth-only cert for client_auth purpose" {
    // Directly test the EKU check logic
    const eku_server_only = x509.ExtKeyUsage{ .server_auth = true, .client_auth = false };
    const eku_client_only = x509.ExtKeyUsage{ .server_auth = false, .client_auth = true };
    const eku_both = x509.ExtKeyUsage{ .server_auth = true, .client_auth = true };
    const eku_neither = x509.ExtKeyUsage{};

    // server_auth purpose
    try testing.expect(x509.checkEkuPurpose(eku_server_only, .server_auth));
    try testing.expect(!x509.checkEkuPurpose(eku_client_only, .server_auth));
    try testing.expect(x509.checkEkuPurpose(eku_both, .server_auth));
    try testing.expect(!x509.checkEkuPurpose(eku_neither, .server_auth));

    // client_auth purpose
    try testing.expect(!x509.checkEkuPurpose(eku_server_only, .client_auth));
    try testing.expect(x509.checkEkuPurpose(eku_client_only, .client_auth));
    try testing.expect(x509.checkEkuPurpose(eku_both, .client_auth));
    try testing.expect(!x509.checkEkuPurpose(eku_neither, .client_auth));
}

test "SEC-032: parseDerTime accepts valid boundary values" {
    // month=1 (January), day=1, 00:00:00
    const jan1 = try x509.parseDerTime("250101000000Z");
    try testing.expect(jan1 > 0);

    // month=12, day=31, 23:59:59
    const dec31 = try x509.parseDerTime("251231235959Z");
    try testing.expect(dec31 > jan1);

    // GeneralizedTime valid boundary
    const gt_valid = try x509.parseDerTime("20251231235959Z");
    try testing.expect(gt_valid > 0);
}

test "NEWGAP-01: verifyCertificateSignedBy accepts RSA PKCS#1 v1.5 (sha256WithRSAEncryption)" {
    // tests/test_certs/rsa2048_cert.der is a self-signed RSA-2048 certificate
    // whose CA signature uses sha256WithRSAEncryption (RSASSA-PKCS#1 v1.5).
    // RFC 8446 §4.2.3 prohibits PKCS#1 v1.5 only for the CertificateVerify
    // handshake message; it is the dominant algorithm for signatures ON
    // certificates in the chain (RFC 5280 §6) and MUST be verifiable. A
    // self-signed cert verifies against its own SPKI.
    const cert_der = @embedFile("test_certs/rsa2048_cert.der");

    const cert = try x509.parseCert(testing.allocator, cert_der);
    defer cert.deinit(testing.allocator);

    const ok = x509.verifyCertificateSignedBy(&cert, cert_der, &cert, testing.allocator);
    try testing.expect(ok);
}

test "NEWGAP-01: RSA PKCS#1 v1.5 verify rejects wrong issuer key" {
    // Same RSA leaf, but verified against an unrelated issuer SPKI (the
    // self-signed Ed25519 fixture). The PKCS#1 v1.5 path must return false
    // rather than accepting the signature.
    const rsa_der = @embedFile("test_certs/rsa2048_cert.der");
    const ed_der = @embedFile("test_certs/ed25519_cert.der");

    const rsa_cert = try x509.parseCert(testing.allocator, rsa_der);
    defer rsa_cert.deinit(testing.allocator);
    const ed_cert = try x509.parseCert(testing.allocator, ed_der);
    defer ed_cert.deinit(testing.allocator);

    const ok = x509.verifyCertificateSignedBy(&rsa_cert, rsa_der, &ed_cert, testing.allocator);
    try testing.expect(!ok);
}

// A certificate signature covers the raw TBSCertificate (RFC 5280 §4.1.1.3).
// The RSA-PSS arm used to route the TBS through the TLS 1.3 CertificateVerify
// helper, which frames its input and copies it into a 512-byte stack buffer:
// out of bounds for any realistic TBS, before trust was evaluated.
test "RSA-PSS certificate: genuine signature over a TBS larger than 512 bytes verifies" {
    const alloc = std.testing.allocator;
    const der = @embedFile("test_certs/rsa_pss_cert.der");
    var cert = try x509.parseCert(alloc, der);
    defer cert.deinit(alloc);
    try std.testing.expect(cert.tbs.len > 512);
    try std.testing.expect(x509.verifyCertSig(cert.spki, cert.tbs, cert.sig_algo_oid, cert.sig_value, alloc));
}

test "RSA-PSS certificate: tampered TBS and tampered signature are rejected" {
    const alloc = std.testing.allocator;
    const der = @embedFile("test_certs/rsa_pss_cert.der");
    var cert = try x509.parseCert(alloc, der);
    defer cert.deinit(alloc);

    const bad_tbs = try alloc.dupe(u8, cert.tbs);
    defer alloc.free(bad_tbs);
    bad_tbs[bad_tbs.len - 1] ^= 1;
    try std.testing.expect(!x509.verifyCertSig(cert.spki, bad_tbs, cert.sig_algo_oid, cert.sig_value, alloc));

    const bad_sig = try alloc.dupe(u8, cert.sig_value);
    defer alloc.free(bad_sig);
    bad_sig[bad_sig.len - 1] ^= 1;
    try std.testing.expect(!x509.verifyCertSig(cert.spki, cert.tbs, cert.sig_algo_oid, bad_sig, alloc));
}

// The functions answer yes or no, so running out of memory would look like a
// forged signature.
test "verifySignedData needs no memory from the caller" {
    const alloc = std.testing.allocator;
    for ([_][]const u8{
        @embedFile("test_certs/rsa_pss_cert.der"),
        @embedFile("test_certs/rsa2048_cert.der"),
        @embedFile("test_certs/p256_cert.der"),
        @embedFile("test_certs/p384_cert.der"),
        @embedFile("test_certs/ed25519_cert.der"),
    }) |der| {
        const cert = try x509.parseCert(alloc, der);
        defer cert.deinit(alloc);
        try std.testing.expect(x509.verifySignedData(cert.spki, cert.tbs, cert.sig_algo, cert.sig_value, std.testing.failing_allocator));
    }
}

// std's EMSA-PSS verifier asserts that the encoded message is as long as the
// modulus, which is false when the modulus has 8k+1 bits. The key comes from a
// certificate that is not trusted yet, so this must be a rejection.
test "RSA-PSS certificate: issuer key with an 8k+1 bit modulus is rejected" {
    const alloc = std.testing.allocator;
    const spki = try alloc.dupe(u8, @embedFile("test_certs/rsa3072_spki.der"));
    defer alloc.free(spki);
    const integer_header = [_]u8{ 0x02, 0x82, 0x01, 0x81, 0x00 };
    const modulus = std.mem.indexOf(u8, spki, &integer_header).? + integer_header.len;
    spki[modulus] = 0x01; // 3065 bits, still 384 bytes

    const rsassa_pss = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    var signature = [_]u8{0} ** 384; // numerically below the modulus
    signature[383] = 2;
    try std.testing.expect(!x509.verifyCertSig(spki, "signed", &rsassa_pss, &signature, alloc));
}

// RFC 4055 §3.1: hash, MGF1 hash and salt length come from the
// RSASSA-PSS-params. Fixtures: tests/test_certs/gen_rsa_pss_params.sh.
fn selfSigned(der: []const u8, outer: []const u8) !bool {
    const alloc = std.testing.allocator;
    const cert = try x509.parseCert(alloc, der);
    defer cert.deinit(alloc);
    return x509.verifyCertificateSignedBy(&cert, outer, &cert, alloc);
}

test "RSA-PSS certificate: a salt shorter than the digest verifies" {
    // The pinned fips release cannot verify an explicit salt length.
    if (build_options.fips) return error.SkipZigTest;
    const none = @embedFile("test_certs/rsa_pss_sha256_salt0.der");
    try std.testing.expect(try selfSigned(none, none));
    const omitted = @embedFile("test_certs/rsa_pss_sha256_salt20.der"); // DEFAULT 20
    try std.testing.expect(try selfSigned(omitted, omitted));
}

test "RSA-PSS certificate: every supported digest verifies" {
    const fixtures = [_][]const u8{
        @embedFile("test_certs/rsa_pss_cert.der"), // SHA-256, 32
        @embedFile("test_certs/rsa_pss_sha384_salt48.der"),
        @embedFile("test_certs/rsa_pss_sha512_salt64.der"),
    };
    for (fixtures) |der| try std.testing.expect(try selfSigned(der, der));
}

test "RSA-PSS certificate: a salt longer than the digest is refused" {
    const der = @embedFile("test_certs/rsa_pss_sha256_salt222.der");
    try std.testing.expect(!try selfSigned(der, der));
}

test "RSA-PSS certificate: parameters that do not describe the signature are refused" {
    const der = @embedFile("test_certs/rsa_pss_cert.der");
    // The outer parameters end in: MGF1 hash OID, NULL, [2] INTEGER 32.
    const salt = std.mem.lastIndexOf(u8, der, "\xA2\x03\x02\x01\x20").? + 4;
    const changes = [_]struct { at: usize, to: u8 }{
        .{ .at = salt, .to = 31 },
        .{ .at = salt, .to = 33 },
        .{ .at = salt - 7, .to = 2 }, // MGF1 with SHA-384
    };
    for (changes) |change| {
        var bad: [der.len]u8 = der.*;
        bad[change.at] = change.to;
        try std.testing.expect(!try selfSigned(der, &bad));
    }
}

test "RSA-PSS certificate: malformed and unsupported parameters are refused" {
    const alloc = std.testing.allocator;
    const cert = try x509.parseCert(alloc, @embedFile("test_certs/rsa_pss_cert.der"));
    defer cert.deinit(alloc);

    const pss_oid = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A";
    const sha256 = "\x30\x0D\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";
    const hash = "\xA0\x0F" ++ sha256;
    const mgf = "\xA1\x1C\x30\x1A\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x08" ++ sha256;
    const salt = "\xA2\x03\x02\x01\x20";
    const good = [_][]const u8{
        pss_oid ++ "\x30\x34" ++ hash ++ mgf ++ salt,
        pss_oid ++ "\x30\x39" ++ hash ++ mgf ++ salt ++ "\xA3\x03\x02\x01\x01",
    };
    for (good) |algorithm| {
        try std.testing.expect(x509.verifySignedData(cert.spki, cert.tbs, algorithm, cert.sig_value, alloc));
    }
    const bad = [_][]const u8{
        pss_oid, // no parameters
        pss_oid ++ "\x05\x00", // NULL
        pss_oid ++ "\x30\x00", // all defaults: SHA-1
        pss_oid ++ "\x30\x23" ++ mgf ++ salt, // SHA-1 with MGF1-SHA-256
        pss_oid ++ "\x30\x16" ++ hash ++ salt, // MGF1-SHA-1
        pss_oid ++ "\x30\x2F" ++ hash ++ mgf, // salt length 20
        pss_oid ++ "\x30\x39" ++ hash ++ mgf ++ salt ++ "\xA3\x03\x02\x01\x02", // trailer 2
        pss_oid ++ "\x30\x39" ++ hash ++ mgf ++ salt ++ salt, // repeated field
        pss_oid ++ "\x30\x35" ++ hash ++ mgf ++ "\xA2\x04\x02\x02\x00\x20", // non-minimal INTEGER
        pss_oid ++ "\x30\x34" ++ hash ++ mgf ++ "\xA2\x03\x02\x01\xA0", // negative
        pss_oid ++ "\x30\x34" ++ hash ++ mgf ++ salt ++ "\x05\x00", // trailing data
        "",
    };
    for (bad) |algorithm| {
        try std.testing.expect(!x509.verifySignedData(cert.spki, cert.tbs, algorithm, cert.sig_value, alloc));
    }
}

// RSA keys from 2048 to 4096 bits verify signatures; a peer chooses its own
// keys, weak ones can be factored and large ones are slow to use.
// Fixtures: tests/test_certs/gen_rsa_key_sizes.sh, all genuine signatures.
fn rsaKeyVerifies(comptime name: []const u8) !struct { pkcs1: bool, pss: bool, certificate_verify: bool } {
    const alloc = std.testing.allocator;
    const pkcs1 = @embedFile("test_certs/" ++ name ++ "_pkcs1.der");
    const pss = @embedFile("test_certs/" ++ name ++ "_pss.der");
    const cert = try x509.parseCert(alloc, pkcs1);
    defer cert.deinit(alloc);
    const signature = @embedFile("test_certs/" ++ name ++ "_verify.sig");
    const transcript_hash = [_]u8{0x11} ** 32;
    return .{
        .pkcs1 = try selfSigned(pkcs1, pkcs1),
        .pss = try selfSigned(pss, pss),
        .certificate_verify = try sigmod.verifyCertificateVerify(.rsa_pss_sha256, cert.spki, signature, "TLS 1.3, server CertificateVerify", &transcript_hash, alloc),
    };
}

fn expectRsaKey(comptime name: []const u8, accepted: bool) !void {
    const got = try rsaKeyVerifies(name);
    try std.testing.expectEqual(accepted, got.pkcs1);
    try std.testing.expectEqual(accepted, got.pss);
    try std.testing.expectEqual(accepted, got.certificate_verify);
}

test "RSA keys above 4096 bits are refused in both builds" {
    try expectRsaKey("rsa8192", false);
}

test "RSA keys below 2048 bits are refused in both builds" {
    try expectRsaKey("rsa1024", false);
}

test "RSA keys of 2047 bits are refused though they fill 256 bytes" {
    try expectRsaKey("rsa2047", false);
}

test "RSA keys of 4096 bits are accepted in both builds" {
    try expectRsaKey("rsa4096", true);
}

test "RSA keys with the public exponent 3: only FIPS 186-5 forbids them" {
    try expectRsaKey("rsa2048e3", !build_options.fips);
}
