//! Chains whose issuer has an RSA key of 3072 or 4096 bits, as most public
//! roots have. Fixtures: tests/test_certs/gen_rsa_issuers.sh.

const std = @import("std");
const testing = std.testing;
const x509 = @import("x509");
const certs = @import("test_certs");

fn trustAll(_: []const u8) bool {
    return true;
}

fn validate(leaf: []const u8, ca: []const u8) !void {
    const now: i64 = 1893456000; // 2030-01-01
    return x509.validateChainEx(testing.allocator, &.{ leaf, ca }, now, "rsa-issuer.example.com", .secure, .server_auth, .{ .isTrustedSpki = trustAll });
}

fn expectChains(ca: []const u8, leaves: [2][]const u8) !void {
    for (leaves) |leaf| {
        try validate(leaf, ca);
        // The signature is the end of the certificate.
        const forged = try testing.allocator.dupe(u8, leaf);
        defer testing.allocator.free(forged);
        forged[forged.len - 1] ^= 1;
        try testing.expectError(error.BadSignature, validate(forged, ca));
    }
}

test "a chain under an RSA CA of 3072 bits validates" {
    try expectChains(certs.rsa_issuer3072_ca, .{ certs.rsa_issuer3072_pkcs1, certs.rsa_issuer3072_pss });
}

test "a chain under an RSA CA of 4096 bits validates" {
    try expectChains(certs.rsa_issuer4096_ca, .{ certs.rsa_issuer4096_pkcs1, certs.rsa_issuer4096_pss });
}
