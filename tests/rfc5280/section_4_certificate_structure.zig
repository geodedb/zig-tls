//! RFC 5280 §4.1: the basic certificate fields.
//!
//! The library does not evaluate the version number, and accepts serial numbers
//! that §4.1.2.2 forbids to CAs (zero, negative or longer than 20 octets).

const std = @import("std");
const testing = std.testing;
const x509 = @import("x509");
const b = @import("chain_builder.zig");

fn testCert(a: std.mem.Allocator) ![]u8 {
    return b.cert(a, .{
        .subject = try b.name(a, &.{ try b.orgAttr(a, b.utf8, "Example"), try b.cnAttr(a, b.utf8, "leaf") }),
        .issuer = try b.cn(a, "CA"),
        .key = 1,
        .signer = 2,
        .san = &.{try b.dns(a, "h.test")},
    });
}

test "RFC 5280 §4.1: parseCert returns the basic fields" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const der = try testCert(a);
    const cert = try x509.parseCert(a, der);

    try testing.expectEqualSlices(u8, "\x01", cert.serial_number);
    // Names with their SEQUENCE header.
    try testing.expectEqualSlices(u8, try b.cn(a, "CA"), cert.issuer_der);
    try testing.expectEqualStrings("leaf", cert.subject.cn.?);
    try testing.expectEqual(1_577_836_800, cert.not_before_unix); // 2020-01-01
    try testing.expectEqual(2_524_607_999, cert.not_after_unix); // 2049-12-31 23:59:59
    // The signed part and the key are slices of the input.
    const header = 6; // the builder writes long lengths
    try testing.expectEqualSlices(u8, der[header..][0..cert.tbs.len], cert.tbs);
    try testing.expect(std.mem.find(u8, cert.tbs, cert.spki) != null);
}

test "RFC 5280 §4.1: an incomplete certificate is refused at every length" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const der = try testCert(arena.allocator());
    for (0..der.len) |n| {
        if (x509.parseCert(testing.allocator, der[0..n])) |cert| {
            cert.deinit(testing.allocator);
            std.debug.print("accepted {d} of {d} bytes\n", .{ n, der.len });
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "RFC 5280 §4.1.1.2: the two signature algorithm fields must be the same" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const name = try b.cn(a, "CA");
    // ecdsa-with-SHA384 inside, ecdsa-with-SHA256 outside.
    const der = try b.cert(a, .{ .subject = name, .issuer = name, .key = 1, .signer = 1, .inner_alg = "\x30\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x03" });
    try testing.expectError(error.SignatureAlgorithmMismatch, x509.parseCert(a, der));
}

test "RFC 5280 §4.1.2.5: a certificate is valid from notBefore to notAfter, both included" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cert = try x509.parseCert(a, try testCert(a));
    try testing.expectError(error.NotYetValid, x509.checkValidity(cert.not_before_unix - 1, &cert));
    try x509.checkValidity(cert.not_before_unix, &cert);
    try x509.checkValidity(cert.not_after_unix, &cert);
    try testing.expectError(error.Expired, x509.checkValidity(cert.not_after_unix + 1, &cert));
}

test "RFC 5280 §6.1.3(a)(2): every certificate of a chain must be valid now" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ca = try b.cn(a, "CA");
    const old = "210101000000Z";
    const later = "491231235959Z";
    for ([_][2][]const u8{ .{ later, later }, .{ old, later }, .{ later, old } }, 0..) |ends, i| {
        const result = b.validate(&.{
            try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = ca, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")}, .not_after = ends[0] }),
            try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 2, .signer = 2, .ca = true, .not_after = ends[1] }),
        }, "h.test");
        if (i == 0) try result else try testing.expectError(error.Expired, result);
    }
}
