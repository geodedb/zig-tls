//! RFC 5280 §6.1.3(a)(4): each certificate's issuer name must be the subject
//! name of the certificate that signed it, compared per §7.1.

const std = @import("std");
const b = @import("chain_builder.zig");

const Names = struct { leaf_issuer: []const u8, ca_subject: []const u8 };

/// Leaf and self-signed CA. The signatures always verify; only names vary.
fn check(a: std.mem.Allocator, n: Names) !void {
    const leaf = try b.cert(a, .{
        .subject = try b.cn(a, "host.example.com"),
        .issuer = n.leaf_issuer,
        .key = 1,
        .signer = 2,
        .san = &.{try b.dns(a, "host.example.com")},
    });
    const ca = try b.cert(a, .{ .subject = n.ca_subject, .issuer = n.ca_subject, .key = 2, .signer = 2, .ca = true });
    return b.validate(&.{ leaf, ca }, "host.example.com");
}

test "RFC 5280 §6.1.3(a)(4): identical issuer and subject names chain" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ca = try b.cn(a, "Test CA");
    try check(a, .{ .leaf_issuer = ca, .ca_subject = ca });
}

test "RFC 5280 §6.1.3(a)(4): a leaf issued under another name is rejected although the signature verifies" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(error.IssuerNameMismatch, check(a, .{
        .leaf_issuer = try b.cn(a, "Test CA"),
        .ca_subject = try b.cn(a, "Other CA"),
    }));
    // Same CN, further attribute differs.
    try std.testing.expectError(error.IssuerNameMismatch, check(a, .{
        .leaf_issuer = try b.name(a, &.{ try b.orgAttr(a, b.utf8, "Org A"), try b.cnAttr(a, b.utf8, "Test CA") }),
        .ca_subject = try b.name(a, &.{ try b.orgAttr(a, b.utf8, "Org B"), try b.cnAttr(a, b.utf8, "Test CA") }),
    }));
    // One name is a prefix of the other.
    try std.testing.expectError(error.IssuerNameMismatch, check(a, .{
        .leaf_issuer = try b.name(a, &.{try b.orgAttr(a, b.utf8, "Org")}),
        .ca_subject = try b.name(a, &.{ try b.orgAttr(a, b.utf8, "Org"), try b.cnAttr(a, b.utf8, "Test CA") }),
    }));
    // Same attributes, RDNs in another order.
    try std.testing.expectError(error.IssuerNameMismatch, check(a, .{
        .leaf_issuer = try b.name(a, &.{ try b.cnAttr(a, b.utf8, "Test CA"), try b.orgAttr(a, b.utf8, "Org") }),
        .ca_subject = try b.name(a, &.{ try b.orgAttr(a, b.utf8, "Org"), try b.cnAttr(a, b.utf8, "Test CA") }),
    }));
    // Spaces are folded, not dropped.
    try std.testing.expectError(error.IssuerNameMismatch, check(a, .{
        .leaf_issuer = try b.cn(a, "TestCA"),
        .ca_subject = try b.cn(a, "Test CA"),
    }));
}

test "RFC 5280 §6.1.3(a)(4): an intermediate issued under another name is rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inter = try b.cn(a, "Intermediate");
    const root = try b.cn(a, "Root");
    const chain = [_][]const u8{
        try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = inter, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")} }),
        try b.cert(a, .{ .subject = inter, .issuer = try b.cn(a, "Not the root"), .key = 2, .signer = 3, .ca = true }),
        try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .ca = true }),
    };
    try std.testing.expectError(error.IssuerNameMismatch, b.validate(&chain, "h.test"));
}

test "RFC 5280 §7.1: names differing only in string type, case or spacing still chain" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try check(a, .{
        .leaf_issuer = try b.name(a, &.{try b.cnAttr(a, b.printable, "Test CA")}),
        .ca_subject = try b.name(a, &.{try b.cnAttr(a, b.utf8, "Test CA")}),
    });
    try check(a, .{
        .leaf_issuer = try b.cn(a, " test  ca "),
        .ca_subject = try b.cn(a, "Test CA"),
    });
    // A multi-valued RDN is a set: order does not matter.
    const org = try b.orgAttr(a, b.utf8, "Org");
    const common = try b.cnAttr(a, b.utf8, "Test CA");
    try check(a, .{
        .leaf_issuer = try b.tlv(a, 0x30, &.{try b.tlv(a, 0x31, &.{ org, common })}),
        .ca_subject = try b.tlv(a, 0x30, &.{try b.tlv(a, 0x31, &.{ common, org })}),
    });
}

test "SEC-162: an untrusted chain is refused before any other signature is checked" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const x509 = @import("x509");
    const trust = struct {
        var root: []const u8 = &.{};
        fn isTrusted(spki: []const u8) bool {
            return std.mem.eql(u8, spki, root);
        }
        fn check(chain: []const []const u8) !void {
            return x509.validateChainEx(std.testing.allocator, chain, b.now, "h.test", .secure, .server_auth, .{ .isTrustedSpki = isTrusted });
        }
    };
    const inter = try b.cn(a, "Intermediate");
    const root = try b.cn(a, "Root");
    const leaf: b.Spec = .{ .subject = try b.cn(a, "leaf"), .issuer = inter, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")} };
    var misnamed = leaf;
    misnamed.issuer = try b.cn(a, "Not the intermediate");
    var forged = leaf;
    forged.signer = 9;
    const chain = [_][]const u8{
        try b.cert(a, leaf),
        try b.cert(a, .{ .subject = inter, .issuer = root, .key = 2, .signer = 3, .ca = true }),
        try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .ca = true }),
    };
    // Each has a second defect further down, which must not be reached.
    for ([_][]const u8{ try b.cert(a, misnamed), try b.cert(a, forged) }) |bad_leaf| {
        try std.testing.expectError(error.UntrustedRoot, trust.check(&.{ bad_leaf, chain[1], chain[2] }));
    }
    const root_cert = try x509.parseCert(a, chain[2]);
    trust.root = root_cert.spki;
    try trust.check(&chain);
    try std.testing.expectError(error.IssuerNameMismatch, trust.check(&.{ try b.cert(a, misnamed), chain[1], chain[2] }));
    const forged_inter = try b.cert(a, .{ .subject = inter, .issuer = root, .key = 2, .signer = 9, .ca = true });
    try std.testing.expectError(error.BadSignature, trust.check(&.{ try b.cert(a, misnamed), forged_inter, chain[2] }));
}
