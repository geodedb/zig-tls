//! RFC 5280 §6.1: restrictions that CA certificates place on the path below
//! them, and the signatureAlgorithm agreement of §4.1.1.2.

const std = @import("std");
const b = @import("chain_builder.zig");

const server_auth = "\x06\x08\x2B\x06\x01\x05\x05\x07\x03\x01";
const client_auth = "\x06\x08\x2B\x06\x01\x05\x05\x07\x03\x02";
const code_signing = "\x06\x08\x2B\x06\x01\x05\x05\x07\x03\x03";
const any_eku = "\x06\x04\x55\x1D\x25\x00";

/// Leaf without EKU, intermediate and root with the given purposes.
fn ekuChain(a: std.mem.Allocator, inter_eku: ?[]const u8, root_eku: ?[]const u8) ![3][]const u8 {
    const inter = try b.cn(a, "Intermediate");
    const root = try b.cn(a, "Root");
    return .{
        try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = inter, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")} }),
        try b.cert(a, .{ .subject = inter, .issuer = root, .key = 2, .signer = 3, .ca = true, .extra = try ekuExt(a, inter_eku) }),
        try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .ca = true, .extra = try ekuExt(a, root_eku) }),
    };
}

fn ekuExt(a: std.mem.Allocator, purposes: ?[]const u8) ![]const []const u8 {
    const p = purposes orelse return &.{};
    return a.dupe([]const u8, &.{try b.extension(a, 0x25, try b.tlv(a, 0x30, &.{p}))});
}

test "RFC 5280 §4.2.1.12: an intermediate's extKeyUsage limits what it issues" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const denied = error.EkuNotAllowed;

    const signing = try ekuChain(a, code_signing, null);
    try std.testing.expectError(denied, b.validateFor(&signing, "h.test", .server_auth));
    try std.testing.expectError(denied, b.validateFor(&signing, "", .client_auth));
    const server = try ekuChain(a, server_auth, null);
    try b.validateFor(&server, "h.test", .server_auth);
    try std.testing.expectError(denied, b.validateFor(&server, "", .client_auth));
    const client = try ekuChain(a, client_auth, null);
    try b.validateFor(&client, "", .client_auth);
    try std.testing.expectError(denied, b.validateFor(&client, "h.test", .server_auth));
}

test "RFC 5280 §4.2.1.12: unrestricted intermediates and the trust anchor's own EKU" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_][3][]const u8{
        try ekuChain(a, null, null),
        try ekuChain(a, any_eku, null),
        try ekuChain(a, code_signing ++ any_eku, null),
        // The anchor is trusted as a key and name (§6.1.1(d)).
        try ekuChain(a, null, code_signing),
    };
    for (cases) |chain| {
        try b.validateFor(&chain, "h.test", .server_auth);
        try b.validateFor(&chain, "", .client_auth);
    }
}

/// keyUsage values (§4.2.1.3).
const signature_and_encipherment = "\x03\x02\x05\xA0"; // digitalSignature, keyEncipherment
const only_encipherment = "\x03\x02\x05\x20"; // keyEncipherment
const cert_and_crl_sign = "\x03\x02\x01\x06"; // keyCertSign, cRLSign
const only_crl_sign = "\x03\x02\x01\x02"; // cRLSign

/// Validates leaf, intermediate and root with these keyUsage values.
fn checkKeyUsage(a: std.mem.Allocator, leaf_ku: []const u8, inter_ku: []const u8, root_ku: []const u8) !void {
    const inter = try b.cn(a, "Intermediate");
    const root = try b.cn(a, "Root");
    return b.validate(&.{
        try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = inter, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")}, .extra = &.{try b.extension(a, 0x0F, leaf_ku)} }),
        try b.cert(a, .{ .subject = inter, .issuer = root, .key = 2, .signer = 3, .ca = true, .extra = &.{try b.extension(a, 0x0F, inter_ku)} }),
        try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .ca = true, .extra = &.{try b.extension(a, 0x0F, root_ku)} }),
    }, "h.test");
}

test "RFC 5280 §4.2.1.3: a leaf with a keyUsage needs digitalSignature" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try checkKeyUsage(a, signature_and_encipherment, cert_and_crl_sign, cert_and_crl_sign);
    try std.testing.expectError(error.KuNotAllowed, checkKeyUsage(a, only_encipherment, cert_and_crl_sign, cert_and_crl_sign));
}

test "RFC 5280 §4.2.1.3: a CA with a keyUsage needs keyCertSign" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try checkKeyUsage(a, signature_and_encipherment, cert_and_crl_sign, cert_and_crl_sign);
    // In an intermediate and in the root.
    try std.testing.expectError(error.KuNotAllowed, checkKeyUsage(a, signature_and_encipherment, only_crl_sign, cert_and_crl_sign));
    try std.testing.expectError(error.KuNotAllowed, checkKeyUsage(a, signature_and_encipherment, cert_and_crl_sign, only_crl_sign));
}

const path_len_0 = "\x30\x06\x01\x01\xFF\x02\x01\x00";

test "RFC 5280 §4.2.1.9: the root's pathLenConstraint is enforced" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inter = try b.cn(a, "Intermediate");
    const root = try b.cn(a, "Root");
    const san = [_][]const u8{try b.dns(a, "h.test")};
    const root_der = try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .basic = path_len_0 });
    const inter_der = try b.cert(a, .{ .subject = inter, .issuer = root, .key = 2, .signer = 3, .ca = true });
    const below = try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = inter, .key = 1, .signer = 2, .san = &san });
    const direct = try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = root, .key = 1, .signer = 3, .san = &san });
    try std.testing.expectError(error.PathLenExceeded, b.validate(&.{ below, inter_der, root_der }, "h.test"));
    try b.validate(&.{ direct, root_der }, "h.test");
}

test "RFC 5280 §6.1.4(l): self-issued certificates do not use up the path length" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const root = try b.cn(a, "Root");
    const chain = [_][]const u8{
        try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = root, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")} }),
        try b.cert(a, .{ .subject = root, .issuer = root, .key = 2, .signer = 3, .basic = path_len_0 }), // new key
        try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .basic = path_len_0 }),
    };
    try b.validate(&chain, "h.test");
}

test "RFC 5280 §4.1.1.2: inner and outer signatureAlgorithm must be identical" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ca = try b.cn(a, "CA");
    const ca_der = try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 2, .signer = 2, .ca = true });
    const inner = [_][]const u8{
        "\x30\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x03", // ecdsa-with-SHA384
        "\x30\x0C\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02\x05\x00", // same OID, NULL parameters
    };
    for (inner) |alg| {
        const leaf = try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = ca, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")}, .inner_alg = alg });
        try std.testing.expectError(error.SignatureAlgorithmMismatch, b.validate(&.{ leaf, ca_der }, "h.test"));
    }
}

/// Leaf and root, with `extra` extensions in the intermediate between them.
fn checkIntermediate(a: std.mem.Allocator, extra: []const []const u8) !void {
    const inter = try b.cn(a, "Intermediate");
    const root = try b.cn(a, "Root");
    return b.validate(&.{
        try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = inter, .key = 1, .signer = 2, .san = &.{try b.dns(a, "h.test")} }),
        try b.cert(a, .{ .subject = inter, .issuer = root, .key = 2, .signer = 3, .ca = true, .extra = extra }),
        try b.cert(a, .{ .subject = root, .issuer = root, .key = 3, .signer = 3, .ca = true }),
    }, "h.test");
}

test "RFC 5280 §4.2.1.11: a certificate that requires an explicit policy is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const constraints = [_][]const u8{
        "\x30\x03\x80\x01\x00", // requireExplicitPolicy 0
        "\x30\x06\x80\x01\x02\x81\x01\x00", // requireExplicitPolicy 2, inhibitPolicyMapping 0
    };
    for (constraints) |value| {
        try std.testing.expectError(error.ExplicitPolicyUnsupported, checkIntermediate(a, &.{try b.extension(a, 0x24, value)}));
    }
}

test "RFC 5280 §6.1.5: critical policy extensions without a required policy change nothing" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const policy = "\x06\x03\x2A\x03\x04";
    try checkIntermediate(a, &.{
        try b.extension(a, 0x20, "\x30\x07\x30\x05" ++ policy), // certificatePolicies
        try b.extension(a, 0x21, "\x30\x0C\x30\x0A" ++ policy ++ policy), // policyMappings
        try b.extension(a, 0x24, "\x30\x03\x81\x01\x00"), // inhibitPolicyMapping 0
        try b.extension(a, 0x36, "\x02\x01\x00"), // inhibitAnyPolicy 0
    });
}

test "RFC 5280 §6.1.4(a): a policy mapped to or from anyPolicy is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const policy = "\x06\x03\x2A\x03\x04";
    const any_policy = "\x06\x04\x55\x1D\x20\x00";
    for ([_][]const u8{ policy ++ any_policy, any_policy ++ policy }) |mapping| {
        const value = try b.tlv(a, 0x30, &.{try b.tlv(a, 0x30, &.{mapping})});
        try std.testing.expectError(error.InvalidPolicyMapping, checkIntermediate(a, &.{try b.extension(a, 0x21, value)}));
    }
}
