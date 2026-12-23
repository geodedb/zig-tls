//! RFC 5280 §4.2.1.6: certificates with long lists. Public CAs issue
//! certificates with a hundred names and more.

const std = @import("std");
const x509 = @import("x509");
const b = @import("chain_builder.zig");

test "RFC 5280 §4.2.1.6: every SAN entry identifies the server" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var san: [240][]const u8 = undefined;
    for (san[0..120], san[120..], 0..) |*host, *addr, i| {
        host.* = try b.dns(a, try std.fmt.allocPrint(a, "h{d}.test", .{i}));
        addr.* = try b.ip(a, &.{ 192, 0, 2, @intCast(i) });
    }
    const ca = try b.cn(a, "CA");
    const chain = [_][]const u8{
        try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = ca, .key = 1, .signer = 2, .san = &san }),
        try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 2, .signer = 2, .ca = true }),
    };
    try b.validate(&chain, "h0.test");
    try b.validate(&chain, "h119.test");
    try b.validate(&chain, "192.0.2.119");
    try std.testing.expectError(error.NameMismatch, b.validate(&chain, "h120.test"));
}

test "RFC 5280 §4.2.1.5: every policy mapping is kept" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var maps: [20][]const u8 = undefined;
    for (&maps, 0..) |*m, i| m.* = try b.tlv(a, 0x30, &.{ "\x06\x01\x2A", &.{ 0x06, 0x02, 0x2A, @intCast(i) } });
    const n = try b.cn(a, "CA");
    const cert = try x509.parseCert(std.testing.allocator, try b.cert(a, .{
        .subject = n,
        .issuer = n,
        .key = 1,
        .signer = 1,
        .ca = true,
        .extra = &.{try b.extension(a, 0x21, try b.tlv(a, 0x30, &maps))},
    }));
    defer cert.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 20), cert.policy_mappings.?.mappings.len);
}

/// Leaf named "h.test" in its CN under a CA; `san` as given.
fn checkLeaf(a: std.mem.Allocator, common_name: []const u8, san: []const []const u8, host: []const u8) !void {
    const ca = try b.cn(a, "CA");
    return b.validate(&.{
        try b.cert(a, .{ .subject = try b.cn(a, common_name), .issuer = ca, .key = 1, .signer = 2, .san = san }),
        try b.cert(a, .{ .subject = ca, .issuer = ca, .key = 2, .signer = 2, .ca = true }),
    }, host);
}

test "RFC 6125 §6.4: an IP address matches only iPAddress names" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mismatch = error.NameMismatch;
    try std.testing.expectError(mismatch, checkLeaf(a, "leaf", &.{try b.dns(a, "*.0.2.1")}, "192.0.2.1"));
    try std.testing.expectError(mismatch, checkLeaf(a, "leaf", &.{try b.dns(a, "192.0.2.1")}, "192.0.2.1"));
    try std.testing.expectError(mismatch, checkLeaf(a, "192.0.2.1", &.{}, "192.0.2.1"));
    try std.testing.expectError(mismatch, checkLeaf(a, "leaf", &.{try b.dns(a, "2001:db8::1")}, "2001:db8::1"));
    try checkLeaf(a, "leaf", &.{try b.ip(a, &.{ 192, 0, 2, 1 })}, "192.0.2.1");
}

test "RFC 6125 §6.4.4: the CN is ignored when the certificate has a SAN" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const uri = try b.tlv(a, 0x86, &.{"spiffe://h.test/x"});
    try std.testing.expectError(error.NameMismatch, checkLeaf(a, "h.test", &.{uri}, "h.test"));
    try checkLeaf(a, "h.test", &.{}, "h.test");
}

test "RFC 6066 §3: a trailing dot of the server name is ignored" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "x.example.com", "*.example.com" }) |san| {
        try checkLeaf(a, "leaf", &.{try b.dns(a, san)}, "x.example.com.");
        try std.testing.expectError(error.NameMismatch, checkLeaf(a, "leaf", &.{try b.dns(a, san)}, "x.example.com.."));
    }
    try checkLeaf(a, "x.example.com", &.{}, "x.example.com.");
    try checkLeaf(a, "leaf", &.{try b.ip(a, &.{ 192, 0, 2, 1 })}, "192.0.2.1.");
    try std.testing.expectError(error.NameMismatch, checkLeaf(a, "leaf", &.{try b.dns(a, ".")}, "."));
}

test "RFC 5280 §4.2.1.6: a dNSName with a trailing dot identifies no server" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "x.example.com.", "*.example.com." }) |san| {
        for ([_][]const u8{ "x.example.com", "x.example.com.", "x.example.com.." }) |host| {
            try std.testing.expectError(error.NameMismatch, checkLeaf(a, "leaf", &.{try b.dns(a, san)}, host));
        }
    }
}
