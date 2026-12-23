//! Choosing among trust anchors that share a subject name.

const std = @import("std");
const x509 = @import("x509");
const b = @import("chain_builder.zig");

test "the anchor that signed the certificate is chosen, within the check budget" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const root = try b.cn(a, "Root");
    const child = try x509.parseCert(a, try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = root, .key = 1, .signer = 5 }));

    // Four anchors with one name; only the last holds the signing key.
    var anchors: [4]x509.Certificate = undefined;
    for (&anchors, 2..) |*anchor, seed| {
        const key: u8 = @intCast(seed);
        anchor.* = try x509.parseCert(a, try b.cert(a, .{ .subject = root, .issuer = root, .key = key, .signer = key, .ca = true }));
    }
    var checks: usize = 4;
    try std.testing.expectEqual(@as(?usize, 3), x509.findIssuingAnchor(a, &child, &anchors, b.now, &checks));
    try std.testing.expectEqual(@as(usize, 0), checks);

    // Out of budget: no more checks, and the fallback cannot validate.
    try std.testing.expectEqual(@as(?usize, 0), x509.findIssuingAnchor(a, &child, &anchors, b.now, &checks));
    checks = 3;
    try std.testing.expectEqual(@as(?usize, 0), x509.findIssuingAnchor(a, &child, &anchors, b.now, &checks));
    try std.testing.expectEqual(@as(usize, 0), checks);

    // A single match needs no check; another name never matches.
    checks = 4;
    try std.testing.expectEqual(@as(?usize, 0), x509.findIssuingAnchor(a, &child, anchors[3..], b.now, &checks));
    const other = try x509.parseCert(a, try b.cert(a, .{ .subject = try b.cn(a, "leaf"), .issuer = try b.cn(a, "Other"), .key = 1, .signer = 5 }));
    try std.testing.expectEqual(@as(?usize, null), x509.findIssuingAnchor(a, &other, &anchors, b.now, &checks));
    try std.testing.expectEqual(@as(usize, 4), checks);
}
