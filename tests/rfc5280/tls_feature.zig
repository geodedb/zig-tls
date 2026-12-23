//! The TLS feature extension, "must-staple" (RFC 7633).
//!
//! ocsp.mustStaple goes by the extension itself, whatever it contains, and by
//! nothing else in the certificate.

const std = @import("std");
const testing = std.testing;
const ocsp = @import("ocsp");
const x509 = @import("x509");
const builder = @import("chain_builder.zig");

/// id-pe-tlsfeature, tag and length included.
const oid = "\x06\x08\x2B\x06\x01\x05\x05\x07\x01\x18";
/// The same with its length in two bytes, which BER allows and DER does not.
const oid_long_length = "\x06\x81\x08" ++ oid[2..];
/// Features ::= SEQUENCE OF INTEGER, here status_request.
const status_request = "\x30\x03\x02\x01\x05";

fn extension(a: std.mem.Allocator, id: []const u8, value: []const u8) ![]u8 {
    return builder.tlv(a, 0x30, &.{ id, try builder.tlv(a, 0x04, &.{value}) });
}

fn mustStaple(a: std.mem.Allocator, spec: builder.Spec) !bool {
    const cert = try x509.parseCert(testing.allocator, try builder.cert(a, spec));
    defer cert.deinit(testing.allocator);
    return ocsp.mustStaple(&cert);
}

fn leaf(a: std.mem.Allocator, extra: []const []const u8) !builder.Spec {
    return .{ .subject = try builder.cn(a, "leaf"), .issuer = try builder.cn(a, "ca"), .key = 1, .signer = 2, .extra = extra };
}

test "RFC 7633: a certificate with the TLS feature extension must be stapled" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ status_request, "\x30\x00", "\x30\x03\x02\x01\x11", "", "\xff" }) |value| {
        try testing.expect(try mustStaple(a, try leaf(a, &.{try extension(a, oid, value)})));
    }
    try testing.expect(!try mustStaple(a, try leaf(a, &.{})));
}

test "RFC 7633: the extension counts however its length is encoded" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expect(try mustStaple(a, try leaf(a, &.{try extension(a, oid_long_length, status_request)})));
}

test "RFC 7633: its bytes in another field do not count" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var named = try leaf(a, &.{});
    named.subject = try builder.cn(a, "leaf" ++ oid);
    try testing.expect(!try mustStaple(a, named));
    // An extension of a private OID, 1.3.6.1.4.1.99999.1, with it inside.
    const private = "\x06\x09\x2B\x06\x01\x04\x01\x86\x8D\x1F\x01";
    try testing.expect(!try mustStaple(a, try leaf(a, &.{try extension(a, private, oid)})));
}

test "RFC 7633: marked critical, it is refused like any extension that is not processed" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const critical = try extension(a, oid ++ "\x01\x01\xFF", status_request);
    try testing.expectError(error.UnknownCriticalExtension, mustStaple(a, try leaf(a, &.{critical})));
}
