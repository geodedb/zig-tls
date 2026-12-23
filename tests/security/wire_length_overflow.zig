// SPDX-License-Identifier: Apache-2.0
//! Lengths a peer chooses, near the limit of their wire type.
//!
//! A check such as `2 + len <= data.len` overflows when `len` is still a u16
//! or u8: a panic with runtime safety, an out-of-bounds slice without it.
//! ClientHello and HelloRetryRequest arrive before any authentication. The
//! same holds for the timestamp in a retry cookie, which the client returns.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const full = @import("tls13_full");
const record = @import("record");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

/// A valid ClientHello body followed by one extension holding `data`.
fn clientHelloWith(arena: std.mem.Allocator, kind: u16, data: []const u8) ![]const u8 {
    var peer = try hostile.Client.init(arena);
    defer peer.deinit();
    const hello = try peer.clientHello(.{});
    var ext: std.ArrayList(u8) = .empty;
    try ext.appendSlice(arena, &.{ @intCast(kind >> 8), @intCast(kind & 0xff), 0, @intCast(data.len) });
    try ext.appendSlice(arena, data);
    return hostile.withExtensions(arena, hello[4..], ext.items);
}

/// Hand the message to a real server: whatever it answers, it must return.
fn serverSurvives(arena: std.mem.Allocator, body: []const u8) !void {
    var server = try tls13.Context.init(fixtures.serverConfig(), .{});
    defer server.deinit();
    server.processCrypto(.Initial, try tls13.encodeHandshake(arena, .client_hello, body)) catch {};
}

test "ClientHello: a host name length near 2^16 is not used" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]u8{ 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff }) |low| {
        const body = try clientHelloWith(arena, 0x0000, &.{ 0, 3, 0, 0xff, low });
        const parsed = try full.parseClientHello(arena, body);
        try testing.expect(parsed.server_name == null);
        try serverSurvives(arena, body);
    }
}

test "ClientHello: an ALPN list length near 2^16 is not used" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]u8{ 0xfd, 0xfe, 0xff }) |low| {
        const body = try clientHelloWith(arena, 0x0010, &.{ 0xff, low, 2, 'h', '3' });
        const parsed = try full.parseClientHello(arena, body);
        try testing.expect(parsed.alpn_list == null);
        try serverSurvives(arena, body);
    }
}

test "ClientHello: a PSK identities length near 2^16 is rejected" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]u8{ 0xfd, 0xfe, 0xff }) |low| {
        const body = try clientHelloWith(arena, 0x0029, &.{ 0xff, low });
        try testing.expectError(error.TooShort, full.parseClientHello(arena, body));
        try serverSurvives(arena, body);
    }
}

test "ClientHello: a signature_algorithms length near 2^16 is not used" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]u8{ 0xfd, 0xfe, 0xff }) |low| {
        // Built without the extension, so that this is the only one.
        const share = [_]u8{0x42} ** 32;
        const built = try full.buildClientHello(arena, .{
            .random = [_]u8{0xa5} ** 32,
            .key_share_bytes = &share,
            .key_share_group = .x25519,
            .cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
            .supported_groups = &.{.x25519},
            .signature_algorithms = &.{.ed25519},
        });
        const wanted = [_]u8{ 0, 0x0d, 0, 4, 0, 2, 8, 7 };
        const at = std.mem.indexOf(u8, built.body, &wanted) orelse return error.TestExtensionMissing;
        const body = try arena.dupe(u8, built.body);
        body[at + 4] = 0xff;
        body[at + 5] = low;
        const parsed = try full.parseClientHello(arena, body);
        try testing.expect(parsed.signature_algorithms == null);
        try serverSurvives(arena, body);
    }
}

test "EncryptedExtensions: lengths near the limit of their type" {
    for ([_]u8{ 0xfd, 0xfe, 0xff }) |low| {
        try testing.expectError(error.TooShort, full.parseEncryptedExtensions(&.{ 0xff, low }));
        const list = try full.parseEncryptedExtensions(&.{ 0, 6, 0, 0x10, 0, 2, 0xff, low });
        try testing.expect(list.alpn == null);
        const name = try full.parseEncryptedExtensions(&.{ 0, 7, 0, 0x10, 0, 3, 0, 1, low });
        try testing.expect(name.alpn == null);
    }
}

test "CertificateVerify: a signature length near 2^16 is rejected" {
    for ([_]u8{ 0xfb, 0xfc, 0xfd, 0xfe, 0xff }) |low| {
        try testing.expectError(error.InvalidMessage, full.parseCertificateVerify(&.{ 8, 7, 0xff, low }));
    }
}

test "Certificate: an SCT list length near 2^16 is rejected" {
    for ([_]u8{ 0xfd, 0xfe, 0xff }) |low| {
        const body = [_]u8{ 0, 0, 0, 12, 0, 0, 1, 0x30, 0, 6, 0, 0x12, 0, 2, 0xff, low };
        try testing.expectError(error.MalformedSctList, full.parseCertificate(testing.allocator, &body));
    }
}

test "HelloRetryRequest: a cookie too large to echo fails the handshake" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // 65456 bytes still fit the 64 KB receive buffer as a HelloRetryRequest,
    // but not a second ClientHello, whose extensions have a 16-bit length.
    const cookie = [_]u8{0xc0} ** 65456;
    for ([_]usize{ 1024, cookie.len }) |len| {
        var client = try tls13.Context.init(fixtures.clientConfig(), .{});
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.init(arena);
        const first = try fixtures.poll(arena, &client, .Initial);
        const hrr = try server.helloRetryRequestWithCookie(first, cookie[0..len]);
        const result = client.processCrypto(.Initial, hrr);
        if (len == cookie.len) {
            try testing.expectError(error.ClientHelloTooLarge, result);
            try testing.expectEqual(tls13.HandshakePhase.terminated, client.phase);
        } else {
            try result;
            const second = try fixtures.poll(arena, &client, .Initial);
            const parsed = try full.parseClientHello(arena, second[4..]);
            try testing.expectEqualSlices(u8, cookie[0..len], parsed.cookie.?);
        }
    }
}

test "buildClientHello: a PSK identity too large for its list is refused" {
    const share = [_]u8{0x42} ** 32;
    for ([_]usize{ 65529, 65530, 65535, 65536 }) |len| {
        const identity = try testing.allocator.alloc(u8, len);
        defer testing.allocator.free(identity);
        @memset(identity, 0x11);
        try testing.expectError(error.ClientHelloTooLarge, full.buildClientHello(testing.allocator, .{
            .random = [_]u8{0xa5} ** 32,
            .key_share_bytes = &share,
            .key_share_group = .x25519,
            .cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
            .supported_groups = &.{.x25519},
            .signature_algorithms = &.{.ed25519},
            .include_psk = true,
            .psk_identity = identity,
            .psk_binder_len = 32,
        }));
    }
}

test "cookie: a length near 2^16 is rejected" {
    for ([_]u8{ 0xfd, 0xfe, 0xff }) |low| {
        try testing.expectError(error.Truncated, tls13.cookie_mod.parseCookie(&.{ 0xff, low }));
    }
}

test "retry cookie: an extreme timestamp is an invalid cookie" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]i64{ std.math.minInt(i64), std.math.minInt(i64) + 1, -1, 0, std.math.maxInt(i64) }) |timestamp| {
        var server = try tls13.Context.init(fixtures.serverConfig(), .{});
        defer server.deinit();
        var peer = try hostile.Client.init(arena);
        defer peer.deinit();
        try server.processCrypto(.Initial, try peer.clientHello(.{ .wrong_group = true }));
        _ = try peer.absorbRetry(try fixtures.poll(arena, &server, .Initial));
        var cookie = [_]u8{0} ** 40;
        std.mem.writeInt(i64, cookie[32..40], timestamp, .big);
        const second = try peer.clientHello(.{ .cookie = &cookie });
        try testing.expectError(error.InvalidCookie, server.processCrypto(.Initial, second));
        try testing.expectEqual(tls13.HandshakePhase.terminated, server.phase);
    }
}

test "record: a fragment length near 2^16 is rejected" {
    for ([_]u8{ 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff }) |low| {
        try testing.expectError(error.LengthMismatch, record.decodePlaintext(&.{ 0x16, 3, 3, 0xff, low }));
    }
}
