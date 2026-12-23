// SPDX-License-Identifier: Apache-2.0
//! What the endpoints do when a peer offers or selects nothing: ALPN (RFC 7301,
//! RFC 9001 §8.1) and key shares (RFC 8446 §4.2.8). connection_close.zig runs
//! these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const poll = fixtures.poll;

const Names = ?[]const []const u8;
const no_application_protocol = [_]u8{ 2, 120 };

fn configured(base: tls13.Config, mode: tls13.TransportMode, names: Names) tls13.Config {
    var config = base;
    config.transport_mode = mode;
    config.alpn_protocols = names;
    return config;
}

/// Connect two real endpoints; the protocol both report.
fn negotiate(mode: tls13.TransportMode, client_names: Names, server_names: Names) !?[]const u8 {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(configured(fixtures.clientConfig(), mode, client_names), .{});
    defer client.deinit();
    var server = try Context.init(configured(fixtures.serverConfig(), mode, server_names), .{});
    defer server.deinit();
    fixtures.relay(arena, &client, &server) catch |err| {
        // Whichever side refused says why.
        const alert = if (server.phase == .terminated) try poll(arena, &server, .Initial) else try poll(arena, &client, .Handshake);
        try testing.expectEqualSlices(u8, &no_application_protocol, alert);
        return err;
    };
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    const selected = client.negotiatedAlpn() orelse {
        try testing.expect(server.negotiatedAlpn() == null);
        return null;
    };
    try testing.expectEqualStrings(selected, server.negotiatedAlpn().?);
    return if (std.mem.eql(u8, selected, "h3")) "h3" else error.TestUnexpectedResult;
}

test "negotiation: over QUIC, ALPN offered by one side only ends the connection" {
    try testing.expectError(error.AlpnNegotiationFailed, negotiate(.quic, &.{"h3"}, null));
    try testing.expectError(error.AlpnNegotiationFailed, negotiate(.quic, &.{"h3"}, &.{}));
    try testing.expectError(error.AlpnNegotiationFailed, negotiate(.quic, null, &.{"h3"}));
    try testing.expectError(error.AlpnNegotiationFailed, negotiate(.quic, &.{"h2"}, &.{"h3"}));
    try testing.expectEqualStrings("h3", (try negotiate(.quic, &.{ "h2", "h3" }, &.{"h3"})).?);
    // Agreed on by other means (RFC 9001 §8.1).
    try testing.expect(try negotiate(.quic, null, null) == null);
}

test "negotiation: over TLS records, a peer without ALPN is served without it" {
    try testing.expect(try negotiate(.tls, null, &.{"h3"}) == null);
    try testing.expect(try negotiate(.tls, &.{"h3"}, null) == null);
    try testing.expect(try negotiate(.tls, null, null) == null);
    try testing.expectEqualStrings("h3", (try negotiate(.tls, &.{"h3"}, &.{"h3"})).?);
    // RFC 7301 §3.2: no common protocol is still fatal.
    try testing.expectError(error.AlpnNegotiationFailed, negotiate(.tls, &.{"h2"}, &.{"h3"}));
}

test "negotiation: a QUIC client refuses a server that selected no protocol" {
    for ([_]tls13.TransportMode{ .quic, .tls }) |mode| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client = try Context.init(configured(fixtures.clientConfig(), mode, &.{"h3"}), .{});
        defer client.deinit();
        const result = fixtures.runClient(arena, &client, .complete);
        if (mode == .tls) {
            try result;
            continue;
        }
        try testing.expectError(error.AlpnNegotiationFailed, result);
        try testing.expectEqualSlices(u8, &no_application_protocol, try poll(arena, &client, .Handshake));
    }
}

test "negotiation: a client may ask for a retry with an empty key_share list" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(fixtures.serverConfig(), .{});
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    try server.processCrypto(.Initial, try client.clientHello(.{ .empty_share = true }));
    const cookie = try client.absorbRetry(try poll(arena, &server, .Initial));
    try server.processCrypto(.Initial, try client.clientHello(.{ .cookie = cookie }));
    try client.absorbServerFlight(try poll(arena, &server, .Initial), try poll(arena, &server, .Handshake));
    try client.flight.finished();
    try server.processCrypto(.Handshake, try client.flight.take());
    try testing.expect(server.handshakeComplete());
}

test "negotiation: no retry for a client that repeats the empty list or lacks our group" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    {
        var server = try Context.init(fixtures.serverConfig(), .{});
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        try server.processCrypto(.Initial, try client.clientHello(.{ .empty_share = true }));
        const cookie = try client.absorbRetry(try poll(arena, &server, .Initial));
        try testing.expectError(error.UnsupportedKeyShareGroup, server.processCrypto(.Initial, try client.clientHello(.{ .empty_share = true, .cookie = cookie })));
    }
    var server = try Context.init(fixtures.serverConfig(), .{});
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    try testing.expectError(error.NoSharedGroup, server.processCrypto(.Initial, try client.clientHello(.{ .empty_share = true, .supported_groups = &.{.secp256r1} })));
}

test "negotiation: no retry for a group the client does not list" {
    // It would have to abort (RFC 8446 §4.1.4).
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]tls13.TransportMode{ .quic, .tls }) |mode| {
        var config = fixtures.serverConfig();
        config.transport_mode = mode;
        var server = try Context.init(config, .{});
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        const hello = try client.clientHello(.{ .wrong_group = true, .supported_groups = &.{.secp256r1} });
        try testing.expectError(error.NoSharedGroup, server.processCrypto(.Initial, hello));
        try testing.expect(!server.hrr_sent);
        // handshake_failure (§4.1.1), and no HelloRetryRequest before it.
        try testing.expectEqualSlices(u8, &.{ 2, 40 }, try poll(arena, &server, .Initial));
    }
}

test "negotiation: the server keeps only so many ALPN names" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // 31000 names of one byte, in 62 KB.
    const names = try arena.alloc([]const u8, 31_000);
    for (names) |*name| name.* = "x";
    const parsed = blk: {
        var client = try Context.init(configured(fixtures.clientConfig(), .tls, names), .{});
        defer client.deinit();
        try client.startClientHandshake();
        const hello = try poll(arena, &client, .Initial);
        break :blk try tls13_full.parseClientHello(arena, hello[4..]);
    };
    try testing.expectEqual(@as(usize, 64), parsed.alpn_list.?.len);
}
