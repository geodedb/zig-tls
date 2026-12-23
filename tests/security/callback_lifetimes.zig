// SPDX-License-Identifier: Apache-2.0
//! Memory the library borrows while an application callback runs.
//! connection_close.zig runs these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;
const poll = fixtures.poll;

const old_parameters = [_]u8{ 0x04, 0x01, 0x11 }; // initial_max_data = 17
const new_parameters = [_]u8{ 0x04, 0x01, 0x22, 0x08, 0x01, 0x07 };

fn replaceParameters(ctx: *Context, _: tls13.HandshakeMetadata) anyerror!void {
    try ctx.setTransportParameters(&new_parameters);
}

test "lifetimes: transport parameters set from on_handshake_metadata are the ones the server sends" {
    // Whether the first ones came from the configuration or from an earlier call.
    for ([_]bool{ false, true }) |set_before| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var config = fixtures.serverConfig();
        config.quic_transport_parameters = &old_parameters;
        var server = try Context.init(config, .{ .on_handshake_metadata = replaceParameters });
        defer server.deinit();
        if (set_before) try server.setTransportParameters(&old_parameters);
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        try server.processCrypto(.Initial, try client.clientHello(.{}));
        const flight = try poll(arena, &server, .Handshake);
        const message = (try tls13.parseHandshakeOne(flight)).?;
        const extensions = try tls13_full.parseEncryptedExtensions(message.body);
        try testing.expectEqualSlices(u8, &new_parameters, extensions.quic_transport_parameters.?);
    }
}

/// An embedder that keeps one buffer for whatever ticket it looked at last.
const SharedBuffer = struct {
    var bytes: [32]u8 = undefined;

    fn lookup(ctx: *Context, identity: []const u8) ?[]const u8 {
        const key = fixtures.lookupTicket(ctx, identity) orelse return null;
        bytes = key[0..32].*;
        return &bytes;
    }
    fn info(ctx: *Context, identity: []const u8) ?tls13.TicketInfo {
        bytes = @splat(0);
        return fixtures.describeTicket(ctx, identity);
    }
};

test "lifetimes: the PSK from on_ticket_lookup is used before the next callback runs" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(fixtures.serverConfig(), .{ .on_ticket_lookup = SharedBuffer.lookup, .on_ticket_info = SharedBuffer.info });
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    try server.processCrypto(.Initial, try client.clientHello(.{ .identities = &.{.{ .name = fixtures.ticket, .key = &fixtures.psk }} }));
    try testing.expect(server.peer_authentication == .psk);
}

/// Hands over a "reply" from the callback that announces the 0-RTT key, when
/// the ClientHello has not been queued yet.
const TooEarly = struct {
    var retry: []const u8 = &.{};
    var result: anyerror!void = {};

    fn onSecret(ctx: *Context, level: Level, _: []const u8) anyerror!void {
        if (level == .Initial) result = ctx.processCrypto(.Initial, retry);
    }
};

test "lifetimes: a client takes no answer to a ClientHello it has not queued" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var script = hostile.Server.init(arena);
    TooEarly.retry = try script.helloRetryRequest("some ClientHello");
    TooEarly.result = {};
    var config = fixtures.clientConfig();
    config.enable_early_data = true;
    config.resumption_psk = &fixtures.psk;
    config.resumption_ticket = fixtures.ticket;
    var client = try Context.init(config, .{ .on_secret_available = TooEarly.onSecret });
    defer client.deinit();
    // The retry would build a second hello over the memory of the first.
    try testing.expectError(error.ConnectionClosed, client.startClientHandshake());
    try testing.expectError(error.UnexpectedMessage, TooEarly.result);
}
