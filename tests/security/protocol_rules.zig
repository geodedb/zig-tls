// SPDX-License-Identifier: Apache-2.0
//! Protocol rules a hostile or broken peer may violate, beyond message order
//! (auth_ordering.zig) and closing (connection_close.zig, which runs these).

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;
const clientConfig = fixtures.clientConfig;
const serverConfig = fixtures.serverConfig;
const poll = fixtures.poll;
const relay = fixtures.relay;
const runClient = fixtures.runClient;

// ---------------------------------------------------------------------------
// ALPN: the server selects one protocol the client offered (RFC 7301 §3.1, §3.2)
// ---------------------------------------------------------------------------

const AlpnResult = struct { err: ?anyerror, selected: ?[]const u8, alert: []const u8 };

/// Run a client that offered `offered` up to EncryptedExtensions carrying the
/// ALPN extension data `answer`.
fn clientAfterAlpn(arena: std.mem.Allocator, offered: ?[]const []const u8, answer: []const u8) !AlpnResult {
    var config = clientConfig();
    config.alpn_protocols = offered;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), null));
    const n: u8 = @intCast(answer.len);
    const extensions = try std.mem.concat(arena, u8, &.{ &.{ 0, 0x10, 0, n }, answer, &.{ 0, 0x39, 0, 0 } });
    try server.flight.send(.encrypted_extensions, try std.mem.concat(arena, u8, &.{ &.{ 0, @intCast(extensions.len) }, extensions }));
    const err: ?anyerror = if (client.processCrypto(.Handshake, try server.flight.take())) |_| null else |e| e;
    return .{
        .err = err,
        .selected = if (client.negotiatedAlpn()) |name| try arena.dupe(u8, name) else null,
        .alert = try poll(arena, &client, .Handshake),
    };
}

test "alpn: a client refuses a protocol it did not offer" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    for ([_]?[]const []const u8{ &.{ "h3", "hq" }, &.{}, null }) |offered| {
        const result = try clientAfterAlpn(arena_state.allocator(), offered, &.{ 0, 3, 2, 'h', '2' });
        try testing.expectEqual(@as(?anyerror, error.ForbiddenExtension), result.err);
        try testing.expectEqual(@as(?[]const u8, null), result.selected);
        try testing.expectEqualSlices(u8, &.{ 2, 47 }, result.alert);
    }
}

test "alpn: a client refuses an answer that is not exactly one protocol" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    for ([_][]const u8{
        &.{}, // no list
        &.{ 0, 0 }, // empty list
        &.{ 0, 1, 0 }, // empty name
        &.{ 0, 4, 2, 'h', '3' }, // list longer than the extension
        &.{ 0, 3, 3, 'h', '3' }, // name longer than the list
        &.{ 0, 3, 2, 'h', '3', 0 }, // bytes after the list
        &.{ 0, 6, 2, 'h', '3', 2, 'h', 'q' }, // two names
    }) |answer| {
        const result = try clientAfterAlpn(arena_state.allocator(), &.{ "h3", "hq" }, answer);
        try testing.expectEqual(@as(?anyerror, error.MalformedExtensions), result.err);
        try testing.expectEqualSlices(u8, &.{ 2, 50 }, result.alert);
    }
}

test "alpn (control): a client accepts any protocol it offered" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const result = try clientAfterAlpn(arena_state.allocator(), &.{ "h3", "hq" }, &.{ 0, 3, 2, 'h', 'q' });
    try testing.expectEqual(@as(?anyerror, null), result.err);
    try testing.expectEqualStrings("hq", result.selected.?);
}
