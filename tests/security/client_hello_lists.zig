// SPDX-License-Identifier: Apache-2.0
//! ClientHello extensions that hold a list must be well-formed: RFC 8446 §6.2
//! answers a wrong length with decode_error. connection_close.zig runs these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const full = @import("tls13_full");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const server_name = 0x0000;
const signature_algorithms = 0x000d;
const alpn = 0x0010;

/// A valid ClientHello body whose extension `kind` holds `data`.
fn helloWith(arena: std.mem.Allocator, kind: u16, data: []const u8) ![]const u8 {
    var peer = try hostile.Client.init(arena);
    defer peer.deinit();
    const body = (try peer.clientHello(.{}))[4..];
    // clientHello() always sends signature_algorithms = { ed25519 }.
    const original = [_]u8{ 0, signature_algorithms, 0, 4, 0, 2, 8, 7 };
    const at = std.mem.indexOf(u8, body, &original) orelse return error.TestExtensionMissing;
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(arena, body[0..at]);
    if (kind != signature_algorithms) try out.appendSlice(arena, &original);
    try out.appendSlice(arena, body[at + original.len ..]);
    // Only the total changes: withExtensions rewrites it from what follows.
    const removed = body.len - out.items.len;
    const total_at = 2 + 32 + 1 + body[34] + 2 + 2 + 2;
    const total = std.mem.readInt(u16, body[total_at..][0..2], .big) - @as(u16, @intCast(removed));
    std.mem.writeInt(u16, out.items[total_at..][0..2], total, .big);

    var ext: std.ArrayList(u8) = .empty;
    try ext.appendSlice(arena, &.{ 0, @intCast(kind), 0, @intCast(data.len) });
    try ext.appendSlice(arena, data);
    return hostile.withExtensions(arena, out.items, ext.items);
}

fn expectMalformed(kind: u16, cases: []const []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (cases) |data| {
        errdefer std.debug.print("accepted: {x}\n", .{data});
        const body = try helloWith(arena, kind, data);
        try testing.expectError(error.MalformedExtensions, full.parseClientHello(arena, body));

        var server = try tls13.Context.init(fixtures.serverConfig(), .{});
        defer server.deinit();
        const message = try tls13.encodeHandshake(arena, .client_hello, body);
        try testing.expectError(error.MalformedExtensions, server.processCrypto(.Initial, message));
        const decode_error = [_]u8{ 2, 50 };
        try testing.expectEqualSlices(u8, &decode_error, try fixtures.poll(arena, &server, .Initial));
    }
}

test "ClientHello lists: a malformed server_name is refused" {
    try expectMalformed(server_name, &.{
        &.{}, // no list
        &.{0},
        &.{ 0, 0 }, // empty list
        &.{ 0, 5, 0, 0, 1, 'a' }, // list longer than the extension
        &.{ 0, 3, 0, 0, 1, 'a' }, // list shorter than the extension
        &.{ 0, 4, 0, 0, 2, 'a' }, // name longer than the list
        &.{ 0, 5, 0, 0, 1, 'a', 0 }, // incomplete second entry
        &.{ 0, 3, 0, 0, 0 }, // empty host name
        &.{ 0, 4, 7, 0, 2, 'a' }, // unknown name type with a wrong length
        &.{ 0, 8, 0, 0, 1, 'a', 0, 0, 1, 'b' }, // two host names
    });
}

test "ClientHello lists: a malformed signature_algorithms is refused" {
    try expectMalformed(signature_algorithms, &.{
        &.{},
        &.{8},
        &.{ 0, 0 },
        &.{ 0, 3, 8, 7, 8 },
        &.{ 0, 4, 8, 7 },
        &.{ 0, 2, 8, 7, 0 },
    });
}

test "ClientHello lists: a malformed ALPN list is refused" {
    try expectMalformed(alpn, &.{
        &.{},
        &.{0},
        &.{ 0, 0 },
        &.{ 0, 4, 2, 'h', '3' },
        &.{ 0, 2, 2, 'h', '3' },
        &.{ 0, 3, 3, 'h', '3' },
        &.{ 0, 1, 0 }, // empty name
        &.{ 0, 4, 2, 'h', '3', 0 }, // empty name after a good one
    });
}

test "ClientHello lists: well-formed lists are used" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const named = try full.parseClientHello(arena, try helloWith(arena, server_name, &.{ 0, 4, 0, 0, 1, 'a' }));
    try testing.expectEqualStrings("a", named.server_name.?);
    // RFC 6066 §3: an unknown name type is ignored. It starts with a 16-bit
    // length, so what follows it can still be read.
    const unknown = try full.parseClientHello(arena, try helloWith(arena, server_name, &.{ 0, 3, 7, 0, 0 }));
    try testing.expect(unknown.server_name == null);
    const mixed = try full.parseClientHello(arena, try helloWith(arena, server_name, &.{ 0, 8, 7, 0, 1, 'x', 0, 0, 1, 'a' }));
    try testing.expectEqualStrings("a", mixed.server_name orelse return error.TestHostNameMissing);

    // Unknown schemes (here GREASE) are skipped.
    const signed = try full.parseClientHello(arena, try helloWith(arena, signature_algorithms, &.{ 0, 4, 0x0a, 0x0a, 8, 7 }));
    try testing.expectEqualSlices(full.SignatureScheme, &.{.ed25519}, signed.signature_algorithms.?);
    const protocols = try full.parseClientHello(arena, try helloWith(arena, alpn, &.{ 0, 5, 2, 'h', '3', 1, 'x' }));
    try testing.expectEqual(@as(usize, 2), protocols.alpn_list.?.len);
    try testing.expectEqualStrings("x", protocols.alpn_list.?[1]);
}
