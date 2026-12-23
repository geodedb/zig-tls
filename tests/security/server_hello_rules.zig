// SPDX-License-Identifier: Apache-2.0
//! Which ServerHello extensions a client accepts (RFC 8446 §4.1.3, §4.2,
//! §4.2.1, §4.2.11). connection_close.zig runs these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;

const tls_1_3 = "\x00\x2b\x00\x02\x03\x04"; // supported_versions
const first_psk = "\x00\x29\x00\x02\x00\x00"; // pre_shared_key

const Case = struct {
    /// The extensions after the server's genuine key_share.
    extensions: []const u8,
    /// What the length of the extensions says beyond their real length.
    overstated: i8 = 0,
    err: ?anyerror,
};

/// Whether a client, resuming a session or not, accepts such a ServerHello.
fn receive(case: Case, resume_session: bool) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = fixtures.clientConfig();
    if (resume_session) {
        config.resumption_psk = &fixtures.psk;
        config.resumption_ticket = fixtures.ticket;
    }
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    const genuine = try server.serverHello(try fixtures.poll(arena, &client, .Initial), null);

    const before = 2 + 32 + 1 + 2 + 1; // with an empty session id
    const share = hostile.findExtension(genuine[4..], 0x33).?;
    var head: [6]u8 = undefined;
    const len = @as(i32, @intCast(4 + share.len + case.extensions.len)) + case.overstated;
    std.mem.writeInt(u16, head[0..2], @intCast(len), .big);
    std.mem.writeInt(u16, head[2..4], 0x33, .big);
    std.mem.writeInt(u16, head[4..6], @intCast(share.len), .big);
    const body = try std.mem.concat(arena, u8, &.{ genuine[4..][0..before], &head, share, case.extensions });
    return client.processCrypto(.Initial, try tls13.encodeHandshake(arena, .server_hello, body));
}

fn expectAll(cases: []const Case, resume_session: bool) !void {
    for (cases) |case| {
        errdefer std.debug.print("{x} {d}\n", .{ case.extensions, case.overstated });
        const result = receive(case, resume_session);
        if (case.err) |err| try testing.expectError(err, result) else try result;
    }
}

test "ServerHello: supported_versions must be there and select TLS 1.3" {
    try expectAll(&.{
        .{ .extensions = tls_1_3, .err = null },
        .{ .extensions = "", .err = error.UnsupportedVersion },
        .{ .extensions = "\x00\x2b\x00\x02\x03\x03", .err = error.UnsupportedVersion },
        .{ .extensions = "\x00\x2b\x00\x03\x03\x04\x00", .err = error.UnsupportedVersion },
        .{ .extensions = "\x00\x2b\x00\x00", .err = error.UnsupportedVersion },
    }, false);
}

test "ServerHello: the extensions fill the message exactly" {
    try expectAll(&.{
        .{ .extensions = tls_1_3, .overstated = 1, .err = error.UnexpectedMessage },
        .{ .extensions = tls_1_3 ++ "\x00", .overstated = -1, .err = error.UnexpectedMessage },
        // An extension cut short in its header, and one in its data.
        .{ .extensions = tls_1_3 ++ "\x00\x33", .err = error.UnexpectedMessage },
        .{ .extensions = tls_1_3 ++ "\x00\x29\x00\x02\x00", .err = error.UnexpectedMessage },
    }, false);
}

test "ServerHello: no extension appears twice" {
    try expectAll(&.{
        .{ .extensions = tls_1_3 ++ tls_1_3, .err = error.DuplicateExtension },
        .{ .extensions = tls_1_3 ++ "\x00\x33\x00\x00", .err = error.DuplicateExtension },
        .{ .extensions = tls_1_3 ++ first_psk ++ first_psk, .err = error.DuplicateExtension },
    }, true);
}

test "ServerHello: pre_shared_key selects the one PSK the client offered" {
    try expectAll(&.{
        .{ .extensions = tls_1_3, .err = null },
        .{ .extensions = tls_1_3 ++ first_psk, .err = null },
        .{ .extensions = tls_1_3 ++ "\x00\x29\x00\x02\x00\x01", .err = error.PskIndexOutOfRange },
        .{ .extensions = tls_1_3 ++ "\x00\x29\x00\x03\x00\x00\x00", .err = error.UnexpectedMessage },
    }, true);
}

test "ServerHello: a server writes the PSK it selected, or none" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    for ([_]?u16{ null, 0, 5, 0x0102 }) |index| {
        const body = try tls13_full.buildServerHello(arena_state.allocator(), @splat(0x5a), .TLS_AES_128_GCM_SHA256, .x25519, &([_]u8{0x42} ** 32), null, null, index);
        const written = hostile.findExtension(body, 0x29);
        if (index) |i|
            try testing.expectEqual(i, std.mem.readInt(u16, written.?[0..2], .big))
        else
            try testing.expect(written == null);
    }
}
