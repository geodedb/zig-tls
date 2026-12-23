//! RFC 8446 §4.1.3: the ServerHello that a server sends, read from its bytes.
//!
//! What a client refuses in one: src/tls13/context/server_hello_parsers.zig,
//! tests/tls13_handshake_tests.zig and tests/security.

const std = @import("std");
const testing = std.testing;
const wire = @import("wire.zig");

const Hello = wire.Hello;

fn answered(arena: std.mem.Allocator, hello: []const u8) !Hello {
    return Hello.read(arena, try wire.answer(arena, wire.serverConfig(), hello));
}

test "RFC 8446 §4.1.3: a server sends the legacy fields TLS 1.3 prescribes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const hello = try answered(arena, try wire.clientHello(arena, wire.clientConfig()));
    try testing.expectEqualSlices(u8, &.{ 3, 3 }, hello.legacy_version);
    try testing.expectEqual(@as(usize, 0), hello.session_id.len);
    try testing.expectEqualSlices(u8, &.{0}, hello.compression);
}

test "RFC 8446 §4.1.3: a server echoes the client's session ID" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const plain = try wire.clientHello(arena, wire.clientConfig());
    for ([_]usize{ 1, 32 }) |len| {
        const session_id = ([_]u8{0x5a} ** 31 ++ [_]u8{0xc3})[32 - len ..];
        // The empty session ID is after the header, the version and the random.
        const at = 4 + 2 + 32;
        try testing.expectEqual(@as(u8, 0), plain[at]);
        const changed = try std.mem.concat(arena, u8, &.{ plain[0..at], &.{@intCast(len)}, session_id, plain[at + 1 ..] });
        std.mem.writeInt(u24, changed[1..4], @intCast(changed.len - 4), .big);
        try testing.expectEqualSlices(u8, session_id, (try answered(arena, changed)).session_id);
    }
}

test "RFC 8446 §4.1.3: every ServerHello has a new random, without a downgrade sentinel" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const client_hello = try wire.clientHello(arena, wire.clientConfig());
    const first = try answered(arena, client_hello);
    const second = try answered(arena, client_hello);
    for ([_]usize{ 0, 8, 16, 24 }) |at| {
        try testing.expect(!std.mem.eql(u8, first.random[at..][0..8], second.random[at..][0..8]));
    }
    for ([_]Hello{ first, second }) |hello| {
        try testing.expect(!std.mem.startsWith(u8, hello.random[24..], "DOWNGRD"));
    }
}

test "RFC 8446 §4.1.3: a server selects a cipher suite the client offered" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = wire.clientConfig();
    config.supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256};
    try testing.expectEqualSlices(u8, "\x13\x01", (try answered(arena, try wire.clientHello(arena, config))).cipher_suites);
    config.supported_cipher_suites = &.{.TLS_AES_256_GCM_SHA384};
    const only_384 = try wire.clientHello(arena, config);
    try testing.expectEqualSlices(u8, "\x13\x02", (try answered(arena, only_384)).cipher_suites);

    // None in common.
    var server_config = wire.serverConfig();
    server_config.supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256};
    try testing.expectError(error.NoCipherSuite, wire.answer(arena, server_config, only_384));
}

test "RFC 8446 §4.1.3: a ServerHello has only the extensions that establish the keys" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // ALPN is answered as well, but encrypted (§4.3.1).
    var client_config = wire.clientConfig();
    client_config.alpn_protocols = &.{"h2"};
    var server_config = wire.serverConfig();
    server_config.alpn_protocols = &.{"h2"};
    const hello = try Hello.read(arena, try wire.answer(arena, server_config, try wire.clientHello(arena, client_config)));

    try testing.expectEqual(@as(usize, 2), hello.extensions.len);
    try hello.expectExtension(0x002b, "\x03\x04"); // supported_versions: TLS 1.3
    const share = try hello.extension(0x0033) orelse return error.TestMissingExtension;
    var expected: [4]u8 = undefined;
    std.mem.writeInt(u16, expected[0..2], wire.group_id, .big);
    std.mem.writeInt(u16, expected[2..4], wire.server_share_len, .big);
    try testing.expectEqualSlices(u8, &expected, share[0..4]);
    try testing.expectEqual(@as(usize, 4 + wire.server_share_len), share.len);
}
