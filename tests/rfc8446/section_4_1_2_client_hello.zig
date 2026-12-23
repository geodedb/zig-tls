//! RFC 8446 §4.1.2: the ClientHello that a client sends, read from its bytes.
//!
//! How a server treats a ClientHello: section_4_2_extensions.zig and
//! tests/security.

const std = @import("std");
const testing = std.testing;
const wire = @import("wire.zig");

const Hello = wire.Hello;

fn sent(arena: std.mem.Allocator, config: anytype) !Hello {
    return Hello.read(arena, try wire.clientHello(arena, config));
}

test "RFC 8446 §4.1.2: a client sends the legacy fields TLS 1.3 prescribes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const hello = try sent(arena_state.allocator(), wire.clientConfig());
    try testing.expectEqualSlices(u8, &.{ 3, 3 }, hello.legacy_version);
    // No compatibility mode, so the session ID is empty.
    try testing.expectEqual(@as(usize, 0), hello.session_id.len);
    try testing.expectEqualSlices(u8, &.{0}, hello.compression);
}

test "RFC 8446 §4.1.2: every ClientHello has a new random" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const first = try sent(arena, wire.clientConfig());
    const second = try sent(arena, wire.clientConfig());
    try testing.expect(!std.mem.eql(u8, first.random, second.random));
    // Not only a part of it.
    for ([_]usize{ 0, 8, 16, 24 }) |at| {
        try testing.expect(!std.mem.eql(u8, first.random[at..][0..8], second.random[at..][0..8]));
    }
}

test "RFC 8446 §4.1.2: the cipher suites are the configured ones, in order of preference" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = wire.clientConfig();
    try testing.expectEqualSlices(u8, "\x13\x02\x13\x01", (try sent(arena, config)).cipher_suites);
    config.supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256};
    try testing.expectEqualSlices(u8, "\x13\x01", (try sent(arena, config)).cipher_suites);
}

test "RFC 8446 §4.2, §9.2: a client sends the mandatory extensions with the right contents" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = wire.clientConfig();
    config.alpn_protocols = &.{ "h2", "http/1.1" };
    const hello = try sent(arena, config);
    const group = std.mem.toBytes(std.mem.nativeToBig(u16, wire.group_id));

    try hello.expectExtension(0x0000, "\x00\x16\x00\x00\x13ed25519.example.com"); // server_name (RFC 6066 §3)
    try hello.expectExtension(0x000a, "\x00\x02" ++ group); // supported_groups
    try hello.expectExtension(0x000d, "\x00\x02\x08\x07"); // signature_algorithms: ed25519
    try hello.expectExtension(0x0010, "\x00\x0c\x02h2\x08http/1.1"); // ALPN (RFC 7301 §3.1)
    try hello.expectExtension(0x002b, "\x02\x03\x04"); // supported_versions: TLS 1.3 only

    // key_share: one share, for a group from supported_groups.
    const shares = try hello.extension(0x0033) orelse return error.TestMissingExtension;
    var expected: [6]u8 = undefined;
    std.mem.writeInt(u16, expected[0..2], 4 + wire.client_share_len, .big);
    expected[2..4].* = group;
    std.mem.writeInt(u16, expected[4..6], wire.client_share_len, .big);
    try testing.expectEqualSlices(u8, &expected, shares[0..6]);
    try testing.expectEqual(@as(usize, 6 + wire.client_share_len), shares.len);

    // Without a PSK, the extensions about one are absent, and over records so
    // are the QUIC transport parameters (RFC 9001 §8.2).
    for ([_]u16{ 0x0029, 0x002a, 0x002d, 0x0039 }) |id| {
        try testing.expectEqual(null, try hello.extension(id));
    }
}

test "RFC 9001 §8.2: over QUIC the ClientHello carries the transport parameters" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var config = wire.clientConfig();
    config.transport_mode = .quic;
    config.quic_transport_parameters = "\x01\x01\x05"; // max_idle_timeout
    try (try sent(arena_state.allocator(), config)).expectExtension(0x0039, "\x01\x01\x05");
}
