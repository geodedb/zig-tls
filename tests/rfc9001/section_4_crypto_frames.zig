//! RFC 9001 §4: carrying TLS messages in CRYPTO frames.
//!
//! The library hands over and takes handshake bytes per encryption level.
//! Frames, packets, offsets and acknowledgments belong to the QUIC stack.

const std = @import("std");
const testing = std.testing;
const alert = @import("alert");
const pair = @import("pair.zig");

const Context = pair.Context;

// Handshake message types (RFC 8446 §4).
const client_hello = 1;
const server_hello = 2;
const encrypted_extensions = 8;
const certificate = 11;
const certificate_verify = 15;
const finished = 20;

test "RFC 9001 §4.1.4: every message is sent at its encryption level" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(pair.clientConfig(), .{});
    defer client.deinit();
    var server = try Context.init(pair.serverConfig(), .{});
    defer server.deinit();

    try client.startClientHandshake();
    const hello = try pair.poll(arena, &client, .Initial);
    try testing.expectEqualSlices(u8, &.{client_hello}, try pair.messageTypes(arena, hello));
    try testing.expectEqual(0, (try pair.poll(arena, &client, .Handshake)).len);

    try server.processCrypto(.Initial, hello);
    const initial = try pair.poll(arena, &server, .Initial);
    const handshake = try pair.poll(arena, &server, .Handshake);
    try testing.expectEqualSlices(u8, &.{server_hello}, try pair.messageTypes(arena, initial));
    try testing.expectEqualSlices(u8, &.{ encrypted_extensions, certificate, certificate_verify, finished }, try pair.messageTypes(arena, handshake));

    try client.processCrypto(.Initial, initial);
    try client.processCrypto(.Handshake, handshake);
    try testing.expectEqual(0, (try pair.poll(arena, &client, .Initial)).len);
    const last = try pair.poll(arena, &client, .Handshake);
    try testing.expectEqualSlices(u8, &.{finished}, try pair.messageTypes(arena, last));
    try testing.expectEqual(0, (try pair.poll(arena, &client, .Application)).len);

    try server.processCrypto(.Handshake, last);
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
}

test "RFC 9001 §4.1.3: messages may arrive in pieces of any size" {
    for ([_]usize{ 1, 5, 1000 }) |piece| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client = try Context.init(pair.clientConfig(), .{});
        defer client.deinit();
        var server = try Context.init(pair.serverConfig(), .{});
        defer server.deinit();

        try client.startClientHandshake();
        while (try pair.relay(arena, &client, &server, piece) + try pair.relay(arena, &server, &client, piece) > 0) {}
        try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    }
}

test "RFC 9001 §4.1.3: a message at another encryption level ends the handshake" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(pair.clientConfig(), .{});
    defer client.deinit();
    var server = try Context.init(pair.serverConfig(), .{});
    defer server.deinit();

    try client.startClientHandshake();
    try server.processCrypto(.Initial, try pair.poll(arena, &client, .Initial));
    try client.processCrypto(.Initial, try pair.poll(arena, &server, .Initial));
    try testing.expectError(error.UnexpectedMessage, client.processCrypto(.Initial, try pair.poll(arena, &server, .Handshake)));
    try testing.expectEqual(.unexpected_message, client.sentAlert().?);
    try testing.expect(!client.handshakeComplete());
}

test "RFC 9001 §4.8, §8.1: without a common protocol the connection ends with error 0x178" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client_config = pair.clientConfig();
    client_config.alpn_protocols = &.{"h3"};
    var server_config = pair.serverConfig();
    server_config.alpn_protocols = &.{"doq"};
    var client = try Context.init(client_config, .{});
    defer client.deinit();
    var server = try Context.init(server_config, .{});
    defer server.deinit();

    try client.startClientHandshake();
    try testing.expectError(error.AlpnNegotiationFailed, server.processCrypto(.Initial, try pair.poll(arena, &client, .Initial)));
    try testing.expectEqual(0x178, alert.toQuicCryptoError(server.sentAlert().?));
}
