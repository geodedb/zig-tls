//! RFC 9001 §8.2: the quic_transport_parameters extension.
//!
//! The parameters themselves (RFC 9000 §18) are tested in
//! src/quic_transport_params.zig.

const std = @import("std");
const testing = std.testing;
const alert = @import("alert");
const tls13 = @import("tls13");
const pair = @import("pair.zig");

const Context = pair.Context;

test "RFC 9001 §8.2: each side receives the other's parameters unchanged" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(pair.clientConfig(), .{});
    defer client.deinit();
    var server = try Context.init(pair.serverConfig(), .{});
    defer server.deinit();

    try client.startClientHandshake();
    while (try pair.relay(arena, &client, &server, 1000) + try pair.relay(arena, &server, &client, 1000) > 0) {}
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    try testing.expectEqualSlices(u8, &pair.client_params, server.peer_quic_transport_parameters.?);
    try testing.expectEqualSlices(u8, &pair.server_params, client.peer_quic_transport_parameters.?);
}

test "RFC 9001 §8.2: the parameters are required over QUIC and refused elsewhere" {
    const Case = struct { client: tls13.TransportMode, server: tls13.TransportMode, err: anyerror, code: u64 };
    for ([_]Case{
        .{ .client = .tls, .server = .quic, .err = error.MissingTransportParameters, .code = 0x16d }, // missing_extension
        .{ .client = .quic, .server = .tls, .err = error.UnsolicitedExtension, .code = 0x16e }, // unsupported_extension
    }) |case| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client_config = pair.clientConfig();
        client_config.transport_mode = case.client;
        var server_config = pair.serverConfig();
        server_config.transport_mode = case.server;
        var client = try Context.init(client_config, .{});
        defer client.deinit();
        var server = try Context.init(server_config, .{});
        defer server.deinit();

        try client.startClientHandshake();
        try testing.expectError(case.err, server.processCrypto(.Initial, try pair.poll(arena, &client, .Initial)));
        try testing.expectEqual(case.code, alert.toQuicCryptoError(server.sentAlert().?));
    }
}

test "RFC 9000 §18.2: a client may not send parameters reserved for the server" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client_config = pair.clientConfig();
    // stateless_reset_token
    client_config.quic_transport_parameters = &([_]u8{ 0x02, 0x10 } ++ [_]u8{0xAB} ** 16);
    var client = try Context.init(client_config, .{});
    defer client.deinit();
    var server = try Context.init(pair.serverConfig(), .{});
    defer server.deinit();

    try client.startClientHandshake();
    try testing.expectError(error.InvalidTransportParameters, server.processCrypto(.Initial, try pair.poll(arena_state.allocator(), &client, .Initial)));
}
