// SPDX-License-Identifier: Apache-2.0
//! A PSK belongs to one hash function (RFC 8446 §4.2.11). Client and server when
//! the negotiated cipher suite uses another. connection_close.zig runs these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const poll = fixtures.poll;

const long_psk = [_]u8{0x43} ** 48;

/// Offers a SHA-256 suite first, then a SHA-384 one, and a ticket.
fn resumingClient(psk: []const u8) tls13.Config {
    var config = fixtures.clientConfig();
    config.supported_cipher_suites = &.{ .TLS_AES_128_GCM_SHA256, .TLS_AES_256_GCM_SHA384 };
    config.resumption_psk = psk;
    config.resumption_ticket = fixtures.ticket;
    return config;
}

fn sha384Server() tls13.Config {
    var config = fixtures.serverConfig();
    config.supported_cipher_suites = &.{.TLS_AES_256_GCM_SHA384};
    return config;
}

/// Whether the framed ClientHello offers a PSK.
fn offersPsk(arena: std.mem.Allocator, hello: []const u8) !bool {
    return (try tls13_full.parseClientHello(arena, hello[4..])).pre_shared_key != null;
}

test "resumption hash: a client whose ticket is declined accepts a suite with the other hash" {
    for ([_]bool{ false, true }) |early_data| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var server = try Context.init(sha384Server(), .{});
        defer server.deinit();
        var config = resumingClient(&fixtures.psk);
        config.enable_early_data = early_data;
        var client = try Context.init(config, .{});
        defer client.deinit();
        try fixtures.relay(arena_state.allocator(), &client, &server);
        try testing.expect(client.handshakeComplete() and server.handshakeComplete());
        try testing.expect(client.peer_authentication == .certificate);
    }
}

/// Client Context against a scripted server that first asks for a retry.
fn afterRetry(arena: std.mem.Allocator, client: *Context, server: *hostile.Server) ![]const u8 {
    try client.startClientHandshake();
    const first = try poll(arena, client, .Initial);
    try testing.expect(try offersPsk(arena, first));
    try client.processCrypto(.Initial, try server.helloRetryRequest(first));
    return poll(arena, client, .Initial);
}

fn finishWithCertificate(client: *Context, server: *hostile.Server) !void {
    try server.encryptedExtensions();
    try server.flight.certificate(certs.ed25519);
    try server.certificateVerify(certs.ed25519_key);
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
}

test "resumption hash: a retry for the other hash drops the PSK (RFC 8446 §4.1.4)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(resumingClient(&fixtures.psk), .{});
    defer client.deinit();
    var server = hostile.Server.initWithSuite(arena, .TLS_AES_256_GCM_SHA384);
    const second = try afterRetry(arena, &client, &server);
    try testing.expect(!try offersPsk(arena, second));
    try client.processCrypto(.Initial, try server.serverHello(second, null));
    try finishWithCertificate(&client, &server);
    try testing.expect(client.handshakeComplete());
}

test "resumption hash: after that retry the server cannot select the PSK" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(resumingClient(&fixtures.psk), .{});
    defer client.deinit();
    var server = hostile.Server.initWithSuite(arena, .TLS_AES_256_GCM_SHA384);
    const second = try afterRetry(arena, &client, &server);
    try testing.expectError(error.UnexpectedPskExtension, client.processCrypto(.Initial, try server.serverHello(second, &fixtures.psk)));
}

test "resumption hash (control): a retry for the same hash keeps the PSK" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(resumingClient(&fixtures.psk), .{});
    defer client.deinit();
    var server = hostile.Server.init(arena);
    const second = try afterRetry(arena, &client, &server);
    try testing.expect(try offersPsk(arena, second));
    try client.processCrypto(.Initial, try server.serverHello(second, &fixtures.psk));
    try server.encryptedExtensions();
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
    try testing.expect(client.handshakeComplete());
}

test "resumption hash: a client refuses its PSK selected with a suite of the other hash" {
    // RFC 8446 §4.2.11: verify that the server selected a cipher suite
    // indicating a Hash associated with the PSK, or abort: illegal_parameter.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(resumingClient(&fixtures.psk), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.initWithSuite(arena, .TLS_AES_256_GCM_SHA384);
    const hello = try server.serverHello(try poll(arena, &client, .Initial), &fixtures.psk);
    try testing.expectError(error.IllegalCipherSuiteSelected, client.processCrypto(.Initial, hello));
    try testing.expect(!client.secrets.slot(.Handshake, .send).valid);
    try testing.expectEqualSlices(u8, &.{ 2, 47 }, try poll(arena, &client, .Initial));
}

fn lookupLongPsk(_: *Context, identity: []const u8) ?[]const u8 {
    return if (std.mem.eql(u8, identity, fixtures.ticket)) &long_psk else null;
}

test "resumption hash: the binder uses the hash of the ticket, not of the first suite" {
    // The PSK from a ticket is as long as the hash it belongs to (§4.6.1).
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var server = try Context.init(sha384Server(), .{ .on_ticket_lookup = lookupLongPsk });
    defer server.deinit();
    var client = try Context.init(resumingClient(&long_psk), .{});
    defer client.deinit();
    try fixtures.relay(arena_state.allocator(), &client, &server);
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    try testing.expect(client.peer_authentication == .psk and server.peer_authentication == .psk);
}

fn describeLongTicket(_: *Context, _: []const u8) ?tls13.TicketInfo {
    return .{ .cipher_suite = .TLS_AES_256_GCM_SHA384, .age_add = 0, .age_ms = 0 };
}

test "resumption hash: a server passes over a ticket of the other hash" {
    // Known from the binder of the client, or from what the server recorded.
    const Case = struct { client: tls13.Config, server: tls13.Config, callbacks: tls13.Callbacks };
    var sha256_only = resumingClient(&fixtures.psk);
    sha256_only.supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256};
    for ([_]Case{
        .{ .client = resumingClient(&fixtures.psk), .server = sha384Server(), .callbacks = .{ .on_ticket_lookup = fixtures.lookupTicket } },
        .{ .client = resumingClient(&fixtures.psk), .server = sha384Server(), .callbacks = fixtures.early_data_callbacks },
        .{ .client = sha256_only, .server = fixtures.serverConfig(), .callbacks = .{ .on_ticket_lookup = fixtures.lookupTicket, .on_ticket_info = describeLongTicket } },
    }) |case| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var server = try Context.init(case.server, case.callbacks);
        defer server.deinit();
        var client = try Context.init(case.client, .{});
        defer client.deinit();
        try fixtures.relay(arena_state.allocator(), &client, &server);
        try testing.expect(client.handshakeComplete() and server.handshakeComplete());
        try testing.expect(client.peer_authentication == .certificate);
        try testing.expect(server.peer_authentication == .none);
    }
}
