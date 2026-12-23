// SPDX-License-Identifier: Apache-2.0
//! An external PSK is tied to one hash, SHA-256 if none is stated (RFC 8446
//! §4.2.11), whatever the order of the cipher suites. connection_close.zig runs
//! these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Suite = tls13_full.CipherSuite;
const poll = fixtures.poll;

const psk = [_]u8{0x51} ** 32;
const identity = "provisioned";
const sha256_only: []const Suite = &.{.TLS_AES_128_GCM_SHA256};
const sha384_only: []const Suite = &.{.TLS_AES_256_GCM_SHA384};
const sha384_first: []const Suite = &.{ .TLS_AES_256_GCM_SHA384, .TLS_AES_128_GCM_SHA256 };

fn with(base: tls13.Config, suites: []const Suite, hash: tls13.Hash) tls13.Config {
    var config = base;
    config.supported_cipher_suites = suites;
    config.external_psk = &psk;
    config.external_psk_identity = identity;
    config.external_psk_hash = hash;
    return config;
}

/// The identities of the PSKs in a framed ClientHello, and the binder length.
fn offered(arena: std.mem.Allocator, hello: []const u8) !?struct { name: []const u8, binder_len: usize } {
    const parsed = try tls13_full.parseClientHello(arena, hello[4..]);
    const extension = parsed.pre_shared_key orelse return null;
    try testing.expectEqual(@as(usize, 1), extension.identities.len);
    return .{ .name = extension.identities[0].identity, .binder_len = extension.binders[0].len };
}

const Authentication = @FieldType(Context, "peer_authentication");

/// How the server of a completed handshake was authenticated.
fn connect(client_config: tls13.Config, server_config: tls13.Config) !Authentication {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try Context.init(client_config, .{});
    defer client.deinit();
    var server = try Context.init(server_config, .{});
    defer server.deinit();
    try fixtures.relay(arena_state.allocator(), &client, &server);
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    try testing.expectEqual(client.peer_authentication == .psk, server.peer_authentication == .psk);
    return client.peer_authentication;
}

test "external PSK: used with a suite of its hash, whatever the client lists first" {
    const client = fixtures.clientConfig();
    const server = fixtures.serverConfig();
    try testing.expectEqual(.psk, try connect(with(client, sha384_first, .sha256), with(server, sha256_only, .sha256)));
    try testing.expectEqual(.psk, try connect(with(client, sha256_only, .sha256), with(server, sha256_only, .sha256)));
    const sha256_first: []const Suite = &.{ .TLS_AES_128_GCM_SHA256, .TLS_AES_256_GCM_SHA384 };
    try testing.expectEqual(.psk, try connect(with(client, sha256_first, .sha384), with(server, sha384_only, .sha384)));
}

test "external PSK: not offered without a suite of its hash" {
    for ([_][]const Suite{ sha384_only, sha256_only }, [_]tls13.Hash{ .sha256, .sha384 }) |suites, hash| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client = try Context.init(with(fixtures.clientConfig(), suites, hash), .{});
        defer client.deinit();
        try client.startClientHandshake();
        try testing.expect(try offered(arena, try poll(arena, &client, .Initial)) == null);
        // The certificate still does.
        try testing.expectEqual(.certificate, try connect(with(fixtures.clientConfig(), suites, hash), with(fixtures.serverConfig(), suites, hash)));
    }
}

test "external PSK: a server that chose a suite of the other hash passes over it" {
    const client = with(fixtures.clientConfig(), sha384_first, .sha256);
    try testing.expectEqual(.certificate, try connect(client, with(fixtures.serverConfig(), sha384_only, .sha256)));
    // The sides disagree about the hash: no binder can be checked.
    try testing.expectEqual(.certificate, try connect(client, with(fixtures.serverConfig(), sha384_only, .sha384)));
    try testing.expectEqual(.certificate, try connect(client, with(fixtures.serverConfig(), sha256_only, .sha384)));
}

test "external PSK: a server with nothing else refuses the connection" {
    var server = with(fixtures.serverConfig(), sha384_first, .sha256);
    server.server_cert_der = null;
    server.server_key_der = null;
    const client = with(fixtures.clientConfig(), sha384_first, .sha256);
    if (connect(client, server)) |_| return error.TestUnexpectedResult else |_| {}
    // What the CHANGELOG tells its operator to do, on both sides.
    var fixed = server;
    fixed.external_psk_hash = .sha384;
    try testing.expectEqual(.psk, try connect(with(fixtures.clientConfig(), sha384_first, .sha384), fixed));
}

test "external PSK: a client refuses it with a suite of the other hash" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(with(fixtures.clientConfig(), sha384_first, .sha256), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.initWithSuite(arena, .TLS_AES_256_GCM_SHA384);
    const hello = try server.serverHello(try poll(arena, &client, .Initial), &psk);
    try testing.expectError(error.IllegalCipherSuiteSelected, client.processCrypto(.Initial, hello));
}

test "external PSK: after a HelloRetryRequest it is kept or dropped by the hash" {
    for ([_]Suite{ .TLS_AES_128_GCM_SHA256, .TLS_AES_256_GCM_SHA384 }) |suite| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client = try Context.init(with(fixtures.clientConfig(), sha384_first, .sha256), .{});
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.initWithSuite(arena, suite);
        const first = try poll(arena, &client, .Initial);
        try testing.expectEqual(@as(usize, 32), (try offered(arena, first)).?.binder_len);
        try client.processCrypto(.Initial, try server.helloRetryRequest(first));
        const second = try poll(arena, &client, .Initial);
        const keeps = suite == .TLS_AES_128_GCM_SHA256;
        try testing.expectEqual(keeps, try offered(arena, second) != null);
        try client.processCrypto(.Initial, try server.serverHello(second, if (keeps) &psk else null));
        try server.encryptedExtensions();
        if (!keeps) {
            try server.flight.certificate(certs.ed25519);
            try server.certificateVerify(certs.ed25519_key);
        }
        try server.flight.finished();
        try client.processCrypto(.Handshake, try server.flight.take());
        try testing.expect(client.handshakeComplete());
    }
}

test "external PSK: a server uses it after its HelloRetryRequest" {
    for ([_]tls13.Hash{ .sha256, .sha384 }) |hash| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var server = try Context.init(with(fixtures.serverConfig(), sha256_only, hash), .{});
        defer server.deinit();
        var peer = try hostile.Client.init(arena);
        defer peer.deinit();
        const identities: []const hostile.Client.Identity = &.{.{ .name = identity, .key = &psk, .external = true }};
        try server.processCrypto(.Initial, try peer.clientHello(.{ .empty_share = true, .identities = identities }));
        const cookie = try peer.absorbRetry(try poll(arena, &server, .Initial));
        try server.processCrypto(.Initial, try peer.clientHello(.{ .cookie = cookie, .identities = identities }));
        const selected = hash == .sha256;
        try testing.expectEqual(selected, server.peer_authentication == .psk);
        if (selected) peer.psk = &psk;
        try peer.absorbServerFlight(try poll(arena, &server, .Initial), try poll(arena, &server, .Handshake));
        try peer.flight.finished();
        try server.processCrypto(.Handshake, try peer.flight.take());
        try testing.expect(server.handshakeComplete());
    }
}

test "external PSK: offered when the ticket fits no suite" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = with(fixtures.clientConfig(), sha256_only, .sha256);
    config.resumption_psk = &([_]u8{0x43} ** 48);
    config.resumption_ticket = fixtures.ticket;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    const psks = (try offered(arena, try poll(arena, &client, .Initial))) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings(identity, psks.name);
    try testing.expectEqual(@as(usize, 32), psks.binder_len);
    try testing.expectEqual(.psk, try connect(config, with(fixtures.serverConfig(), sha256_only, .sha256)));
}
