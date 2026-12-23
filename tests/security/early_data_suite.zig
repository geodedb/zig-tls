// SPDX-License-Identifier: Apache-2.0
//! Early data is protected with the cipher suite of the ticket (RFC 8446
//! §4.2.10), which need not be the first the client lists nor the one the
//! server chooses. connection_close.zig runs these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Suite = tls13_full.CipherSuite;
const Level = tls13.EncryptionLevel;
const poll = fixtures.poll;

const aes128: Suite = .TLS_AES_128_GCM_SHA256;
const aes256: Suite = .TLS_AES_256_GCM_SHA384;
const chacha: Suite = .TLS_CHACHA20_POLY1305_SHA256;

/// The connection the ticket came from.
const Ticket = struct {
    var suite: Suite = aes128;
    const long = [_]u8{0x43} ** 48;

    fn key() []const u8 {
        return if (suite == aes256) &long else &fixtures.psk;
    }
    fn lookup(_: *Context, name: []const u8) ?[]const u8 {
        return if (std.mem.eql(u8, name, fixtures.ticket)) key() else null;
    }
    fn describe(_: *Context, _: []const u8) ?tls13.TicketInfo {
        var info = fixtures.fresh_ticket;
        info.cipher_suite = suite;
        return info;
    }
};

/// What each side announces for early data, indexed by role.
const Early = struct {
    var secrets: [2]?tls13.Secret = undefined;
    var suites: [2]?Suite = undefined;

    fn onSecret(ctx: *Context, level: Level, secret: []const u8) anyerror!void {
        if (level != .Initial) return;
        const role = @intFromEnum(ctx.config.role);
        secrets[role] = tls13.Secret.fromSlice(if (secret.len == 48) .sha384 else .sha256, secret);
        suites[role] = ctx.earlyDataCipherSuite();
    }
};

fn clientConfig(mode: tls13.TransportMode, suites: []const Suite) tls13.Config {
    var config = fixtures.clientConfig();
    config.transport_mode = mode;
    config.supported_cipher_suites = suites;
    config.enable_early_data = true;
    config.resumption_psk = Ticket.key();
    config.resumption_ticket = fixtures.ticket;
    config.resumption_cipher_suite = Ticket.suite;
    return config;
}

const Outcome = struct { status: tls13.EarlyDataStatus, resumed: bool };

/// Complete a handshake and check that both sides agree about early data.
fn connect(mode: tls13.TransportMode, client_suites: []const Suite, server_suites: []const Suite) !Outcome {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var store = fixtures.ReplayStore{};
    var server_config = fixtures.earlyDataServerConfig(&store);
    server_config.transport_mode = mode;
    server_config.supported_cipher_suites = server_suites;
    Early.secrets = .{ null, null };
    Early.suites = .{ null, null };
    var client = try Context.init(clientConfig(mode, client_suites), .{ .on_secret_available = Early.onSecret });
    defer client.deinit();
    var server = try Context.init(server_config, .{
        .on_secret_available = Early.onSecret,
        .on_ticket_lookup = Ticket.lookup,
        .on_ticket_info = Ticket.describe,
    });
    defer server.deinit();
    try fixtures.relay(arena_state.allocator(), &client, &server);
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    try testing.expectEqual(client.early_data, server.early_data);
    try testing.expectEqual(client.peer_authentication == .psk, server.peer_authentication == .psk);
    return .{ .status = client.early_data, .resumed = client.peer_authentication == .psk };
}

const modes = [_]tls13.TransportMode{ .quic, .tls };

test "early data suite: both sides use the ticket's, which the client lists last" {
    for ([_]Suite{ aes128, aes256 }) |suite| for (modes) |mode| {
        Ticket.suite = suite;
        const suites: []const Suite = if (suite == aes128) &.{ aes256, aes128 } else &.{ aes128, aes256 };
        const outcome = try connect(mode, suites, &.{suite});
        try testing.expectEqual(Outcome{ .status = .accepted, .resumed = true }, outcome);
        const client = Early.secrets[@intFromEnum(tls13.Role.Client)].?;
        const server = Early.secrets[@intFromEnum(tls13.Role.Server)].?;
        try testing.expectEqual(@as(usize, if (suite == aes256) 48 else 32), client.slice().len);
        try testing.expectEqualSlices(u8, client.slice(), server.slice());
        try testing.expectEqual([2]?Suite{ suite, suite }, Early.suites);
    };
}

test "early data suite: a server that chooses another suite refuses only the early data" {
    for (modes) |mode| {
        // The other hash: the ticket does not fit either.
        Ticket.suite = aes128;
        try testing.expectEqual(Outcome{ .status = .rejected, .resumed = false }, try connect(mode, &.{ aes128, aes256 }, &.{ aes256, aes128 }));
        try testing.expect(Early.secrets[@intFromEnum(tls13.Role.Server)] == null);
        Ticket.suite = aes256;
        try testing.expectEqual(Outcome{ .status = .rejected, .resumed = false }, try connect(mode, &.{ aes256, aes128 }, &.{ aes128, aes256 }));
        if (comptime tls13.fips_enabled) continue;
        // The same hash: the connection is resumed.
        Ticket.suite = aes128;
        try testing.expectEqual(Outcome{ .status = .rejected, .resumed = true }, try connect(mode, &.{ aes128, chacha }, &.{ chacha, aes128 }));
        try testing.expect(Early.secrets[@intFromEnum(tls13.Role.Server)] == null);
        Ticket.suite = chacha;
        try testing.expectEqual(Outcome{ .status = .accepted, .resumed = true }, try connect(mode, &.{ aes128, chacha }, &.{ chacha, aes128 }));
        try testing.expectEqual([2]?Suite{ chacha, chacha }, Early.suites);
    }
}

test "early data suite: a client refuses early data accepted with another suite" {
    // It was encrypted for the ticket's suite, so the server cannot have it.
    for ([_]Suite{ aes128, chacha }) |suite| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        Ticket.suite = aes128;
        var client = try Context.init(clientConfig(.quic, &.{ aes128, chacha }), .{});
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.initWithSuite(arena, suite);
        try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), Ticket.key()));
        try server.flight.send(.encrypted_extensions, &.{ 0, 8, 0, 0x39, 0, 0, 0, 0x2a, 0, 0 });
        const result = client.processCrypto(.Handshake, try server.flight.take());
        if (suite == aes128) {
            try result;
            try testing.expectEqual(tls13.EarlyDataStatus.accepted, client.early_data);
        } else {
            try testing.expectError(error.ForbiddenExtension, result);
            try testing.expectEqualSlices(u8, &.{ 2, 47 }, try poll(arena, &client, .Handshake));
        }
    }
}

/// What a client with these suites offers for the ticket.
fn offer(suites: []const Suite, suite: ?Suite) !struct { psk: bool, early_data: bool, status: tls13.EarlyDataStatus, protects: ?Suite } {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    Early.secrets = .{ null, null };
    var config = clientConfig(.quic, suites);
    config.resumption_cipher_suite = suite;
    var client = try Context.init(config, .{ .on_secret_available = Early.onSecret });
    defer client.deinit();
    try client.startClientHandshake();
    const hello = try tls13_full.parseClientHello(arena, (try poll(arena, &client, .Initial))[4..]);
    try testing.expectEqual(hello.early_data, Early.secrets[@intFromEnum(tls13.Role.Client)] != null);
    return .{ .psk = hello.pre_shared_key != null, .early_data = hello.early_data, .status = client.early_data, .protects = client.earlyDataCipherSuite() };
}

test "early data suite: offered only if the client still has the ticket's suite" {
    Ticket.suite = chacha;
    // Same hash: resumption alone still works.
    var got = try offer(&.{aes128}, chacha);
    try testing.expect(got.psk and !got.early_data and got.protects == null);
    try testing.expectEqual(tls13.EarlyDataStatus.not_offered, got.status);
    // No suite of that hash: nothing to resume with.
    for ([_]?Suite{ chacha, null }) |suite| {
        got = try offer(&.{aes256}, suite);
        try testing.expect(!got.psk and !got.early_data and got.protects == null);
        try testing.expectEqual(tls13.EarlyDataStatus.not_offered, got.status);
    }
}

test "early data suite: without the setting it is known only if one suite fits" {
    Ticket.suite = aes128;
    var got = try offer(&.{ aes256, aes128 }, null);
    try testing.expect(got.early_data);
    try testing.expectEqual(@as(?Suite, aes128), got.protects);
    got = try offer(&.{ aes128, aes256, chacha }, null);
    try testing.expect(got.early_data);
    try testing.expectEqual(@as(?Suite, null), got.protects);
}
