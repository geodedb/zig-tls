// SPDX-License-Identifier: Apache-2.0
//! The PSK of a ticket: Context.resumptionPsk (RFC 8446 §4.6.1, §7.1).
//! connection_close.zig runs these.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const key_schedule = @import("quic_tls");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Suite = tls13_full.CipherSuite;
const poll = fixtures.poll;

fn fromHex(comptime text: []const u8) [text.len / 2]u8 {
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

test "ticket PSK: RFC 8448 section 3" {
    const resumption_master = fromHex("7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c");
    var ctx = try Context.init(fixtures.serverConfig(), .{});
    defer ctx.deinit();
    ctx.secrets.resumption_master.store(.Application, .sha256, tls13.Secret.fromSlice(.sha256, &resumption_master));
    var out: [48]u8 = undefined;
    const expected = fromHex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3");
    try testing.expectEqualSlices(u8, &expected, try ctx.resumptionPsk(&.{ 0, 0 }, &out));
}

/// What the scripted peer behind `flight` computes once both Finished are in
/// its transcript.
fn expectedPsk(flight: anytype, nonce: []const u8) ![]const u8 {
    const kind = flight.transcript.kind;
    const resumption = key_schedule.deriveSecretHash(kind, &masterSecret(kind, &flight.handshake_secret), "res master", flight.transcript.hash().slice());
    const out = try flight.arena.alloc(u8, key_schedule.digestLength(kind));
    try key_schedule.expandLabelHash(kind, &resumption, "resumption", nonce, out);
    return out;
}

fn masterSecret(kind: tls13.Hash, handshake_secret: *const tls13.Secret) tls13.Secret {
    const derived = key_schedule.deriveSecretHash(kind, handshake_secret, "derived", key_schedule.hashBytes(kind, "").slice());
    return key_schedule.extractHash(kind, derived.slice(), key_schedule.zeroSecret(kind).slice());
}

test "ticket PSK: a server's covers the transcript up to the client's Finished" {
    // With client authentication that is more than one message.
    for ([_]bool{ false, true }) |mtls| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var server = try Context.init(if (mtls) fixtures.mtlsServerConfig() else fixtures.serverConfig(), .{});
        defer server.deinit();
        var client = try fixtures.clientAfterServerFlight(arena, &server);
        defer client.deinit();
        if (mtls) try client.flight.certificate(null);
        try client.flight.finished();
        try server.processCrypto(.Handshake, try client.flight.take());
        var out: [32]u8 = undefined;
        try testing.expectEqualSlices(u8, try expectedPsk(&client.flight, "nonce"), try server.resumptionPsk("nonce", &out));
    }
}

test "ticket PSK: a client's covers the transcript up to its own Finished" {
    for ([_]Suite{ .TLS_AES_128_GCM_SHA256, .TLS_AES_256_GCM_SHA384 }) |suite| for ([_]bool{ false, true }) |mtls| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var config = fixtures.clientConfig();
        config.supported_cipher_suites = &.{suite};
        var client = try Context.init(config, .{});
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.initWithSuite(arena, suite);
        try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), null));
        try server.encryptedExtensions();
        if (mtls) try server.certificateRequest();
        try server.flight.certificate(certs.ed25519);
        try server.certificateVerify(certs.ed25519_key);
        try server.flight.finished();
        try client.processCrypto(.Handshake, try server.flight.take());
        try server.flight.transcript.add(arena, try poll(arena, &client, .Handshake));
        var out: [48]u8 = undefined;
        const got = try client.resumptionPsk("nonce", &out);
        try testing.expectEqual(@as(usize, if (suite == .TLS_AES_256_GCM_SHA384) 48 else 32), got.len);
        try testing.expectEqualSlices(u8, try expectedPsk(&server.flight, "nonce"), got);
    };
}

test "ticket: a malformed NewSessionTicket is a decoding error" {
    // lifetime, age_add, nonce, ticket and extensions.
    const good = [_]u8{ 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 0x55, 0, 0 };
    const Case = struct { body: []const u8, err: ?anyerror };
    for ([_]Case{
        .{ .body = &good, .err = null },
        .{ .body = &(good ++ [_]u8{0}), .err = error.TrailingBytes },
        .{ .body = good[0..13], .err = error.TooShort },
        .{ .body = good[0..4], .err = error.TooShort },
        .{ .body = good[0..9] ++ &[_]u8{ 0, 0, 0, 0 }, .err = error.InvalidTicketLength },
    }) |case| {
        errdefer std.debug.print("{x}\n", .{case.body});
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client = try Context.init(fixtures.clientConfig(), .{});
        defer client.deinit();
        try fixtures.runClient(arena, &client, .complete);
        const result = client.processCrypto(.Application, try tls13.encodeHandshake(arena, .new_session_ticket, case.body));
        const err = case.err orelse {
            try result;
            continue;
        };
        try testing.expectError(err, result);
        try testing.expectEqual(50, @intFromEnum(client.sentAlert() orelse return error.TestNoAlert)); // decode_error
    }
}

/// A server's ticket database and a client's session cache with one entry each,
/// filled the way an application does it.
const Session = struct {
    const Entry = struct { psk: [48]u8 = undefined, len: usize = 0, suite: Suite = undefined, name: [8]u8 = undefined };
    var issued: Entry = .{};
    var received: Entry = .{};
    /// The next ticket the server issues.
    var number: u8 = 0;

    fn issue(server: *Context) anyerror!void {
        number += 1;
        issued.name = @splat(number);
        issued.suite = server.negotiated_cipher_suite.?;
        issued.len = (try server.resumptionPsk(&.{number}, &issued.psk)).len;
    }

    fn message(arena: std.mem.Allocator) ![]const u8 {
        const body = try tls13.buildNewSessionTicket(arena, .{
            .ticket_lifetime = 60,
            .ticket_age_add = 0,
            .ticket_nonce = &.{number},
            .ticket = &issued.name,
        });
        return tls13.encodeHandshake(arena, .new_session_ticket, body);
    }

    fn receive(client: *Context, ticket: tls13.ParsedNewSessionTicket) anyerror!void {
        received.name = ticket.ticket[0..8].*;
        received.suite = client.negotiated_cipher_suite.?;
        received.len = (try client.resumptionPsk(ticket.ticket_nonce, &received.psk)).len;
    }

    fn lookup(_: *Context, name: []const u8) ?[]const u8 {
        return if (std.mem.eql(u8, name, &issued.name)) issued.psk[0..issued.len] else null;
    }

    fn describe(_: *Context, _: []const u8) ?tls13.TicketInfo {
        return .{ .cipher_suite = issued.suite, .age_add = 0, .age_ms = 0 };
    }
};

test "ticket PSK: our client and server resume with it, again and again" {
    for ([_]Suite{ .TLS_AES_128_GCM_SHA256, .TLS_AES_256_GCM_SHA384 }) |suite| for ([_]tls13.TransportMode{ .quic, .tls }) |mode| {
        var store = fixtures.ReplayStore{};
        for (0..3) |round| {
            var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena_state.deinit();
            const arena = arena_state.allocator();
            var client_config = fixtures.clientConfig();
            client_config.transport_mode = mode;
            client_config.supported_cipher_suites = &.{ .TLS_AES_128_GCM_SHA256, .TLS_AES_256_GCM_SHA384 };
            const cached = Session.received;
            if (round != 0) {
                client_config.resumption_psk = cached.psk[0..cached.len];
                client_config.resumption_ticket = &cached.name;
                client_config.resumption_cipher_suite = cached.suite;
                client_config.enable_early_data = true;
            }
            var server_config = fixtures.earlyDataServerConfig(&store);
            server_config.transport_mode = mode;
            server_config.supported_cipher_suites = &.{suite};
            var client = try Context.init(client_config, .{ .on_session_ticket = Session.receive });
            defer client.deinit();
            var server = try Context.init(server_config, .{
                .on_handshake_complete = Session.issue,
                .on_ticket_lookup = Session.lookup,
                .on_ticket_info = Session.describe,
            });
            defer server.deinit();
            try fixtures.relay(arena, &client, &server);
            try testing.expect(client.handshakeComplete() and server.handshakeComplete());
            try testing.expectEqual(round != 0, client.peer_authentication == .psk);
            try testing.expectEqual(round != 0, client.early_data == .accepted and server.early_data == .accepted);

            try client.processCrypto(.Application, try Session.message(arena));
            try testing.expectEqualSlices(u8, Session.issued.psk[0..Session.issued.len], Session.received.psk[0..Session.received.len]);
            // Another connection, another PSK.
            if (round != 0) try testing.expect(!std.mem.eql(u8, &cached.psk, &Session.received.psk));
        }
    };
}

test "ticket PSK: every nonce gives another one, and a wrong call none" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var out: [48]u8 = undefined;
    var server = try Context.init(fixtures.serverConfig(), .{});
    defer server.deinit();
    try testing.expectError(error.UnexpectedMessage, server.resumptionPsk("", &out));
    var client = try fixtures.clientAfterServerFlight(arena, &server);
    defer client.deinit();
    // Not before the client's Finished.
    try testing.expectError(error.UnexpectedMessage, server.resumptionPsk("", &out));
    try client.flight.finished();
    try server.processCrypto(.Handshake, try client.flight.take());

    const first = try arena.dupe(u8, try server.resumptionPsk("", &out));
    try testing.expect(!std.mem.eql(u8, first, try server.resumptionPsk(&.{0}, &out)));
    try testing.expectEqualSlices(u8, first, try server.resumptionPsk("", out[0..32]));
    try testing.expectError(error.BufferTooSmall, server.resumptionPsk("", out[0..31]));
    try testing.expectError(error.ContextTooLong, server.resumptionPsk(&([_]u8{0} ** 256), &out));
    try server.sendInternalError();
    try testing.expectError(error.UnexpectedMessage, server.resumptionPsk("", &out));
}

const Captured = struct {
    var handshake: [2]tls13.Secret = undefined;

    fn onMetadata(ctx: *Context, _: tls13.HandshakeMetadata) anyerror!void {
        handshake[@intFromEnum(ctx.config.role)] = ctx.handshake_secret.?;
    }
};

test "ticket PSK: the secrets behind it are wiped" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const callbacks = tls13.Callbacks{ .on_handshake_metadata = Captured.onMetadata };
    var client = try Context.init(fixtures.clientConfig(), callbacks);
    defer client.deinit();
    var server = try Context.init(fixtures.serverConfig(), callbacks);
    defer server.deinit();
    try fixtures.relay(arena_state.allocator(), &client, &server);
    for ([_]*Context{ &client, &server }) |ctx| {
        // The master secret leads to every traffic secret.
        const master = masterSecret(.sha256, &Captured.handshake[@intFromEnum(ctx.config.role)]);
        try testing.expect(std.mem.indexOf(u8, std.mem.asBytes(ctx), master.slice()) == null);
        // The resumption master secret goes with the connection.
        const resumption = ctx.secrets.resumption_master.value;
        try testing.expect(ctx.secrets.resumption_master.valid);
        try testing.expect(std.mem.indexOf(u8, std.mem.asBytes(ctx), resumption.slice()) != null);
        try ctx.sendInternalError();
        try testing.expect(std.mem.indexOf(u8, std.mem.asBytes(ctx), resumption.slice()) == null);
    }
}
