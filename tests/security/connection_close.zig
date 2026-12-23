// SPDX-License-Identifier: Apache-2.0
//! Closing, alerts and re-entry (RFC 8446 §6).
//!
//! A callback may close the connection or hand over more data. These tests pin
//! what the Context still does, still holds and still has to send afterwards.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const sct = @import("sct");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

// build.zig lists test roots one by one; this file is one, these are not.
test {
    _ = @import("protocol_rules.zig");
    _ = @import("early_data_rules.zig");
    _ = @import("secret_wipe.zig");
    _ = @import("client_hello_lists.zig");
    _ = @import("signature_choice.zig");
    _ = @import("callback_lifetimes.zig");
    _ = @import("resumption_hash.zig");
    _ = @import("external_psk.zig");
    _ = @import("early_data_suite.zig");
    _ = @import("ticket_psk.zig");
    _ = @import("negotiation_rules.zig");
    _ = @import("extension_rules.zig");
    _ = @import("server_hello_rules.zig");
}

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;
const SessionTicket = tls13.ParsedNewSessionTicket;
const clientConfig = fixtures.clientConfig;
const serverConfig = fixtures.serverConfig;
const poll = fixtures.poll;
const relay = fixtures.relay;
const runClient = fixtures.runClient;

const overRecords = fixtures.overRecords;

fn inMode(config: tls13.Config, mode: tls13.TransportMode) tls13.Config {
    return if (mode == .tls) overRecords(config) else config;
}

const close_notify = [_]u8{ 1, 0 };
const new_session_ticket = [_]u8{ 4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 0x55, 0, 0 };
const key_update = [_]u8{ 24, 0, 0, 1, 0 };

fn expectWiped(ctx: *Context) !void {
    try testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
    try testing.expect(!ctx.handshakeComplete());
    for ([_]Level{ .Initial, .Handshake, .Application }) |level| {
        try testing.expect(!ctx.secrets.slot(level, .send).valid);
        try testing.expect(!ctx.secrets.slot(level, .recv).valid);
    }
    try testing.expect(!ctx.secrets.exporter_master.valid);
    try testing.expect(ctx.handshake_secret == null);
}

/// Nothing that uses or announces a secret works on a terminated context.
fn expectSecretsRefused(ctx: *Context) !void {
    var out: [32]u8 = undefined;
    try testing.expectError(error.UnexpectedMessage, ctx.exportSecret("EXPORTER-x", &out));
    try testing.expectError(error.UnexpectedMessage, ctx.exportKeyingMaterial("EXPORTER-x", "context", &out));
    try testing.expectError(error.UnexpectedMessage, ctx.sendKeyUpdate(false));
    try testing.expectError(error.UnexpectedMessage, ctx.checkAndTriggerKeyUpdate(99, 100, 50));
}

// ---------------------------------------------------------------------------
// F1: closing from inside a callback
// ---------------------------------------------------------------------------

/// Closes the connection at one chosen callback and counts what follows.
const Closer = struct {
    const Event = enum { ticket_lookup, handshake_secret, metadata, sct_list, application_secret, peer_finished, complete, session_ticket };

    var close_at: Event = .complete;
    var closed = false;
    var after_close: usize = 0;
    /// on_sct_list is not given the Context.
    var subject: *Context = undefined;

    fn on(ctx: *Context, event: Event) !void {
        if (closed) {
            after_close += 1;
        } else if (event == close_at) {
            closed = true;
            try ctx.sendCloseNotify();
        }
    }
    fn onTicketLookup(ctx: *Context, identity: []const u8) ?[]const u8 {
        on(ctx, .ticket_lookup) catch return null;
        return fixtures.lookupTicket(ctx, identity);
    }
    fn onSecret(ctx: *Context, level: Level, _: []const u8) anyerror!void {
        try on(ctx, if (level == .Application) .application_secret else .handshake_secret);
    }
    fn onMetadata(ctx: *Context, _: tls13.HandshakeMetadata) anyerror!void {
        try on(ctx, .metadata);
    }
    fn onSctList(_: []const sct.SignedCertificateTimestamp) anyerror!void {
        try on(subject, .sct_list);
    }
    fn onPeerFinished(ctx: *Context) anyerror!void {
        try on(ctx, .peer_finished);
    }
    fn onComplete(ctx: *Context) anyerror!void {
        try on(ctx, .complete);
    }
    fn onSessionTicket(ctx: *Context, _: SessionTicket) anyerror!void {
        try on(ctx, .session_ticket);
    }
    fn callbacks(event: Event) tls13.Callbacks {
        close_at = event;
        closed = false;
        after_close = 0;
        return .{
            .on_ticket_lookup = onTicketLookup,
            .on_secret_available = onSecret,
            .on_handshake_metadata = onMetadata,
            .on_peer_finished = onPeerFinished,
            .on_handshake_complete = onComplete,
            .on_session_ticket = onSessionTicket,
        };
    }
};

fn expectClosedByCallback(arena: std.mem.Allocator, ctx: *Context, result: anyerror!void) !void {
    errdefer std.debug.print("closed at {s}: result={any}, callbacks after close={d}\n", .{ @tagName(Closer.close_at), result, Closer.after_close });
    try testing.expect(Closer.closed);
    try testing.expectEqual(@as(usize, 0), Closer.after_close);
    try testing.expectError(error.ConnectionClosed, result);
    try expectWiped(ctx);
    try expectSecretsRefused(ctx);
    try testing.expectError(error.UnexpectedMessage, ctx.processCrypto(.Application, &new_session_ticket));
    // The orderly close_notify is still there to send, at a level the peer has
    // keys for, and no fatal alert.
    const client = ctx.config.role == .Client;
    const level: Level = switch (Closer.close_at) {
        .ticket_lookup => .Initial,
        .handshake_secret, .metadata, .sct_list => .Handshake,
        // Until its Finished is sent, a client still sends with Handshake keys.
        .application_secret, .peer_finished => if (client) .Handshake else .Application,
        .complete, .session_ticket => .Application,
    };
    try fixtures.expectAlert(arena, ctx, level, close_notify);
}

test "close F1a: a client callback that closes ends the handshake there" {
    for ([_]Closer.Event{ .handshake_secret, .metadata, .application_secret, .peer_finished, .complete, .session_ticket }) |event| for ([_]tls13.TransportMode{ .quic, .tls }) |mode| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var server = try Context.init(inMode(serverConfig(), mode), .{});
        defer server.deinit();
        var client = try Context.init(inMode(clientConfig(), mode), Closer.callbacks(event));
        defer client.deinit();
        var result: anyerror!void = relay(arena, &client, &server);
        if (event == .session_ticket) {
            try result;
            result = client.processCrypto(.Application, &new_session_ticket);
        }
        try expectClosedByCallback(arena, &client, result);
    };
}

test "close F1b: a server callback that closes ends the handshake there" {
    for ([_]Closer.Event{ .ticket_lookup, .handshake_secret, .metadata, .application_secret, .peer_finished, .complete }) |event| for ([_]tls13.TransportMode{ .quic, .tls }) |mode| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var server = try Context.init(inMode(serverConfig(), mode), Closer.callbacks(event));
        defer server.deinit();
        var config = clientConfig();
        config.resumption_psk = &fixtures.psk;
        config.resumption_ticket = fixtures.ticket;
        var client = try Context.init(inMode(config, mode), .{});
        defer client.deinit();
        try expectClosedByCallback(arena, &server, relay(arena, &client, &server));
    };
}

test "close: a server that fails after the client's Finished sends its alert at Application" {
    const Refuse = struct {
        fn onPeerFinished(_: *Context) anyerror!void {
            return error.NotToday;
        }
    };
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(overRecords(serverConfig()), .{ .on_peer_finished = Refuse.onPeerFinished });
    defer server.deinit();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try testing.expectError(error.NotToday, relay(arena, &client, &server));
    try fixtures.expectAlert(arena, &server, .Application, .{ 2, 80 });
}

test "close F1c: closing at the first of several offered tickets looks up no other" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(overRecords(serverConfig()), Closer.callbacks(.ticket_lookup));
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    client.quic_transport_parameters = null;
    const hello = try client.clientHello(.{ .identities = &.{
        .{ .name = "nobody-issued-this", .key = &fixtures.psk },
        .{ .name = fixtures.ticket, .key = &fixtures.psk },
    } });
    try expectClosedByCallback(arena, &server, server.processCrypto(.Initial, hello));
}

test "close F1d: closing from on_sct_list ends the handshake there" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = clientConfig();
    config.on_sct_list = Closer.onSctList;
    var client = try Context.init(overRecords(config), Closer.callbacks(.sct_list));
    defer client.deinit();
    Closer.subject = &client;
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), null));
    try server.encryptedExtensions();
    try server.flight.certificate(certs.ed25519);
    try client.processCrypto(.Handshake, try server.flight.take());
    // One v1 SCT: log id, timestamp, no extensions, a one-byte signature.
    const entry = [_]u8{0} ++ [_]u8{0xA5} ** 32 ++ [_]u8{0} ** 8 ++ [_]u8{ 0, 0 } ++ [_]u8{ 4, 3, 0, 1, 0 };
    client.peer_sct_list = try testing.allocator.dupe(u8, &([_]u8{ 0, entry.len } ++ entry));
    try server.certificateVerify(certs.ed25519_key);
    try server.flight.finished();
    try expectClosedByCallback(arena, &client, client.processCrypto(.Handshake, try server.flight.take()));
}

// ---------------------------------------------------------------------------
// F2: nothing usable is left after a fatal alert in either direction
// ---------------------------------------------------------------------------

const Counter = struct {
    var fired: usize = 0;
    fn onSecret(_: *Context, _: Level, _: []const u8) anyerror!void {
        fired += 1;
    }
    fn onFinished(_: *Context) anyerror!void {
        fired += 1;
    }
    fn callbacks() tls13.Callbacks {
        fired = 0;
        return .{ .on_secret_available = onSecret, .on_peer_finished = onFinished, .on_handshake_complete = onFinished };
    }
};

fn expectPublicMethodsInert(ctx: *Context) !void {
    try expectSecretsRefused(ctx);
    Counter.fired = 0;
    try testing.expectError(error.UnexpectedMessage, ctx.installTrafficSecret(.Application, .send, tls13.Secret.empty()));
    try testing.expectError(error.UnexpectedMessage, ctx.markLocalFinished());
    try testing.expectError(error.UnexpectedMessage, ctx.confirmPeerFinished());
    try testing.expectError(error.UnexpectedMessage, ctx.startClientHandshake());
    try testing.expectEqual(@as(usize, 0), Counter.fired);
    try testing.expect(!ctx.handshakeComplete());
}

test "close F2a: a fatal alert from the peer wipes the secrets" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try Context.init(clientConfig(), Counter.callbacks());
    defer client.deinit();
    try runClient(arena_state.allocator(), &client, .complete);
    try testing.expectError(error.PeerFatalAlert, client.deliverAlert(.Application, &.{ 2, 40 }));
    try expectPublicMethodsInert(&client);
    try expectWiped(&client);
}

test "close F2b: sending a fatal alert wipes the secrets" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(overRecords(clientConfig()), Counter.callbacks());
    defer client.deinit();
    try runClient(arena, &client, .complete);
    try client.sendInternalError();
    try expectPublicMethodsInert(&client);
    try expectWiped(&client);
    try fixtures.expectAlert(arena, &client, .Application, .{ 2, 80 });
}

test "close F2c: close_notify stays deliverable but ends the use of secrets" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // Over records: QUIC refuses sendKeyUpdate anyway.
    var client = try Context.init(overRecords(clientConfig()), Counter.callbacks());
    defer client.deinit();
    try runClient(arena, &client, .complete);
    const send_slot = client.secrets.slot(.Application, .send);
    const send_secret = send_slot.value;
    try client.sendCloseNotify();
    try expectPublicMethodsInert(&client);
    // The embedder may still seal the alert with the current key, and the
    // client Finished that must precede it is not dropped.
    try testing.expect(send_slot.valid);
    try testing.expectEqualSlices(u8, send_secret.slice(), send_slot.value.slice());
    try testing.expectEqualSlices(tls13.HsType, &.{.finished}, try hostile.messageTypes(arena, try poll(arena, &client, .Handshake)));
    try fixtures.expectAlert(arena, &client, .Application, close_notify);
}

test "close F2d (control): close_notify from the peer closes only its direction" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try runClient(arena_state.allocator(), &client, .complete);
    try client.deliverAlert(.Application, &close_notify);
    try testing.expect(client.handshakeComplete());
    var out: [32]u8 = undefined;
    try client.exportSecret("EXPORTER-x", &out);
    try client.sendKeyUpdate(false);
}

// ---------------------------------------------------------------------------
// F6: what is still queued when a fatal alert goes out
// ---------------------------------------------------------------------------

test "close F6a: a server flight that failed half-way is not sent" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = serverConfig();
    config.server_key_der = certs.ml_dsa_65_key; // another key type
    var server = try Context.init(overRecords(config), .{});
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    client.quic_transport_parameters = null;
    if (server.processCrypto(.Initial, try client.clientHello(.{}))) |_| return error.TestUnexpectedResult else |_| {}
    // It failed at the signature, after the ServerHello.
    try testing.expect(server.negotiatedSignatureScheme() != null);
    // The client never sees the ServerHello, so it could not read an alert
    // protected with Handshake keys.
    try fixtures.expectAlert(arena, &server, .Initial, .{ 2, 80 });
    try testing.expectEqualSlices(u8, &.{}, try poll(arena, &server, .Handshake));
    try testing.expectEqualSlices(u8, &.{}, try poll(arena, &server, .Application));
}

test "close F6b: a client flight that failed half-way is not sent" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = clientConfig();
    config.client_cert_der = certs.client_chain_leaf;
    config.client_key_der = "not a private key";
    var client = try Context.init(overRecords(config), .{});
    defer client.deinit();
    if (runClient(arena, &client, .complete_with_request)) |_| return error.TestUnexpectedResult else |_| {}
    const queued = try poll(arena, &client, .Handshake);
    try testing.expectEqualSlices(u8, &.{ 2, @intFromEnum(client.sentAlert().?) }, queued);
    try testing.expectEqualSlices(u8, &.{}, try poll(arena, &client, .Application));
}

test "close F6c (control): an error after completion does not drop our Finished or KeyUpdate" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(overRecords(serverConfig()), .{});
    defer server.deinit();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try client.startClientHandshake();
    try server.processCrypto(.Initial, try poll(arena, &client, .Initial));
    try client.processCrypto(.Initial, try poll(arena, &server, .Initial));
    try client.processCrypto(.Handshake, try poll(arena, &server, .Handshake));
    try client.sendKeyUpdate(false);
    // Neither has been polled when the peer misbehaves.
    try testing.expectError(error.UnexpectedMessage, client.processCrypto(.Application, &.{ 20, 0, 0, 0 }));
    try server.processCrypto(.Handshake, try poll(arena, &client, .Handshake));
    try testing.expect(server.handshakeComplete());
    try testing.expectEqualSlices(u8, &(key_update ++ [_]u8{ 2, 10 }), try poll(arena, &client, .Application));
}

// ---------------------------------------------------------------------------
// Phase after ServerHello
// ---------------------------------------------------------------------------

test "close T1: the client reports keys_installed after ServerHello" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), null));
    try testing.expectEqual(tls13.HandshakePhase.keys_installed, client.phase);
}

// ---------------------------------------------------------------------------
// F3: processCrypto called from a callback
// ---------------------------------------------------------------------------

/// Hands `data` to processCrypto from inside a callback, once.
const Feeder = struct {
    var data: []const u8 = &.{};
    var fed = false;
    var swallow = false;
    var result: anyerror!void = {};
    var tickets: usize = 0;

    fn feed(ctx: *Context) anyerror!void {
        if (fed) return;
        fed = true;
        result = ctx.processCrypto(.Application, data);
        if (!swallow) return result;
    }
    fn onTicket(_: *Context, _: SessionTicket) anyerror!void {
        tickets += 1;
    }
    fn onTicketFeed(ctx: *Context, _: SessionTicket) anyerror!void {
        tickets += 1;
        try feed(ctx);
    }
    fn arm(bytes: []const u8) void {
        data = bytes;
        fed = false;
        swallow = false;
        result = {};
        tickets = 0;
    }
};

test "close F3a: a client accepts a buffered ticket from on_handshake_complete and on_peer_finished" {
    for ([_]tls13.Callbacks{
        .{ .on_handshake_complete = Feeder.feed, .on_session_ticket = Feeder.onTicket },
        .{ .on_peer_finished = Feeder.feed, .on_session_ticket = Feeder.onTicket },
    }) |callbacks| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        Feeder.arm(&new_session_ticket);
        var client = try Context.init(clientConfig(), callbacks);
        defer client.deinit();
        try runClient(arena_state.allocator(), &client, .complete);
        try testing.expect(client.handshakeComplete());
        try testing.expectEqual(@as(usize, 1), Feeder.tickets);
        // Still connected, not reset by the outer call.
        try client.processCrypto(.Application, &new_session_ticket);
        try testing.expectEqual(@as(usize, 2), Feeder.tickets);
    }
}

test "close F3b: a server accepts a buffered KeyUpdate from on_handshake_complete" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    Feeder.arm(&key_update);
    var server = try Context.init(overRecords(serverConfig()), .{ .on_handshake_complete = Feeder.feed });
    defer server.deinit();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try relay(arena_state.allocator(), &client, &server);
    try testing.expect(server.handshakeComplete());
    try testing.expectEqual(@as(u32, 2), server.getKeyGeneration(.Application, .recv));
}

/// Feeds from the second Application secret, the earliest point at which both
/// keys of that level are known.
const ApplicationKeys = struct {
    var installs: usize = 0;

    fn onSecret(ctx: *Context, level: Level, _: []const u8) anyerror!void {
        if (level != .Application) return;
        installs += 1;
        if (installs == 2) try Feeder.feed(ctx);
    }
};

// RFC 8446 §4.4.1: the transcript behind Finished and CertificateVerify holds
// handshake messages only. The client computes both after these callbacks, and
// only a real server notices when they cover something else.
test "close F3f: Application data passed on before the client Finished is sent does not corrupt it" {
    for ([_][]const u8{ &new_session_ticket, &key_update }) |data| {
        for ([_]tls13.Callbacks{
            .{ .on_peer_finished = Feeder.feed },
            .{ .on_secret_available = ApplicationKeys.onSecret },
        }) |callbacks| {
            for ([_]bool{ false, true }) |mtls| {
                var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
                defer arena_state.deinit();
                Feeder.arm(data);
                ApplicationKeys.installs = 0;
                var config = clientConfig();
                if (mtls) {
                    config.client_cert_der = certs.client_chain_leaf;
                    config.client_key_der = certs.client_chain_leaf_key;
                }
                const server_config = if (mtls) fixtures.mtlsServerConfig() else serverConfig();
                const records = data.ptr == &key_update;
                var client = try Context.init(if (records) overRecords(config) else config, callbacks);
                defer client.deinit();
                var server = try Context.init(if (records) overRecords(server_config) else server_config, .{});
                defer server.deinit();
                try relay(arena_state.allocator(), &client, &server);
                try testing.expect(Feeder.fed);
                try testing.expect(client.handshakeComplete());
                try testing.expect(server.handshakeComplete());
            }
        }
    }
}

test "close F3g: a server accepts a buffered KeyUpdate once it has both Application keys" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    Feeder.arm(&key_update);
    ApplicationKeys.installs = 0;
    var server = try Context.init(overRecords(serverConfig()), .{ .on_secret_available = ApplicationKeys.onSecret });
    defer server.deinit();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try relay(arena_state.allocator(), &client, &server);
    try testing.expect(Feeder.fed);
    try testing.expect(server.handshakeComplete());
    try testing.expectEqual(@as(u32, 2), server.getKeyGeneration(.Application, .recv));
}

/// Hands the server's flight to processCrypto as soon as the client has both
/// Handshake keys, as a QUIC stack with buffered Handshake packets may.
const EarlyFlight = struct {
    var flight: []const u8 = &.{};
    var installs: usize = 0;

    fn onSecret(ctx: *Context, level: Level, _: []const u8) anyerror!void {
        if (level != .Handshake) return;
        installs += 1;
        if (installs == 2) try ctx.processCrypto(.Handshake, flight);
    }
};

test "close F3e: a client accepts the server flight from on_secret_available" {
    for ([_]bool{ false, true }) |with_psk| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        EarlyFlight.installs = 0;
        var config = clientConfig();
        if (with_psk) {
            config.resumption_psk = &fixtures.psk;
            config.resumption_ticket = fixtures.ticket;
        }
        var client = try Context.init(config, .{ .on_secret_available = EarlyFlight.onSecret });
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.init(arena);
        const hello = try server.serverHello(try poll(arena, &client, .Initial), if (with_psk) &fixtures.psk else null);
        try server.encryptedExtensions();
        if (!with_psk) {
            try server.flight.certificate(certs.ed25519);
            try server.certificateVerify(certs.ed25519_key);
        }
        try server.flight.finished();
        EarlyFlight.flight = try server.flight.take();
        try client.processCrypto(.Initial, hello);
        try testing.expect(client.handshakeComplete());
        try testing.expectEqual(tls13.HandshakePhase.application_ready, client.phase);
        try client.processCrypto(.Application, &new_session_ticket);
    }
}

test "close F3c (control): a Finished that does not verify never makes the client connected" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    Feeder.arm(&new_session_ticket);
    var client = try Context.init(clientConfig(), .{ .on_peer_finished = Feeder.feed, .on_handshake_complete = Feeder.feed });
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), null));
    try server.encryptedExtensions();
    try server.flight.certificate(certs.ed25519);
    try server.certificateVerify(certs.ed25519_key);
    try server.flight.finished();
    const flight = try arena.dupe(u8, try server.flight.take());
    flight[flight.len - 1] ^= 1;
    try testing.expectError(error.FinishedVerifyFailed, client.processCrypto(.Handshake, flight));
    try testing.expect(!Feeder.fed);
    try testing.expect(client.peer_flight != .client_connected);
}

test "close F3d: a nested call at the level being processed is refused, even if the callback ignores it" {
    for ([_]bool{ false, true }) |swallow| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        // Large enough that appending it would move the buffer the outer call
        // is reading from.
        Feeder.arm(try std.mem.concat(arena, u8, &([_][]const u8{&new_session_ticket} ** 200)));
        Feeder.swallow = swallow;
        var client = try Context.init(clientConfig(), .{ .on_session_ticket = Feeder.onTicketFeed });
        defer client.deinit();
        try runClient(arena, &client, .complete);
        const expected: anyerror = if (swallow) error.ConnectionClosed else error.ReentrantCall;
        try testing.expectError(expected, client.processCrypto(.Application, &new_session_ticket));
        try testing.expectError(error.ReentrantCall, Feeder.result);
        try testing.expectEqual(@as(usize, 1), Feeder.tickets);
        try expectWiped(&client);
        try fixtures.expectAlert(arena, &client, .Application, .{ 2, 80 });
    }
}
