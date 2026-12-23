// SPDX-License-Identifier: Apache-2.0
//! Protocol rules a hostile or broken peer may violate, beyond message order
//! (auth_ordering.zig) and closing (connection_close.zig, which runs these).

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;
const clientConfig = fixtures.clientConfig;
const serverConfig = fixtures.serverConfig;
const poll = fixtures.poll;
const relay = fixtures.relay;
const runClient = fixtures.runClient;
const overRecords = fixtures.overRecords;

// ---------------------------------------------------------------------------
// ALPN: the server selects one protocol the client offered (RFC 7301 §3.1, §3.2)
// ---------------------------------------------------------------------------

const AlpnResult = struct { err: ?anyerror, selected: ?[]const u8, alert: ?u8 };

/// Run a client that offered `offered` up to EncryptedExtensions carrying the
/// ALPN extension data `answer`.
fn clientAfterAlpn(arena: std.mem.Allocator, offered: ?[]const []const u8, answer: []const u8) !AlpnResult {
    var config = clientConfig();
    config.alpn_protocols = offered;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), null));
    const n: u8 = @intCast(answer.len);
    const extensions = try std.mem.concat(arena, u8, &.{ &.{ 0, 0x10, 0, n }, answer, &.{ 0, 0x39, 0, 0 } });
    try server.flight.send(.encrypted_extensions, try std.mem.concat(arena, u8, &.{ &.{ 0, @intCast(extensions.len) }, extensions }));
    const err: ?anyerror = if (client.processCrypto(.Handshake, try server.flight.take())) |_| null else |e| e;
    return .{
        .err = err,
        .selected = if (client.negotiatedAlpn()) |name| try arena.dupe(u8, name) else null,
        .alert = if (client.sentAlert()) |alert| @intFromEnum(alert) else null,
    };
}

test "alpn: a client refuses a protocol it did not offer" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    // RFC 8446 §4.2: a wrong answer is illegal_parameter, an answer to an
    // extension we did not send is unsupported_extension.
    const Case = struct { offered: ?[]const []const u8, err: anyerror, alert: u8 };
    for ([_]Case{
        .{ .offered = &.{ "h3", "hq" }, .err = error.ForbiddenExtension, .alert = 47 },
        .{ .offered = &.{}, .err = error.UnsolicitedExtension, .alert = 110 },
        .{ .offered = null, .err = error.UnsolicitedExtension, .alert = 110 },
    }) |case| {
        const result = try clientAfterAlpn(arena_state.allocator(), case.offered, &.{ 0, 3, 2, 'h', '2' });
        try testing.expectEqual(@as(?anyerror, case.err), result.err);
        try testing.expectEqual(@as(?[]const u8, null), result.selected);
        try testing.expectEqual(@as(?u8, case.alert), result.alert);
    }
}

test "alpn: a client refuses an answer that is not exactly one protocol" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    for ([_][]const u8{
        &.{}, // no list
        &.{ 0, 0 }, // empty list
        &.{ 0, 1, 0 }, // empty name
        &.{ 0, 4, 2, 'h', '3' }, // list longer than the extension
        &.{ 0, 3, 3, 'h', '3' }, // name longer than the list
        &.{ 0, 3, 2, 'h', '3', 0 }, // bytes after the list
        &.{ 0, 6, 2, 'h', '3', 2, 'h', 'q' }, // two names
    }) |answer| {
        const result = try clientAfterAlpn(arena_state.allocator(), &.{ "h3", "hq" }, answer);
        try testing.expectEqual(@as(?anyerror, error.MalformedExtensions), result.err);
        try testing.expectEqual(@as(?u8, 50), result.alert);
    }
}

test "alpn (control): a client accepts any protocol it offered" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const result = try clientAfterAlpn(arena_state.allocator(), &.{ "h3", "hq" }, &.{ 0, 3, 2, 'h', 'q' });
    try testing.expectEqual(@as(?anyerror, null), result.err);
    try testing.expectEqualStrings("hq", result.selected.?);
}

// ---------------------------------------------------------------------------
// Alerts (RFC 8446 §6)
// ---------------------------------------------------------------------------

test "alert: an error alert from the peer is fatal whatever its level says" {
    // §6: "All the alerts listed in Section 6.2 MUST be sent with
    // AlertLevel=fatal and MUST be treated as error alerts when received
    // regardless of the AlertLevel in the message. Unknown Alert types MUST be
    // treated as error alerts."
    for ([_][2]u8{ .{ 1, 40 }, .{ 1, 20 }, .{ 0, 47 }, .{ 7, 80 }, .{ 1, 200 } }) |payload| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var client = try Context.init(clientConfig(), .{});
        defer client.deinit();
        try runClient(arena_state.allocator(), &client, .complete);
        try testing.expectError(error.PeerFatalAlert, client.deliverAlert(.Application, &payload));
        try testing.expectEqual(tls13.HandshakePhase.terminated, client.phase);
        try testing.expect(!client.secrets.slot(.Application, .recv).valid);
    }
}

test "alert (control): close_notify and user_canceled do not end the connection" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try runClient(arena_state.allocator(), &client, .complete);
    try client.deliverAlert(.Application, &.{ 1, 90 });
    try client.deliverAlert(.Application, &.{ 1, 0 });
    try testing.expect(client.handshakeComplete());
}

const Description = @typeInfo(@typeInfo(@TypeOf(Context.sentAlert)).@"fn".return_type.?).optional.child;

test "alert: only TLS records carry it, never a CRYPTO stream" {
    // RFC 9001 §4.8: QUIC puts the description into CONNECTION_CLOSE.
    for ([_]tls13.TransportMode{ .quic, .tls }) |mode| for ([_]Description{ .unexpected_message, .internal_error, .close_notify }) |description| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var config = clientConfig();
        config.transport_mode = mode;
        var client = try Context.init(config, .{});
        defer client.deinit();
        try runClient(arena, &client, .complete);
        const finished = try poll(arena, &client, .Handshake);
        try testing.expect(finished.len != 0);
        try testing.expectEqual(@as(?Description, null), client.sentAlert());
        switch (description) {
            // A message only a server may get.
            .unexpected_message => try testing.expectError(error.UnexpectedMessage, client.processCrypto(.Application, &.{ 1, 0, 0, 0 })),
            .close_notify => try client.sendCloseNotify(),
            else => try client.sendFatalAlert(description),
        }
        try testing.expectEqual(@as(?Description, description), client.sentAlert());
        const level: u8 = if (description == .close_notify) 1 else 2;
        const expected: []const u8 = if (mode == .quic) &.{} else &.{ level, @intFromEnum(description) };
        try testing.expectEqualSlices(u8, &.{}, try poll(arena, &client, .Initial));
        try testing.expectEqualSlices(u8, &.{}, try poll(arena, &client, .Handshake));
        try testing.expectEqualSlices(u8, expected, try poll(arena, &client, .Application));
    };
}

test "alert: the first one is final" {
    const Ending = enum { failure, close_notify, peer };
    for ([_]tls13.TransportMode{ .quic, .tls }) |mode| for ([_]Ending{ .failure, .close_notify, .peer }) |ending| {
        errdefer std.debug.print("{t} {t}\n", .{ mode, ending });
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var config = clientConfig();
        config.transport_mode = mode;
        var client = try Context.init(config, .{});
        defer client.deinit();
        try runClient(arena, &client, .complete);
        _ = try poll(arena, &client, .Handshake);
        const first: ?Description, const bytes: []const u8 = switch (ending) {
            .failure => .{ .unexpected_message, &.{ 2, 10 } },
            .close_notify => .{ .close_notify, &.{ 1, 0 } },
            .peer => .{ null, &.{} },
        };
        switch (ending) {
            .failure => try testing.expectError(error.UnexpectedMessage, client.processCrypto(.Application, &.{ 1, 0, 0, 0 })),
            .close_notify => try client.sendCloseNotify(),
            .peer => try testing.expectError(error.PeerFatalAlert, client.deliverAlert(.Application, &.{ 2, 40 })),
        }
        // What an application may do on its way out.
        try client.sendCloseNotify();
        try client.sendFatalAlert(.internal_error);
        try client.sendCloseNotify();
        try testing.expectEqual(first, client.sentAlert());
        try testing.expectEqualSlices(u8, if (mode == .quic) &.{} else bytes, try poll(arena, &client, .Application));
        // A fatal alert wipes the secrets, also after an orderly close.
        try testing.expect(!client.secrets.slot(.Application, .send).valid);
    };
}

test "alert: one from the peer is not ours" {
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try testing.expectError(error.PeerFatalAlert, client.deliverAlert(.Initial, &.{ 2, 40 }));
    try testing.expect(client.sentAlert() == null);
}

test "transport parameters: an endpoint's own are known from the start" {
    const parameters = [_]u8{ 4, 1, 9 };
    for ([_]tls13.Role{ .Client, .Server }) |role| {
        var config = if (role == .Client) clientConfig() else serverConfig();
        config.quic_transport_parameters = &parameters;
        var ctx = try Context.init(config, .{});
        defer ctx.deinit();
        try testing.expectEqualSlices(u8, &parameters, ctx.localTransportParameters() orelse return error.TestUnexpectedResult);
        try testing.expectEqualSlices(u8, &parameters, ctx.metadataView().local_transport_parameters orelse return error.TestUnexpectedResult);
        if (role == .Client) {
            try ctx.startClientHandshake();
            try testing.expectEqualSlices(u8, &parameters, ctx.localTransportParameters() orelse return error.TestUnexpectedResult);
        }
        try ctx.setTransportParameters(&.{ 4, 1, 8 });
        try testing.expectEqualSlices(u8, &.{ 4, 1, 8 }, ctx.localTransportParameters().?);
    }
}

/// The alert must be queued at Initial: the endpoint has no Handshake key to
/// protect it with, and the peer none to read it with.
fn expectAlertAtInitial(arena: std.mem.Allocator, ctx: *Context, description: u8) !void {
    try testing.expectEqualSlices(u8, &.{}, try poll(arena, ctx, .Handshake));
    try testing.expectEqualSlices(u8, &.{}, try poll(arena, ctx, .Application));
    try fixtures.expectAlert(arena, ctx, .Initial, .{ 2, description });
}

test "alert: a client that offered no PSK calls a selected one unsupported" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    const hello = try server.serverHello(try poll(arena, &client, .Initial), &fixtures.psk);
    try testing.expectError(error.UnexpectedPskExtension, client.processCrypto(.Initial, hello));
    try expectAlertAtInitial(arena, &client, 110); // RFC 8446 §4.2
}

test "alert: a client that refuses the ServerHello answers at Initial" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    const hello = try arena.dupe(u8, try server.serverHello(try poll(arena, &client, .Initial), null));
    hello[4] = 2; // legacy_version
    try testing.expectError(error.IllegalLegacyVersion, client.processCrypto(.Initial, hello));
    try expectAlertAtInitial(arena, &client, 47);
}

test "alert: a server that refuses the second ClientHello answers at Initial" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(overRecords(serverConfig()), .{});
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    client.quic_transport_parameters = null;
    try server.processCrypto(.Initial, try client.clientHello(.{ .wrong_group = true }));
    _ = try client.absorbRetry(try poll(arena, &server, .Initial));
    try testing.expectError(error.InvalidCookie, server.processCrypto(.Initial, try client.clientHello(.{ .cookie = "forged" })));
    try expectAlertAtInitial(arena, &server, 47);
}

test "alert: a client whose embedder refuses the Handshake keys answers at Initial" {
    const Refuse = struct {
        fn onSecret(_: *Context, _: Level, _: []const u8) anyerror!void {
            return error.NoRoomForKeys;
        }
    };
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(overRecords(clientConfig()), .{ .on_secret_available = Refuse.onSecret });
    defer client.deinit();
    try testing.expectError(error.NoRoomForKeys, runClient(arena, &client, .complete));
    try expectAlertAtInitial(arena, &client, 80);
}

test "alert (control): with Handshake keys the alert goes out at Handshake" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try testing.expectError(error.UnexpectedMessage, runClient(arena, &client, .no_encrypted_extensions));
    try fixtures.expectAlert(arena, &client, .Handshake, .{ 2, 10 });
}

// ---------------------------------------------------------------------------
// KeyUpdate (RFC 8446 §4.6.3; RFC 9001 §6)
// ---------------------------------------------------------------------------

/// Updates our keys again from the callback that announces an update.
const NestedUpdate = struct {
    var armed = false;
    var announced: [2]tls13.Secret = undefined;
    var count: usize = 0;
    var queued_at_first: usize = 0;

    fn onSecret(ctx: *Context, level: Level, secret: []const u8) anyerror!void {
        if (!armed or level != .Application) return;
        announced[count] = tls13.Secret.fromSlice(.sha256, secret);
        count += 1;
        if (count != 1) return;
        queued_at_first = ctx.streams.buffers[@intFromEnum(Level.Application)].outbound.items.len;
        try ctx.sendKeyUpdate(false);
    }
};

test "key update: updating again from on_secret_available sends both messages in order" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = clientConfig();
    config.transport_mode = .tls;
    NestedUpdate.armed = false;
    NestedUpdate.count = 0;
    var client = try Context.init(config, .{ .on_secret_available = NestedUpdate.onSecret });
    defer client.deinit();
    try runClient(arena, &client, .complete);
    NestedUpdate.armed = true;
    try client.sendKeyUpdate(true);
    // The outer message asked for an update and was sent first.
    try testing.expectEqualSlices(u8, &.{ 24, 0, 0, 1, 1, 24, 0, 0, 1, 0 }, try poll(arena, &client, .Application));
    // A KeyUpdate is protected with the key it retires, so it must be there to
    // send before the new key is announced.
    try testing.expectEqual(@as(usize, 5), NestedUpdate.queued_at_first);
    const slot = client.secrets.slot(.Application, .send);
    try testing.expectEqualSlices(u8, NestedUpdate.announced[1].slice(), slot.value.slice());
    try testing.expect(!std.mem.eql(u8, NestedUpdate.announced[0].slice(), slot.value.slice()));
}

test "key update: QUIC never sends one" {
    // RFC 9001 §6: endpoints MUST NOT send a TLS KeyUpdate; the peer would
    // close the connection.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(serverConfig(), .{});
    defer server.deinit();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try relay(arena, &client, &server);
    for ([_]*Context{ &client, &server }) |ctx| {
        _ = try poll(arena, ctx, .Application); // a server's NewSessionTicket
        const slot = ctx.secrets.slot(.Application, .send);
        const before = slot.value;
        try testing.expectError(error.UnexpectedMessage, ctx.sendKeyUpdate(false));
        try testing.expectError(error.UnexpectedMessage, ctx.sendKeyUpdate(true));
        try testing.expectError(error.UnexpectedMessage, ctx.checkAndTriggerKeyUpdate(90, 100, 90));
        try testing.expect(!try ctx.checkAndTriggerKeyUpdate(89, 100, 90));
        try testing.expectEqualSlices(u8, before.slice(), slot.value.slice());
        try testing.expectEqualSlices(u8, &.{}, try poll(arena, ctx, .Application));
        // A refused call is the caller's mistake, not the end of the connection.
        try testing.expect(ctx.handshakeComplete());
    }
}

test "key update: QUIC refuses the message before touching a key" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]u8{ 0, 1 }) |request| {
        var server = try Context.init(serverConfig(), .{});
        defer server.deinit();
        var client = try Context.init(clientConfig(), .{});
        defer client.deinit();
        try relay(arena, &client, &server);
        for ([_]*Context{ &client, &server }) |ctx| {
            try testing.expectError(error.UnexpectedMessage, ctx.processCrypto(.Application, &.{ 24, 0, 0, 1, request }));
            try testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
            // Only the alert: no answering KeyUpdate.
            try fixtures.expectAlert(arena, ctx, .Application, .{ 2, 10 });
        }
    }
}

// ---------------------------------------------------------------------------
// Bytes left over when the peer's keys change (RFC 8446 §5.1, RFC 9001 §4.1.3)
// ---------------------------------------------------------------------------

const Announced = struct {
    var secrets: usize = 0;
    fn onSecret(_: *Context, _: Level, _: []const u8) anyerror!void {
        secrets += 1;
    }
};

/// `message` changes the peer's keys, so `ctx` must refuse one more byte after
/// it, and must do so before it announces any new key.
fn expectNoRemainder(arena: std.mem.Allocator, ctx: *Context, level: Level, message: []const u8) !void {
    const before = Announced.secrets;
    try testing.expectError(error.UnexpectedMessage, ctx.processCrypto(level, try std.mem.concat(arena, u8, &.{ message, &.{8} })));
    try testing.expectEqual(before, Announced.secrets);
    try testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
}

fn announcingContext(config: tls13.Config) !Context {
    return Context.init(config, .{ .on_secret_available = Announced.onSecret });
}

test "key change: nothing may follow a ServerHello or the server's Finished" {
    for ([_]Level{ .Initial, .Handshake }) |level| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client = try announcingContext(clientConfig());
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.init(arena);
        const hello = try server.serverHello(try poll(arena, &client, .Initial), null);
        if (level == .Initial) {
            try expectNoRemainder(arena, &client, .Initial, hello);
            continue;
        }
        try client.processCrypto(.Initial, hello);
        try server.encryptedExtensions();
        try server.flight.certificate(certs.ed25519);
        try server.certificateVerify(certs.ed25519_key);
        try server.flight.finished();
        try expectNoRemainder(arena, &client, .Handshake, try server.flight.take());
    }
}

test "key change: nothing may follow a ClientHello or the client's Finished" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    {
        var server = try announcingContext(serverConfig());
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        try expectNoRemainder(arena, &server, .Initial, try client.clientHello(.{}));
    }
    var server = try announcingContext(serverConfig());
    defer server.deinit();
    var client = try fixtures.clientAfterServerFlight(arena, &server);
    defer client.deinit();
    try client.flight.finished();
    try expectNoRemainder(arena, &server, .Handshake, try client.flight.take());
}

test "key change: nothing may follow a KeyUpdate" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = clientConfig();
    config.transport_mode = .tls;
    var client = try announcingContext(config);
    defer client.deinit();
    try runClient(arena, &client, .complete);
    try client.processCrypto(.Application, &.{ 24, 0, 0, 1, 0 });
    try expectNoRemainder(arena, &client, .Application, &.{ 24, 0, 0, 1, 0 });
}

test "key change: no more bytes are taken at a level the peer has left" {
    for ([_]Level{ .Initial, .Handshake }) |stale| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var server = try Context.init(serverConfig(), .{});
        defer server.deinit();
        var client = try Context.init(clientConfig(), .{});
        defer client.deinit();
        try relay(arena, &client, &server);
        for ([_]*Context{ &client, &server }) |ctx| {
            // Not a whole message, so message order alone does not catch it.
            try testing.expectError(error.UnexpectedMessage, ctx.processCrypto(stale, &.{8}));
            try testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
        }
    }
}

test "key change (control): messages may arrive one byte at a time" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(serverConfig(), .{});
    defer server.deinit();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try client.startClientHandshake();
    for ([_]Level{ .Initial, .Handshake }) |level| {
        for (try poll(arena, &client, level)) |byte| try server.processCrypto(level, &.{byte});
        try client.processCrypto(level, &.{});
        for (try poll(arena, &server, level)) |byte| try client.processCrypto(level, &.{byte});
    }
    for (try poll(arena, &client, .Handshake)) |byte| try server.processCrypto(.Handshake, &.{byte});
    try testing.expect(client.handshakeComplete());
    try testing.expect(server.handshakeComplete());
}

// ---------------------------------------------------------------------------
// Phase after the handshake (GAP-0140)
// ---------------------------------------------------------------------------

test "phase: a message received after the handshake moves it to post_handshake" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try runClient(arena, &client, .complete);
    try testing.expectEqual(tls13.HandshakePhase.application_ready, client.phase);
    const ticket = [_]u8{ 4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 0x55, 0, 0 };
    try client.processCrypto(.Application, ticket[0..10]);
    try testing.expectEqual(tls13.HandshakePhase.application_ready, client.phase);
    try client.processCrypto(.Application, ticket[10..]);
    try testing.expectEqual(tls13.HandshakePhase.post_handshake, client.phase);
    // Still an ordinary open connection.
    try testing.expect(client.handshakeComplete());
    try client.processCrypto(.Application, &ticket);
    try testing.expectError(error.UnexpectedMessage, client.processCrypto(.Application, &.{ 20, 0, 0, 0 }));
    try fixtures.expectAlert(arena, &client, .Application, .{ 2, 10 });
}

// ---------------------------------------------------------------------------
// Bounds on what an unauthenticated peer can make us do
// ---------------------------------------------------------------------------

test "bounds: a server looks up only the first 16 offered PSK identities" {
    const Lookup = struct {
        var calls: usize = 0;
        fn find(ctx: *Context, identity: []const u8) ?[]const u8 {
            calls += 1;
            return fixtures.lookupTicket(ctx, identity);
        }
    };
    const Identity = hostile.Client.Identity;
    // A client may offer more; the server is then free not to use them (§4.2.11).
    for ([_]struct { known_at: usize, psk: bool }{ .{ .known_at = 15, .psk = true }, .{ .known_at = 16, .psk = false } }) |case| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var identities = [_]Identity{.{ .name = "nobody-issued-this", .key = &fixtures.psk }} ** 200;
        identities[case.known_at].name = fixtures.ticket;
        Lookup.calls = 0;
        var server = try Context.init(serverConfig(), .{ .on_ticket_lookup = Lookup.find });
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        try server.processCrypto(.Initial, try client.clientHello(.{ .identities = &identities }));
        try testing.expectEqual(@as(usize, 16), Lookup.calls);
        try testing.expectEqual(case.psk, server.peer_authentication == .psk);
        try testing.expect(server.secrets.slot(.Handshake, .send).valid);
    }
}

test "PERF-265: PSK identities after the 16th cost a server no memory" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var allocations: [2]usize = undefined;
    for ([_]usize{ 16, 1000 }, &allocations) |offered, *count| {
        const identities = try arena.alloc(hostile.Client.Identity, offered);
        @memset(identities, .{ .name = "nobody-issued-this", .key = &fixtures.psk });
        identities[15].name = fixtures.ticket;
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        const hello = try client.clientHello(.{ .identities = identities });

        var counter = testing.FailingAllocator.init(testing.allocator, .{});
        var config = serverConfig();
        config.allocator = counter.allocator();
        var server = try Context.init(config, .{ .on_ticket_lookup = fixtures.lookupTicket });
        defer server.deinit();
        const before = counter.allocations;
        try server.processCrypto(.Initial, hello);
        count.* = counter.allocations - before;
        // The binder covers everything before the list of all binders.
        try testing.expectEqual(.psk, server.peer_authentication);
    }
    try testing.expectEqual(allocations[0], allocations[1]);
}

test "bounds: a retry cookie too long to echo ends the handshake with an error" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(overRecords(clientConfig()), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    const cookie = try arena.alloc(u8, 65470);
    @memset(cookie, 'c');
    const retry = try server.helloRetryRequestWithCookie(try poll(arena, &client, .Initial), cookie);
    try testing.expectError(error.ClientHelloTooLarge, client.processCrypto(.Initial, retry));
    try expectAlertAtInitial(arena, &client, 80);
}

test "bounds (control): a client echoes a long cookie that fits" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    const cookie = try arena.alloc(u8, 32 * 1024);
    @memset(cookie, 'c');
    try client.processCrypto(.Initial, try server.helloRetryRequestWithCookie(try poll(arena, &client, .Initial), cookie));
    const second = try poll(arena, &client, .Initial);
    try testing.expect(std.mem.indexOf(u8, second, cookie) != null);
}

// ---------------------------------------------------------------------------
// Key shares: one group per build, never a NIST curve (RFC 8446 §4.2.8.2)
// ---------------------------------------------------------------------------

/// The P-256 generator, a valid point in each encoding. TLS 1.3 allows only the
/// last.
fn p256GeneratorShares(arena: std.mem.Allocator) ![3][]const u8 {
    const generator = std.crypto.ecc.P256.basePoint;
    const compressed = generator.toCompressedSec1();
    const negated = generator.neg().toCompressedSec1();
    return .{ try arena.dupe(u8, &compressed), try arena.dupe(u8, &negated), try arena.dupe(u8, &generator.toUncompressedSec1()) };
}

test "key share: a server never uses a P-256 share, compressed or not" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (try p256GeneratorShares(arena)) |share| {
        var server = try Context.init(overRecords(serverConfig()), .{});
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        client.quic_transport_parameters = null;
        try server.processCrypto(.Initial, try client.clientHello(.{ .wrong_group = true, .wrong_share = share }));
        try testing.expect(server.hrr_sent);
        try testing.expect(!server.secrets.slot(.Handshake, .send).valid);
        _ = try poll(arena, &server, .Initial);
        // The same share again, although the server asked for another group.
        try testing.expectError(error.UnsupportedKeyShareGroup, server.processCrypto(.Initial, try client.clientHello(.{ .wrong_group = true, .wrong_share = share })));
        try testing.expect(!server.secrets.slot(.Handshake, .send).valid);
        try expectAlertAtInitial(arena, &server, 47);
    }
}

test "key share: a client never uses a P-256 share, compressed or not" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (try p256GeneratorShares(arena)) |share| {
        var client = try Context.init(overRecords(clientConfig()), .{});
        defer client.deinit();
        try client.startClientHandshake();
        _ = try poll(arena, &client, .Initial);
        const body = try tls13_full.buildServerHello(arena, [_]u8{0x5a} ** 32, hostile.suite, .secp256r1, share, null, null, null);
        const hello = try tls13.encodeHandshake(arena, .server_hello, body);
        try testing.expectError(error.UnsupportedKeyShareGroup, client.processCrypto(.Initial, hello));
        try testing.expect(!client.secrets.slot(.Handshake, .recv).valid);
        try expectAlertAtInitial(arena, &client, 47);
    }
}
