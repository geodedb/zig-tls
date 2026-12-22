// SPDX-License-Identifier: Apache-2.0
//! Handshake message order and peer authentication (RFC 8446 App. A, §4.4).
//!
//! A Finished MAC proves that the peer took part in the key exchange, not who
//! the peer is. Identity comes only from CertificateVerify or a selected PSK,
//! so an endpoint that accepts a Finished without either has authenticated
//! nobody. Every rejection below is driven by a peer whose MACs are correct
//! (hostile_peer.zig).

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const build_options = @import("build_options");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;

/// RFC 8446 §6 descriptions these tests expect.
const Alert = enum(u8) { unexpected_message = 10, internal_error = 80, certificate_required = 116 };

const psk = [_]u8{0x42} ** 32;
const ticket = "known-ticket";
const unknown_ticket = "nobody-issued-this";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// What the endpoint under test told its embedder.
const Trace = struct {
    var application_installs: usize = 0;
    var completions: usize = 0;

    fn reset() void {
        application_installs = 0;
        completions = 0;
    }
    fn onSecret(_: *Context, level: Level, _: []const u8) anyerror!void {
        if (level == .Application) application_installs += 1;
    }
    fn onComplete(_: *Context) anyerror!void {
        completions += 1;
    }
    fn callbacks() tls13.Callbacks {
        reset();
        return .{ .on_secret_available = onSecret, .on_handshake_complete = onComplete };
    }
};

fn lookupTicket(_: *Context, identity: []const u8) ?[]const u8 {
    return if (std.mem.eql(u8, identity, ticket)) &psk else null;
}

fn failCallback(_: *Context) anyerror!void {
    return error.EmbedderRefused;
}

fn clientConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Client,
        .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{.x25519},
        .supported_signature_schemes = &.{.ed25519},
        .server_name = "ed25519.example.com",
        .trusted_ca_der = &.{certs.ed25519},
        .quic_transport_parameters = &.{},
    };
}

fn serverConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Server,
        .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{.x25519},
        .supported_signature_schemes = &.{.ed25519},
        .server_cert_der = certs.ed25519,
        .server_key_der = certs.ed25519_key,
        .quic_transport_parameters = &.{},
    };
}

fn mtlsServerConfig() tls13.Config {
    var config = serverConfig();
    config.request_client_cert = true;
    config.trusted_ca_der = &.{certs.client_chain_ca};
    return config;
}

fn poll(arena: std.mem.Allocator, ctx: *Context, level: Level) ![]const u8 {
    // pollCrypto hands over the context's own buffer, so it must be given the
    // context's allocator.
    const out = ctx.pollCrypto(testing.allocator, level) catch |err| switch (err) {
        error.NothingToRead => return &.{},
        else => return err,
    };
    defer testing.allocator.free(out);
    return arena.dupe(u8, out);
}

/// Relay between two real endpoints until neither has anything to send.
fn relay(arena: std.mem.Allocator, client: *Context, server: *Context) !void {
    try client.startClientHandshake();
    var progressed = true;
    while (progressed) {
        progressed = false;
        for ([_]Level{ .Initial, .Handshake, .Application }) |level| {
            const from_client = try poll(arena, client, level);
            if (from_client.len != 0) try server.processCrypto(level, from_client);
            const from_server = try poll(arena, server, level);
            if (from_server.len != 0) try client.processCrypto(level, from_server);
            if (from_client.len + from_server.len != 0) progressed = true;
        }
    }
}

/// The context refused the handshake: terminal, no Application keys, never
/// reported complete, and exactly one fatal alert left to send.
fn expectRefused(arena: std.mem.Allocator, ctx: *Context, alert: Alert) !void {
    try testing.expect(!ctx.handshakeComplete());
    try testing.expectEqual(@as(usize, 0), Trace.completions);
    try testing.expectEqual(@as(usize, 0), Trace.application_installs);
    try expectTerminated(arena, ctx, alert);
}

fn expectTerminated(arena: std.mem.Allocator, ctx: *Context, alert: Alert) !void {
    try testing.expectEqual(tls13.HandshakePhase.terminated, ctx.phase);
    for ([_]Level{ .Handshake, .Application }) |level| {
        try testing.expect(!ctx.secrets.slot(level, .send).valid);
        try testing.expect(!ctx.secrets.slot(level, .recv).valid);
    }
    try testing.expect(!ctx.secrets.exporter_master.valid);
    try testing.expect(ctx.handshake_secret == null);

    // A later call fails without queueing a second alert.
    try testing.expectError(error.UnexpectedMessage, ctx.processCrypto(.Handshake, &.{ 20, 0, 0, 0 }));
    const queued = try std.mem.concat(arena, u8, &.{ try poll(arena, ctx, .Handshake), try poll(arena, ctx, .Application) });
    const expected = [_]u8{ 2, @intFromEnum(alert) };
    try testing.expectEqualSlices(u8, &expected, queued);
}

const ServerScript = enum { no_authentication, no_certificate_verify, no_encrypted_extensions, complete, complete_with_request };

/// Drive a real client against a scripted server flight.
fn runClient(arena: std.mem.Allocator, client: *Context, script: ServerScript) !void {
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, client, .Initial), null));
    if (script != .no_encrypted_extensions) try server.encryptedExtensions();
    if (script == .complete_with_request) try server.certificateRequest();
    if (script != .no_authentication) try server.flight.certificate(certs.ed25519);
    switch (script) {
        .no_authentication, .no_certificate_verify => {},
        else => try server.certificateVerify(certs.ed25519_key),
    }
    try server.flight.finished();
    return client.processCrypto(.Handshake, try server.flight.take());
}

/// A scripted client that has absorbed a real server's flight.
fn clientAfterServerFlight(arena: std.mem.Allocator, server: *Context) !hostile.Client {
    var client = try hostile.Client.init(arena);
    try server.processCrypto(.Initial, try client.clientHello(.{}));
    try client.absorbServerFlight(try poll(arena, server, .Initial), try poll(arena, server, .Handshake));
    return client;
}

// ---------------------------------------------------------------------------
// a, b, c: the client must not accept an unauthenticated server
// ---------------------------------------------------------------------------

test "auth a: client refuses a server flight without Certificate and CertificateVerify" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(clientConfig(), Trace.callbacks());
    defer client.deinit();
    try testing.expectError(error.UnexpectedMessage, runClient(arena, &client, .no_authentication));
    try expectRefused(arena, &client, .unexpected_message);
}

test "auth b1: client refuses a Certificate that is not followed by CertificateVerify" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(clientConfig(), Trace.callbacks());
    defer client.deinit();
    try testing.expectError(error.UnexpectedMessage, runClient(arena, &client, .no_certificate_verify));
    try expectRefused(arena, &client, .unexpected_message);
}

test "auth b2: client refuses a flight without EncryptedExtensions" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(clientConfig(), Trace.callbacks());
    defer client.deinit();
    try testing.expectError(error.UnexpectedMessage, runClient(arena, &client, .no_encrypted_extensions));
    try expectRefused(arena, &client, .unexpected_message);
}

test "auth c: offering a PSK the server did not select does not authenticate the server" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = clientConfig();
    config.resumption_psk = &psk;
    config.resumption_ticket = ticket;
    var client = try Context.init(config, Trace.callbacks());
    defer client.deinit();
    try testing.expectError(error.UnexpectedMessage, runClient(arena, &client, .no_authentication));
    try expectRefused(arena, &client, .unexpected_message);
}

test "auth backstop: Finished needs an authenticated peer even if the order check is bypassed" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var client = try Context.init(clientConfig(), Trace.callbacks());
    defer client.deinit();
    try client.startClientHandshake();
    var peer = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try peer.serverHello(try poll(arena, &client, .Initial), null));
    try peer.encryptedExtensions();
    try client.processCrypto(.Handshake, try peer.flight.take());
    client.peer_flight = .client_wait_finished;
    try peer.flight.finished();
    try testing.expectError(error.UnexpectedMessage, client.processCrypto(.Handshake, try peer.flight.take()));
    try expectRefused(arena, &client, .unexpected_message);

    var server = try Context.init(mtlsServerConfig(), Trace.callbacks());
    defer server.deinit();
    var scripted = try clientAfterServerFlight(arena, &server);
    server.peer_flight = .server_wait_finished;
    try scripted.flight.finished();
    try testing.expectError(error.UnexpectedMessage, server.processCrypto(.Handshake, try scripted.flight.take()));
    try expectRefused(arena, &server, .unexpected_message);
}

// ---------------------------------------------------------------------------
// d, e, f: a server that requested a certificate
// ---------------------------------------------------------------------------

test "auth d: mTLS server refuses a client Certificate without CertificateVerify" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(mtlsServerConfig(), Trace.callbacks());
    defer server.deinit();
    var client = try clientAfterServerFlight(arena, &server);
    try client.flight.certificate(certs.client_chain_leaf);
    try client.flight.finished();
    try testing.expectError(error.UnexpectedMessage, server.processCrypto(.Handshake, try client.flight.take()));
    try expectRefused(arena, &server, .unexpected_message);
}

test "auth d2: mTLS server refuses a client that ignores the CertificateRequest" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(mtlsServerConfig(), Trace.callbacks());
    defer server.deinit();
    var client = try clientAfterServerFlight(arena, &server);
    try client.flight.finished();
    try testing.expectError(error.UnexpectedMessage, server.processCrypto(.Handshake, try client.flight.take()));
    try expectRefused(arena, &server, .unexpected_message);
}

test "auth e1: a second client Certificate cannot replace the verified one" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(mtlsServerConfig(), Trace.callbacks());
    defer server.deinit();
    var client = try clientAfterServerFlight(arena, &server);
    try client.flight.certificate(certs.client_chain_leaf);
    try client.certificateVerify(certs.client_chain_leaf_key);
    try client.flight.certificate(certs.p256); // someone else's certificate
    try client.flight.finished();
    try testing.expectError(error.UnexpectedMessage, server.processCrypto(.Handshake, try client.flight.take()));
    try expectRefused(arena, &server, .unexpected_message);
}

test "auth e2: a client Certificate after the handshake is refused at every level" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    for ([_]Level{ .Handshake, .Application }) |level| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var server = try Context.init(mtlsServerConfig(), Trace.callbacks());
        defer server.deinit();
        var client = try clientAfterServerFlight(arena, &server);
        try client.flight.certificate(certs.client_chain_leaf);
        try client.certificateVerify(certs.client_chain_leaf_key);
        try client.flight.finished();
        try server.processCrypto(.Handshake, try client.flight.take());
        try testing.expect(server.handshakeComplete());

        try client.flight.certificate(certs.p256);
        try testing.expectError(error.UnexpectedMessage, server.processCrypto(level, try client.flight.take()));
        try testing.expect(!server.handshakeComplete());
        try expectTerminated(arena, &server, .unexpected_message);
    }
}

test "auth f1: an empty client Certificate is accepted by default" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var server = try Context.init(mtlsServerConfig(), .{});
    defer server.deinit();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try relay(arena_state.allocator(), &client, &server);
    try testing.expect(server.handshakeComplete());
    try testing.expect(server.peer_cert_chain == null);
    try testing.expectEqual(tls13.PeerAuthentication.declined, server.peer_authentication);
}

test "auth f2: require_client_cert refuses an empty client Certificate with certificate_required" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = mtlsServerConfig();
    config.require_client_cert = true;
    var server = try Context.init(config, Trace.callbacks());
    defer server.deinit();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try testing.expectError(error.ClientCertificateRequired, relay(arena, &client, &server));
    try expectRefused(arena, &server, .certificate_required);
}

test "auth f3: require_client_cert without request_client_cert is refused at init" {
    var config = serverConfig();
    config.require_client_cert = true;
    try testing.expectError(error.ClientCertificateNotRequested, Context.init(config, .{}));
}

// ---------------------------------------------------------------------------
// g: 0-RTT keys need the PSK they were derived from (RFC 8446 §4.2.10)
// ---------------------------------------------------------------------------

fn earlyDataServer() !Context {
    var config = serverConfig();
    config.enable_early_data = true;
    return Context.init(config, .{ .on_ticket_lookup = lookupTicket });
}

fn earlyRecvInstalled(options: hostile.Client.HelloOptions) !bool {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var server = try earlyDataServer();
    defer server.deinit();
    var client = try hostile.Client.init(arena_state.allocator());
    try server.processCrypto(.Initial, try client.clientHello(options));
    return server.secrets.slot(.Initial, .recv).valid;
}

test "auth g1: early data with an unknown ticket installs no early key" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try testing.expect(!try earlyRecvInstalled(.{
        .early_data = true,
        .identities = &.{.{ .name = unknown_ticket, .key = &psk }},
    }));
}

test "auth g2: early data with a PSK selected at index 1 installs no early key" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try testing.expect(!try earlyRecvInstalled(.{
        .early_data = true,
        .identities = &.{ .{ .name = unknown_ticket, .key = &psk }, .{ .name = ticket, .key = &psk } },
    }));
}

test "auth g3: early data after a HelloRetryRequest installs no early key" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try earlyDataServer();
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    const identities = [_]hostile.Client.Identity{.{ .name = ticket, .key = &psk }};
    try server.processCrypto(.Initial, try client.clientHello(.{ .wrong_group = true, .early_data = true, .identities = &identities }));
    const cookie = try client.absorbRetry(try poll(arena, &server, .Initial));
    try server.processCrypto(.Initial, try client.clientHello(.{ .cookie = cookie, .early_data = true, .identities = &identities }));
    try testing.expect(server.secrets.slot(.Handshake, .recv).valid);
    try testing.expect(!server.secrets.slot(.Initial, .recv).valid);
}

test "auth g4 (control): early data with a valid PSK at index 0 installs the early key" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try testing.expect(try earlyRecvInstalled(.{
        .early_data = true,
        .identities = &.{.{ .name = ticket, .key = &psk }},
    }));
}

// ---------------------------------------------------------------------------
// h: a PSK handshake carries no certificate messages (RFC 8446 §4.3.2)
// ---------------------------------------------------------------------------

test "auth h: a PSK handshake sends no certificate messages and completes" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(mtlsServerConfig(), .{ .on_ticket_lookup = lookupTicket });
    defer server.deinit();
    var config = clientConfig();
    config.resumption_psk = &psk;
    config.resumption_ticket = ticket;
    var client = try Context.init(config, .{});
    defer client.deinit();

    try client.startClientHandshake();
    try server.processCrypto(.Initial, try poll(arena, &client, .Initial));
    try client.processCrypto(.Initial, try poll(arena, &server, .Initial));
    const flight = try poll(arena, &server, .Handshake);
    try testing.expectEqualSlices(tls13.HsType, &.{ .encrypted_extensions, .finished }, try hostile.messageTypes(arena, flight));
    try client.processCrypto(.Handshake, flight);
    try server.processCrypto(.Handshake, try poll(arena, &client, .Handshake));
    try testing.expect(client.handshakeComplete());
    try testing.expect(server.handshakeComplete());
    try testing.expectEqual(tls13.PeerAuthentication.psk, client.peer_authentication);
    try testing.expectEqual(tls13.PeerAuthentication.psk, server.peer_authentication);
}

// ---------------------------------------------------------------------------
// i: every processCrypto error is terminal
// ---------------------------------------------------------------------------

test "auth i1: a server whose on_peer_finished fails never reports completion" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var callbacks = Trace.callbacks();
    callbacks.on_peer_finished = failCallback;
    var server = try Context.init(serverConfig(), callbacks);
    defer server.deinit();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try testing.expectError(error.EmbedderRefused, relay(arena, &client, &server));
    try testing.expect(!server.handshakeComplete());
    try testing.expectEqual(@as(usize, 0), Trace.completions);
    try expectTerminated(arena, &server, .internal_error);
}

test "auth i2: a client whose on_peer_finished fails never reports completion" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var callbacks = Trace.callbacks();
    callbacks.on_peer_finished = failCallback;
    var client = try Context.init(clientConfig(), callbacks);
    defer client.deinit();
    try testing.expectError(error.EmbedderRefused, runClient(arena, &client, .complete));
    try testing.expect(!client.handshakeComplete());
    try testing.expectEqual(@as(usize, 0), Trace.completions);
    try expectTerminated(arena, &client, .internal_error);
}

test "auth i3: a message the parser cannot frame is terminal and alerted" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    client.phase = .keys_installed; // so the alert is queued at Handshake
    try testing.expectError(error.UnknownHandshakeType, client.processCrypto(.Handshake, &.{ 99, 0, 0, 0 }));
    try expectTerminated(arena, &client, .unexpected_message);
}

// ---------------------------------------------------------------------------
// C6: a certificate and its key come together (docs/API.md)
// ---------------------------------------------------------------------------

test "auth C6: a client certificate without its key, or the reverse, stops before ClientHello" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    for ([_]bool{ true, false }) |cert_only| {
        var config = clientConfig();
        if (cert_only) config.client_cert_der = certs.client_chain_leaf else config.client_key_der = certs.client_chain_leaf_key;
        var client = try Context.init(config, .{});
        defer client.deinit();
        try testing.expectError(error.MismatchedCertificateAndKey, client.startClientHandshake());
        try testing.expectError(error.NothingToRead, client.pollCrypto(testing.allocator, .Initial));
    }
}

test "auth C6 (control): a server certificate without its key, or the reverse, never completes" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    for ([_]bool{ true, false }) |cert_only| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var config = serverConfig();
        if (cert_only) config.server_key_der = null else config.server_cert_der = null;
        var server = try Context.init(config, .{});
        defer server.deinit();
        var client = try hostile.Client.init(arena_state.allocator());
        const expected: anyerror = if (cert_only) error.UnexpectedMessage else error.MissingCertificate;
        try testing.expectError(expected, server.processCrypto(.Initial, try client.clientHello(.{})));
        try testing.expect(!server.handshakeComplete());
    }
}

// ---------------------------------------------------------------------------
// Item 9: SEC-077 covers every path, including mTLS servers
// ---------------------------------------------------------------------------

test "auth 9: insecure validation is permitted only by an insecure-testing build" {
    // Context.init panics when this returns false.
    try testing.expect(tls13.insecureModePermitted(.secure, false));
    try testing.expect(tls13.insecureModePermitted(.secure, true));
    try testing.expect(tls13.insecureModePermitted(.testing_only_i_know_what_i_am_doing, true));
    try testing.expect(!tls13.insecureModePermitted(.testing_only_i_know_what_i_am_doing, false));
}

test "auth 3: insecure testing mode skips verification but not message order" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    if (comptime !build_options.tls_insecure_testing) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = clientConfig();
    config.allow_insecure = .testing_only_i_know_what_i_am_doing;
    for ([_]ServerScript{ .no_authentication, .no_certificate_verify }) |script| {
        var client = try Context.init(config, Trace.callbacks());
        defer client.deinit();
        try testing.expectError(error.UnexpectedMessage, runClient(arena, &client, script));
        try expectRefused(arena, &client, .unexpected_message);
    }
    var client = try Context.init(config, .{});
    defer client.deinit();
    try runClient(arena, &client, .complete);
    try testing.expect(client.handshakeComplete());
    try testing.expectEqual(tls13.PeerAuthentication.unverified_testing, client.peer_authentication);
}

// ---------------------------------------------------------------------------
// j: legal handshakes still complete
// ---------------------------------------------------------------------------

test "auth j1 (control): server authentication completes, with and without a CertificateRequest" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    for ([_]ServerScript{ .complete, .complete_with_request }) |script| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var client = try Context.init(clientConfig(), Trace.callbacks());
        defer client.deinit();
        try runClient(arena_state.allocator(), &client, script);
        try testing.expect(client.handshakeComplete());
        try testing.expectEqual(@as(usize, 1), Trace.completions);
        try testing.expectEqual(@as(usize, 2), Trace.application_installs);
    }
}

test "auth j2 (control): mTLS completes and keeps the verified certificate" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var server = try Context.init(mtlsServerConfig(), .{});
    defer server.deinit();
    var config = clientConfig();
    config.client_cert_der = certs.client_chain_leaf;
    config.client_key_der = certs.client_chain_leaf_key;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try relay(arena_state.allocator(), &client, &server);
    try testing.expect(client.handshakeComplete());
    try testing.expect(server.handshakeComplete());
    try testing.expectEqualSlices(u8, certs.client_chain_leaf, server.peer_cert_chain.?[0]);
    try testing.expectEqual(tls13.PeerAuthentication.certificate, client.peer_authentication);
    try testing.expectEqual(tls13.PeerAuthentication.certificate, server.peer_authentication);
}

test "auth j3 (control): a scripted server that selects the offered PSK completes" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = clientConfig();
    config.resumption_psk = &psk;
    config.resumption_ticket = ticket;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), &psk));
    try server.encryptedExtensions();
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
    try testing.expect(client.handshakeComplete());
}

test "auth j4 (control): the client completes after a HelloRetryRequest" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(clientConfig(), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    // The client hashes ClientHello1 from its outbound buffer, so the retry
    // is answered before that buffer is drained.
    const first = try arena.dupe(u8, client.streams.buffers[0].outbound.items);
    try client.processCrypto(.Initial, try server.helloRetryRequest(first));
    const both = try poll(arena, &client, .Initial);
    try client.processCrypto(.Initial, try server.serverHello(both[first.len..], null));
    try server.encryptedExtensions();
    try server.flight.certificate(certs.ed25519);
    try server.certificateVerify(certs.ed25519_key);
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
    try testing.expect(client.handshakeComplete());
}

test "auth j5 (control): the server completes after a HelloRetryRequest" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(serverConfig(), .{});
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    try server.processCrypto(.Initial, try client.clientHello(.{ .wrong_group = true }));
    const cookie = try client.absorbRetry(try poll(arena, &server, .Initial));
    try server.processCrypto(.Initial, try client.clientHello(.{ .cookie = cookie }));
    try client.absorbServerFlight(try poll(arena, &server, .Initial), try poll(arena, &server, .Handshake));
    try client.flight.finished();
    try server.processCrypto(.Handshake, try client.flight.take());
    try testing.expect(server.handshakeComplete());
}
