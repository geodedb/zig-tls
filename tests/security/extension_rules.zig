// SPDX-License-Identifier: Apache-2.0
//! Which extensions a peer may send, and what a missing one means (RFC 8446
//! §4.2, §9.2, RFC 9001 §8.2), and what happens to an endpoint that cannot do
//! its part. Run by connection_close.zig.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const certs = @import("test_certs");
const x509 = @import("x509");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;

const quic_parameters = [_]u8{ 0, 0x39, 0, 0 };

// ---------------------------------------------------------------------------
// ClientHello without signature_algorithms
// ---------------------------------------------------------------------------

fn answerWithoutSchemes(arena: std.mem.Allocator, server: *Context, identity: ?[]const u8) !void {
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    const known: hostile.Client.Identity = .{ .name = identity orelse "", .key = &fixtures.psk };
    try server.processCrypto(.Initial, try client.clientHello(.{
        .signature_algorithms = false,
        .identities = if (identity != null) &.{known} else &.{},
    }));
}

test "extensions: a client that resumes needs no signature_algorithms" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(fixtures.serverConfig(), .{ .on_ticket_lookup = fixtures.lookupTicket });
    defer server.deinit();
    try answerWithoutSchemes(arena, &server, fixtures.ticket);
    try testing.expectEqual(tls13.PeerAuthentication.psk, server.peer_authentication);
    try testing.expect(server.negotiatedSignatureScheme() == null);
}

test "extensions: a server that must sign misses signature_algorithms" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]?[]const u8{ null, "unknown-ticket" }) |identity| {
        var server = try Context.init(fixtures.serverConfig(), .{ .on_ticket_lookup = fixtures.lookupTicket });
        defer server.deinit();
        try testing.expectError(error.MissingSignatureAlgorithms, answerWithoutSchemes(arena, &server, identity));
        try fixtures.expectAlert(arena, &server, .Initial, .{ 2, 109 });
    }
}

// ---------------------------------------------------------------------------
// Answers to extensions the client did not send
// ---------------------------------------------------------------------------

const Place = enum { server_hello, hello_retry_request, encrypted_extensions, certificate };

/// The answer of a server that adds `extra` to one of its messages.
fn answerWith(arena: std.mem.Allocator, client: *Context, place: Place, extra: []const u8) !void {
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    const hello = try fixtures.poll(arena, client, .Initial);
    switch (place) {
        .server_hello => return client.processCrypto(.Initial, try hostile.withServerExtensions(arena, try server.serverHello(hello, null), extra)),
        .hello_retry_request => return client.processCrypto(.Initial, try hostile.withServerExtensions(arena, try server.helloRetryRequest(hello), extra)),
        else => try client.processCrypto(.Initial, try server.serverHello(hello, null)),
    }
    if (place == .encrypted_extensions) {
        const len = [_]u8{ 0, @intCast(quic_parameters.len + extra.len) };
        try server.flight.send(.encrypted_extensions, try std.mem.concat(arena, u8, &.{ &len, &quic_parameters, extra }));
    } else {
        try server.encryptedExtensions();
        const cert = certs.ed25519;
        var cert_len: [3]u8 = undefined;
        std.mem.writeInt(u24, &cert_len, @intCast(cert.len), .big);
        var list_len: [3]u8 = undefined;
        std.mem.writeInt(u24, &list_len, @intCast(cert.len + 5 + extra.len), .big);
        const ext_len = [_]u8{ 0, @intCast(extra.len) };
        try server.flight.send(.certificate, try std.mem.concat(arena, u8, &.{ &.{0}, &list_len, &cert_len, cert, &ext_len, extra }));
    }
    try client.processCrypto(.Handshake, try server.flight.take());
}

test "extensions: a client refuses answers to what it did not ask" {
    const Case = struct { place: Place, extra: []const u8, err: ?anyerror };
    const unsolicited = error.UnsolicitedExtension;
    const forbidden = error.ForbiddenExtension;
    const unknown = [_]u8{ 0xfe, 0xed, 0, 0 };
    for ([_]Case{
        .{ .place = .server_hello, .extra = &unknown, .err = unsolicited },
        .{ .place = .server_hello, .extra = &.{ 0, 0x2c, 0, 3, 0, 1, 1 }, .err = forbidden }, // cookie
        .{ .place = .server_hello, .extra = &quic_parameters, .err = forbidden },
        .{ .place = .hello_retry_request, .extra = &unknown, .err = unsolicited },
        .{ .place = .hello_retry_request, .extra = &.{ 0, 0x29, 0, 2, 0, 0 }, .err = forbidden }, // pre_shared_key
        .{ .place = .hello_retry_request, .extra = &.{}, .err = null },
        .{ .place = .encrypted_extensions, .extra = &unknown, .err = unsolicited },
        .{ .place = .encrypted_extensions, .extra = &.{ 0, 0x0f, 0, 1, 1 }, .err = unsolicited }, // heartbeat
        .{ .place = .encrypted_extensions, .extra = &.{ 0, 0x05, 0, 0 }, .err = forbidden }, // status_request
        // The client sent its server name and groups.
        .{ .place = .encrypted_extensions, .extra = &.{ 0, 0, 0, 0 }, .err = null },
        .{ .place = .encrypted_extensions, .extra = &.{ 0, 0x0a, 0, 4, 0, 2, 0, 0x1d }, .err = null },
        .{ .place = .certificate, .extra = &unknown, .err = unsolicited },
        .{ .place = .certificate, .extra = &.{ 0, 0x33, 0, 0 }, .err = forbidden }, // key_share
        .{ .place = .certificate, .extra = &.{}, .err = null },
    }) |case| {
        errdefer std.debug.print("{t} {x}\n", .{ case.place, case.extra });
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var client = try Context.init(fixtures.clientConfig(), .{});
        defer client.deinit();
        const result = answerWith(arena_state.allocator(), &client, case.place, case.extra);
        if (case.err) |err| try testing.expectError(err, result) else try result;
    }
}

test "extensions: a client without a server name gets no answer to it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var config = fixtures.clientConfig();
    config.server_name = "192.0.2.1"; // an address is not sent (RFC 6066 §3)
    var client = try Context.init(config, .{});
    defer client.deinit();
    try testing.expectError(error.UnsolicitedExtension, answerWith(arena_state.allocator(), &client, .encrypted_extensions, &.{ 0, 0, 0, 0 }));
}

// ---------------------------------------------------------------------------
// QUIC transport parameters
// ---------------------------------------------------------------------------

test "extensions: QUIC transport parameters are refused over TLS records" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var server = try Context.init(fixtures.overRecords(fixtures.serverConfig()), .{});
    defer server.deinit();
    var peer = try hostile.Client.init(arena);
    defer peer.deinit();
    try testing.expectError(error.UnsolicitedExtension, server.processCrypto(.Initial, try peer.clientHello(.{})));
    try fixtures.expectAlert(arena, &server, .Initial, .{ 2, 110 });

    // The client does not send its own, though they are configured, and
    // refuses the server's.
    var client = try Context.init(fixtures.overRecords(fixtures.clientConfig()), .{});
    defer client.deinit();
    try testing.expectError(error.UnsolicitedExtension, answerWith(arena, &client, .encrypted_extensions, &.{}));
    try fixtures.expectAlert(arena, &client, .Handshake, .{ 2, 110 });
    var second = try Context.init(fixtures.overRecords(fixtures.clientConfig()), .{});
    defer second.deinit();
    try second.startClientHandshake();
    var scripted = hostile.Server.init(arena);
    _ = try scripted.serverHello(try fixtures.poll(arena, &second, .Initial), null);
    try testing.expect(!scripted.quic);
}

const invalid_from_anyone = [_][]const u8{
    &.{ 0x08, 8, 0xD0, 0, 0, 0, 0, 0, 0, 1 }, // initial_max_streams_bidi of 2^60 + 1
    &.{ 0x09, 8, 0xD0, 0, 0, 0, 0, 0, 0, 1 }, // initial_max_streams_uni of 2^60 + 1
    &.{ 0x01, 0x01, 0x05, 0x01, 0x01, 0x05 }, // max_idle_timeout twice
    &.{ 0x0a, 0x01, 0x15 }, // ack_delay_exponent 21
    &.{ 0x01, 0x04, 0x05 }, // cut short
};
const only_from_a_server = [_][]const u8{
    &.{ 0x00, 0x01, 0xaa }, // original_destination_connection_id
    &.{ 0x10, 0x01, 0xaa }, // retry_source_connection_id
    &([_]u8{ 0x02, 0x10 } ++ [_]u8{0xaa} ** 16), // stateless_reset_token
};

test "extensions: a server refuses invalid transport parameters" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (invalid_from_anyone ++ only_from_a_server) |parameters| {
        errdefer std.debug.print("{x}\n", .{parameters});
        var server = try Context.init(fixtures.serverConfig(), .{});
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        client.quic_transport_parameters = parameters;
        try testing.expectError(error.InvalidTransportParameters, server.processCrypto(.Initial, try client.clientHello(.{})));
        try testing.expect(server.peer_quic_transport_parameters == null);
        try fixtures.expectAlert(arena, &server, .Initial, .{ 2, 47 });
    }
}

/// What a client makes of a server's transport parameters.
fn takeParameters(arena: std.mem.Allocator, parameters: []const u8) !void {
    var client = try Context.init(fixtures.clientConfig(), .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, &client, .Initial), null));
    try server.encryptedExtensionsWith(parameters);
    try client.processCrypto(.Handshake, try server.flight.take());
    try testing.expectEqualSlices(u8, parameters, client.peer_quic_transport_parameters.?);
}

test "extensions: both roles accept a stream limit of 2^60" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]u8{ 0x08, 0x09 }) |id| {
        const parameters = &[_]u8{ id, 8, 0xD0, 0, 0, 0, 0, 0, 0, 0 };
        try takeParameters(arena, parameters);
        var server = try Context.init(fixtures.serverConfig(), .{});
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        client.quic_transport_parameters = parameters;
        try server.processCrypto(.Initial, try client.clientHello(.{}));
        try testing.expectEqualSlices(u8, parameters, server.peer_quic_transport_parameters.?);
    }
}

test "extensions: a client refuses invalid transport parameters" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (only_from_a_server) |parameters| try takeParameters(arena, parameters);
    for (invalid_from_anyone) |parameters| {
        errdefer std.debug.print("{x}\n", .{parameters});
        try testing.expectError(error.InvalidTransportParameters, takeParameters(arena, parameters));
    }
}

// ---------------------------------------------------------------------------
// An endpoint that cannot do its part
// ---------------------------------------------------------------------------

test "server: a certificate without its key is named as the cause" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]bool{ false, true }) |resume_session| {
        var config = fixtures.serverConfig();
        config.server_key_der = null;
        var server = try Context.init(config, .{ .on_ticket_lookup = fixtures.lookupTicket });
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        const known: hostile.Client.Identity = .{ .name = fixtures.ticket, .key = &fixtures.psk };
        const hello = try client.clientHello(.{ .identities = if (resume_session) &.{known} else &.{} });
        // Resuming needs no key.
        if (resume_session) {
            try server.processCrypto(.Initial, hello);
            continue;
        }
        try testing.expectError(error.MismatchedCertificateAndKey, server.processCrypto(.Initial, hello));
        // The client is not to blame.
        try fixtures.expectAlert(arena, &server, .Initial, .{ 2, 80 });
    }
}

/// `config` with its certificate and key replaced.
fn withIdentity(config: tls13.Config, cert: []const u8, key: []const u8) tls13.Config {
    var out = config;
    out.supported_signature_schemes = &.{ .ed25519, .ecdsa_secp256r1_sha256 };
    if (config.role == .Server) {
        out.server_cert_der = cert;
        out.server_key_der = key;
    } else {
        out.client_cert_der = cert;
        out.client_key_der = key;
    }
    return out;
}

test "an endpoint's own unusable key is not the peer's fault" {
    const Case = struct { cert: []const u8, key: []const u8 };
    const cases = [_]Case{
        .{ .cert = certs.ed25519, .key = certs.ed25519_key[0 .. certs.ed25519_key.len - 1] },
        .{ .cert = certs.ed25519, .key = "" },
        .{ .cert = certs.ed25519, .key = certs.p256_key },
        .{ .cert = certs.p256, .key = certs.p256_key[0 .. certs.p256_key.len - 1] },
        .{ .cert = certs.p256, .key = certs.p256_key[0..5] },
        .{ .cert = certs.p256, .key = certs.ed25519_key },
        // A scalar of zero.
        .{ .cert = certs.p256, .key = "\x30\x25\x02\x01\x01\x04\x20" ++ [_]u8{0} ** 32 },
    };
    for ([_]tls13.Role{ .Server, .Client }) |role| for (cases, 0..) |case, i| {
        errdefer std.debug.print("{t}, case {d}\n", .{ role, i });
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var client_config = fixtures.clientConfig();
        var server_config = fixtures.mtlsServerConfig();
        server_config.supported_signature_schemes = &.{ .ed25519, .ecdsa_secp256r1_sha256 };
        if (role == .Server) {
            client_config.supported_signature_schemes = &.{ .ed25519, .ecdsa_secp256r1_sha256 };
            server_config = withIdentity(server_config, case.cert, case.key);
        } else {
            client_config = withIdentity(client_config, case.cert, case.key);
        }
        var client = try Context.init(client_config, .{});
        defer client.deinit();
        var server = try Context.init(server_config, .{});
        defer server.deinit();
        try testing.expectError(error.BadKey, fixtures.relay(arena_state.allocator(), &client, &server));
        const ours = if (role == .Server) &server else &client;
        try testing.expectEqual(80, @intFromEnum(ours.sentAlert() orelse return error.TestNoAlert)); // internal_error
    };
}

// ---------------------------------------------------------------------------
// A peer whose key does not fit the scheme it signs with
// ---------------------------------------------------------------------------

test "CertificateVerify: a scheme that does not fit the certificate's key is a bad signature" {
    const Scheme = std.meta.Child(@FieldType(tls13.Config, "supported_signature_schemes"));
    const Case = struct { cert: []const u8, scheme: Scheme };
    for ([_]Case{
        .{ .cert = certs.p256, .scheme = .ed25519 },
        .{ .cert = certs.rsa2048, .scheme = .ed25519 },
        .{ .cert = certs.ed25519, .scheme = .ecdsa_secp256r1_sha256 },
        .{ .cert = certs.p384, .scheme = .ecdsa_secp256r1_sha256 },
        .{ .cert = certs.ed25519, .scheme = .rsa_pss_rsae_sha256 },
        .{ .cert = certs.p256, .scheme = .rsa_pss_rsae_sha256 },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var config = fixtures.clientConfig();
        config.supported_signature_schemes = &.{ .ed25519, .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384, .rsa_pss_rsae_sha256 };
        config.trusted_ca_der = &.{case.cert};
        config.server_name = if (case.cert.ptr == certs.p256.ptr)
            "p256.example.com"
        else if (case.cert.ptr == certs.p384.ptr)
            "p384.example.com"
        else if (case.cert.ptr == certs.rsa2048.ptr)
            "rsa2048.example.com"
        else
            "ed25519.example.com";
        var client = try Context.init(config, .{});
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.init(arena);
        try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, &client, .Initial), null));
        try server.encryptedExtensions();
        try server.flight.certificate(case.cert);
        try server.flight.send(.certificate_verify, try tls13_full.buildCertificateVerify(arena, case.scheme, &([_]u8{0x30} ** 64)));
        try testing.expectError(error.InvalidSignature, client.processCrypto(.Handshake, try server.flight.take()));
        try testing.expectEqual(51, @intFromEnum(client.sentAlert() orelse return error.TestNoAlert)); // decrypt_error
    }
}

fn trustAll(_: []const u8) bool {
    return true;
}

test "running out of memory is not the certificate's fault" {
    x509.setTrustStore(.{ .isTrustedSpki = trustAll });
    defer x509.setTrustStore(null);
    var client_config = fixtures.clientConfig();
    // It has a SAN: parsing a certificate without one allocates nothing.
    client_config.client_cert_der = certs.client_chain_leaf;
    client_config.client_key_der = certs.client_chain_leaf_key;
    client_config.client_intermediates_der = &.{certs.client_chain_ca};
    for ([_]bool{ true, false }) |client_fails| for ([_]bool{ true, false }) |own_anchors| {
        var index: usize = 0;
        while (true) : (index += 1) {
            errdefer std.debug.print("client={} own_anchors={} allocation {d}\n", .{ client_fails, own_anchors, index });
            var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena_state.deinit();
            var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = index });
            var ours = client_config;
            var theirs = fixtures.mtlsServerConfig();
            if (!own_anchors) {
                ours.trusted_ca_der = null;
                theirs.trusted_ca_der = null;
            }
            if (client_fails) ours.allocator = failing.allocator() else theirs.allocator = failing.allocator();
            const result = connect(arena_state.allocator(), ours, theirs);
            if (!failing.has_induced_failure) {
                try result;
                break;
            }
            // An optional step may do without its memory.
            if (result) |_| {} else |err| try testing.expect(err != error.CertificateValidationFailed);
        }
        try testing.expect(index > 5);
    };
}

fn connect(arena: std.mem.Allocator, client_config: tls13.Config, server_config: tls13.Config) !void {
    var client = try Context.init(client_config, .{});
    defer client.deinit();
    var server = try Context.init(server_config, .{});
    defer server.deinit();
    try fixtures.relay(arena, &client, &server);
}
