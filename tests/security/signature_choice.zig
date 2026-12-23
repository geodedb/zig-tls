// SPDX-License-Identifier: Apache-2.0
//! An endpoint signs with a scheme its own key can produce, not with the first
//! one both sides list (RFC 8446 §4.4.2.2, §4.4.3). connection_close.zig runs
//! these. All certificates here are Ed25519.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;

fn mtlsClientConfig() tls13.Config {
    var config = fixtures.clientConfig();
    config.client_cert_der = certs.client_chain_leaf;
    config.client_key_der = certs.client_chain_leaf_key;
    config.supported_signature_schemes = &.{ .ecdsa_secp256r1_sha256, .ed25519 };
    return config;
}

/// What the client answers to a request for one of `accepted`.
fn answerTo(arena: std.mem.Allocator, client: *Context, accepted: @FieldType(tls13.Config, "supported_signature_schemes")) ![]const u8 {
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, client, .Initial), null));
    try server.encryptedExtensions();
    try server.certificateRequestFor(accepted);
    try server.flight.certificate(certs.ed25519);
    try server.certificateVerify(certs.ed25519_key);
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
    return fixtures.poll(arena, client, .Handshake);
}

test "signature choice: a client signs with the scheme that fits its key" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try Context.init(mtlsClientConfig(), .{});
    defer client.deinit();
    const answer = try answerTo(arena, &client, &.{ .ecdsa_secp256r1_sha256, .ed25519 });
    try testing.expectEqualSlices(tls13.HsType, &.{ .certificate, .certificate_verify, .finished }, try hostile.messageTypes(arena, answer));
    try testing.expectEqual(.ed25519, client.negotiatedSignatureScheme().?);
}

test "signature choice: a client whose key fits no accepted scheme sends no certificate" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // The second list shares nothing at all with the client.
    for ([_]@FieldType(tls13.Config, "supported_signature_schemes"){ &.{.ecdsa_secp256r1_sha256}, &.{.ecdsa_secp384r1_sha384} }) |accepted| {
        var client = try Context.init(mtlsClientConfig(), .{});
        defer client.deinit();
        const answer = try answerTo(arena, &client, accepted);
        try testing.expectEqualSlices(tls13.HsType, &.{ .certificate, .finished }, try hostile.messageTypes(arena, answer));
        // Certificate: empty context, empty list.
        try testing.expectEqualSlices(u8, &.{ 11, 0, 0, 4, 0, 0, 0, 0 }, answer[0..8]);
    }
}

test "signature choice: a server signs with the scheme that fits its key" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server_config = fixtures.mtlsServerConfig();
    server_config.supported_signature_schemes = &.{ .ecdsa_secp256r1_sha256, .ed25519 };
    var server = try Context.init(server_config, .{});
    defer server.deinit();
    var client = try Context.init(mtlsClientConfig(), .{});
    defer client.deinit();
    try fixtures.relay(arena, &client, &server);
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    try testing.expectEqual(.ed25519, server.negotiatedSignatureScheme().?);
}

test "signature choice: a server needs a fitting scheme only when it must sign" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_]bool{ true, false }) |resume_session| {
        var server_config = fixtures.serverConfig();
        server_config.supported_signature_schemes = &.{ .ecdsa_secp256r1_sha256, .ed25519 };
        var server = try Context.init(server_config, .{ .on_ticket_lookup = fixtures.lookupTicket });
        defer server.deinit();
        var client_config = fixtures.clientConfig();
        client_config.supported_signature_schemes = &.{.ecdsa_secp256r1_sha256};
        if (resume_session) {
            client_config.resumption_psk = &fixtures.psk;
            client_config.resumption_ticket = fixtures.ticket;
        }
        var client = try Context.init(client_config, .{});
        defer client.deinit();
        if (resume_session) {
            try fixtures.relay(arena, &client, &server);
            try testing.expect(server.handshakeComplete());
        } else {
            try testing.expectError(error.NoSignatureScheme, fixtures.relay(arena, &client, &server));
        }
    }
}

test "signature choice: the scheme follows the certificate's key type" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cases = [_]struct { cert: []const u8, scheme: @TypeOf(fixtures.clientConfig().supported_signature_schemes[0]) }{
        .{ .cert = certs.ed25519, .scheme = .ed25519 },
        .{ .cert = certs.p256, .scheme = .ecdsa_secp256r1_sha256 },
        .{ .cert = certs.p384, .scheme = .ecdsa_secp384r1_sha384 },
        .{ .cert = certs.rsa2048, .scheme = .rsa_pss_rsae_sha256 },
    };
    // Every case has a scheme of another key type in front of its own.
    const all: @FieldType(tls13.Config, "supported_signature_schemes") = &.{
        .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha256, .ecdsa_secp384r1_sha384, .ecdsa_secp256r1_sha256, .ed25519,
    };
    for (cases) |case| {
        var config = mtlsClientConfig();
        config.client_cert_der = case.cert;
        config.supported_signature_schemes = all;
        var client = try Context.init(config, .{});
        defer client.deinit();
        try client.startClientHandshake();
        var server = hostile.Server.init(arena);
        try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, &client, .Initial), null));
        try server.encryptedExtensions();
        try server.certificateRequestFor(all);
        try client.processCrypto(.Handshake, try server.flight.take());
        try testing.expectEqual(case.scheme, client.negotiatedSignatureScheme().?);
    }
}
