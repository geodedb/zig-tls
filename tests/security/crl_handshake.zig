// SPDX-License-Identifier: Apache-2.0
//! Revocation checks in real handshakes.
//!
//! Config.crls_der (RFC 5280 §6.3): off by default, and fail-closed for both
//! roles once set. Fixtures: tests/test_certs/gen_crl_handshake.sh.
//!
//! Stapled OCSP (RFC 6960): checked against the issuer that chain validation
//! chose, sent or not. Fixtures: tests/test_certs/gen_ocsp_delegated.sh.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const certs = @import("test_certs");
const fixtures = @import("auth_fixtures.zig");
const hostile = @import("hostile_peer.zig");

const Crls = ?[]const []const u8;

fn handshake(client_config: tls13.Config, server_config: tls13.Config) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var client = try tls13.Context.init(client_config, .{});
    defer client.deinit();
    var server = try tls13.Context.init(server_config, .{});
    defer server.deinit();
    try fixtures.relay(arena.allocator(), &client, &server);
    try testing.expect(client.handshakeComplete());
    try testing.expect(server.handshakeComplete());
}

/// Both ends use the crl_hs leaf (P-256) and trust its CA; leaves are sent alone.
fn clientConfig() tls13.Config {
    var config = fixtures.clientConfig();
    config.supported_signature_schemes = &.{.ecdsa_secp256r1_sha256};
    config.server_name = "crl-hs.example.com";
    config.trusted_ca_der = &.{certs.crl_hs_ca};
    config.client_cert_der = certs.crl_hs_leaf;
    config.client_key_der = certs.crl_hs_leaf_key;
    return config;
}

fn serverConfig() tls13.Config {
    var config = fixtures.serverConfig();
    config.supported_signature_schemes = &.{.ecdsa_secp256r1_sha256};
    config.server_cert_der = certs.crl_hs_leaf;
    config.server_key_der = certs.crl_hs_leaf_key;
    return config;
}

/// The client checks the server's certificate.
fn clientChecks(crls: Crls) !void {
    var client = clientConfig();
    client.crls_der = crls;
    return handshake(client, serverConfig());
}

/// The server checks the client's certificate (mTLS).
fn serverChecks(crls: Crls) !void {
    var server = serverConfig();
    server.request_client_cert = true;
    server.require_client_cert = true;
    server.trusted_ca_der = &.{certs.crl_hs_ca};
    server.crls_der = crls;
    return handshake(clientConfig(), server);
}

test "crls_der: off by default, and a good CRL lets the handshake finish" {
    inline for (.{ clientChecks, serverChecks }) |check| {
        try check(null);
        try check(&.{certs.crl_hs_good});
    }
}

test "crls_der: a revoked certificate ends the handshake" {
    inline for (.{ clientChecks, serverChecks }) |check| {
        try testing.expectError(error.CertificateRevoked, check(&.{certs.crl_hs_revoked}));
    }
}

test "crls_der: no usable CRL ends the handshake" {
    inline for (.{ clientChecks, serverChecks }) |check| {
        try testing.expectError(error.CrlValidationFailed, check(&.{}));
        try testing.expectError(error.CrlValidationFailed, check(&.{certs.crl_empty})); // another CA's
        try testing.expectError(error.CrlValidationFailed, check(&.{certs.crl_hs_delta}));
        try testing.expectError(error.CrlValidationFailed, check(&.{"junk"}));
    }
}

/// A client that requires OCSP and trusts `anchors`, against a server that
/// sends its leaf with `staple`, then the certificates in `rest`.
fn staple(ocsp_response: []const u8, rest: []const []const u8, anchors: []const []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = fixtures.clientConfig();
    config.server_name = "ocsp-dg.example.com";
    config.trusted_ca_der = anchors;
    config.require_ocsp = true;
    var client = try tls13.Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();

    var entries: std.ArrayList(tls13_full.CertificateEntryData) = .empty;
    try entries.append(arena, .{ .cert = certs.ocsp_dg_leaf, .ocsp_response = ocsp_response });
    for (rest) |der| try entries.append(arena, .{ .cert = der });

    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, &client, .Initial), null));
    try server.encryptedExtensions();
    try server.flight.send(.certificate, try tls13_full.buildCertificate(arena, &.{}, entries.items));
    try server.certificateVerify(certs.ocsp_dg_leaf_key);
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
    try testing.expect(client.handshakeComplete());
}

test "OCSP staple: the issuer is found when the server sends it" {
    try staple(certs.ocsp_dg_direct, &.{certs.ocsp_dg_ca}, &.{certs.ocsp_dg_ca});
}

test "OCSP staple: the issuer is found among the configured anchors" {
    try staple(certs.ocsp_dg_direct, &.{}, &.{certs.ocsp_dg_ca});
    // Another anchor has the same name but did not issue the leaf.
    try staple(certs.ocsp_dg_direct, &.{}, &.{ certs.ocsp_dg_ca, certs.ocsp_dg_imposter_ca });
}

test "OCSP staple: a CA that only shares the issuer's name cannot vouch" {
    const anchors: []const []const u8 = &.{ certs.ocsp_dg_ca, certs.ocsp_dg_imposter_ca };
    try testing.expectError(error.OcspValidationFailed, staple(certs.ocsp_dg_imposter, &.{}, anchors));
    try testing.expectError(error.OcspValidationFailed, staple(certs.ocsp_dg_imposter, &.{certs.ocsp_dg_ca}, anchors));
}
