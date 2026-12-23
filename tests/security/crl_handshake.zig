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

test "SEC-161: CRLs are checked only for a peer that has the certificate's key" {
    // A valid P-256 key, but not of this certificate. A changed copy of the leaf's
    // would not do: the FIPS provider refuses to sign with a key whose halves
    // do not match.
    const other_key = certs.p256_key;

    var client = clientConfig();
    client.crls_der = &.{certs.crl_hs_revoked};
    var server = serverConfig();
    server.server_key_der = other_key;
    try testing.expectError(error.InvalidSignature, handshake(client, server));

    client = clientConfig();
    client.client_key_der = other_key;
    server = serverConfig();
    server.request_client_cert = true;
    server.trusted_ca_der = &.{certs.crl_hs_ca};
    server.crls_der = &.{certs.crl_hs_revoked};
    try testing.expectError(error.InvalidSignature, handshake(client, server));
}

const Stapled = struct {
    host: []const u8 = "ocsp-dg.example.com",
    leaf: []const u8 = certs.ocsp_dg_leaf,
    leaf_key: []const u8 = certs.ocsp_dg_leaf_key,
    ocsp_response: []const u8,
    /// Sent after the leaf.
    rest: []const []const u8 = &.{},
    anchors: []const []const u8,
    require_ocsp: bool = true,
};

/// Handshake of a client that trusts `case.anchors` with a server that staples.
fn connect(case: Stapled) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = fixtures.clientConfig();
    config.server_name = case.host;
    config.trusted_ca_der = case.anchors;
    config.require_ocsp = case.require_ocsp;
    // Asks for a staple without making it mandatory.
    config.trusted_ct_logs = &.{};
    var client = try tls13.Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();

    var entries: std.ArrayList(tls13_full.CertificateEntryData) = .empty;
    try entries.append(arena, .{ .cert = case.leaf, .ocsp_response = case.ocsp_response });
    for (case.rest) |der| try entries.append(arena, .{ .cert = der });

    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, &client, .Initial), null));
    try server.encryptedExtensions();
    try server.flight.send(.certificate, try tls13_full.buildCertificate(arena, &.{}, entries.items));
    try server.certificateVerify(case.leaf_key);
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
    try testing.expect(client.handshakeComplete());
}

fn staple(ocsp_response: []const u8, rest: []const []const u8, anchors: []const []const u8) !void {
    return connect(.{ .ocsp_response = ocsp_response, .rest = rest, .anchors = anchors });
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

/// The rv leaf with this staple.
fn unusual(ocsp_response: []const u8, require_ocsp: bool) !void {
    return connect(.{
        .host = "rv.example.com",
        .leaf = certs.rv_leaf,
        .leaf_key = certs.rv_leaf_key,
        .ocsp_response = ocsp_response,
        .anchors = &.{certs.rv_ca},
        .require_ocsp = require_ocsp,
    });
}

test "OCSP staple: a SHA-1 CertID counts as no staple" {
    try unusual(certs.rv_sha1, false);
    try testing.expectError(error.OcspValidationFailed, unusual(certs.rv_sha1, true));
    // The certificate itself demands a staple.
    try testing.expectError(error.OcspValidationFailed, connect(.{
        .host = "rv.example.com",
        .leaf = certs.rv_ms_leaf,
        .leaf_key = certs.rv_ms_leaf_key,
        .ocsp_response = certs.rv_ms_sha1,
        .anchors = &.{certs.rv_ca},
        .require_ocsp = false,
    }));
}

test "OCSP staple: any other failure ends the handshake, required or not" {
    try unusual(certs.rv_other_first, false); // control: a good staple
    inline for (.{ certs.rv_sha1_revoked, certs.rv_sha1_serial, certs.rv_sha1_forged, "junk" }) |bad| {
        try testing.expectError(error.OcspValidationFailed, unusual(bad, false));
    }
}
