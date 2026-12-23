// SPDX-License-Identifier: Apache-2.0
//! Asking for staples and SCTs: status_request (RFC 6066 §8) and
//! signed_certificate_timestamp (RFC 6962 §3.3.1). An honest server sends
//! them only to a client that asked.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const sct = @import("sct");
const certs = @import("test_certs");
const fixtures = @import("auth_fixtures.zig");
const hostile = @import("hostile_peer.zig");

const status_request = 0x0005;
const signed_certificate_timestamp = 0x0012;

fn ignoreScts(_: []const sct.SignedCertificateTimestamp) anyerror!void {}

const Extensions = struct {
    types: []const u16,
    /// Body of status_request, if sent.
    status: ?[]const u8 = null,
    /// Body of signed_certificate_timestamp, if sent.
    scts: ?[]const u8 = null,
};

/// The extensions of a framed ClientHello with an empty session ID.
fn extensionsOf(arena: std.mem.Allocator, hello: []const u8) !Extensions {
    var pos: usize = 4 + 2 + 32 + 1;
    pos += 2 + @as(usize, std.mem.readInt(u16, hello[pos..][0..2], .big)); // cipher suites
    pos += 2 + 2; // compression methods, extensions length
    var types: std.ArrayList(u16) = .empty;
    var out: Extensions = .{ .types = &.{} };
    while (pos < hello.len) {
        const kind = std.mem.readInt(u16, hello[pos..][0..2], .big);
        const body = hello[pos + 4 ..][0..std.mem.readInt(u16, hello[pos + 2 ..][0..2], .big)];
        try types.append(arena, kind);
        if (kind == status_request) out.status = body;
        if (kind == signed_certificate_timestamp) out.scts = body;
        pos += 4 + body.len;
    }
    out.types = types.items;
    return out;
}

const Hellos = struct { first: []const u8, second: []const u8 };

/// ClientHello1, and ClientHello2 after a cookie-only HelloRetryRequest.
fn hellos(arena: std.mem.Allocator, config: tls13.Config) !Hellos {
    var client = try tls13.Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    const first = try fixtures.poll(arena, &client, .Initial);
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.helloRetryRequest(first));
    return .{ .first = first, .second = try fixtures.poll(arena, &client, .Initial) };
}

test "offer: the client asks for what its configuration uses, in both ClientHellos" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var ocsp = fixtures.clientConfig();
    ocsp.require_ocsp = true;
    var required = fixtures.clientConfig();
    required.require_scts = true;
    var callback = fixtures.clientConfig();
    callback.on_sct_list = ignoreScts;
    // SCTs also arrive inside the stapled OCSP response.
    var logs = fixtures.clientConfig();
    logs.trusted_ct_logs = &.{};

    const Case = struct { config: tls13.Config, status: bool, scts: bool };
    for ([_]Case{
        .{ .config = ocsp, .status = true, .scts = false },
        .{ .config = required, .status = false, .scts = true },
        .{ .config = callback, .status = false, .scts = true },
        .{ .config = logs, .status = true, .scts = true },
    }) |case| {
        const sent = try hellos(arena, case.config);
        for ([_][]const u8{ sent.first, sent.second }) |hello| {
            const got = try extensionsOf(arena, hello);
            try testing.expectEqual(case.status, got.status != null);
            try testing.expectEqual(case.scts, got.scts != null);
            // ocsp(1), no responder IDs, no request extensions.
            if (got.status) |body| try testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0, 0 }, body);
            if (got.scts) |body| try testing.expectEqual(0, body.len);
        }
    }
}

test "offer (control): otherwise the ClientHello has no new extension" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = fixtures.clientConfig();
    config.crls_der = &.{}; // needs nothing from the server
    const sent = try hellos(arena, config);
    // server_name, supported_versions, supported_groups, signature_algorithms,
    // key_share, (cookie,) quic_transport_parameters
    try testing.expectEqualSlices(u16, &.{ 0, 43, 10, 13, 51, 57 }, (try extensionsOf(arena, sent.first)).types);
    try testing.expectEqualSlices(u16, &.{ 0, 43, 10, 13, 51, 44, 57 }, (try extensionsOf(arena, sent.second)).types);
}

test "offer (control): this library's server ignores the request" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var config = fixtures.clientConfig();
    config.trusted_ct_logs = &.{};
    var client = try tls13.Context.init(config, .{});
    defer client.deinit();
    var server = try tls13.Context.init(fixtures.serverConfig(), .{});
    defer server.deinit();
    try fixtures.relay(arena_state.allocator(), &client, &server);
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    try testing.expectEqual(null, client.peer_ocsp_response);
    try testing.expectEqual(null, client.peer_sct_list);
}

const Entry = tls13_full.CertificateEntryData;

/// `config`'s client with a server that sends `entries`. On failure `alert`
/// gets the alert the client sent.
fn connect(config: tls13.Config, entries: []const Entry, key: []const u8, alert: *[2]u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try tls13.Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, &client, .Initial), null));
    try server.encryptedExtensions();
    try server.flight.send(.certificate, try tls13_full.buildCertificate(arena, &.{}, entries));
    try server.certificateVerify(key);
    try server.flight.finished();
    client.processCrypto(.Handshake, try server.flight.take()) catch |err| {
        const sent = try fixtures.poll(arena, &client, .Handshake);
        if (sent.len == 2) alert.* = sent[0..2].*;
        return err;
    };
    try testing.expect(client.handshakeComplete());
}

/// A client for the sct_hs leaf, whose fixtures include a good staple.
fn sctClient() tls13.Config {
    var config = fixtures.clientConfig();
    config.server_name = "sct-hs.example.com";
    config.trusted_ca_der = &.{certs.sct_hs_ca};
    return config;
}

test "unsolicited: a client refuses a staple or SCT list it did not ask for" {
    const none = sctClient();
    var ocsp = sctClient();
    ocsp.require_ocsp = true;
    var scts = sctClient();
    scts.require_scts = true;

    const leaf: Entry = .{ .cert = certs.sct_hs_leaf };
    const ca: Entry = .{ .cert = certs.sct_hs_ca };
    var stapled = leaf;
    stapled.ocsp_response = certs.sct_hs_ocsp_good;
    var listed = leaf;
    listed.sct_list = certs.sct_hs_good;
    var both = stapled;
    both.sct_list = certs.sct_hs_good;
    var stapled_ca = ca;
    stapled_ca.ocsp_response = certs.sct_hs_ocsp_good;
    var listed_ca = ca;
    listed_ca.sct_list = certs.sct_hs_good;

    var alert: [2]u8 = undefined;
    // Controls: nothing extra, and what was asked for.
    try connect(none, &.{ leaf, ca }, certs.sct_hs_leaf_key, &alert);
    try connect(ocsp, &.{ stapled, ca }, certs.sct_hs_leaf_key, &alert);
    try connect(scts, &.{ listed, ca }, certs.sct_hs_leaf_key, &alert);

    const Case = struct { config: tls13.Config, entries: [2]Entry };
    for ([_]Case{
        .{ .config = none, .entries = .{ stapled, ca } },
        .{ .config = none, .entries = .{ listed, ca } },
        .{ .config = none, .entries = .{ leaf, stapled_ca } },
        .{ .config = none, .entries = .{ leaf, listed_ca } },
        .{ .config = ocsp, .entries = .{ both, ca } },
        .{ .config = scts, .entries = .{ both, ca } },
    }) |case| {
        alert = .{ 0, 0 };
        try testing.expectError(
            error.UnsolicitedExtension,
            connect(case.config, &case.entries, certs.sct_hs_leaf_key, &alert),
        );
        try testing.expectEqual([2]u8{ 2, 110 }, alert); // fatal unsupported_extension
    }
}

test "unsolicited: a server refuses them from a client, as it never asks" {
    const Case = struct { entry: Entry, err: ?anyerror };
    for ([_]Case{
        .{ .entry = .{ .cert = certs.client_chain_leaf }, .err = null },
        .{
            .entry = .{ .cert = certs.client_chain_leaf, .ocsp_response = certs.sct_hs_ocsp_good },
            .err = error.UnsolicitedExtension,
        },
        .{
            .entry = .{ .cert = certs.client_chain_leaf, .sct_list = certs.sct_hs_good },
            .err = error.UnsolicitedExtension,
        },
    }) |case| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var server = try tls13.Context.init(fixtures.mtlsServerConfig(), .{});
        defer server.deinit();
        var client = try fixtures.clientAfterServerFlight(arena, &server);
        defer client.deinit();
        try client.flight.send(.certificate, try tls13_full.buildCertificate(arena, &.{}, &.{case.entry}));
        try client.certificateVerify(certs.client_chain_leaf_key);
        try client.flight.finished();
        const result = server.processCrypto(.Handshake, try client.flight.take());
        if (case.err) |err| try testing.expectError(err, result) else try result;
    }
}

test "must-staple: a client that asked for a staple does not go without" {
    var config = fixtures.clientConfig();
    config.server_name = "rv.example.com";
    config.trusted_ca_der = &.{certs.rv_ca};
    const leaf = [_]Entry{.{ .cert = certs.rv_leaf }};
    const must_staple = [_]Entry{.{ .cert = certs.rv_ms_leaf }};
    var alert: [2]u8 = undefined;

    // Not asked: the server had no chance to staple.
    try connect(config, &must_staple, certs.rv_ms_leaf_key, &alert);
    // Asked through trusted_ct_logs, which does not make a staple mandatory.
    config.trusted_ct_logs = &.{};
    try connect(config, &leaf, certs.rv_leaf_key, &alert);
    try testing.expectError(
        error.MissingOcspResponse,
        connect(config, &must_staple, certs.rv_ms_leaf_key, &alert),
    );
}
