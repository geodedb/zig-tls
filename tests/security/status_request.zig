// SPDX-License-Identifier: Apache-2.0
//! Asking for staples and SCTs: status_request (RFC 6066 §8) and
//! signed_certificate_timestamp (RFC 6962 §3.3.1). An honest server sends
//! them only to a client that asked.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const sct = @import("sct");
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
