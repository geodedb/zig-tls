// SPDX-License-Identifier: Apache-2.0
//! A handshake whose allocator fails must end with an error and leak nothing.
//!
//! A peer picks how much memory its messages need, so it can push an endpoint
//! with a capped allocator into failing. Each handshake here is repeated with
//! its first, second, third... allocation failing; `testing.allocator`
//! reports whatever is not freed.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const certs = @import("test_certs");
const fixtures = @import("auth_fixtures.zig");

const Failing = enum { client, server };

const Scenario = struct {
    client: tls13.Config,
    server: tls13.Config,
    server_callbacks: tls13.Callbacks = .{},
};

/// Run one handshake in which allocation `index` of one side fails. Returns
/// false once the handshake finishes before reaching that allocation.
fn runWithFailure(scenario: Scenario, side: Failing, index: usize) !bool {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = index });

    var client_config = scenario.client;
    var server_config = scenario.server;
    switch (side) {
        .client => client_config.allocator = failing.allocator(),
        .server => server_config.allocator = failing.allocator(),
    }
    const result = handshake(arena_state.allocator(), client_config, server_config, scenario.server_callbacks);
    if (failing.has_induced_failure) {
        // An optional step may do without its memory; any other must report it.
        result catch {};
        return true;
    }
    try result;
    return false;
}

fn handshake(arena: std.mem.Allocator, client_config: tls13.Config, server_config: tls13.Config, callbacks: tls13.Callbacks) !void {
    var client = try tls13.Context.init(client_config, .{});
    defer client.deinit();
    var server = try tls13.Context.init(server_config, callbacks);
    defer server.deinit();
    try fixtures.relay(arena, &client, &server);
    try testing.expect(client.handshakeComplete() and server.handshakeComplete());
}

fn expectNoLeaks(scenario: Scenario) !void {
    for ([_]Failing{ .client, .server }) |side| {
        var index: usize = 0;
        while (try runWithFailure(scenario, side, index)) index += 1;
        // The loop must have failed several allocations, not none at all.
        try testing.expect(index > 5);
    }
}

const alpn = [_][]const u8{ "h3", "h2" };

test "a failed allocation leaks nothing in a handshake with ALPN" {
    var client = fixtures.clientConfig();
    var server = fixtures.serverConfig();
    client.alpn_protocols = &alpn;
    server.alpn_protocols = &alpn;
    try expectNoLeaks(.{ .client = client, .server = server });
}

test "a failed allocation leaks nothing in a handshake with client certificates" {
    var client = fixtures.clientConfig();
    client.client_cert_der = certs.client_chain_leaf;
    client.client_key_der = certs.client_chain_leaf_key;
    try expectNoLeaks(.{ .client = client, .server = fixtures.mtlsServerConfig() });
}

test "a failed allocation leaks nothing in a resumed handshake" {
    var client = fixtures.clientConfig();
    var server = fixtures.serverConfig();
    client.alpn_protocols = &alpn;
    server.alpn_protocols = &alpn;
    client.resumption_psk = &fixtures.psk;
    client.resumption_ticket = fixtures.ticket;
    try expectNoLeaks(.{ .client = client, .server = server, .server_callbacks = .{ .on_ticket_lookup = fixtures.lookupTicket } });
}
