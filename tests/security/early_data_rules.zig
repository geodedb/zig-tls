// SPDX-License-Identifier: Apache-2.0
//! When a server accepts 0-RTT and how both sides agree on it
//! (RFC 8446 §4.2.10, §8). connection_close.zig runs these.
//!
//! A refusal never fails the connection: the handshake goes on as 1-RTT.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;
const poll = fixtures.poll;

const early_hello: hostile.Client.HelloOptions = .{
    .early_data = true,
    .identities = &.{.{ .name = fixtures.ticket, .key = &fixtures.psk }},
};

/// Complete the handshake at 1-RTT with a server that must refuse the 0-RTT
/// a client offers with a valid PSK.
fn expectFallback(config: tls13.Config, callbacks: tls13.Callbacks) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try Context.init(config, callbacks);
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    client.psk = &fixtures.psk;
    try server.processCrypto(.Initial, try client.clientHello(early_hello));
    try testing.expect(!server.secrets.slot(.Initial, .recv).valid);
    const hello = try poll(arena, &server, .Initial);
    const flight = try poll(arena, &server, .Handshake);
    try testing.expect(!try hostile.offersEarlyData(flight));
    try client.absorbServerFlight(hello, flight);
    try client.flight.finished();
    try server.processCrypto(.Handshake, try client.flight.take());
    try testing.expect(server.handshakeComplete());
    // Only the early data is refused, not the resumption.
    try testing.expect(server.peer_authentication == .psk);
}

test "early data: refused without a store that remembers other connections" {
    // The window inside a Context sees one ClientHello, so it stops no replay
    // (RFC 8446 §8: accept 0-RTT for the same handshake at most once).
    try expectFallback(fixtures.earlyDataServerConfig(null), fixtures.early_data_callbacks);
}

test "early data: refused when nothing is known about the ticket but its key" {
    // §4.2.10: the server MUST compare cipher suite and ALPN with the ticket's.
    var store = fixtures.ReplayStore{};
    try expectFallback(fixtures.earlyDataServerConfig(&store), .{ .on_ticket_lookup = fixtures.lookupTicket });
    try testing.expectEqual(@as(usize, 0), store.count);
}
