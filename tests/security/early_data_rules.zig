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

// ---------------------------------------------------------------------------
// What the ticket has to agree with (RFC 8446 §4.2.10, §4.2.11.1, §8.3)
// ---------------------------------------------------------------------------

const Outcome = enum { early_data, resumed, full };

const Described = struct {
    var info: tls13.TicketInfo = undefined;
    fn describe(_: *Context, _: []const u8) ?tls13.TicketInfo {
        return info;
    }
};

const day_ms = 24 * 60 * 60 * 1000;

fn offer(info: tls13.TicketInfo, obfuscated_age: u32) !Outcome {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var store = fixtures.ReplayStore{};
    Described.info = info;
    var server = try Context.init(fixtures.earlyDataServerConfig(&store), .{
        .on_ticket_lookup = fixtures.lookupTicket,
        .on_ticket_info = Described.describe,
    });
    defer server.deinit();
    var client = try hostile.Client.init(arena_state.allocator());
    defer client.deinit();
    try server.processCrypto(.Initial, try client.clientHello(.{
        .early_data = true,
        .identities = &.{.{ .name = fixtures.ticket, .key = &fixtures.psk, .obfuscated_age = obfuscated_age }},
    }));
    try testing.expect(server.secrets.slot(.Handshake, .send).valid);
    if (server.secrets.slot(.Initial, .recv).valid) return .early_data;
    return if (server.peer_authentication == .psk) .resumed else .full;
}

test "early data: needs the ticket's cipher suite, protocol and permission" {
    var info = fixtures.fresh_ticket;
    try testing.expectEqual(Outcome.early_data, try offer(info, 0));
    // The same hash, so the PSK itself is still good.
    info.cipher_suite = .TLS_CHACHA20_POLY1305_SHA256;
    try testing.expectEqual(Outcome.resumed, try offer(info, 0));
    info = fixtures.fresh_ticket;
    info.alpn = "h3";
    try testing.expectEqual(Outcome.resumed, try offer(info, 0));
    info = fixtures.fresh_ticket;
    info.max_early_data_size = 0;
    try testing.expectEqual(Outcome.resumed, try offer(info, 0));
}

test "early data: needs a ticket age both sides agree on" {
    var info = fixtures.fresh_ticket;
    // age_add makes the sum wrap around.
    info.age_add = std.math.maxInt(u32) - 999;
    info.age_ms = 5 * day_ms;
    const agreed = @as(u32, 5 * day_ms) -% 1000;
    try testing.expectEqual(Outcome.early_data, try offer(info, agreed));
    try testing.expectEqual(Outcome.early_data, try offer(info, agreed +% 10_000));
    try testing.expectEqual(Outcome.early_data, try offer(info, agreed -% 10_000));
    try testing.expectEqual(Outcome.resumed, try offer(info, agreed +% 10_001));
    try testing.expectEqual(Outcome.resumed, try offer(info, agreed -% 10_001));
}

test "early data: a ticket past its lifetime is not used at all" {
    var info = fixtures.fresh_ticket;
    info.age_ms = 7 * day_ms + 1;
    info.lifetime_ms = 30 * day_ms;
    try testing.expectEqual(Outcome.full, try offer(info, 7 * day_ms));
    info.age_ms = 60_001;
    info.lifetime_ms = 60_000;
    try testing.expectEqual(Outcome.full, try offer(info, 60_000));
}

test "early data: a replayed ClientHello is refused on another connection" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var store = fixtures.ReplayStore{};
    var client = try hostile.Client.init(arena_state.allocator());
    defer client.deinit();
    const hello = try client.clientHello(early_hello);
    for ([_]bool{ true, false }) |accepted| {
        var server = try Context.init(fixtures.earlyDataServerConfig(&store), fixtures.early_data_callbacks);
        defer server.deinit();
        try server.processCrypto(.Initial, hello);
        try testing.expectEqual(accepted, server.secrets.slot(.Initial, .recv).valid);
        try testing.expect(server.secrets.slot(.Handshake, .send).valid);
    }
}

test "early data: a client sends the real age of its ticket" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var config = fixtures.clientConfig();
    config.resumption_psk = &fixtures.psk;
    config.resumption_ticket = fixtures.ticket;
    config.resumption_ticket_age_add = 0xffff_fff0;
    config.resumption_ticket_age_ms = 0x1234;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    const hello = try poll(arena_state.allocator(), &client, .Initial);
    const at = std.mem.indexOf(u8, hello, fixtures.ticket).? + fixtures.ticket.len;
    try testing.expectEqual(@as(u32, 0x1224), std.mem.readInt(u32, hello[at..][0..4], .big));
}
