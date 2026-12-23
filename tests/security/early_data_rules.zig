// SPDX-License-Identifier: Apache-2.0
//! When a server accepts 0-RTT and how both sides agree on it
//! (RFC 8446 §4.2.10, §8). connection_close.zig runs these.
//!
//! A refusal never fails the connection: the handshake goes on as 1-RTT.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const zero_rtt = @import("zero_rtt");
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

/// The clock of the stores below, in milliseconds.
const Clock = struct {
    var now: u64 = 0;
    fn read() u64 {
        return now;
    }
};

/// How long after its first arrival a ClientHello still has an acceptable
/// ticket age (RFC 8446 §8.3): from 10 s too early to 10 s too late.
const replayable_ms = 20_000;
/// Longer than any store here has to refuse or remember anything.
const long_ms = 60_000;

fn acceptedWith(store: anytype, hello: []const u8) !bool {
    var config = fixtures.earlyDataServerConfig(null);
    config.persistent_anti_replay_store = store.interface();
    var server = try Context.init(config, fixtures.early_data_callbacks);
    defer server.deinit();
    try server.processCrypto(.Initial, hello);
    // Refused or not, the handshake goes on.
    try testing.expect(server.secrets.slot(.Handshake, .send).valid);
    return server.secrets.slot(.Initial, .recv).valid;
}

test "early data: other hellos do not push a replayable one out of the shared store" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try hostile.Client.init(arena_state.allocator());
    defer client.deinit();
    const hello = try client.clientHello(early_hello);
    Clock.now = 1_000_000;
    var store = zero_rtt.AntiReplayStore(4).initWithClock(Clock.read);
    Clock.now += long_ms;
    try testing.expect(try acceptedWith(&store, hello));
    // A burst that is larger than the store: what does not fit gets no 0-RTT.
    var recorded: usize = 0;
    for (0..8) |i| {
        if (store.interface().checkAndAdd(@splat(@intCast(i)))) |new| {
            try testing.expect(new);
            recorded += 1;
        } else |err| try testing.expectEqual(error.BackendUnavailable, err);
    }
    try testing.expect(!try acceptedWith(&store, hello));
    try testing.expectEqual(@as(usize, 3), recorded);
    Clock.now += replayable_ms;
    try testing.expect(!try acceptedWith(&store, hello));
    // Once their time is over the entries make room again.
    Clock.now += long_ms;
    for (0..4) |i| try testing.expect(try store.interface().checkAndAdd(@splat(@intCast(0x80 + i))));
    try testing.expectError(error.BackendUnavailable, store.interface().checkAndAdd(@splat(0x99)));
}

test "early data: a store that has just started refuses what an earlier one may have accepted" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try hostile.Client.init(arena_state.allocator());
    defer client.deinit();
    const hello = try client.clientHello(early_hello);
    Clock.now = 0;
    var store = zero_rtt.AntiReplayStore(4).initWithClock(Clock.read);
    try testing.expect(!try acceptedWith(&store, hello));
    Clock.now += replayable_ms;
    try testing.expect(!try acceptedWith(&store, hello));
    Clock.now += long_ms;
    // It was refused, not forgotten.
    try testing.expect(!try acceptedWith(&store, hello));
    try testing.expect(try store.interface().checkAndAdd(@splat(1)));
    // Forgetting everything is a start, too.
    store.interface().reset();
    try testing.expect(!try acceptedWith(&store, hello));
}

test "early data: a hello refused while the store starts is not accepted later" {
    // The client has sent its data again in 1-RTT by then.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try hostile.Client.init(arena_state.allocator());
    defer client.deinit();
    const hello = try client.clientHello(early_hello);
    Clock.now = 1_000_000;
    var store = zero_rtt.AntiReplayStore(4).initWithClock(Clock.read);
    Clock.now += zero_rtt.replay_period_ms - 1000;
    try testing.expect(!try acceptedWith(&store, hello));
    Clock.now += 2000;
    try testing.expect(!try acceptedWith(&store, hello));
    // Another one is.
    try testing.expect(try store.interface().checkAndAdd(@splat(1)));
}

test "early data: a hello refused by a full store is not accepted while it can be replayed" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var client = try hostile.Client.init(arena_state.allocator());
    defer client.deinit();
    const hello = try client.clientHello(early_hello);
    Clock.now = 1_000_000;
    var store = zero_rtt.AntiReplayStore(2).initWithClock(Clock.read);
    Clock.now += long_ms;
    for (0..2) |i| try testing.expect(try store.interface().checkAndAdd(@splat(@intCast(i))));
    Clock.now += zero_rtt.replay_period_ms - 1000;
    // There is no room to remember it.
    try testing.expect(!try acceptedWith(&store, hello));
    // Two seconds later there is.
    Clock.now += 2000;
    try testing.expect(!try acceptedWith(&store, hello));
    try testing.expectError(error.BackendUnavailable, store.interface().checkAndAdd(@splat(8)));
    // Once that is over and the entries make room, 0-RTT is back.
    Clock.now += zero_rtt.replay_period_ms + 1;
    try testing.expect(try store.interface().checkAndAdd(@splat(9)));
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

// ---------------------------------------------------------------------------
// Telling the client (EncryptedExtensions) and ending 0-RTT over TLS records
// (RFC 8446 §4.2.10, §4.5; RFC 9001 §8.3)
// ---------------------------------------------------------------------------

const end_of_early_data = [_]u8{ 5, 0, 0, 0 };

fn earlyClientConfig(mode: tls13.TransportMode) tls13.Config {
    var config = fixtures.clientConfig();
    config.transport_mode = mode;
    config.enable_early_data = true;
    config.resumption_psk = &fixtures.psk;
    config.resumption_ticket = fixtures.ticket;
    return config;
}

fn earlyServerConfig(mode: tls13.TransportMode, store: *fixtures.ReplayStore) tls13.Config {
    var config = fixtures.earlyDataServerConfig(store);
    config.transport_mode = mode;
    return config;
}

test "early data: the server confirms it in EncryptedExtensions" {
    for ([_]tls13.TransportMode{ .quic, .tls }) |mode| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var store = fixtures.ReplayStore{};
        var server = try Context.init(earlyServerConfig(mode, &store), fixtures.early_data_callbacks);
        defer server.deinit();
        var client = try hostile.Client.init(arena);
        defer client.deinit();
        if (mode == .tls) client.quic_transport_parameters = null;
        try server.processCrypto(.Initial, try client.clientHello(early_hello));
        try testing.expect(server.secrets.slot(.Initial, .recv).valid);
        try testing.expect(try hostile.offersEarlyData(try poll(arena, &server, .Handshake)));
    }
}

/// A client that offered early data (or not) receives an EncryptedExtensions
/// with the early_data extension `body`.
fn clientAfterConfirmation(offered: bool, psk_selected: bool, body: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = earlyClientConfig(.quic);
    config.enable_early_data = offered;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, &client, .Initial), if (psk_selected) &fixtures.psk else null));
    const extensions = try std.mem.concat(arena, u8, &.{ &.{ 0, 0x39, 0, 0, 0, 0x2a, 0, @intCast(body.len) }, body });
    try server.flight.send(.encrypted_extensions, try std.mem.concat(arena, u8, &.{ &.{ 0, @intCast(extensions.len) }, extensions }));
    return client.processCrypto(.Handshake, try server.flight.take());
}

test "early data: a client refuses a confirmation it cannot have earned" {
    // Never asked for (RFC 8446 §4.2), or without the PSK (§4.2.10).
    try testing.expectError(error.UnsolicitedExtension, clientAfterConfirmation(false, true, &.{}));
    try testing.expectError(error.ForbiddenExtension, clientAfterConfirmation(true, false, &.{}));
    try testing.expectError(error.MalformedExtensions, clientAfterConfirmation(true, true, &.{0}));
    try clientAfterConfirmation(true, true, &.{});
}

test "early data: over TLS records the client ends it with EndOfEarlyData" {
    for ([_]tls13.TransportMode{ .quic, .tls }) |mode| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var store = fixtures.ReplayStore{};
        var server = try Context.init(earlyServerConfig(mode, &store), fixtures.early_data_callbacks);
        defer server.deinit();
        var client = try Context.init(earlyClientConfig(mode), .{});
        defer client.deinit();
        try client.startClientHandshake();
        try server.processCrypto(.Initial, try poll(arena, &client, .Initial));
        try client.processCrypto(.Initial, try poll(arena, &server, .Initial));
        try client.processCrypto(.Handshake, try poll(arena, &server, .Handshake));
        const ending = try poll(arena, &client, .Initial);
        try testing.expectEqualSlices(u8, if (mode == .tls) &end_of_early_data else &.{}, ending);
        // One byte at a time: it may be split across records.
        for (ending) |byte| try server.processCrypto(.Initial, &.{byte});
        try server.processCrypto(.Handshake, try poll(arena, &client, .Handshake));
        try testing.expect(server.handshakeComplete());
        // Its key is of no more use over records; QUIC decides for itself.
        try testing.expectEqual(mode == .quic, server.secrets.slot(.Initial, .recv).valid);
    }
}

/// A server that accepted early data over TLS records, and its scripted client.
const Accepted = struct {
    arena_state: std.heap.ArenaAllocator,
    store: fixtures.ReplayStore = .{},
    server: Context = undefined,
    client: hostile.Client = undefined,

    fn start(self: *Accepted) !void {
        const arena = self.arena_state.allocator();
        self.server = try Context.init(earlyServerConfig(.tls, &self.store), fixtures.early_data_callbacks);
        errdefer self.server.deinit();
        self.client = try hostile.Client.init(arena);
        errdefer self.client.deinit();
        self.client.quic_transport_parameters = null;
        self.client.psk = &fixtures.psk;
        try self.server.processCrypto(.Initial, try self.client.clientHello(early_hello));
        try self.client.absorbServerFlight(try poll(arena, &self.server, .Initial), try poll(arena, &self.server, .Handshake));
    }
    fn deinit(self: *Accepted) void {
        self.client.deinit();
        self.server.deinit();
        self.arena_state.deinit();
    }
};

test "early data: the server insists on EndOfEarlyData, once and alone" {
    const Case = enum { finished_without_it, other_message, bytes_after, twice };
    for (std.enums.values(Case)) |case| {
        var peer: Accepted = .{ .arena_state = .init(testing.allocator) };
        try peer.start();
        defer peer.deinit();
        const server = &peer.server;
        const result = switch (case) {
            .finished_without_it => blk: {
                try peer.client.flight.finished();
                break :blk server.processCrypto(.Handshake, try peer.client.flight.take());
            },
            .other_message => server.processCrypto(.Initial, &.{ 5, 0, 1 }),
            .bytes_after => server.processCrypto(.Initial, &(end_of_early_data ++ [_]u8{5})),
            .twice => blk: {
                try server.processCrypto(.Initial, &end_of_early_data);
                break :blk server.processCrypto(.Initial, &end_of_early_data);
            },
        };
        try testing.expectError(error.UnexpectedMessage, result);
        try testing.expect(!server.handshakeComplete());
        try testing.expect(!server.secrets.slot(.Handshake, .recv).valid);
    }
}

test "early data: over TLS records the server counts it against the limit" {
    const start_with = struct {
        fn limit(peer: *Accepted, configured: u32, issued: ?u32) !void {
            try peer.start();
            errdefer peer.deinit();
            // start() accepted with the defaults; accept again with these limits.
            const arena = peer.arena_state.allocator();
            peer.server.deinit();
            peer.store = .{};
            var config = earlyServerConfig(.tls, &peer.store);
            config.zero_rtt_limits = .{ .max_early_data_size = configured };
            Described.info = fixtures.fresh_ticket;
            Described.info.max_early_data_size = issued;
            peer.server = try Context.init(config, .{ .on_ticket_lookup = fixtures.lookupTicket, .on_ticket_info = Described.describe });
            peer.client.flight.transcript = .{};
            try peer.server.processCrypto(.Initial, try peer.client.clientHello(early_hello));
            _ = try poll(arena, &peer.server, .Initial);
            _ = try poll(arena, &peer.server, .Handshake);
        }
    }.limit;
    for ([_]struct { u32, ?u32 }{ .{ 2000, null }, .{ 2000, 0xffff_ffff }, .{ 16384, 2000 } }) |limits| {
        var peer: Accepted = .{ .arena_state = .init(testing.allocator) };
        try start_with(&peer, limits[0], limits[1]);
        defer peer.deinit();
        try testing.expectEqual(tls13.EarlyDataStatus.accepted, peer.server.early_data);
        try peer.server.recordEarlyData(1500);
        try peer.server.recordEarlyData(500);
        try testing.expectError(error.UnexpectedMessage, peer.server.recordEarlyData(1));
        try testing.expectEqual(tls13.HandshakePhase.terminated, peer.server.phase);
        try fixtures.expectAlert(peer.arena_state.allocator(), &peer.server, .Handshake, .{ 2, 10 });
    }
}

test "early data: none may arrive after EndOfEarlyData" {
    var peer: Accepted = .{ .arena_state = .init(testing.allocator) };
    try peer.start();
    defer peer.deinit();
    try peer.server.recordEarlyData(1);
    try peer.server.processCrypto(.Initial, &end_of_early_data);
    try testing.expectError(error.UnexpectedMessage, peer.server.recordEarlyData(1));
}

test "early data: the client learns whether it was accepted" {
    const Case = struct { store: bool, retry: bool, expected: tls13.EarlyDataStatus };
    for ([_]Case{
        .{ .store = true, .retry = false, .expected = .accepted },
        .{ .store = false, .retry = false, .expected = .rejected },
        .{ .store = true, .retry = true, .expected = .rejected },
    }) |case| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var client = try Context.init(earlyClientConfig(.quic), .{});
        defer client.deinit();
        if (case.retry) {
            try client.startClientHandshake();
            var script = hostile.Server.init(arena);
            try client.processCrypto(.Initial, try script.helloRetryRequest(try poll(arena, &client, .Initial)));
            try testing.expectEqual(case.expected, client.early_data);
            continue;
        }
        var store = fixtures.ReplayStore{};
        var server = try Context.init(fixtures.earlyDataServerConfig(if (case.store) &store else null), fixtures.early_data_callbacks);
        defer server.deinit();
        try fixtures.relay(arena, &client, &server);
        try testing.expectEqual(case.expected, client.early_data);
        try testing.expectEqual(case.expected, server.early_data);
        try testing.expect(client.handshakeComplete() and server.handshakeComplete());
    }
}
