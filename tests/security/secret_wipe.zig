// SPDX-License-Identifier: Apache-2.0
//! No copy of a secret stays behind on the stack once a call into the Context
//! has returned (CWE-226). connection_close.zig runs these.
//!
//! The tests read the memory below their own frame, which the finished call
//! used. That is only meaningful in Debug builds, where every variable has its
//! own slot, and it finds copies in functions of this package only by chance
//! if a later call overwrote them; it can miss a copy but not invent one.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const tls13 = @import("tls13");
const key_schedule = @import("quic_tls");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");
const fixtures = @import("auth_fixtures.zig");

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;
const poll = fixtures.poll;

const depth = 1024 * 1024;

noinline fn clearDeadStack() void {
    var area: [depth]u8 = undefined;
    std.crypto.secureZero(u8, &area);
}

/// Copies of `secret` in the memory below this frame.
noinline fn copiesOnDeadStack(secret: []const u8) usize {
    const top = @frameAddress();
    var found: usize = 0;
    var at = top - depth + 4096;
    while (at < top - 512) : (at += 1) {
        const bytes: [*]const volatile u8 = @ptrFromInt(at);
        var n: usize = 0;
        while (n < secret.len and bytes[n] == secret[n]) n += 1;
        if (n == secret.len) found += 1;
    }
    return found;
}

fn expectNoCopies(names: []const []const u8, secrets: []const []const u8) !void {
    // Count first: reporting uses the stack too.
    var counts: [8]usize = undefined;
    for (secrets, 0..) |secret, i| counts[i] = copiesOnDeadStack(secret);
    var clean = true;
    for (names, counts[0..secrets.len]) |name, count| {
        if (count != 0) {
            std.debug.print("{d} copies of the {s} left\n", .{ count, name });
            clean = false;
        }
    }
    try testing.expect(clean);
}

fn onHeap(arena: std.mem.Allocator, secret: *const tls13.Secret) ![]const u8 {
    return arena.dupe(u8, secret.bytes[0..secret.len]);
}

fn pskClientConfig() tls13.Config {
    var config = fixtures.clientConfig();
    config.resumption_psk = &fixtures.psk;
    config.resumption_ticket = fixtures.ticket;
    config.enable_early_data = true;
    return config;
}

const hello_names = [_][]const u8{ "early secret", "binder key" };

fn helloSecrets(arena: std.mem.Allocator) ![2][]const u8 {
    const early = tls13.deriveEarlySecret(.sha256, &fixtures.psk);
    const binder_key = tls13.deriveBinderKey(.sha256, &early, false);
    return .{ try onHeap(arena, &early), try onHeap(arena, &binder_key) };
}

test "wipe: a client leaves no PSK secrets behind when it sends its hello" {
    if (builtin.mode != .Debug or comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const secrets = try helloSecrets(arena);
    var client = try Context.init(pskClientConfig(), .{});
    defer client.deinit();
    clearDeadStack();
    try client.startClientHandshake();
    try expectNoCopies(&hello_names, &secrets);
}

test "wipe: a client leaves no secrets behind when it processes the server's flight" {
    if (builtin.mode != .Debug or comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const psk_secrets = try helloSecrets(arena);
    var client = try Context.init(pskClientConfig(), .{});
    defer client.deinit();
    try client.startClientHandshake();
    const private_key = try arena.dupe(u8, &client.client_priv.?);
    var server = hostile.Server.init(arena);
    const hello = try server.serverHello(try poll(arena, &client, .Initial), &fixtures.psk);
    clearDeadStack();
    try client.processCrypto(.Initial, hello);
    const handshake = try onHeap(arena, &client.handshake_secret.?);
    try expectNoCopies(&.{ "early secret", "key share", "handshake secret", "client traffic secret", "server traffic secret" }, &.{
        psk_secrets[0],
        private_key,
        handshake,
        try onHeap(arena, &client.secrets.slot(.Handshake, .send).value),
        try onHeap(arena, &client.secrets.slot(.Handshake, .recv).value),
    });

    try server.encryptedExtensions();
    try server.flight.finished();
    const flight = try server.flight.take();
    clearDeadStack();
    try client.processCrypto(.Handshake, flight);
    try expectNoCopies(&.{ "handshake secret", "client traffic secret", "server traffic secret", "exporter secret" }, &.{
        handshake,
        try onHeap(arena, &client.secrets.slot(.Application, .send).value),
        try onHeap(arena, &client.secrets.slot(.Application, .recv).value),
        try onHeap(arena, &client.secrets.exporter_master.value),
    });
}

test "wipe: a server leaves no secrets behind when it answers a hello" {
    if (builtin.mode != .Debug or comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const psk_secrets = try helloSecrets(arena);
    var server = try Context.init(fixtures.serverConfig(), .{ .on_ticket_lookup = fixtures.lookupTicket });
    defer server.deinit();
    var client = try hostile.Client.init(arena);
    defer client.deinit();
    const hello = try client.clientHello(.{ .identities = &.{.{ .name = fixtures.ticket, .key = &fixtures.psk }} });
    clearDeadStack();
    try server.processCrypto(.Initial, hello);
    try expectNoCopies(&.{ "early secret", "binder key", "handshake secret", "server traffic secret", "client traffic secret" }, &.{
        psk_secrets[0],
        psk_secrets[1],
        try onHeap(arena, &server.handshake_secret.?),
        try onHeap(arena, &server.secrets.slot(.Handshake, .send).value),
        try onHeap(arena, &server.secrets.slot(.Handshake, .recv).value),
    });
}

test "wipe: a key update leaves neither secret behind" {
    if (builtin.mode != .Debug or comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var config = fixtures.clientConfig();
    config.transport_mode = .tls;
    var client = try Context.init(config, .{});
    defer client.deinit();
    try fixtures.runClient(arena, &client, .complete);
    const old_recv = try onHeap(arena, &client.secrets.slot(.Application, .recv).value);
    const old_send = try onHeap(arena, &client.secrets.slot(.Application, .send).value);
    clearDeadStack();
    try client.processCrypto(.Application, &.{ 24, 0, 0, 1, 1 });
    try expectNoCopies(&.{ "old receive secret", "old send secret", "new receive secret", "new send secret" }, &.{
        old_recv,
        old_send,
        try onHeap(arena, &client.secrets.slot(.Application, .recv).value),
        try onHeap(arena, &client.secrets.slot(.Application, .send).value),
    });
}

/// Computes verify_data 8 KB further down. The scan does not look at the memory
/// next to the test's frame, because the scan itself uses it.
noinline fn verifyDataFurtherDown(hash: key_schedule.Hash, base: *const key_schedule.Secret, transcript: *const key_schedule.Secret) key_schedule.Secret {
    var distance: [8192]u8 = undefined;
    std.mem.doNotOptimizeAway(&distance);
    return key_schedule.deriveFinishedVerifyDataHash(hash, base, transcript);
}

test "wipe: computing Finished verify_data leaves no finished_key behind" {
    if (builtin.mode != .Debug or comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // Not through a Context, which clears the stack its calls used.
    for ([_]key_schedule.Hash{ .sha256, .sha384 }) |hash| {
        const len = key_schedule.digestLength(hash);
        const base = key_schedule.Secret.fromSlice(hash, ([_]u8{0x42} ** 48)[0..len]);
        const transcript = key_schedule.Secret.fromSlice(hash, ([_]u8{0x24} ** 48)[0..len]);
        const finished_key = try arena.alloc(u8, len);
        try key_schedule.expandLabelHash(hash, &base, "finished", "", finished_key);
        clearDeadStack();
        const verify_data = verifyDataFurtherDown(hash, &base, &transcript);
        try expectNoCopies(&.{"finished_key"}, &.{finished_key});
        try testing.expectEqualSlices(u8, key_schedule.hmacHash(hash, finished_key, transcript.slice()).slice(), verify_data.slice());
    }
}

const HandshakeSecrets = struct {
    var values: [2]tls13.Secret = undefined;

    fn onMetadata(ctx: *Context, _: tls13.HandshakeMetadata) anyerror!void {
        values[@intFromEnum(ctx.config.role)] = ctx.handshake_secret.?;
    }
};

test "wipe: no handshake secret stays once the application secrets exist" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const callbacks = tls13.Callbacks{ .on_handshake_metadata = HandshakeSecrets.onMetadata };
    var client = try Context.init(fixtures.clientConfig(), callbacks);
    defer client.deinit();
    var server = try Context.init(fixtures.serverConfig(), callbacks);
    defer server.deinit();
    try fixtures.relay(arena_state.allocator(), &client, &server);
    for ([_]*Context{ &client, &server }) |ctx| {
        try testing.expect(ctx.handshakeComplete());
        try testing.expect(ctx.handshake_secret == null);
        const secret = HandshakeSecrets.values[@intFromEnum(ctx.config.role)];
        try testing.expect(std.mem.indexOf(u8, std.mem.asBytes(ctx), secret.slice()) == null);
    }
}
