// SPDX-License-Identifier: Apache-2.0
//! Configurations and drivers shared by the handshake security tests
//! (auth_ordering.zig, connection_close.zig).

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const certs = @import("test_certs");
const hostile = @import("hostile_peer.zig");

const Context = tls13.Context;
const Level = tls13.EncryptionLevel;

pub const psk = [_]u8{0x42} ** 32;
pub const ticket = "known-ticket";

pub fn lookupTicket(_: *Context, identity: []const u8) ?[]const u8 {
    return if (std.mem.eql(u8, identity, ticket)) &psk else null;
}

/// A fresh ticket from a connection like the ones the fixtures set up.
pub const fresh_ticket: tls13.TicketInfo = .{ .cipher_suite = .TLS_AES_128_GCM_SHA256, .age_add = 0, .age_ms = 0 };

pub fn describeTicket(_: *Context, _: []const u8) ?tls13.TicketInfo {
    return fresh_ticket;
}

pub const early_data_callbacks: tls13.Callbacks = .{ .on_ticket_lookup = lookupTicket, .on_ticket_info = describeTicket };

const StoreInterface = @typeInfo(@FieldType(tls13.Config, "persistent_anti_replay_store")).optional.child;

/// An anti-replay store shared by the connections of one test.
pub const ReplayStore = struct {
    seen: [8][32]u8 = undefined,
    count: usize = 0,

    fn checkAndAdd(ptr: *anyopaque, random: [32]u8) StoreInterface.PersistentStoreError!bool {
        const self: *ReplayStore = @ptrCast(@alignCast(ptr));
        for (self.seen[0..self.count]) |known| {
            if (std.mem.eql(u8, &known, &random)) return false;
        }
        if (self.count == self.seen.len) return error.BackendUnavailable;
        self.seen[self.count] = random;
        self.count += 1;
        return true;
    }

    const vtable: StoreInterface.VTable = .{ .checkAndAdd = checkAndAdd, .reset = null };

    pub fn interface(self: *ReplayStore) StoreInterface {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

pub fn earlyDataServerConfig(store: ?*ReplayStore) tls13.Config {
    var config = serverConfig();
    config.enable_early_data = true;
    if (store) |s| config.persistent_anti_replay_store = s.interface();
    return config;
}

pub fn clientConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Client,
        .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{hostile.group},
        .supported_signature_schemes = &.{.ed25519},
        .server_name = "ed25519.example.com",
        .trusted_ca_der = &.{certs.ed25519},
        .quic_transport_parameters = &.{},
    };
}

pub fn serverConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Server,
        .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{hostile.group},
        .supported_signature_schemes = &.{.ed25519},
        .server_cert_der = certs.ed25519,
        .server_key_der = certs.ed25519_key,
        .quic_transport_parameters = &.{},
    };
}

pub fn mtlsServerConfig() tls13.Config {
    var config = serverConfig();
    config.request_client_cert = true;
    config.trusted_ca_der = &.{certs.client_chain_ca};
    return config;
}

pub fn poll(arena: std.mem.Allocator, ctx: *Context, level: Level) ![]const u8 {
    // pollCrypto hands over the context's own buffer, so it must be given the
    // context's allocator.
    const out = ctx.pollCrypto(testing.allocator, level) catch |err| switch (err) {
        error.NothingToRead => return &.{},
        else => return err,
    };
    defer testing.allocator.free(out);
    return arena.dupe(u8, out);
}

/// `ctx` closed with this alert (level, description), and nothing else is left
/// at `level`. Over records the alert is queued there, over QUIC nowhere.
pub fn expectAlert(arena: std.mem.Allocator, ctx: *Context, level: Level, alert: [2]u8) !void {
    const sent = ctx.sentAlert() orelse return error.TestNoAlert;
    try testing.expectEqual(alert[1], @intFromEnum(sent));
    const queued: []const u8 = if (ctx.config.transport_mode == .quic) &.{} else &alert;
    try testing.expectEqualSlices(u8, queued, try poll(arena, ctx, level));
}

/// KeyUpdate and alerts exist only over TLS records, not in CRYPTO streams.
pub fn overRecords(config: tls13.Config) tls13.Config {
    var out = config;
    out.transport_mode = .tls;
    return out;
}

/// Relay between two real endpoints until neither has anything to send.
pub fn relay(arena: std.mem.Allocator, client: *Context, server: *Context) !void {
    try client.startClientHandshake();
    var progressed = true;
    while (progressed) {
        progressed = false;
        for ([_]Level{ .Initial, .Handshake, .Application }) |level| {
            const from_client = try poll(arena, client, level);
            if (from_client.len != 0) try server.processCrypto(level, from_client);
            const from_server = try poll(arena, server, level);
            if (from_server.len != 0) try client.processCrypto(level, from_server);
            if (from_client.len + from_server.len != 0) progressed = true;
        }
    }
}

pub const ServerScript = enum { no_authentication, no_certificate_verify, no_encrypted_extensions, complete, complete_with_request };

/// Drive a real client against a scripted server flight.
pub fn runClient(arena: std.mem.Allocator, client: *Context, script: ServerScript) !void {
    try client.startClientHandshake();
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try poll(arena, client, .Initial), null));
    if (script != .no_encrypted_extensions) try server.encryptedExtensions();
    if (script == .complete_with_request) try server.certificateRequest();
    if (script != .no_authentication) try server.flight.certificate(certs.ed25519);
    switch (script) {
        .no_authentication, .no_certificate_verify => {},
        else => try server.certificateVerify(certs.ed25519_key),
    }
    try server.flight.finished();
    return client.processCrypto(.Handshake, try server.flight.take());
}

/// A scripted client that has absorbed a real server's flight.
pub fn clientAfterServerFlight(arena: std.mem.Allocator, server: *Context) !hostile.Client {
    var client = try hostile.Client.init(arena);
    errdefer client.deinit();
    if (server.config.transport_mode == .tls) client.quic_transport_parameters = null;
    try server.processCrypto(.Initial, try client.clientHello(.{}));
    try client.absorbServerFlight(try poll(arena, server, .Initial), try poll(arena, server, .Handshake));
    return client;
}
