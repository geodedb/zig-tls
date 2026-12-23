//! A QUIC client and server Context for the RFC 9001 tests, with helpers that
//! move CRYPTO data between them.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const certs = @import("test_certs");

pub const Context = tls13.Context;
pub const Level = tls13.EncryptionLevel;

pub const levels = [_]Level{ .Initial, .Handshake, .Application };

/// Transport parameters: max_idle_timeout = 1 and 2 ms.
pub const client_params = [_]u8{ 0x01, 0x01, 0x01 };
pub const server_params = [_]u8{ 0x01, 0x01, 0x02 };

const group: @typeInfo(@FieldType(tls13.Config, "supported_groups")).pointer.child =
    if (tls13.fips_enabled) .x25519_mlkem768 else .x25519;

pub fn clientConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Client,
        .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{group},
        .supported_signature_schemes = &.{.ed25519},
        .server_name = "ed25519.example.com",
        .trusted_ca_der = &.{certs.ed25519},
        .quic_transport_parameters = &client_params,
    };
}

pub fn serverConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Server,
        .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{group},
        .supported_signature_schemes = &.{.ed25519},
        .server_cert_der = certs.ed25519,
        .server_key_der = certs.ed25519_key,
        .quic_transport_parameters = &server_params,
    };
}

/// What `context` has to send at `level`, possibly nothing.
pub fn poll(arena: std.mem.Allocator, context: *Context, level: Level) ![]const u8 {
    const out = context.pollCrypto(testing.allocator, level) catch |err| switch (err) {
        error.NothingToRead => return &.{},
        else => return err,
    };
    defer testing.allocator.free(out);
    return arena.dupe(u8, out);
}

/// Moves one flight in pieces of at most `piece` bytes. Returns the number of
/// bytes.
pub fn relay(arena: std.mem.Allocator, from: *Context, to: *Context, piece: usize) !usize {
    var total: usize = 0;
    for (levels) |level| {
        var rest = try poll(arena, from, level);
        total += rest.len;
        while (rest.len > 0) {
            const n = @min(piece, rest.len);
            try to.processCrypto(level, rest[0..n]);
            rest = rest[n..];
        }
    }
    return total;
}

/// The types of the handshake messages in `bytes`.
pub fn messageTypes(arena: std.mem.Allocator, bytes: []const u8) ![]const u8 {
    var types = std.ArrayList(u8).empty;
    var rest = bytes;
    while (rest.len > 0) {
        if (rest.len < 4) return error.TruncatedMessage;
        const len = 4 + @as(usize, std.mem.readInt(u24, rest[1..4], .big));
        if (len > rest.len) return error.TruncatedMessage;
        try types.append(arena, rest[0]);
        rest = rest[len..];
    }
    return types.items;
}
