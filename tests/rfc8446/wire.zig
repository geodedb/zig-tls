//! Real endpoints and an independent reader of the bytes they send, for the
//! ClientHello and ServerHello tests. Nothing here uses the library's parsers.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const certs = @import("test_certs");

pub const Context = tls13.Context;

/// The only group a Context of this build negotiates, its code point and the
/// length of a client's share.
pub const group: @typeInfo(@FieldType(tls13.Config, "supported_groups")).pointer.child =
    if (tls13.fips_enabled) .x25519_mlkem768 else .x25519;
pub const group_id: u16 = if (tls13.fips_enabled) 0x11ec else 0x001d;
pub const client_share_len = if (tls13.fips_enabled) 1184 + 32 else 32;
pub const server_share_len = if (tls13.fips_enabled) 1088 + 32 else 32;

pub fn clientConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Client,
        .transport_mode = .tls,
        .supported_cipher_suites = &.{ .TLS_AES_256_GCM_SHA384, .TLS_AES_128_GCM_SHA256 },
        .supported_groups = &.{group},
        .supported_signature_schemes = &.{.ed25519},
        .server_name = "ed25519.example.com",
        .trusted_ca_der = &.{certs.ed25519},
    };
}

pub fn serverConfig() tls13.Config {
    return .{
        .allocator = testing.allocator,
        .role = .Server,
        .transport_mode = .tls,
        .supported_cipher_suites = &.{ .TLS_AES_256_GCM_SHA384, .TLS_AES_128_GCM_SHA256 },
        .supported_groups = &.{group},
        .supported_signature_schemes = &.{.ed25519},
        .server_cert_der = certs.ed25519,
        .server_key_der = certs.ed25519_key,
    };
}

/// What `context` has to send at the Initial level.
pub fn poll(arena: std.mem.Allocator, context: *Context) ![]const u8 {
    const out = try context.pollCrypto(testing.allocator, .Initial);
    defer testing.allocator.free(out);
    return arena.dupe(u8, out);
}

/// The ClientHello of a new client.
pub fn clientHello(arena: std.mem.Allocator, config: tls13.Config) ![]const u8 {
    var client = try Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    return poll(arena, &client);
}

/// The first message a new server answers `hello` with.
pub fn answer(arena: std.mem.Allocator, config: tls13.Config, hello: []const u8) ![]const u8 {
    var server = try Context.init(config, .{});
    defer server.deinit();
    try server.processCrypto(.Initial, hello);
    return poll(arena, &server);
}

pub const Extension = struct { id: u16, data: []const u8 };

/// A ClientHello (type 1) or ServerHello (type 2), field by field.
pub const Hello = struct {
    legacy_version: []const u8,
    random: []const u8,
    session_id: []const u8,
    /// The client's list, or the server's choice.
    cipher_suites: []const u8,
    /// The client's list, or the server's choice.
    compression: []const u8,
    extensions: []const Extension,

    pub fn read(arena: std.mem.Allocator, message: []const u8) !Hello {
        var r = Reader{ .rest = message };
        const client = switch ((try r.take(1))[0]) {
            1 => true,
            2 => false,
            else => return error.TestNotAHello,
        };
        if (try r.int(u24) != r.rest.len) return error.TestTrailingBytes;
        const version = try r.take(2);
        const random = try r.take(32);
        const session_id = try r.vector(u8);
        const suites = if (client) try r.vector(u16) else try r.take(2);
        const compression = if (client) try r.vector(u8) else try r.take(1);
        var block = Reader{ .rest = try r.vector(u16) };
        if (r.rest.len != 0) return error.TestTrailingBytes;
        var extensions = std.ArrayList(Extension).empty;
        while (block.rest.len != 0) {
            const id = try block.int(u16);
            try extensions.append(arena, .{ .id = id, .data = try block.vector(u16) });
        }
        return .{
            .legacy_version = version,
            .random = random,
            .session_id = session_id,
            .cipher_suites = suites,
            .compression = compression,
            .extensions = extensions.items,
        };
    }

    /// The data of the only extension `id`, or null.
    pub fn extension(self: Hello, id: u16) !?[]const u8 {
        var found: ?[]const u8 = null;
        for (self.extensions) |e| {
            if (e.id != id) continue;
            if (found != null) return error.TestDuplicateExtension;
            found = e.data;
        }
        return found;
    }

    pub fn expectExtension(self: Hello, id: u16, expected: []const u8) !void {
        try testing.expectEqualSlices(u8, expected, try self.extension(id) orelse return error.TestMissingExtension);
    }
};

const Reader = struct {
    rest: []const u8,

    fn take(self: *Reader, n: usize) ![]const u8 {
        if (n > self.rest.len) return error.TestTruncated;
        defer self.rest = self.rest[n..];
        return self.rest[0..n];
    }

    fn int(self: *Reader, comptime T: type) !T {
        const len = @divExact(@bitSizeOf(T), 8);
        return std.mem.readInt(T, (try self.take(len))[0..len], .big);
    }

    /// A vector whose length field is a `Len`.
    fn vector(self: *Reader, comptime Len: type) ![]const u8 {
        return self.take(try self.int(Len));
    }
};
