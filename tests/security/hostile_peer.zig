// SPDX-License-Identifier: Apache-2.0
//! Scripted TLS 1.3 peers for the handshake-order tests.
//!
//! A real peer always sends a legal flight. These send exactly the messages a
//! test asks for, in that order, and compute every binder and Finished MAC
//! correctly over the resulting (possibly shortened) transcript, using only
//! the library's public key-schedule functions. A rejection therefore proves
//! that the endpoint enforces the message order, not merely that a MAC was
//! wrong.
//!
//! SHA-256 suites and X25519 only. All allocations come from the caller's
//! arena.

const std = @import("std");
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const sig = @import("sig");

const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const X25519 = std.crypto.dh.X25519;
const Secret = tls13.Secret;

const suite: tls13_full.CipherSuite = .TLS_AES_128_GCM_SHA256;

pub const Error = error{ TestMissingKeyShare, TestMissingCookie };

/// Handshake transcript kept as raw bytes, independent of the library's own
/// transcript code.
const Transcript = struct {
    bytes: std.ArrayList(u8) = .empty,

    fn add(self: *Transcript, arena: Allocator, msg: []const u8) !void {
        try self.bytes.appendSlice(arena, msg);
    }

    fn hash(self: *const Transcript) Secret {
        return hashOf(self.bytes.items);
    }

    /// RFC 8446 §4.4.1: replace ClientHello1 with message_hash(ClientHello1).
    fn collapse(self: *Transcript, arena: Allocator) !void {
        const digest = self.hash();
        self.bytes.clearRetainingCapacity();
        try self.bytes.appendSlice(arena, &.{ 0xfe, 0, 0, 32 });
        try self.bytes.appendSlice(arena, digest.slice());
    }
};

fn hashOf(bytes: []const u8) Secret {
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return Secret.fromSlice(.sha256, &digest);
}

fn certificateBody(arena: Allocator, cert: ?[]const u8) ![]u8 {
    if (cert) |der| {
        const entries = [_]tls13_full.CertificateEntryData{.{ .cert = der }};
        return tls13_full.buildCertificate(arena, &.{}, &entries);
    }
    return tls13_full.buildCertificate(arena, &.{}, &.{});
}

fn certificateVerifyBody(arena: Allocator, key: []const u8, context: []const u8, transcript: Secret) ![]u8 {
    const signature = try sig.signCertificateVerify(.ed25519, key, context, transcript.slice(), arena);
    return tls13_full.buildCertificateVerify(arena, .ed25519, signature);
}

/// The Handshake-level flight under construction, shared by both roles.
const Flight = struct {
    arena: Allocator,
    transcript: Transcript = .{},
    out: std.ArrayList(u8) = .empty,
    send_secret: Secret = undefined,

    pub fn send(self: *Flight, typ: tls13.HsType, body: []const u8) !void {
        const framed = try tls13.encodeHandshake(self.arena, typ, body);
        try self.transcript.add(self.arena, framed);
        try self.out.appendSlice(self.arena, framed);
    }

    /// Finished with a correct MAC over whatever was sent before it.
    pub fn finished(self: *Flight) !void {
        const mac = tls13.deriveFinishedVerifyData(.sha256, &self.send_secret, self.transcript.hash());
        try self.send(.finished, mac.slice());
    }

    pub fn certificate(self: *Flight, cert: ?[]const u8) !void {
        try self.send(.certificate, try certificateBody(self.arena, cert));
    }

    /// The bytes sent since the last call.
    pub fn take(self: *Flight) ![]const u8 {
        return self.out.toOwnedSlice(self.arena);
    }
};

/// Plays the server against a real client Context.
pub const Server = struct {
    flight: Flight,

    pub fn init(arena: Allocator) Server {
        return .{ .flight = .{ .arena = arena } };
    }

    /// Answer ClientHello1 with a cookie-only HelloRetryRequest.
    pub fn helloRetryRequest(self: *Server, client_hello: []const u8) ![]const u8 {
        const arena = self.flight.arena;
        try self.flight.transcript.add(arena, client_hello);
        try self.flight.transcript.collapse(arena);
        const built = try tls13_full.buildHelloRetryRequest(arena, .x25519, "retry-cookie", null);
        const hrr = try tls13.encodeHandshake(arena, .server_hello, try withoutExtension(arena, built, 0x33));
        try self.flight.transcript.add(arena, hrr);
        return hrr;
    }

    /// Answer a ClientHello with a ServerHello. `psk` non-null selects
    /// identity 0.
    pub fn serverHello(self: *Server, client_hello: []const u8, psk: ?[]const u8) ![]const u8 {
        const arena = self.flight.arena;
        try self.flight.transcript.add(arena, client_hello);
        const parsed = try tls13_full.parseClientHello(arena, client_hello[4..]);
        const share = parsed.key_share orelse return Error.TestMissingKeyShare;
        const keys = try tls13.x25519KeypairAndShared(share.key_exchange[0..32].*);
        const body = try tls13_full.buildServerHello(
            arena,
            [_]u8{0x5a} ** 32,
            suite,
            .x25519,
            &keys.pub_key,
            null,
            null,
            if (psk != null) 0 else null,
        );
        const framed = try tls13.encodeHandshake(arena, .server_hello, body);
        try self.flight.transcript.add(arena, framed);
        const early = tls13.deriveEarlySecret(.sha256, psk);
        const hs = tls13.deriveHandshakeTraffic(.sha256, &keys.shared.?, self.flight.transcript.hash(), &early);
        self.flight.send_secret = hs.server_hs;
        return framed;
    }

    pub fn encryptedExtensions(self: *Server) !void {
        try self.flight.send(.encrypted_extensions, try tls13_full.buildEncryptedExtensions(self.flight.arena, null, &.{}));
    }

    pub fn certificateRequest(self: *Server) !void {
        try self.flight.send(.certificate_request, try tls13_full.buildCertificateRequest(self.flight.arena, &.{.ed25519}, null));
    }

    pub fn certificateVerify(self: *Server, key: []const u8) !void {
        try self.flight.send(.certificate_verify, try certificateVerifyBody(
            self.flight.arena,
            key,
            "TLS 1.3, server CertificateVerify",
            self.flight.transcript.hash(),
        ));
    }
};

/// Plays the client against a real server Context.
pub const Client = struct {
    flight: Flight,
    private_key: [32]u8,
    public_key: [32]u8,
    /// PSK behind the identity the server is expected to select, if any.
    psk: ?[]const u8 = null,

    pub const Identity = struct {
        name: []const u8,
        /// Key for the binder. Unknown identities may use any key.
        key: []const u8,
    };

    pub const HelloOptions = struct {
        /// Offer only a secp256r1 share, which makes the server send an HRR.
        wrong_group: bool = false,
        cookie: ?[]const u8 = null,
        early_data: bool = false,
        identities: []const Identity = &.{},
    };

    pub fn init(arena: Allocator) !Client {
        const keys = try tls13.x25519KeypairAndShared(null);
        return .{
            .flight = .{ .arena = arena },
            .private_key = keys.priv_key,
            .public_key = keys.pub_key,
        };
    }

    pub fn clientHello(self: *Client, options: HelloOptions) ![]const u8 {
        const arena = self.flight.arena;
        const p256_share = [_]u8{0x04} ++ [_]u8{0xbb} ** 64;
        const built = try tls13_full.buildClientHello(arena, .{
            .random = [_]u8{0xa5} ** 32,
            .key_share_bytes = if (options.wrong_group) &p256_share else &self.public_key,
            .key_share_group = if (options.wrong_group) .secp256r1 else .x25519,
            .cipher_suites = &.{suite},
            .supported_groups = &.{ .secp256r1, .x25519 },
            .signature_algorithms = &.{.ed25519},
            .quic_transport_parameters = &.{},
            .cookie = options.cookie,
        });
        var extra: std.ArrayList(u8) = .empty;
        if (options.early_data) try extra.appendSlice(arena, &.{ 0, 0x2a, 0, 0 });
        var binders_len: usize = 0;
        if (options.identities.len != 0) {
            try extra.appendSlice(arena, &.{ 0, 0x2d, 0, 2, 1, 1 }); // psk_dhe_ke
            var identities_len: usize = 0;
            for (options.identities) |id| identities_len += 2 + id.name.len + 4;
            binders_len = options.identities.len * 33;
            try extra.appendSlice(arena, &.{ 0, 0x29 });
            try appendU16(arena, &extra, 2 + identities_len + 2 + binders_len);
            try appendU16(arena, &extra, identities_len);
            for (options.identities) |id| {
                try appendU16(arena, &extra, id.name.len);
                try extra.appendSlice(arena, id.name);
                try extra.appendNTimes(arena, 0, 4); // obfuscated_ticket_age
            }
            try appendU16(arena, &extra, binders_len);
            for (options.identities) |_| {
                try extra.append(arena, 32);
                try extra.appendNTimes(arena, 0, 32);
            }
        }
        const msg = try tls13.encodeHandshake(arena, .client_hello, try withExtensions(arena, built.body, extra.items));

        if (options.identities.len != 0) {
            // RFC 8446 §4.2.11.2: each binder covers the transcript up to,
            // but not including, the binders list.
            var truncated: Transcript = .{};
            try truncated.add(arena, self.flight.transcript.bytes.items);
            try truncated.add(arena, msg[0 .. msg.len - binders_len - 2]);
            for (options.identities, 0..) |id, i| {
                const early = tls13.deriveEarlySecret(.sha256, id.key);
                const binder_key = tls13.deriveBinderKey(.sha256, &early, false);
                const binder = tls13.deriveFinishedVerifyData(.sha256, &binder_key, truncated.hash());
                @memcpy(msg[msg.len - binders_len + i * 33 + 1 ..][0..32], binder.slice());
            }
        }
        try self.flight.transcript.add(arena, msg);
        return msg;
    }

    /// Absorb a HelloRetryRequest and return its cookie.
    pub fn absorbRetry(self: *Client, hrr: []const u8) ![]const u8 {
        try self.flight.transcript.collapse(self.flight.arena);
        try self.flight.transcript.add(self.flight.arena, hrr);
        const ext = findExtension(hrr[4..], 0x2c) orelse return Error.TestMissingCookie;
        return ext[2..];
    }

    /// Absorb the ServerHello and the server's Handshake-level flight.
    pub fn absorbServerFlight(self: *Client, server_hello: []const u8, encrypted: []const u8) !void {
        const arena = self.flight.arena;
        try self.flight.transcript.add(arena, server_hello);
        const share = findExtension(server_hello[4..], 0x33) orelse return Error.TestMissingKeyShare;
        const shared = try X25519.scalarmult(self.private_key, share[4..36].*);
        const early = tls13.deriveEarlySecret(.sha256, self.psk);
        const hs = tls13.deriveHandshakeTraffic(.sha256, &shared, self.flight.transcript.hash(), &early);
        self.flight.send_secret = hs.client_hs;
        try self.flight.transcript.add(arena, encrypted);
    }

    pub fn certificateVerify(self: *Client, key: []const u8) !void {
        try self.flight.send(.certificate_verify, try certificateVerifyBody(
            self.flight.arena,
            key,
            "TLS 1.3, client CertificateVerify",
            self.flight.transcript.hash(),
        ));
    }
};

fn appendU16(arena: Allocator, list: *std.ArrayList(u8), value: usize) !void {
    try list.appendSlice(arena, &.{ @intCast(value >> 8), @intCast(value & 0xff) });
}

/// Offset of the extensions length field in a ClientHello body.
fn clientExtensionsOffset(body: []const u8) usize {
    var pos: usize = 2 + 32;
    pos += 1 + @as(usize, body[pos]);
    pos += 2 + @as(usize, std.mem.readInt(u16, body[pos..][0..2], .big));
    pos += 1 + @as(usize, body[pos]);
    return pos;
}

fn withExtensions(arena: Allocator, body: []const u8, extra: []const u8) ![]u8 {
    const out = try std.mem.concat(arena, u8, &.{ body, extra });
    const at = clientExtensionsOffset(out);
    std.mem.writeInt(u16, out[at..][0..2], @intCast(out.len - at - 2), .big);
    return out;
}

/// Offset of the extensions length field in a ServerHello-shaped body.
fn serverExtensionsOffset(body: []const u8) usize {
    return 2 + 32 + 1 + @as(usize, body[2 + 32]) + 2 + 1;
}

/// Data of extension `kind` in a ServerHello-shaped body.
fn findExtension(body: []const u8, kind: u16) ?[]const u8 {
    var pos = serverExtensionsOffset(body) + 2;
    while (pos + 4 <= body.len) {
        const len: usize = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
        if (std.mem.readInt(u16, body[pos..][0..2], .big) == kind) return body[pos + 4 ..][0..len];
        pos += 4 + len;
    }
    return null;
}

fn withoutExtension(arena: Allocator, body: []const u8, kind: u16) ![]u8 {
    const data = findExtension(body, kind) orelse return arena.dupe(u8, body);
    const start = @intFromPtr(data.ptr) - @intFromPtr(body.ptr) - 4;
    const out = try std.mem.concat(arena, u8, &.{ body[0..start], body[start + 4 + data.len ..] });
    const at = serverExtensionsOffset(out);
    std.mem.writeInt(u16, out[at..][0..2], @intCast(out.len - at - 2), .big);
    return out;
}

/// Handshake message types in `bytes`, in order.
pub fn messageTypes(arena: Allocator, bytes: []const u8) ![]const tls13.HsType {
    var types: std.ArrayList(tls13.HsType) = .empty;
    var rest = bytes;
    while (try tls13.parseHandshakeOne(rest)) |msg| : (rest = rest[msg.n..]) {
        try types.append(arena, msg.typ);
    }
    return types.items;
}
