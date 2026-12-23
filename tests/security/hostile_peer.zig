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
//! The client uses SHA-256 suites only, the server any. Key exchange uses the build's active group: X25519, or
//! the X25519MLKEM768 hybrid under -Dfips=true. All allocations come from the caller's
//! arena.

const std = @import("std");
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const sig = @import("sig");
const cb = @import("crypto_backend");

const Allocator = std.mem.Allocator;
const sha2 = std.crypto.hash.sha2;
const X25519 = std.crypto.dh.X25519;
const Secret = tls13.Secret;

/// The only group a Context of this build negotiates.
pub const group: tls13_full.NamedGroup = if (tls13.fips_enabled) .x25519_mlkem768 else .x25519;
const client_share_len = if (tls13.fips_enabled) tls13_full.x25519_mlkem768_ch_keyshare_len else 32;
const server_share_len = if (tls13.fips_enabled) tls13_full.x25519_mlkem768_sh_keyshare_len else 32;
const shared_len = if (tls13.fips_enabled) 64 else 32;

const PrivateKey = if (tls13.fips_enabled) cb.Kem.KeyPair else [32]u8;

pub const suite: tls13_full.CipherSuite = .TLS_AES_128_GCM_SHA256;

pub const Error = error{ TestMissingKeyShare, TestMissingCookie };

/// Handshake transcript kept as raw bytes, independent of the library's own
/// transcript code.
const Transcript = struct {
    bytes: std.ArrayList(u8) = .empty,
    kind: tls13.Hash = .sha256,

    pub fn add(self: *Transcript, arena: Allocator, msg: []const u8) !void {
        try self.bytes.appendSlice(arena, msg);
    }

    pub fn hash(self: *const Transcript) Secret {
        return hashOf(self.kind, self.bytes.items);
    }

    /// RFC 8446 §4.4.1: replace ClientHello1 with message_hash(ClientHello1).
    fn collapse(self: *Transcript, arena: Allocator) !void {
        const digest = self.hash();
        self.bytes.clearRetainingCapacity();
        try self.bytes.appendSlice(arena, &.{ 0xfe, 0, 0, @intCast(digest.slice().len) });
        try self.bytes.appendSlice(arena, digest.slice());
    }
};

const ServerShare = struct { public: [server_share_len]u8, shared: [shared_len]u8 };

/// The server's half of the key exchange with `client_share`.
fn answerShare(client_share: []const u8) !ServerShare {
    var out: ServerShare = undefined;
    if (comptime tls13.fips_enabled) {
        var peer = try cb.Kem.importPublic(.x25519_ml_kem_768, client_share);
        defer peer.deinit();
        _ = try cb.Kem.encapsulatePublic(.x25519_ml_kem_768, &peer, &out.public, &out.shared);
    } else {
        const keys = try tls13.x25519KeypairAndShared(client_share[0..32].*);
        out = .{ .public = keys.pub_key, .shared = keys.shared.? };
    }
    return out;
}

fn hashOf(kind: tls13.Hash, bytes: []const u8) Secret {
    switch (kind) {
        inline else => |k| {
            const Sha = if (k == .sha256) sha2.Sha256 else sha2.Sha384;
            var digest: [Sha.digest_length]u8 = undefined;
            Sha.hash(bytes, &digest, .{});
            return Secret.fromSlice(k, &digest);
        },
    }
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
    handshake_secret: Secret = undefined,

    pub fn send(self: *Flight, typ: tls13.HsType, body: []const u8) !void {
        const framed = try tls13.encodeHandshake(self.arena, typ, body);
        try self.transcript.add(self.arena, framed);
        try self.out.appendSlice(self.arena, framed);
    }

    /// Finished with a correct MAC over whatever was sent before it.
    pub fn finished(self: *Flight) !void {
        const mac = tls13.deriveFinishedVerifyData(self.transcript.kind, &self.send_secret, self.transcript.hash());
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
    cipher_suite: tls13_full.CipherSuite = suite,
    /// Whether the client sent QUIC transport parameters. Then it gets ours.
    quic: bool = true,

    pub fn init(arena: Allocator) Server {
        return .{ .flight = .{ .arena = arena } };
    }

    pub fn initWithSuite(arena: Allocator, cipher_suite: tls13_full.CipherSuite) Server {
        const kind: tls13.Hash = if (cipher_suite == .TLS_AES_256_GCM_SHA384) .sha384 else .sha256;
        return .{ .flight = .{ .arena = arena, .transcript = .{ .kind = kind } }, .cipher_suite = cipher_suite };
    }

    /// Answer ClientHello1 with a cookie-only HelloRetryRequest.
    pub fn helloRetryRequest(self: *Server, client_hello: []const u8) ![]const u8 {
        return self.helloRetryRequestWithCookie(client_hello, "retry-cookie");
    }

    pub fn helloRetryRequestWithCookie(self: *Server, client_hello: []const u8, cookie: []const u8) ![]const u8 {
        const arena = self.flight.arena;
        try self.flight.transcript.add(arena, client_hello);
        try self.flight.transcript.collapse(arena);
        const built = try tls13_full.buildHelloRetryRequest(arena, group, cookie, null);
        // After legacy_version, random and an empty session id.
        std.mem.writeInt(u16, built[35..][0..2], @intFromEnum(self.cipher_suite), .big);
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
        self.quic = parsed.quic_transport_parameters != null;
        const share = parsed.key_share orelse return Error.TestMissingKeyShare;
        const answer = try answerShare(share.key_exchange);
        const body = try tls13_full.buildServerHello(
            arena,
            [_]u8{0x5a} ** 32,
            self.cipher_suite,
            group,
            &answer.public,
            null,
            null,
            if (psk != null) 0 else null,
        );
        const framed = try tls13.encodeHandshake(arena, .server_hello, body);
        try self.flight.transcript.add(arena, framed);
        const kind = self.flight.transcript.kind;
        const early = tls13.deriveEarlySecret(kind, psk);
        const hs = tls13.deriveHandshakeTraffic(kind, &answer.shared, self.flight.transcript.hash(), &early);
        self.flight.send_secret = hs.server_hs;
        self.flight.handshake_secret = hs.handshake;
        return framed;
    }

    pub fn encryptedExtensions(self: *Server) !void {
        try self.encryptedExtensionsWith(if (self.quic) &.{} else null);
    }

    pub fn encryptedExtensionsWith(self: *Server, transport_parameters: ?[]const u8) !void {
        try self.flight.send(.encrypted_extensions, try tls13_full.buildEncryptedExtensions(self.flight.arena, null, transport_parameters));
    }

    pub fn certificateRequest(self: *Server) !void {
        try self.certificateRequestFor(&.{.ed25519});
    }

    pub fn certificateRequestFor(self: *Server, schemes: []const tls13_full.SignatureScheme) !void {
        try self.flight.send(.certificate_request, try tls13_full.buildCertificateRequest(self.flight.arena, schemes, null));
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
    private_key: PrivateKey,
    public_key: [client_share_len]u8,
    /// PSK behind the identity the server is expected to select, if any.
    psk: ?[]const u8 = null,
    /// Null for TLS over records.
    quic_transport_parameters: ?[]const u8 = &.{},

    pub const Identity = struct {
        name: []const u8,
        /// Key for the binder. Unknown identities may use any key.
        key: []const u8,
        obfuscated_age: u32 = 0,
        /// Not from a ticket.
        external: bool = false,
    };

    pub const HelloOptions = struct {
        /// Offer only a secp256r1 share, which makes the server send an HRR.
        wrong_group: bool = false,
        /// The key_exchange of that share.
        wrong_share: []const u8 = &([_]u8{0x04} ++ [_]u8{0xbb} ** 64),
        /// Send a key_share extension without any share (RFC 8446 §4.2.8).
        empty_share: bool = false,
        supported_groups: []const tls13_full.NamedGroup = &.{ .secp256r1, group },
        cookie: ?[]const u8 = null,
        early_data: bool = false,
        signature_algorithms: bool = true,
        identities: []const Identity = &.{},
    };

    pub fn init(arena: Allocator) !Client {
        var self: Client = .{ .flight = .{ .arena = arena }, .private_key = undefined, .public_key = undefined };
        if (comptime tls13.fips_enabled) {
            self.private_key = try cb.Kem.generate(.x25519_ml_kem_768);
            errdefer self.private_key.deinit();
            _ = try cb.Kem.exportPublic(.x25519_ml_kem_768, &self.private_key, &self.public_key);
        } else {
            const keys = try tls13.x25519KeypairAndShared(null);
            self.private_key = keys.priv_key;
            self.public_key = keys.pub_key;
        }
        return self;
    }

    pub fn deinit(self: *Client) void {
        if (comptime tls13.fips_enabled) self.private_key.deinit();
    }

    fn sharedSecret(self: *Client, server_share: []const u8) ![shared_len]u8 {
        if (comptime !tls13.fips_enabled) return X25519.scalarmult(self.private_key, server_share[0..32].*);
        var shared: [shared_len]u8 = undefined;
        _ = try cb.Kem.decapsulate(.x25519_ml_kem_768, &self.private_key, server_share, &shared);
        return shared;
    }

    pub fn clientHello(self: *Client, options: HelloOptions) ![]const u8 {
        const arena = self.flight.arena;
        const built = try tls13_full.buildClientHello(arena, .{
            .random = [_]u8{0xa5} ** 32,
            .key_share_bytes = if (options.wrong_group) options.wrong_share else &self.public_key,
            .key_share_group = if (options.wrong_group) .secp256r1 else group,
            .cipher_suites = &.{suite},
            .supported_groups = options.supported_groups,
            .signature_algorithms = if (options.signature_algorithms) &.{.ed25519} else &.{},
            .quic_transport_parameters = self.quic_transport_parameters,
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
                var age: [4]u8 = undefined;
                std.mem.writeInt(u32, &age, id.obfuscated_age, .big);
                try extra.appendSlice(arena, &age);
            }
            try appendU16(arena, &extra, binders_len);
            for (options.identities) |_| {
                try extra.append(arena, 32);
                try extra.appendNTimes(arena, 0, 32);
            }
        }
        const msg = try tls13.encodeHandshake(arena, .client_hello, try withExtensions(arena, if (options.empty_share) try withEmptyShare(arena, built.body) else built.body, extra.items));

        if (options.identities.len != 0) {
            // RFC 8446 §4.2.11.2: each binder covers the transcript up to,
            // but not including, the binders list.
            var truncated: Transcript = .{};
            try truncated.add(arena, self.flight.transcript.bytes.items);
            try truncated.add(arena, msg[0 .. msg.len - binders_len - 2]);
            for (options.identities, 0..) |id, i| {
                const early = tls13.deriveEarlySecret(.sha256, id.key);
                const binder_key = tls13.deriveBinderKey(.sha256, &early, id.external);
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
        const shared = try self.sharedSecret(share[4..]);
        const early = tls13.deriveEarlySecret(.sha256, self.psk);
        const hs = tls13.deriveHandshakeTraffic(.sha256, &shared, self.flight.transcript.hash(), &early);
        self.flight.send_secret = hs.client_hs;
        self.flight.handshake_secret = hs.handshake;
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

pub fn withExtensions(arena: Allocator, body: []const u8, extra: []const u8) ![]u8 {
    const out = try std.mem.concat(arena, u8, &.{ body, extra });
    const at = clientExtensionsOffset(out);
    std.mem.writeInt(u16, out[at..][0..2], @intCast(out.len - at - 2), .big);
    return out;
}

/// The ClientHello `body` with an empty list in its key_share extension.
fn withEmptyShare(arena: Allocator, body: []const u8) ![]u8 {
    var pos = clientExtensionsOffset(body) + 2;
    while (pos + 4 <= body.len) {
        const len: usize = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
        if (std.mem.readInt(u16, body[pos..][0..2], .big) == 0x33) {
            const rest = try std.mem.concat(arena, u8, &.{ body[0..pos], body[pos + 4 + len ..] });
            return withExtensions(arena, rest, &.{ 0, 0x33, 0, 2, 0, 0 });
        }
        pos += 4 + len;
    }
    return Error.TestMissingKeyShare;
}

/// Offset of the extensions length field in a ServerHello-shaped body.
fn serverExtensionsOffset(body: []const u8) usize {
    return 2 + 32 + 1 + @as(usize, body[2 + 32]) + 2 + 1;
}

/// The ServerHello-shaped message `msg` with more extensions.
pub fn withServerExtensions(arena: Allocator, msg: []const u8, extra: []const u8) ![]const u8 {
    const body = try std.mem.concat(arena, u8, &.{ msg[4..], extra });
    const at = serverExtensionsOffset(body);
    std.mem.writeInt(u16, body[at..][0..2], @intCast(body.len - at - 2), .big);
    return tls13.encodeHandshake(arena, .server_hello, body);
}

/// Data of extension `kind` in a ServerHello-shaped body.
pub fn findExtension(body: []const u8, kind: u16) ?[]const u8 {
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

/// Whether the EncryptedExtensions that starts `flight` confirms early data.
pub fn offersEarlyData(flight: []const u8) !bool {
    const msg = (try tls13.parseHandshakeOne(flight)).?;
    std.debug.assert(msg.typ == .encrypted_extensions);
    var pos: usize = 2;
    while (pos + 4 <= msg.body.len) {
        if (std.mem.readInt(u16, msg.body[pos..][0..2], .big) == 0x2a) return true;
        pos += 4 + @as(usize, std.mem.readInt(u16, msg.body[pos + 2 ..][0..2], .big));
    }
    return false;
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
