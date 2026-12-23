//! Chain completion from configured trust anchors (SONNY-6457).
//!
//! A peer may send only its leaf certificate. `Config.trusted_ca_der` lists
//! the CAs the verifier trusts; the verifier completes the leaf's path from
//! them (RFC 5280 §6.1) and trusts only them.
//!
//!   - Server verifying a client (mTLS): `handleClientCertificateVerify`
//!     validated the chain exactly as sent, against the process-global trust
//!     store, so a client leaf signed by a configured CA but sent without
//!     the CA was rejected.
//!   - Either side, more than one anchor: every anchor the peer did not send
//!     was appended to the chain, so the chain walk checked one anchor's
//!     signature against the next and failed as soon as a second, unrelated
//!     anchor was configured.
//!
//! Real in-memory TLS 1.3 handshakes over Ed25519 fixtures
//! (tests/test_certs/gen_client_chain.sh).

const std = @import("std");
const testing = std.testing;
const x509 = @import("x509");
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const builder = @import("rfc5280/chain_builder.zig");

const server_cert = @embedFile("test_certs/ed25519_cert.der");
const server_key = @embedFile("test_certs/ed25519_key.der");
const client_ca = @embedFile("test_certs/client_chain_ca.der");
const other_ca = @embedFile("test_certs/client_chain_other_ca.der");
const client_leaf = @embedFile("test_certs/client_chain_leaf.der");
const client_leaf_key = @embedFile("test_certs/client_chain_leaf_key.der");

/// The key exchange that the build supports.
const group: tls13_full.NamedGroup = if (tls13.fips_enabled) .x25519_mlkem768 else .x25519;

/// Process-global trust store holding one key, normally that of the server's
/// self-signed certificate: used by a side that configures no anchors.
const Global = struct {
    var anchor_spki: []const u8 = &[_]u8{};
    fn isTrusted(spki: []const u8) bool {
        return std.mem.eql(u8, spki, anchor_spki);
    }
};

fn loopback(alloc: std.mem.Allocator, client: *tls13.Context, server: *tls13.Context) !void {
    try client.startClientHandshake();
    const Pump = struct {
        fn relay(a: std.mem.Allocator, from: *tls13.Context, to: *tls13.Context, lvl: tls13.EncryptionLevel) !bool {
            const out = from.pollCrypto(a, lvl) catch |e| {
                if (e == error.NothingToRead) return false;
                return e;
            };
            defer a.free(out);
            if (out.len == 0) return false;
            try to.processCrypto(lvl, out);
            return true;
        }
    };
    const levels = [_]tls13.EncryptionLevel{ .Initial, .Handshake, .Application };
    var round: usize = 0;
    while (round < 16) : (round += 1) {
        var progressed = false;
        for (levels) |lvl| {
            if (try Pump.relay(alloc, client, server, lvl)) progressed = true;
            if (try Pump.relay(alloc, server, client, lvl)) progressed = true;
        }
        if (!progressed) break;
    }
}

const Setup = struct {
    /// Anchors the server trusts for client certificates (null: none).
    server_client_anchors: ?[]const []const u8 = null,
    /// Anchors the client trusts for the server certificate (null: global).
    client_server_anchors: ?[]const []const u8 = null,
    mtls: bool = true,
    client_cert: []const u8 = client_leaf,
    client_key: []const u8 = client_leaf_key,
    client_intermediates: ?[]const []const u8 = null,
    server_cert: []const u8 = server_cert,
    server_key: []const u8 = server_key,
    server_intermediates: ?[]const []const u8 = null,
    client_allocator: ?std.mem.Allocator = null,
    server_allocator: ?std.mem.Allocator = null,
    /// Gets the error that ended the handshake.
    failure: ?*?anyerror = null,
    /// The certificate whose key the global trust store trusts.
    global_anchor: []const u8 = server_cert,
};

/// Runs one handshake; true when both sides completed it and, with mTLS,
/// the server holds the client's CertificateVerify.
fn handshake(alloc: std.mem.Allocator, setup: Setup) !bool {
    var anchor = try x509.parseCert(alloc, setup.global_anchor);
    defer anchor.deinit(alloc);
    Global.anchor_spki = anchor.spki;
    x509.setTrustStore(.{ .isTrustedSpki = Global.isTrusted });
    defer x509.setTrustStore(null);

    var server = try tls13.Context.init(.{
        .allocator = setup.server_allocator orelse alloc,
        .role = .Server,
        .supported_cipher_suites = &.{tls13_full.CipherSuite.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{group},
        .supported_signature_schemes = &.{ .ed25519, .ecdsa_secp256r1_sha256 },
        .server_cert_der = setup.server_cert,
        .server_key_der = setup.server_key,
        .server_intermediates_der = setup.server_intermediates,
        .request_client_cert = setup.mtls,
        .trusted_ca_der = setup.server_client_anchors,
        .quic_transport_parameters = &[_]u8{},
    }, .{});
    defer server.deinit();
    var client = try tls13.Context.init(.{
        .allocator = setup.client_allocator orelse alloc,
        .role = .Client,
        .supported_cipher_suites = &.{tls13_full.CipherSuite.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{group},
        .supported_signature_schemes = &.{ .ed25519, .ecdsa_secp256r1_sha256 },
        .server_name = "ed25519.example.com",
        .client_cert_der = if (setup.mtls) setup.client_cert else null,
        .client_key_der = if (setup.mtls) setup.client_key else null,
        .client_intermediates_der = setup.client_intermediates,
        .trusted_ca_der = setup.client_server_anchors,
        .quic_transport_parameters = &[_]u8{},
    }, .{});
    defer client.deinit();

    loopback(alloc, &client, &server) catch |err| {
        if (setup.failure) |failure| failure.* = err;
        return false;
    };
    if (client.phase != .application_ready) return false;
    if (!server.secrets.exporter_master.valid) return false;
    if (setup.mtls and server.peer_cert_verify_sig == null) return false;
    return true;
}

test "client chain: a leaf sent without its CA verifies against the configured client CA" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try testing.expect(try handshake(testing.allocator, .{ .server_client_anchors = &.{client_ca} }));
}

test "client chain: the issuing CA is found among several configured anchors" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try testing.expect(try handshake(testing.allocator, .{ .server_client_anchors = &.{ other_ca, client_ca } }));
    try testing.expect(try handshake(testing.allocator, .{ .server_client_anchors = &.{ client_ca, other_ca } }));
}

test "client chain: a leaf from a CA that is not configured is refused" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try testing.expect(!try handshake(testing.allocator, .{ .server_client_anchors = &.{other_ca} }));
    // No configured anchors and a global store that does not hold the CA.
    try testing.expect(!try handshake(testing.allocator, .{}));
}

test "server chain: several configured anchors still verify a self-signed server certificate" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try testing.expect(try handshake(testing.allocator, .{ .mtls = false, .client_server_anchors = &.{ other_ca, server_cert } }));
    try testing.expect(!try handshake(testing.allocator, .{ .mtls = false, .client_server_anchors = &.{other_ca} }));
}

/// Anchors with the subject name of `client_ca`, as left by a CA renewal.
fn expectAnyOrder(wrong: []const u8) !void {
    try testing.expect(try handshake(testing.allocator, .{ .server_client_anchors = &.{ client_ca, wrong } }));
    try testing.expect(try handshake(testing.allocator, .{ .server_client_anchors = &.{ wrong, client_ca } }));
    try testing.expect(!try handshake(testing.allocator, .{ .server_client_anchors = &.{wrong} }));
}

test "client chain: anchors with the same name and another key" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ca = try x509.parseCert(a, client_ca);
    try expectAnyOrder(try builder.cert(a, .{ .subject = ca.subject_der, .issuer = ca.subject_der, .key = 7, .signer = 7, .ca = true }));
}

test "client chain: anchors with the same name and key, one expired or cross-signed" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ca = try x509.parseCert(a, client_ca);
    try expectAnyOrder(try builder.cert(a, .{ .subject = ca.subject_der, .issuer = ca.subject_der, .key = 7, .signer = 7, .ca = true, .spki = ca.spki, .not_after = "210101000000Z" }));
    // Issued by a CA that is not configured, so its path cannot be completed.
    try expectAnyOrder(try builder.cert(a, .{ .subject = ca.subject_der, .issuer = try builder.cn(a, "Older CA"), .key = 7, .signer = 8, .ca = true, .spki = ca.spki }));
}

test "client chain: an anchor whose name has another encoding" {
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const as_issued = try builder.cn(a, "Client CA");
    const as_configured = try builder.name(a, &.{try builder.cnAttr(a, builder.printable, "CLIENT CA")});
    const anchor = try builder.cert(a, .{ .subject = as_configured, .issuer = as_configured, .key = 2, .signer = 2, .ca = true });
    // Same name, other key: the choice between anchors must compare names alike.
    const renewed = try builder.cert(a, .{ .subject = as_issued, .issuer = as_issued, .key = 3, .signer = 3, .ca = true });
    const leaf = try builder.cert(a, .{ .subject = try builder.cn(a, "client"), .issuer = as_issued, .key = 1, .signer = 2, .san = &.{try builder.dns(a, "client.test")} });
    for ([_][]const []const u8{ &.{anchor}, &.{ renewed, anchor }, &.{ anchor, renewed } }) |anchors| {
        try testing.expect(try handshake(testing.allocator, .{
            .server_client_anchors = anchors,
            .client_cert = leaf,
            .client_key = try builder.privateKey(a, 1),
        }));
    }
}

// Only null means the global store, which trusts the server's certificate.
test "server chain: an empty trusted_ca_der trusts nothing" {
    try testing.expect(try handshake(testing.allocator, .{ .mtls = false }));
    try testing.expect(!try handshake(testing.allocator, .{ .mtls = false, .client_server_anchors = &.{} }));
}

test "client chain: an empty trusted_ca_der trusts nothing" {
    // The client presents the globally trusted certificate as well.
    const with_global_store: Setup = .{ .client_cert = server_cert, .client_key = server_key };
    try testing.expect(try handshake(testing.allocator, with_global_store));
    var with_empty_list = with_global_store;
    with_empty_list.server_client_anchors = &.{};
    try testing.expect(!try handshake(testing.allocator, with_empty_list));
}

/// A leaf two intermediates below its root.
const Pki = struct {
    root: []const u8,
    /// Issuer of the leaf first, then its issuer.
    intermediates: [2][]const u8,
    leaf: []const u8,
    leaf_key: []const u8,

    fn init(a: std.mem.Allocator, host: []const u8) !Pki {
        const root = try builder.cn(a, "Root");
        const upper = try builder.cn(a, "Upper");
        const lower = try builder.cn(a, "Lower");
        return .{
            .root = try builder.cert(a, .{ .subject = root, .issuer = root, .key = 1, .signer = 1, .ca = true }),
            .intermediates = .{
                try builder.cert(a, .{ .subject = lower, .issuer = upper, .key = 3, .signer = 2, .ca = true }),
                try builder.cert(a, .{ .subject = upper, .issuer = root, .key = 2, .signer = 1, .ca = true }),
            },
            .leaf = try builder.cert(a, .{ .subject = try builder.cn(a, host), .issuer = lower, .key = 4, .signer = 3, .san = &.{try builder.dns(a, host)} }),
            .leaf_key = try builder.privateKey(a, 4),
        };
    }
};

test "server chain: a client that knows only the root accepts a leaf sent with its intermediates" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const pki = try Pki.init(arena.allocator(), "ed25519.example.com");
    var setup: Setup = .{
        .mtls = false,
        .client_server_anchors = &.{pki.root},
        .server_cert = pki.leaf,
        .server_key = pki.leaf_key,
        .server_intermediates = &pki.intermediates,
    };
    try testing.expect(try handshake(testing.allocator, setup));
    // Without them, or with a gap, there is no path to the root.
    setup.server_intermediates = pki.intermediates[0..1];
    try testing.expect(!try handshake(testing.allocator, setup));
    setup.server_intermediates = null;
    try testing.expect(!try handshake(testing.allocator, setup));
}

test "client chain: a server that knows only the root accepts a leaf sent with its intermediates" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const pki = try Pki.init(arena.allocator(), "client.test");
    var setup: Setup = .{
        .server_client_anchors = &.{pki.root},
        .client_cert = pki.leaf,
        .client_key = pki.leaf_key,
        .client_intermediates = &pki.intermediates,
    };
    try testing.expect(try handshake(testing.allocator, setup));
    setup.client_intermediates = null;
    try testing.expect(!try handshake(testing.allocator, setup));
}

test "intermediates: a peer with a trust store callback needs the root as well" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pki = try Pki.init(a, "ed25519.example.com");
    const with_root: []const []const u8 = &.{ pki.intermediates[0], pki.intermediates[1], pki.root };
    // The callback decides about the last certificate that was sent.
    for ([_]struct { []const []const u8, bool }{ .{ &pki.intermediates, false }, .{ with_root, true } }) |case| {
        const list, const accepted = case;
        const by_client: Setup = .{
            .mtls = false,
            .server_cert = pki.leaf,
            .server_key = pki.leaf_key,
            .server_intermediates = list,
            .global_anchor = pki.root,
        };
        try testing.expectEqual(accepted, try handshake(testing.allocator, by_client));
        const by_server: Setup = .{
            .client_server_anchors = &.{server_cert},
            .client_cert = pki.leaf,
            .client_key = pki.leaf_key,
            .client_intermediates = list,
            .global_anchor = pki.root,
        };
        try testing.expectEqual(accepted, try handshake(testing.allocator, by_server));
        // The last certificate must verify with its own key, so trusting the key
        // of an intermediate does not replace the root.
        var by_intermediate = by_client;
        by_intermediate.server_intermediates = &pki.intermediates;
        by_intermediate.global_anchor = pki.intermediates[1];
        try testing.expect(!try handshake(testing.allocator, by_intermediate));
        // With a list of anchors, both are fine.
        var by_list = by_client;
        by_list.client_server_anchors = &.{pki.root};
        try testing.expect(try handshake(testing.allocator, by_list));
    }
    // Here every key is trusted.
    const without_root: []const []const u8 = &.{ pki.leaf, pki.intermediates[0], pki.intermediates[1] };
    try testing.expectError(error.BadSignature, builder.validate(without_root, "ed25519.example.com"));
}

test "out of memory while checking a chain is reported as such" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const host = "ed25519.example.com";
    const ca = try builder.cn(a, "CA");
    // Parsing a certificate allocates only for some extensions, like the SAN.
    const san: []const []const u8 = &.{try builder.dns(a, host)};
    const root = try builder.cert(a, .{ .subject = ca, .issuer = ca, .key = 1, .signer = 1, .ca = true, .san = san });
    const leaf = try builder.cert(a, .{ .subject = try builder.cn(a, host), .issuer = ca, .key = 2, .signer = 1, .san = san });
    const leaf_key = try builder.privateKey(a, 2);

    for ([_]?[]const []const u8{ null, &.{root} }) |sent| for ([_]tls13.Role{ .Client, .Server }) |verifier| {
        var index: usize = 0;
        while (true) : (index += 1) {
            errdefer std.debug.print("verifier={t} root sent={} allocation {d}\n", .{ verifier, sent != null, index });
            var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = index });
            var failure: ?anyerror = null;
            var setup: Setup = switch (verifier) {
                .Client => .{ .mtls = false, .client_server_anchors = &.{root}, .server_cert = leaf, .server_key = leaf_key, .server_intermediates = sent },
                .Server => .{ .server_client_anchors = &.{root}, .client_cert = leaf, .client_key = leaf_key, .client_intermediates = sent },
            };
            setup.failure = &failure;
            if (verifier == .Client) setup.client_allocator = failing.allocator() else setup.server_allocator = failing.allocator();
            const completed = handshake(testing.allocator, setup) catch |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                continue;
            };
            if (!failing.has_induced_failure) {
                try testing.expect(completed);
                break;
            }
            try testing.expectEqual(@as(?anyerror, error.OutOfMemory), failure);
        }
    };
}

test "intermediates: an empty entry or a message over 2^24 - 1 bytes is a configuration error" {
    const Case = struct {
        fn init(role: tls13.Role, list: []const []const u8) !void {
            const server = role == .Server;
            var context = try tls13.Context.init(.{
                .allocator = testing.allocator,
                .role = role,
                .supported_groups = &.{group},
                .server_cert_der = if (server) server_cert else null,
                .server_key_der = if (server) server_key else null,
                .server_intermediates_der = if (server) list else null,
                .client_cert_der = if (server) null else client_leaf,
                .client_key_der = if (server) null else client_leaf_key,
                .client_intermediates_der = if (server) null else list,
            }, .{});
            context.deinit();
        }
    };
    // Only the lengths matter: 255 entries fit, 256 do not.
    const big: [64 * 1024]u8 = @splat(0);
    const many: [256][]const u8 = @splat(&big);
    for ([_]tls13.Role{ .Server, .Client }) |role| {
        try Case.init(role, &.{});
        try Case.init(role, many[0..255]);
        try testing.expectError(error.InvalidIntermediates, Case.init(role, &many));
        try testing.expectError(error.InvalidIntermediates, Case.init(role, &.{ client_ca, "" }));
    }
}
