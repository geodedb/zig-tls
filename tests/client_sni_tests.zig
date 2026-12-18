//! Client server_name (SNI) emission (RFC 6066 §3, SONNY-7881).
//!
//! The client ClientHello never carried a server_name extension, even with
//! `Config.server_name` set: the build handler was a no-op. A server that
//! picks its certificate by SNI (ingress-nginx, CDNs, shared registries)
//! then served its default certificate, and chain validation failed with a
//! name mismatch against every real registry. These tests pin that the
//! configured name is sent in the first ClientHello and again in the second
//! one after a HelloRetryRequest, and that IP literals are never sent
//! (RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted").

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");

fn clientCtx(server_name: ?[]const u8) !tls13.Context {
    // Standalone X25519 is not FIPS-approved; these handshakes skip there.
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    return tls13.Context.init(.{
        .allocator = testing.allocator,
        .role = .Client,
        .supported_groups = &.{.x25519},
        .supported_signature_schemes = &.{.ed25519},
        .server_name = server_name,
        .transport_mode = .tls,
    }, .{});
}

/// The server_name the peer would see in `msg` (a framed ClientHello).
fn sniOf(msg: []const u8) !?[]const u8 {
    const parsed = try tls13_full.parseClientHello(testing.allocator, msg[4..]);
    defer {
        testing.allocator.free(parsed.cipher_suites);
        if (parsed.supported_groups) |g| testing.allocator.free(g);
        if (parsed.signature_algorithms) |s| testing.allocator.free(s);
        if (parsed.alpn_list) |l| testing.allocator.free(l);
        if (parsed.pre_shared_key) |p| {
            testing.allocator.free(p.identities);
            testing.allocator.free(p.binders);
        }
    }
    return parsed.server_name;
}

/// The raw server_name extension body in a framed ClientHello, or null.
fn rawSniExt(msg: []const u8) ?[]const u8 {
    const body = msg[4..];
    var pos: usize = 2 + 32;
    pos += 1 + body[pos];
    pos += 2 + (@as(usize, body[pos]) << 8 | body[pos + 1]);
    pos += 1 + body[pos];
    const end = pos + 2 + (@as(usize, body[pos]) << 8 | body[pos + 1]);
    pos += 2;
    while (pos + 4 <= end) {
        const kind = std.mem.readInt(u16, body[pos..][0..2], .big);
        const len = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
        if (kind == 0x0000) return body[pos + 4 ..][0..len];
        pos += 4 + len;
    }
    return null;
}

test "SONNY-7881: ClientHello carries the configured server_name" {
    var ctx = try clientCtx("registry.devnw.com");
    defer ctx.deinit();
    try ctx.startClientHandshake();
    const ch = try ctx.pollCrypto(testing.allocator, .Initial);
    defer testing.allocator.free(ch);

    const sni = (try sniOf(ch)) orelse return error.TestExpectedSni;
    try testing.expectEqualStrings("registry.devnw.com", sni);

    // RFC 6066 §3 wire form: ServerNameList length, one host_name (0)
    // entry, its length, then the name.
    const raw = rawSniExt(ch) orelse return error.TestExpectedSni;
    const name = "registry.devnw.com";
    try testing.expectEqual(@as(usize, 5 + name.len), raw.len);
    try testing.expectEqual(@as(u16, 3 + name.len), std.mem.readInt(u16, raw[0..2], .big));
    try testing.expectEqual(@as(u8, 0), raw[2]);
    try testing.expectEqual(@as(u16, name.len), std.mem.readInt(u16, raw[3..5], .big));
    try testing.expectEqualStrings(name, raw[5..]);
}

test "SONNY-7881: a trailing dot is not sent" {
    var ctx = try clientCtx("registry.devnw.com.");
    defer ctx.deinit();
    try ctx.startClientHandshake();
    const ch = try ctx.pollCrypto(testing.allocator, .Initial);
    defer testing.allocator.free(ch);
    const sni = (try sniOf(ch)) orelse return error.TestExpectedSni;
    try testing.expectEqualStrings("registry.devnw.com", sni);
}

test "SONNY-7881: IP literals and an absent name send no server_name" {
    const cases = [_]?[]const u8{ null, "", "192.0.2.10", "2001:db8::1", "[2001:db8::1]", "." };
    for (cases) |name| {
        var ctx = try clientCtx(name);
        defer ctx.deinit();
        try ctx.startClientHandshake();
        const ch = try ctx.pollCrypto(testing.allocator, .Initial);
        defer testing.allocator.free(ch);
        try testing.expect(rawSniExt(ch) == null);
    }
}

test "SONNY-7881: the second ClientHello after a HelloRetryRequest keeps server_name" {
    var ctx = try clientCtx("ghcr.io");
    defer ctx.deinit();
    try ctx.startClientHandshake();
    const ch1 = try ctx.pollCrypto(testing.allocator, .Initial);
    defer testing.allocator.free(ch1);

    // Cookie-only HRR (no key_share: the x25519 share in CH1 is retained).
    const hrr_body = try tls13_full.buildHelloRetryRequest(testing.allocator, .x25519, "sni-cookie", null);
    defer testing.allocator.free(hrr_body);
    var body_len = hrr_body.len;
    const ext_offset: usize = 38;
    var pos: usize = ext_offset + 2;
    while (pos < body_len) {
        const kind = std.mem.readInt(u16, hrr_body[pos..][0..2], .big);
        const len = std.mem.readInt(u16, hrr_body[pos + 2 ..][0..2], .big);
        if (kind == 0x33) {
            std.mem.copyForwards(u8, hrr_body[pos..], hrr_body[pos + 4 + len ..]);
            body_len -= 4 + len;
            std.mem.writeInt(u16, hrr_body[ext_offset..][0..2], @intCast(body_len - ext_offset - 2), .big);
            break;
        }
        pos += 4 + len;
    }
    const hrr = try tls13.encodeHandshake(testing.allocator, .server_hello, hrr_body[0..body_len]);
    defer testing.allocator.free(hrr);
    try ctx.processCrypto(.Initial, hrr);
    try testing.expect(ctx.hrr_received);

    const ch2 = try ctx.pollCrypto(testing.allocator, .Initial);
    defer testing.allocator.free(ch2);
    const sni = (try sniOf(ch2)) orelse return error.TestExpectedSni;
    try testing.expectEqualStrings("ghcr.io", sni);
}

test "SONNY-7881: buildClientHello encodes server_name when given" {
    const r = try tls13_full.buildClientHello(testing.allocator, .{
        .random = [_]u8{0x11} ** 32,
        .supported_groups = &.{.x25519},
        .signature_algorithms = &.{.ed25519},
        .server_name = "example.org",
        .prepend_handshake_header = true,
    });
    defer testing.allocator.free(r.body);
    const sni = (try sniOf(r.body)) orelse return error.TestExpectedSni;
    try testing.expectEqualStrings("example.org", sni);
}
