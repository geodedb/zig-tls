//! RFC 8446 §4.2.11: the PSKs a client offers, and the secrets derived from
//! one. Two endpoints of this library would agree on a wrong label, so these
//! tests compare with RFC 8448 §4 and with a computation of their own.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const hexToBytes = @import("test_utils").hexToBytes;
const wire = @import("wire.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;

fn fromHex(comptime hex: []const u8) [hex.len / 2]u8 {
    @setEvalBranchQuota(10_000);
    var out: [hex.len / 2]u8 = undefined;
    hexToBytes(hex, &out);
    return out;
}

test "RFC 8446 §4.2.11.2: the binder of the resumption in RFC 8448 §4" {
    const psk = fromHex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3");
    const early = tls13.deriveEarlySecret(.sha256, &psk);
    try testing.expectEqualSlices(u8, &fromHex("9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c"), early.slice());
    const binder_key = tls13.deriveBinderKey(.sha256, &early, false);
    try testing.expectEqualSlices(u8, &fromHex("69fe131a3bbad5d63c64eebcc30e395b9d8107726a13d074e389dbc8a4e47256"), binder_key.slice());
    const truncated_hello = fromHex("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");
    const binder = tls13.deriveFinishedVerifyData(.sha256, &binder_key, tls13.Secret.fromSlice(.sha256, &truncated_hello));
    try testing.expectEqualSlices(u8, &fromHex("3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d"), binder.slice());
}

test "RFC 8446 §7.1: external and resumption PSKs have different binder keys" {
    // Computed with Python's hmac.
    inline for ([_]tls13.Hash{ .sha256, .sha384 }, .{
        .{
            "1bafa274879f21527b08f70e2e1ab9b21c583230f39143e17b71e5aa494e3f69",
            "62867c733cca615f12dc11616f91495ae61777c45ae76767a3cec2c36a8d5b53",
        },
        .{
            "7cd8d4672f60795c2c0953da6b7d2d7bc77212b3d245884a017a1c965c0eaf143787f8eed62d52845eb72ce34b2bc6a8",
            "68609859597e1ff922cdb3a78b2538d34bab1717205e2187635c2a568e88d50a469cdb41a035b12b8f54466a1a580e60",
        },
    }) |hash, expected| {
        const early = tls13.deriveEarlySecret(hash, &([_]u8{0xab} ** (expected[0].len / 2)));
        try testing.expectEqualSlices(u8, &fromHex(expected[0]), tls13.deriveBinderKey(hash, &early, true).slice());
        try testing.expectEqualSlices(u8, &fromHex(expected[1]), tls13.deriveBinderKey(hash, &early, false).slice());
    }
}

/// HKDF-Expand-Label with 32 bytes of output, independent of the library.
fn expandLabel(secret: [32]u8, comptime label: []const u8, context: []const u8) [32]u8 {
    var info: [2 + 1 + 6 + label.len + 1 + 32]u8 = undefined;
    const head = "\x00\x20" ++ [_]u8{6 + label.len} ++ "tls13 " ++ label;
    @memcpy(info[0..head.len], head);
    info[head.len] = @intCast(context.len);
    @memcpy(info[head.len + 1 ..][0..context.len], context);
    var out: [32]u8 = undefined;
    Hkdf.expand(&out, info[0 .. head.len + 1 + context.len], secret);
    return out;
}

fn sha256(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(bytes, &out, .{});
    return out;
}

test "RFC 8446 §4.2.11: a client that resumes offers its ticket last, bound to the ClientHello" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const psk = [_]u8{0x42} ** 32;
    var config = wire.clientConfig();
    config.supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256};
    config.resumption_psk = &psk;
    config.resumption_ticket = "ticket";
    config.resumption_ticket_age_add = 0xffff_ff00;
    config.resumption_ticket_age_ms = 0x0123;
    config.resumption_cipher_suite = .TLS_AES_128_GCM_SHA256;
    config.enable_early_data = true;
    var client = try wire.Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();
    const message = try wire.poll(arena, &client);
    const hello = try wire.Hello.read(arena, message);

    try hello.expectExtension(0x002d, "\x01\x01"); // psk_key_exchange_modes: psk_dhe_ke only
    try hello.expectExtension(0x002a, ""); // early_data
    const last = hello.extensions[hello.extensions.len - 1];
    try testing.expectEqual(@as(u16, 0x0029), last.id);
    // One identity with its age, modulo 2^32 (§4.2.11.1), and one binder.
    const binders_len = 2 + 1 + 32;
    try testing.expectEqualSlices(u8, "\x00\x0c\x00\x06ticket\x00\x00\x00\x23" ++ "\x00\x21\x20", last.data[0 .. last.data.len - 32]);

    const early = Hkdf.extract(&([_]u8{0} ** 32), &psk);
    const binder_key = expandLabel(early, "res binder", &sha256(""));
    var binder: [32]u8 = undefined;
    Hmac.create(&binder, &sha256(message[0 .. message.len - binders_len]), &expandLabel(binder_key, "finished", ""));
    try testing.expectEqualSlices(u8, &binder, message[message.len - 32 ..]);

    // §7.1: the early data key depends on the complete ClientHello.
    const early_traffic = client.secrets.slot(.Initial, .send);
    try testing.expect(early_traffic.valid);
    try testing.expectEqualSlices(u8, &expandLabel(early, "c e traffic", &sha256(message)), early_traffic.value.slice());
}
