//! RFC 9001 §5: Packet Protection. Known answers for the keys of a short
//! header packet (Appendix A.5) and of a QUIC v2 Initial packet (RFC 9369
//! Appendix A). Those for QUIC v1 Initial packets: appendix_a_initial_secrets.zig.

const std = @import("std");
const testing = std.testing;
const key_schedule = @import("quic_tls");
const record = @import("record");
const fips = @import("tls13").fips_enabled;
const hexToBytes = @import("test_utils").hexToBytes;

fn fromHex(comptime hex: []const u8) [hex.len / 2]u8 {
    @setEvalBranchQuota(10_000);
    var out: [hex.len / 2]u8 = undefined;
    hexToBytes(hex, &out);
    return out;
}

/// Appendix A.5: the traffic secret, and the key and IV derived from it.
const secret = fromHex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
const key = fromHex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8");
const iv = fromHex("e0459b3474bdd0e44a41c144");

fn expectLabel(comptime label: []const u8, expected: []const u8) !void {
    var out: [32]u8 = undefined;
    try key_schedule.expandLabel(&secret, label, "", out[0..expected.len]);
    try testing.expectEqualSlices(u8, expected, out[0..expected.len]);
}

test "RFC 9001 §A.5: key, IV and header protection key" {
    try expectLabel("quic key", &key);
    try expectLabel("quic iv", &iv);
    try expectLabel("quic hp", &fromHex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"));
}

test "RFC 9001 §5.3, §A.5: the packet number goes into the nonce, the header into the AAD" {
    const header = fromHex("4200bff4");
    const packet_number = 654360564;
    const protected = fromHex("655e5cd55c41f69080575d7999c25a5bfb");
    if (fips) {
        // No ChaCha20 there.
        try testing.expect(std.meta.isError(record.AeadCipher.init(.TLS_CHACHA20_POLY1305_SHA256, &key, &iv, null)));
        return;
    }
    var cipher = try record.AeadCipher.init(.TLS_CHACHA20_POLY1305_SHA256, &key, &iv, null);
    defer cipher.wipe();
    const sealed = try cipher.seal(testing.allocator, packet_number, &header, "\x01");
    defer testing.allocator.free(sealed);
    try testing.expectEqualSlices(u8, &protected, sealed);
    const opened = try cipher.open(testing.allocator, packet_number, &header, &protected);
    defer testing.allocator.free(opened);
    try testing.expectEqualSlices(u8, "\x01", opened);
    try testing.expectError(error.AuthenticationFailed, cipher.open(testing.allocator, packet_number + 1, &header, &protected));
}

test "RFC 9369 §A.1: the keys of a client's QUIC v2 Initial packets" {
    const initial = key_schedule.deriveInitialSecretV2(&fromHex("8394c8f03e515708"));
    const client = key_schedule.deriveClientServerInitial(initial).client;
    try testing.expectEqualSlices(u8, &fromHex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"), &client);
    const keys = key_schedule.deriveKeyIvHpV2(client);
    try testing.expectEqualSlices(u8, &fromHex("8b1a0bc121284290a29e0971b5cd045d"), &keys.key);
    try testing.expectEqualSlices(u8, &fromHex("91f73e2351d8fa91660e909f"), &keys.iv);
    try testing.expectEqualSlices(u8, &fromHex("45b95e15235d6f45a6b19cbcb0294ba9"), &keys.hp);
}
