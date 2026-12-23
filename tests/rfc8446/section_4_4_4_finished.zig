//! RFC 8446 §4.4.4: verify_data of a Finished message.
//!
//! That a wrong one ends the handshake: tests/security.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const hexToBytes = @import("test_utils").hexToBytes;

fn expectVerifyData(
    comptime hash: tls13.Hash,
    comptime traffic_secret: []const u8,
    comptime transcript_hash: []const u8,
    comptime expected: []const u8,
) !void {
    const len = expected.len / 2;
    var secret: [len]u8 = undefined;
    var transcript: [len]u8 = undefined;
    var verify_data: [len]u8 = undefined;
    hexToBytes(traffic_secret, &secret);
    hexToBytes(transcript_hash, &transcript);
    hexToBytes(expected, &verify_data);
    const base = tls13.Secret.fromSlice(hash, &secret);
    const got = tls13.deriveFinishedVerifyData(hash, &base, tls13.Secret.fromSlice(hash, &transcript));
    try testing.expectEqualSlices(u8, &verify_data, got.slice());
}

test "RFC 8446 §4.4.4: verify_data of the server's Finished in RFC 8448 §3" {
    try expectVerifyData(
        .sha256,
        "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        "edb7725fa7a3473b031ec8ef65a2485493900138a2b91291407d7951a06110ed",
        "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718",
    );
}

test "RFC 8446 §4.4.4: verify_data with SHA-384" {
    // RFC 8448 has no SHA-384 handshake; computed with Python's hmac.
    try expectVerifyData(
        .sha384,
        "11" ** 48,
        "22" ** 48,
        "0f9e1a7e630d7793ef960cc1806c035a75547a53568b4d15f05a5e8cbbf6a75eeab26d2396043cceeccc46c476ca3e7c",
    );
}
