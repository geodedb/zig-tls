//! RFC 8446 §7.1, §7.2: parts of the key schedule for which RFC 8448 has no
//! values in appendix_a_vectors.zig. Computed with Python's hmac.

const std = @import("std");
const testing = std.testing;
const key_schedule = @import("quic_tls");
const hexToBytes = @import("test_utils").hexToBytes;

test "RFC 8446 §7.2: the next application traffic secret" {
    inline for ([_]key_schedule.Hash{ .sha256, .sha384 }, .{
        "f85d855ad7ec6180400925db7c0ea442d9076cd4174db4a46654b11ea416bedd",
        "2d60a729099363d5c4f8fe5057aacdc76c5e8774641e03cbf4467490d0e56b11b43988b6f1822dc961a7bb2e8a4ffc85",
    }) |hash, expected_hex| {
        const len = expected_hex.len / 2;
        var expected: [len]u8 = undefined;
        hexToBytes(expected_hex, &expected);
        const current = key_schedule.Secret.fromSlice(hash, &([_]u8{0xaa} ** len));
        try testing.expectEqualSlices(u8, &expected, key_schedule.updateTrafficSecretHash(hash, &current).slice());
    }
}
