//! RFC 8446 §4.4.1: the transcript hash. The expected digests were computed
//! with Python's hashlib over the bytes the section prescribes.
//!
//! Which messages belong to it at which point: the RFC 8448 values in
//! appendix_a_vectors.zig and the handshakes with scripted peers in
//! tests/security.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const hexToBytes = @import("test_utils").hexToBytes;

const Transcript = tls13.Transcript;
const hashes = [_]tls13.Hash{ .sha256, .sha384 };

// Two framed messages: the header of each is part of the hash.
const first = "\x01\x00\x00\x03abc";
const second = "\x02\x00\x00\x02de";

fn expectDigest(transcript: *Transcript, comptime hash: tls13.Hash, comptime hex: []const u8) !void {
    var expected: [hex.len / 2]u8 = undefined;
    hexToBytes(hex, &expected);
    try testing.expectEqualSlices(u8, &expected, transcript.finalize(hash).slice());
}

test "RFC 8446 §4.4.1: the hash covers the messages in order, headers included" {
    // Locked to one hash and before the hash is negotiated.
    for ([_]bool{ false, true }) |locked| {
        inline for (hashes, .{
            "9bd1e90e9ff463f36682e6574f2f9300dbb72f1b09c723a31e848505d02ec078",
            "0cc093ca66544b9079ba36d6907299826b23e82bd9d4404545e3dea351278d2866cb911793c44330a24f65595c4bb272",
        }) |hash, expected| {
            var transcript = if (locked) Transcript.initLocked(hash) else Transcript.init();
            defer transcript.deinit();
            transcript.update(first);
            transcript.update(second);
            try expectDigest(&transcript, hash, expected);
        }
    }
}

test "RFC 8446 §4.4.1: the hash of no messages" {
    var transcript = Transcript.init();
    defer transcript.deinit();
    try expectDigest(&transcript, .sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    try expectDigest(&transcript, .sha384, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
}

test "RFC 8446 §4.4.1: after a HelloRetryRequest a hash stands for the first ClientHello" {
    inline for (hashes, .{
        "0b34d27527259e23ace9f9497216fccd34504797e57d294538dad71cb586e9a9",
        "b079b588815669b23a1123a0089567b150f2077b1244db092117f1ecf551acce7a1bebb1cfd85d65f1ecfdc609673601",
    }) |hash, expected| {
        var transcript = Transcript.init();
        defer transcript.deinit();
        transcript.update(first);
        transcript.handleHelloRetryRequest(first, hash);
        transcript.update(second);
        try expectDigest(&transcript, hash, expected);
    }
}
