//! RFC 9001 §6: Key Update.
//!
//! QUIC derives the next secret with the label "quic ku", not with the one of
//! RFC 8446 §7.2 that `updateTrafficSecretHash` uses. A transport passes the
//! label to `expandLabelHash`.

const std = @import("std");
const key_schedule = @import("quic_tls");
const hexToBytes = @import("test_utils").hexToBytes;

test "RFC 9001 §6.1, §A.5: the next packet protection secret" {
    var current: [32]u8 = undefined;
    var expected: [32]u8 = undefined;
    hexToBytes("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b", &current);
    hexToBytes("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9", &expected);
    const secret = key_schedule.Secret.fromSlice(.sha256, &current);
    var next: [32]u8 = undefined;
    try key_schedule.expandLabelHash(.sha256, &secret, "quic ku", "", &next);
    try std.testing.expectEqualSlices(u8, &expected, &next);
}
