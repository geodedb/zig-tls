// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! SEC-077: certificate validation is on unless the caller turns it off.
//! That a library built without the option refuses to turn it off:
//! sec077_init_gate.zig.

const std = @import("std");
const tls13 = @import("tls13");

test "SEC-077: a Config that does not mention validation has it on" {
    const config = tls13.Config{ .allocator = std.testing.allocator, .role = .Client };
    try std.testing.expectEqual(.secure, config.allow_insecure);
}
