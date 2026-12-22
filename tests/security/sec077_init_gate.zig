// SPDX-License-Identifier: Apache-2.0
//! SEC-077: `Context.init` must panic when `Config.allow_insecure` is set in a
//! build that is not an insecure-testing build, and must not otherwise.
//!
//! Run as its own process by `zig build test`: exit code 0 means the gate
//! behaved as required. The server role is used because an mTLS server never
//! reaches the second gate, in x509 chain validation.

const std = @import("std");
const tls13 = @import("tls13");
const build_options = @import("build_options");

pub const panic = std.debug.FullPanic(onPanic);

fn onPanic(message: []const u8, _: ?usize) noreturn {
    const expected = !build_options.tls_insecure_testing and std.mem.startsWith(u8, message, "SEC-077");
    if (!expected) std.debug.print("unexpected panic: {s}\n", .{message});
    std.process.exit(if (expected) 0 else 1);
}

pub fn main() !void {
    var ctx = try tls13.Context.init(.{
        .allocator = std.heap.page_allocator,
        .role = .Server,
        .request_client_cert = true,
        .allow_insecure = .testing_only_i_know_what_i_am_doing,
    }, .{});
    ctx.deinit();
    if (build_options.tls_insecure_testing) return;
    std.debug.print("Context.init accepted allow_insecure in a build that forbids it\n", .{});
    std.process.exit(2);
}
