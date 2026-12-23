//! RFC 8446 §4.2.1: a server negotiates TLS 1.3 only with a client that offers
//! it in supported_versions. A client's own check of the ServerHello: the
//! inline tests of src/tls13/context/server_hello_parsers.zig.

const std = @import("std");
const testing = std.testing;
const wire = @import("wire.zig");

/// `hello` with the bytes `from`, which occur once, replaced by `to`.
fn replaced(arena: std.mem.Allocator, hello: []const u8, from: []const u8, to: []const u8) ![]const u8 {
    const at = std.mem.indexOf(u8, hello, from) orelse return error.TestNotFound;
    const out = try std.mem.concat(arena, u8, &.{ hello[0..at], to, hello[at + from.len ..] });
    std.mem.writeInt(u24, out[1..4], @intCast(out.len - 4), .big);
    // version, random, empty session ID, suites, compression
    const block = 4 + 2 + 32 + 1 + 2 + std.mem.readInt(u16, out[39..41], .big) + 2;
    std.mem.writeInt(u16, out[block..][0..2], @intCast(out.len - block - 2), .big);
    _ = try wire.Hello.read(arena, out);
    return out;
}

fn expectRefused(change: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const hello = try wire.clientHello(arena, wire.clientConfig());
    const changed = try replaced(arena, hello, "\x00\x2b\x00\x03\x02\x03\x04", change);
    try testing.expectError(error.UnsupportedVersion, wire.answer(arena, wire.serverConfig(), changed));
}

test "RFC 8446 §4.2.1: a ClientHello without supported_versions is refused" {
    try expectRefused("");
}

test "RFC 8446 §4.2.1: a ClientHello that offers only TLS 1.2 in supported_versions is refused" {
    try expectRefused("\x00\x2b\x00\x03\x02\x03\x03");
}

test "RFC 8446 §4.2.1: a malformed supported_versions is refused" {
    try expectRefused("\x00\x2b\x00\x03\x03\x03\x04");
}
