//! RFC 8446 §4.2: how the ClientHello parser treats extensions.
//!
//! Extensions of the server's messages: section_4_3_encrypted_extensions.zig and
//! the tests in tests/security.

const std = @import("std");
const testing = std.testing;
const tls13_full = @import("tls13_full");

/// supported_versions with TLS 1.3 only.
const versions = "\x00\x2b\x00\x03\x02\x03\x04";
/// supported_groups with x25519 and a group nobody has assigned.
const groups = "\x00\x0a\x00\x06\x00\x04\x00\x1d\xfa\xfa";
/// psk_key_exchange_modes with psk_dhe_ke.
const psk_modes = "\x00\x2d\x00\x02\x01\x01";
/// pre_shared_key: identity "id", age 0, and a binder of 32 bytes.
const psk = "\x00\x29\x00\x2d" ++ "\x00\x08\x00\x02id\x00\x00\x00\x00" ++ "\x00\x21\x20" ++ "\xAA" ** 32;
/// GREASE (RFC 8701), an unassigned type, and max_fragment_length, which the
/// library knows but does not process.
const ignored = [_][]const u8{ "\x0a\x0a\x00\x00", "\xff\x77\x00\x03\x01\x02\x03", "\x00\x01\x00\x01\x01" };

/// Parses a ClientHello whose extensions block is `block`. `stated` is its
/// length field.
fn parseStated(arena: std.mem.Allocator, block: []const u8, stated: u16) !tls13_full.ClientHello {
    const body = try std.mem.concat(arena, u8, &.{
        "\x03\x03", &([_]u8{0xA5} ** 32), // legacy_version, random
        "\x00\x00\x02\x13\x01\x01\x00", // session ID, cipher suite, compression
        &std.mem.toBytes(std.mem.nativeToBig(u16, stated)),
        block,
    });
    return tls13_full.parseClientHello(arena, body);
}

fn parse(arena: std.mem.Allocator, block: []const u8) !tls13_full.ClientHello {
    return parseStated(arena, block, @intCast(block.len));
}

test "RFC 8446 §4.2: unknown extensions are ignored, wherever they are" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (ignored) |unknown| {
        for ([_][]const u8{
            try std.mem.concat(arena, u8, &.{ unknown, versions, psk_modes }),
            try std.mem.concat(arena, u8, &.{ versions, unknown, psk_modes }),
            try std.mem.concat(arena, u8, &.{ versions, psk_modes, unknown }),
        }) |block| {
            const hello = try parse(arena, block);
            try testing.expect(hello.supported_versions != null);
            try testing.expect(hello.psk_key_exchange_modes != null);
        }
    }
}

test "RFC 8446 §4.2: an extension may appear once, known or not" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (ignored ++ [_][]const u8{ versions, psk_modes, groups }) |extension| {
        const block = try std.mem.concat(arena, u8, &.{ extension, "\xfe\x01\x00\x00", extension });
        try testing.expectError(error.DuplicateExtension, parse(arena, block));
    }
}

test "RFC 8446 §4.2.11: pre_shared_key must be the last extension" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const hello = try parse(arena, versions ++ psk_modes ++ psk);
    try testing.expectEqualStrings("id", hello.pre_shared_key.?.identities[0].identity);
    try testing.expectError(error.PskNotLastExtension, parse(arena, versions ++ psk ++ psk_modes));
    for (ignored) |unknown| {
        try testing.expectError(error.PskNotLastExtension, parse(arena, try std.mem.concat(arena, u8, &.{ versions, psk, unknown })));
    }
}

test "RFC 8446 §4.2: lengths must match the data" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const block = versions ++ psk_modes;
    // An extension longer than the block, and a block cut inside a header.
    try testing.expectError(error.TooShort, parse(arena, versions ++ "\x00\x2d\x00\x09\x01\x01"));
    try testing.expectError(error.MalformedExtensions, parse(arena, versions ++ "\x00\x2d\x00"));
    // A block longer or shorter than its length field says.
    try testing.expectError(error.TooShort, parseStated(arena, block, block.len + 1));
    try testing.expectError(error.MalformedExtensions, parseStated(arena, block, versions.len));
}

test "RFC 8446 §4.2.7: unknown groups do not hide a known one" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const hello = try parse(arena_state.allocator(), versions ++ groups);
    try testing.expect(std.mem.findScalar(tls13_full.NamedGroup, hello.supported_groups.?, .x25519) != null);
}
