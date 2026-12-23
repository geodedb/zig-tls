// SPDX-License-Identifier: Apache-2.0
//! An extension is known only by its complete object identifier.
//!
//! 2.5.29.17.1 is not subjectAltName. Treated as one, it slips past the
//! duplicate check, which compares whole identifiers, and each copy replaces
//! the previous one without freeing it. A peer's certificates are parsed
//! before any signature is checked.

const std = @import("std");
const testing = std.testing;
const x509 = @import("x509");
const certs = @import("test_certs");
const Allocator = std.mem.Allocator;

fn tlv(arena: Allocator, tag: u8, parts: []const []const u8) ![]u8 {
    const value = try std.mem.concat(arena, u8, parts);
    const len = [_]u8{ tag, 0x82, @intCast(value.len >> 8), @intCast(value.len & 0xff) };
    return std.mem.concat(arena, u8, &.{ &len, value });
}

const Element = struct { tag: u8, value: []const u8, whole: []const u8, rest: []const u8 };

fn read(bytes: []const u8) Element {
    const long: usize = if (bytes[1] & 0x80 != 0) bytes[1] & 0x7f else 0;
    var len: usize = if (long == 0) bytes[1] else 0;
    for (bytes[2..][0..long]) |b| len = len << 8 | b;
    const start = 2 + long;
    return .{ .tag = bytes[0], .value = bytes[start..][0..len], .whole = bytes[0 .. start + len], .rest = bytes[start + len ..] };
}

/// The fixture certificate with its extensions replaced. Its signature no
/// longer matches, which parsing does not check.
fn certificateWith(arena: Allocator, extensions: []const []const u8) ![]u8 {
    const outer = read(certs.ed25519);
    const tbs = read(outer.value);
    var fields: std.ArrayList(u8) = .empty;
    var rest = tbs.value;
    while (rest.len != 0) {
        const field = read(rest);
        if (field.tag != 0xa3) try fields.appendSlice(arena, field.whole);
        rest = field.rest;
    }
    try fields.appendSlice(arena, try tlv(arena, 0xa3, &.{try tlv(arena, 0x30, extensions)}));
    return tlv(arena, 0x30, &.{ try tlv(arena, 0x30, &.{fields.items}), tbs.rest });
}

fn extension(arena: Allocator, oid: []const u8, critical: bool, value: []const u8) ![]u8 {
    const flag: []const u8 = if (critical) &.{ 1, 1, 0xff } else &.{};
    return tlv(arena, 0x30, &.{ try tlv(arena, 6, &.{oid}), flag, try tlv(arena, 4, &.{value}) });
}

const Case = struct { id: u8, value: []const u8 };

/// One value per extension whose parser allocates.
const cases = [_]Case{
    .{ .id = 0x11, .value = &.{ 0x30, 3, 0x82, 1, 'a' } }, // subjectAltName
    .{ .id = 0x1e, .value = &.{ 0x30, 7, 0xa0, 5, 0x30, 3, 0x82, 1, 'a' } }, // nameConstraints
    .{ .id = 0x21, .value = &.{ 0x30, 10, 0x30, 8, 6, 2, 0x2a, 3, 6, 2, 0x2a, 4 } }, // policyMappings
    .{ .id = 0x20, .value = &.{ 0x30, 6, 0x30, 4, 6, 2, 0x2a, 3 } }, // certificatePolicies
    .{ .id = 0x1f, .value = &.{ 0x30, 9, 0x30, 7, 0xa0, 5, 0xa0, 3, 0x86, 1, 'a' } }, // cRLDistributionPoints
};

test "x509: identifiers that only start like a known extension do not leak" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (cases) |case| {
        const der = try certificateWith(arena, &.{
            try extension(arena, &.{ 0x55, 0x1d, case.id }, false, case.value),
            try extension(arena, &.{ 0x55, 0x1d, case.id, 1 }, false, case.value),
            try extension(arena, &.{ 0x55, 0x1d, case.id, 2 }, false, case.value),
        });
        // testing.allocator reports every allocation that deinit misses.
        const cert = try x509.parseCert(testing.allocator, der);
        cert.deinit(testing.allocator);
    }
}

test "x509: a critical extension that only starts like a known one is unknown" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (cases) |case| {
        const known = try certificateWith(arena, &.{try extension(arena, &.{ 0x55, 0x1d, case.id }, true, case.value)});
        const cert = try x509.parseCert(testing.allocator, known);
        cert.deinit(testing.allocator);
        const longer = try certificateWith(arena, &.{try extension(arena, &.{ 0x55, 0x1d, case.id, 1 }, true, case.value)});
        if (x509.parseCert(testing.allocator, longer)) |accepted| {
            accepted.deinit(testing.allocator);
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(error.UnknownCriticalExtension, err);
    }
}
