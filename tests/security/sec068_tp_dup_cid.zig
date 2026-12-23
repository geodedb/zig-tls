// SPDX-License-Identifier: Apache-2.0
//! SEC-068 regression: TransportParameters.decode must reject a QUIC
//! transport-parameters blob that contains the same connection-ID parameter
//! twice with error.InvalidParameter (RFC 9000 §18 forbids duplicates).
//! Without the guard the second allocation would overwrite the first's
//! pointer and leak the first allocation.

const std = @import("std");
const transport_params = @import("quic_transport_params");

/// Minimal encoder: write a single-byte varint parameter id, a single-byte
/// varint length, and the raw payload bytes.
fn appendParam(
    buf: *std.ArrayList(u8),
    alloc: std.mem.Allocator,
    id: u8,
    payload: []const u8,
) !void {
    try buf.append(alloc, id);
    try buf.append(alloc, @intCast(payload.len));
    try buf.appendSlice(alloc, payload);
}

test "SEC-068: duplicate initial_source_connection_id is rejected" {
    const alloc = std.testing.allocator;
    // Param id 0x0f = initial_source_connection_id
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(alloc);
    try appendParam(&buf, alloc, 0x0f, &.{ 0xDE, 0xAD, 0xBE, 0xEF });
    try appendParam(&buf, alloc, 0x0f, &.{ 0xCA, 0xFE, 0xBA, 0xBE });

    const result = transport_params.TransportParameters.decode(buf.items, alloc);
    try std.testing.expectError(error.InvalidParameter, result);
}

test "SEC-068: duplicate original_destination_connection_id is rejected" {
    const alloc = std.testing.allocator;
    // Param id 0x00 = original_destination_connection_id
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(alloc);
    try appendParam(&buf, alloc, 0x00, &.{ 0x11, 0x22, 0x33, 0x44 });
    try appendParam(&buf, alloc, 0x00, &.{ 0x55, 0x66, 0x77, 0x88 });

    const result = transport_params.TransportParameters.decode(buf.items, alloc);
    try std.testing.expectError(error.InvalidParameter, result);
}

test "SEC-068: duplicate retry_source_connection_id is rejected" {
    const alloc = std.testing.allocator;
    // Param id 0x10 = retry_source_connection_id
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(alloc);
    try appendParam(&buf, alloc, 0x10, &.{ 0x11, 0x22, 0x33, 0x44 });
    try appendParam(&buf, alloc, 0x10, &.{ 0x55, 0x66, 0x77, 0x88 });

    const result = transport_params.TransportParameters.decode(buf.items, alloc);
    try std.testing.expectError(error.InvalidParameter, result);
}

const integer_ids = [_]u8{ 0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0e };

/// 1200 for max_udp_payload_size, else 2: valid for every integer parameter.
fn validInteger(id: u8) []const u8 {
    return if (id == 0x03) &.{ 0x44, 0xb0 } else &.{0x02};
}

test "transport parameters: every parameter may appear only once (RFC 9000 §7.4)" {
    const alloc = std.testing.allocator;
    for (integer_ids ++ [_]u8{0x0c}) |id| {
        errdefer std.debug.print("parameter 0x{x}\n", .{id});
        const value: []const u8 = if (id == 0x0c) &.{} else validInteger(id);
        var buf = std.ArrayList(u8).empty;
        defer buf.deinit(alloc);
        try appendParam(&buf, alloc, id, value);
        var once = try transport_params.TransportParameters.decode(buf.items, alloc);
        once.deinit(alloc);
        try appendParam(&buf, alloc, 0x0f, &.{ 1, 2, 3 }); // not only neighbours
        try appendParam(&buf, alloc, id, value);
        try std.testing.expectError(error.InvalidParameter, transport_params.TransportParameters.decode(buf.items, alloc));
    }
}

test "transport parameters: an integer fills its value (RFC 9000 §18)" {
    const alloc = std.testing.allocator;
    for (integer_ids) |id| {
        errdefer std.debug.print("parameter 0x{x}\n", .{id});
        var buf = std.ArrayList(u8).empty;
        defer buf.deinit(alloc);
        const value = try std.mem.concat(alloc, u8, &.{ validInteger(id), &.{0} });
        defer alloc.free(value);
        try appendParam(&buf, alloc, id, value);
        try std.testing.expectError(error.InvalidParameter, transport_params.TransportParameters.decode(buf.items, alloc));
    }
}

test "transport parameters: nothing follows the token of a preferred address" {
    const alloc = std.testing.allocator;
    const address = [_]u8{ 192, 0, 2, 1, 1, 187 } ++ [_]u8{0} ** 18 ++ [_]u8{ 1, 9 } ++ [_]u8{7} ** 16;
    for ([_][]const u8{ &address, &(address ++ [_]u8{0}) }, [_]bool{ true, false }) |value, valid| {
        var buf = std.ArrayList(u8).empty;
        defer buf.deinit(alloc);
        try appendParam(&buf, alloc, 0x0d, value);
        const result = transport_params.TransportParameters.decode(buf.items, alloc);
        if (valid) {
            var decoded = try result;
            decoded.deinit(alloc);
        } else {
            try std.testing.expectError(error.InvalidParameter, result);
        }
    }
}
