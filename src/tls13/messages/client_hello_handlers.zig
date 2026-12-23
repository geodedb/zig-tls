// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! QUAL-339: Table-driven extension dispatch for ClientHello parse/build.
//!
//! Each entry in `HANDLERS` binds an `ExtensionType` to a (parse, build)
//! function pair. The outer loop in `parseClientHello` / `buildClientHello`
//! iterates this table once; per-extension concerns live in the handler
//! functions.
//!
//! ## Security invariants preserved at OUTER (non-handler) scope
//!
//! - **SEC-054 errdefer**: cleanup of partially-allocated extension slices
//!   happens at the outer parse loop. Handlers only populate fields on
//!   `ctx.ch`; on error they propagate `!void` and the outer `errdefer`
//!   block performs the cleanup. Handler functions MUST NOT introduce
//!   their own `errdefer` blocks that could double-free.
//!
//! - **SEC-057 enum guard**: `std.enums.fromInt` rejects peer-chosen
//!   extension tags before the outer dispatch. Any in-handler decoding of
//!   nested enum tags (e.g. `SignatureScheme`, `NamedGroup`) MUST use the
//!   same `std.enums.fromInt(E, raw) orelse ...` pattern — never
//!   `@enumFromInt`, which panics on out-of-range discriminants.
//!
//! - **CWE-345 `psk_seen` ordering**: `pre_shared_key` MUST be the last
//!   extension in a ClientHello. The outer parse loop owns the `psk_seen`
//!   sentinel, checks it before dispatching any non-PSK handler, and
//!   assigns it immediately after `pre_shared_key` parses successfully.
//!   Handlers never read or write `psk_seen`.
//!
//! - **Build-side ordering**: `pre_shared_key` MUST be the LAST entry in
//!   the `HANDLERS` table so that `buildClientHello`'s ordered iteration
//!   emits it last on the wire.

const std = @import("std");
const client_hello = @import("client_hello.zig");
const core_types = @import("core_types.zig");
const helpers = @import("helpers.zig");

pub const ExtensionType = core_types.ExtensionType;
pub const ClientHello = client_hello.ClientHello;
pub const ClientHelloParams = client_hello.ClientHelloParams;
pub const KeyShareEntry = client_hello.KeyShareEntry;
pub const PreSharedKey = client_hello.PreSharedKey;
pub const PskIdentity = client_hello.PskIdentity;

/// State threaded through each per-extension parser.
///
/// The outer loop owns `ch` and `alloc`. Handlers only populate fields on
/// `ctx.ch` and never own or free anything on error — the outer-loop
/// `errdefer` (SEC-054) handles cleanup.
pub const ParseCtx = struct {
    ch: *ClientHello,
    alloc: std.mem.Allocator,
    preferred_group: core_types.NamedGroup = .x25519,
};

/// State threaded through each per-extension builder.
///
/// `params` carries the source of truth for which extensions to emit; the
/// build handler consults the corresponding field (e.g. `params.alpn_protocols`)
/// and silently skips emission when the field is null/empty.
///
/// `psk_binder_offset`, `psk_binder_len`, `psk_binders_tail_len` are populated
/// in place by the `pre_shared_key` build handler so the outer loop can
/// propagate the binder metadata into `ClientHelloResult` without the handler
/// needing to return a tuple.
pub const BuildCtx = struct {
    params: *const ClientHelloParams,
    psk_binder_offset: ?usize = null,
    psk_binder_len: u8 = 0,
    psk_binders_tail_len: usize = 0,
};

/// One row in the table-driven dispatch.
pub const ExtHandler = struct {
    tag: ExtensionType,
    /// Parse the body of one extension (extension-data bytes, already
    /// length-bounded by the outer loop). Handlers MUST NOT own cleanup
    /// responsibility on error — propagate via `!void` and let the outer
    /// loop's errdefer handle it.
    parse: *const fn (ctx: *ParseCtx, data: []const u8) anyerror!void,
    /// Append this extension's wire-format bytes (including its 4-byte
    /// header: u16 tag + u16 length) to `out`. Skip emission entirely if
    /// the extension is not present in `ctx.params`.
    build: *const fn (ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void,
};

/// The non-empty list, prefixed by its 16-bit length, that is all of `data`.
fn listBody(data: []const u8) error{MalformedExtensions}![]const u8 {
    if (data.len <= 2 or helpers.readU16(data[0..2]) != data.len - 2) return error.MalformedExtensions;
    return data[2..];
}

// ============================================================================
// server_name (RFC 6066 §3) — SNI hostname
// ============================================================================

fn parseServerName(ctx: *ParseCtx, data: []const u8) anyerror!void {
    const names = try listBody(data);
    var pos: usize = 0;
    while (pos < names.len) {
        // Every name type starts with a 16-bit length (RFC 6066 §3), so an
        // unknown one can be skipped but not have a wrong length.
        if (names.len - pos < 3) return error.MalformedExtensions;
        const name_type = names[pos];
        const name_len: usize = helpers.readU16(names[pos + 1 ..][0..2]);
        pos += 3;
        if (name_len > names.len - pos) return error.MalformedExtensions;
        const name = names[pos..][0..name_len];
        pos += name_len;
        if (name_type != 0) continue; // not a host_name
        // HostName<1..2^16-1>, and at most one name of each type.
        if (name.len == 0 or ctx.ch.server_name != null) return error.MalformedExtensions;
        ctx.ch.server_name = name;
    }
}

/// The host name to send as SNI, or null when none may be sent: RFC 6066 §3
/// carries a DNS host name without its trailing dot; "Literal IPv4 and IPv6
/// addresses are not permitted in HostName".
pub fn sniHostName(server_name: ?[]const u8) ?[]const u8 {
    var name = server_name orelse return null;
    if (name.len > 0 and name[name.len - 1] == '.') name = name[0 .. name.len - 1];
    if (name.len == 0 or name.len > 255) return null;
    if (std.mem.indexOfScalar(u8, name, ':') != null) return null; // IPv6 literal (bracketed or not)
    if (std.Io.net.Ip4Address.parse(name, 0)) |_| return null else |_| {}
    return name;
}

/// SONNY-7881: emit server_name (RFC 6066 §3) for the configured host. It
/// used to be a no-op, so a server choosing its certificate by SNI served
/// its default one and every real-registry handshake failed validation.
fn buildServerName(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const name = sniHostName(ctx.params.server_name) orelse return;
    const name_len: u16 = @intCast(name.len);
    const list_len: u16 = name_len + 3; // name_type(1) + HostName length(2) + name
    const ext_len: u16 = list_len + 2;
    try out.appendSlice(alloc, &.{
        0x00,                    0x00, // extension_type server_name
        @intCast(ext_len >> 8),  @intCast(ext_len & 0xff),
        @intCast(list_len >> 8), @intCast(list_len & 0xff),
        0x00, // host_name
        @intCast(name_len >> 8),
        @intCast(name_len & 0xff),
    });
    try out.appendSlice(alloc, name);
}

// ============================================================================
// supported_groups (RFC 8446 §4.2.7) — Named groups for ECDHE/FFDHE
// ============================================================================

fn parseSupportedGroups(ctx: *ParseCtx, data: []const u8) anyerror!void {
    if (data.len < 2) return error.TooShort;
    const groups_len: usize = helpers.readU16(data[0..2]);
    if (groups_len == 0 or groups_len % 2 != 0 or 2 + groups_len != data.len)
        return error.MalformedExtensions;
    var groups = try std.ArrayList(core_types.NamedGroup).initCapacity(ctx.alloc, 4);
    defer groups.deinit(ctx.alloc);
    var pos: usize = 2;
    while (pos < data.len) : (pos += 2) {
        if (std.enums.fromInt(core_types.NamedGroup, helpers.readU16(data[pos .. pos + 2]))) |group|
            try groups.append(ctx.alloc, group);
    }
    if (groups.items.len > 0) ctx.ch.supported_groups = try groups.toOwnedSlice(ctx.alloc);
}

fn buildSupportedGroups(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    if (params.supported_groups.len == 0) return;

    const group_list_len: u16 = @intCast(params.supported_groups.len * 2);
    const group_ext_len: u16 = group_list_len + 2;
    try out.appendSlice(alloc, &.{
        0x00,
        0x0a,
        @intCast(group_ext_len >> 8),
        @intCast(group_ext_len & 0xff),
        @intCast(group_list_len >> 8),
        @intCast(group_list_len & 0xff),
    });
    for (params.supported_groups) |group| {
        const gval: u16 = @intFromEnum(group);
        try out.appendSlice(alloc, &.{ @intCast(gval >> 8), @intCast(gval & 0xff) });
    }
}

// ============================================================================
// signature_algorithms (RFC 8446 §4.2.3)
// ============================================================================

fn parseSignatureAlgorithms(ctx: *ParseCtx, data: []const u8) anyerror!void {
    const list = try listBody(data);
    if (list.len % 2 != 0) return error.MalformedExtensions;
    var algs = try std.ArrayList(core_types.SignatureScheme).initCapacity(ctx.alloc, 8);
    defer algs.deinit(ctx.alloc);

    var pos: usize = 0;
    while (pos < list.len) : (pos += 2) {
        // SEC-057: Only accept values that are actual enum tags.
        // The prior 0x0401..0x080b range check admitted ~2034 values
        // not in the exhaustive SignatureScheme enum, causing
        // @enumFromInt to panic on malicious input.
        if (std.enums.fromInt(core_types.SignatureScheme, helpers.readU16(list[pos..][0..2]))) |scheme| {
            try algs.append(ctx.alloc, scheme);
        }
    }
    if (algs.items.len > 0) ctx.ch.signature_algorithms = try algs.toOwnedSlice(ctx.alloc);
}

fn buildSignatureAlgorithms(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    if (params.signature_algorithms.len == 0) return;

    const list_len: u16 = @intCast(params.signature_algorithms.len * 2);
    const ext_len: u16 = list_len + 2;
    try out.appendSlice(alloc, &.{
        0x00,
        0x0d,
        @intCast(ext_len >> 8),
        @intCast(ext_len & 0xff),
        @intCast(list_len >> 8),
        @intCast(list_len & 0xff),
    });
    for (params.signature_algorithms) |scheme| {
        const val: u16 = @intFromEnum(scheme);
        try out.appendSlice(alloc, &.{ @intCast(val >> 8), @intCast(val & 0xff) });
    }
}

// ============================================================================
// key_share (RFC 8446 §4.2.8) — ECDHE public key
// ============================================================================

fn parseKeyShare(ctx: *ParseCtx, data: []const u8) anyerror!void {
    if (data.len < 2) return error.TooShort;
    const shares_len: usize = helpers.readU16(data[0..2]);
    if (2 + shares_len != data.len) return error.MalformedExtensions;

    var pos: usize = 2;
    var first: ?KeyShareEntry = null;
    var preferred: ?KeyShareEntry = null;
    var seen = std.enums.EnumSet(core_types.NamedGroup).initEmpty();
    while (pos < data.len) {
        if (data.len - pos < 4) return error.TooShort;
        const group_raw = helpers.readU16(data[pos .. pos + 2]);
        const key_len: usize = helpers.readU16(data[pos + 2 .. pos + 4]);
        pos += 4;
        if (key_len == 0 or key_len > data.len - pos) return error.MalformedExtensions;
        const known = std.enums.fromInt(core_types.NamedGroup, group_raw);
        if (known) |group| {
            if (seen.contains(group)) return error.UnsupportedKeyShareGroup;
            seen.insert(group);
        }
        const entry = KeyShareEntry{
            .group = known orelse .secp256r1,
            .key_exchange = data[pos .. pos + key_len],
            .raw_group_code = group_raw,
        };
        if (first == null) first = entry;
        if (group_raw == @intFromEnum(ctx.preferred_group)) preferred = entry;
        pos += key_len;
    }
    // Validate the entire vector, including entries after a preferred share.
    ctx.ch.key_share = preferred orelse first;
    ctx.ch.key_share_empty = first == null;
}

fn buildKeyShare(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    const group_val: u16 = @intFromEnum(params.key_share_group);
    const key = params.key_share_bytes orelse &params.client_pub;
    if (key.len == 0 or key.len > std.math.maxInt(u16) - 6) return error.UnsupportedKeyShareGroup;
    const key_len: u16 = @intCast(key.len);
    const key_share_entry_len: u16 = 4 + key_len;
    const key_share_ext_len: u16 = key_share_entry_len + 2; // entries_list_len(2) + entry
    try out.appendSlice(alloc, &.{
        0x00,
        0x33,
        @intCast(key_share_ext_len >> 8),
        @intCast(key_share_ext_len & 0xff),
        @intCast(key_share_entry_len >> 8),
        @intCast(key_share_entry_len & 0xff),
        @intCast(group_val >> 8),
        @intCast(group_val & 0xff),
        @intCast(key_len >> 8),
        @intCast(key_len & 0xff),
    });
    try out.appendSlice(alloc, key);
}

// ============================================================================
// cookie (RFC 8446 §4.2.2) — HelloRetryRequest cookie echo
// ============================================================================

fn parseCookie(ctx: *ParseCtx, data: []const u8) anyerror!void {
    // RFC 8446 §4.2.2: ClientHello cookie ext_data carries a `Cookie`
    // struct (`opaque cookie<1..2^16-1>` — a 2-byte length prefix
    // followed by the cookie bytes). Borrow into the source body so
    // ClientHelloInfo.parse can later reslice it onto its `raw` copy.
    if (data.len < 2) return error.TooShort;
    const ck_len: usize = (@as(usize, data[0]) << 8) | data[1];
    if (2 + ck_len > data.len) return error.TooShort;
    ctx.ch.cookie = data[2 .. 2 + ck_len];
}

fn buildCookie(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    const ck = params.cookie orelse return;
    if (ck.len > std.math.maxInt(u16) - 2) return error.CookieTooLarge;
    // RFC 8446 §4.2.2 wire format: ext_type(2) | ext_data_len(2) | inner_len(2) | cookie_bytes.
    const inner_len: u16 = @intCast(ck.len);
    const ext_data_len: u16 = inner_len + 2;
    try out.appendSlice(alloc, &.{
        0x00,                        0x2c,
        @intCast(ext_data_len >> 8), @intCast(ext_data_len & 0xff),
        @intCast(inner_len >> 8),    @intCast(inner_len & 0xff),
    });
    try out.appendSlice(alloc, ck);
}

// ============================================================================
// alpn (RFC 7301) — Application-Layer Protocol Negotiation
// ============================================================================

/// How many ALPN names are kept. A name takes two bytes on the wire but a slice
/// in memory, and a real client offers a handful. Later names count as unknown.
const max_alpn_names = 64;

fn parseAlpn(ctx: *ParseCtx, data: []const u8) anyerror!void {
    const list = try listBody(data);
    var names = try std.ArrayList([]const u8).initCapacity(ctx.alloc, 4);
    defer names.deinit(ctx.alloc);

    var pos: usize = 0;
    while (pos < list.len) {
        const name_len: usize = list[pos];
        pos += 1;
        // RFC 7301 §3.1: "Empty strings MUST NOT be included".
        if (name_len == 0 or name_len > list.len - pos) return error.MalformedExtensions;
        if (names.items.len < max_alpn_names) try names.append(ctx.alloc, list[pos..][0..name_len]);
        pos += name_len;
    }
    ctx.ch.alpn_list = try names.toOwnedSlice(ctx.alloc);
}

fn buildAlpn(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    const alpn_list = params.alpn_protocols orelse return;
    if (alpn_list.len == 0) return;

    var names_len: usize = 0;
    for (alpn_list) |p| names_len += 1 + p.len;
    const list_len: u16 = @intCast(names_len);
    const ext_len: u16 = list_len + 2;
    try out.appendSlice(alloc, &.{
        0x00,
        0x10,
        @intCast(ext_len >> 8),
        @intCast(ext_len & 0xff),
        @intCast(list_len >> 8),
        @intCast(list_len & 0xff),
    });
    for (alpn_list) |p| {
        try out.append(alloc, @intCast(p.len));
        try out.appendSlice(alloc, p);
    }
}

// ============================================================================
// quic_transport_parameters (RFC 9001 §8.2)
// ============================================================================

fn parseQuicTransportParameters(ctx: *ParseCtx, data: []const u8) anyerror!void {
    ctx.ch.quic_transport_parameters = data;
}

fn buildQuicTransportParameters(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    const tp = params.quic_transport_parameters orelse return;
    const tp_len: u16 = @intCast(tp.len);
    try out.appendSlice(alloc, &.{ 0x00, 0x39, @intCast(tp_len >> 8), @intCast(tp_len & 0xff) });
    try out.appendSlice(alloc, tp);
}

// ============================================================================
// status_request (RFC 6066 §8), signed_certificate_timestamp (RFC 6962 §3.3.1)
// ============================================================================

/// This library's server has no staple or SCTs to send, so it does not need to
/// know that the client asked.
fn parseIgnored(ctx: *ParseCtx, data: []const u8) anyerror!void {
    _ = ctx;
    _ = data;
}

fn buildStatusRequest(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    if (!ctx.params.request_ocsp) return;
    // status_type ocsp(1), empty responder_id_list, empty request_extensions.
    try out.appendSlice(alloc, &.{ 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00 });
}

fn buildSignedCertificateTimestamp(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    if (!ctx.params.request_scts) return;
    try out.appendSlice(alloc, &.{ 0x00, 0x12, 0x00, 0x00 });
}

// ============================================================================
// early_data (RFC 8446 §4.2.10) — 0-RTT indication
// ============================================================================

fn parseEarlyData(ctx: *ParseCtx, data: []const u8) anyerror!void {
    _ = data;
    ctx.ch.early_data = true;
}

fn buildEarlyData(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    if (!params.include_early_data) return;
    try out.appendSlice(alloc, &.{ 0x00, 0x2a, 0x00, 0x00 });
}

// ============================================================================
// psk_key_exchange_modes (RFC 8446 §4.2.9)
// ============================================================================

fn parsePskKeyExchangeModes(ctx: *ParseCtx, data: []const u8) anyerror!void {
    ctx.ch.psk_key_exchange_modes = data;
}

fn buildPskKeyExchangeModes(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    if (!params.include_psk) return;
    // Current buildClientHello emits psk_dhe_ke(1) literal. Preserve
    // byte-identical output.
    try out.appendSlice(alloc, &.{ 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01 });
}

// ============================================================================
// pre_shared_key (RFC 8446 §4.2.11) — MUST be LAST in HANDLERS (CWE-345)
// ============================================================================

fn parsePreSharedKey(ctx: *ParseCtx, data: []const u8) anyerror!void {
    if (data.len < 2) return error.TooShort;
    const identities_len: usize = helpers.readU16(data[0..2]);
    if (identities_len + 2 > data.len) return error.TooShort;

    // Both lists are checked to the end; only the first entries are kept.
    const max_kept = PreSharedKey.max_psk_identities;
    var identities: [max_kept]PskIdentity = undefined;
    var identity_count: usize = 0;

    var id_pos: usize = 2;
    const identities_end = 2 + identities_len;
    while (id_pos < identities_end) {
        if (id_pos + 2 > identities_end) return error.TooShort;
        const identity_len: usize = helpers.readU16(data[id_pos .. id_pos + 2]);
        id_pos += 2;
        if (id_pos + identity_len > identities_end) return error.TooShort;
        const identity_bytes = data[id_pos .. id_pos + identity_len];
        id_pos += identity_len;
        if (id_pos + 4 > identities_end) return error.TooShort;
        const ticket_age = helpers.readU32(data[id_pos .. id_pos + 4]);
        id_pos += 4;
        if (identity_count < max_kept) identities[identity_count] = .{
            .identity = identity_bytes,
            .obfuscated_ticket_age = ticket_age,
        };
        identity_count += 1;
    }
    if (id_pos != identities_end) return error.TooShort;

    if (id_pos + 2 > data.len) return error.TooShort;
    const binders_len: usize = helpers.readU16(data[id_pos .. id_pos + 2]);
    id_pos += 2;
    // Nothing may follow the binders (RFC 8446 §4.2.11): they do not cover it.
    if (id_pos + binders_len != data.len) return error.TooShort;

    var binders: [max_kept][]const u8 = undefined;
    var binder_count: usize = 0;

    var binder_pos: usize = 0;
    while (binder_pos < binders_len) {
        const binder_len: usize = data[id_pos + binder_pos];
        binder_pos += 1;
        if (binder_pos + binder_len > binders_len) return error.TooShort;
        const binder_slice = data[id_pos + binder_pos .. id_pos + binder_pos + binder_len];
        binder_pos += binder_len;
        if (binder_count < max_kept) binders[binder_count] = binder_slice;
        binder_count += 1;
    }
    if (binder_pos != binders_len) return error.TooShort;

    // SEC-098 / RFC 8446 §4.2.11: identities and binders MUST be equal-length
    // lists. Downstream PSK selection (e.g. validatePskBinder) indexes binders
    // by the negotiated identity index, so a length mismatch here translates
    // to an out-of-bounds read post-handshake (CWE-345).
    if (identity_count != binder_count) return error.PskBinderMismatch;

    const kept = @min(identity_count, max_kept);
    const owned_identities = try ctx.alloc.dupe(PskIdentity, identities[0..kept]);
    errdefer ctx.alloc.free(owned_identities);
    // Not inside the literal below: a failure there could leave the field half
    // written, and the caller frees what the field holds.
    const owned_binders = try ctx.alloc.dupe([]const u8, binders[0..kept]);
    ctx.ch.pre_shared_key = PreSharedKey{
        .identities = owned_identities,
        .binders = owned_binders,
        .binders_len = binders_len,
    };
    // NOTE: the outer parse loop sets `psk_seen = true` immediately after
    // dispatch returns when `tag == .pre_shared_key` (CWE-345 sentinel stays
    // at outer scope; handlers never touch it).
}

fn buildPreSharedKey(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    const params = ctx.params;
    if (!params.include_psk) return;

    const identity = params.psk_identity orelse return error.MissingPskIdentity;
    const binder_len = params.psk_binder_len;
    if (binder_len == 0) return error.InvalidBinderLength;

    // pre_shared_key extension type
    try out.appendSlice(alloc, &.{ 0x00, 0x29 });

    const ext_data_start = out.items.len + 2; // after ext length field
    try out.appendSlice(alloc, &.{ 0x00, 0x00 }); // placeholder for ext length

    // Identities list: list_len(2) + identity_len(2) + identity + ticket_age(4)
    if (identity.len > std.math.maxInt(u16) - 6) return error.ClientHelloTooLarge;
    const identity_len: u16 = @intCast(identity.len);
    const identities_list_len: u16 = 2 + identity_len + 4;
    try out.appendSlice(alloc, &.{ @intCast(identities_list_len >> 8), @intCast(identities_list_len & 0xff) });
    try out.appendSlice(alloc, &.{ @intCast(identity_len >> 8), @intCast(identity_len & 0xff) });
    try out.appendSlice(alloc, identity);

    const ticket_age = params.psk_ticket_age;
    try out.appendSlice(alloc, &.{
        @intCast((ticket_age >> 24) & 0xff),
        @intCast((ticket_age >> 16) & 0xff),
        @intCast((ticket_age >> 8) & 0xff),
        @intCast(ticket_age & 0xff),
    });

    // Binders list: list_len(2) + binder_entry_len(1) + binder_data(binder_len)
    const binders_list_len: u16 = 1 + @as(u16, binder_len);
    try out.appendSlice(alloc, &.{ @intCast(binders_list_len >> 8), @intCast(binders_list_len & 0xff) });
    try out.append(alloc, binder_len);

    // Record binder placeholder position
    const binder_offset = out.items.len;

    // Write zero placeholder for binder
    const zeros = [_]u8{0} ** 64; // max digest length
    try out.appendSlice(alloc, zeros[0..binder_len]);

    // Patch PSK extension length
    const ext_data_len = out.items.len - ext_data_start;
    out.items[ext_data_start - 2] = @intCast((ext_data_len >> 8) & 0xff);
    out.items[ext_data_start - 1] = @intCast(ext_data_len & 0xff);

    // Propagate binder metadata back to the outer loop.
    ctx.psk_binder_offset = binder_offset;
    ctx.psk_binder_len = binder_len;
    ctx.psk_binders_tail_len = 2 + 1 + binder_len;
}

// ============================================================================
// supported_versions (RFC 8446 §4.2.1) — REQUIRED for TLS 1.3
// ============================================================================

fn parseSupportedVersions(ctx: *ParseCtx, data: []const u8) anyerror!void {
    // The current parser stores the raw payload slice; downstream code
    // treats the presence of the field as "client advertised TLS 1.3".
    ctx.ch.supported_versions = data;
}

fn buildSupportedVersions(ctx: *BuildCtx, out: *std.ArrayList(u8), alloc: std.mem.Allocator) anyerror!void {
    _ = ctx;
    // list_len=2 containing 0x0304 (TLS 1.3). Always emitted.
    try out.appendSlice(alloc, &.{ 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 });
}

// ============================================================================
// HANDLERS table
//
// Order constraint: `pre_shared_key` MUST appear LAST (CWE-345 build-side
// ordering per RFC 8446 §4.2.11). The outer build loop iterates this table
// in sequence and emits each extension's bytes.
// ============================================================================
pub const HANDLERS: []const ExtHandler = &.{
    // Build-order (RFC 8446 §4.2) authoritative:
    .{ .tag = .server_name, .parse = parseServerName, .build = buildServerName },
    .{ .tag = .supported_versions, .parse = parseSupportedVersions, .build = buildSupportedVersions },
    .{ .tag = .supported_groups, .parse = parseSupportedGroups, .build = buildSupportedGroups },
    .{ .tag = .signature_algorithms, .parse = parseSignatureAlgorithms, .build = buildSignatureAlgorithms },
    .{ .tag = .key_share, .parse = parseKeyShare, .build = buildKeyShare },
    .{ .tag = .cookie, .parse = parseCookie, .build = buildCookie },
    .{ .tag = .alpn, .parse = parseAlpn, .build = buildAlpn },
    .{ .tag = .quic_transport_parameters, .parse = parseQuicTransportParameters, .build = buildQuicTransportParameters },
    .{ .tag = .status_request, .parse = parseIgnored, .build = buildStatusRequest },
    .{ .tag = .signed_certificate_timestamp, .parse = parseIgnored, .build = buildSignedCertificateTimestamp },
    .{ .tag = .early_data, .parse = parseEarlyData, .build = buildEarlyData },
    .{ .tag = .psk_key_exchange_modes, .parse = parsePskKeyExchangeModes, .build = buildPskKeyExchangeModes },
    // CWE-345 / RFC 8446 §4.2.11: pre_shared_key MUST be last on the wire
    // and in this table.
    .{ .tag = .pre_shared_key, .parse = parsePreSharedKey, .build = buildPreSharedKey },
};
