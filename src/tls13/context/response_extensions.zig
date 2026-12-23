// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! RFC 8446 §4.2: a message that answers may carry only extensions that were
//! asked for. Anything else ends the handshake: with illegal_parameter if we know
//! the extension and it does not belong into that message, or else with
//! unsupported_extension.
//!
//! Pure module: no allocation and no Context. Encoding errors are left to the
//! parser of the message. NewSessionTicket and CertificateRequest are no answers:
//! there, unknown extensions are ignored.

const std = @import("std");
const tls13_full = @import("tls13_full");
const HandshakeError = @import("../types.zig").HandshakeError;

pub const Type = tls13_full.ExtensionType;
pub const Set = std.EnumSet(Type);

pub const Message = enum { server_hello, hello_retry_request, encrypted_extensions, certificate };

/// The table in RFC 8446 §4.2, and RFC 9001 §8.2.
fn belongsInto(message: Message) Set {
    return switch (message) {
        .server_hello => .initMany(&.{ .key_share, .pre_shared_key, .supported_versions }),
        .hello_retry_request => .initMany(&.{ .key_share, .cookie, .supported_versions }),
        .encrypted_extensions => .initMany(&.{
            .server_name,               .max_fragment_length,     .supported_groups,
            .use_srtp,                  .heartbeat,               .alpn,
            .client_certificate_type,   .server_certificate_type, .early_data,
            .quic_transport_parameters,
        }),
        .certificate => .initMany(&.{ .status_request, .signed_certificate_timestamp }),
    };
}

/// `extensions` is the content of the message's extension list, `allowed` what
/// was asked for.
pub fn check(message: Message, extensions: []const u8, allowed: Set) HandshakeError!void {
    var pos: usize = 0;
    while (extensions.len - pos >= 4) {
        const kind = std.enums.fromInt(Type, tls13_full.readU16(extensions[pos..][0..2]));
        const len: usize = tls13_full.readU16(extensions[pos + 2 ..][0..2]);
        pos += 4;
        if (len > extensions.len - pos) return;
        pos += len;
        const known = kind orelse return HandshakeError.UnsolicitedExtension;
        if (allowed.contains(known)) continue;
        return if (belongsInto(message).contains(known)) HandshakeError.UnsolicitedExtension else HandshakeError.ForbiddenExtension;
    }
}

/// `check` for a ServerHello or HelloRetryRequest that was parsed already. Its
/// session id is empty, like ours.
pub fn checkServerHello(message: Message, body: []const u8) HandshakeError!void {
    const list = 2 + 32 + 1 + 2 + 1 + 2;
    if (body.len < list) return;
    // Whether we offered the PSK is checked where it is selected.
    return check(message, body[list..], belongsInto(message));
}

/// `check` for every certificate of a Certificate message.
pub fn checkCertificate(body: []const u8, allowed: Set) HandshakeError!void {
    if (body.len < 1 or body.len - 1 < @as(usize, body[0]) + 3) return;
    const list = body[1 + @as(usize, body[0]) + 3 ..];
    var pos: usize = 0;
    while (list.len - pos >= 3) {
        const cert_len: usize = tls13_full.readU24(list[pos..][0..3]);
        pos += 3;
        if (cert_len + 2 > list.len - pos) return;
        pos += cert_len;
        const len: usize = tls13_full.readU16(list[pos..][0..2]);
        pos += 2;
        if (len > list.len - pos) return;
        try check(.certificate, list[pos..][0..len], allowed);
        pos += len;
    }
}

test "malformed lists are left to the parser" {
    for ([_][]const u8{ &.{}, &.{0}, &.{ 0, 5, 0, 1 }, &.{ 0xfe, 0xed, 0xff, 0xff, 1 } }) |bytes| {
        try check(.certificate, bytes, .initEmpty());
        try checkServerHello(.server_hello, bytes);
        try checkCertificate(bytes, .initEmpty());
    }
    try checkCertificate(&.{ 255, 0, 0, 0 }, .initEmpty());
    try checkCertificate(&.{ 0, 0, 0, 9, 0xff, 0xff, 0xff, 1 }, .initEmpty());
}
