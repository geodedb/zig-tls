// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Which handshake message the peer may send next (RFC 8446 App. A).
//!
//! Pure module: no allocation and no Context. Context asks `permits` before a
//! message touches the transcript or a handler, and calls `advance` with what
//! the handler established once it has succeeded.
//!
//! The order is a security property. Chain, name and signature checks run
//! inside the CertificateVerify handler, so a peer allowed to omit that
//! message would skip them all: its Finished MAC proves key exchange, not
//! identity.

const std = @import("std");
const handshake_state = @import("../handshake_state.zig");
const messages = @import("../messages.zig");
const types = @import("../types.zig");

const EncryptionLevel = handshake_state.EncryptionLevel;

/// Inbound handshake messages. HelloRetryRequest shares ServerHello's wire
/// type but is a separate step.
pub const Message = enum {
    client_hello,
    server_hello,
    hello_retry_request,
    encrypted_extensions,
    certificate_request,
    certificate,
    certificate_verify,
    finished,
    new_session_ticket,
    key_update,

    pub fn from(typ: messages.HsType, is_hello_retry_request: bool) Message {
        return switch (typ) {
            .client_hello => .client_hello,
            .server_hello => if (is_hello_retry_request) .hello_retry_request else .server_hello,
            .encrypted_extensions => .encrypted_extensions,
            .certificate_request => .certificate_request,
            .certificate => .certificate,
            .certificate_verify => .certificate_verify,
            .finished => .finished,
            .new_session_ticket => .new_session_ticket,
            .key_update => .key_update,
        };
    }

    /// The only encryption level the message may arrive at in `state`.
    fn level(self: Message, state: State) EncryptionLevel {
        if (state == .client_connected or state == .server_connected) return .Application;
        return switch (self) {
            .client_hello, .server_hello, .hello_retry_request => .Initial,
            .encrypted_extensions, .certificate_request, .certificate, .certificate_verify, .finished => .Handshake,
            .new_session_ticket, .key_update => .Application,
        };
    }
};

/// What this endpoint is waiting for.
pub const State = enum {
    client_wait_server_hello,
    /// A HelloRetryRequest was received; only one is allowed.
    client_wait_server_hello_after_retry,
    client_wait_encrypted_extensions,
    /// As above, with a PSK selected: no certificate messages follow.
    client_wait_encrypted_extensions_psk,
    client_wait_certificate_or_request,
    client_wait_certificate,
    client_wait_certificate_verify,
    client_wait_finished,
    client_connected,

    server_wait_client_hello,
    /// A HelloRetryRequest was sent.
    server_wait_client_hello_after_retry,
    /// A CertificateRequest was sent.
    server_wait_certificate,
    server_wait_certificate_verify,
    server_wait_finished,
    server_connected,

    pub fn initial(role: types.Role) State {
        return switch (role) {
            .Client => .client_wait_server_hello,
            .Server => .server_wait_client_hello,
        };
    }
};

/// What handling the current message established. Taken from validated
/// results, never from what was merely offered.
pub const Facts = struct {
    /// ServerHello: the server selected our PSK.
    psk_selected: bool = false,
    /// ClientHello: we answered with a HelloRetryRequest.
    retry_sent: bool = false,
    /// ClientHello: our flight contained a CertificateRequest.
    certificate_requested: bool = false,
    /// Client Certificate: it carried no certificate.
    certificate_empty: bool = false,
};

/// The level at which the peer sends its next message in `state`. It has left
/// every lower level behind.
pub fn receiveLevel(state: State) EncryptionLevel {
    return switch (state) {
        .client_wait_server_hello,
        .client_wait_server_hello_after_retry,
        .server_wait_client_hello,
        .server_wait_client_hello_after_retry,
        => .Initial,
        .client_wait_encrypted_extensions,
        .client_wait_encrypted_extensions_psk,
        .client_wait_certificate_or_request,
        .client_wait_certificate,
        .client_wait_certificate_verify,
        .client_wait_finished,
        .server_wait_certificate,
        .server_wait_certificate_verify,
        .server_wait_finished,
        => .Handshake,
        .client_connected, .server_connected => .Application,
    };
}

/// Whether the peer protects what follows `message` with other keys, so that
/// `message` must be the last one under the old keys (RFC 8446 §5.1). After a
/// ClientHello that is answered with a retry the keys stay, but the client has
/// to wait for the answer and may not send anything either.
pub fn changesKeys(message: Message) bool {
    return switch (message) {
        .client_hello, .server_hello, .finished, .key_update => true,
        .hello_retry_request,
        .encrypted_extensions,
        .certificate_request,
        .certificate,
        .certificate_verify,
        .new_session_ticket,
        => false,
    };
}

/// Whether `message` is legal now. `post_handshake_auth` is the client's
/// Config.post_handshake_auth.
pub fn permits(state: State, message: Message, level: EncryptionLevel, post_handshake_auth: bool) bool {
    if (level != message.level(state)) return false;
    if (state == .client_connected and message == .certificate_request and !post_handshake_auth) return false;
    return advance(state, message, .{}) != null;
}

/// The state after `message`, or null if `state` does not allow it.
pub fn advance(state: State, message: Message, facts: Facts) ?State {
    return switch (state) {
        .client_wait_server_hello => switch (message) {
            .hello_retry_request => .client_wait_server_hello_after_retry,
            .server_hello => afterServerHello(facts),
            else => null,
        },
        .client_wait_server_hello_after_retry => switch (message) {
            .server_hello => afterServerHello(facts),
            else => null,
        },
        .client_wait_encrypted_extensions => switch (message) {
            .encrypted_extensions => .client_wait_certificate_or_request,
            else => null,
        },
        .client_wait_encrypted_extensions_psk => switch (message) {
            .encrypted_extensions => .client_wait_finished,
            else => null,
        },
        .client_wait_certificate_or_request => switch (message) {
            .certificate_request => .client_wait_certificate,
            .certificate => .client_wait_certificate_verify,
            else => null,
        },
        .client_wait_certificate => switch (message) {
            .certificate => .client_wait_certificate_verify,
            else => null,
        },
        .client_wait_certificate_verify => switch (message) {
            .certificate_verify => .client_wait_finished,
            else => null,
        },
        .client_wait_finished => switch (message) {
            .finished => .client_connected,
            else => null,
        },
        .client_connected => switch (message) {
            .new_session_ticket, .key_update, .certificate_request => .client_connected,
            else => null,
        },
        .server_wait_client_hello => switch (message) {
            .client_hello => if (facts.retry_sent) .server_wait_client_hello_after_retry else afterClientHello(facts),
            else => null,
        },
        .server_wait_client_hello_after_retry => switch (message) {
            .client_hello => afterClientHello(facts),
            else => null,
        },
        .server_wait_certificate => switch (message) {
            .certificate => if (facts.certificate_empty) .server_wait_finished else .server_wait_certificate_verify,
            else => null,
        },
        .server_wait_certificate_verify => switch (message) {
            .certificate_verify => .server_wait_finished,
            else => null,
        },
        .server_wait_finished => switch (message) {
            .finished => .server_connected,
            else => null,
        },
        .server_connected => switch (message) {
            .key_update => .server_connected,
            else => null,
        },
    };
}

fn afterServerHello(facts: Facts) State {
    return if (facts.psk_selected) .client_wait_encrypted_extensions_psk else .client_wait_encrypted_extensions;
}

fn afterClientHello(facts: Facts) State {
    return if (facts.certificate_requested) .server_wait_certificate else .server_wait_finished;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "peer_flight: every (state, message, level, post_handshake_auth) outside the legal set is refused" {
    const Legal = struct { State, Message, EncryptionLevel };
    // RFC 8446 App. A.1 (client) and A.2 (server). Written out rather than
    // derived, so that it checks the table instead of repeating it.
    const legal = [_]Legal{
        .{ .client_wait_server_hello, .hello_retry_request, .Initial },
        .{ .client_wait_server_hello, .server_hello, .Initial },
        .{ .client_wait_server_hello_after_retry, .server_hello, .Initial },
        .{ .client_wait_encrypted_extensions, .encrypted_extensions, .Handshake },
        .{ .client_wait_encrypted_extensions_psk, .encrypted_extensions, .Handshake },
        .{ .client_wait_certificate_or_request, .certificate_request, .Handshake },
        .{ .client_wait_certificate_or_request, .certificate, .Handshake },
        .{ .client_wait_certificate, .certificate, .Handshake },
        .{ .client_wait_certificate_verify, .certificate_verify, .Handshake },
        .{ .client_wait_finished, .finished, .Handshake },
        .{ .client_connected, .new_session_ticket, .Application },
        .{ .client_connected, .key_update, .Application },
        .{ .server_wait_client_hello, .client_hello, .Initial },
        .{ .server_wait_client_hello_after_retry, .client_hello, .Initial },
        .{ .server_wait_certificate, .certificate, .Handshake },
        .{ .server_wait_certificate_verify, .certificate_verify, .Handshake },
        .{ .server_wait_finished, .finished, .Handshake },
        .{ .server_connected, .key_update, .Application },
    };
    for (std.enums.values(State)) |state| {
        for (std.enums.values(Message)) |message| {
            for (std.enums.values(EncryptionLevel)) |level| {
                for ([_]bool{ false, true }) |post_handshake_auth| {
                    var expected = post_handshake_auth and state == .client_connected and
                        message == .certificate_request and level == .Application;
                    for (legal) |entry| {
                        if (entry[0] == state and entry[1] == message and entry[2] == level) expected = true;
                    }
                    testing.expectEqual(expected, permits(state, message, level, post_handshake_auth)) catch |err| {
                        std.debug.print("state={t} message={t} level={t} pha={}\n", .{ state, message, level, post_handshake_auth });
                        return err;
                    };
                }
            }
        }
    }
}

test "peer_flight: handler facts choose the next state" {
    const Case = struct { State, Message, Facts, State };
    const cases = [_]Case{
        .{ .client_wait_server_hello, .hello_retry_request, .{}, .client_wait_server_hello_after_retry },
        .{ .client_wait_server_hello, .server_hello, .{}, .client_wait_encrypted_extensions },
        .{ .client_wait_server_hello, .server_hello, .{ .psk_selected = true }, .client_wait_encrypted_extensions_psk },
        .{ .client_wait_server_hello_after_retry, .server_hello, .{}, .client_wait_encrypted_extensions },
        .{ .client_wait_server_hello_after_retry, .server_hello, .{ .psk_selected = true }, .client_wait_encrypted_extensions_psk },
        .{ .client_wait_encrypted_extensions, .encrypted_extensions, .{}, .client_wait_certificate_or_request },
        .{ .client_wait_encrypted_extensions_psk, .encrypted_extensions, .{}, .client_wait_finished },
        .{ .client_wait_certificate_or_request, .certificate_request, .{}, .client_wait_certificate },
        .{ .client_wait_certificate_or_request, .certificate, .{}, .client_wait_certificate_verify },
        .{ .client_wait_certificate, .certificate, .{}, .client_wait_certificate_verify },
        .{ .client_wait_certificate_verify, .certificate_verify, .{}, .client_wait_finished },
        .{ .client_wait_finished, .finished, .{}, .client_connected },
        .{ .client_connected, .key_update, .{}, .client_connected },
        .{ .server_wait_client_hello, .client_hello, .{ .retry_sent = true }, .server_wait_client_hello_after_retry },
        .{ .server_wait_client_hello, .client_hello, .{}, .server_wait_finished },
        .{ .server_wait_client_hello, .client_hello, .{ .certificate_requested = true }, .server_wait_certificate },
        .{ .server_wait_client_hello_after_retry, .client_hello, .{}, .server_wait_finished },
        .{ .server_wait_client_hello_after_retry, .client_hello, .{ .certificate_requested = true }, .server_wait_certificate },
        .{ .server_wait_certificate, .certificate, .{}, .server_wait_certificate_verify },
        .{ .server_wait_certificate, .certificate, .{ .certificate_empty = true }, .server_wait_finished },
        .{ .server_wait_certificate_verify, .certificate_verify, .{}, .server_wait_finished },
        .{ .server_wait_finished, .finished, .{}, .server_connected },
        .{ .server_connected, .key_update, .{}, .server_connected },
    };
    for (cases) |case| try testing.expectEqual(@as(?State, case[3]), advance(case[0], case[1], case[2]));
}
