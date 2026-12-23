// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros

//! Whether a server may accept 0-RTT with a given ticket (RFC 8446 §4.2.10,
//! §8.3).
//!
//! Pure module: no allocation and no Context. The PSK itself, its position in
//! the ClientHello and replay protection are checked by the caller. A refusal
//! only means 1-RTT.

const std = @import("std");
const tls13_full = @import("tls13_full");

/// RFC 8446 §4.6.1: servers MUST NOT use any value greater than 7 days.
pub const max_ticket_lifetime_ms: u64 = 7 * 24 * 60 * 60 * 1000;

/// How far the client's idea of the ticket age may be from the server's.
/// RFC 8446 §8.3: ten seconds suits clients on the Internet.
/// An anti-replay store has to remember a ClientHello for twice as long
/// (`zero_rtt.replay_period_ms`, compared with this in context.zig).
pub const age_tolerance_ms: u64 = 10_000;

/// What the server knows about a ticket it issued, besides the PSK.
pub const TicketInfo = struct {
    /// Suite of the connection the ticket was issued on.
    cipher_suite: tls13_full.CipherSuite,
    /// Protocol negotiated on that connection. Must stay valid until
    /// `processCrypto` returns.
    alpn: ?[]const u8 = null,
    /// ticket_age_add from the NewSessionTicket.
    age_add: u32,
    /// Time since the ticket was issued, by the server's clock.
    age_ms: u64,
    /// ticket_lifetime from the NewSessionTicket. An older ticket is not used
    /// at all; more than 7 days counts as 7 days.
    lifetime_ms: u64 = max_ticket_lifetime_ms,
    /// max_early_data_size from the ticket, or null for the server's
    /// configured limit. Zero means the ticket does not allow 0-RTT.
    max_early_data_size: ?u32 = null,

    /// Ticket age claimed by the client (§4.2.11.1).
    fn claimedAge(self: TicketInfo, obfuscated_ticket_age: u32) u32 {
        return obfuscated_ticket_age -% self.age_add;
    }

    /// Whether the ticket is past its lifetime by either side's clock.
    pub fn expired(self: TicketInfo, obfuscated_ticket_age: u32) bool {
        const lifetime = @min(self.lifetime_ms, max_ticket_lifetime_ms);
        return self.age_ms > lifetime or self.claimedAge(obfuscated_ticket_age) > lifetime;
    }
};

/// What became of 0-RTT on a connection.
pub const Status = enum {
    /// The client did not offer it.
    not_offered,
    /// Client only: offered, no answer from the server yet.
    offered,
    accepted,
    /// The client offered it and the server did not accept: early data was not
    /// delivered and the client has to send it again.
    rejected,
};

/// RFC 8446 §4.5: ends 0-RTT over TLS records. QUIC does not use it (RFC 9001
/// §8.3), so it is not part of `messages.HsType`.
pub const end_of_early_data = [_]u8{ 5, 0, 0, 0 };

pub const Refusal = enum { ticket_unknown, cipher_suite, alpn, ticket_age, not_allowed };

/// Why 0-RTT must be refused for `ticket`, or null if nothing speaks against
/// it. The other parameters are those of the new connection.
pub fn refusal(
    ticket: ?TicketInfo,
    obfuscated_ticket_age: u32,
    cipher_suite: tls13_full.CipherSuite,
    alpn: ?[]const u8,
) ?Refusal {
    const info = ticket orelse return .ticket_unknown;
    if (info.max_early_data_size) |size| if (size == 0) return .not_allowed;
    if (info.cipher_suite != cipher_suite) return .cipher_suite;
    if (!sameProtocol(info.alpn, alpn)) return .alpn;
    const claimed: u64 = info.claimedAge(obfuscated_ticket_age);
    const difference = if (claimed > info.age_ms) claimed - info.age_ms else info.age_ms - claimed;
    if (difference > age_tolerance_ms) return .ticket_age;
    return null;
}

fn sameProtocol(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}
