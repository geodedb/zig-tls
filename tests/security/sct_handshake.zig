// SPDX-License-Identifier: Apache-2.0
//! Config.trusted_ct_logs: SCT signatures checked in real handshakes
//! (RFC 6962 §3.3, §5.2). Fixtures: tests/test_certs/gen_sct_handshake.py.
//!
//! The fixture leaf always carries a valid embedded SCT from the trusted log.
//! Embedded SCTs are not supported, so it must never help.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const sct = @import("sct");
const certs = @import("test_certs");
const fixtures = @import("auth_fixtures.zig");
const hostile = @import("hostile_peer.zig");

const Peer = struct {
    tls: ?[]const u8 = null,
    ocsp: ?[]const u8 = null,
    /// Signs the CertificateVerify.
    key: []const u8 = certs.sct_hs_leaf_key,
};

/// The SCTs the last on_sct_list call received.
var seen: ?usize = null;

fn count(list: []const sct.SignedCertificateTimestamp) anyerror!void {
    seen = list.len;
}

fn requireTwo(list: []const sct.SignedCertificateTimestamp) anyerror!void {
    if (list.len < 2) return error.TooFewScts;
}

fn trustedLog() sct.LogKey {
    var log: sct.LogKey = .{ .log_id = undefined, .spki_der = certs.sct_hs_log_spki };
    std.crypto.hash.sha2.Sha256.hash(log.spki_der, &log.log_id, .{});
    return log;
}

fn clientConfig(logs: ?[]const sct.LogKey, require: bool) tls13.Config {
    var config = fixtures.clientConfig();
    config.server_name = "sct-hs.example.com";
    config.trusted_ca_der = &.{certs.sct_hs_ca};
    config.trusted_ct_logs = logs;
    config.require_scts = require;
    return config;
}

/// Handshake with a server that delivers its SCTs as `peer` says.
fn connect(config: tls13.Config, peer: Peer) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var client = try tls13.Context.init(config, .{});
    defer client.deinit();
    try client.startClientHandshake();

    const entries = [_]tls13_full.CertificateEntryData{
        .{ .cert = certs.sct_hs_leaf, .ocsp_response = peer.ocsp, .sct_list = peer.tls },
    };
    var server = hostile.Server.init(arena);
    try client.processCrypto(.Initial, try server.serverHello(try fixtures.poll(arena, &client, .Initial), null));
    try server.encryptedExtensions();
    try server.flight.send(.certificate, try tls13_full.buildCertificate(arena, &.{}, &entries));
    try server.certificateVerify(peer.key);
    try server.flight.finished();
    try client.processCrypto(.Handshake, try server.flight.take());
    try testing.expect(client.handshakeComplete());
}

/// Require an SCT from the trusted log.
fn requireVerified(peer: Peer) !void {
    const logs = [_]sct.LogKey{trustedLog()};
    return connect(clientConfig(&logs, true), peer);
}

test "trusted_ct_logs: one SCT that verifies is enough, from either source" {
    try requireVerified(.{ .tls = certs.sct_hs_good });
    try requireVerified(.{ .tls = certs.sct_hs_mixed });
    try requireVerified(.{ .ocsp = certs.sct_hs_ocsp_good });
    try requireVerified(.{ .tls = certs.sct_hs_forged, .ocsp = certs.sct_hs_ocsp_good });
    try requireVerified(.{ .tls = certs.sct_hs_good, .ocsp = certs.sct_hs_ocsp_none });
}

test "trusted_ct_logs: an SCT that does not verify does not count" {
    inline for (.{
        certs.sct_hs_forged,
        certs.sct_hs_unknown,
        certs.sct_hs_future,
        certs.sct_hs_other_cert,
        certs.sct_hs_embedded, // signed for the precertificate
    }) |list| {
        try testing.expectError(error.SctVerificationFailed, requireVerified(.{ .tls = list }));
    }
    try testing.expectError(error.SctVerificationFailed, requireVerified(.{ .ocsp = certs.sct_hs_ocsp_forged }));
}

test "trusted_ct_logs: no log is trusted when the list is empty" {
    try testing.expectError(
        error.SctVerificationFailed,
        connect(clientConfig(&.{}, true), .{ .tls = certs.sct_hs_good }),
    );
}

test "trusted_ct_logs: an embedded SCT alone does not count" {
    try testing.expectError(error.MissingSctList, requireVerified(.{}));
    try testing.expectError(error.MissingSctList, requireVerified(.{ .ocsp = certs.sct_hs_ocsp_none }));
}

test "trusted_ct_logs: a malformed list ends the handshake" {
    try testing.expectError(error.SctParsingFailed, requireVerified(.{ .tls = "junk" }));
    // The good OCSP list does not make up for it.
    try testing.expectError(error.SctParsingFailed, requireVerified(.{ .tls = "junk", .ocsp = certs.sct_hs_ocsp_good }));
}

test "trusted_ct_logs: on_sct_list receives only the SCTs that verified" {
    const logs = [_]sct.LogKey{trustedLog()};
    var config = clientConfig(&logs, false);
    config.on_sct_list = count;
    inline for (.{
        .{ Peer{ .tls = certs.sct_hs_mixed }, 1 },
        .{ Peer{ .tls = certs.sct_hs_mixed, .ocsp = certs.sct_hs_ocsp_good }, 2 },
        .{ Peer{ .tls = certs.sct_hs_forged }, 0 },
        .{ Peer{}, null },
    }) |case| {
        seen = null;
        try connect(config, case[0]);
        try testing.expectEqual(@as(?usize, case[1]), seen);
    }
    config.on_sct_list = requireTwo;
    try testing.expectError(error.SctCallbackRejected, connect(config, .{ .tls = certs.sct_hs_mixed }));
}

test "trusted_ct_logs: null leaves require_scts a presence check" {
    var config = clientConfig(null, true);
    config.on_sct_list = count;
    seen = null;
    try connect(config, .{ .tls = certs.sct_hs_forged });
    try testing.expectEqual(@as(?usize, 1), seen);
    // SCTs in the OCSP response are not looked at. require_ocsp asks for it.
    config.require_ocsp = true;
    try testing.expectError(error.MissingSctList, connect(config, .{ .ocsp = certs.sct_hs_ocsp_good }));
}

/// `response`, a DER OCSPResponse without certificates, with `certificates`.
fn withCertificates(arena: std.mem.Allocator, response: []const u8, certificates: []const u8) ![]const u8 {
    const added = certificates.len + 8;
    const out = try std.mem.concat(arena, u8, &.{ response, "\xA0\x82\x00\x00\x30\x82\x00\x00", certificates });
    std.mem.writeInt(u16, out[response.len + 2 ..][0..2], @intCast(certificates.len + 4), .big);
    std.mem.writeInt(u16, out[response.len + 6 ..][0..2], @intCast(certificates.len), .big);
    // OCSPResponse, [0], ResponseBytes, OCTET STRING, BasicOCSPResponse: each
    // is the last element of the one before it.
    var pos: usize = 0;
    for (0..5) |depth| {
        while (true) {
            if (response[pos + 1] != 0x82) {
                pos += 2 + @as(usize, response[pos + 1]); // a short element before the last
                continue;
            }
            const length = std.mem.readInt(u16, response[pos + 2 ..][0..2], .big);
            if (pos + 4 + length != response.len) return error.TestUnexpectedResponse;
            std.mem.writeInt(u16, out[pos + 2 ..][0..2], @intCast(length + added), .big);
            break;
        }
        if (depth < 4) pos += 4;
    }
    return out;
}

test "out of memory while checking a staple or an SCT list is reported as such" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    // Parsing the leaf, which may not sign, needs memory. The CA signed.
    const staple = try withCertificates(arena_state.allocator(), certs.sct_hs_ocsp_good, certs.sct_hs_leaf ++ certs.sct_hs_ca);
    const logs = [_]sct.LogKey{trustedLog()};
    for ([_]?[]const sct.LogKey{ null, &logs }) |trusted| {
        var index: usize = 0;
        while (true) : (index += 1) {
            errdefer std.debug.print("trusted logs={} allocation {d}\n", .{ trusted != null, index });
            var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = index });
            var config = clientConfig(trusted, true);
            config.require_ocsp = true;
            config.allocator = failing.allocator();
            const result = connect(config, .{ .tls = certs.sct_hs_good, .ocsp = staple });
            if (!failing.has_induced_failure) {
                try result;
                break;
            }
            try testing.expectError(error.OutOfMemory, result);
        }
    }
}

test "SEC-161: a flight costs at most 16 SCT signature checks" {
    const logs = [_]sct.LogKey{trustedLog()};
    var config = clientConfig(&logs, false);
    config.on_sct_list = count;
    try connect(config, .{ .tls = certs.sct_hs_good ** 40 });
    try testing.expectEqual(@as(?usize, 16), seen);
    // Both lists share the limit.
    try connect(config, .{ .tls = certs.sct_hs_good ** 15, .ocsp = certs.sct_hs_ocsp_good });
    try testing.expectEqual(@as(?usize, 16), seen);
    try connect(config, .{ .tls = certs.sct_hs_good ** 16, .ocsp = certs.sct_hs_ocsp_good });
    try testing.expectEqual(@as(?usize, 16), seen);

    // Failed checks count too. SCTs of unknown logs need no check.
    try requireVerified(.{ .tls = certs.sct_hs_forged ** 15 ++ certs.sct_hs_good });
    try testing.expectError(error.SctVerificationFailed, requireVerified(.{ .tls = certs.sct_hs_forged ** 16 ++ certs.sct_hs_good }));
    try requireVerified(.{ .tls = certs.sct_hs_unknown ** 100 ++ certs.sct_hs_good });
}

test "SEC-161: nothing the server staples is checked before its CertificateVerify" {
    const logs = [_]sct.LogKey{trustedLog()};
    var config = clientConfig(&logs, true);
    config.on_sct_list = count;
    seen = null;
    for ([_]Peer{
        .{ .tls = certs.sct_hs_good, .key = certs.ed25519_key },
        .{ .tls = "junk", .key = certs.ed25519_key },
        .{ .ocsp = "junk", .key = certs.ed25519_key },
    }) |peer| {
        try testing.expectError(error.InvalidSignature, connect(config, peer));
    }
    try testing.expectEqual(@as(?usize, null), seen);
}
