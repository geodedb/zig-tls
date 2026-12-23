// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2026 CodePros
//
//! SEC-083: seed corpora for the parsers that read a hostile peer's bytes.
//!
//! Each seed has an expected result. Each is then replayed cut off at every
//! length and with single bytes changed, where any result will do: a panic, an
//! out-of-bounds access or a leak fails the test.
//!
//! The seeds come from corpus/generate_seeds.sh. `std.testing.fuzz` is not
//! used, for the reason given in rsa_pss_verify.zig.

const std = @import("std");
const testing = std.testing;
const tls13 = @import("tls13");
const tls13_full = @import("tls13_full");
const x509 = @import("x509");
const ocsp = @import("ocsp");
const sct = @import("sct");
const test_certs = @import("test_certs");

const Parser = fn ([]const u8) anyerror!void;

/// Inside the validity of the OCSP fixtures (tests/test_certs/gen_ocsp.sh).
const ocsp_now: i64 = 1812585600;

const masks = [_]u8{ 0x01, 0x80, 0xff };

fn replay(comptime parser: Parser, seed: []const u8, expected: ?anyerror) !void {
    if (expected) |err| {
        try testing.expectError(err, parser(seed));
    } else try parser(seed);

    for (0..seed.len) |len| try tolerate(parser(seed[0..len]));

    const changed = try testing.allocator.dupe(u8, seed);
    defer testing.allocator.free(changed);
    for (changed) |*byte| {
        const original = byte.*;
        defer byte.* = original;
        for (masks) |mask| {
            byte.* = original ^ mask;
            try tolerate(parser(changed));
        }
    }
}

/// Malformed input may be refused with any error but a resource failure.
fn tolerate(result: anyerror!void) !void {
    result catch |err| if (err == error.OutOfMemory) return err;
}

fn serverHello(bytes: []const u8) anyerror!void {
    var ctx = try tls13.Context.init(.{
        .allocator = testing.allocator,
        .role = .Client,
        .supported_cipher_suites = &.{.TLS_AES_128_GCM_SHA256},
        .supported_groups = &.{.x25519},
        .supported_signature_schemes = &.{.ed25519},
        .quic_transport_parameters = &.{ 0x00, 0x01 },
        .server_name = "test.example.com",
    }, .{});
    defer ctx.deinit();
    try ctx.startClientHandshake();
    try ctx.processCrypto(.Initial, bytes);
}

fn clientHello(bytes: []const u8) anyerror!void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    _ = try tls13_full.parseClientHello(arena.allocator(), bytes);
}

fn encryptedExtensions(bytes: []const u8) anyerror!void {
    _ = try tls13_full.parseEncryptedExtensions(bytes);
}

fn certificate(bytes: []const u8) anyerror!void {
    const parsed = try tls13_full.parseCertificate(testing.allocator, bytes);
    testing.allocator.free(parsed.entries);
}

fn certificateVerify(bytes: []const u8) anyerror!void {
    _ = try tls13_full.parseCertificateVerify(bytes);
}

fn sctList(bytes: []const u8) anyerror!void {
    testing.allocator.free(try sct.parseList(testing.allocator, bytes));
}

fn x509Certificate(bytes: []const u8) anyerror!void {
    const cert = try x509.parseCert(testing.allocator, bytes);
    cert.deinit(testing.allocator);
}

fn ocspResponse(bytes: []const u8) anyerror!void {
    const ca = try x509.parseCert(testing.allocator, test_certs.ocsp_ca);
    defer ca.deinit(testing.allocator);
    const leaf = try x509.parseCert(testing.allocator, test_certs.ocsp_leaf);
    defer leaf.deinit(testing.allocator);
    const issuer: ocsp.IssuerInfo = .{ .cert = &ca, .der = test_certs.ocsp_ca };
    try ocsp.validateStapledResponse(testing.allocator, bytes, &leaf, test_certs.ocsp_leaf, issuer, ocsp_now);
}

test "SEC-083: ServerHello seeds" {
    // Under -Dfips=true a client may not offer X25519 alone.
    if (comptime tls13.fips_enabled) return error.SkipZigTest;
    try replay(serverHello, @embedFile("corpus/server_hello/valid.bin"), null);
    try replay(serverHello, @embedFile("corpus/server_hello/duplicate_unknown_extension.bin"), error.DuplicateExtension);
    try replay(serverHello, @embedFile("corpus/server_hello/session_id_echo.bin"), error.IllegalSessionIdEcho);
}

test "SEC-083: ClientHello seeds" {
    try replay(clientHello, @embedFile("corpus/client_hello_overflow/overflow_server_name.bin"), error.MalformedExtensions);
    try replay(clientHello, @embedFile("corpus/client_hello_overflow/overflow_signature_algorithms.bin"), error.MalformedExtensions);
    try replay(clientHello, @embedFile("corpus/client_hello_overflow/overflow_alpn.bin"), error.MalformedExtensions);
    try replay(clientHello, @embedFile("corpus/client_hello_overflow/overflow_psk_identities.bin"), error.TooShort);
}

test "SEC-083: EncryptedExtensions seeds" {
    try replay(encryptedExtensions, @embedFile("corpus/encrypted_extensions/valid.bin"), null);
    try replay(encryptedExtensions, @embedFile("corpus/encrypted_extensions/duplicate_extension.bin"), error.DuplicateExtension);
    try replay(encryptedExtensions, @embedFile("corpus/encrypted_extensions/forbidden_key_share.bin"), error.ForbiddenExtension);
    try replay(encryptedExtensions, @embedFile("corpus/encrypted_extensions/overflow_block.bin"), error.TooShort);
    try replay(encryptedExtensions, @embedFile("corpus/encrypted_extensions/overflow_alpn_list.bin"), error.MalformedExtensions);
    try replay(encryptedExtensions, @embedFile("corpus/encrypted_extensions/overflow_alpn_name.bin"), error.MalformedExtensions);
}

test "SEC-083: Certificate seeds" {
    try replay(certificate, @embedFile("corpus/certificate/valid_stapled.bin"), null);
    try replay(certificate, @embedFile("corpus/certificate/duplicate_extension.bin"), error.DuplicateExtension);
    try replay(certificate, @embedFile("corpus/certificate/overlong_list.bin"), error.MalformedCertificateList);
    try replay(certificate, @embedFile("corpus/certificate/overflow_sct_list.bin"), error.MalformedSctList);
}

test "SEC-083: CertificateVerify seeds" {
    try replay(certificateVerify, @embedFile("corpus/certificate_verify/valid_ed25519.bin"), null);
    try replay(certificateVerify, @embedFile("corpus/certificate_verify/unknown_scheme.bin"), error.UnsupportedSignatureScheme);
    try replay(certificateVerify, @embedFile("corpus/certificate_verify/truncated_signature.bin"), error.InvalidMessage);
    try replay(certificateVerify, @embedFile("corpus/certificate_verify/overflow_signature.bin"), error.InvalidMessage);
}

test "SEC-083: SCT list seeds" {
    try replay(sctList, @embedFile("corpus/sct/valid_two.bin"), null);
    try replay(sctList, @embedFile("corpus/sct/unknown_version.bin"), error.MalformedEntry);
    try replay(sctList, @embedFile("corpus/sct/overflow_signature.bin"), error.MalformedEntry);
}

test "SEC-083: X.509 seeds" {
    try replay(x509Certificate, test_certs.leaf, null);
    try replay(x509Certificate, test_certs.nc_constrained_ca, null);
    try testing.expect(std.meta.isError(x509Certificate(@embedFile("corpus/x509/overflow_length.bin"))));
    try testing.expect(std.meta.isError(x509Certificate(@embedFile("corpus/x509/indefinite_length.bin"))));
}

test "SEC-083: OCSP response seeds" {
    try replay(ocspResponse, test_certs.ocsp_response_good, null);
    try replay(ocspResponse, @embedFile("corpus/ocsp/try_later.bin"), error.MalformedResponse);
    try replay(ocspResponse, @embedFile("corpus/ocsp/overflow_length.bin"), error.MalformedResponse);
}
