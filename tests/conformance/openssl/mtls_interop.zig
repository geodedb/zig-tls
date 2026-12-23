// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! mTLS Interop Tests — OpenSSL Conformance
//!
//! Exercises the actual library functions (buildCertificateRequest, parseCertificateRequest,
//! signCertificateVerify, buildCertificate, parseCertificate) and cross-validates Ed25519 CertificateVerify signatures against OpenSSL EVP APIs via Zig FFI.
//!
//! ## RFC Coverage
//!
//! - RFC 8446 §4.3.2: CertificateRequest message
//! - RFC 8446 §4.4.2: Certificate message
//! - RFC 8446 §4.4.3: CertificateVerify message and signature computation
//!
//! ## OpenSSL Equivalents
//!
//! - EVP_DigestVerifyInit / EVP_DigestVerify for Ed25519 signature verification

const std = @import("std");
const testing = std.testing;
const tls13_full = @import("tls13_full");
const sig = @import("sig");

const c = @cImport({
    @cInclude("openssl/evp.h");
    @cInclude("openssl/err.h");
});

/// Build the RFC 8446 §4.4.3 signature input for CertificateVerify.
fn buildCvSignatureInput(transcript_hash: [32]u8, is_server: bool) [130]u8 {
    const context_string = if (is_server)
        "TLS 1.3, server CertificateVerify"
    else
        "TLS 1.3, client CertificateVerify";
    // 64 spaces + 33-byte context + 0x00 + 32-byte hash = 130
    var buf: [130]u8 = undefined;
    @memset(buf[0..64], 0x20);
    @memcpy(buf[64..97], context_string);
    buf[97] = 0x00;
    @memcpy(buf[98..130], &transcript_hash);
    return buf;
}

// ============================================================================
// Test 1: buildCertificateRequest round-trip with signature_algorithms preserved
// ============================================================================

test "mTLS interop: buildCertificateRequest round-trip preserves sig_algorithms" {
    const alloc = testing.allocator;

    const schemes = [_]tls13_full.SignatureScheme{
        .ed25519,
        .ecdsa_secp256r1_sha256,
        .rsa_pss_rsae_sha256,
    };

    const body = try tls13_full.buildCertificateRequest(alloc, &schemes, null);
    defer alloc.free(body);

    const parsed = try tls13_full.parseCertificateRequest(alloc, body);
    defer alloc.free(parsed.signature_algorithms);

    try testing.expectEqual(@as(usize, 3), parsed.signature_algorithms.len);
    try testing.expectEqual(tls13_full.SignatureScheme.ed25519, parsed.signature_algorithms[0]);
    try testing.expectEqual(tls13_full.SignatureScheme.ecdsa_secp256r1_sha256, parsed.signature_algorithms[1]);
    try testing.expectEqual(tls13_full.SignatureScheme.rsa_pss_rsae_sha256, parsed.signature_algorithms[2]);
}

// ============================================================================
// Test 2: parseCertificateRequest with empty context (RFC 8446 §4.3.2)
// ============================================================================

test "mTLS interop: parseCertificateRequest empty context for initial handshake" {
    const alloc = testing.allocator;

    const schemes = [_]tls13_full.SignatureScheme{.ed25519};
    const body = try tls13_full.buildCertificateRequest(alloc, &schemes, null);
    defer alloc.free(body);

    const parsed = try tls13_full.parseCertificateRequest(alloc, body);
    defer alloc.free(parsed.signature_algorithms);

    try testing.expectEqual(@as(usize, 0), parsed.context.len);
}

// ============================================================================
// Test 3: CertificateRequest wire format — signature_algorithms extension 0x000d
// ============================================================================

test "mTLS interop: CertificateRequest wire format contains signature_algorithms 0x000d" {
    const alloc = testing.allocator;

    const schemes = [_]tls13_full.SignatureScheme{.ecdsa_secp256r1_sha256};
    const body = try tls13_full.buildCertificateRequest(alloc, &schemes, null);
    defer alloc.free(body);

    var found_sig_algs = false;
    const ext_start: usize = 1 + body[0] + 2;
    var pos: usize = ext_start;
    while (pos + 4 <= body.len) {
        const etype = (@as(u16, body[pos]) << 8) | body[pos + 1];
        const elen = (@as(u16, body[pos + 2]) << 8) | body[pos + 3];
        if (etype == 0x000d) {
            found_sig_algs = true;
            break;
        }
        pos += 4 + elen;
    }
    try testing.expect(found_sig_algs);
}

// ============================================================================
// Test 4: CertificateVerify signatures of both roles, verified by OpenSSL
// ============================================================================

/// Whether OpenSSL accepts `signature` over `signed` with an Ed25519 key.
fn opensslVerifies(public_key: [32]u8, signature: []const u8, signed: []const u8) !bool {
    const key = c.EVP_PKEY_new_raw_public_key(c.EVP_PKEY_ED25519, null, &public_key, public_key.len) orelse
        return error.OpenSslFailed;
    defer c.EVP_PKEY_free(key);
    const ctx = c.EVP_MD_CTX_new() orelse return error.OpenSslFailed;
    defer c.EVP_MD_CTX_free(ctx);
    if (c.EVP_DigestVerifyInit(ctx, null, null, null, key) != 1) return error.OpenSslFailed;
    return c.EVP_DigestVerify(ctx, signature.ptr, signature.len, signed.ptr, signed.len) == 1;
}

test "mTLS interop: OpenSSL verifies CertificateVerify signatures, each for its own role" {
    const alloc = testing.allocator;
    const seed = [_]u8{0x42} ** 32;
    const public_key = (try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed)).public_key.toBytes();
    const pkcs8 = "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".* ++ seed;
    const transcript_hash = [_]u8{0xAB} ** 32;

    for ([_]bool{ true, false }) |is_server| {
        const context = if (is_server) "TLS 1.3, server CertificateVerify" else "TLS 1.3, client CertificateVerify";
        const signature = try sig.signCertificateVerify(.ed25519, &pkcs8, context, &transcript_hash, alloc);
        defer alloc.free(signature);
        try testing.expect(try opensslVerifies(public_key, signature, &buildCvSignatureInput(transcript_hash, is_server)));
        try testing.expect(!try opensslVerifies(public_key, signature, &buildCvSignatureInput(transcript_hash, !is_server)));
    }
}

// ============================================================================
// Test 5: buildCertificate / parseCertificate round-trip with request_context
// ============================================================================

test "mTLS interop: Certificate round-trip with request_context" {
    const alloc = testing.allocator;

    const mock_cert_der = [_]u8{ 0x30, 0x82, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD };
    const entries = [_]tls13_full.CertificateEntryData{
        .{ .cert = &mock_cert_der },
    };

    const cert_msg = try tls13_full.buildCertificate(alloc, "", &entries);
    defer alloc.free(cert_msg);

    const parsed = try tls13_full.parseCertificate(alloc, cert_msg);
    defer alloc.free(parsed.entries);

    try testing.expectEqual(@as(usize, 0), parsed.context.len);
    try testing.expectEqual(@as(usize, 1), parsed.entries.len);
    try testing.expectEqualSlices(u8, &mock_cert_der, parsed.entries[0].cert);
}

// ============================================================================
// Test 6: Empty certificate message for client with no cert (RFC 8446 §4.4.2)
// ============================================================================

test "mTLS interop: empty Certificate message for client without cert" {
    const alloc = testing.allocator;

    const empty_entries = [_]tls13_full.CertificateEntryData{};
    const cert_msg = try tls13_full.buildCertificate(alloc, "", &empty_entries);
    defer alloc.free(cert_msg);

    const parsed = try tls13_full.parseCertificate(alloc, cert_msg);
    defer alloc.free(parsed.entries);

    try testing.expectEqual(@as(usize, 0), parsed.context.len);
    try testing.expectEqual(@as(usize, 0), parsed.entries.len);
}
