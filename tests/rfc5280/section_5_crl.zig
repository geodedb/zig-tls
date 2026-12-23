//! RFC 5280 §5: Certificate Revocation List (CRL) Profile Tests (GAP-0119 part 2)
//!
//! `src/crl.zig` parses CRLs (§5.1), verifies them and checks a leaf
//! certificate against them (§6.3). `Config.crls_der` turns that on in the
//! handshake; `x509.validateChain` itself never checks revocation. This file
//! covers the outcome for each kind of CRL. Unit tests are in `src/crl.zig`,
//! handshake tests in `tests/security/crl_handshake.zig`.
//!
//! Not supported, so treated as unusable: delta and partitioned CRLs (§5.2.4,
//! §5.2.5) and any other CRL with an unknown critical extension. Fetching CRLs
//! from distribution points and checking intermediates are not implemented.

const std = @import("std");
const crl = @import("crl");
const x509 = @import("x509");
const certs = @import("test_certs");

/// Check the crl_hs leaf against `crls` at `now`.
fn check(crls: []const []const u8, now: i64) !void {
    const a = std.testing.allocator;
    const leaf = try x509.parseCert(a, certs.crl_hs_leaf);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, certs.crl_hs_ca);
    defer ca.deinit(a);
    return crl.requireNotRevoked(a, &leaf, &ca, crls, now);
}

const mid_2027: i64 = 1812585600;

test "RFC 5280 §6.3: a current CRL from the issuer decides revocation" {
    try check(&.{certs.crl_hs_good}, mid_2027);
    try std.testing.expectError(error.CertificateRevoked, check(&.{certs.crl_hs_revoked}, mid_2027));
}

test "RFC 5280 §6.3: without a usable CRL the check fails" {
    const expectError = std.testing.expectError;
    try expectError(error.NoApplicableCrl, check(&.{}, mid_2027));
    try expectError(error.NoApplicableCrl, check(&.{certs.crl_empty}, mid_2027)); // another issuer
    try expectError(error.CrlUnsupported, check(&.{certs.crl_hs_delta}, mid_2027)); // §5.2.4
    try expectError(error.CrlMalformed, check(&.{"junk"}, mid_2027));
    try expectError(error.CrlStale, check(&.{certs.crl_hs_good}, 0)); // §5.1.2.4: thisUpdate is later
}
