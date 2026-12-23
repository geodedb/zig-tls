//! RSA-PSS signatures on CRLs and OCSP responses: the digest and the salt
//! length come from the AlgorithmIdentifier (RFC 4055 §3.1), and a CRL must
//! name the same algorithm twice (RFC 5280 §5.1.1.2).
//!
//! Fixtures: tests/test_certs/gen_revocation_rsa_pss.py.

const std = @import("std");
const crl = @import("crl");
const ocsp = @import("ocsp");
const x509 = @import("x509");
const certs = @import("test_certs");
const fips = @import("build_options").fips;

const testing = std.testing;
const mid_2027: i64 = 1812585600; // inside every fixture's validity

fn checkCrl(der: []const u8) !void {
    const a = testing.allocator;
    const leaf = try x509.parseCert(a, certs.rvp_leaf);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, certs.rvp_ca);
    defer ca.deinit(a);
    return crl.requireNotRevoked(a, &leaf, &ca, &.{der}, mid_2027);
}

fn checkOcsp(response: []const u8) !void {
    const a = testing.allocator;
    const leaf = try x509.parseCert(a, certs.rvp_leaf);
    defer leaf.deinit(a);
    const ca = try x509.parseCert(a, certs.rvp_ca);
    defer ca.deinit(a);
    const issuer: ocsp.IssuerInfo = .{ .cert = &ca, .der = certs.rvp_ca };
    return ocsp.validateStapledResponse(a, response, &leaf, certs.rvp_leaf, issuer, mid_2027);
}

test "CRL signed with RSA-PSS: the digest comes from the parameters" {
    try checkCrl(certs.rvp_crl_sha256_salt32);
    try checkCrl(certs.rvp_crl_sha384_salt48);
    try checkCrl(certs.rvp_crl_sha512_salt64);
    try testing.expectError(error.CertificateRevoked, checkCrl(certs.rvp_crl_sha384_revoked));
}

test "OCSP response signed with RSA-PSS: the digest comes from the parameters" {
    try checkOcsp(certs.rvp_ocsp_sha256_salt32);
    try checkOcsp(certs.rvp_ocsp_sha384_salt48);
    try checkOcsp(certs.rvp_ocsp_sha512_salt64);
    try testing.expectError(error.CertStatusRevoked, checkOcsp(certs.rvp_ocsp_sha384_revoked));
}

test "CRL and OCSP response signed with RSA-PSS: a salt shorter than the digest" {
    // The provider's verifyRsa accepts only a salt as long as the digest.
    if (fips) return error.SkipZigTest;
    try checkCrl(certs.rvp_crl_sha256_salt20);
    try checkOcsp(certs.rvp_ocsp_sha256_salt20);
}

test "CRL signed with RSA-PSS: SHA-1 and missing parameters are refused" {
    try testing.expectError(error.CrlBadSignature, checkCrl(certs.rvp_crl_sha1));
    // These verify if the parameters are ignored.
    try testing.expectError(error.CrlBadSignature, checkCrl(certs.rvp_crl_named_sha1));
    try testing.expectError(error.CrlBadSignature, checkCrl(certs.rvp_crl_no_params));
}

test "OCSP response signed with RSA-PSS: SHA-1 and missing parameters are refused" {
    // These verify if the parameters are ignored.
    try testing.expectError(error.SignatureInvalid, checkOcsp(certs.rvp_ocsp_named_sha1));
    try testing.expectError(error.SignatureInvalid, checkOcsp(certs.rvp_ocsp_no_params));
}

test "CRL whose inner and outer signature algorithms differ is refused (RFC 5280 §5.1.1.2)" {
    // The outer algorithm verifies in both.
    for ([_][]const u8{ certs.rvp_crl_inner_oid, certs.rvp_crl_inner_salt }) |der| {
        try testing.expectError(error.CrlMalformed, checkCrl(der));
        try testing.expectError(
            error.SignatureAlgorithmMismatch,
            crl.CertificateList.parse(testing.allocator, der),
        );
    }
}
