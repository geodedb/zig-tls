//! Builds small signed certificate chains in memory for the RFC 5280 §6 tests.
//!
//! Everything is allocated from the caller's arena. Keys are P-256 and derived
//! from a one-byte seed, so chains are reproducible and need no DER fixtures.

const std = @import("std");
const x509 = @import("x509");

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256; // fips-exempt: test-only certificate signer

/// Inside the validity period of every certificate built here.
pub const now: i64 = 1_800_000_000; // 2027-01-15

pub const utf8: u8 = 0x0C;
pub const printable: u8 = 0x13;

const oid_cn = "\x55\x04\x03";
const oid_org = "\x55\x04\x0A";
const oid_ecdsa_sha256 = "\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02";
const oid_p256_key = "\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07";

/// DER TLV whose content is the concatenation of `parts`.
pub fn tlv(a: std.mem.Allocator, tag: u8, parts: []const []const u8) ![]u8 {
    const body = try std.mem.concat(a, u8, parts);
    var out = std.ArrayList(u8).empty;
    try out.append(a, tag);
    if (body.len < 0x80) {
        try out.append(a, @intCast(body.len));
    } else {
        var len_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_be, @intCast(body.len), .big);
        try out.append(a, 0x84);
        try out.appendSlice(a, &len_be);
    }
    try out.appendSlice(a, body);
    return out.toOwnedSlice(a);
}

pub fn attr(a: std.mem.Allocator, oid: []const u8, string_tag: u8, value: []const u8) ![]u8 {
    return tlv(a, 0x30, &.{ try tlv(a, 0x06, &.{oid}), try tlv(a, string_tag, &.{value}) });
}

pub fn cnAttr(a: std.mem.Allocator, string_tag: u8, value: []const u8) ![]u8 {
    return attr(a, oid_cn, string_tag, value);
}

pub fn orgAttr(a: std.mem.Allocator, string_tag: u8, value: []const u8) ![]u8 {
    return attr(a, oid_org, string_tag, value);
}

/// Name with one attribute per RDN.
pub fn name(a: std.mem.Allocator, attrs: []const []const u8) ![]u8 {
    var rdns = std.ArrayList([]const u8).empty;
    for (attrs) |at| try rdns.append(a, try tlv(a, 0x31, &.{at}));
    return tlv(a, 0x30, rdns.items);
}

pub fn cn(a: std.mem.Allocator, value: []const u8) ![]u8 {
    return name(a, &.{try cnAttr(a, utf8, value)});
}

/// GeneralName choices used in SANs and name constraints.
pub fn dns(a: std.mem.Allocator, v: []const u8) ![]u8 {
    return tlv(a, 0x82, &.{v});
}
pub fn ip(a: std.mem.Allocator, v: []const u8) ![]u8 {
    return tlv(a, 0x87, &.{v});
}
pub fn email(a: std.mem.Allocator, v: []const u8) ![]u8 {
    return tlv(a, 0x81, &.{v});
}
pub fn dirName(a: std.mem.Allocator, n: []const u8) ![]u8 {
    return tlv(a, 0xA4, &.{n});
}

/// NameConstraints value from permitted and excluded GeneralNames.
pub fn constraints(a: std.mem.Allocator, permitted: []const []const u8, excluded: []const []const u8) ![]u8 {
    var parts = std.ArrayList([]const u8).empty;
    for ([_][]const []const u8{ permitted, excluded }, [_]u8{ 0xA0, 0xA1 }) |names, tag| {
        if (names.len == 0) continue;
        var trees = std.ArrayList([]const u8).empty;
        for (names) |n| try trees.append(a, try tlv(a, 0x30, &.{n}));
        try parts.append(a, try tlv(a, tag, trees.items));
    }
    return tlv(a, 0x30, parts.items);
}

pub const Spec = struct {
    subject: []const u8,
    issuer: []const u8,
    /// Seeds of the certified key and of the signing key.
    key: u8,
    signer: u8,
    ca: bool = false,
    /// GeneralNames for the SAN; no extension when empty.
    san: []const []const u8 = &.{},
    /// NameConstraints value (see `constraints`).
    name_constraints: ?[]const u8 = null,
    /// basicConstraints value, instead of the one derived from `ca`.
    basic: ?[]const u8 = null,
    /// Encoded Extension entries, placed before all others.
    extra: []const []const u8 = &.{},
    /// signatureAlgorithm inside the TBSCertificate, when not the outer one.
    inner_alg: ?[]const u8 = null,
    /// SubjectPublicKeyInfo, instead of the one for `key`.
    spki: ?[]const u8 = null,
    /// notAfter as UTCTime.
    not_after: []const u8 = "491231235959Z",
};

fn keyPair(seed: u8) !Ecdsa.KeyPair {
    return Ecdsa.KeyPair.generateDeterministic([_]u8{seed} ** 32);
}

/// SEC1 ECPrivateKey of the key derived from `seed`.
pub fn privateKey(a: std.mem.Allocator, seed: u8) ![]u8 {
    const key = try keyPair(seed);
    return tlv(a, 0x30, &.{
        "\x02\x01\x01",
        try tlv(a, 0x04, &.{&key.secret_key.toBytes()}),
        "\xA0\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07",
        try tlv(a, 0xA1, &.{try tlv(a, 0x03, &.{ "\x00", &key.public_key.toUncompressedSec1() })}),
    });
}

/// Critical extension with OID 2.5.29.`id`.
pub fn extension(a: std.mem.Allocator, id: u8, value: []const u8) ![]u8 {
    return tlv(a, 0x30, &.{ &.{ 0x06, 0x03, 0x55, 0x1D, id, 0x01, 0x01, 0xFF }, try tlv(a, 0x04, &.{value}) });
}

pub fn cert(a: std.mem.Allocator, spec: Spec) ![]u8 {
    var exts = std.ArrayList([]const u8).empty;
    try exts.appendSlice(a, spec.extra);
    try exts.append(a, try extension(a, 0x13, spec.basic orelse if (spec.ca) "\x30\x03\x01\x01\xFF" else "\x30\x00"));
    if (spec.san.len > 0) try exts.append(a, try extension(a, 0x11, try tlv(a, 0x30, spec.san)));
    if (spec.name_constraints) |nc| try exts.append(a, try extension(a, 0x1E, nc));

    const point = (try keyPair(spec.key)).public_key.toUncompressedSec1();
    const alg = try tlv(a, 0x30, &.{oid_ecdsa_sha256});
    const tbs = try tlv(a, 0x30, &.{
        "\xA0\x03\x02\x01\x02", // v3
        "\x02\x01\x01", // serialNumber
        spec.inner_alg orelse alg,
        spec.issuer,
        try tlv(a, 0x30, &.{ try tlv(a, 0x17, &.{"200101000000Z"}), try tlv(a, 0x17, &.{spec.not_after}) }),
        spec.subject,
        spec.spki orelse try tlv(a, 0x30, &.{ try tlv(a, 0x30, &.{oid_p256_key}), try tlv(a, 0x03, &.{ "\x00", &point }) }),
        try tlv(a, 0xA3, &.{try tlv(a, 0x30, exts.items)}),
    });
    const sig = try (try keyPair(spec.signer)).sign(tbs, null);
    var sig_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
    return tlv(a, 0x30, &.{ tbs, alg, try tlv(a, 0x03, &.{ "\x00", sig.toDer(&sig_buf) }) });
}

fn trustAll(_: []const u8) bool {
    return true;
}

/// Validate `chain` (leaf first) with every root key trusted, so only the path
/// checks decide. The testing allocator catches leaks in the validator.
pub fn validate(chain: []const []const u8, server_name: []const u8) !void {
    return validateFor(chain, server_name, .server_auth);
}

pub fn validateFor(chain: []const []const u8, server_name: []const u8, purpose: x509.EkuPurpose) !void {
    return x509.validateChainEx(std.testing.allocator, chain, now, server_name, .secure, purpose, .{ .isTrustedSpki = trustAll });
}
