// SPDX-License-Identifier: Apache-2.0
//! RSASSA-PSS signatures on certificates, with the digest and salt length
//! named by their RSASSA-PSS-params (RFC 4055 §3.1, RFC 8017 §9.1.2).
//!
//! std's verifier fixes the salt length to the digest length. It is still used
//! for TLS 1.3 CertificateVerify, which prescribes exactly that.

const std = @import("std");
const asn1 = @import("asn1");
const sha2 = std.crypto.hash.sha2; // fips-exempt: -Dfips=false only, see x509.verifyPss
const rsa = std.crypto.Certificate.rsa; // fips-exempt: -Dfips=false only, see x509.verifyPss

pub const Digest = enum {
    sha256,
    sha384,
    sha512,

    pub fn len(self: Digest) usize {
        return switch (self) {
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
    }
};

pub const Params = struct {
    digest: Digest,
    /// At most the digest length (FIPS 186-5 §5.4); a longer salt adds nothing.
    salt_len: usize,
};

const oid_mgf1 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08 }; // 1.2.840.113549.1.1.8
const oid_sha2 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 }; // 2.16.840.1.101.3.4.2.*

/// Read the parameters from the content of an id-RSASSA-PSS AlgorithmIdentifier.
///
///   RSASSA-PSS-params ::= SEQUENCE {
///     hashAlgorithm    [0] DEFAULT sha1,
///     maskGenAlgorithm [1] DEFAULT mgf1SHA1,
///     saltLength       [2] INTEGER DEFAULT 20,
///     trailerField     [3] INTEGER DEFAULT 1 }
///
/// SHA-1, and thus a missing [0] or [1], is refused, as is an MGF1 digest other
/// than the message digest.
pub fn parseParams(algorithm: []const u8) !Params {
    var outer = asn1.Decoder.init(algorithm);
    _ = try outer.readOID();
    var fields = asn1.Decoder.init(try outer.readSequence());
    try expectEnd(&outer);

    var hash = asn1.Decoder.init(try expectTag(&fields, 0xA0));
    const digest = try readDigest(&hash);
    try expectEnd(&hash);

    var mgf_field = asn1.Decoder.init(try expectTag(&fields, 0xA1));
    var mgf = asn1.Decoder.init(try mgf_field.readSequence());
    try expectEnd(&mgf_field);
    if (!asn1.oidEqual(try mgf.readOID(), &oid_mgf1)) return error.UnsupportedPssParams;
    if (try readDigest(&mgf) != digest) return error.UnsupportedPssParams;
    try expectEnd(&mgf);

    var salt_len: usize = 20;
    var last: u8 = 0;
    while (fields.off < fields.buf.len) {
        const field = try fields.readTLV();
        if (field.tag <= last) return error.UnexpectedTag; // out of order or repeated
        last = field.tag;
        const value = try readSmallInteger(field.val);
        switch (field.tag) {
            0xA2 => salt_len = value,
            0xA3 => if (value != 1) return error.UnsupportedPssParams,
            else => return error.UnexpectedTag,
        }
    }
    if (salt_len > digest.len()) return error.UnsupportedPssParams;
    return .{ .digest = digest, .salt_len = salt_len };
}

/// HashAlgorithm: a SHA-2 OID with NULL or absent parameters.
fn readDigest(d: *asn1.Decoder) !Digest {
    var alg = asn1.Decoder.init(try d.readSequence());
    const oid = try alg.readOID();
    if (alg.off < alg.buf.len) {
        const null_params = try alg.readTLV();
        if (null_params.tag != 0x05 or null_params.val.len != 0) return error.UnsupportedPssParams;
        try expectEnd(&alg);
    }
    if (oid.len != oid_sha2.len + 1 or !std.mem.eql(u8, oid[0..oid_sha2.len], &oid_sha2)) return error.UnsupportedPssParams;
    return switch (oid[oid_sha2.len]) {
        1 => .sha256,
        2 => .sha384,
        3 => .sha512,
        else => error.UnsupportedPssParams,
    };
}

/// An INTEGER from 0 to 127, the only content of `value`.
fn readSmallInteger(value: []const u8) !usize {
    var d = asn1.Decoder.init(value);
    const int = try d.readTLV();
    try expectEnd(&d);
    if (int.tag != 0x02) return error.UnexpectedTag;
    if (int.val.len != 1 or int.val[0] > 0x7F) return error.UnsupportedPssParams;
    return int.val[0];
}

fn expectTag(d: *asn1.Decoder, tag: u8) ![]const u8 {
    const tlv = try d.readTLV();
    if (tlv.tag != tag) return error.UnsupportedPssParams;
    return tlv.val;
}

fn expectEnd(d: *const asn1.Decoder) !void {
    if (d.off != d.buf.len) return error.TrailingData;
}

/// RSASSA-PSS-VERIFY (RFC 8017 §8.1.2) for moduli of 256, 384 or 512 bytes.
/// The caller has checked the key with `sig.rsaKeySizeAccepted`.
pub fn verify(params: Params, modulus_der: []const u8, exponent: u64, msg: []const u8, signature: []const u8) bool {
    return switch (params.digest) {
        .sha256 => verifyWith(sha2.Sha256, params.salt_len, modulus_der, exponent, msg, signature),
        .sha384 => verifyWith(sha2.Sha384, params.salt_len, modulus_der, exponent, msg, signature),
        .sha512 => verifyWith(sha2.Sha512, params.salt_len, modulus_der, exponent, msg, signature),
    };
}

fn verifyWith(comptime Hash: type, salt_len: usize, modulus_der: []const u8, exponent: u64, msg: []const u8, signature: []const u8) bool {
    const modulus = std.mem.trimStart(u8, modulus_der, &.{0});
    switch (modulus.len) {
        256, 384, 512 => {},
        else => return false,
    }
    // With 8k+1 bits the encoded message is one byte shorter; not supported.
    if (modulus[0] == 1 or signature.len != modulus.len) return false;

    var exponent_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &exponent_buf, exponent, .big);
    const key = rsa.PublicKey.fromBytes(std.mem.trimStart(u8, &exponent_buf, &.{0}), modulus) catch return false;
    const s = @TypeOf(key.e).fromBytes(key.n, signature, .big) catch return false; // not below the modulus
    const m = key.n.powPublic(s, key.e) catch return false;
    var em_buf: [512]u8 = undefined;
    const em = em_buf[0..modulus.len];
    m.toBytes(em, .big) catch return false;
    // The encoded message has one bit less than the modulus.
    const unused_bits: u3 = @intCast(@clz(modulus[0]) + 1);
    return verifyEncoding(Hash, salt_len, em, unused_bits, msg);
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2). Unmasks `em` in place.
fn verifyEncoding(comptime Hash: type, salt_len: usize, em: []u8, unused_bits: u3, msg: []const u8) bool {
    const h_len = Hash.digest_length;
    if (em.len < h_len + salt_len + 2) return false;
    if (em[em.len - 1] != 0xBC) return false;
    const db = em[0 .. em.len - h_len - 1];
    const h = em[db.len..][0..h_len];
    const used_mask = @as(u8, 0xFF) >> unused_bits;
    if (db[0] & ~used_mask != 0) return false;

    // MGF1 (RFC 8017 appendix B.2.1)
    var block: [h_len]u8 = undefined;
    for (db, 0..) |*byte, i| {
        if (i % h_len == 0) {
            var counter: [4]u8 = undefined;
            std.mem.writeInt(u32, &counter, @intCast(i / h_len), .big);
            var mgf = Hash.init(.{});
            mgf.update(h);
            mgf.update(&counter);
            mgf.final(&block);
        }
        byte.* ^= block[i % h_len];
    }
    db[0] &= used_mask;

    const zeros = db.len - salt_len - 1;
    if (!std.mem.allEqual(u8, db[0..zeros], 0) or db[zeros] != 1) return false;

    var msg_hash: [h_len]u8 = undefined;
    Hash.hash(msg, &msg_hash, .{});
    var expected: [h_len]u8 = undefined;
    var hasher = Hash.init(.{});
    hasher.update(&([_]u8{0} ** 8));
    hasher.update(&msg_hash);
    hasher.update(db[zeros + 1 ..]);
    hasher.final(&expected);
    return std.mem.eql(u8, h, &expected);
}
