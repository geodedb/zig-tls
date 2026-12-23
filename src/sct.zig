// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Signed Certificate Timestamp (SCT) parsing and verification (RFC 6962)
//!
//! `parseList` parses the SCT list of the signed_certificate_timestamp TLS
//! extension. A parsed SCT is UNVERIFIED: anyone can make one up. It proves
//! nothing until `verify` succeeds for it. The handshake calls `verify` only
//! when `Config.trusted_ct_logs` is set; otherwise `require_scts` checks
//! presence, not validity.
//!
//! `verify` supports x509_entry, the entry type of SCTs delivered in the TLS
//! extension or in an OCSP response (RFC 6962 §3.3). It does not support
//! precert_entry, the entry type of SCTs embedded in the certificate: those
//! sign the precertificate TBS and the issuer key hash, which this module does
//! not rebuild.
const std = @import("std");

pub const SctError = error{
    MalformedList,
    MalformedEntry,
    OutOfMemory,
};

/// One SCT as sent by the peer. UNVERIFIED until `verify` succeeds for it.
pub const SignedCertificateTimestamp = struct {
    version: u8,
    log_id: []const u8,
    timestamp: u64,
    extensions: []const u8,
    hash_algorithm: u8,
    signature_algorithm: u8,
    signature: []const u8,
};

// Canonical readU16 lives in tls13/messages/helpers.zig.
// These thin wrappers delegate to std.mem.readInt to avoid
// duplicating the manual bit-shift logic and to avoid pulling
// in the heavyweight tls13_full module dependency.
pub fn readU16(bytes: []const u8) u16 {
    return std.mem.readInt(u16, bytes[0..2], .big);
}

pub fn readU64(bytes: []const u8) u64 {
    return std.mem.readInt(u64, bytes[0..8], .big);
}

/// Parse a SignedCertificateTimestampList (without the outer length field) into
/// an owned slice of SCT views. Each view references the original `list`
/// buffer; callers must retain `list` for the lifetime of the returned slice.
///
/// This checks the encoding only. The SCTs are UNVERIFIED; see `verify`.
pub fn parseList(allocator: std.mem.Allocator, list: []const u8) SctError![]SignedCertificateTimestamp {
    var items = std.ArrayList(SignedCertificateTimestamp).empty;
    errdefer items.deinit(allocator);

    var offset: usize = 0;
    while (offset < list.len) {
        if (offset + 2 > list.len) return SctError.MalformedList;
        const sct_len = readU16(list[offset .. offset + 2]);
        offset += 2;
        if (sct_len == 0 or offset + sct_len > list.len) return SctError.MalformedEntry;
        const sct_bytes = list[offset .. offset + sct_len];
        offset += sct_len;

        if (sct_bytes.len < 43) return SctError.MalformedEntry; // minimum length
        var pos: usize = 0;
        const version = sct_bytes[pos];
        pos += 1;
        if (version != 0) return SctError.MalformedEntry;

        const log_id = sct_bytes[pos .. pos + 32];
        pos += 32;

        const timestamp = readU64(sct_bytes[pos .. pos + 8]);
        pos += 8;

        if (pos + 2 > sct_bytes.len) return SctError.MalformedEntry;
        const ext_len = readU16(sct_bytes[pos .. pos + 2]);
        pos += 2;
        if (pos + ext_len > sct_bytes.len) return SctError.MalformedEntry;
        const extensions = sct_bytes[pos .. pos + ext_len];
        pos += ext_len;

        if (pos + 2 > sct_bytes.len) return SctError.MalformedEntry;
        const hash_alg = sct_bytes[pos];
        pos += 1;
        const sig_alg = sct_bytes[pos];
        pos += 1;

        if (pos + 2 > sct_bytes.len) return SctError.MalformedEntry;
        const sig_len = readU16(sct_bytes[pos .. pos + 2]);
        pos += 2;
        if (sig_len == 0 or pos + sig_len > sct_bytes.len) return SctError.MalformedEntry;
        const signature = sct_bytes[pos .. pos + sig_len];
        pos += sig_len;

        if (pos != sct_bytes.len) return SctError.MalformedEntry;

        try items.append(allocator, .{
            .version = version,
            .log_id = log_id,
            .timestamp = timestamp,
            .extensions = extensions,
            .hash_algorithm = hash_alg,
            .signature_algorithm = sig_alg,
            .signature = signature,
        });
    }

    if (offset != list.len) return SctError.MalformedList;
    return try items.toOwnedSlice(allocator);
}

pub const VerifyError = error{
    /// The entry is a precert_entry, which `verify` does not support.
    PrecertEntryUnsupported,
    UnsupportedSctVersion,
    /// Not SHA-256 with RSA or ECDSA (RFC 6962 §2.1.4).
    UnsupportedSctAlgorithm,
    /// No trusted log has this log ID.
    UnknownLog,
    SctTimestampInFuture,
    SctSignatureInvalid,
    /// The certificate or the extensions do not fit their length field.
    InvalidEntryLength,
    OutOfMemory,
};

/// A Certificate Transparency log the caller trusts.
pub const LogKey = struct {
    /// SHA-256 of `spki_der` (RFC 6962 §3.2), as published in log lists.
    log_id: [32]u8,
    /// The log's public key as a DER SubjectPublicKeyInfo.
    spki_der: []const u8,
};

/// What the log signed (RFC 6962 §3.1 LogEntryType).
pub const SignedEntry = union(enum) {
    /// The complete leaf certificate, DER. Use this for SCTs from the TLS
    /// extension.
    x509_entry: []const u8,
    /// The SCT was embedded in the certificate. Not supported: `verify`
    /// returns `PrecertEntryUnsupported`.
    precert_entry,
};

/// Verifies `sig` over `signed` with the key `spki_der` and the X.509
/// signature algorithm `algo_oid` (OID content bytes).
pub const SignatureVerifier = *const fn (
    spki_der: []const u8,
    signed: []const u8,
    algo_oid: []const u8,
    sig: []const u8,
    alloc: std.mem.Allocator,
) bool;

/// Verify one SCT (RFC 6962 §3.2, §5.2) against the caller's trusted logs.
///
/// `now_ms` is the current time in milliseconds since the Unix epoch. Pass
/// `x509.verifySignatureWithSpki` as `verifySignature`: it goes through the
/// library's crypto backend, FIPS included.
///
/// Success means that one trusted log signed this SCT for this certificate.
/// How many SCTs from how many logs are enough is the caller's policy; count
/// distinct log IDs, because a peer may send the same SCT twice.
pub fn verify(
    allocator: std.mem.Allocator,
    sct: SignedCertificateTimestamp,
    entry: SignedEntry,
    trusted_logs: []const LogKey,
    now_ms: u64,
    verifySignature: SignatureVerifier,
) VerifyError!void {
    const cert_der = switch (entry) {
        .x509_entry => |der| der,
        .precert_entry => return VerifyError.PrecertEntryUnsupported,
    };
    if (sct.version != 0) return VerifyError.UnsupportedSctVersion;
    // TLS SignatureAndHashAlgorithm (RFC 5246 §7.4.1.4.1): sha256(4) with
    // rsa(1) or ecdsa(3).
    if (sct.hash_algorithm != 4) return VerifyError.UnsupportedSctAlgorithm;
    const algo_oid: []const u8 = switch (sct.signature_algorithm) {
        1 => &.{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B }, // sha256WithRSAEncryption
        3 => &.{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 }, // ecdsa-with-SHA256
        else => return VerifyError.UnsupportedSctAlgorithm,
    };
    const log = for (trusted_logs) |*candidate| {
        if (std.mem.eql(u8, &candidate.log_id, sct.log_id)) break candidate;
    } else return VerifyError.UnknownLog;
    if (sct.timestamp > now_ms) return VerifyError.SctTimestampInFuture;

    const signed = try signedData(allocator, sct, cert_der);
    defer allocator.free(signed);
    if (!verifySignature(log.spki_der, signed, algo_oid, sct.signature, allocator)) {
        return VerifyError.SctSignatureInvalid;
    }
}

/// The `digitally-signed` input of RFC 6962 §3.2 for an x509_entry.
fn signedData(allocator: std.mem.Allocator, sct: SignedCertificateTimestamp, cert_der: []const u8) VerifyError![]u8 {
    const cert_len = std.math.cast(u24, cert_der.len) orelse return VerifyError.InvalidEntryLength;
    if (cert_len == 0) return VerifyError.InvalidEntryLength;
    const ext_len = std.math.cast(u16, sct.extensions.len) orelse return VerifyError.InvalidEntryLength;

    var header: [15]u8 = undefined;
    header[0] = sct.version;
    header[1] = 0; // signature_type: certificate_timestamp
    std.mem.writeInt(u64, header[2..10], sct.timestamp, .big);
    std.mem.writeInt(u16, header[10..12], 0, .big); // entry_type: x509_entry
    std.mem.writeInt(u24, header[12..15], cert_len, .big);
    var ext_header: [2]u8 = undefined;
    std.mem.writeInt(u16, &ext_header, ext_len, .big);

    return std.mem.concat(allocator, u8, &.{ &header, cert_der, &ext_header, sct.extensions });
}
