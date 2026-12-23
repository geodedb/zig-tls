// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024-2025 CodePros

//! Signature Scheme Handling and Verification for TLS 1.3
//!
//! Implements digital signature processing for TLS 1.3 CertificateVerify messages
//! and X.509 certificate chain validation. Supports the signature algorithms
//! specified in:
//! - RFC 8446 §4.2.3 (Signature Algorithms Extension)
//! - RFC 8446 §4.4.3 (Certificate Verify Message)
//! - RFC 5480 (Elliptic Curve Cryptography Subject Public Key Information)
//! - RFC 8017 (PKCS #1: RSA Cryptography Specifications - RSA-PSS)
//! - RFC 8032 (Edwards-Curve Digital Signature Algorithm - Ed25519)
//! - RFC 3279 (Algorithms and Identifiers for PKIX)
//!
//! This module provides:
//! - SubjectPublicKeyInfo (SPKI) parsing for ECDSA, RSA, and Ed25519 keys
//! - TLS 1.3 CertificateVerify signature verification with context string
//! - X.509 certificate signature verification for chain validation
//! - Signature scheme inference from certificate public keys
//! - CertificateVerify signatures with our own private key: PKCS#8, for ECDSA
//!   also SEC1
//!
//! ## Supported Signature Algorithms
//! ### ECDSA (RFC 5480, RFC 8446 §4.2.3)
//! - **ecdsa_secp256r1_sha256** (0x0403): ECDSA with P-256 curve and SHA-256
//! - **ecdsa_secp384r1_sha384** (0x0503): ECDSA with P-384 curve and SHA-384
//! - Signatures use ASN.1 DER encoding: SEQUENCE { r INTEGER, s INTEGER }
//!
//! ### RSA-PSS (RFC 8017, RFC 8446 §4.2.3)
//! - **rsa_pss_rsae_sha256** (0x0804): RSA-PSS with SHA-256, salt length 32
//! - Uses RSASSA-PSS signature scheme with MGF1-SHA256 mask generation
//! - Salt length equals hash output length (32 bytes for SHA-256)
//!
//! ### EdDSA (RFC 8032, RFC 8446 §4.2.3)
//! - **ed25519** (0x0807): Ed25519 pure EdDSA signature
//! - Signatures are 64 bytes (R || S), no DER encoding
//!
//! ## TLS 1.3 CertificateVerify (RFC 8446 §4.4.3)
//! The CertificateVerify message proves possession of the private key corresponding
//! to the certificate. The signature is computed over a constructed message:
//!
//! ```
//! digital-signature-content = 0x20 * 64 || context-string || 0x00 || transcript-hash
//!
//! context-string (client): "TLS 1.3, client CertificateVerify"
//! context-string (server): "TLS 1.3, server CertificateVerify"
//! ```
//!
//! This construction prevents cross-protocol attacks and provides domain separation.
//!
//! ## SubjectPublicKeyInfo Parsing
//! Extracts public key material from X.509 SubjectPublicKeyInfo structures:
//! - **ECDSA**: Parses curve OID and SEC1-encoded public key (uncompressed point)
//! - **RSA**: Parses RSAPublicKey SEQUENCE containing modulus and exponent
//! - **Ed25519**: Extracts 32-byte public key from BIT STRING
//!
//! ## RFC References
//! ### TLS 1.3 Signature Processing
//! - RFC 8446 §4.2.3 - SignatureScheme and supported_signature_algorithms
//! - RFC 8446 §4.4.3 - CertificateVerify message and signature construction
//! - RFC 8446 §4.4.2.2 - Certificate public key requirements
//!
//! ### Cryptographic Specifications
//! - RFC 5480 - EC Subject Public Key Information Format
//! - RFC 8017 - PKCS #1 v2.2: RSA Cryptography (RSA-PSS)
//! - RFC 8032 - Edwards-Curve Digital Signature Algorithm (Ed25519)
//! - RFC 3279 - Algorithms and Identifiers for PKIX
//! - RFC 5758 - Additional Algorithms for PKIX (SHA-256/384/512)
//!
//! ### ASN.1 Encoding
//! - RFC 5280 §4.1.2.7 - SubjectPublicKeyInfo encoding in certificates
//! - RFC 5958 - Asymmetric Key Packages (PKCS#8 private key format)
//! - RFC 5915 - Elliptic Curve Private Key Structure (ECPrivateKey)
//!
//! ## Security Considerations
//! - **Signature Verification**: All signature verification uses Zig stdlib crypto
//!   primitives with constant-time operations where applicable
//! - **Context String**: TLS 1.3 context string prevents signature reuse across protocols
//! - **Curve Validation**: Only P-256 and P-384 curves supported; others rejected
//! - **RSA-PSS Parameters**: Fixed to SHA-256 with 32-byte salt (no parameter negotiation)
//! - **Ed25519 Domain**: Pure Ed25519 (no Ed25519ph or Ed25519ctx variants)
//! - **Private Key Handling**: Keys are passed in as DER, in the clear. There is
//!   no way to sign with a key held by an HSM or KMS
//!
//! ## Design Notes
//! - Uses Zig standard library crypto: std.crypto.sign.ecdsa, std.crypto.sign.Ed25519
//! - RSA-PSS verification via std.crypto.Certificate.rsa (constant-time Montgomery arithmetic)
//! - ASN.1 parsing via asn1.zig module for DER decoding
//! - Signs for servers, and for clients that authenticate with a certificate
//!
//! ## Future Work
//! - Additional curves: P-521, X25519 (though not used in TLS signatures)
//! - RSA-PSS with SHA-384/512 (currently only SHA-256 supported)
//! - ECDSA with SHA-384 on P-256 (rare but allowed by some implementations)
//! - Dilithium post-quantum signatures (TLS 1.3 extension draft)
//! - Hardware-backed signature generation via PKCS#11 or similar
const std = @import("std");
const asn1 = @import("asn1");
const cb = @import("crypto_backend");

// fips-exempt: non-security — secure memory zeroization, not a crypto algorithm.
const secureZero = std.crypto.secureZero;

// fips-exempt: consumer-owned escape hatch — Ed25519 via std.crypto for the
// NON-fips signature path only. Under -Dfips=true every sign/verify routes
// through cb.Sig (see signCertificateVerify/verifyCertificateVerify); these
// std primitives drive the `else` branch the seam's std_shim does not own in
// the repo's chosen verbatim-impl design. See route-tls-report.md.
const Ed25519 = std.crypto.sign.Ed25519;

/// Debug tracing for signature operations.
///
/// ## Security Warning
///
/// **NEVER enable this in production!** When enabled, private keys and
/// other sensitive cryptographic material may be logged to stdout.
///
/// This constant is compile-time checked and will cause a build error
/// if enabled in ReleaseSafe/ReleaseFast/ReleaseSmall builds.
const sig_trace_enabled = false;

// Compile-time safety: prevent secret logging in release builds
comptime {
    if (sig_trace_enabled and @import("builtin").mode != .Debug) {
        @compileError("SECURITY: sig_trace_enabled must be false in release builds - secrets would be logged!");
    }
}

/// Comptime-gated trace helper. When `sig_trace_enabled` is `false` (the
/// default and only allowed value in release builds) the body is
/// dead-code-eliminated, so `traceSig(...)` compiles down to a no-op and
/// leaves zero runtime cost. All internal crypto-trace prints in this
/// module must route through this helper rather than calling
/// `std.debug.print` directly (GAP-0118 / QUAL-320).
inline fn traceSig(comptime fmt: []const u8, args: anytype) void {
    if (comptime sig_trace_enabled) std.debug.print(fmt, args);
}

/// Variant for trace blocks that dump a byte buffer; same comptime gating.
inline fn traceSigBytes(prefix: []const u8, bytes: []const u8) void {
    if (comptime sig_trace_enabled) {
        std.debug.print("{s}", .{prefix});
        for (bytes) |b| std.debug.print("{x:0>2} ", .{b});
        std.debug.print("\n", .{});
    }
}

/// TLS 1.3 signature algorithms supported by this implementation.
///
/// Enum of signature schemes from RFC 8446 §4.2.3 SignatureScheme registry.
/// These values appear in the signature_algorithms extension and CertificateVerify.
///
/// ## RFC References
/// - RFC 8446 §4.2.3 - SignatureScheme definition and values
/// - RFC 8446 §B.3.1.3 - SignatureScheme values in TLS registry
///
/// ## Supported Algorithms
/// - `ecdsa_secp256r1_sha256` (0x0403): ECDSA with P-256 and SHA-256
/// - `ecdsa_secp384r1_sha384` (0x0503): ECDSA with P-384 and SHA-384
/// - `rsa_pss_sha256` (0x0804): RSA-PSS with SHA-256 and 32-byte salt
/// - `ed25519` (0x0807): Ed25519 pure signature scheme
pub const SigAlg = enum {
    /// ECDSA with NIST P-256 curve and SHA-256 (RFC 8446 §4.2.3, value 0x0403)
    ecdsa_secp256r1_sha256,
    /// ECDSA with NIST P-384 curve and SHA-384 (RFC 8446 §4.2.3, value 0x0503)
    ecdsa_secp384r1_sha384,
    /// RSA-PSS with SHA-256, MGF1-SHA256, salt=32 (RFC 8446 §4.2.3, value 0x0804)
    rsa_pss_sha256,
    /// Ed25519 pure signature (RFC 8446 §4.2.3, value 0x0807)
    ed25519,
    // PQC (draft-ietf-tls-mldsa); fips-only. Additive — existing variants
    // and their order are unchanged so quic/x509 callers compile.
    ml_dsa_44,
    ml_dsa_65,
    ml_dsa_87,
};

/// Convert from TLS 1.3 SignatureScheme (raw u16 value) to SigAlg.
///
/// Maps the TLS 1.3 signature scheme wire format to our internal SigAlg enum.
/// Returns error.UnsupportedSignatureScheme for unrecognized or unsupported schemes.
///
/// ## Supported Mappings
/// - 0x0403 (ecdsa_secp256r1_sha256) -> SigAlg.ecdsa_secp256r1_sha256
/// - 0x0503 (ecdsa_secp384r1_sha384) -> SigAlg.ecdsa_secp384r1_sha384
/// - 0x0804 (rsa_pss_rsae_sha256) -> SigAlg.rsa_pss_sha256
/// - 0x0807 (ed25519) -> SigAlg.ed25519
pub fn fromTls13SignatureScheme(scheme: anytype) !SigAlg {
    const value: u16 = switch (@TypeOf(scheme)) {
        u16 => scheme,
        else => @intFromEnum(scheme),
    };
    return switch (value) {
        0x0403 => SigAlg.ecdsa_secp256r1_sha256,
        0x0503 => SigAlg.ecdsa_secp384r1_sha384,
        0x0804 => SigAlg.rsa_pss_sha256,
        0x0807 => SigAlg.ed25519,
        // ML-DSA IANA-assigned codepoints (draft-ietf-tls-mldsa). fips-only.
        0x0904 => SigAlg.ml_dsa_44,
        0x0905 => SigAlg.ml_dsa_65,
        0x0906 => SigAlg.ml_dsa_87,
        else => error.UnsupportedSignatureScheme,
    };
}

/// Parsed ECDSA public key from SubjectPublicKeyInfo.
///
/// Represents an elliptic curve public key extracted from the X.509 SPKI structure.
/// The public key is stored in SEC1 uncompressed format (0x04 || X || Y).
///
/// ## RFC References
/// - RFC 5480 §2 - Elliptic Curve Cryptography Subject Public Key Information
/// - RFC 5480 §2.2 - Subject Public Key (SEC1 encoding)
/// - SECG SEC1 v2.0 §2.3.3 - Elliptic-Curve-Point-to-Octet-String Conversion
///
/// ## Supported Curves
/// - **P-256** (secp256r1): OID 1.2.840.10045.3.1.7, 65-byte public key (1 + 32 + 32)
/// - **P-384** (secp384r1): OID 1.3.132.0.34, 97-byte public key (1 + 48 + 48)
///
/// ## Lifetime
/// The sec1_uncompressed slice is allocated and owned by this struct. Call
/// `deinit()` to free the memory when done.
pub const EcdsaSpki = struct {
    /// True if P-256 curve, false if P-384 curve.
    /// RFC 5480 §2.1.1 - ECParameters namedCurve identification
    curve_p256: bool,

    /// SEC1 uncompressed elliptic curve point: 0x04 || X || Y.
    /// RFC 5480 §2.2 - subjectPublicKey contains ECPoint as BIT STRING
    /// SECG SEC1 §2.3.3 - Uncompressed form with prefix byte 0x04
    sec1_uncompressed: []const u8,

    /// Allocator used for sec1_uncompressed buffer.
    allocator: std.mem.Allocator,

    /// Free allocated public key buffer and invalidate the struct.
    ///
    /// ## Security Considerations
    /// This does NOT zeroize the public key (public keys are not secret).
    /// Call this when done with the SPKI to free memory.
    pub fn deinit(self: *EcdsaSpki) void {
        self.allocator.free(self.sec1_uncompressed);
        self.* = undefined;
    }
};

/// Parsed RSA public key from SubjectPublicKeyInfo.
///
/// Represents an RSA public key extracted from the X.509 SPKI structure.
/// Contains the modulus (n) and public exponent (e) for RSA operations.
///
/// ## RFC References
/// - RFC 3279 §2.3.1 - RSA Keys (rsaEncryption OID 1.2.840.113549.1.1.1)
/// - RFC 8017 §A.1.1 - RSAPublicKey ASN.1 structure
///
/// ## RSAPublicKey Structure
/// ```
/// RSAPublicKey ::= SEQUENCE {
///     modulus           INTEGER,  -- n
///     publicExponent    INTEGER   -- e
/// }
/// ```
///
/// ## Typical Values
/// - Modulus: 2048-bit (256 bytes) or 4096-bit (512 bytes), big-endian
/// - Exponent: Usually 65537 (0x010001), limited to 64-bit in this implementation
///
/// ## Lifetime
/// The modulus slice is allocated and owned by this struct. Call `deinit()`
/// to free the memory when done.
pub const RsaSpki = struct {
    /// RSA modulus (n) in big-endian byte encoding.
    /// RFC 8017 §A.1.1 - Modulus n = p * q (product of two primes)
    modulus: []const u8,

    /// RSA public exponent (e), typically 65537.
    /// RFC 8017 §A.1.1 - Public exponent e with 1 < e < n
    /// Limited to 64-bit for simplicity (sufficient for standard exponents)
    exponent: u64,

    /// Allocator used for modulus buffer.
    allocator: std.mem.Allocator,

    /// Free allocated modulus buffer and invalidate the struct.
    ///
    /// ## Security Considerations
    /// This does NOT zeroize the modulus (public keys are not secret).
    /// Call this when done with the SPKI to free memory.
    pub fn deinit(self: *RsaSpki) void {
        self.allocator.free(self.modulus);
        self.* = undefined;
    }
};

/// Parse a DER-encoded SubjectPublicKeyInfo into ECDSA components.
///
/// Accepts only uncompressed points; a compressed one (allowed in certificates
/// by RFC 5480 §2.2) is `error.InvalidEcPoint`. Both builds verify certificate
/// signatures through this function. With `-Dfips=true`,
/// `verifyCertificateVerify` hands the leaf key to the provider instead, which
/// also decodes compressed points.
pub fn parseEcdsaSpki(spki_der: []const u8, alloc: std.mem.Allocator) !EcdsaSpki {
    var d = asn1.Decoder.init(spki_der);
    const seq = try d.readSequence();
    var s1 = asn1.Decoder.init(seq);
    const algo_seq = try s1.readSequence();
    var a1 = asn1.Decoder.init(algo_seq);
    const algo_oid = try a1.readOID();
    // SEC-076: canonical equality for algorithm and curve OIDs.
    const id_ec_public_key = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 }; // 1.2.840.10045.2.1
    if (!asn1.oidEqual(algo_oid, &id_ec_public_key)) return error.UnexpectedAlgorithm;

    const curve_oid = try a1.readOID();
    const secp256r1 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }; // 1.2.840.10045.3.1.7
    const secp384r1 = [_]u8{ 0x2B, 0x81, 0x04, 0x00, 0x22 }; // 1.3.132.0.34
    var is_p256 = false;
    if (asn1.oidEqual(curve_oid, &secp256r1)) {
        is_p256 = true;
    } else if (!asn1.oidEqual(curve_oid, &secp384r1)) {
        return error.UnsupportedCurve;
    }
    // subjectPublicKey BIT STRING
    const bitstr = try s1.readBitString();
    if (bitstr.len == 0 or bitstr[0] != 0x04) return error.InvalidEcPoint; // require uncompressed
    const out = try alloc.dupe(u8, bitstr);
    return .{ .curve_p256 = is_p256, .sec1_uncompressed = out, .allocator = alloc };
}

/// RSA modulus sizes accepted in either build. A peer chooses its own keys:
/// short ones can be factored, and the time to verify a signature grows with
/// their size.
const min_rsa_modulus_bits = 2048;
const max_rsa_modulus_bits = 4096;

const RsaKey = struct { modulus: []const u8, exponent: u64 };

fn decodeRsaSpki(spki_der: []const u8) !RsaKey {
    var d = asn1.Decoder.init(spki_der);
    const seq = try d.readSequence();
    var s1 = asn1.Decoder.init(seq);
    const algo_seq = try s1.readSequence();
    var a1 = asn1.Decoder.init(algo_seq);
    const algo_oid = try a1.readOID();
    // SEC-076: canonical equality. rsaEncryption: 1.2.840.113549.1.1.1
    const rsa_encryption = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
    if (!asn1.oidEqual(algo_oid, &rsa_encryption)) return error.UnexpectedAlgorithm;
    // Optional NULL params may follow; tolerate
    _ = a1.readTLV() catch null;
    const bitstr = try s1.readBitString();
    // Inside is RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    var d2 = asn1.Decoder.init(bitstr);
    const rsaseq = try d2.readSequence();
    var r = asn1.Decoder.init(rsaseq);
    // Read modulus as raw bytes via TLV to preserve leading 0x00
    const mod_tlv = try r.readTLV();
    if (asn1.tagClass(mod_tlv.tag) != .universal or asn1.tagNumber(mod_tlv.tag) != 2) return error.UnexpectedTag;
    return .{ .modulus = mod_tlv.val, .exponent = try r.readInteger() };
}

/// Parse a DER-encoded SubjectPublicKeyInfo into RSA components.
pub fn parseRsaSpki(spki_der: []const u8, alloc: std.mem.Allocator) !RsaSpki {
    const key = try decodeRsaSpki(spki_der);
    return .{ .modulus = try alloc.dupe(u8, key.modulus), .exponent = key.exponent, .allocator = alloc };
}

/// Whether `spki_der` is an RSA key of 2048 to 4096 bits. Every RSA signature
/// check in both builds asks this first.
///
/// The builds still differ inside that range. The standard build verifies only
/// moduli of 256, 384 or 512 bytes, and for RSASSA-PSS none of 8k+1 bits; the
/// FIPS provider verifies any length. The standard build accepts odd public
/// exponents from 3 to 2^32 - 1; the FIPS provider requires at least 65537
/// (FIPS 186-5).
pub fn rsaKeySizeAccepted(spki_der: []const u8) bool {
    const key = decodeRsaSpki(spki_der) catch return false;
    return rsaModulusSizeAccepted(key.modulus);
}

fn rsaModulusSizeAccepted(modulus_der: []const u8) bool {
    const modulus = std.mem.trimStart(u8, modulus_der, &.{0});
    if (modulus.len == 0 or modulus.len > max_rsa_modulus_bits / 8) return false;
    return modulus.len * 8 - @clz(modulus[0]) >= min_rsa_modulus_bits;
}

fn tls13_build_context_and_hash(alg: SigAlg, context: []const u8, th: []const u8, buf: *[512]u8) error{InvalidLength}![]u8 {
    _ = alg; // context depends only on TLS; alg included for future use
    // Per RFC8446 4.4.3: signed_content = 0x20 * 64 || context || 0x00 || transcript_hash
    // Max size: 64 + 255 + 1 + 48 = 368 bytes; 512-byte stack buffer is sufficient.
    const hash_len: usize = th.len; // sha256 or sha384 length
    const ctx_len: usize = context.len;
    // `th` must be a digest. Reject anything longer rather than trust every
    // caller: slicing past `buf` is undefined behaviour in ReleaseFast/Small.
    if (ctx_len > 255 or hash_len > 64) return error.InvalidLength;
    const total = 64 + ctx_len + 1 + hash_len;
    var out = buf[0..total];
    @memset(out[0..64], 0x20);
    @memcpy(out[64 .. 64 + ctx_len], context);
    out[64 + ctx_len] = 0x00;
    @memcpy(out[64 + ctx_len + 1 ..][0..hash_len], th);
    return out;
}

// ---- RSA-PSS (SHA-256) verification via stdlib ----
//
// Uses std.crypto.Certificate.rsa which provides:
// - Constant-time Montgomery multiplication (no timing oracle)
// - Constant-time PSS signature verification
// - Hardware-optimized big integer arithmetic
//
// This replaces the previous custom big-integer implementation that had:
// - Variable-time modular exponentiation (timing side-channel)
// - Variable-time comparison via std.mem.eql for hash verification
// - ~60-100x slower performance than stdlib Montgomery multiplication

// fips-exempt: consumer-owned escape hatch — these std hash types parameterise
// the NON-fips RSA-PSS/PKCS1 and ECDSA verifiers below (and supply digest
// sizes). The FIPS path uses cb.Sig.* with the validated provider's hashes.
const Sha256 = std.crypto.hash.sha2.Sha256; // fips-exempt: non-fips RSA/ECDSA hash param
const Sha384 = std.crypto.hash.sha2.Sha384; // fips-exempt: non-fips RSA/ECDSA hash param
const Sha512 = std.crypto.hash.sha2.Sha512; // fips-exempt: non-fips RSA hash param

/// Stdlib RSA module with constant-time operations.
/// fips-exempt: consumer-owned escape hatch — RSA verify for the NON-fips path
/// (the seam's std_shim returns Unsupported for RSA; under -Dfips=true RSA
/// routes through cb.Sig with the FIPS provider). Do NOT edit std_shim.zig.
const rsa = std.crypto.Certificate.rsa;

/// Generic RSA-PSS verification over any `std.crypto.hash` type.
///
/// `rsa_pss_verify_sha256` is this with SHA-256.
///
/// Supports 2048-/3072-/4096-bit RSA moduli. Returns `true` on valid
/// signature; `false` on any verification failure; propagates allocator
/// errors from `parseRsaSpki`.
///
/// Per RFC 8446 §4.2.3, salt length equals the hash output length;
/// `std.crypto.Certificate.rsa.PSSSignature.verify` enforces this internally.
pub fn rsaPssVerifyGeneric(
    comptime Hash: type,
    pubkey_spki_der: []const u8,
    msg_signed_content: []const u8,
    sig: []const u8,
    alloc: std.mem.Allocator,
) !bool {
    // Parse SPKI to get modulus and exponent
    var spki = try parseRsaSpki(pubkey_spki_der, alloc);
    defer spki.deinit();
    if (!rsaModulusSizeAccepted(spki.modulus)) return false;

    // Strip leading zero bytes from modulus (ASN.1 INTEGER may have leading 0x00
    // to indicate positive sign, but the crypto API needs the raw magnitude)
    const modulus_raw = spki.modulus;
    const modulus_offset = for (modulus_raw, 0..) |byte, i| {
        if (byte != 0) break i;
    } else modulus_raw.len;
    const modulus = modulus_raw[modulus_offset..];

    // Convert u64 exponent to big-endian bytes (trimmed)
    var exp_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &exp_buf, spki.exponent, .big);
    const exp_offset = for (exp_buf, 0..) |byte, i| {
        if (byte != 0) break i;
    } else exp_buf.len - 1; // keep at least one byte
    const exponent = exp_buf[exp_offset..];

    if (exponent.len > modulus.len) return false;
    if (sig.len != modulus.len) return false;
    // std asserts emLen == modulus.len, which is false for a modulus of 8k+1
    // bits (RFC 8017 §8.1.2). The key may come from an untrusted certificate.
    if (modulus[0] == 1) return false;

    // Use inline switch on modulus length to satisfy comptime requirement.
    // Supports 2048-bit (256), 3072-bit (384), 4096-bit (512) RSA keys.
    switch (modulus.len) {
        inline 256, 384, 512 => |modulus_len| {
            const public_key = rsa.PublicKey.fromBytes(exponent, modulus) catch
                return false;
            rsa.PSSSignature.verify(modulus_len, sig[0..modulus_len].*, msg_signed_content, public_key, Hash) catch
                return false;
            return true;
        },
        else => return false,
    }
}

/// Generic RSASSA-PKCS#1 v1.5 verification over any `std.crypto.hash` type.
///
/// NEWGAP-01: Used for verifying signatures ON certificates (and OCSP
/// responses) signed with `sha256/384/512WithRSAEncryption`. RFC 8446 §4.2.3
/// bans PKCS#1 v1.5 only for the TLS 1.3 CertificateVerify *handshake*
/// message; it remains the dominant algorithm for certificate-chain
/// signatures (RFC 5280 §6) and MUST be verifiable for Web-PKI interop.
///
/// Delegates to `std.crypto.Certificate.rsa.PKCS1v1_5Signature.verify`, which
/// performs the full EMSA-PKCS1-v1_5 DigestInfo re-encode-and-compare in
/// constant time (no Bleichenbacher-style padding shortcut). Supports
/// 2048-/3072-/4096-bit moduli. Returns `true` on a valid signature,
/// `false` on any verification failure; propagates allocator errors from
/// `parseRsaSpki`.
///
/// QUAL-389: the SPKI modulus/exponent prep + size guards + inline modulus-len
/// switch below are intentionally parallel to `rsaPssVerifyGeneric`; keep the
/// two in sync (only the stdlib verifier and the PSS modulus-length guard differ).
pub fn rsaPkcs1VerifyGeneric(
    comptime Hash: type,
    pubkey_spki_der: []const u8,
    msg_signed_content: []const u8,
    sig: []const u8,
    alloc: std.mem.Allocator,
) !bool {
    var spki = try parseRsaSpki(pubkey_spki_der, alloc);
    defer spki.deinit();
    if (!rsaModulusSizeAccepted(spki.modulus)) return false;

    // Strip ASN.1 INTEGER leading sign byte; the crypto API needs the raw
    // big-endian magnitude (mirrors rsaPssVerifyGeneric).
    const modulus_raw = spki.modulus;
    const modulus_offset = for (modulus_raw, 0..) |byte, i| {
        if (byte != 0) break i;
    } else modulus_raw.len;
    const modulus = modulus_raw[modulus_offset..];

    var exp_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &exp_buf, spki.exponent, .big);
    const exp_offset = for (exp_buf, 0..) |byte, i| {
        if (byte != 0) break i;
    } else exp_buf.len - 1;
    const exponent = exp_buf[exp_offset..];

    if (exponent.len > modulus.len) return false;
    if (sig.len != modulus.len) return false;

    switch (modulus.len) {
        inline 256, 384, 512 => |modulus_len| {
            const public_key = rsa.PublicKey.fromBytes(exponent, modulus) catch
                return false;
            rsa.PKCS1v1_5Signature.verify(modulus_len, sig[0..modulus_len].*, msg_signed_content, public_key, Hash) catch
                return false;
            return true;
        },
        else => return false,
    }
}

/// Verify an RSASSA-PSS signature with SHA-256, MGF1-SHA256 and a salt of 32
/// bytes, the only salt length that RFC 8446 §4.2.3 allows for this scheme.
/// Public for the fuzz harness `tests/fuzz/rsa_pss_verify.zig`.
pub fn rsa_pss_verify_sha256(pubkey_spki_der: []const u8, msg_signed_content: []const u8, sig: []const u8, alloc: std.mem.Allocator) !bool {
    return rsaPssVerifyGeneric(Sha256, pubkey_spki_der, msg_signed_content, sig, alloc);
}

fn isMlDsa(alg: SigAlg) bool {
    return switch (alg) {
        .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => true,
        else => false,
    };
}

/// Map this module's SigAlg to the seam's policy.SigAlg. The seam's
/// policy.SigAlg names are published by the foundation contract
/// (ecdsa_p256, ecdsa_p384, rsa_pss, ed25519, ml_dsa_44/65/87).
/// `pub` so x509.zig (Task 8) can reuse it for ML-DSA cert verification.
pub fn policySigAlg(alg: SigAlg) cb.policy.SigAlg {
    return switch (alg) {
        .ecdsa_secp256r1_sha256 => .ecdsa_p256,
        .ecdsa_secp384r1_sha384 => .ecdsa_p384,
        .rsa_pss_sha256 => .rsa_pss,
        .ed25519 => .ed25519,
        .ml_dsa_44 => .ml_dsa_44,
        .ml_dsa_65 => .ml_dsa_65,
        .ml_dsa_87 => .ml_dsa_87,
    };
}

/// Verify a TLS 1.3 CertificateVerify signature.
///
/// Verifies the digital signature from a TLS 1.3 CertificateVerify message,
/// which proves possession of the private key corresponding to the certificate.
///
/// ## TLS 1.3 Signature Construction (RFC 8446 §4.4.3)
/// The signature is computed over a specially constructed message:
/// ```
/// content = 0x20 * 64 || context || 0x00 || transcript_hash
/// signature = Sign(private_key, content)
/// ```
///
/// This construction provides:
/// - **Transcript binding**: Signature covers handshake transcript hash
/// - **Context separation**: Different contexts prevent cross-protocol attacks
/// - **Replay prevention**: Unique transcript hash prevents signature reuse
///
/// ## Parameters
/// - `alg`: Signature algorithm (ECDSA, RSA-PSS, Ed25519, or ML-DSA in the FIPS build)
/// - `pubkey_spki_der`: DER-encoded SubjectPublicKeyInfo from certificate
/// - `sig`: Signature bytes (DER-encoded for ECDSA, raw for Ed25519/RSA-PSS)
/// - `context`: TLS 1.3 context string:
///   - Client: "TLS 1.3, client CertificateVerify" (33 bytes)
///   - Server: "TLS 1.3, server CertificateVerify" (33 bytes)
/// - `transcript_hash`: SHA-256/SHA-384 hash of all handshake messages up to CertificateVerify
/// - `alloc`: Used by the default build for a copy of the key, freed before returning
///
/// ## Returns
/// - `true` if signature verification succeeds
/// - `false` if it does not, also when the key is malformed or of another type
///   than `alg`: the peer chose both
///
/// ## Errors
/// What is not the peer's fault:
/// - `OutOfMemory`
/// - `Unsupported`: ML-DSA in the default build
/// - `InvalidLength`: a context or hash too long for the signed content
/// - A failure of the FIPS provider
///
/// ## RFC References
/// - RFC 8446 §4.4.3 - CertificateVerify message structure and signature
/// - RFC 8446 §4.4.3 - Digital signature content construction
/// - RFC 8446 §4.2.3 - SignatureScheme values and requirements
/// - RFC 5480 - ECDSA signature verification
/// - RFC 8017 §8.1 - RSASSA-PSS signature verification
/// - RFC 8032 §5.1.7 - Ed25519 signature verification
///
/// ## Algorithm-Specific Details
/// ### ECDSA (P-256/SHA-256, P-384/SHA-384)
/// - Signature: DER-encoded SEQUENCE { r INTEGER, s INTEGER }
/// - Hash: SHA-256 for P-256, SHA-384 for P-384
/// - Verification via std.crypto.sign.ecdsa.Ecdsa
///
/// ### RSA-PSS (SHA-256)
/// - Signature: Raw signature bytes (modulus length)
/// - Hash: SHA-256
/// - Salt length: 32 bytes (matches hash length)
/// - MGF: MGF1-SHA256
/// - Verification via std.crypto.Certificate.rsa.PSSSignature (constant-time)
///
/// ### Ed25519
/// - Signature: 64 bytes (R || S), no DER encoding
/// - Pure Ed25519 (no hash-then-sign, signature algorithm handles hashing)
/// - Verification via std.crypto.sign.Ed25519
///
/// ## Security Considerations
/// - Signature verification uses constant-time operations where available
/// - Context string prevents signature reuse in different protocols
/// - Transcript hash binding prevents man-in-the-middle attacks
/// - Public key validation is implicit in verification (invalid keys cause failure)
/// - Returns false on ANY verification failure (do not distinguish failure modes)
///
/// ## Usage Example
/// ```zig
/// const ok = try verifyCertificateVerify(
///     .ecdsa_secp256r1_sha256,
///     cert.spki,
///     signature_from_cert_verify,
///     "TLS 1.3, server CertificateVerify",
///     transcript_hash_sha256,
///     allocator,
/// );
/// if (!ok) return error.BadCertificateVerify;
/// ```
pub fn verifyCertificateVerify(alg: SigAlg, pubkey_spki_der: []const u8, sig: []const u8, context: []const u8, transcript_hash: []const u8, alloc: std.mem.Allocator) !bool {
    // Under -Dfips=false, ML-DSA is never offered in the handshake (the
    // fips-only sig list excludes it) and std_shim has no ML-DSA; reject
    // defensively so the std table's `unreachable` scan is never reached.
    if (!cb.fips_enabled and isMlDsa(alg)) return error.Unsupported;
    if (comptime cb.fips_enabled) {
        // Reconstruct the signed content (64*0x20 || context || 0x00 ||
        // transcript_hash) exactly as the std path does.
        var sc_buf: [512]u8 = undefined;
        const sc = try tls13_build_context_and_hash(alg, context, transcript_hash, &sc_buf);
        // RFC 8446 §4.2.3: the scheme fixes the key type and curve. The peer
        // chooses the scheme, and fromPublicBytes decodes any SPKI whatever
        // `alg` it is given, so each arm must bind the key to the scheme.
        const policy_alg = policySigAlg(alg);
        var kp = switch (alg) {
            // Raw 32-byte key; the parser requires id-Ed25519.
            .ed25519 => blk: {
                const raw = parseEd25519Spki(pubkey_spki_der) catch return false;
                break :blk cb.Sig.KeyPair.fromPublicBytes(policy_alg, &raw) catch return false;
            },
            // Bound by verifyEcdsa (EC key, matching curve) below.
            .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 => cb.Sig.KeyPair.fromPublicBytes(policy_alg, pubkey_spki_der) catch return false,
            // fromPublicBytes requires an RSA key for RSA algorithms.
            .rsa_pss_sha256 => blk: {
                if (!rsaKeySizeAccepted(pubkey_spki_der)) return false;
                break :blk cb.Sig.KeyPair.fromPublicBytes(policy_alg, pubkey_spki_der) catch return false;
            },
            // Pass the whole SPKI, not the raw key: fromPublicBytes would
            // first try to decode raw key bytes as an SPKI of any type.
            .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => blk: {
                const parsed = parseMlDsaSpki(pubkey_spki_der) catch return false;
                if (parsed.alg != alg) return false;
                break :blk cb.Sig.KeyPair.fromPublicBytes(policy_alg, pubkey_spki_der) catch return false;
            },
        };
        defer kp.deinit();
        const verified = switch (alg) {
            .ecdsa_secp256r1_sha256 => cb.Sig.verifyEcdsa(policy_alg, .sha256, &kp, sc, sig),
            .ecdsa_secp384r1_sha384 => cb.Sig.verifyEcdsa(policy_alg, .sha384, &kp, sc, sig),
            else => cb.Sig.verify(policy_alg, &kp, sc, sig),
        };
        verified catch |err| switch (err) {
            // Unsupported: the key does not fit the scheme.
            error.VerifyFailed, error.Unsupported => return false,
            else => return err,
        };
        return true;
    }
    // QUAL-341: std-backed table dispatch (unchanged when fips off).
    const entry = schemeEntry(alg);
    return entry.verify(pubkey_spki_der, sig, context, transcript_hash, alloc);
}

/// Whether `signCertificateVerify` can sign with `alg` in this build.
pub fn canSign(alg: SigAlg) bool {
    if (cb.fips_enabled) return true;
    return !isMlDsa(alg) and schemeEntry(alg).sign != null;
}

/// Sign a TLS 1.3 CertificateVerify (RFC 8446 §4.4.3). The caller frees the
/// signature.
///
/// `privkey_der` is PKCS#8 for Ed25519 and PKCS#8 or SEC1 (ECPrivateKey, RFC
/// 5915) for ECDSA P-256. With `-Dfips=true` this also signs with ECDSA P-384
/// keys in both formats, with RSA keys in DER, and with ML-DSA keys in the
/// provider's raw encoding. In the default build these schemes are
/// `error.Unsupported`. A key that is malformed, or of another type or curve
/// than `alg`, is `error.BadKey`.
pub fn signCertificateVerify(alg: SigAlg, privkey_der: []const u8, context: []const u8, transcript_hash: []const u8, alloc: std.mem.Allocator) ![]u8 {
    if (!cb.fips_enabled and isMlDsa(alg)) return error.Unsupported;
    if (comptime cb.fips_enabled) {
        var ts_buf: [512]u8 = undefined;
        const to_sign = try tls13_build_context_and_hash(alg, context, transcript_hash, &ts_buf);
        var kp = try providerKeyPair(alg, privkey_der);
        defer kp.deinit();
        // Two-call pattern: size then fill. cb.Sig.sign writes into a caller
        // buffer and returns the length. ML-DSA-87 sigs are up to ~4627
        // bytes, so size for the largest possible.
        var sig_buf: [5120]u8 = undefined;
        const n = try cb.Sig.sign(policySigAlg(alg), &kp, to_sign, &sig_buf);
        const out = try alloc.alloc(u8, n);
        @memcpy(out, sig_buf[0..n]);
        return out;
    }
    // QUAL-341: Table-driven dispatch over SigAlg. Schemes without a
    // signer (RSA-PSS, ECDSA P-384) surface error.Unsupported exactly as
    // the prior inline switch's default arm did.
    const entry = schemeEntry(alg);
    const signer = entry.sign orelse return error.Unsupported;
    return signer(privkey_der, context, transcript_hash, alloc);
}

/// Our private key for the FIPS provider. It takes RSA keys as DER and ML-DSA
/// keys in its own raw encoding. Of an ECDSA key it gets only the scalar: which
/// DER encodings OpenSSL accepts depends on its version, and its decoder leaves
/// copies of the key in freed memory.
fn providerKeyPair(alg: SigAlg, privkey_der: []const u8) error{BadKey}!cb.Sig.KeyPair {
    const policy_alg = policySigAlg(alg);
    switch (alg) {
        .ed25519 => {
            var seed = try parsePkcs8Ed25519PrivateKey(privkey_der);
            defer secureZero(u8, &seed);
            return cb.Sig.KeyPair.fromPrivateBytes(policy_alg, &seed) catch error.BadKey;
        },
        .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 => {
            const curve = if (alg == .ecdsa_secp256r1_sha256) curve_p256 else curve_p384;
            const scalar = try ecPrivateScalar(curve, privkey_der);
            return cb.Sig.KeyPair.fromEcPrivateScalar(policy_alg, scalar) catch error.BadKey;
        },
        .rsa_pss_sha256, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => {},
    }
    return cb.Sig.KeyPair.fromPrivateBytes(policy_alg, privkey_der) catch error.BadKey;
}

// --- QUAL-341: Scheme-dispatch infrastructure ---------------------------------
//
// Each TLS 1.3 signature scheme is described by a SchemeEntry holding function
// pointers for its verifier and (optionally) signer. verifyCertificateVerify
// and signCertificateVerify look up the entry for the incoming `alg` and
// dispatch; bit-exact behaviour with the pre-refactor inline switches is
// preserved by lifting the original switch-arm bodies verbatim into the
// verifyXxx / signXxx helpers below.

const VerifyFn = *const fn (
    pubkey_spki_der: []const u8,
    sig: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror!bool;

const SignFn = *const fn (
    privkey_der: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror![]u8;

const SchemeEntry = struct {
    alg: SigAlg,
    verify: VerifyFn,
    sign: ?SignFn,
};

const SCHEMES = [_]SchemeEntry{
    .{ .alg = .ed25519, .verify = verifyEd25519, .sign = signEd25519 },
    .{ .alg = .rsa_pss_sha256, .verify = verifyRsaPssSha256, .sign = null },
    .{ .alg = .ecdsa_secp256r1_sha256, .verify = verifyEcdsaP256Sha256, .sign = signEcdsaP256Sha256 },
    .{ .alg = .ecdsa_secp384r1_sha384, .verify = verifyEcdsaP384Sha384, .sign = null },
};

fn schemeEntry(alg: SigAlg) SchemeEntry {
    // Small N=4 linear scan; the enum values are not guaranteed to be
    // contiguous with the array order, so prefer an explicit lookup over
    // @intFromEnum indexing.
    for (SCHEMES) |entry| {
        if (entry.alg == alg) return entry;
    }
    // SigAlg is a closed enum; every variant is represented in SCHEMES.
    unreachable;
}

// --- Per-scheme verifiers ------------------------------------------------------

/// What the SPKI parsers fail with.
const PeerKeyError = error{
    OutOfMemory,
    Truncated,
    IndefiniteLength,
    LengthTooLarge,
    UnexpectedTag,
    IntegerOverflow,
    InvalidBitString,
    UnexpectedAlgorithm,
    UnsupportedCurve,
    InvalidEcPoint,
    InvalidPublicKey,
};

/// The answer of a verifier that cannot use the peer's key. The peer chose both
/// the key and the scheme, so a key that is malformed or of another type makes
/// the signature invalid, as in the FIPS build. The parameter's error set is
/// written out so that a new error of a parser does not compile unnoticed.
fn withoutUsableKey(err: PeerKeyError) error{OutOfMemory}!bool {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => false,
    };
}

fn verifyEd25519(
    pubkey_spki_der: []const u8,
    sig: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror!bool {
    _ = alloc;
    // Parse Ed25519 public key from SPKI
    const pubkey_bytes = parseEd25519Spki(pubkey_spki_der) catch |err| return withoutUsableKey(err);
    const pubkey = Ed25519.PublicKey.fromBytes(pubkey_bytes) catch return false;
    // Build TLS 1.3 signed content
    var sc_buf: [512]u8 = undefined;
    const sc = try tls13_build_context_and_hash(.ed25519, context, transcript_hash, &sc_buf);
    // Verify Ed25519 signature
    if (sig.len != 64) return false;
    const signature = Ed25519.Signature.fromBytes(sig[0..64].*);
    signature.verify(sc, pubkey) catch return false;
    return true;
}

fn verifyRsaPssSha256(
    pubkey_spki_der: []const u8,
    sig: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror!bool {
    // Build TLS 1.3 signed content: 64 spaces || context || 0x00 || transcript_hash
    var sc_buf: [512]u8 = undefined;
    const sc = try tls13_build_context_and_hash(.rsa_pss_sha256, context, transcript_hash, &sc_buf);
    return rsa_pss_verify_sha256(pubkey_spki_der, sc, sig, alloc) catch |err| withoutUsableKey(err);
}

fn verifyEcdsaP256Sha256(
    pubkey_spki_der: []const u8,
    sig: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror!bool {
    // Parse SPKI and use std.crypto ECDSA (P-256/SHA-256)
    var spki = parseEcdsaSpki(pubkey_spki_der, alloc) catch |err| return withoutUsableKey(err);
    defer spki.deinit();
    if (!spki.curve_p256) return false;
    const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P256, Sha256); // fips-exempt: consumer-owned escape hatch — non-fips ECDSA P-256 (fips path uses cb.Sig)
    const signature = Ecdsa.Signature.fromDer(sig) catch return false;
    const pubkey = Ecdsa.PublicKey.fromSec1(spki.sec1_uncompressed) catch return false;
    var sc_buf: [512]u8 = undefined;
    const sc = try tls13_build_context_and_hash(.ecdsa_secp256r1_sha256, context, transcript_hash, &sc_buf);
    signature.verify(sc, pubkey) catch return false;
    return true;
}

fn verifyEcdsaP384Sha384(
    pubkey_spki_der: []const u8,
    sig: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror!bool {
    // Parse SPKI and use std.crypto ECDSA (P-384/SHA-384)
    var spki = parseEcdsaSpki(pubkey_spki_der, alloc) catch |err| return withoutUsableKey(err);
    defer spki.deinit();
    if (spki.curve_p256) return false; // expect P-384
    const Ecdsa384 = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P384, Sha384); // fips-exempt: consumer-owned escape hatch — non-fips ECDSA P-384 (fips path uses cb.Sig)
    const signature = Ecdsa384.Signature.fromDer(sig) catch return false;
    const pubkey = Ecdsa384.PublicKey.fromSec1(spki.sec1_uncompressed) catch return false;
    var sc_buf: [512]u8 = undefined;
    const sc = try tls13_build_context_and_hash(.ecdsa_secp384r1_sha384, context, transcript_hash, &sc_buf);
    signature.verify(sc, pubkey) catch return false;
    return true;
}

// --- Per-scheme signers (bodies lifted verbatim from pre-refactor switch) ----

fn signEd25519(
    privkey_der: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror![]u8 {
    // Parse Ed25519 private key from PKCS#8
    var seed = try parsePkcs8Ed25519PrivateKey(privkey_der);
    defer secureZero(u8, &seed);
    // Use standard library Ed25519 - generate keypair from seed
    var kp = try Ed25519.KeyPair.generateDeterministic(seed);
    defer secureZero(u8, &kp.secret_key.bytes);
    // Build TLS 1.3 signed content
    var ts_buf: [512]u8 = undefined;
    const to_sign = try tls13_build_context_and_hash(.ed25519, context, transcript_hash, &ts_buf);
    // Sign the message
    const sig = try kp.sign(to_sign, null);
    // Return signature (Ed25519 signatures are always 64 bytes, no DER encoding)
    const result = try alloc.alloc(u8, 64);
    @memcpy(result, &sig.toBytes());
    return result;
}

fn signEcdsaP256Sha256(
    privkey_der: []const u8,
    context: []const u8,
    transcript_hash: []const u8,
    alloc: std.mem.Allocator,
) anyerror![]u8 {
    var sk: [32]u8 = undefined;
    defer secureZero(u8, &sk);
    @memcpy(&sk, try ecPrivateScalar(curve_p256, privkey_der));
    const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P256, Sha256); // fips-exempt: consumer-owned escape hatch — non-fips ECDSA P-256 (fips path uses cb.Sig)
    // Build signing context content
    var ts_buf: [512]u8 = undefined;
    const to_sign = try tls13_build_context_and_hash(.ecdsa_secp256r1_sha256, context, transcript_hash, &ts_buf);
    traceSig("[SIG] Message to sign len={d}\n", .{to_sign.len});
    // The scalar must be from 1 to n - 1. `fromSecretKey` refuses only 0.
    std.crypto.ecc.P256.scalar.rejectNonCanonical(sk, .big) catch return error.BadKey;
    const secret = Ecdsa.SecretKey.fromBytes(sk) catch return error.BadKey;
    const key_pair = Ecdsa.KeyPair.fromSecretKey(secret) catch return error.BadKey;
    // Pass message then optional random noise (null => deterministic per RFC6979)
    const signature = try key_pair.sign(to_sign, null);
    traceSigBytes("[SIG] Generated signature r=", signature.r[0..8]);
    traceSigBytes("[SIG] ..., s=", signature.s[0..8]);

    // Manually DER-encode (SEQUENCE { r INTEGER, s INTEGER }) per RFC 3279/5480
    const r_full = signature.r; // [32]u8
    const s_full = signature.s; // [32]u8

    // Trim leading zeros but keep at least one byte
    const r_trim = trimLeading(&r_full);
    const s_trim = trimLeading(&s_full);
    const r_need_pad: bool = (r_trim[0] & 0x80) != 0;
    const s_need_pad: bool = (s_trim[0] & 0x80) != 0;
    // Use @intFromBool to avoid comptime_int dependency on runtime control flow
    const r_len: usize = r_trim.len + @intFromBool(r_need_pad);
    const s_len: usize = s_trim.len + @intFromBool(s_need_pad);
    const seq_len: usize = 2 + r_len + 2 + s_len; // INTEGER headers + values
    if (seq_len + 2 >= 128) return error.Encode; // should never happen for P-256
    var out = try alloc.alloc(u8, 2 + seq_len);
    var o: usize = 0;
    out[o] = 0x30;
    o += 1; // SEQUENCE
    out[o] = @intCast(seq_len);
    o += 1;
    out[o] = 0x02;
    o += 1; // INTEGER r
    out[o] = @intCast(r_len);
    o += 1;
    if (r_need_pad) {
        out[o] = 0x00;
        o += 1;
    }
    @memcpy(out[o .. o + r_trim.len], r_trim);
    o += r_trim.len;
    out[o] = 0x02;
    o += 1; // INTEGER s
    out[o] = @intCast(s_len);
    o += 1;
    if (s_need_pad) {
        out[o] = 0x00;
        o += 1;
    }
    @memcpy(out[o .. o + s_trim.len], s_trim);
    o += s_trim.len;
    // Security: Use explicit error handling instead of debug.assert
    // (debug.assert is stripped in release builds, CWE-617)
    if (o != out.len) return error.Encode;
    return out;
}

fn trimLeading(x: []const u8) []const u8 {
    var j: usize = 0;
    while (j + 1 < x.len and x[j] == 0) : (j += 1) {}
    return x[j..];
}

/// Parse Ed25519 public key from SubjectPublicKeyInfo (returns 32-byte public key)
pub fn parseEd25519Spki(spki_der: []const u8) ![32]u8 {
    var d = asn1.Decoder.init(spki_der);
    const seq = try d.readSequence();
    var s1 = asn1.Decoder.init(seq);
    const algo_seq = try s1.readSequence();
    var a1 = asn1.Decoder.init(algo_seq);
    const algo_oid = try a1.readOID();
    // id-Ed25519: 1.3.101.112 -> DER: 06 03 2B 65 70
    const ed25519_oid = [_]u8{ 0x2B, 0x65, 0x70 };
    if (!std.mem.eql(u8, algo_oid, &ed25519_oid)) return error.UnexpectedAlgorithm;
    // No parameters for Ed25519
    // subjectPublicKey BIT STRING
    const bitstr = try s1.readBitString();
    if (bitstr.len != 32) return error.InvalidPublicKey;
    var result: [32]u8 = undefined;
    @memcpy(&result, bitstr);
    return result;
}

// ML-DSA X.509 identifiers (draft-ietf-lamps-dilithium-certificates). The
// SPKI `algorithm` OID and the certificate `signatureAlgorithm` OID are the
// same per level. OID body bytes (the content after the OID tag+length):
//   ML-DSA-44 = 2.16.840.1.101.3.4.3.17 -> 60 86 48 01 65 03 04 03 11
//   ML-DSA-65 = 2.16.840.1.101.3.4.3.18 -> 60 86 48 01 65 03 04 03 12
//   ML-DSA-87 = 2.16.840.1.101.3.4.3.19 -> 60 86 48 01 65 03 04 03 13
const ml_dsa_44_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
const ml_dsa_65_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
const ml_dsa_87_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };

/// ML-DSA raw public-key sizes (FIPS 204): 44=1312, 65=1952, 87=2592.
fn mlDsaPubKeyLen(alg: SigAlg) usize {
    return switch (alg) {
        .ml_dsa_44 => 1312,
        .ml_dsa_65 => 1952,
        .ml_dsa_87 => 2592,
        else => unreachable,
    };
}

/// Return the ML-DSA level for a `signatureAlgorithm`/SPKI OID body, or null.
/// Used by x509.verifyCertSig / inferSignatureAlgorithm.
pub fn oidIsMlDsa(oid: []const u8) ?SigAlg {
    if (std.mem.eql(u8, oid, &ml_dsa_44_oid)) return .ml_dsa_44;
    if (std.mem.eql(u8, oid, &ml_dsa_65_oid)) return .ml_dsa_65;
    if (std.mem.eql(u8, oid, &ml_dsa_87_oid)) return .ml_dsa_87;
    return null;
}

/// Parse an ML-DSA SubjectPublicKeyInfo. Mirrors `parseEd25519Spki`: read
/// the outer SEQUENCE -> AlgorithmIdentifier SEQUENCE -> OID (matched
/// against the three ML-DSA OIDs), then the subjectPublicKey BIT STRING
/// (the raw ML-DSA public key, 1312/1952/2592 bytes). The returned
/// `raw_pubkey` slice references `spki_der` (no allocation). Returns
/// `error.UnexpectedAlgorithm` for a non-ML-DSA SPKI so callers can chain.
pub fn parseMlDsaSpki(spki_der: []const u8) !struct { alg: SigAlg, raw_pubkey: []const u8 } {
    var d = asn1.Decoder.init(spki_der);
    const seq = try d.readSequence();
    var s1 = asn1.Decoder.init(seq);
    const algo_seq = try s1.readSequence();
    var a1 = asn1.Decoder.init(algo_seq);
    const algo_oid = try a1.readOID();
    const alg = oidIsMlDsa(algo_oid) orelse return error.UnexpectedAlgorithm;
    const bitstr = try s1.readBitString();
    if (bitstr.len != mlDsaPubKeyLen(alg)) return error.InvalidPublicKey;
    return .{ .alg = alg, .raw_pubkey = bitstr };
}

/// Wrap an ML-DSA raw public key (exported from a cb.Sig.KeyPair) as a DER
/// SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID }, BIT STRING(00 || key) }.
/// Writes into `out` and returns the SPKI slice. Test/helper use (x509
/// ML-DSA round-trip); no std_shim support (PQC is fips-only).
pub fn exportMlDsaSpki(kp: *cb.Sig.KeyPair, out: []u8) ![]u8 {
    // Export the raw provider public key.
    var raw_buf: [4096]u8 = undefined;
    const raw_len = try kp.publicBytes(&raw_buf);
    const raw = raw_buf[0..raw_len];
    // Determine the level by the exported key length.
    const oid: []const u8 = switch (raw_len) {
        1312 => &ml_dsa_44_oid,
        1952 => &ml_dsa_65_oid,
        2592 => &ml_dsa_87_oid,
        else => return error.InvalidPublicKey,
    };
    // BIT STRING value = 0x00 (unused bits) || raw key.
    // AlgorithmIdentifier SEQUENCE = 30 len (06 09 <oid>).
    const algid_len = 2 + oid.len; // OID TLV
    const bitstr_content_len = 1 + raw.len;
    const bitstr_tlv_len = 1 + derLenSize(bitstr_content_len) + bitstr_content_len;
    const algid_tlv_len = 1 + derLenSize(algid_len) + algid_len;
    const seq_content_len = algid_tlv_len + bitstr_tlv_len;
    const total = 1 + derLenSize(seq_content_len) + seq_content_len;
    if (out.len < total) return error.BufferTooSmall;
    var w = DerWriter{ .buf = out, .pos = 0 };
    try w.tag(0x30);
    try w.len(seq_content_len);
    // AlgorithmIdentifier
    try w.tag(0x30);
    try w.len(algid_len);
    try w.tag(0x06);
    try w.len(oid.len);
    try w.bytes(oid);
    // subjectPublicKey BIT STRING
    try w.tag(0x03);
    try w.len(bitstr_content_len);
    try w.byte(0x00);
    try w.bytes(raw);
    return out[0..w.pos];
}

/// Number of bytes a DER definite length encoding occupies for `n`.
fn derLenSize(n: usize) usize {
    if (n < 0x80) return 1;
    if (n <= 0xff) return 2;
    if (n <= 0xffff) return 3;
    return 4;
}

const DerWriter = struct {
    buf: []u8,
    pos: usize,
    fn tag(self: *DerWriter, t: u8) !void {
        return self.byte(t);
    }
    fn byte(self: *DerWriter, b: u8) !void {
        if (self.pos >= self.buf.len) return error.BufferTooSmall;
        self.buf[self.pos] = b;
        self.pos += 1;
    }
    fn bytes(self: *DerWriter, b: []const u8) !void {
        if (self.pos + b.len > self.buf.len) return error.BufferTooSmall;
        @memcpy(self.buf[self.pos .. self.pos + b.len], b);
        self.pos += b.len;
    }
    fn len(self: *DerWriter, n: usize) !void {
        if (n < 0x80) {
            try self.byte(@intCast(n));
        } else if (n <= 0xff) {
            try self.byte(0x81);
            try self.byte(@intCast(n));
        } else if (n <= 0xffff) {
            try self.byte(0x82);
            try self.byte(@intCast(n >> 8));
            try self.byte(@intCast(n & 0xff));
        } else {
            try self.byte(0x83);
            try self.byte(@intCast(n >> 16));
            try self.byte(@intCast((n >> 8) & 0xff));
            try self.byte(@intCast(n & 0xff));
        }
    }
};

/// The seed of an Ed25519 private key in PKCS#8 (RFC 8410 §7).
///
/// Like every reader of our own keys it fails with `BadKey` only. The decoder's
/// errors would say that the peer sent something malformed.
fn parsePkcs8Ed25519PrivateKey(der: []const u8) error{BadKey}![32]u8 {
    return ed25519Seed(der) catch error.BadKey;
}

fn ed25519Seed(der: []const u8) ![32]u8 {
    const info = try readPrivateKeyInfo(der);
    var algorithm = asn1.Decoder.init(info.algorithm);
    if (!std.mem.eql(u8, try algorithm.readOID(), "\x2b\x65\x70")) return error.BadKey; // id-Ed25519
    var private_key = asn1.Decoder.init(info.private_key);
    const seed = try private_key.readOctetString();
    if (seed.len != 32 or !atEnd(private_key)) return error.BadKey;
    return seed[0..32].*;
}

const EcCurve = struct { oid: []const u8, scalar_len: usize };
const curve_p256 = EcCurve{ .oid = "\x2a\x86\x48\xce\x3d\x03\x01\x07", .scalar_len = 32 };
const curve_p384 = EcCurve{ .oid = "\x2b\x81\x04\x00\x22", .scalar_len = 48 };

/// The private scalar of an ECDSA key on `curve`, a slice of `der`. Accepts a
/// PrivateKeyInfo (PKCS#8, RFC 5208 and RFC 5958) and a bare ECPrivateKey (SEC1,
/// RFC 5915), as `openssl ecparam -genkey` writes it. Anything else is `BadKey`:
/// bytes that only look like a key must not sign. The public key that either may
/// carry is not compared with the scalar.
fn ecPrivateScalar(curve: EcCurve, der: []const u8) error{BadKey}![]const u8 {
    return ecScalar(curve, der) catch error.BadKey;
}

fn ecScalar(curve: EcCurve, der: []const u8) ![]const u8 {
    var fields = try onlySequence(der);
    _ = try fields.readInteger();
    if (nextTagIs(fields, 0x04)) return ecPrivateKeyScalar(curve, der);
    const info = try readPrivateKeyInfo(der);
    var algorithm = asn1.Decoder.init(info.algorithm);
    if (!std.mem.eql(u8, try algorithm.readOID(), "\x2a\x86\x48\xce\x3d\x02\x01")) return error.BadKey; // id-ecPublicKey
    if (!std.mem.eql(u8, try algorithm.readOID(), curve.oid) or !atEnd(algorithm)) return error.BadKey;
    return ecPrivateKeyScalar(curve, info.private_key);
}

/// `ecPrivateScalar` of an ECPrivateKey, which is version 1, the scalar and
/// optionally the curve as [0] and the public key as [1].
fn ecPrivateKeyScalar(curve: EcCurve, der: []const u8) ![]const u8 {
    var key = try onlySequence(der);
    if (try key.readInteger() != 1) return error.BadKey;
    var scalar = try key.readOctetString();
    // GnuTLS encodes it as an INTEGER would be: with a zero byte in front if the
    // first bit is set. RFC 5915 §3 asks for exactly the length of the curve.
    if (scalar.len == curve.scalar_len + 1 and scalar[0] == 0) scalar = scalar[1..];
    if (scalar.len != curve.scalar_len) return error.BadKey;
    if (nextTagIs(key, 0xa0)) {
        var parameters = asn1.Decoder.init((try key.readTLV()).val);
        if (!std.mem.eql(u8, try parameters.readOID(), curve.oid) or !atEnd(parameters)) return error.BadKey;
    }
    if (nextTagIs(key, 0xa1)) _ = try key.readTLV();
    if (!atEnd(key)) return error.BadKey;
    return scalar;
}

const PrivateKeyInfo = struct { algorithm: []const u8, private_key: []const u8 };

/// Split a PrivateKeyInfo: version 0 (RFC 5208), or version 1 (RFC 5958), which
/// may carry the public key. After the key come optional attributes, as [0], and
/// that public key, as [1]. Neither is read.
fn readPrivateKeyInfo(der: []const u8) !PrivateKeyInfo {
    var info = try onlySequence(der);
    const version = try info.readInteger();
    if (version > 1) return error.BadKey;
    const out: PrivateKeyInfo = .{ .algorithm = try info.readSequence(), .private_key = try info.readOctetString() };
    if (nextTagIs(info, 0xa0)) _ = try info.readTLV();
    // The tag is 0x81. Some versions of ring, a Rust library, write 0xa1.
    if (version == 1 and (nextTagIs(info, 0x81) or nextTagIs(info, 0xa1))) _ = try info.readTLV();
    if (!atEnd(info)) return error.BadKey;
    return out;
}

fn nextTagIs(d: asn1.Decoder, tag: u8) bool {
    return !atEnd(d) and d.buf[d.off] == tag;
}

fn atEnd(d: asn1.Decoder) bool {
    return d.off == d.buf.len;
}

/// The content of the SEQUENCE that `der` consists of.
fn onlySequence(der: []const u8) !asn1.Decoder {
    var d = asn1.Decoder.init(der);
    const content = try d.readSequence();
    if (!atEnd(d)) return error.BadKey;
    return asn1.Decoder.init(content);
}

// ---- FIPS dual-mode CertificateVerify tests (Task 4) -------------------------
//
// Ed25519 test fixtures: a deterministic keypair built from a fixed seed,
// wrapped as PKCS#8 (private) and SPKI (public) so both the std-table path
// (-Dfips=false) and the cb.Sig path (-Dfips=true) sign/verify the SAME
// vector. Hoisted to file scope so future tests can share them.
const ed25519_test_seed: [32]u8 = .{
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfe, 0xbf, 0x5e, 0x9b, 0x0c, 0x0d, 0x4f, 0x8a, 0x7f, 0x5d, 0x2e,
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfe, 0xbf, 0x5e, 0x9b, 0x0c, 0x0d, 0x4f, 0x8a, 0x7f, 0x5d, 0x2e,
};

// SPKI header: SEQUENCE { AlgorithmIdentifier { id-Ed25519 }, BIT STRING }.
// 30 2a 30 05 06 03 2b 65 70 03 21 00 precedes the 32-byte public key.
const ed25519_spki_header = [_]u8{
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
};

/// Build the 44-byte Ed25519 SPKI for the deterministic test key at RUNTIME
/// (comptime key derivation exceeds Zig's backwards-branch budget).
fn ed25519TestSpki() [44]u8 {
    const kp = Ed25519.KeyPair.generateDeterministic(ed25519_test_seed) catch unreachable;
    var out: [44]u8 = undefined;
    @memcpy(out[0..12], &ed25519_spki_header);
    const pk = kp.public_key.toBytes();
    @memcpy(out[12..44], &pk);
    return out;
}

// PKCS#8 PrivateKeyInfo for Ed25519:
// 30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 || 32-byte seed.
const ed25519_test_pkcs8: [48]u8 = .{
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
} ++ ed25519_test_seed;

// ML-DSA-65 handshake signature: sign the CertificateVerify content and
// verify it round-trips. PQC sigs are fips-only; skip under std_shim.
test "FIPS seam - ML-DSA-65 CertificateVerify round trip" {
    const cb_local = @import("crypto_backend");
    if (comptime !cb_local.fips_enabled) return error.SkipZigTest;
    var kp = try cb_local.Sig.generate(.ml_dsa_65);
    defer kp.deinit();
    // CertificateVerify content = 64*0x20 || context || 0x00 || transcript_hash.
    var content: [64 + 33 + 1 + 32]u8 = undefined;
    @memset(content[0..64], 0x20);
    const ctx = "TLS 1.3, server CertificateVerify";
    @memcpy(content[64 .. 64 + ctx.len], ctx);
    content[64 + ctx.len] = 0x00;
    @memset(content[64 + ctx.len + 1 ..], 0xAB);
    var sig_buf: [5120]u8 = undefined;
    const n = try cb_local.Sig.sign(.ml_dsa_65, &kp, &content, &sig_buf);
    try cb_local.Sig.verify(.ml_dsa_65, &kp, &content, sig_buf[0..n]);
    try std.testing.expectError(error.VerifyFailed, cb_local.Sig.verify(.ml_dsa_65, &kp, content[0 .. content.len - 1], sig_buf[0..n]));
}

test "FIPS seam - SigAlg gains ML-DSA variants" {
    try std.testing.expectEqual(SigAlg.ml_dsa_65, try fromTls13SignatureScheme(@as(u16, 0x0905)));
}

// Classical Ed25519 CertificateVerify routed through cb.Sig under fips
// (and the std table when off): sign with a real PKCS#8 key, then verify
// against its SPKI. Same vector exercises BOTH backends.
test "FIPS seam - classical Ed25519 CertificateVerify sign+verify parity" {
    const alloc = std.testing.allocator;
    const ctx = "TLS 1.3, server CertificateVerify";
    var th: [32]u8 = undefined;
    @memset(&th, 0x5A);
    const spki = ed25519TestSpki();
    const signature = try signCertificateVerify(.ed25519, &ed25519_test_pkcs8, ctx, &th, alloc);
    defer alloc.free(signature);
    const ok = try verifyCertificateVerify(.ed25519, &spki, signature, ctx, &th, alloc);
    try std.testing.expect(ok);
    // tamper -> reject
    var bad = try alloc.dupe(u8, signature);
    defer alloc.free(bad);
    bad[0] ^= 0xFF;
    const bad_ok = try verifyCertificateVerify(.ed25519, &spki, bad, ctx, &th, alloc);
    try std.testing.expect(!bad_ok);
}

// Task 8: ML-DSA SPKI parsing is backend-agnostic (pure DER), so it runs
// in BOTH modes. Under std_shim, hand-roll an ML-DSA-65 SPKI with a zero
// 1952-byte key; under fips, the provider-export round-trip is covered by
// the x509 test, so skip here.
test "parseMlDsaSpki extracts level + raw public key" {
    const cb_local = @import("crypto_backend");
    if (comptime cb_local.fips_enabled) return error.SkipZigTest;
    // ML-DSA-65 SPKI: SEQUENCE { SEQUENCE { OID ml-dsa-65 }, BIT STRING { 00 || 1952 zero bytes } }.
    const oid = ml_dsa_65_oid; // 9 bytes
    const algid_content_len: usize = 2 + oid.len; // 06 09 <oid>  => 11
    const key_len: usize = 1952;
    const bitstr_content_len: usize = 1 + key_len; // 1953
    var spki: [2048]u8 = undefined;
    var w = DerWriter{ .buf = &spki, .pos = 0 };
    // outer SEQUENCE
    const bitstr_tlv_len = 1 + derLenSize(bitstr_content_len) + bitstr_content_len;
    const algid_tlv_len = 1 + derLenSize(algid_content_len) + algid_content_len;
    const seq_content_len = algid_tlv_len + bitstr_tlv_len;
    try w.tag(0x30);
    try w.len(seq_content_len);
    try w.tag(0x30);
    try w.len(algid_content_len);
    try w.tag(0x06);
    try w.len(oid.len);
    try w.bytes(&oid);
    try w.tag(0x03);
    try w.len(bitstr_content_len);
    try w.byte(0x00);
    var i: usize = 0;
    while (i < key_len) : (i += 1) try w.byte(0x00);
    const parsed = try parseMlDsaSpki(spki[0..w.pos]);
    try std.testing.expectEqual(SigAlg.ml_dsa_65, parsed.alg);
    try std.testing.expectEqual(@as(usize, 1952), parsed.raw_pubkey.len);
}

// ---- Scheme/key binding (RFC 8446 §4.2.3) ------------------------------------
//
// The scheme in CertificateVerify is chosen by the peer. It must match the
// certificate's key type and curve. Every signature below is cryptographically
// valid under its own key, so only the binding can reject it.

const binding_context = "TLS 1.3, server CertificateVerify";
const binding_hash = [_]u8{0x5A} ** 32;

fn hexFixture(comptime hex: []const u8) [hex.len / 2]u8 {
    @setEvalBranchQuota(20_000);
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

// RSA-2048 public key; the signatures cover `binding_context`/`binding_hash`.
// The private key was discarded.
const rsa_binding_spki = hexFixture(
    "30820122300d06092a864886f70d01010105000382010f003082010a0282010100e9f60ce416e3e92cb28d0dec2395c7" ++
        "4d9275e67fe8f47907ab46a48e0e140379de64563e4d2534fbe18024852bece6734234b9286f8cb0386bb255184479e0" ++
        "a3a645cf40468f45c7263bca1ba2de547e8f0cc3ed217eb3f479ced02af450e90144e8c19fd1fd1c296df70897ecc33d" ++
        "af8495f6d082e6ccf3955519f38500d7eeaf7a216b218c2ca6c53293ea198c54388e68bd12dd059192d2379aeeee7014" ++
        "293551c4bf4edfb13de162a6283d97d546d922edc40fdcd56fe2971b7cce2e825ef49d4b194113efd47563975ade95f0" ++
        "97ab33064fbd7d88632438d78174144047b1e262ba77eec1038be79e87127cb35a89c6a440a1c779fbbbaaf4d09a45b9" ++
        "510203010001",
);
const rsa_binding_pkcs1_sha256 = hexFixture(
    "391e7d1f9b217b346d1994faa386abd91880f6ec4ab6fc6e562e05474ac062b5bfe35d86adc7fc520b79d5620fe24e68" ++
        "83789bc20b10cc603b9f30a405fa4c6ffc427230a6bf288b9cbb89582bf661c9451c9b517121a86e0febed48c758a45e" ++
        "50a0d9566a4c9269763aac8c4326a88bed2e0774fcb88f4be24e6f2fe85584de84b8db890c1b8d52cdbae3eb0e2856d1" ++
        "673bc42d8893652138d7e0060a845d2a53d1cb227290053c0821f2a8f84b2c9d9bcf6dd7ada996b4efa7b061ca5b54f0" ++
        "88ab51f517e9f5894f384ae3ef961e129cad41b6eff965b85a84eb2db2ea0d7cc3380a27b6ad7884dfb5e72de3ee12c1" ++
        "3130a94ec23d4a52961b61999226e3c3",
);
const rsa_binding_pkcs1_sha384 = hexFixture(
    "7ca506780737b06cb3b689c9a8a82b91f526d5f04031d6277252789682ffd00c5fb8e95a85614ee4199322b52484bf79" ++
        "8e01af56d5de77f2d45817962e79a2f24a5c1c7dfefb753b1b44986df3658a13c6be8e690fb4312dc0b98f0cc20e4385" ++
        "aa5b3504f796e6286343cbb69a52c013b98feecbd821961061003216da29f8c1ccdebae6c8198b323f53a7d0669ce321" ++
        "9bab23f224156d1be5a532dc1e970529d5370c26154fb06c7b4587f80215ec9ed61d5ee9ae5b0a722eb2aa1786835140" ++
        "0305c21b5531969e39e5418bc301f2705721e30d352ec73c47498cc3db406c6462b69c343abaa59e4d0af736c553eb83" ++
        "afcc009ef1e94b8d7d348ee1ee1c861a",
);
const rsa_binding_pss_sha256 = hexFixture(
    "be5136910e30ae452ba086065e7759b3959dabb4c003702ebb909ba65c0da1bbfb777c46df7b8429689c36369396471a" ++
        "d5748b3481e2093c7b7424148f647c1207064c3f5e8772276496c8de3da9bbaa242f33e98737b6db71b45b6b0da4b119" ++
        "868390f852aa62102a734c00adc976eb4f371a2c21d5fdefd56103636de47dae65c104918117f1e3007b9269a19ccd96" ++
        "ebbfa0335c82d5f6f953095a5342d8d4cfbd977be09bafe828dcd38f58a201f907ac2ba1ad397a752977a9bd620f53c9" ++
        "af5d2bd6c3b8531d1e6bd101cb870b317f8381a4c8d1bc8decfbe60944f069afca2968fce68c03178c2b012a30ad8eae" ++
        "0f8ab0b9ee9ae76be71af9b17aac65b4",
);

fn verifyBinding(alg: SigAlg, spki: []const u8, signature: []const u8) !bool {
    return verifyCertificateVerify(alg, spki, signature, binding_context, &binding_hash, std.testing.allocator);
}

/// Both builds report a key that does not fit the scheme as a bad signature.
/// Only a scheme that this build does not have at all is an error.
fn expectRejected(alg: SigAlg, spki: []const u8, signature: []const u8) !void {
    if (!cb.fips_enabled and isMlDsa(alg))
        return std.testing.expectError(error.Unsupported, verifyBinding(alg, spki, signature));
    try std.testing.expect(!try verifyBinding(alg, spki, signature));
}

fn EcFixture(comptime Curve: type, comptime Hash: type, comptime spki_prefix: []const u8) type {
    const Scheme = std.crypto.sign.ecdsa.Ecdsa(Curve, Hash); // fips-exempt: test-only signer, independent of the backend under test
    return struct {
        spki: [spki_prefix.len + Scheme.PublicKey.uncompressed_sec1_encoded_length]u8,
        der_buf: [Scheme.Signature.der_encoded_length_max]u8,
        der_len: usize,

        fn init() !@This() {
            const key = try Scheme.KeyPair.generateDeterministic([_]u8{0x42} ** Scheme.KeyPair.seed_length);
            var buf: [512]u8 = undefined;
            const content = try tls13_build_context_and_hash(.ed25519, binding_context, &binding_hash, &buf);
            const signature = try key.sign(content, null);
            var self: @This() = undefined;
            self.spki = spki_prefix[0..spki_prefix.len].* ++ key.public_key.toUncompressedSec1();
            self.der_len = signature.toDer(&self.der_buf).len;
            return self;
        }

        fn sig(self: *const @This()) []const u8 {
            return self.der_buf[0..self.der_len];
        }
    };
}

const p256_spki_prefix = hexFixture("3059301306072a8648ce3d020106082a8648ce3d030107034200");
const p384_spki_prefix = hexFixture("3076301006072a8648ce3d020106052b81040022036200");

test "CertificateVerify accepts a key that matches the scheme" {
    const p256 = try EcFixture(std.crypto.ecc.P256, Sha256, &p256_spki_prefix).init();
    try std.testing.expect(try verifyBinding(.ecdsa_secp256r1_sha256, &p256.spki, p256.sig()));
    const p384 = try EcFixture(std.crypto.ecc.P384, Sha384, &p384_spki_prefix).init();
    try std.testing.expect(try verifyBinding(.ecdsa_secp384r1_sha384, &p384.spki, p384.sig()));
    try std.testing.expect(try verifyBinding(.rsa_pss_sha256, &rsa_binding_spki, &rsa_binding_pss_sha256));
}

test "CertificateVerify accepts a compressed EC key only in FIPS mode" {
    // Known difference, see parseEcdsaSpki and docs/FIPS.md section 3.
    const p256 = try EcFixture(std.crypto.ecc.P256, Sha256, &p256_spki_prefix).init();
    const point = p256.spki[p256_spki_prefix.len..];
    const prefix = hexFixture("3039301306072a8648ce3d020106082a8648ce3d030107032200");
    const spki = prefix ++ [_]u8{2 + (point[64] & 1)} ++ point[1..33].*;
    try std.testing.expectEqual(cb.fips_enabled, try verifyBinding(.ecdsa_secp256r1_sha256, &spki, p256.sig()));
    // Issuer keys in a chain go through parseEcdsaSpki in both builds.
    try std.testing.expectError(error.InvalidEcPoint, parseEcdsaSpki(&spki, std.testing.allocator));
}

test "CertificateVerify rejects an RSA key under an ECDSA scheme" {
    // PKCS#1 v1.5, which RFC 8446 §4.4.3 also forbids in CertificateVerify.
    try expectRejected(.ecdsa_secp256r1_sha256, &rsa_binding_spki, &rsa_binding_pkcs1_sha256);
    try expectRejected(.ecdsa_secp384r1_sha384, &rsa_binding_spki, &rsa_binding_pkcs1_sha384);
}

test "CertificateVerify rejects a P-384 key under the P-256 scheme" {
    const key = try EcFixture(std.crypto.ecc.P384, Sha256, &p384_spki_prefix).init();
    try expectRejected(.ecdsa_secp256r1_sha256, &key.spki, key.sig());
}

test "CertificateVerify rejects a P-256 key under the P-384 scheme" {
    const key = try EcFixture(std.crypto.ecc.P256, Sha384, &p256_spki_prefix).init();
    try expectRejected(.ecdsa_secp384r1_sha384, &key.spki, key.sig());
}

test "CertificateVerify rejects non-RSA and non-Ed25519 keys under those schemes" {
    const p256 = try EcFixture(std.crypto.ecc.P256, Sha256, &p256_spki_prefix).init();
    try expectRejected(.rsa_pss_sha256, &p256.spki, p256.sig());
    try expectRejected(.ed25519, &p256.spki, p256.sig());
    try expectRejected(.rsa_pss_sha256, &rsa_binding_spki, &rsa_binding_pkcs1_sha256);
    try expectRejected(.ed25519, &rsa_binding_spki, &rsa_binding_pss_sha256);
}

test "CertificateVerify rejects an Ed25519 key under an ML-DSA scheme" {
    const spki = ed25519TestSpki();
    const signature = try signCertificateVerify(.ed25519, &ed25519_test_pkcs8, binding_context, &binding_hash, std.testing.allocator);
    defer std.testing.allocator.free(signature);
    try std.testing.expect(try verifyBinding(.ed25519, &spki, signature));
    try expectRejected(.ml_dsa_44, &spki, signature);
    try expectRejected(.ml_dsa_65, &spki, signature);
    try expectRejected(.ml_dsa_87, &spki, signature);
}

test "CertificateVerify rejects EC and RSA keys under an ML-DSA scheme" {
    const p256 = try EcFixture(std.crypto.ecc.P256, Sha256, &p256_spki_prefix).init();
    try expectRejected(.ml_dsa_65, &p256.spki, p256.sig());
    try expectRejected(.ml_dsa_65, &rsa_binding_spki, &rsa_binding_pkcs1_sha256);
}

test "CertificateVerify binds the ML-DSA parameter set" {
    if (comptime !cb.fips_enabled) return error.SkipZigTest;
    var kp = try cb.Sig.generate(.ml_dsa_44);
    defer kp.deinit();
    var spki_buf: [4096]u8 = undefined;
    const spki = try exportMlDsaSpki(&kp, &spki_buf);
    var content_buf: [512]u8 = undefined;
    const content = try tls13_build_context_and_hash(.ml_dsa_44, binding_context, &binding_hash, &content_buf);
    var sig_buf: [5120]u8 = undefined;
    const n = try cb.Sig.sign(.ml_dsa_44, &kp, content, &sig_buf);
    try std.testing.expect(try verifyBinding(.ml_dsa_44, spki, sig_buf[0..n]));
    try expectRejected(.ml_dsa_65, spki, sig_buf[0..n]);
}

test "CertificateVerify rejects an EC key nested in an ML-DSA public key" {
    // An ML-DSA public key is an opaque string of fixed length, so it can hold
    // a complete EC SubjectPublicKeyInfo. The provider must not decode that.
    const p256 = try EcFixture(std.crypto.ecc.P256, Sha256, &p256_spki_prefix).init();
    var spki_buf: [2048]u8 = undefined;
    const spki = try nestInMlDsa65Spki(&p256.spki, &spki_buf);
    try std.testing.expectEqual(SigAlg.ml_dsa_65, (try parseMlDsaSpki(spki)).alg);
    try expectRejected(.ml_dsa_65, spki, p256.sig());
}

test "CertificateVerify rejects a malformed key and a curve it does not know" {
    const p256 = try EcFixture(std.crypto.ecc.P256, Sha256, &p256_spki_prefix).init();
    // P-521, and an algorithm identifier without a curve.
    const p521 = hexFixture("3018301006072a8648ce3d020106052b810400230304000401ff");
    const no_curve = hexFixture("3010300906072a8648ce3d020103030004ff");
    for ([_]SigAlg{ .ed25519, .rsa_pss_sha256, .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 }) |alg| {
        for ([_][]const u8{ "", "\x30", "\x30\x80", "\x04\x00", &p521, &no_curve, p256.spki[0..40], ed25519TestSpki()[0..43] }) |spki|
            try expectRejected(alg, spki, p256.sig());
    }
}

test "CertificateVerify reports a failed allocation as such" {
    if (cb.fips_enabled) return error.SkipZigTest; // allocates nothing
    const p256 = try EcFixture(std.crypto.ecc.P256, Sha256, &p256_spki_prefix).init();
    const nothing = std.testing.failing_allocator;
    try std.testing.expectError(error.OutOfMemory, verifyCertificateVerify(.ecdsa_secp256r1_sha256, &p256.spki, p256.sig(), binding_context, &binding_hash, nothing));
    try std.testing.expectError(error.OutOfMemory, verifyCertificateVerify(.rsa_pss_sha256, &rsa_binding_spki, &rsa_binding_pss_sha256, binding_context, &binding_hash, nothing));
}

/// ML-DSA-65 SPKI whose key bytes start with `inner` and end in zeros.
fn nestInMlDsa65Spki(inner: []const u8, out: []u8) ![]u8 {
    const key_len = 1952;
    var w = DerWriter{ .buf = out, .pos = 0 };
    try w.tag(0x30);
    try w.len(2 + 2 + ml_dsa_65_oid.len + 4 + 1 + key_len);
    try w.tag(0x30);
    try w.len(2 + ml_dsa_65_oid.len);
    try w.tag(0x06);
    try w.len(ml_dsa_65_oid.len);
    try w.bytes(&ml_dsa_65_oid);
    try w.tag(0x03);
    try w.len(1 + key_len);
    try w.byte(0x00);
    try w.bytes(inner);
    for (inner.len..key_len) |_| try w.byte(0x00);
    return out[0..w.pos];
}

// ---- ECDSA P-256 private keys ------------------------------------------------

const EcdsaP256 = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P256, Sha256);

/// Test encodings of the P-256 key with a fixed scalar.
const P256Fixture = struct {
    const scalar = [_]u8{0x11} ** 31 ++ [_]u8{0x22};
    const curve_oid = "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
    const algorithm = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" ++ curve_oid;
    const p384_oid = "\x06\x05\x2b\x81\x04\x00\x22";

    /// ECPrivateKey (RFC 5915), without and with the curve.
    const sec1 = "\x30\x25\x02\x01\x01\x04\x20" ++ scalar;
    const sec1_curve = "\x30\x31\x02\x01\x01\x04\x20" ++ scalar ++ "\xa0\x0a" ++ curve_oid;
    const sec1_p384 = "\x30\x2e\x02\x01\x01\x04\x20" ++ scalar ++ "\xa0\x07" ++ p384_oid;
    /// PrivateKeyInfo (RFC 5208) around them.
    const pkcs8 = "\x30\x41\x02\x01\x00" ++ algorithm ++ "\x04\x27" ++ sec1;
    const pkcs8_curve = "\x30\x4d\x02\x01\x00" ++ algorithm ++ "\x04\x33" ++ sec1_curve;
    const pkcs8_p384 = "\x30\x3e\x02\x01\x00\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" ++ p384_oid ++ "\x04\x27" ++ sec1;

    fn spki() ![91]u8 {
        const pair = try EcdsaP256.KeyPair.fromSecretKey(try EcdsaP256.SecretKey.fromBytes(scalar));
        return ("\x30\x59" ++ algorithm ++ "\x03\x42\x00").* ++ pair.public_key.toUncompressedSec1();
    }

    fn sign(der: []const u8) ![]u8 {
        return signCertificateVerify(.ecdsa_secp256r1_sha256, der, "TLS 1.3, server CertificateVerify", &([_]u8{0xab} ** 32), std.testing.allocator);
    }
};

test "ECDSA P-256: PKCS#8 and SEC1 private keys sign" {
    const spki = try P256Fixture.spki();
    for ([_][]const u8{
        P256Fixture.pkcs8, P256Fixture.pkcs8_curve, P256Fixture.sec1, P256Fixture.sec1_curve,
    }) |der| {
        const signature = try P256Fixture.sign(der);
        defer std.testing.allocator.free(signature);
        try std.testing.expect(try verifyCertificateVerify(.ecdsa_secp256r1_sha256, &spki, signature, "TLS 1.3, server CertificateVerify", &([_]u8{0xab} ** 32), std.testing.allocator));
    }
}

test "ECDSA: a scalar with one zero byte in front, as GnuTLS writes it" {
    const scalar = "\x00" ++ P256Fixture.scalar;
    const sec1 = "\x30\x26\x02\x01\x01\x04\x21" ++ scalar;
    const pkcs8 = "\x30\x42\x02\x01\x00" ++ P256Fixture.algorithm ++ "\x04\x28" ++ sec1;
    const spki = try P256Fixture.spki();
    for ([_][]const u8{ sec1, pkcs8 }) |der| {
        const signature = try P256Fixture.sign(der);
        defer std.testing.allocator.free(signature);
        try std.testing.expect(try verifyCertificateVerify(.ecdsa_secp256r1_sha256, &spki, signature, "TLS 1.3, server CertificateVerify", &([_]u8{0xab} ** 32), std.testing.allocator));
    }
    const p384_scalar = [_]u8{0x11} ** 48;
    try std.testing.expectEqualSlices(u8, &p384_scalar, try ecPrivateScalar(curve_p384, "\x30\x36\x02\x01\x01\x04\x31\x00" ++ p384_scalar));

    for ([_][]const u8{
        "\x30\x27\x02\x01\x01\x04\x22\x00" ++ scalar, // two zero bytes
        "\x30\x26\x02\x01\x01\x04\x21\x01" ++ P256Fixture.scalar, // not zero
        "\x30\x24\x02\x01\x01\x04\x1f" ++ P256Fixture.scalar[1..], // too short
    }) |der| try expectNoP256Key(der);
}

test "ECDSA P-256: a PKCS#8 key that carries its public key signs" {
    const spki = try P256Fixture.spki();
    const point = spki[26..].*;
    const v1 = "\x02\x01\x01" ++ P256Fixture.algorithm ++ "\x04\x27" ++ P256Fixture.sec1;
    const implicit = ("\x30\x81\x85" ++ v1 ++ "\x81\x42\x00").* ++ point;
    const explicit = ("\x30\x81\x87" ++ v1 ++ "\xa1\x44\x03\x42\x00").* ++ point; // as old versions of ring
    for ([_][]const u8{ &implicit, &explicit }) |der| {
        const signature = try P256Fixture.sign(der);
        defer std.testing.allocator.free(signature);
        try std.testing.expect(try verifyCertificateVerify(.ecdsa_secp256r1_sha256, &spki, signature, "TLS 1.3, server CertificateVerify", &([_]u8{0xab} ** 32), std.testing.allocator));
    }
}

fn expectNoP256Key(der: []const u8) !void {
    if (P256Fixture.sign(der)) |signature| {
        std.testing.allocator.free(signature);
        return error.TestSignedWithAnotherKey;
    } else |err| try std.testing.expectEqual(error.BadKey, err);
}

/// A DER value of up to 127 bytes.
fn shortTlv(comptime tag: u8, comptime content: []const u8) []const u8 {
    return &[_]u8{ tag, content.len } ++ content;
}

test "ECDSA P-256: a private key may carry what its format allows, in that order" {
    const T = P256Fixture;
    const head = "\x02\x01\x01\x04\x20" ++ T.scalar;
    const params = "\xa0\x0a" ++ T.curve_oid;
    const p384 = "\xa0\x07" ++ T.p384_oid;
    const public = "\xa1\x05\x03\x03\x00\x04\x01";
    const attributes = "\xa0\x02\x31\x00";

    // ECPrivateKey ::= SEQUENCE { 1, scalar, [0] curve OPTIONAL, [1] public key OPTIONAL }
    inline for (.{ public, params ++ public }) |rest|
        try std.testing.expectEqualSlices(u8, &T.scalar, try ecPrivateScalar(curve_p256, shortTlv(0x30, head ++ rest)));
    inline for (.{
        public ++ params, // out of order
        public ++ p384,
        public ++ public,
        params ++ params,
        params ++ p384,
        "\xa2\x02\x05\x00",
        params ++ "\x05\x00",
        params ++ public ++ "\x05\x00",
        "\xa0\x0c" ++ T.curve_oid ++ "\x05\x00", // after the curve
        "\xa0\x00",
    }) |rest| {
        try std.testing.expectError(error.BadKey, ecPrivateScalar(curve_p256, shortTlv(0x30, head ++ rest)));
        try std.testing.expectError(error.BadKey, ecPrivateScalar(curve_p256, shortTlv(0x30, "\x02\x01\x00" ++ T.algorithm ++ shortTlv(0x04, shortTlv(0x30, head ++ rest)))));
    }

    // PrivateKeyInfo ::= SEQUENCE { version, algorithm, key, [0] attributes OPTIONAL,
    // [1] public key OPTIONAL, which makes it version 1 }
    const v0 = "\x02\x01\x00" ++ T.algorithm ++ "\x04\x27" ++ T.sec1;
    const v1 = "\x02\x01\x01" ++ v0[3..];
    inline for (.{ v0, v0 ++ attributes, v1, v1 ++ attributes, v1 ++ "\x81\x03\x00\x04\x01", v1 ++ attributes ++ public }) |info|
        try std.testing.expectEqualSlices(u8, &T.scalar, try ecPrivateScalar(curve_p256, shortTlv(0x30, info)));
    inline for (.{
        v0 ++ public,
        v0 ++ attributes ++ attributes,
        v0 ++ "\x05\x00",
        v0 ++ attributes ++ "\x05\x00",
        v1 ++ public ++ attributes,
        v1 ++ public ++ public,
        v1 ++ public ++ "\x05\x00",
    }) |info| try std.testing.expectError(error.BadKey, ecPrivateScalar(curve_p256, shortTlv(0x30, info)));
}

test "ECDSA P-256: a private key out of range is refused" {
    const order = hexFixture("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    try expectNoP256Key("\x30\x25\x02\x01\x01\x04\x20" ++ [_]u8{0} ** 32);
    try expectNoP256Key("\x30\x25\x02\x01\x01\x04\x20" ++ order);
}

test "ECDSA P-256: nothing else is taken for a private key" {
    // Every one has 04 20 and 32 bytes somewhere.
    for ([_][]const u8{
        &ed25519_test_pkcs8,
        P256Fixture.sec1_p384,
        P256Fixture.pkcs8_p384,
        "\x04\x20" ++ P256Fixture.scalar,
        "\x00" ++ P256Fixture.pkcs8,
        P256Fixture.pkcs8 ++ "\x00",
        P256Fixture.sec1 ++ "\x00",
    }) |der| try expectNoP256Key(der);
}

test "ECDSA P-256: a private key cut short is refused" {
    for ([_][]const u8{ P256Fixture.pkcs8_curve, P256Fixture.sec1_curve }) |der| {
        for (0..der.len) |len| try expectNoP256Key(der[0..len]);
    }
}

test "ECDSA P-384: a P-384 private key signs, a P-256 key does not" {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    const scalar = [_]u8{0x11} ** 47 ++ [_]u8{0x22};
    const algorithm = "\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" ++ P256Fixture.p384_oid;
    const der = "\x30\x4e\x02\x01\x00" ++ algorithm ++ "\x04\x37\x30\x35\x02\x01\x01\x04\x30" ++ scalar;
    const pair = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(scalar));
    const spki = ("\x30\x76" ++ algorithm ++ "\x03\x62\x00").* ++ pair.public_key.toUncompressedSec1();

    try std.testing.expectEqualSlices(u8, &scalar, try ecPrivateScalar(curve_p384, der));
    try std.testing.expectError(error.BadKey, ecPrivateScalar(curve_p384, P256Fixture.pkcs8));
    if (!cb.fips_enabled) return; // no P-384 signer
    const context = "TLS 1.3, client CertificateVerify";
    const signature = try signCertificateVerify(.ecdsa_secp384r1_sha384, der, context, &([_]u8{0xab} ** 32), std.testing.allocator);
    defer std.testing.allocator.free(signature);
    try std.testing.expect(try verifyCertificateVerify(.ecdsa_secp384r1_sha384, &spki, signature, context, &([_]u8{0xab} ** 32), std.testing.allocator));
    try std.testing.expectError(error.BadKey, signCertificateVerify(.ecdsa_secp384r1_sha384, P256Fixture.pkcs8, context, &([_]u8{0xab} ** 32), std.testing.allocator));
}

test "Ed25519: a PKCS#8 private key of version 0 or 1 is read, and nothing around it" {
    const seed = ed25519_test_pkcs8[16..48];
    // RFC 5958: version 1 also carries the public key, as [1].
    const v1 = "\x30\x51\x02\x01\x01" ++ ed25519_test_pkcs8[5..48] ++ "\x81\x21\x00" ++ [_]u8{0x5a} ** 32;
    try std.testing.expectEqualSlices(u8, seed, &try parsePkcs8Ed25519PrivateKey(&ed25519_test_pkcs8));
    try std.testing.expectEqualSlices(u8, seed, &try parsePkcs8Ed25519PrivateKey(v1));

    for ([_][]const u8{
        "\x30\x2e\x02\x01\x02" ++ ed25519_test_pkcs8[5..48], // version 2
        "\x30\x30\x02\x01\x00" ++ ed25519_test_pkcs8[5..48] ++ "\x05\x00", // neither attributes nor a public key
        "\x30\x51\x02\x01\x00" ++ v1[5..], // a public key needs version 1
        &(ed25519_test_pkcs8 ++ [_]u8{0}), // after the key
        "\x30\x2f\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x23\x04\x20" ++ seed ++ "\x00", // after the seed
        P256Fixture.pkcs8,
        P256Fixture.sec1,
    }) |der| try expectNoEd25519Key(der);
    for (0..v1.len) |len| try expectNoEd25519Key(v1[0..len]);
}

fn expectNoEd25519Key(der: []const u8) !void {
    try std.testing.expectError(error.BadKey, parsePkcs8Ed25519PrivateKey(der));
}
