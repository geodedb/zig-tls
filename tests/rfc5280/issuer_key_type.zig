//! The issuer's key algorithm must bind the signature check. Only meaningful
//! with -Dfips=true; without it ML-DSA issuers are always refused.

const std = @import("std");
const x509 = @import("x509");
const sig = @import("sig");

test "verifyCertSig rejects an EC key nested in an ML-DSA issuer key" {
    const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256; // fips-exempt: test-only signer
    const key = try P256.KeyPair.generateDeterministic([_]u8{0x42} ** 32);
    const ec_prefix = [_]u8{ 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00 };
    const oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
    // SPKI { ML-DSA-65, BIT STRING(1952 bytes) } whose key bytes start with a
    // complete P-256 SPKI; the key content of ML-DSA is opaque.
    const header = [_]u8{ 0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09 } ++ oid ++ [_]u8{ 0x03, 0x82, 0x07, 0xa1, 0x00 };
    var spki = header ++ [_]u8{0} ** 1952;
    const inner = ec_prefix ++ key.public_key.toUncompressedSec1();
    @memcpy(spki[header.len..][0..inner.len], &inner);
    try std.testing.expectEqual(sig.SigAlg.ml_dsa_65, (try sig.parseMlDsaSpki(&spki)).alg);

    const tbs = "to-be-signed certificate";
    const signature = try key.sign(tbs, null);
    var der: [P256.Signature.der_encoded_length_max]u8 = undefined;
    try std.testing.expect(!x509.verifyCertSig(&spki, tbs, &oid, signature.toDer(&der), std.testing.allocator));
}
