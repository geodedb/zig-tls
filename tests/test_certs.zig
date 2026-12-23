// SPDX-License-Identifier: Apache-2.0
//! Shared embedded X.509 test-certificate fixtures.
//!
//! Conformance tests under tests/conformance/**/ live in nested module roots
//! and cannot `@embedFile` the tests/test_certs/ directory directly (Zig's
//! module path sandbox). This module sits at tests/ root, embeds the DER
//! fixtures once, and re-exports them so any test target can `@import("test_certs")`.

// Real OpenSSL-generated chain: leaf -> intermediate -> root.
// `openssl verify -CAfile root -untrusted intermediate leaf` => OK.
pub const leaf = @embedFile("test_certs/leaf_cert.der");
pub const intermediate = @embedFile("test_certs/intermediate_cert.der");
pub const root = @embedFile("test_certs/root_cert.der");

// Client-auth fixture (gen_client_auth.sh): self-signed, EKU=clientAuth.
pub const client_cert = @embedFile("test_certs/client_cert.der");

// Self-signed single-cert fixtures.
pub const ed25519 = @embedFile("test_certs/ed25519_cert.der");
pub const p256 = @embedFile("test_certs/p256_cert.der");
/// The key of `p256`, as ECPrivateKey (SEC1).
pub const p256_key = @embedFile("test_certs/p256_key.der");
pub const p384 = @embedFile("test_certs/p384_cert.der");
pub const rsa2048 = @embedFile("test_certs/rsa2048_cert.der");
pub const expired = @embedFile("test_certs/expired_cert.der");

// Name-constraint fixtures (gen_name_constraints.sh).
pub const nc_constrained_ca = @embedFile("test_certs/nc_constrained_ca.der");
pub const nc_permitted_leaf = @embedFile("test_certs/nc_permitted_leaf.der");
pub const nc_excluded_leaf = @embedFile("test_certs/nc_excluded_leaf.der");

// OCSP fixtures (gen_ocsp.sh).
pub const ocsp_response_good = @embedFile("test_certs/ocsp_response_good.der");
pub const ocsp_response_revoked = @embedFile("test_certs/ocsp_response_revoked.der");
pub const ocsp_ca = @embedFile("test_certs/ocsp_ca.der");
pub const ocsp_leaf = @embedFile("test_certs/ocsp_leaf.der");

// OCSP issuer selection in a handshake (gen_ocsp_delegated.sh).
pub const ocsp_dg_ca = @embedFile("test_certs/ocsp_dg_ca.der");
pub const ocsp_dg_imposter_ca = @embedFile("test_certs/ocsp_dg_imposter_ca.der");
pub const ocsp_dg_leaf = @embedFile("test_certs/ocsp_dg_leaf.der");
pub const ocsp_dg_leaf_key = @embedFile("test_certs/ocsp_dg_leaf_key.der");
pub const ocsp_dg_direct = @embedFile("test_certs/ocsp_dg_direct.der");
pub const ocsp_dg_imposter = @embedFile("test_certs/ocsp_dg_imposter.der");

// Unusual OCSP responses and CRLs (gen_revocation_cases.py).
pub const rv_ca = @embedFile("test_certs/rv_ca.der");
pub const rv_leaf = @embedFile("test_certs/rv_leaf.der");
pub const rv_leaf_key = @embedFile("test_certs/rv_leaf_key.der");
pub const rv_ms_leaf = @embedFile("test_certs/rv_ms_leaf.der");
pub const rv_ms_leaf_key = @embedFile("test_certs/rv_ms_leaf_key.der");
pub const rv_other_first = @embedFile("test_certs/rv_other_first.der");
pub const rv_sha1 = @embedFile("test_certs/rv_sha1.der");
pub const rv_sha1_revoked = @embedFile("test_certs/rv_sha1_revoked.der");
pub const rv_sha1_serial = @embedFile("test_certs/rv_sha1_serial.der");
pub const rv_sha1_forged = @embedFile("test_certs/rv_sha1_forged.der");
pub const rv_ms_sha1 = @embedFile("test_certs/rv_ms_sha1.der");
pub const rv_crl_good = @embedFile("test_certs/rv_crl_good.der");
pub const rv_crl_recoded_good = @embedFile("test_certs/rv_crl_recoded_good.der");
pub const rv_crl_recoded_revoked = @embedFile("test_certs/rv_crl_recoded_revoked.der");
pub const rv_crl_delta = @embedFile("test_certs/rv_crl_delta.der");
pub const rv_crl_idp = @embedFile("test_certs/rv_crl_idp.der");
pub const rv_crl_ext_first = @embedFile("test_certs/rv_crl_ext_first.der");
pub const rv_crl_two_lists = @embedFile("test_certs/rv_crl_two_lists.der");

// SCT verification in a handshake (gen_sct_handshake.py).
pub const sct_hs_ca = @embedFile("test_certs/sct_hs_ca.der");
pub const sct_hs_leaf = @embedFile("test_certs/sct_hs_leaf.der");
pub const sct_hs_leaf_key = @embedFile("test_certs/sct_hs_leaf_key.der");
pub const sct_hs_log_spki = @embedFile("test_certs/sct_hs_log_spki.der");
pub const sct_hs_good = @embedFile("test_certs/sct_hs_good.sct");
pub const sct_hs_forged = @embedFile("test_certs/sct_hs_forged.sct");
pub const sct_hs_unknown = @embedFile("test_certs/sct_hs_unknown.sct");
pub const sct_hs_future = @embedFile("test_certs/sct_hs_future.sct");
pub const sct_hs_other_cert = @embedFile("test_certs/sct_hs_other_cert.sct");
pub const sct_hs_embedded = @embedFile("test_certs/sct_hs_embedded.sct");
pub const sct_hs_mixed = @embedFile("test_certs/sct_hs_mixed.sct");
pub const sct_hs_ocsp_none = @embedFile("test_certs/sct_hs_ocsp_none.der");
pub const sct_hs_ocsp_good = @embedFile("test_certs/sct_hs_ocsp_good.der");
pub const sct_hs_ocsp_forged = @embedFile("test_certs/sct_hs_ocsp_forged.der");

// CRL fixtures (gen_crl.sh).
pub const crl_empty = @embedFile("test_certs/crl_empty.der");
pub const crl_with_revoked = @embedFile("test_certs/crl_with_revoked.der");
pub const crl_ca = @embedFile("test_certs/crl_ca.der");
pub const crl_leaf = @embedFile("test_certs/crl_leaf.der");

// crl.requireNotRevoked fixtures (gen_crl_handshake.sh).
pub const crl_hs_ca = @embedFile("test_certs/crl_hs_ca.der");
pub const crl_hs_ca_no_sign = @embedFile("test_certs/crl_hs_ca_no_sign.der");
pub const crl_hs_leaf = @embedFile("test_certs/crl_hs_leaf.der");
pub const crl_hs_leaf_key = @embedFile("test_certs/crl_hs_leaf_key.der");
pub const crl_hs_good = @embedFile("test_certs/crl_hs_good.der");
pub const crl_hs_revoked = @embedFile("test_certs/crl_hs_revoked.der");
pub const crl_hs_delta = @embedFile("test_certs/crl_hs_delta.der");
pub const crl_hs_idp = @embedFile("test_certs/crl_hs_idp.der");

// AIA + certificate-policy fixtures (gen_aia.sh / gen_policy.sh).
pub const aia_leaf = @embedFile("test_certs/aia_leaf.der");
pub const policy_leaf = @embedFile("test_certs/policy_leaf.der");

// Handshake credentials: the key of the `ed25519` server certificate
// (DNS:ed25519.example.com) and the CA-issued client chain
// (gen_client_chain.sh). Public test keys; never use them elsewhere.
pub const ed25519_key = @embedFile("test_certs/ed25519_key.der");
pub const client_chain_ca = @embedFile("test_certs/client_chain_ca.der");
pub const client_chain_other_ca = @embedFile("test_certs/client_chain_other_ca.der");
pub const client_chain_leaf = @embedFile("test_certs/client_chain_leaf.der");
pub const client_chain_leaf_key = @embedFile("test_certs/client_chain_leaf_key.der");

// Handshake credentials with a key no build can sign a handshake with
// (gen_ml_dsa.sh).
pub const ml_dsa_65 = @embedFile("test_certs/ml_dsa_65_cert.der");
pub const ml_dsa_65_key = @embedFile("test_certs/ml_dsa_65_key.der");

// CRLs and OCSP responses signed with RSA-PSS (gen_revocation_rsa_pss.py).
pub const rvp_ca = @embedFile("test_certs/rvp_ca.der");
pub const rvp_crl_inner_oid = @embedFile("test_certs/rvp_crl_inner_oid.der");
pub const rvp_crl_inner_salt = @embedFile("test_certs/rvp_crl_inner_salt.der");
pub const rvp_crl_named_sha1 = @embedFile("test_certs/rvp_crl_named_sha1.der");
pub const rvp_crl_no_params = @embedFile("test_certs/rvp_crl_no_params.der");
pub const rvp_crl_sha1 = @embedFile("test_certs/rvp_crl_sha1.der");
pub const rvp_crl_sha256_salt20 = @embedFile("test_certs/rvp_crl_sha256_salt20.der");
pub const rvp_crl_sha256_salt32 = @embedFile("test_certs/rvp_crl_sha256_salt32.der");
pub const rvp_crl_sha384_revoked = @embedFile("test_certs/rvp_crl_sha384_revoked.der");
pub const rvp_crl_sha384_salt48 = @embedFile("test_certs/rvp_crl_sha384_salt48.der");
pub const rvp_crl_sha512_salt64 = @embedFile("test_certs/rvp_crl_sha512_salt64.der");
pub const rvp_leaf = @embedFile("test_certs/rvp_leaf.der");
pub const rvp_ocsp_named_sha1 = @embedFile("test_certs/rvp_ocsp_named_sha1.der");
pub const rvp_ocsp_no_params = @embedFile("test_certs/rvp_ocsp_no_params.der");
pub const rvp_ocsp_sha256_salt20 = @embedFile("test_certs/rvp_ocsp_sha256_salt20.der");
pub const rvp_ocsp_sha256_salt32 = @embedFile("test_certs/rvp_ocsp_sha256_salt32.der");
pub const rvp_ocsp_sha384_revoked = @embedFile("test_certs/rvp_ocsp_sha384_revoked.der");
pub const rvp_ocsp_sha384_salt48 = @embedFile("test_certs/rvp_ocsp_sha384_salt48.der");
pub const rvp_ocsp_sha512_salt64 = @embedFile("test_certs/rvp_ocsp_sha512_salt64.der");

// Chains under RSA CAs of 3072 and 4096 bits (gen_rsa_issuers.sh).
pub const rsa_issuer3072_ca = @embedFile("test_certs/rsa_issuer3072_ca.der");
pub const rsa_issuer3072_pkcs1 = @embedFile("test_certs/rsa_issuer3072_pkcs1.der");
pub const rsa_issuer3072_pss = @embedFile("test_certs/rsa_issuer3072_pss.der");
pub const rsa_issuer4096_ca = @embedFile("test_certs/rsa_issuer4096_ca.der");
pub const rsa_issuer4096_pkcs1 = @embedFile("test_certs/rsa_issuer4096_pkcs1.der");
pub const rsa_issuer4096_pss = @embedFile("test_certs/rsa_issuer4096_pss.der");
