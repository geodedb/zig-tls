<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2024-2026 CodePros -->

# FIPS-140-3 / Post-Quantum Crypto Mode (`tls`)

This document describes the build-flag-gated FIPS-140-3 mode and post-quantum
cryptography added to `tls`.

## 1. `-Dfips` flag semantics

- **Off by default.** `zig build test` builds the standard, non-FIPS library.
  With `-Dfips=false` the seam (`src/crypto_backend.zig`) collapses to the
  local `std_shim` backend: zero OpenSSL link, no `fips` dependency, no lazy
  fetch, and the fips branch of the seam is comptime-dead. Zero overhead.
- **On with `-Dfips=true`.** Security-relevant cryptography routes through the
  linked OpenSSL 3.x FIPS provider (`@import("fips")`). Only this branch pulls
  the lazily-resolved `fips` dependency and links `libcrypto`/`libssl`.
- **`-Dopenssl_path=<prefix>`** selects a non-standard OpenSSL install (e.g.
  the FIPS build at `/usr/local/ssl`). The FIPS provider's `openssl.cnf` must be
  active at runtime: `OPENSSL_CONF=<prefix>/ssl/openssl.cnf`.

- **OpenSSL must be installed as shared libraries.** `linkOpenssl` links
  `libcrypto` and `libssl` dynamically and never falls back to `libcrypto.a`,
  because a copy linked into the program could differ from the validated
  `fips` provider module, which OpenSSL loads at runtime. Configure OpenSSL with
  `enable-fips shared`. If only static libraries are found, the build fails with
  "unable to find dynamic system library". The program needs the same shared
  libraries where it runs. Except on Windows, `<prefix>/lib64` and `<prefix>/lib`
  are in its run path, so install them under the same prefix or point the
  loader to them.

Build/test both modes:

```sh
zig build test                                                                 # -Dfips=false (std_shim)
OPENSSL_CONF=/usr/local/ssl/ssl/openssl.cnf \
  zig build test -Dfips=true -Dopenssl_path=/usr/local/ssl                      # OpenSSL FIPS backend
# or the dual-mode gate:
make test-dual            # runs BOTH of the above
```

## 2. The canonical seam (GAP-0020 single-`build_options` rule)

`tls` carries THREE copy-verbatim files from the `fips` package:

- `src/crypto_backend.zig` — the seam. Call sites import this, never
  `std.crypto` directly, in a security path.
- `src/std_shim.zig` — std.crypto-backed backend for the non-FIPS path. Imports
  its sibling via `@import("policy.zig")` (path-relative, NOT a named module),
  so the non-FIPS path is self-contained.
- `src/policy.zig` — pure-comptime FIPS-approved algorithm allow-list.

`src/link.zig` (also copied from `fips`) provides `linkOpenssl`. The build wires
ONE `b.addOptions()` → ONE `build_options` module instance threaded into every
compile unit and the lazy `fips` dependency. `crypto_backend` and `std_shim`
are SHARED NAMED modules (one module identity each) to avoid Zig 0.16's
module-dedup bug.

### Lazy `fips` dependency wiring

`fips` is a lazy git dependency in `build.zig.zon`, pinned by tag, commit and
hash (currently v0.1.4). `.lazy = true` keeps it out of the `-Dfips=false`
build entirely: `b.lazyDependency("fips", ...)` only resolves it under
`-Dfips=true`. Keep the pin aligned with `quic`, so that both share one provider
module.

## 3. Behavior changes forced under `-Dfips=true`

| Area | Non-FIPS (default) | Under `-Dfips=true` |
|------|--------------------|---------------------|
| Record AEAD | AES-128/256-GCM **+ ChaCha20-Poly1305** | **AES-GCM only**; ChaCha is rejected at `AeadCipher.init` (`RecordError.UnsupportedCipherSuite`) and dropped from the default cipher-suite list |
| Named groups | `[x25519]` | `[x25519_mlkem768]` — provider-backed X25519MLKEM768 hybrid exchange. **Standalone X25519 key-agreement is rejected at runtime** (`HandshakeError.UnsupportedKeyShareGroup`) on both client and server because standalone X25519 is not FIPS-approved (only ECDH P-256/384/521 and the hybrid are); see §6 for the wire exchange |
| HKDF-Expand-Label | std `HkdfShaXXX.expand` | OpenSSL EVP_KDF "HKDF" `MODE=EXPAND_ONLY` via `Kdf.hkdfExpand` |
| HKDF-Extract / HMAC | std | OpenSSL HMAC / HKDF |
| CSPRNG (`entropy.fillRandom`) | platform `randomSecure` | SP 800-90A DRBG via `Csprng.bytes` (fail-closed) |
| CertificateVerify sigs (handshake) | std table | classical (Ed25519/ECDSA/RSA-PSS) routed through `cb.Sig` via `fromPublicBytes`/`fromPrivateBytes`. **ML-DSA** is not negotiated: only the `sig` functions support it (see §4) |
| Signatures on certificates, CRLs and OCSP responses (`verifySignedData`) | std.crypto (Ed25519/ECDSA/RSA-PKCS#1/RSA-PSS) | all through the FIPS provider, none through std.crypto (see §8); **ML-DSA** too |
| RSA-PSS salt in those signatures | up to the digest length | exactly the digest length |
| RSA keys that verify signatures | 2048, 3072 or 4096 bits (more exactly, a modulus of 256, 384 or 512 bytes); odd exponents from 3 | any length from 2048 to 4096 bits; odd exponents from 65537 (FIPS 186-5) |
| Compressed EC points | refused everywhere | the leaf key that verifies CertificateVerify may be compressed, because the provider decodes the whole SPKI. Issuer keys may not, as in the default build. RFC 5480 §2.2 allows both forms in certificates. Key shares are not affected: neither build negotiates a NIST curve |
| Startup self-test | n/a | `Context.init` calls `cb.assertActive()` → the OpenSSL FIPS provider module self-test (KATs); hard-fails (panic) if the provider is absent or not self-tested |

All swaps are covered by dual-mode tests (both `-Dfips=false` and
`-Dfips=true` are green).

## 4. Per-mode classical-signature capability matrix

`signCertificateVerify` capability differs by mode by design:

| Scheme | verify (both modes) | sign `-Dfips=false` | sign `-Dfips=true` |
|--------|---------------------|---------------------|--------------------|
| Ed25519 | ✅ | ✅ (std) | ✅ (`cb.Sig`) |
| ECDSA P-256 | ✅ | ✅ (std) | ✅ (`cb.Sig`) |
| ECDSA P-384 | ✅ | ❌ `error.Unsupported` (pre-existing std limitation, unchanged) | ✅ (`cb.Sig`) |
| RSA-PSS | ✅ | ❌ `error.Unsupported` (pre-existing std limitation, unchanged) | ✅ (`cb.Sig`) |
| ML-DSA-44/65/87 | fips-only, function call only | ❌ `error.Unsupported` | function call only (`cb.Sig`) |

The TLS handshake never uses ML-DSA: `SignatureScheme` has no values for it. With
an ML-DSA certificate of its own, a client sends an empty Certificate and a server
fails with `NoSignatureScheme` unless it resumes. The same holds for ECDSA P-384
and RSA certificates under `-Dfips=false`. ML-DSA signatures on certificates, CRLs
and OCSP responses work in the FIPS build (§8).

The `-Dfips=false` RSA-PSS / ECDSA-P384 sign limitation is **pre-existing and
unchanged** by this work; under `-Dfips=true` all four classical schemes sign
through the FIPS provider.

## 5. RSA / PQC in non-FIPS mode (escape hatch)

`std_shim` is std-backed and supports only what `std.crypto` covers: `Sig` for
Ed25519 + ECDSA (P-256/P-384). It returns `error.Unsupported` for RSA and all
PQC (ML-DSA/SLH-DSA, ML-KEM/hybrid KEMs).

`tls` keeps full **RSA/ECDSA/Ed25519 certificate verification** in `-Dfips=false`
by **NOT routing those through `std_shim`**: classical verification stays on the
in-tree std-backed paths in `src/sig.zig` / `src/x509.zig` under
`cb.fips_enabled == false`. Under `-Dfips=true` those same paths instead route
through the FIPS provider; §8 lists the combinations. This keeps the non-FIPS path RSA-capable with **no `fips` dependency** and no OpenSSL link.
(`src/std_shim.zig` is canonical/copy-verbatim and is never edited for this.)

## 6. Provider-backed X25519MLKEM768 wire exchange

FIPS Context handshakes use `NamedGroup.x25519_mlkem768` (`0x11ec`). The
client generates a provider-owned KEM key and exports its public share using
`Kem.exportPublic`. The server imports the peer share with `Kem.importPublic`
and uses `Kem.encapsulatePublic`; the client uses `Kem.decapsulate`.

OpenSSL owns both components and their encoding. For this group, ML-KEM comes
first: the ClientHello share is 1184 + 32 bytes, the ServerHello share is
1088 + 32 bytes, and the shared secret is 32 + 32 bytes. The full 64-byte
secret enters the TLS key schedule unchanged. See
[draft-ietf-tls-ecdhe-mlkem-05 §4](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem-05#section-4).

Only the configured active group can be negotiated. Exact lengths, canonical
ML-KEM public-key encoding, provider ownership and the hybrid key agreement
are checked before traffic-secret installation. The client frees its KEM key
after decapsulation and on errors or termination; shared-secret buffers are
wiped. Standalone X25519 has no FIPS fallback.

A cookie-only HelloRetryRequest retains the original key share and recomputes
PSK binders over the retry transcript. A retry selecting an already-offered
share is rejected even if it includes a cookie, as required by
[RFC 8446 §4.2.8](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8).

`tests/fips_hybrid_handshake_test.zig` exercises authenticated Context peers,
traffic-secret agreement, SHA-256/SHA-384 suites, PSKs, retry transcripts,
malformed shares, downgrade rejection and ephemeral-key cleanup. Run it with
`zig build test-hybrid-handshake -Dfips=true -Dopenssl_path=<prefix> -j2`.
The tests also run as part of `zig build test` and the existing dual-mode CI.

## 7. Dependency on the `fips` package + `make deps`

`-Dfips=true` depends on the `fips` package, which builds the OpenSSL 3.x FIPS
provider via its `make deps` target (always-latest OpenSSL + `enable-fips` +
`fipsinstall`, installed to `OPENSSL_PREFIX`, default `/usr/local/ssl`). The
FIPS provider must be loaded and self-tested at runtime; `fips.assertActive()`
hard-fails otherwise. `tls` invokes this self-test from `Context.init` (the
library entry point every consumer reaches), so a `-Dfips=true` consumer
triggers the mandated provider self-test through normal library use. In CI the
`test-fips` job runs `zig build provision-fips -Dfips=true`, which builds the
provider from the pinned dependency with OpenSSL 3.6.5 (`OPENSSL_VERSION` in
`.gitlab-ci.yml`), and then `make test-dual`.

## 8. Signatures on certificates, CRLs and OCSP responses under `-Dfips=true`

`x509.verifySignedData` verifies all of these. The handshake reaches it through
the chain validation, `ocsp.zig` and `crl.zig`. Under `-Dfips=true` every
combination it supports goes through the OpenSSL FIPS provider:

| signatureAlgorithm | Provider call |
|--------------------|---------------|
| ECDSA with SHA-256, SHA-384 or SHA-512, key on P-256 or P-384 (any pairing) | `Sig.verifyEcdsa` |
| RSA PKCS#1 v1.5 with SHA-256, SHA-384 or SHA-512 | `Sig.verifyRsa(.pkcs1, ...)` |
| RSA-PSS with SHA-256, SHA-384 or SHA-512, and a salt as long as the digest | `Sig.verifyRsa(.pss, ...)` |
| Ed25519 | `Sig.verify` |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | `Sig.verify`; the issuer's SPKI must name the same algorithm |

Anything else is refused. There is no fallback to `std.crypto`: the `std.crypto`
code in `src/x509.zig` runs only in the default build. RSA keys under 2048
or over 4096 bits are refused (`sig.rsaKeySizeAccepted`).

`x509.verifyCertSig` takes only the OID of the algorithm. For RSA-PSS it
therefore assumes SHA-256 with a 32-byte salt; use `verifySignedData` instead.

The handshake's CertificateVerify (`sig.zig`, `verifyCertificateVerify` and
`signCertificateVerify`) goes through the provider as well. There TLS 1.3 fixes
one digest per scheme.
