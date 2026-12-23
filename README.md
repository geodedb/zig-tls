# ztls

A **TLS 1.3** implementation for QUIC and TCP written in Zig, strictly adhering to RFC 8446 (TLS 1.3) and RFC 9001 (QUIC-TLS).

## Status

| Aspect | Info |
|--------|------|
| API Stability | Production |
| Zig Version | 0.16.0 |
| Platforms | Linux, macOS, Windows |

### Performance note

The handshake target is <2 ms. It is a goal, not a measured result: the
repository has no full-handshake benchmark yet (PERF-232).
`zig build bench -Doptimize=ReleaseFast` times single operations, among them
ECDSA P-256 and Ed25519 verification. See
[ADR-0002](docs/adr/0002-ecdsa-p256-performance.md) for the P-256 decision
record.

## Features

✅ **RFC Compliant** - Implements TLS 1.3 (RFC 8446) and QUIC-TLS (RFC 9001)
✅ **Few Dependencies** - The Zig standard library plus the `thread_pool` package; `-Dfips=true` also needs the `fips` package and OpenSSL
✅ **Interop Tested** - Conformance tests against BoringSSL and OpenSSL
✅ **QUIC Native** - Designed for QUIC integration; `Config.transport_mode = .tls` runs the handshake over TCP records
✅ **Tested** - Unit tests, RFC test vectors and conformance tests

## Quick Start

```bash
# Build and test everything
make

# Or manually
zig build
zig build test
```

## Requirements

- **Zig 0.16.0** or compatible
- **OpenSSL development libraries** (optional, for conformance tests)
- **OpenSSL 3.x with the FIPS provider, as shared libraries** (only for
  `-Dfips=true`; static libraries are not accepted, see [docs/FIPS.md](docs/FIPS.md))

## Building

The project uses both a Makefile and build.zig for flexibility:

### Using Make (Recommended)

```bash
# Build and run all tests (default)
make

# Build only
make build

# Run specific test suites
make test-unit           # Unit tests
make test-vectors        # RFC 8446/9001 test vectors
make test-conformance    # BoringSSL/OpenSSL conformance (requires libssl-dev)

# Development workflow
make dev                 # Format + check + unit tests
make clean               # Clean build artifacts
make help                # Show all available targets
```

### Using zig build

```bash
# Build the library
zig build

# Run all tests
zig build test

# Run specific test suites
zig build test-vectors
zig build test-conformance  # Requires OpenSSL dev libraries

# With optimizations
zig build -Doptimize=ReleaseFast
```

## Test Results

`zig build test --summary all` and `zig build test-conformance --summary all`
print the current test counts.

**Test Coverage:**

- **Unit tests** - Per-module tests with RFC subsection references
- **Conformance tests** - BoringSSL and OpenSSL parity testing
  - Cryptographic operations (HKDF, AEAD, signatures)
  - X.509 certificate validation and chain building
  - Advanced X.509 extensions (OCSP, CRL, AIA, name constraints, policies)
  - TLS 1.3 protocol compliance (PSK, tickets, 0-RTT, key updates)
- **Security tests** - Hostile peers and malformed input (`tests/security/`), and
  parsers fed with mutated messages (`tests/fuzz/`)

## Project Structure

```text
src/
├── lib.zig               # Main library entry point
├── tls13/                # TLS 1.3 handshake state machine (modularized)
├── tls13_full.zig        # Full TLS 1.3 message parsing
├── key_schedule.zig      # HKDF-based key derivation
├── record.zig            # Record layer & AEAD operations
├── x509.zig              # Certificate parsing & validation
├── sig.zig               # CertificateVerify signing and verification
├── asn1.zig              # ASN.1 DER decoder
├── alert.zig             # TLS alert protocol
├── entropy.zig           # Fail-closed RNG helper (SEC-074)
├── zero_rtt.zig          # 0-RTT support
└── quic_*.zig            # QUIC integration interfaces

tests/
├── rfc8446_vectors.zig        # RFC test vectors
├── boringssl_conformance.zig  # BoringSSL parity tests
└── openssl_conformance.zig    # OpenSSL conformance tests
```

## Usage Example

A client. `transport_params` holds your encoded QUIC transport parameters, and
`sendCryptoFrame` stands for your QUIC stack.

```zig
const std = @import("std");
const tls = @import("ztls");

fn onSecret(ctx: *tls.Context, level: tls.EncryptionLevel, secret: []const u8) anyerror!void {
    // Derive and install the packet protection keys for `level`.
    _ = .{ ctx, level, secret };
}

fn onComplete(ctx: *tls.Context) anyerror!void {
    _ = ctx;
}

fn connect(allocator: std.mem.Allocator, transport_params: []const u8) !void {
    const config = tls.Config{
        .allocator = allocator,
        .role = .Client,
        .server_name = "example.com",
        .supported_signature_schemes = &.{ .ed25519, .ecdsa_secp256r1_sha256 },
        .alpn_protocols = &.{"h3"},
        .quic_transport_parameters = transport_params,
    };

    var ctx = try tls.Context.init(config, .{
        .on_secret_available = onSecret,
        .on_handshake_complete = onComplete,
    });
    defer ctx.deinit();

    // Queue the ClientHello, then send it in Initial CRYPTO frames.
    try ctx.startClientHandshake();
    const hello = try ctx.pollCrypto(allocator, .Initial);
    defer allocator.free(hello);
    try sendCryptoFrame(.Initial, hello);

    // For every CRYPTO frame received:
    //   try ctx.processCrypto(level, data);
    // then poll each level again and send what it returns.
}
```

The client needs a trust anchor: set `Config.trusted_ca_der` or install a
callback with `tls.x509.setTrustStore`. The callback sees only keys, so it must
trust only unconstrained roots.

Revoked certificates are accepted unless you set `Config.crls_der` or
`Config.require_ocsp`. See [docs/API.md](docs/API.md) for plain TLS, mTLS,
session resumption and 0-RTT.

## Architecture

### Design Principles

1. **INTEROP FIRST** - Auto-detects and supports standard TLS 1.3 formats for compatibility with real-world QUIC implementations (quic-go, quinn, msquic)
2. **RFC-Driven Development** - Every implementation block cites the relevant RFC section
3. **Standard Library Crypto** - The default build uses only `std.crypto`; `-Dfips=true` uses the OpenSSL FIPS provider ([docs/FIPS.md](docs/FIPS.md))

### Key Components

- **Key Schedule** - HKDF-based key derivation using `std.crypto.kdf.hkdf`
- **AEAD Protection** - AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
- **Certificate Validation** - X.509 parsing with SNI matching and validity checks
- **Key Exchange** - X25519; X25519MLKEM768 under `-Dfips=true`. P-256 and P-384 key exchange is not implemented
- **Signature Verification** - ECDSA (P-256, P-384), RSA-PSS, Ed25519
- **Certificate Chains** - Servers and clients send their certificate with the intermediates from `Config.server_intermediates_der` / `client_intermediates_der`
- **Signing (server and client certificates)** - Ed25519 and ECDSA P-256. ECDSA P-384 and RSA-PSS keys can sign only under `-Dfips=true`

## Conformance Testing

The project includes comprehensive conformance tests to ensure compatibility with industry-standard TLS implementations:

### BoringSSL Conformance

- HKDF-Extract and HKDF-Expand-Label parity
- QUIC initial secret derivation (RFC 9001)
- Alert code mapping

### OpenSSL 3.x Conformance

- Records protected with AES-GCM and ChaCha20-Poly1305
- Signatures of certificates and CertificateVerify
- Hash function parity
- Key update procedures

To run conformance tests:

```bash
# Install OpenSSL development libraries first
make install-deps  # Auto-detects your OS

# Run conformance tests
make test-conformance
```

## Observability

OpenTelemetry export is not available. `src/observability.zig` contains the
span calls for a TLS handshake, but the seam is a permanent no-op: `enabled`
is hardcoded to `false`, `build.zig` has no `-Dwith_otel` option, and the
`otel` dependency was removed on 2026-05-02 because of a Zig 0.16 module
deduplication problem. No spans are emitted.

## Documentation

- **[docs/API.md](docs/API.md)** - API overview
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** - Modules, data flow and scope
- **[docs/FIPS.md](docs/FIPS.md)** - FIPS 140-3 and post-quantum mode
- **[docs/RFC_COVERAGE.md](docs/RFC_COVERAGE.md)** - RFC coverage matrix
- **[docs/RUNBOOK.md](docs/RUNBOOK.md)** - Operations and release
- **[docs/adr/](docs/adr/README.md)** - Architecture decision records
- **RFC References** - All code includes RFC section citations

## Development

```bash
# Quick development iteration
make dev

# Format code
make fmt
# or
zig fmt src/ tests/

# Check syntax
make check

# Clean build
make clean build
```

## Implementation Status

### ✅ Completed

- TLS 1.3 handshake state machine
- HKDF key schedule, including HKDF-Expand-Label (RFC 8446 §7, RFC 9001 §5.1)
- AEAD record protection (AES-GCM, ChaCha20-Poly1305)
- X.509 certificate parsing and chain validation
- OCSP staple validation, SCT signature verification and CRL checks of the leaf, all off by default
- Signature verification (ECDSA, RSA-PSS, Ed25519)
- Alert protocol
- 0-RTT with an anti-replay store, off by default
- QUIC integration interfaces

### 🚧 Future Work

- P-256 and P-384 key exchange (QUAL-351)
- P-384 and RSA-PSS signing in the default build
- AES-CCM cipher suites
- OpenTelemetry export
- Migration to stdlib X.509 when stable

## Contributing

When adding features:

1. Include unit tests in source files
2. Add RFC section citations to all protocol logic
3. Update integration tests if RFC compliance is affected
4. Add conformance tests for cryptographic operations
5. Update documentation

## License

Apache-2.0 License - see [LICENSE](LICENSE) for details.

## References

- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) - TLS 1.3
- [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) - QUIC Transport TLS
- [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369) - QUIC Version 2
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) - X.509 Certificates
- [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301) - ALPN

---

Built with Zig 0.16.0 | TLS 1.3 | QUIC-Native | RFC-Compliant
