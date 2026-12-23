# Operational Runbook

This runbook documents operational procedures for maintaining and
responding to incidents in the ztls TLS 1.3 library.

## Table of Contents

- [Build and test](#build-and-test)
- [Release process](#release-process)
- [Security advisory response](#security-advisory-response)
- [Incident triage](#incident-triage)
- [Pipeline failure diagnosis](#pipeline-failure-diagnosis)
- [Fuzz finding response](#fuzz-finding-response)
- [Performance](#performance)

## Build and test

Canonical commands (from project root):

```bash
zig build                           # Debug build
zig build -Doptimize=ReleaseSafe    # Release-safe build
zig build test                      # Unit + integration tests
zig build test --summary all        # With per-step summary
zig build bench                     # Performance benchmarks
zig fmt --check src/ tests/ examples/ build.zig
```

Of the pre-commit hooks, `zig fmt --check` runs on every commit and on push;
`zig build` and `zig build test` run on push. If a hook fails, do not skip with
`--no-verify`: fix the underlying issue and re-stage.

## Release process

1. Update `build.zig.zon` `.version` and `version` in `src/lib.zig` using
   SemVer. A test fails if they differ.
2. Update `CHANGELOG.md` `[Unreleased]` block with release date and
   the new version header.
3. Run `zig build test` and `zig build test -Doptimize=ReleaseSafe`
   locally; both must be green.
4. Tag the release: `git tag -a v<semver> -m "Release v<semver>"`.
5. Push: `git push origin main --tags`.
6. GitLab `release-semantic` CI component takes over from there.

## Security advisory response

1. Confirm the finding in a private fork; do not open public issues
   until a patch exists.
2. Draft the fix + regression test on a branch named
   `security/<advisory-id>`.
3. Coordinate disclosure timing with the reporter; aim for a 30-day
   embargo unless active exploitation is reported.
4. On disclosure day: merge, tag, release, and publish a security
   advisory via GitLab's advisory UI.

## Incident triage

For production reports (crashes, handshake failures, protocol
deviations):

1. Gather the handshake capture (pcap) and a minimal reproducer.
2. Reproduce locally with the relevant conformance suite:
   `zig build test-<module>`.
3. If the issue is cipher- or curve-specific, check the relevant
   cross-suite test in `tests/conformance/`.
4. File a bug under `docs/GAP_ANALYSIS.md` with issue link and
   acceptance criteria.

## Pipeline failure diagnosis

| Symptom                              | Likely cause                           |
|--------------------------------------|----------------------------------------|
| `zig fmt --check` fails              | Local `zig fmt` not run before commit  |
| `zig build` fails only in CI         | Version skew between local / CI Zig    |
| Fuzz job exits non-zero (not 124)    | Actual crash; triage seed in artifacts |
| `test-release-fast` fails only       | Undefined behaviour that the safety checks of the other modes hide |
| Toolchain cache miss on every build  | `ZIG_VERSION` mismatch; invalidate key |

## Fuzz finding response

1. Download the crashing seed from the `zig-out/fuzz/` artifact.
2. Reduce the seed to a minimal reproducer and add it to the
   corpus at `tests/fuzz/corpus/<module>/`.
3. Embed it in the harness: `tests/fuzz/rsa_pss_verify.zig` for RSA-PSS,
   `tests/fuzz/parser_replay.zig` for a parser.
4. Replay locally: `zig build fuzz-rsa-pss`, which runs both.
5. Ship the fix + corpus addition in the same commit.

The harness replays seeds. `zig build test --fuzz` does not work: no test uses
`std.testing.fuzz`, because the Zig 0.16 test runner fails with it.

## Performance

### Handshake latency SLO

The library targets <2 ms per TLS 1.3 handshake on commodity x86_64
hardware. This is unmeasured for every certificate type: there is no
full-handshake benchmark (PERF-232).

### secp256r1 (P-256) performance note

P-256 verification uses the generic field arithmetic in the Zig stdlib and is
expected to be slower than an optimized implementation such as BoringSSL
nistz256. The ratio and the effect on a full handshake are unmeasured here.
`zig build bench -Doptimize=ReleaseFast` times the P-256 and Ed25519 verify
operations on your own hardware.

Guidance:

- **Prefer Ed25519** where you control both ends.
- **RSA certificates cannot be used by a server in the default build:** signing
  needs `-Dfips=true` ([FIPS.md](FIPS.md) §4). A client can verify them.
- **Deployments that must use P-256:** measure your own handshake latency.
- **Tracking:** [PERF-229](https://gitlab.com/devnw/zig/tls/-/issues/243),
  [ADR-0002](adr/0002-ecdsa-p256-performance.md).

### Monitoring regressions

The benchmark suite (`zig build bench -Doptimize=ReleaseFast`) includes:

- `benchEcdsaP256Verify` — P-256 verify micro-benchmark. Baseline
  must not regress >10% between releases. Check it by hand with
  `zig build bench-check-baseline`; no CI job runs it (PERF-236).
- `benchAeadSeal` / `benchAeadOpen` — record-layer AEAD throughput.
- `benchKeyDerivation` / `benchTranscriptHash` — handshake path.

See `tests/bench.zig` for the full catalog.

## 0-RTT deployment (SEC-065)

Multi-server and load-balanced deployments MUST configure
`Config.persistent_anti_replay_store` with a backend that provides
atomic check-and-add semantics. In-memory replay protection alone is
insufficient because:

- Load balancers route the replayed ClientHello to a different server.
- An in-memory store has no memory across restarts.

The backend must keep each entry for at least 30 seconds
(`zero_rtt.replay_period_ms`; more if the servers' clocks differ), and report an
error instead of evicting one earlier.

0-RTT must be refused on **all** servers for another 30 seconds

- after the backend was started, lost its data or failed over to a replica, and
- after any server got an error from it or no answer. That server cannot know
  whether the ClientHello was recorded, and its client sends the data again in
  1-RTT.

A plain `SET NX` does neither. The Redis example in `src/zero_rtt.zig`
(`PersistentAntiReplayStore`) does both with a script. It needs
`maxmemory-policy noeviction` and one primary for all servers. A server that
starts also causes such a pause, so 0-RTT pauses during a rolling restart.

A server that is one process can use `zero_rtt.AntiReplayStore(N)`. It refuses
0-RTT for the first 30 seconds after a start, and whenever N hellos have arrived
within 30 seconds, so clients then see 1-RTT handshakes. That is not a fault. Do
not use `AntiReplayWindow` for this: it forgets by count, not by age.

The library treats backend errors fail-closed: on any
backend failure 0-RTT is rejected and the handshake falls back to
1-RTT.

## References

- Architecture overview: [ARCHITECTURE.md](ARCHITECTURE.md)
- ADRs: [adr/README.md](adr/README.md)
- RFC coverage: [RFC_COVERAGE.md](RFC_COVERAGE.md)
