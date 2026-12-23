# ADR-0004: Context decomposition into pure helper modules

## Status

Accepted -- 2026-04-20, implemented under QUAL-317. Recorded 2026-12-22
(QUAL-355) from the QUAL-317 ledger entries and the code; the original
discussion of alternatives was not written down.

## Context

`src/tls13/context.zig` held the state machine and every helper it uses.
QUAL-069 and QUAL-317 tracked its size. Most helpers did not need the
`Context`: they map inputs to a result, but could only be tested through a
whole handshake.

## Decision

Move logic that needs no `Context` into sibling modules under
`src/tls13/context/`. Such a module takes what it needs as parameters, returns
a result or an error, and does not import `context.zig`. `context.zig` keeps
the state, the callbacks, secret installation and the order of operations.

## Consequences

- **Positive:** the helpers have their own unit tests, and new protocol rules
  can follow the same pattern (`peer_flight.zig` does).
- **Negative:** `context.zig` stays far above the 800-line guideline: 3055
  lines after the split, 4072 on 2026-12-22. Moving out the state types
  (QUAL-359) and splitting long functions (QUAL-376) remain open.
- **Neutral:** the public API did not change.

## Alternatives Considered

- **Leave the file whole:** no helper could be tested alone.
- **Move handlers that mutate `Context` too:** they would import `context.zig`
  back and share all of its state, which moves lines without separating
  anything. Deferred under QUAL-344.
