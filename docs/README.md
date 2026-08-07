# Documentation

[`ARCHITECTURE.md`](ARCHITECTURE.md) is the system-level walkthrough — what's
built, how the pieces fit together, request lifecycle, module map. Start
there.

`decisions/` holds architecture decision records (ADRs) for LLMShield's
backend, one file per milestone or major design point, numbered
sequentially. Each record captures what was decided and why — not a
restatement of the code, which is the source of truth for *how*.

## Index

| # | Decision | Milestone |
|---|---|---|
| [0001](decisions/0001-engine-contract-and-invariants.md) | Engine contract and cross-cutting invariants | M1 |
| [0002](decisions/0002-tier1-detection.md) | Tier-1 deterministic detection | M2 |
| [0003](decisions/0003-policy-engine.md) | Policy engine: schema, merge, evaluation | M3 |
| [0004](decisions/0004-tool-gate.md) | Tool gate: class resolution, sequences, document access | M4 |
| [0005](decisions/0005-hitl.md) | HITL: parking a request on a human decision | M5 |
| [0006](decisions/0006-pii-vault-and-egress.md) | PII vault and streaming egress verifier | M6 |
| [0007](decisions/0007-trust-breaker-modes.md) | Session trust, circuit breaker, enforcement modes | M7 |

New entries go at the end of the table with the next sequential number.
