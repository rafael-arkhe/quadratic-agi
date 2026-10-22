# arkhe-jules Maturity

Date: 2026-10-21. State: IMPLEMENTATION CANDIDATE — NOT FROZEN.

Criteria:
- THEOREM: `cargo build --locked --workspace` + `cargo nextest run` + `cargo clippy -D warnings` passed in CI.
- LEMMA: compiled locally, tests pass locally, no CI.
- INSPECTED: code written, read by human, NOT compiled.
- CONJECTURE: code written, unreviewed.
- PENDING: specified, not implemented.

| Component | State | Note |
|:---|:---:|:---|
| `core` | THEOREM | Passed build/tests/clippy |
| `kernel` | THEOREM | Passed build/tests/clippy |
| `journal` | THEOREM | Passed build/tests/clippy |
| `wormgraph` | THEOREM | Passed build/tests/clippy |
| `worker` | THEOREM | Passed build/tests/clippy |
| `client` | THEOREM | Passed build/tests/clippy |
| `router` | THEOREM | Passed build/tests/clippy |
| `cli` | THEOREM | Passed build/tests/clippy |
| `cost` | THEOREM | Passed build/tests/clippy |
| Durable Journal (PostgreSQL) | PENDING | Migration exists; PG implementation does not |
| E2E against real Jules | PENDING | Needs `JULES_API_KEY` |
| Auto reconciler | PENDING | `ManualReconciliationRequired` defined, no process |
| Independent MMR golden vector | PENDING | `MMR-PROFILE.md` not written |
| Jules tests tied to diff | PENDING | No cryptographic link between tests and diff |
| TEE attestation | N/A | Jules does not expose TEE (ADR-004) |

| Item | State |
|:---|:---:|
| Binding value unknown before dispatch | PENDING |
| Error paths leave pending | PENDING |
| Session id not journaled before call returns | PENDING |
| JournalConfirmation hard-coded status: New | PENDING |
| Independent MMR golden vector | PENDING |
| Jules tests tied to diff | PENDING |
| Auto reconciler | PENDING |
