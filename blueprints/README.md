# Blueprints

Source of truth for all design decisions. Agents read these before writing code.

Scope: the Safe One-Time Key SDK (`sdk/`) and its contract-level validation (`foundry/`). The completed empirical study in `research/01-key-exposure-baseline/` has its own README and is not governed by these files.

API contracts: `03-api-contracts/safe-v1.4.1.md`, `03-api-contracts/zodiac-roles-v2.1.md`, `03-api-contracts/key-rotation-guard.md` (on-chain contracts, not HTTP services; the guard is the one contract this project adds). The SDK exposes no provider interface: it returns transaction payloads that the customer's own tooling submits (01).

## Index

| # | File | Governs | Last Updated |
|---|------|---------|--------------|
| 01 | `01-pipeline-orchestration.md` | Execution flow, concurrency, retries, state machine | 2026-12-07 |
| 02 | `02-data-contracts.md` | Every module's input/output schema with exact types | 2026-12-07 |
| 03 | `03-api-contracts/{service}.md` | Raw API request/response shapes per external service | 2026-12-07 |
| 04 | `04-edge-cases.md` | Every failure mode → detection → resolution → user visibility | 2026-12-07 |
| 05 | `05-database-schema.md` | Storage tables, cache TTLs, keys, query patterns | 2026-12-07 |
| 06 | `06-ui-states.md` | What the user sees at each stage | 2026-12-07 |

## How to Use

**Implementing a module**: Read 02 (your contract) → 03 (your API) → 04 (your edge cases) → 05 (your cache table)

**Implementing UI**: Read 06 → 02 (data you're displaying)

**Debugging**: Read 04 first, then the relevant 03 file

## Governance

- Updated BEFORE code changes, not after
- When updating, add a dated entry to the Changelog section at the top of the file
- If one blueprint change affects another, update all affected files in the same pass
- Update the "Last Updated" column in this index

## Conflict Resolution

- **Data contract (02)** wins over API contract (03) — 03 shows raw shapes, 02 shows processed shapes
- **Edge case doc (04)** wins over orchestration (01) for error handling
- **UI states (06)** wins over data contracts (02) for display formatting
