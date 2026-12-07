# Repository Architecture & Blueprint Governance

## Purpose

This document is the root reference for how this project is structured and how development is governed. Every agent reads this first.

## Repo Structure

```
.
├── README.md                      overview, reproduce, results
├── LICENSE, THIRD_PARTY_NOTICES.md MIT; LGPL-3.0 material in foundry/canonical/
├── ARCHITECTURE.md                this file
├── CLAUDE.md                      agent instructions
├── blueprints/                    normative specs for sdk/ + foundry/ (01 lifecycle … 06 surfaces)
├── docs/                          ARCHITECTURE, THREAT_MODEL, VALIDATION, GAS_REPORT (+ bench-results.json)
├── research/
│   └── 01-key-exposure-baseline/  completed exposure study (Python pipeline, own README/REPORT; data/ not committed)
├── foundry/                       contract-level validation against canonical bytecode
│   ├── canonical/                 verified mainnet runtime code + Roles compiler inputs
│   ├── lib/forge-std/             git submodule
│   ├── src/KeyRotationGuard.sol   the one added contract: rotation guard on the Operator Safe (not audited)
│   ├── src/mocks/MockERC20.sol    test-only token
│   └── test/                      Validation, Authorization, Atomicity, Adversarial, AdminRotation, RotationGuard, GuardReview, ForkAave
├── sdk/                           TypeScript SDK (@intentguard/contingency-sdk)
│   ├── src/                       client, admin, safe, roles, verify, exposure, keys/, store/, deploy, policy, canonical, guard (+ generated guard-artifact)
│   ├── test/                      unit, lifecycle, failures (EC-1…29), admin (EC-30…35), integrations, custody, admin-builder, guard (EC-49…53), fork/
│   ├── scripts/                   deploy, bench, snapshot-canonical, sync-guard
│   └── examples/                  local-demo, fork-aave-demo, app/treasury-cli, policies/, lib/
└── reports/                       specialist agent outputs (not committed)
```

## Blueprint System

Blueprints in `blueprints/` are the single source of truth for all design decisions. See `blueprints/README.md` for the full index and governance rules.

### Reading Order for Agents

**New to the project**: Read CLAUDE.md → this file → `blueprints/README.md` → then task-specific blueprints.

**Implementing a module**: `02-data-contracts.md` (your I/O contract) → `03-api-contracts/` (your APIs) → `04-edge-cases.md` (your failure modes) → `05-database-schema.md` (your cache table)

**Implementing UI**: `06-ui-states.md` → `02-data-contracts.md` (data you're displaying)

**Debugging**: `04-edge-cases.md` → relevant `03-api-contracts/` file

### Update Protocol

1. Blueprints are updated BEFORE code changes, not after
2. When updating, add a dated entry to the Changelog section at the top of the file
3. If one blueprint change affects another, update all affected files in the same pass
4. Update `blueprints/README.md` index with the new date

### Conflict Resolution

- **Data contract (02)** wins over API contract (03) — 03 shows raw shapes, 02 shows processed
- **Edge case doc (04)** wins over orchestration (01) for error handling
- **UI states (06)** wins over data contracts (02) for display formatting

### Blueprint ≠ Code Comments

- Blueprints: the WHAT and WHY
- Code comments: the HOW
- If you need a long comment explaining a design decision, it probably belongs in a blueprint

## Agent System

See `.claude/agents/README.md` for the full agent index.

Key rules:
- Only the dev agent modifies source code and blueprints
- Specialist agents (testing, security, review) write to `reports/` and `tests/`
- All agents read CLAUDE.md before starting work
