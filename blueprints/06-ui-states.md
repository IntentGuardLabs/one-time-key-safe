# 06 — UI States

## Changelog
- 2026-12-05: the Safe One-Time Key SDK has no UI. Its user-visible surfaces are listed here.
- 2026-12-06: EIP-1193 provider: what an application using web3.js / ethers / viem sees. Removed the same day.
- 2026-12-06: Builder API: `BuiltOperation` (the payload the customer submits and what it does), `settle` result, `RecoveryResult`.
- 2026-12-06: Treasury administrative operations: `PreparedAdminOperation` (what admins review and sign) and `AdminExecutionResult`.
- 2026-12-06: Admin builder surfaces; exposure duration in `getStatus()` / `getExposureReport()`; `EXPOSURE_DURATION` alerts; signed payloads never shown except as the return value of a build / finalize / recover.
- 2026-12-07: Rotation guard: `verifyConfiguration()` shows `operator-rotation-guard` and `operator-guard-code` (or `operator-no-guard` for V1 deployments); a transaction rejected by the guard shows the guard's custom error (03 `key-rotation-guard.md`) to whoever submitted it; demos print the guard address and its rejections.

## Surfaces

| Surface | Shows | Source type (02) |
|---|---|---|
| `client.getStatus()` | On-chain owners/nonce, active key and state, pending operations with signing time and attempt counters, the active key's exposure duration and alert level, pending admin operations, halt reason. Also raises due exposure alerts | `StatusReport` |
| `client.verifyConfiguration()` | One line per invariant, ok/failed with detail | `ConfigurationReport` |
| `client.getExposureReport()` | Rotation history, exposure windows, exposed-and-authorized keys (must be empty), Treasury owner exposure, outstanding signed payloads and their age | `ExposureReport` |
| `buildAdminTransaction()` | As `prepareAdminOperation()`; the operation is recorded | `PreparedAdminOperation` |
| `finalizeAdminTransaction()` | The payload to submit (`to` = Treasury, `value` = 0, `data`) | `TransactionPayload` |
| `settleAdminTransaction(txHash)` | As `executeAdminOperation()` | `AdminExecutionResult`, `SafeOneTimeKeyError` |
| `prepareAdminOperation()` | What the administrators review before signing: calls, signers, `replacements` (old → new, in execution order), `ownersBefore` / `ownersAfter`, threshold, `safeTxHash` to sign, exposure of the owners left in place | `PreparedAdminOperation` |
| `executeAdminOperation()` | Replaced owners, owners after, checks; on failure after signing, `details.exposedAuthorized` | `AdminExecutionResult`, `SafeOneTimeKeyError` |
| `buildTransaction()` / `buildBatch()` / `buildRotation()` | The payload to submit (`to` = Operator Safe, `value` = 0, `data`), and what it does: operation id, Operator Safe nonce, `safeTxHash`, the key it exposes (`signer`) and the key that will own the Operator Safe after execution (`successor`), simulated inner gas | `BuiltOperation` |
| `settle(txHash)` | Inclusion, gas, previous and new owner, post-execution checks; or the failure (`EXECUTION_FAILED`: key exposed and still authorized, call `recover()`) | `ExecutionResult`, `SafeOneTimeKeyError` |
| `recover()` | Operations resolved on-chain, the payload still to submit when no relayer is configured, the resulting status | `RecoveryResult` |
| `onAlert` callback | Warning/critical alerts, with ready-to-sign admin actions | `Alert` |
| `SafeOneTimeKeyError` | `code`, message, details | `SafeOneTimeKeyError` |
| Demo scripts (`sdk/examples/*`) | Step-by-step console log of the lifecycle: addresses, owners before/after, tx hashes, gas | — |

No surface ever prints private key material (04, 05). A signed payload appears only as the return value of `build*`, `recover()` and `finalizeAdminTransaction()`; logs, alerts and errors show at most `[redacted N bytes]` (01 rule 9).
