# 04 — Edge Cases (Safe One-Time Key SDK)

## Changelog
- 2026-12-05: Initial version, from the Foundry validation suite (`foundry/test/*`) and the lifecycle in 01.
- 2026-12-05: EC-13 refined: a mined revert is final for that operation (rotation-only recovery; the caller is told it failed and may retry). Identical re-broadcast only for transactions that never reached the chain. Recovery runs immediately after EXECUTION_FAILED / SUBMISSION_FAILED. EC-11/12: at most 3 submission attempts per operation, then rotation-only; `recoverPendingRotation()` resets the counter.
- 2026-12-06: EC-36…EC-42: EIP-1193 provider and adapters. Removed the same day with the provider; the numbers are reused below.
- 2026-12-06: EC-36…EC-42 (reused): customer submission of built payloads (01 "build → submit → settle"): payload not submitted or cancelled, submission failed before broadcast, mined revert, unattributable hash, wrapped submission, speed-up / repeated settle, receipt timeout.
- 2026-12-06: Review of the builder API. EC-11/24: attempt counts never refuse recovery; `recover()` no longer resets `submitAttempts`; a rotation-only recovery operation has no attempt limit. EC-43 exposure duration (escalating alerts), EC-44 reverted recovery rotation, EC-45 payload text in third-party error messages, EC-46 payload vault unavailable, EC-47/48 administrative builder (pending admin payload, settlement).
- 2026-12-06: EC-30…EC-35: Treasury administrative operations with atomic replacement of every signing owner.
- 2026-12-05: EC-4: a returned keyId that is already in the registry is never passed to `retireKey` (it may be the active key). EC-19/20: the `GENERATED` successor of a `FAILED` operation is `ABANDONED` and retired. EC-29 added (Operator Safe nonce advanced outside the SDK).
- 2026-12-07 (adversarial review): EC-54…EC-56. A transaction could change the Operator Safe's configuration temporarily (a module enabled, used for an unguarded DELEGATECALL, then disabled) and pass the post-state checks; the guard now checks the transaction structure and recovers the signer before execution (03 `key-rotation-guard.md` changelog).
- 2026-12-07: EC-49…EC-53: on-chain rotation guard (03 `key-rotation-guard.md`). EC-29 and the "SDK bypass" residual risk now apply to V1 deployments only; with the guard, a transaction without rotation reverts instead of being detected afterwards. EC-5/EC-21 remain: the guard cannot stop the active key from rotating to a key of its own.

## What This File Covers
Every known failure mode of an SDK-managed operation: trigger, detection, resolution, visibility. "Alert" means `onAlert` is called; "halt" means `build*` and `execute`/`executeBatch`/`rotateKey` throw `HALTED` until resolved.

## Key Rule
Add a case here before writing handling code. **Once a signature exists, the signing key is exposed**, whether or not anything executes.

## Decision Tree

```mermaid
flowchart TD
    A[build / execute] --> B{Anything signed yet?}
    B -->|No| C[Reject cleanly: nothing disclosed; abandon successor]
    B -->|Yes| D{Did our safeTxHash execute?}
    D -->|Yes| E[Verify effects → CONFIRMED]
    D -->|No| F{Operator Safe owners}
    F -->|== current key| G[EXPOSED_AUTHORIZED: halt → recovery]
    F -->|== successor| H[Executed via recovery → SUPERSEDED/CONFIRMED]
    F -->|anything else| I[COMPROMISED: halt + critical alert + admin actions]
    G --> J{Original batch still simulates?}
    J -->|Yes| K[Re-broadcast identical signed bytes, or hand them back to the customer]
    J -->|No| L[Sign rotation-only at the SAME nonce]
```

## Before signing (nothing disclosed)

| ID | Trigger | Detection | Resolution | Visibility |
|---|---|---|---|---|
| EC-1 | Call outside the Zodiac policy | `eth_call` Roles.execTransactionWithRole as the Operator Safe → `ConditionViolation(status)` | Throw `POLICY_VIOLATION` with decoded status and call index; no key generated | Error |
| EC-2 | Batch would fail for another reason (balance, protocol revert) | Policy pre-check returning `ModuleTransactionFailed()` means the policy allowed the call and the call itself reverted: this is EC-2, not EC-1. `simulateAndRevert` reports inner failure; prefix simulations find the failing call (MultiSendCallOnly v1.4.1 discards revert data) | Throw `SIMULATION_FAILED`; successor `ABANDONED` and retired | Error |
| EC-3 | Successor generation/persistence fails | `generateKey` throws | Throw `SUCCESSOR_UNAVAILABLE`; nothing signed | Error |
| EC-4 | Successor unusable: address already known, has code, or nonce > 0 | Registry + `getCode` / `getTransactionCount` | Throw `KEY_REUSE`; nothing signed. The returned key is retired unless its keyId is already in the registry (never retire a key the SDK tracks: it may be the active key) | Error |
| EC-5 | On-chain owner ≠ active key, with no pending operation explaining it | Owner read vs store | Key → `COMPROMISED`; halt; critical alert with admin actions | Critical alert |
| EC-6 | Local EIP-712 hash ≠ Safe `getTransactionHash` | Compare | Throw `HASH_MISMATCH`; nothing signed | Error |
| EC-7 | RPC chain id ≠ configured chain | `eth_chainId` | Throw `CHAIN_MISMATCH` | Error |
| EC-8 | Configuration check fails (drift, fallback handler/module/guard on Operator Safe, Roles config events since baseline, forbidden policy targets) | `verifyConfiguration()` | Strict mode: halt + `CONFIGURATION_DRIFT` alert; admins re-baseline after review | Warning/critical alert |
| EC-9 | Key manager unavailable at signing | `signDigest` throws | Throw `SIGNING_FAILED`. Operation `ABANDONED`; successor `ABANDONED`; active key unchanged (nothing disclosed) | Error |
| EC-10 | Signature malformed / recovers to the wrong address / high-s | Normalize, then `recoverAddress` | Throw `SIGNATURE_INVALID`; operation `ABANDONED`; the signing key is treated as exposed (the provider produced a signature) | Error + warning alert |

## After signing (key exposed)

Without a configured relayer, "re-broadcast" and "rotation-only" below mean that `recover()` hands the payload back (`RecoveryResult.submit`) for the customer to submit and `settle`; "immediate recovery" applies to `execute*` only.

| ID | Trigger | Detection | Resolution | Visibility |
|---|---|---|---|---|
| EC-11 | Relayer submission error | `submit` throws | Key `EXPOSED_AUTHORIZED`; operation stays `SIGNED`; immediate recovery re-broadcasts identical bytes (≤ 3 submissions of the operation in total, persisted), then rotation-only; the rotation-only operation is re-broadcast without limit; if it still cannot be submitted → EC-24 | Warning alert |
| EC-12 | Dropped (never mined, not in mempool) | Receipt timeout + `getTransaction` null | Re-broadcast identical bytes if it still simulates (no new signature), else rotation-only | Warning alert |
| EC-13 | Mined and reverted (receipt status 0): financial call failed at execution time, out of gas, … | Receipt status | Key `EXPOSED_AUTHORIZED`; `revertedTxHash` set; caller gets `EXECUTION_FAILED`. Immediately: rotation-only at the same nonce, which invalidates the disclosed signature (never re-executes the financial call). The caller may retry the operation with the new key | Warning alert |
| EC-14 | Reorg removes the confirming block | At finality, block hash at receipt height differs | Re-read owners: old key owner again → `EXPOSED_AUTHORIZED` → re-broadcast identical bytes | Warning alert |
| EC-15 | RPC connection lost mid-flight | Any read throws | State already persisted at each step; `recoverPendingRotation()` reconciles from chain | Error |
| EC-16 | Crash before signing | Operation `PREPARED` on restart | Operation + successor `ABANDONED` (nothing disclosed) | Log |
| EC-17 | Crash after signing, before submission | Operation `SIGNED` with `execCalldata` | As EC-12 (re-broadcast identical bytes if it still simulates, else rotation-only) | Warning alert |
| EC-18 | Crash after submission | Operation `SUBMITTED` | Look up receipt / `ExecutionSuccess(safeTxHash)` logs; then as EC-12/13 | Log |
| EC-19 | Nonce consumed by a different Safe transaction (replacement) | No `ExecutionSuccess` for our hash; nonce advanced | Owners == successor (our recovery) → `SUPERSEDED`; owners == current key → operation `FAILED`, its successor `ABANDONED`, key `EXPOSED_AUTHORIZED` + rotation-only at the new nonce; otherwise EC-21 | Alert |
| EC-20 | Receipt success but Safe `ExecutionFailure` (only possible with safeTxGas ≠ 0, which the SDK never builds) | No `ExecutionSuccess` for our hash | Operation `FAILED`, its successor `ABANDONED`; key `EXPOSED_AUTHORIZED`; rotation-only with a new successor. Also covers a relayer that mines a different transaction and returns its hash | Critical alert |
| EC-21 | Owners not in {current, successor}, owners ≠ 1, or threshold ≠ 1 | Post-state read | Key `COMPROMISED`; halt; critical alert with admin actions (`assignRoles(operator, [role], [false])`, `disableModule`) | Critical alert |
| EC-22 | Batch executed but a Treasury `ExecutionFromModuleFailure` was emitted (only possible with shouldRevert = false, which the SDK never builds) | Receipt logs | Operation `CONFIRMED` (rotation happened) but `VERIFICATION_FAILED` thrown | Critical alert |
| EC-23 | Post-execution config changed in the same transaction (unexpected events: Treasury owner/module/guard, Roles config, Operator Safe module/guard/handler) | Receipt logs | Halt; `CONFIGURATION_DRIFT` critical alert | Critical alert |
| EC-24 | Recovery itself fails (relayer down, simulation fails for rotation-only), or does not converge in 8 rounds of one call | Errors during recovery | Halt `RECOVERY_FAILED`; critical alert with admin actions. The halt blocks new builds only: every `recover()` clears it and tries again (attempt counts never refuse recovery); exposure duration keeps escalating (EC-43) | Critical alert |

| EC-29 | Operator Safe nonce ≠ `expectedOperatorNonce` with no pending operation (the active key signed a transaction outside the SDK, e.g. to install a fallback handler, add a module, or execute without rotating). **V1 deployments only**: with the rotation guard these transactions revert (EC-49); a nonce consumed with an owner change is EC-5 | Gate 1: on-chain nonce vs store | Active key `COMPROMISED`; halt; critical alert with admin actions. Checked before configuration checks, so it is reported as compromise, not as drift | Critical alert |

## Treasury administrative operations (01, "Treasury administrative operations")

Administrator keys are not held by the SDK; "exposed" has the same meaning as for operator keys (a signature exists, whether or not anything executed).

| ID | Trigger | Detection | Resolution | Visibility |
|---|---|---|---|---|
| EC-30 | Request would leave a signer in place, or is malformed: a signer is not an owner, a signer has no replacement, fewer signers than the threshold, a replacement is zero/sentinel/the Treasury/an owner/duplicated, has code or has sent a transaction (nonce > 0), a replaced address is not an owner, or `calls` contains Treasury owner/threshold management (`addOwnerWithThreshold`, `removeOwner`, `swapOwner`, `changeThreshold`) | `prepareAdminOperation` gates A–C | Throw `ADMIN_ROTATION_INVALID`; no hash is produced, nothing to sign | Error |
| EC-31 | An owner that is not being replaced shows exposure (sent a transaction, or signed a direct `execTransaction` in the scan range) | `treasuryOwnerExposure` | Throw `ADMIN_ROTATION_INVALID` listing them, unless `allowExposedRemainingOwners`; then `remainingOwners` reports the exposure. Resolution: add replacements for them (they do not need to sign) | Error |
| EC-32 | Signatures do not match the declaration: unparseable, recover to an address that is not a declared signer, duplicate signer, fewer than the threshold | Recover each 65-byte signature against `safeTxHash` | Throw `SIGNATURE_INVALID`; nothing submitted. `details.exposedAuthorized` lists the recovered owners that are still owners (they signed: exposed). Re-prepare with them as signers | Error |
| EC-33 | Treasury nonce, owners or threshold changed since prepare, and our hash did not execute | Re-read before submission | Throw `ADMIN_STATE_CHANGED`; nothing submitted; `exposedAuthorized` = signers still owners. Their signatures are unusable at the new nonce, but their keys are exposed: prepare a new operation that replaces them | Error |
| EC-34 | Relayer error, receipt timeout, or mined revert (out of gas, a call failing at execution time) | `submit` throws / timeout / receipt status | Throw `SUBMISSION_FAILED` / `RECEIPT_TIMEOUT` / `EXECUTION_FAILED` with `exposedAuthorized` = signers. Owners are unchanged (atomic). Either re-run `executeAdminOperation` with the same inputs (identical bytes; valid while the nonce is unconsumed), or supersede: `prepareAdminOperation` with `calls: []` and the same replacements at the same nonce, signed by the same (already exposed) signers; the disclosed signatures then become unusable | Error |
| EC-35 | `executeAdminOperation` re-run after our hash executed (crash, timeout, re-submission after a reorg) | `ExecutionSuccess(safeTxHash)` log on the Treasury since `preparedAtBlock` | Verify that execution like a fresh one and return it with `alreadyExecuted: true`; nothing submitted. If a reorg removed it and the nonce is unconsumed again, the re-run re-broadcasts identical bytes | Log |

## Customer submission (01 "build → submit → settle")

From the moment a build returns, the signed payload is in the customer's hands. The rows below are what can happen to it there. The resolution of every case ends in `settle(txHash)` (the SDK sees the transaction) or `recover()` (the SDK reads the chain and decides). "Submit" means the customer's own signer, wallet or relayer.

| ID | Trigger | Detection | Resolution | Visibility |
|---|---|---|---|---|
| EC-36 | Payload built but never submitted (the customer decides not to, crashes, loses it), then a new build | Operation `SIGNED` with no recorded submission | The build is refused with `OPERATION_PENDING` (nothing generated or signed). `recover()` moves the key to `EXPOSED_AUTHORIZED` and hands back the identical payload (no new signature). `recover({ cancel: true })` hands back a rotation-only payload at the same nonce instead; once it executes, the original is `SUPERSEDED` and can never execute (nonce consumed). Until then, anyone holding the original payload can submit it | Error; alert `EXPOSED_KEY_AUTHORIZED` from `recover()` |
| EC-37 | Submission fails before a hash exists (signer rejects, insufficient funds, RPC error) | The customer's call throws; `settle` is never called | As EC-36. The payload may have reached an RPC or mempool: the key is treated as exposed either way | Customer's error; then as EC-36 |
| EC-38 | Submitted transaction mined and reverted (too little gas, outer revert) | `settle`: receipt status `reverted` for a transaction attributed to the operation | As EC-13: `EXECUTION_FAILED`, key `EXPOSED_AUTHORIZED`, `revertedTxHash` recorded. `recover()` hands back a rotation-only payload (a mined revert is final for that operation); the financial calls did not execute and the customer may build them again after recovery | Error + alert |
| EC-39 | `settle(txHash)` with a hash that is not a submission of a pending payload (wrong hash, unrelated transaction, a wrapped submission that reverted), or a direct submission with a non-zero `value` | Transaction input ≠ any pending `execCalldata` and no `ExecutionSuccess(safeTxHash)` of a pending operation in the receipt. `value` > 0 read from the transaction | Unattributable: `UNKNOWN_TRANSACTION`, nothing recorded, the pending operation is unchanged (`recover()` decides from the chain, EC-19/20 if the nonce was consumed otherwise). Non-zero value: settled normally; the ETH stays in the Operator Safe (the SDK builds no call that moves it); warning logged | Error / warning log |
| EC-40 | Submission wrapped by the customer's infrastructure (smart account, bundler, multicall, another Safe), so the transaction's `to`/`input` are not the payload | No input match | Attributed by the receipt: `ExecutionSuccess(safeTxHash)` emitted by the Operator Safe. Then settled and verified as usual (verification reads events and post-state, not the outer transaction) | None |
| EC-41 | The same payload submitted more than once (speed-up / replacement with a new hash, two relayers), or `settle` called twice | Input match on each hash; operation already `CONFIRMED` / `FINALIZED` with `inclusion.txHash` = hash | Each distinct hash is recorded as a submission; whichever is mined settles the operation, the others cannot execute (nonce consumed; GS026 for the signature). `settle` of an already settled hash returns the result (recomputed from the receipt after a restart). `settle` of the replacement that lost: `UNKNOWN_TRANSACTION` once the operation is settled by the other hash (before that, `RECEIPT_TIMEOUT` if it is never mined) | None |
| EC-42 | `settle` receipt wait exceeds `receiptTimeoutMs` | viem timeout | `RECEIPT_TIMEOUT`; the submission is already recorded (operation `SUBMITTED`). Call `settle(txHash)` again, or `recover()` (it waits for an in-flight submission and otherwise hands back the payload). Do not build the same calls again before either: the original may still be included | Error |

## Payload custody and exposure (01 rule 9, "Exposure monitoring")

| ID | Trigger | Detection | Resolution | Visibility |
|---|---|---|---|---|
| EC-43 | A key stays exposed and authorized: payload built and not submitted, submitted and not mined, recovery not run or not submitted; or admin signers still owners after their payload is pending or superseded without replacing them | Exposure duration (operator: now − `firstSignatureAt` of the active key while `SIGNATURE_CREATED` / `SUBMITTED` / `EXPOSED_AUTHORIZED`; admin: now − `signedAt` while any recorded signer is still an owner) checked at every call and by `getStatus()` | `EXPOSURE_DURATION` warning past `warningAfterMs`, critical past `criticalAfterMs` (operator: with revocation admin actions); each level once per key / admin operation, persisted before `onAlert`. Never halts, never refuses `recover()` | Warning → critical alert |
| EC-44 | A rotation-only recovery payload is mined and reverts (the customer submitted it with too little gas) | `settle`: receipt `reverted` for the recovery operation | `EXECUTION_FAILED`; `recover()` hands back the same rotation-only bytes (no new signature; a rotation has no financial effect to repeat). Before: refused after 3 attempts, which left recovery stuck | Error + alert |
| EC-45 | A relayer, wallet or RPC error message quotes the payload (viem / ethers include request data) | — | Redacted before it reaches a log line, an alert, a halt reason or a `SafeOneTimeKeyError`: any hex run ≥ 130 digits becomes `[redacted N bytes]` | None |
| EC-46 | The sealed payload cannot be opened (vault key unavailable or rotated, blob tampered with) | `PayloadVault.open` throws | `settle` attributes by the receipt's `ExecutionSuccess(safeTxHash)` instead of the input. `recover()` cannot hand back identical bytes: it signs a rotation-only transaction at the same nonce with the already exposed key. `build*` / `execute*` of an operation whose payload cannot be opened: the error is thrown, the operation stays `SIGNED`, `recover()` resolves it. Error logged | Error log |

## Administrative builder (01 "Treasury administrative operations", builder)

| ID | Trigger | Detection | Resolution | Visibility |
|---|---|---|---|---|
| EC-47 | `buildAdminTransaction` while an admin operation is `SIGNED` / `SUBMITTED` at the current Treasury nonce, or `finalizeAdminTransaction` of an operation that is not pending | Stored `AdminOperationRecord`s, reconciled with the Treasury nonce first (executed → settled; nonce consumed otherwise → `SUPERSEDED`) | New build: `OPERATION_PENDING`, unless it is a rotation-only cancel (`calls: []`) whose replacements cover every signer of the pending one; it records `supersedes`. A `PREPARED` record (no signatures given to the SDK) at the same nonce is `ABANDONED`: owners may still hold signatures for it, which die when the nonce is consumed. Finalize of an unknown / settled / superseded operation: `ADMIN_ROTATION_INVALID` / `ADMIN_STATE_CHANGED` | Error |
| EC-48 | `settleAdminTransaction(txHash)`: hash unrelated, mined revert, receipt timeout, repeated | Input match on the sealed payload, else Treasury `ExecutionSuccess(safeTxHash)` in the receipt | Unrelated: `UNKNOWN_TRANSACTION`, nothing recorded. Revert: `EXECUTION_FAILED` with `exposedAuthorized` (signers still owners), `revertedTxHash` recorded, operation stays `SIGNED`: submit the payload again (`finalizeAdminTransaction` with the same signatures returns it) or cancel (EC-47). Timeout: `RECEIPT_TIMEOUT`, submission recorded; settle again. Repeated: the stored result is recomputed from the receipt | Error |

## On-chain rotation guard (03 `key-rotation-guard.md`)

| ID | Trigger | Detection | Resolution | User Sees |
|---|---|---|---|---|
| EC-49 | A transaction signed by the active key violates the guard (no rotation, rotation to a used owner, module / fallback handler / guard change, extra owner, DELEGATECALL to a non-MultiSendCallOnly target, refund fields, nested execution) | The transaction reverts on chain with the guard's custom error (`Q*`/`P*`); the nonce is not consumed | Nothing executed. An SDK-built operation never has this shape (01 rules 4 and 6). If the SDK submitted it, it is EC-13 (mined revert → rotation-only recovery). If it was built outside the SDK, the SDK does not see it: the active key has disclosed a signature it cannot use, and still holds authority until the next SDK operation rotates it. The signed transaction can never pass the guard later (03 "Attempts and results") | Revert reason, through whoever submitted it |
| EC-50 | Guard configuration differs from the SDK configuration: guard slot ≠ `rotationGuard`, code hash ≠ artifact, or a guard present while the config expects none (or the reverse) | `operator-rotation-guard`, `operator-guard-code`, `operator-no-guard` (Gate 2) | Strict mode: refuse to sign, halt with `CONFIGURATION_DRIFT`. The guard cannot be changed through the Operator Safe (Q5), so a mismatch on a guarded deployment is an SDK misconfiguration (wrong address or wrong SDK version), not drift; fix the config | Critical alert |
| EC-51 | The guard rejects valid rotations (defect), or the Operator Safe is otherwise unusable under it | SDK operations revert (EC-13), recovery rotations revert too, and `RECOVERY_FAILED` is reached | Treasury admins revoke the Operator Safe's role (`assignRoles(op, [role], [false])`) and assign a new Operator Safe (with a fixed guard). Nothing moves: assets and positions stay on the Treasury; the Operator Safe holds none | Critical alert with admin actions (EC-28) |
| EC-52 | The `KeyManager` returns a successor that the guard has already registered as used for this Operator Safe | Gate 3b: `isUsed(operatorSafe, successor)` before signing | `KEY_REUSE`; the successor is retired as in EC-4; nothing is signed | Error |
| EC-53 | Bootstrap: the deployer's key was the Operator Safe owner before the guard was installed | Installation order (03 "Installation") | `setGuard` is its own transaction, so the deployer → K0 rotation runs under the guard and registers the deployer as used. Deployments that install the guard after operating (V1 migration) register only owners from then on | — |
| EC-54 | A transaction changes the Operator Safe's configuration only for its own duration (module enabled then disabled, fallback handler set then cleared, an intermediate owner), for example to plant a hidden owner (`owners[x] ≠ 0` without a list link) through an unguarded module DELEGATECALL | Guard P6 (structure, before execution) | Reverts: the only self-call allowed is one `swapOwner` of the signer. Before the 2026-12-07 review only the final state was checked and this passed (`GuardReview.t.sol`) | Revert reason, through whoever submitted it |
| EC-55 | The signer is not the listed owner (a hidden owner from an earlier history, e.g. an Operator Safe migrated from V1), or the authorization is not an ECDSA signature (contract signature, approved hash, several signatures) | Guard P5 | Reverts `SignerNotOwner` / `SignatureNotEcdsa`. The SDK only produces one 65-byte ECDSA signature of the active key (v 27/28) | Revert reason |
| EC-56 | Rotation to a successor with code (a contract owner could authorize through EIP-1271; an EIP-7702-delegated account) | Guard Q8; SDK `newSuccessor` already requires no code (EC-4) | Reverts `SuccessorHasCode`. An SDK-generated successor never has code | Revert reason |

## Concurrency

| ID | Trigger | Resolution |
|---|---|---|
| EC-25 | Concurrent requests in one process | Serialized by an in-process mutex |
| EC-26 | Concurrent requests from two processes | Lock file (O_EXCL); second process gets `LOCKED` |
| EC-27 | Stale lock after a crash | Lock records pid + host; a lock whose pid is dead on the same host is broken with a log line |

## Escalation

| ID | Trigger | Resolution |
|---|---|---|
| EC-28 | `COMPROMISED`, or `EXPOSED_AUTHORIZED` that recovery cannot clear | Critical alert containing ready-to-sign Treasury calls. Treasury admins revoke the Operator Safe's role (no operator cooperation needed: `foundry/test/Adversarial.t.sol`), then either re-assign to a fresh Operator Safe or re-initialize after investigation |

## Accepted Inaccuracies / residual risks

| Situation | What happens | Why it's acceptable |
|---|---|---|
| Window between signature disclosure and inclusion | The key is exposed and authorized for that window | Inherent to signature-based authorization; minimized by simulating first, private orderflow relayers, and rotation-only recovery. Documented in docs/THREAT_MODEL.md |
| Window between build and submission | With customer submission, the window starts when the build returns and lasts as long as the customer holds the payload; the SDK cannot shorten it except through `recover({ cancel: true })`, which needs a second submission | The customer controls submission by design. `getStatus()` shows the pending operation and its age; build refuses a second one (EC-36); alerts escalate with the duration (EC-43) |
| Copies of a payload outside the SDK | The vault protects the SDK's copy only. The customer's process, wallet, relayer, RPC provider and mempool may keep the payload; any copy is executable until its nonce is consumed | Bearer authorization by construction (01 rule 9). A local expiry cannot help; only consuming the nonce (execution or a cancel) does |
| SDK bypass by the active key | With the rotation guard: the active key can only sign transactions that rotate it away, but it can choose the successor (a key it controls), and it can disclose signatures that revert. Without the guard (V1): it can also sign batches without rotation | The guard enforces rotation, not freshness of the successor (03). A successor that is not the SDK's is detected at the next SDK call (EC-5/21). The Treasury's exposure stays bounded by the Zodiac policy in both cases (Adversarial tests) |
| Guard correctness | The on-chain invariant holds only if `KeyRotationGuard` is correct | One narrowly scoped contract, tested against canonical bytecode (`RotationGuard.t.sol`, `GuardReview.t.sol`); internally reviewed (the review found and fixed a bypass, EC-54); **not audited**. A defect can at worst make the Operator Safe unusable (EC-51) or fail to reject a bypass (back to V1 behaviour, detected by EC-5/29); it holds no assets and cannot extend the Zodiac policy |
| Treasury owner exposure detection | Detects sent transactions and Safe signatures in direct `execTransaction` calls only | Relayed/bundled admin signatures are not scanned; reported as `not_observed`, never as "safe". EC-31 relies on it for owners that are not replaced; signers are replaced regardless |
| Window between an admin signature and its inclusion | The signing owners are exposed and still owners until the rotation is mined (and final) | Same as for operator keys; recovery (EC-34) shortens it but cannot remove it |
| Admin operations outside the SDK | Owners can sign Treasury transactions with any tooling and skip rotation | Rotation of Treasury owners is SDK-enforced, like the operator's. The client reports the owner change as drift (EC-8); the exposure report shows signers of direct `execTransaction` calls |
