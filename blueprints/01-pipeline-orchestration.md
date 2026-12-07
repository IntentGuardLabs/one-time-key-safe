# 01 — System Orchestration (Safe One-Time Key SDK)

## Changelog
- 2026-12-05: Initial version: operation lifecycle, key state machine, operation state machine, concurrency, finality.
- 2026-12-05: Reorg transition ACTIVE_UNEXPOSED → GENERATED for a successor whose rotation is no longer canonical.
- 2026-12-05: Gate 1 also compares the Operator Safe nonce with `expectedOperatorNonce` (04 EC-29).
- 2026-12-06: EIP-1193 provider (03 `eip1193-provider.md`): writes from the Treasury become SDK operations; reads are forwarded. **Removed the same day** (see next entry).
- 2026-12-06: The SDK is a transaction builder and key lifecycle manager, not a provider. Lifecycle split into **build** (`buildTransaction` / `buildBatch` / `buildRotation`: gates, successor, simulation, signature; returns the payload) → **submission by the customer** with any signer, wallet or relayer → **settle** (`settle(txHash)`: attribution, verification, key state). `recover()` hands back a payload when no relayer is configured. `execute` / `executeBatch` / `rotateKey` are convenience wrappers (build + relayer + settle) and need a relayer. The EIP-1193 provider and the Safe / Zodiac adapters are removed.
- 2026-12-06: Treasury administrative operations: every owner who signs is replaced by a fresh address in the same batch (bootstrap and every later admin operation). Option B of the review; no factory, no new contracts.
- 2026-12-06: Review of the builder API. (1) One pending operation and `recover({ cancel: true })` kept. (2) Recovery is never refused because of attempt counts: counters are persisted and never reset, and exposure *duration* raises escalating alerts (warning, then critical) instead (section "Exposure monitoring"). A recovery rotation is re-offered with identical bytes even after a mined revert (04 EC-44). (3) Administrative operations follow the same build → submit → settle split: `buildAdminTransaction` → owners sign → `finalizeAdminTransaction` → customer submits → `settleAdminTransaction`; these are persisted. (4) A signed payload is a bearer authorization: it is sealed at rest by a `PayloadVault` and redacted from logs, alerts and errors (rule 9).
- 2026-12-07: **Mandatory rotation is enforced on chain** by `KeyRotationGuard`, a Safe v1.4.1 transaction guard on the Operator Safe only (03 `key-rotation-guard.md`). It replaces "SDK-enforced rotation (V1)": an Operator Safe transaction that does not replace its signing owner with a never-used owner, or that attaches a module, fallback handler or other guard, reverts whoever built it. Bootstrap gains one transaction (`setGuard`), so the deployer's own rotation to K0 is already guarded. Gate 3b: the successor must not be in the guard's used registry (04 EC-52). Deployments without the guard (`rotationGuard: false`) remain supported for existing V1 Operator Safes and are reported as SDK-enforced only.

## What This File Covers
- The lifecycle of one SDK-managed operation (financial call(s) + Operator Safe owner rotation)
- The key state machine and the operation state machine
- Concurrency, retries, finality

## What This File Does NOT Cover
- Types (→ `02-data-contracts.md`), on-chain call shapes (→ `03-api-contracts/`), failure handling (→ `04-edge-cases.md`), storage (→ `05-database-schema.md`)

## Architecture (fixed)

```
Treasury Safe (M-of-N cold admins; holds assets & positions)
  └─ enables module ─ Zodiac Roles V2.1 (owner = avatar = target = Treasury)
                          └─ role member ─ Operator Safe (Safe v1.4.1, 1-of-1, no modules or fallback handler)
                                              ├─ guard ─ KeyRotationGuard (rejects any transaction that does not rotate; 03 key-rotation-guard.md)
                                              └─ sole owner ─ ephemeral EOA K_n (one successful operation, then replaced)
```

## Operation lifecycle: build → submit (customer) → settle

The SDK builds, signs and verifies; it does not need to broadcast. The customer submits the payload with the tooling it already has (ethers `signer.sendTransaction(payload)`, viem `walletClient.sendTransaction(payload)`, web3.js `web3.eth.sendTransaction({ ...payload, from })`, a custodian, a relayer service).

```mermaid
sequenceDiagram
    participant App
    participant SDK as SafeOneTimeKeyClient
    participant Store as StateStore
    participant KM as KeyManager
    participant Chain as RPC
    participant Sub as Customer signer / relayer

    App->>SDK: buildBatch(calls)  (buildTransaction(call), buildRotation())
    SDK->>Store: lock (in-process mutex + cross-process lock file)
    SDK->>SDK: finality pass; abandon stale PREPARED (EC-16); refuse if a signed operation is unsettled (OPERATION_PENDING, EC-36) or the active key is EXPOSED_AUTHORIZED (RECOVERY_REQUIRED)
    SDK->>Chain: read Operator Safe owners/threshold/nonce/modules/guard/handler
    SDK->>SDK: Gate 1: on-chain owner == active key, nonce == expectedOperatorNonce (EC-29), key ACTIVE_UNEXPOSED
    SDK->>SDK: Gate 2: configuration checks (verifyConfiguration)
    SDK->>Chain: Gate 3: policy pre-check, eth_call Roles.execTransactionWithRole as the Operator Safe, per call
    SDK->>KM: generateKey(scope)  (durably persisted before returning)
    SDK->>Chain: Gate 3b (guarded deployments): KeyRotationGuard.isUsed(Operator Safe, K_n+1) == false (EC-52)
    SDK->>Store: successor GENERATED; operation PREPARED
    SDK->>SDK: build MultiSendCallOnly batch [Roles calls…, swapOwner(K_n→K_n+1)]
    SDK->>Chain: Gate 4: simulateAndRevert(SimulateTxAccessor), whole batch, no signature; getTransactionHash(...) == local EIP-712 hash
    SDK->>KM: signDigest(K_n, safeTxHash)
    SDK->>Store: K_n SIGNATURE_CREATED; operation SIGNED (exact calldata sealed by the PayloadVault, then persisted)
    SDK-->>App: BuiltOperation { payload: { to: Operator Safe, value: 0n, data: execTransaction calldata }, operationId, safeTxHash, signer, successor }
    App->>Sub: sendTransaction(payload)
    Sub->>Chain: transaction (submitter pays gas; cannot alter signed content)
    App->>SDK: settle(txHash)
    SDK->>Chain: attribute: tx.to == Operator Safe && tx.input == signed calldata, else ExecutionSuccess(safeTxHash) from the Operator Safe in the receipt (EC-40)
    SDK->>Store: submission recorded; K_n SUBMITTED; operation SUBMITTED
    SDK->>Chain: wait for receipt (receiptTimeoutMs)
    SDK->>SDK: verify ExecutionSuccess(safeTxHash), per-call Treasury ExecutionFromModuleSuccess, RemovedOwner(K_n)/AddedOwner(K_n+1), post-state
    SDK->>Store: K_n CONFIRMED; K_n+1 ACTIVE_UNEXPOSED; operation CONFIRMED
    SDK-->>App: ExecutionResult
    Note over SDK,KM: later (next build, finalize(), recover()): receipt block still canonical at finality depth → K_n FINALIZED → retireKey → RETIRED
```

**Convenience wrappers.** `execute(call)`, `executeBatch(calls)` and `rotateKey()` require a configured `Relayer`. Under one lock they: reconcile pending operations (as `recover()`, with the relayer), build, `Relayer.submit(payload)`, settle, and on `SUBMISSION_FAILED` / `EXECUTION_FAILED` run recovery immediately (EC-11/13). Without a relayer they throw `CONFIG_INVALID` before reading anything.

**Recovery (`recover(options?)`).** Reconciles every pending operation with the chain (04 EC-11…24). Where the chain shows a signed operation that did not execute and its nonce is unconsumed, recovery needs a submission: with a relayer it submits and settles; without one it returns `RecoveryResult.submit` (a `BuiltOperation`) and stops. The caller submits that payload and calls `settle(txHash)`. The payload is the identical signed bytes when they never reached the chain (no new signature), otherwise a rotation-only transaction at the same nonce (EC-13). `{ cancel: true }` skips the identical re-broadcast: a built payload the customer will not submit is invalidated by a rotation-only transaction at its nonce (EC-36). Recovery shortens the window in which an exposed key stays authorized; it does not eliminate it.

Rules:
1. **Nothing is signed before** policy pre-check, successor persistence, whole-batch simulation and hash cross-check succeed. A rejected operation discloses nothing.
2. **One signature per key per nonce for the operation**, plus at most one rotation-only signature at the same nonce during recovery. A key never signs for a later nonce.
3. **The signed calldata is persisted before it is returned or broadcast**, so recovery can hand back or re-broadcast identical bytes (no new signature).
4. **safeTxGas = baseGas = gasPrice = 0, gasToken = refundReceiver = 0** always: any inner failure reverts the whole Safe transaction (GS013) and does not consume the nonce.
5. **shouldRevert = true** on every Roles call: a failed financial call reverts the batch, hence the rotation.
6. **Every Roles call uses operation CALL**; the outer Safe operation is DELEGATECALL to canonical MultiSendCallOnly only. Rules 4 and 6 are also what the rotation guard requires (P2, P3), so an SDK operation can never be rejected by it for its shape.
7. **The payload has exactly three fields, `to`, `value` (0n) and `data`.** No `from`, `nonce`, gas or fee fields: those belong to the submitter's own account and its tooling fills them. Safe `execTransaction` is permissionless, so the submitter needs no role; it pays gas and cannot change what was signed.
8. **From the moment a build returns, the signed payload is outside the SDK's control** (the customer's process, wallet, RPC, mempool). The SDK learns about its fate only through `settle(txHash)` or `recover()`. With the rotation guard installed, any transaction the active key signs, inside or outside the SDK, either rotates to a never-used owner or reverts (03 `key-rotation-guard.md`). The SDK still cannot prevent the holder of the active key from rotating to a key of its own choosing; it detects that at its next call (EC-5/21). Without the guard (V1 deployments), rotation holds only for operations the SDK builds, and a transaction the active key signs outside the SDK is detected afterwards (EC-29), not prevented.
9. **A signed payload is a bearer authorization.** Anyone holding it can submit it while its nonce is unconsumed; nothing local (an expiry timestamp, deleting a record) can invalidate it. Hence:
   - the SDK persists it only sealed by the configured `PayloadVault` (AES-256-GCM or a KMS), bound to its operation (AAD), and opens it only to return, re-broadcast or attribute it;
   - it never appears in log lines, alerts, error messages or error details: any hex run of signature length (65 bytes) or more is redacted there (04 EC-45). `Alert.adminActions` (unsigned calls for administrators) are exempt;
   - build immediately before the intended submission; a payload that stays outstanding raises exposure alerts ("Exposure monitoring");
   - cancellation is complete only when the rotation-only transaction that consumes the nonce has executed and been settled; until then the original stays pending in `getStatus()`.

## Key state machine

```mermaid
stateDiagram-v2
    [*] --> GENERATED: generateKey + persisted
    GENERATED --> ACTIVE_UNEXPOSED: rotation to it confirmed (or bootstrap owner)
    GENERATED --> ABANDONED: operation abandoned before signing
    ACTIVE_UNEXPOSED --> GENERATED: reorg removed the rotation to it
    ACTIVE_UNEXPOSED --> SIGNATURE_CREATED: signDigest
    SIGNATURE_CREATED --> SUBMITTED: broadcast (relayer) or submission observed by settle(txHash)
    SIGNATURE_CREATED --> EXPOSED_AUTHORIZED: broadcast failed / aborted after signing
    SUBMITTED --> CONFIRMED: removal of this key mined + verified
    SUBMITTED --> EXPOSED_AUTHORIZED: reverted / dropped / nonce consumed without removal
    CONFIRMED --> FINALIZED: receipt canonical at finality depth
    CONFIRMED --> EXPOSED_AUTHORIZED: reorged out, key is owner again
    EXPOSED_AUTHORIZED --> SUBMITTED: identical signed bytes re-broadcast (relayer) or submitted by the customer and settled
    EXPOSED_AUTHORIZED --> SIGNATURE_CREATED: sign rotation-only tx at the same nonce
    FINALIZED --> RETIRED: retireKey (material destroyed)
    ACTIVE_UNEXPOSED --> COMPROMISED: on-chain owners not explained by records
    EXPOSED_AUTHORIZED --> COMPROMISED
    SUBMITTED --> COMPROMISED
```

- A key is **exposed** from the moment `signDigest` returns, whether or not the transaction is ever broadcast or executes (the KMS, the customer's process, relayer, RPC and mempool may all see the signature).
- A built payload the customer has not submitted keeps its key in `SIGNATURE_CREATED` until `settle` or `recover()` decides; `recover()` moves it to `EXPOSED_AUTHORIZED` (signed, not executed).
- `EXPOSED_AUTHORIZED` and `COMPROMISED` **halt** normal execution. `EXPOSED_AUTHORIZED` can be cleared by recovery; `COMPROMISED` requires Treasury administrators (04 EC-28).

## Operation state machine

`PREPARED → SIGNED → SUBMITTED → CONFIRMED → FINALIZED`; terminal side states `ABANDONED` (never signed), `FAILED` (signed, never executed, nonce consumed by a recovery operation or otherwise), `SUPERSEDED` (a recovery rotation-only operation consumed its nonce).

## Concurrency

- One operation in flight per `(chainId, operatorSafe)`. In-process calls queue on a mutex; a second process gets `LOCKED` immediately.
- **One signed operation pending at a time.** A build is refused with `OPERATION_PENDING` while an operation is `SIGNED` or `SUBMITTED`: settle it (`settle(txHash)`) or resolve it (`recover()`). Two signed payloads at the same nonce would be two ways to spend it; only recovery creates the second one, and only to supersede the first.
- A new operation may start once the previous one is `CONFIRMED` (its successor is the on-chain owner). Retirement of the previous key waits for finality and runs opportunistically (`finalize()`, start of every build, `recover()`).

## Retries and timeouts

| Step | Retry | Notes |
|---|---|---|
| RPC reads | 3× exponential backoff (viem transport) | Reads only |
| Relayer submit (`execute`, relayer configured) | Identical bytes of the operation: up to 3 submissions in total (`submitAttempts`, persisted, never reset), then rotation-only. A rotation-only recovery operation: no limit | The signed bytes are persisted (sealed); recovery re-broadcasts identical bytes, then falls back to rotation-only. One `recover()` / `execute` call makes at most 8 resolution rounds, then halts with `RECOVERY_FAILED`; the next `recover()` clears that halt and continues |
| Customer submission | None by the SDK | `recover()` hands back the identical signed bytes (nothing is re-signed) as long as no submission of them was mined and reverted and fewer than 3 submissions were recorded; otherwise a rotation-only payload (EC-13). A rotation-only payload is handed back identically every time, even after a mined revert (EC-44). Each call increments `recoveryAttempts` |
| Any | Never a reason to refuse `recover()` | Counters (`submitAttempts`, `recoveryAttempts`) and exposure duration only feed alerts ("Exposure monitoring"). Only `COMPROMISE_SUSPECTED` stops recovery: it needs the administrators (EC-28) |
| Receipt wait (`settle`, `execute`) | `receiptTimeoutMs` (default 180 s) | On timeout the operation stays `SUBMITTED` with the hash recorded; `settle(txHash)` again or `recover()` decides |

## Finality

`finality: { confirmations: n }` (default 2; use ≥ 64 or `"finalized"` on mainnet). At finality the SDK re-reads the block at the receipt's height; a different hash means a reorg (04 EC-14).

## Exposure monitoring

The SDK is a library, not a daemon: monitoring runs whenever it is called, and its state is in the store, so it survives restarts and does not depend on one process staying up. Call `getStatus()` on a schedule (for example every minute) to drive it when no other call is made.

**Exposure duration** is measured from the first signature of a key that is still authorized:
- operator: the active key in `SIGNATURE_CREATED`, `SUBMITTED` or `EXPOSED_AUTHORIZED`, from `KeyRecord.firstSignatureAt`;
- administrators: the signers recorded by `finalizeAdminTransaction` that are still Treasury owners, from `AdminOperationRecord.signedAt`, while the operation is pending or after it was superseded without replacing them.

**Escalation** (`exposureAlerts`, defaults 5 min and 30 min): when a duration passes `warningAfterMs`, an `EXPOSURE_DURATION` warning alert; past `criticalAfterMs`, a critical one (for the operator, with the revocation `adminActions`). Each level fires once per key (operator) or per admin operation, recorded in the store (`exposureAlert`) before `onAlert` is called. Details carry the duration, the pending operation, `submitAttempts`, `recoveryAttempts` and whether a submission was ever observed. Escalation never halts and never refuses a call.

**Where it runs:** at the start of `build*`, `settle`, `recover`, `finalize`, `execute*`, the admin builder methods, and in `getStatus()`. `getStatus()` escalates only when it can take the lock without waiting; if another call holds it (in this process or another), it returns the status read-only and the holder escalates.

`getStatus()` reports, per pending operation, `signedAt`, `submitAttempts` and `recoveryAttempts`; `exposure` for an exposed, still authorized active key; and pending admin operations. `getExposureReport()` lists every outstanding payload (`pendingPayloads`).

## Treasury administrative operations

The same principle as for the operator, applied to the Treasury owners: **an owner key that signs is replaced in the transaction that discloses its signature.** It applies to the bootstrap configuration (enable Roles, assign the role, scope permissions) and to every later administrative transaction (policy changes, revocations). Treasury owner keys are held by the administrators (hardware wallets, custody), never by the SDK: the SDK builds and checks, the administrators sign with their own multisig tooling, and the customer submits.

Treasury owner rotation stays **SDK-enforced**. No guard is installed on the Treasury, for three reasons:
- a defect there could lock the assets;
- existing Treasuries would have to change their configuration;
- a Safe v1.4.1 guard does not intercept the Zodiac module path anyway.

The rotation guard is on the Operator Safe only (03 `key-rotation-guard.md`).

Two entry points share the gates and the batch below:

| | Build | Signatures | Submission | Settlement | State |
|---|---|---|---|---|---|
| **Builder (client, primary)** | `sdk.buildAdminTransaction(request)` → `PreparedAdminOperation` | owners sign `safeTxHash` | `payload = await sdk.finalizeAdminTransaction(prepared, signatures)`; customer `sendTransaction(payload)` | `sdk.settleAdminTransaction(txHash)` → `AdminExecutionResult` | Persisted (`AdminOperationRecord`, payload sealed) |
| Stateless functions / relayer convenience | `prepareAdminOperation(client, request)` | same | `executeAdminOperation(client, relayer, prepared, signatures)` or `sdk.executeAdminOperation(prepared, signatures)` (relayer) | inside `executeAdminOperation` | None (the caller keeps inputs) |

`request` for the builder is `AdminOperationRequest` without `chainId` / `treasurySafe` (the client's). It cannot be `calls` alone: the signers and their fresh replacement addresses come from the administrators' own key infrastructure, which the SDK does not hold.

Builder sequence:

```mermaid
sequenceDiagram
    participant Admin as Administrators
    participant SDK as SafeOneTimeKeyClient
    participant Store as StateStore
    participant Chain as RPC
    participant Sub as Customer signer / relayer

    Admin->>SDK: buildAdminTransaction({ calls, signers, replacements })
    SDK->>Chain: reconcile stored admin operations with the Treasury nonce (executed → settle; consumed otherwise → SUPERSEDED)
    SDK->>SDK: a SIGNED/SUBMITTED admin operation at the current nonce → OPERATION_PENDING, unless this is a rotation-only cancel that replaces all its signers (EC-47); stale PREPARED → ABANDONED
    SDK->>SDK: prepareAdminOperation gates A–D, plan, simulate, hash cross-check
    SDK->>Store: AdminOperationRecord PREPARED
    SDK-->>Admin: PreparedAdminOperation (safeTxHash to sign)
    Admin->>Admin: each signer signs safeTxHash
    Admin->>SDK: finalizeAdminTransaction(prepared, signatures)
    SDK->>SDK: record must exist and be pending; rebuild from stored calls + replacements; recover signatures (EC-32)
    SDK->>Chain: hash already executed / Treasury changed? → ADMIN_STATE_CHANGED (EC-33/35)
    SDK->>Store: signers recorded as exposed (signedAt); payload sealed; record SIGNED
    SDK-->>Admin: payload { to: Treasury, value: 0n, data: execTransaction(sorted signatures) }
    Admin->>Sub: sendTransaction(payload)
    Admin->>SDK: settleAdminTransaction(txHash)
    SDK->>Chain: attribute (input == payload, else Treasury ExecutionSuccess(safeTxHash) in the receipt); receipt; verifyAdminExecution
    SDK->>Store: CONFIRMED (+ original SUPERSEDED for a cancel); operator baseline re-captured if no other change (rule 6)
    SDK-->>Admin: AdminExecutionResult
```

```
MultiSendCallOnly [ admin call 1, …, admin call k,                 ← executed BY the Treasury (CALL)
                    swapOwner(prev_1, signer_1 → fresh_1), …,      ← every signer, in linked-list order
                    swapOwner(prev_m, owner_m → fresh_m) ]         ← optional: other owners (e.g. already exposed)
```

Stateless sequence (`admin.ts`; the relayer convenience runs the same under the client lock):

```mermaid
sequenceDiagram
    participant Admin as Administrators
    participant SDK as admin.ts
    participant Chain as RPC
    participant Relay as Relayer

    Admin->>SDK: prepareAdminOperation(calls, signers, replacements)
    SDK->>Chain: read Treasury owners (linked-list order), threshold, nonce, chain id
    SDK->>SDK: gate A: signers ⊆ owners, |signers| ≥ threshold, every signer replaced (EC-30)
    SDK->>Chain: gate B: each replacement fresh: no code, nonce 0, not an owner, distinct (EC-30)
    SDK->>SDK: gate C: no owner/threshold management in calls (EC-30)
    SDK->>Chain: gate D: owners left in place: exposure (sent tx, Safe signatures) → refuse unless allowed (EC-31)
    SDK->>SDK: plan swapOwner calls: walk the owner list, prev = current predecessor (after earlier swaps)
    SDK->>Chain: simulateAndRevert (Treasury context, no signature); getTransactionHash == local EIP-712 hash
    SDK-->>Admin: PreparedAdminOperation (safeTxHash to sign, ownersAfter)
    Admin->>Admin: each signer signs safeTxHash (EIP-712 or raw digest)
    Admin->>SDK: executeAdminOperation(prepared, signatures)
    SDK->>SDK: recover each signature: exactly the declared signers, no duplicates, ≥ threshold (EC-32)
    SDK->>Chain: our safeTxHash already executed? → verify and return (EC-35)
    SDK->>Chain: Treasury nonce/owners/threshold unchanged since prepare (EC-33)
    SDK->>Relay: submit(execTransaction, signatures sorted by signer)
    SDK->>Chain: receipt; ExecutionSuccess(safeTxHash); RemovedOwner/AddedOwner per replacement; owners == ownersAfter, threshold unchanged, nonce + 1
    SDK-->>Admin: AdminExecutionResult
```

Rules:
1. **Nothing to sign unless every signer is replaced.** `prepareAdminOperation` refuses before producing a hash (EC-30).
2. **Rotation is atomic with the administrative calls**: same MultiSendCallOnly batch, safeTxGas = 0, so a failing call or swap reverts everything and consumes no nonce (consensus-enforced, `foundry/test/AdminRotation.t.sol`).
3. **Owner management is reserved to the planner.** Calls may not add, remove or swap owners or change the threshold; the planner's `prev` pointers assume the list it read.
4. **The Treasury address, threshold, modules, Roles configuration and positions are untouched** by the rotation part. The post-state check compares owners (order included), threshold and nonce.
5. **Idempotent.** Stateless functions: the SDK persists nothing; `executeAdminOperation` can be re-run with the same inputs: it re-broadcasts identical bytes while the nonce is unconsumed, and verifies-and-returns once the hash has executed (EC-34, EC-35). Builder: `finalizeAdminTransaction` with the same signatures returns the same payload; `settleAdminTransaction` of a settled hash returns its result. The persisted record is what lets the builder refuse a second pending admin payload (EC-47), attribute a hash, and watch the signers' exposure.
6. **Operator baseline.** Once an admin operation is verified (`settleAdminTransaction`, or `SafeOneTimeKeyClient.executeAdminOperation`), the client re-captures the configuration baseline at the inclusion block, because the change is known and verified, so it is not drift. It does not when the configuration already drifted before the inclusion block, another transaction changed the Roles configuration in that block, or the hash had already executed. The admin methods run even while the client is halted, because revocation is an admin operation. Admin operations executed with other tooling are drift for the client (EC-8) until `acceptConfiguration()`.
7. **Old owner keys.** After execution the replaced keys have no authority over the Treasury; destroying them is the administrators' procedure (the SDK cannot reach them).
8. **One pending admin payload.** While an admin operation is `SIGNED` or `SUBMITTED` at the current Treasury nonce, a new `buildAdminTransaction` is refused with `OPERATION_PENDING`, except a rotation-only cancel (`calls: []`) that replaces every signer of the pending one (EC-34 supersede). Its execution makes the pending one `SUPERSEDED`.
