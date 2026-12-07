# Threat Model — Ephemeral Operator Keys for Safe + Zodiac Roles

Scope: the Safe One-Time Key SDK (`sdk/`) and the contract architecture validated in `foundry/`. Status: proof of concept, 2026-12-05; Treasury administrative key rotation added 2026-12-06; mandatory rotation enforced on chain by `KeyRotationGuard` on the Operator Safe since 2026-12-07 (tested, **not audited**).

## 1. What this protects, and against what

**Asset.** Funds and DeFi positions held by a Treasury Safe that are operated day to day by an automated or semi-automated operator.

**Concern.** Any ECDSA key whose public key is on chain depends on the hardness of the secp256k1 discrete logarithm for as long as that key keeps authority. An address alone does not reveal the public key; the first signature does. The baseline study (`research/01-key-exposure-baseline/`) measures how widespread such exposure is.

This work does **not** assume that any reported cryptanalytic breakthrough against secp256k1 has been independently confirmed. It also does not treat an exposed public key as proof that its private key can currently be recovered. Exposure is a dependency on an assumption, not a compromise.

**Goal.** Shrink the time during which an *exposed* key still *authorizes* Treasury operations. Safe and Zodiac stay unmodified; the only added contract is one narrowly scoped guard on the Operator Safe. This applies to both signing authorities: the operational key (Operator Safe owner) and the administrative keys (Treasury Safe owners).

| Setup | An exposed key stays authorized for… |
|---|---|
| EOA as Zodiac role member (common today) | as long as it holds the role, after its first transaction |
| This design, normal path | from the moment the signature is disclosed (the build returns the payload to the customer, then its relayer and the mempool see it) until the transaction that removes it is included: typically one block after submission, plus however long the customer holds the payload before submitting |
| This design, failure path (EC-11..14) | until the SDK's rotation-only recovery is included |

Recovery shortens the window. **It does not eliminate it.** In every case the window is at least signature disclosure to inclusion.

**Primary security invariant (on chain, with the rotation guard).** No Operator Safe transaction executes successfully unless it atomically revokes the signing authority that authorized it. The guard recovers the signer from its ECDSA signature and requires it to be the sole owner. During execution the Safe may change its own configuration only through one `swapOwner` that replaces that signer, so no module, fallback handler, guard, owner or threshold change can happen, not even temporarily. At the end, the new owner must be one this Operator Safe never had, without code, and the Safe must again be 1-of-1 with this guard, no module and no fallback handler. This holds for every transaction, whoever builds it (the SDK, other tooling, a modified SDK, an attacker holding the active key), **assuming `KeyRotationGuard` is correct**. It is tested against the canonical bytecode (`foundry/test/RotationGuard.t.sol`) but not audited. Consequence: after a finalized operation, the key it exposed has no authority over the Operator Safe, and never will again.

What the guard cannot do:
- choose or check the successor's freshness beyond this Safe's history: generating unexposed keys stays with the `KeyManager`;
- stop the active key from rotating to a key it controls (§3.3);
- stop signatures from being disclosed off chain.

**Without the guard (V1 deployments, `rotationGuard: false`)** the invariant holds only for transactions the SDK builds; transactions submitted outside the SDK are detected afterwards (§3.3).

**Administrative invariant.** After an SDK-managed Treasury administrative operation (`buildAdminTransaction` → `finalizeAdminTransaction` → submission → `settleAdminTransaction`, or `prepareAdminOperation` → `executeAdminOperation`) is finalized, none of the Treasury owner keys whose signatures it disclosed has authority over the Treasury. Owners that did not sign are replaced too when they show exposure, unless the administrators explicitly accept them (04 EC-31). Not claimed for Treasury transactions signed with other tooling (§3.3).

Expected state after a successful, finalized bootstrap (`deployArchitecture` or `prepareTreasuryConfiguration` on an existing Treasury):

| Component | Public-key exposure after setup |
|---|---|
| Admins who signed the configuration | Exposed, no longer owners (replaced in the same transaction) |
| Replacement Treasury owners | Unexposed, if generated fresh (the SDK checks: no code, no sent transaction) |
| Admins who did not sign | Unchanged; replaced as well if exposure is observed (EC-31) |
| Initial Operator Safe owner K0 | Unexposed (never signed) |
| Deployer (bootstrap owner of the Operator Safe) | Exposed, no longer an owner (swapped for K0). With the guard, it signed `setGuard` before that swap, which ran under the guard and recorded it as used: it can never become owner again (04 EC-53) |
| Treasury Safe, Operator Safe, Roles | Contracts: no signing key of their own |
| Relayer / deployer accounts | Exposed; pay gas, hold no authority over the Treasury |

## 2. Architecture recap

```
Treasury Safe (M-of-N admins) ─ module ─▶ Zodiac Roles V2.1 (owner = avatar = target = Treasury)
                                               ▲ role member
                                     Operator Safe v1.4.1 (1-of-1; no modules or fallback handler)
                                               │ guard: KeyRotationGuard (rotation required; one instance per chain)
                                               ▲ sole owner
                                     ephemeral key K_n
```

Every SDK operation is one Operator Safe transaction. It DELEGATECALLs MultiSendCallOnly with `[Roles.execTransactionWithRole(..., shouldRevert = true) …, swapOwner(K_n → K_n+1)]`, with `safeTxGas = 0` and `gasPrice = 0`. Either every call succeeds or the whole transaction reverts.

Every SDK-managed Treasury administrative operation (bootstrap configuration, policy change, revocation) has the same shape on the Treasury: `[admin calls…, swapOwner(prev, signer → fresh)…]`, one `swapOwner` per signing owner (and per exposed non-signing owner), in owner-list order.

## 3. Who enforces what

This is the central distinction. "On-chain" properties hold for *any* transaction, whoever builds it. "SDK-enforced" properties hold only for transactions the SDK builds; anyone holding the active key can bypass the SDK. The rotation guard moves mandatory rotation from the second category to the first.

### 3.1 On chain (Safe v1.4.1 + Zodiac Roles V2.1, unmodified; plus `KeyRotationGuard` on the Operator Safe)

| Property | Mechanism | Evidence |
|---|---|---|
| Treasury assets move on the operator path only within the Zodiac policy (targets, selectors, parameter conditions, allowances) | Roles checks membership and conditions for every call | `Authorization.t.sol` (13 tests), fork `test_fork_policyRejectsValueExtraction` |
| The operator cannot change the policy, Treasury owners/threshold/modules/guard, or Roles ownership | Roles is owned by the Treasury; policy targets exclude administrative contracts (`planRole` refuses them) | `test_modifyZodiacPermissionsThroughRolesRejected`, `test_modifyTreasuryOwnersThroughRolesRejected`, `test_enableTreasuryModuleThroughRolesRejected`, `test_directAdministrativeCallsRejected` |
| Only the current Operator Safe owner can authorize an Operator Safe transaction; the ephemeral key itself is not a role member | Safe signature check; Roles membership is the Operator Safe address | `test_ephemeralKeyIsNotARoleMember`, `test_eoaSignedModuleTxRejected` |
| After `swapOwner`, the removed key's signatures are worthless | Safe owner set | `test_retiredSignerCannotExecute`, SDK `failures.test.ts` replay checks (GS026) |
| A signed transaction cannot be replayed on another Safe or chain, or after its nonce is used | EIP-712 domain (chainId, verifyingContract) + nonce | `test_previousSignatureCannotBeReplayed`, `test_incorrectNonceRejected` |
| Financial calls and rotation in one batch are all-or-nothing | MultiSendCallOnly + `shouldRevert = true` + `safeTxGas = 0` | `test_atomicOperationAndRotation`, `test_rotationFailure_revertsFinancialOperation`, `test_insufficientGas_isAllOrNothing`, `test_failurePropagates_withShouldRevert` |
| A DELEGATECALL from the Operator Safe can only corrupt the Operator Safe itself; the Treasury stays bounded by Roles | Roles is the only path to the Treasury | `test_arbitraryDelegatecallFromOperatorSafeIsStillBounded` |
| Treasury admins can revoke or replace the Operator Safe without its cooperation | `assignRoles(op, [role], [false])`, `disableModule` by the Roles owner | `test_treasuryAdminsRevokeOperatorIndependently`, `test_treasuryAdminsReplaceOperatorSafe`, SDK EC-5/28 test |
| **Guard:** every Operator Safe transaction is authorized by one ECDSA signature of the sole listed owner, and replaces that owner atomically with everything else it does; otherwise nothing executes | `checkTransaction` recovers the signer (P5) and records it; `checkAfterExecution` requires a different sole owner (Q3); a revert in either hook reverts the transaction | `GuardReview.t.sol::test_hiddenOwnerFromEarlierHistory_cannotSign`, `test_approvedHash_rejected`, `test_contractOwnerSignature_rejected`,  `RotationGuard.t.sol::test_executeWithoutRotation_reverts`, `test_authorizedOperationWithRotation_succeeds`, `test_consecutiveOperations_eachRotates`; SDK `guard.test.ts` "EC-49" |
| **Guard:** an owner that has signed can never become owner again (including the bootstrap deployer); each key authorizes at most one executed transaction | `used[safe][owner]` registry, set before execution, only grows (Q4); no nested execution (P1) | `test_rotateToPreviouslyUsedKey_reverts`, `test_nestedExecution_reverts`, `test_callingTheHooksFromInsideATransaction_cannotSkipTheCheck`, `test_installation` |
| **Guard:** the Operator Safe never gains another authorization path, not even for the duration of one transaction: the only self-call allowed is one `swapOwner` of the signer; no call to the guard; afterwards 1-of-1, threshold 1, this guard, no module, no fallback handler, successor without code | structure check before execution (P6); post-state checks Q2, Q5–Q8 | `GuardReview.t.sol` (temporary module / fallback handler / guard removal, two rotations, every other self-call, non-standard batch encodings, successors with code); `RotationGuard.t.sol::test_addOwner_reverts`, `test_removeOrReplaceGuard_reverts`, `test_enableModule_reverts`, `test_installFallbackHandler_reverts` |
| **Guard:** no DELEGATECALL except MultiSendCallOnly; `safeTxGas = gasPrice = 0` (a failed inner call reverts the whole transaction and consumes no nonce) | pre-checks P2, P3 | `test_delegatecallToOtherTarget_reverts`, `test_refundFields_revert`, `test_failedFinancialCall_revertsEverything` |
| **Guard:** guard state is per Safe; a transaction cannot re-enter its own Safe's execution or call the guard | transient lock per Safe (P1), registry keyed by Safe, `CallToGuard` (P6) | `test_nestedExecution_reverts`, `GuardReview.t.sol::test_guardStateIsPerSafe_crossSafeExecutionIsIndependent`, `test_anyCallToTheGuard_rejected` |
| A guard that rejects everything (a defect) only makes the Operator Safe unusable; Treasury admins revoke it and assign a new Operator Safe without moving assets. (A defect that *accepts* too much is a different case: see residual risks, "Guard correctness") | the guard sits on the Operator Safe only; the Treasury does not depend on it | `test_defectiveGuard_adminsRevokeAndReplaceOperatorSafe` |
| Administrative calls and Treasury owner replacement in one batch are all-or-nothing; a failed swap reverts the administrative calls and consumes no nonce | MultiSendCallOnly + `safeTxGas = 0` | `AdminRotation.t.sol::test_failedRotationRevertsWholeBatch_thenSupersede` |
| A replaced Treasury owner's signatures are worthless; a swap keeps the owner's position in the list, and the address, threshold, modules, Roles configuration and balances are untouched | Safe owner linked list | `AdminRotation.t.sol` (5 tests: bootstrap, thresholds 1-of-1…5-of-5 with head/tail/adjacent positions, consecutive operations, failure, existing Treasury) |

Caveats of the on-chain layer:
- `shouldRevert = false` would let a failed financial call pass silently while the rotation succeeds (`test_shouldRevertFalse_failsSilently`). The SDK never builds that. The guard allows it, because the key is still rotated; this affects only the caller's view of the outcome.
- `safeTxGas ≠ 0` makes a failed inner call consume the nonce with a successful receipt (`test_safeTxGasNonZero_receiptSuccessButSafeFailure`). The guard rejects it (P3); without the guard, a transaction built outside the SDK could use it.
- A Safe v1.4.1 guard does not see module transactions (`test_moduleTransactions_areNotGuarded`). This is why the guard also forbids modules on the Operator Safe, and why it is not placed on the Treasury, whose Zodiac path is a module.

### 3.2 SDK-enforced (only for transactions the SDK builds)

| Property | Where |
|---|---|
| Every operation rotates the owner (with the guard, also enforced on chain, §3.1) | `client.ts` `innerCalls` (`swapOwner` always appended) |
| The successor is not in the guard's used registry (otherwise the guard would reject the rotation after the signature is disclosed) | Gate 3b, 04 EC-52 |
| The successor is fresh and persisted before anything is signed (unknown keyId/address, no code, nonce 0) | `newSuccessor`, 04 EC-3/4 |
| Nothing is signed unless the Roles policy check and a whole-batch unsigned simulation pass, and the local EIP-712 hash equals `Safe.getTransactionHash` | gates 3–4, 04 EC-1/2/6 |
| `shouldRevert = true`, `safeTxGas = 0`, `gasPrice = 0`, MultiSendCallOnly only | `encodeRolesCall`, `buildBatchTransaction` |
| Before every operation: the on-chain owner is the active key, the nonce matches, and the configuration matches (§5) | gates 1–2, 04 EC-5/8/29 |
| A mined revert is never re-executed; recovery signs a rotation-only transaction at the same nonce, which invalidates the disclosed signature | `resolve`, `recoveryRotation`, 04 EC-13 |
| Keys are retired (material destroyed) after the rotation that removed them reaches `finality.confirmations` | `finalizePending` |
| Private keys never enter the state store or logs | `lifecycle.test.ts` "never writes private key material" |
| Treasury admin operations: nothing to sign unless every signer is replaced by a fresh address (no code, nonce 0, not an owner, distinct); owner/threshold management in the calls is refused; exposed owners left in place are refused unless accepted | `prepareAdminOperation` gates A–D, 04 EC-30/31 |
| Treasury admin operations: only declared (hence replaced) signers' signatures are relayed; the batch must still equal calls + planned rotation; effects are verified from events and post-state (owners in order, threshold, nonce) | `executeAdminOperation`, `verifyAdminExecution`, 04 EC-32…35 |
| The operator client accepts an SDK admin operation into its baseline only when nothing else changed | `settleAdminTransaction`, `SafeOneTimeKeyClient.executeAdminOperation` |
| One pending admin payload: a second is built only as a rotation-only cancel that replaces every signer of the pending one | `buildAdminTransaction`, 04 EC-47 |
| Signed payloads (operator and admin) are stored only sealed by the `PayloadVault`, bound to their record; logs, alerts, halt reasons and errors carry no hex run of signature length or more | `vault.ts`, `custody.test.ts`, 04 EC-45/46 |
| Recovery is never refused for attempt counts; exposure duration of an exposed, still-authorized key (operator or admin signers) raises warning then critical alerts, persisted | `escalateExposure`, 04 EC-43/44 |
| The SDK exposes no signing interface other than building an operation: the active key signs only a `safeTxHash` that passed gates 1–4 and contains the rotation | `build*`, `prepareAndSign` |
| One signed operation at a time: no second payload is built while one is unsettled, except recovery's rotation-only payload at the same nonce, which supersedes it | `build`, 04 EC-36 |
| `settle(txHash)` accepts a transaction only if it is a submission of a pending payload (same calldata to the Operator Safe, or the Operator Safe's `ExecutionSuccess(safeTxHash)` in its receipt), then verifies by events and post-state, never by the submitter's claims | `settle`, 04 EC-39/40, `integrations.test.ts` |

### 3.3 Detected after the fact, not prevented

The SDK cannot stop the holder of the active key from signing something else. With the guard, anything it signs either rotates the key away or reverts. What remains is detected at the next SDK call, which halts and raises a critical alert with ready-to-sign Treasury revocation calls:

- Owner changed outside the SDK: the active key rotated to a key of its own choosing, which the guard accepts because the new key is unused → EC-5/21.
- Roles/Treasury configuration events since the baseline → EC-8.
- A relayer that mines a different transaction → EC-20.
- Treasury owners signing an administrative transaction with other tooling (and so not replacing themselves) → configuration drift for the client (EC-8). The exposure report then lists them as `exposed_safe_signature` if they signed a direct `execTransaction`. The SDK cannot replace them on its own: only the owners can.

Not detected at all: a signature the active key gives outside the SDK for a transaction the guard rejects (EC-49). Nothing executes, but the key has disclosed its public key while still authorized. The SDK's next operation rotates it away.

**Without the guard (V1)**, also:
- nonce advanced outside the SDK, for example an operation without rotation or a fallback handler installed → EC-29;
- the "one signature per key" invariant does not hold for transactions submitted outside the SDK.

**With or without the guard, the administrative invariant is SDK-enforced:** Treasury owner rotation has no guard (§1, ARCHITECTURE §1).

## 4. Scenarios

### Protected

| Scenario | Why | Evidence |
|---|---|---|
| An active operator, a modified SDK or other tooling executing without rotating, rotating back to an old key, or attaching another authorization path (module, fallback handler, extra owner, other guard) | The guard reverts the transaction (on chain, whoever built it) | `RotationGuard.t.sol` (20 tests), `GuardReview.t.sol` (19 tests), `guard.test.ts` |
| Long-exposure cryptanalytic attacks against previously used operational public keys | A key's public key is disclosed by the same transaction that removes its authority; a key recovered later controls nothing | `test_retiredSignerCannotExecute`, `test_previousSignatureCannotBeReplayed`, SDK replay checks |
| Compromise of retired ephemeral signing keys | Retired keys are not owners; their material is destroyed at finality | `lifecycle.test.ts` "retired keys cannot sign", `test_retiredSignerCannotExecute` |
| Accidental operational key reuse | Every operation requires a successor that is unknown to the registry, has no code and nonce 0; one key signs at most one executed operation | EC-4 tests in `failures.test.ts`, `test_consecutiveRotations` |
| Routine exposure of Treasury administrative keys | Routine operations go through Roles; admins sign only configuration and revocation | `test_treasuryOwnersDoNotSignRoutineOperations`, `lifecycle.test.ts` (Treasury nonce unchanged) |
| Long-exposure attacks on Treasury administrative keys used for bootstrap, policy changes or revocation | Every SDK admin operation replaces the owners who sign it, in the same transaction | `AdminRotation.t.sol`, `admin.test.ts` (bootstrap, existing Treasury, consecutive operations, revocation while halted) |
| Existing Treasury whose owners were exposed before adopting the SDK | The first SDK admin operation replaces the signers and every owner with observed exposure; address, threshold and positions are preserved | `admin.test.ts` "existing Treasury…", `AdminRotation.t.sol::test_existingTreasury_partialExposure…` |
| Financial privilege escalation beyond the configured Zodiac policy | Roles conditions are checked on chain for every call, and the operator cannot change them | `Authorization.t.sol`, `Adversarial.t.sol`, fork policy tests |

### Residual risks

| Risk | Notes and mitigations |
|---|---|
| Key recovery between signature disclosure and transaction finality | An adversary who can derive a private key within that window can build a competing transaction at the same nonce (for example `swapOwner` to itself plus in-policy calls). The policy bounds the damage, not rotation. Mitigations: private-orderflow relayer, narrow policies with allowances, simulation before signing. Reorgs extend the window to finality (EC-14) |
| Guard correctness | The on-chain invariant is only as good as `KeyRotationGuard`. It is small, has no owner and no upgrade path, and is tested against the canonical bytecode, but it is **not audited**. The internal adversarial review of 2026-12-07 found that its first version, which checked only the final state, could be bypassed by a module enabled and disabled within one batch, leaving a hidden owner (§5a). That kind of gap is what an audit and a formal proof are for. A defect that rejects valid rotations makes the Operator Safe unusable (admins replace it, EC-51). A defect that accepts a bypass falls back to V1 behaviour (detected after the fact, EC-5/29). Either way the Treasury stays bounded by the Zodiac policy. Get an independent audit before production use; a formal specification (for example in Lean) is a natural next step |
| The active key chooses its own successor | The guard enforces *rotation*, not *freshness*: the active key can sign `swapOwner(K_n → K_attacker)` with in-policy calls, and the guard accepts it if K_attacker never owned this Safe. Detected at the next SDK call (EC-5/21), halt, admins revoke |
| Signatures for transactions the guard rejects | The active key can sign transactions that revert (EC-49): nothing executes, but its public key is disclosed while it is still authorized, until the next SDK operation rotates it |
| Direct execution that bypasses the SDK (V1 deployments only) | Without the guard, the active key can execute within policy without rotating, or keep signing. Detected at the next SDK call (EC-5, EC-29) and revocable by admins, not prevented |
| Compromised SDK or key manager | A compromised SDK can skip rotation or sign anything within policy. A compromised key manager can produce successors known to the attacker. Bounded by the policy only |
| Malicious successor-key substitution by a compromised active signer | The active signer chooses `K_n+1` in the transaction it signs and can name its own key. The SDK detects that the owner is not the recorded successor (EC-21) and halts; it cannot prevent it |
| Transaction failures leaving an exposed signer authorized | After a disclosed but unexecuted signature (relayer error, drop, revert, reorg) the key stays authorized until recovery is included. With a relayer, the SDK recovers immediately (re-broadcast, or rotation-only at the same nonce) and halts with a critical alert if it cannot (EC-11..14, EC-24). Without one, recovery depends on the customer calling `recover()` and submitting what it returns |
| Compromised Treasury administrative owners | Full authority over the Treasury, out of scope for rotation. `getExposureReport()` reports admin exposure; `not_observed` is not a guarantee |
| Treasury admin key recovery between signature disclosure and finality | Same window as for operator keys: the signing owners are exposed and still owners until the rotating transaction is included (and final). Unlike the operator path, an attacker who derives an admin key in that window gets admin authority, bounded only by the threshold (they need `threshold` keys). Recovery (re-broadcast, or rotation-only at the same nonce, EC-34) shortens it; it does not eliminate it |
| Admin exposure the SDK cannot observe | Owners left in place are checked only for sent transactions and signatures in direct `execTransaction` calls (EC-31). Signatures given elsewhere (other Safes, off-chain messages, relayed transactions) are not seen. Replace every owner whose history is unknown |
| Old admin keys after replacement | They have no authority over this Treasury; they may still control other accounts. Destroying them is the administrators' procedure |
| Unsafe or excessively broad Zodiac permissions | All bounds are only as tight as the policy. Pin beneficiaries to the avatar (`c.avatar`), cap amounts, never allow administrative targets (`planRole` refuses them) |
| Persistent token approvals and other residual financial authorities | An approval granted by the Treasury (for example wstETH → Aave Pool) outlives the key that requested it. Rotation does not revoke allowances, Aave credit delegation, or other protocol-level authorities. Approve exact amounts, and include revocation in the policy and operations |
| Cryptanalytic attacks against primitives other than elliptic-curve signatures | Keccak-256 (addresses, EIP-712), the KMS's own cryptography, TLS to the relayer and RPC: not addressed. An unexposed key is protected only because its address is a hash of the public key |
| The Operator Safe's current owner can modify its own Safe configuration (V1 deployments only; with the guard every such change reverts, §3.1) | It can add owners, change the threshold, add modules or a guard, install a fallback handler, or DELEGATECALL arbitrary code. None of this expands the Treasury's permissions beyond the Zodiac boundary: `test_activeOperatorCanReplaceItsOwnOwner_butNotExpandPermissions`, `test_arbitraryDelegatecallFromOperatorSafeIsStillBounded`, `OperatorSafeTakeover`. It does weaken rotation (for example the fallback-handler path in §5), so the SDK checks the configuration before each operation and treats an out-of-band change as compromise (EC-29) |
| Payloads held by the customer | Customer submission moves the exposure window partly outside the SDK: it lasts from the build until inclusion, and a payload the customer never submits stays executable by anyone who holds it until its nonce is consumed. The vault protects the SDK's copy only; copies in the customer's process, wallet, relayer, RPC provider or mempool are not covered, and no local expiry can invalidate any of them. The SDK sees the payload as pending, refuses further builds and escalates alerts with its age (EC-43); it cannot force submission. Invalidating it (`recover({ cancel: true })`, or a rotation-only admin cancel) needs a second submission, and is complete only once that executes. After `RECEIPT_TIMEOUT`, building the same calls again before `settle` or `recover()` decides can execute them twice once the original is included (04 EC-36, EC-42) |

Also residual: relayer liveness (withholding or delay extends the window; bounded re-broadcasts, then `RECOVERY_FAILED`), classical vulnerabilities in Safe v1.4.1 and Roles V2.1, and the fact that an unexposed key is still an ECDSA key.

## 5. Finding: the Operator Safe must have no fallback handler

Zodiac Roles V2.1 accepts calls not only from a member's `msg.sender`, but also from anyone presenting a signature that the member validates through EIP-1271. A Safe with `CompatibilityFallbackHandler` implements EIP-1271 by checking its owners' signatures. With that handler installed, the Operator Safe's current owner could sign a Roles call off chain that anyone can submit. That call:
- is not an Operator Safe transaction;
- does not consume the Operator Safe nonce;
- does not rotate the key.

Test: `foundry/test/Adversarial.t.sol::test_fallbackHandlerOpensSignedModuleTxPath`.

Consequences in this design:
- The Operator Safe is deployed without a fallback handler.
- With the guard, installing one reverts before execution (P6), even temporarily, and a handler present from before blocks every transaction (Q7): `RotationGuard.t.sol::test_installFallbackHandler_reverts`, `GuardReview.t.sol::test_temporaryFallbackHandler_rejected`, `test_preexistingModuleOrHandler_blocksEveryTransaction`. The path is closed on chain.
- `verifyConfiguration()` checks `operator-no-fallback-handler` (and `operator-no-modules`, `operator-no-guard`) before every operation.
- If the active key installs one outside the SDK, the SDK reports compromise (EC-29), not mere drift (`failures.test.ts`).

## 5a. Finding: checking the final state is not enough

The first version of the guard checked the Operator Safe's state only after execution: one owner, not the signer, never used, this guard, no module, no fallback handler. A batch could still:
1. enable a module (`enableModule`);
2. call that module, which runs `execTransactionFromModule(…, DELEGATECALL)`. Safe v1.4.1 does not consult the guard for module transactions, so this DELEGATECALL can write any Safe storage;
3. write `owners[x] = non-zero` without linking `x` into the owner list. Safe's signature check accepts any address with a non-zero `owners` entry, while `getOwners()` walks the list and never returns `x`;
4. disable the module and rotate normally.

The final state passed every check. From then on `x` could sign transactions, and the guard, which took the signer to be `getOwners()[0]`, registered and rotated only the visible owner. `x` kept authority indefinitely, though still within the Zodiac policy.

Test: `foundry/test/GuardReview.t.sol::test_temporaryModule_hiddenOwner_rejected`. A proof-of-concept version of it passed against the first guard (commit `56c8a94`, not published).

Fix:
- the guard checks the transaction's structure before execution: the only self-call allowed is one `swapOwner` of the signer (P6);
- it recovers the signer from the signature instead of assuming it (P5);
- it accepts only a single ECDSA signature (P5) and successors without code (Q8).

Lesson for the formal model (03 key-rotation-guard "Formal verification target"): the property must cover what happens *during* execution, not only the result.

## 6. Recommendations for production use

- Deploy with the rotation guard (the default). Have `KeyRotationGuard` independently audited first. Check that `verifyConfiguration()` reports `operator-rotation-guard` and `operator-guard-code`, the runtime code hash of the audited build.

- Use a relayer with private order flow. The relayer sees the signature, so it is trusted for confidentiality during the window, not for integrity.
- Use a real KMS/HSM `KeyManager` with non-exportable keys and an audit log; `retireKey` should destroy the key version.
- Back the `PayloadVault` with a KMS key (or a KMS data key held in memory), not with a key stored next to the state directory. Do not log the payloads that `build*`, `recover()` and `finalizeAdminTransaction` return; build immediately before submitting.
- Call `getStatus()` on a schedule and route `EXPOSURE_DURATION` alerts; tune `exposureAlerts` to the expected submission latency.
- Keep Zodiac policies minimal: pin beneficiaries to the avatar (`c.avatar`), cap amounts, use allowances for rate limits.
- Route `onAlert` critical alerts to the Treasury admins with the attached `adminActions`.
- Pick `finality.confirmations` for the chain (Ethereum mainnet: wait for finalized epochs if reorg risk matters).
- Treat Treasury admin keys as the dominant long-term exposure; see `research/01-key-exposure-baseline` for how often such keys are exposed in practice. Run every administrative change through `buildAdminTransaction` / `finalizeAdminTransaction` / `settleAdminTransaction` (or `prepareAdminOperation` / `executeAdminOperation`), so the signing owners are replaced in the same transaction; generate each replacement on the device that will hold it, and never reuse it elsewhere before it signs for the Treasury.
