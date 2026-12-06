# Threat Model — Ephemeral Operator Keys for Safe + Zodiac Roles

Scope: the contingency SDK (`sdk/`) and the contract architecture validated in `foundry/`. Status: proof of concept, 2026-12-05; Treasury administrative key rotation added 2026-12-06.

## 1. What this protects, and against what

**Asset.** Funds and DeFi positions held by a Treasury Safe that are operated day to day by an automated or semi-automated operator.

**Concern.** Any ECDSA key whose public key is on chain depends on the hardness of the secp256k1 discrete logarithm for as long as that key keeps authority. An address alone does not reveal the public key; the first signature does. The baseline study (`research/01-key-exposure-baseline/`) measures how widespread such exposure is.

This work does **not** assume that any reported cryptanalytic breakthrough against secp256k1 has been independently confirmed. It also does not treat an exposed public key as proof that its private key can currently be recovered. Exposure is a dependency on an assumption, not a compromise.

**Goal.** Shrink the time during which an *exposed* key still *authorizes* Treasury operations, without new smart contracts. This applies to both signing authorities: the operational key (Operator Safe owner) and the administrative keys (Treasury Safe owners).

| Setup | An exposed key stays authorized for… |
|---|---|
| EOA as Zodiac role member (common today) | as long as it holds the role, after its first transaction |
| This design, normal path | from the moment the signature is disclosed (the build returns the payload to the customer, then its relayer and the mempool see it) until the transaction that removes it is included: typically one block after submission, plus however long the customer holds the payload before submitting |
| This design, failure path (EC-11..14) | until the SDK's rotation-only recovery is included |

Recovery shortens the window. **It does not eliminate it.** In every case the window is at least signature disclosure to inclusion.

**Primary security invariant.** After an SDK-managed operation is finalized, the operational signing key it exposed no longer has authority over the Operator Safe. This invariant is not claimed for transactions submitted outside the SDK (§3.3).

**Administrative invariant.** After an SDK-managed Treasury administrative operation (`buildAdminTransaction` → `finalizeAdminTransaction` → submission → `settleAdminTransaction`, or `prepareAdminOperation` → `executeAdminOperation`) is finalized, none of the Treasury owner keys whose signatures it disclosed has authority over the Treasury. Owners that did not sign are replaced too when they show exposure, unless the administrators explicitly accept them (04 EC-31). Not claimed for Treasury transactions signed with other tooling (§3.3).

Expected state after a successful, finalized bootstrap (`deployArchitecture` or `prepareTreasuryConfiguration` on an existing Treasury):

| Component | Public-key exposure after setup |
|---|---|
| Admins who signed the configuration | Exposed, no longer owners (replaced in the same transaction) |
| Replacement Treasury owners | Unexposed, if generated fresh (the SDK checks: no code, no sent transaction) |
| Admins who did not sign | Unchanged; replaced as well if exposure is observed (EC-31) |
| Initial Operator Safe owner K0 | Unexposed (never signed) |
| Deployer (bootstrap owner of the Operator Safe) | Exposed, no longer an owner (swapped for K0) |
| Treasury Safe, Operator Safe, Roles | Contracts: no signing key of their own |
| Relayer / deployer accounts | Exposed; pay gas, hold no authority over the Treasury |

## 2. Architecture recap

```
Treasury Safe (M-of-N admins) ─ module ─▶ Zodiac Roles V2.1 (owner = avatar = target = Treasury)
                                               ▲ role member
                                     Operator Safe v1.4.1 (1-of-1; no modules, guard or fallback handler)
                                               ▲ sole owner
                                     ephemeral key K_n
```

Every SDK operation is one Operator Safe transaction. It DELEGATECALLs MultiSendCallOnly with `[Roles.execTransactionWithRole(..., shouldRevert = true) …, swapOwner(K_n → K_n+1)]`, with `safeTxGas = 0` and `gasPrice = 0`. Either every call succeeds or the whole transaction reverts.

Every SDK-managed Treasury administrative operation (bootstrap configuration, policy change, revocation) has the same shape on the Treasury: `[admin calls…, swapOwner(prev, signer → fresh)…]`, one `swapOwner` per signing owner (and per exposed non-signing owner), in owner-list order.

## 3. Who enforces what

This is the central distinction. "Consensus-enforced" properties hold for *any* transaction, whoever builds it. "SDK-enforced" properties hold only for transactions the SDK builds. Anyone holding the active key can bypass the SDK.

### 3.1 Consensus-enforced (Safe v1.4.1 + Zodiac Roles V2.1 contracts)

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
| Administrative calls and Treasury owner replacement in one batch are all-or-nothing; a failed swap reverts the administrative calls and consumes no nonce | MultiSendCallOnly + `safeTxGas = 0` | `AdminRotation.t.sol::test_failedRotationRevertsWholeBatch_thenSupersede` |
| A replaced Treasury owner's signatures are worthless; a swap keeps the owner's position in the list, and the address, threshold, modules, Roles configuration and balances are untouched | Safe owner linked list | `AdminRotation.t.sol` (5 tests: bootstrap, thresholds 1-of-1…5-of-5 with head/tail/adjacent positions, consecutive operations, failure, existing Treasury) |

Caveats of the consensus layer:
- `shouldRevert = false` would let a failed financial call pass silently while the rotation succeeds (`test_shouldRevertFalse_failsSilently`). The SDK never builds that.
- `safeTxGas ≠ 0` makes a failed inner call consume the nonce with a successful receipt (`test_safeTxGasNonZero_receiptSuccessButSafeFailure`). The SDK never builds that either.
- A transaction built outside the SDK can use either setting.

### 3.2 SDK-enforced (only for transactions the SDK builds)

| Property | Where |
|---|---|
| Every operation rotates the owner; each key signs at most one executed transaction | `client.ts` `innerCalls` (`swapOwner` always appended) |
| The successor is fresh and persisted before anything is signed (unknown keyId/address, no code, nonce 0) | `newSuccessor`, 04 EC-3/4 |
| Nothing is signed unless the Roles policy check and a whole-batch unsigned simulation pass, and the local EIP-712 hash equals `Safe.getTransactionHash` | gates 3–4, 04 EC-1/2/6 |
| `shouldRevert = true`, `safeTxGas = 0`, `gasPrice = 0`, MultiSendCallOnly only | `encodeRolesCall`, `buildBatchTransaction` |
| Before every operation: the on-chain owner is the active key, the nonce matches, and the configuration matches (§5) | gates 1–2, 04 EC-5/8/29 |
| A mined revert is never re-executed; recovery signs a rotation-only transaction at the same nonce, which invalidates the disclosed signature | `resolve`, `recoveryRotation`, 04 EC-13 |
| Keys are retired (material destroyed) after the rotation that removed them reaches `finality.confirmations` | `finalizePending` |
| Private keys never enter the state store or logs | `lifecycle.test.ts` "never writes private key material" |
| Treasury admin operations: nothing to sign unless every signer is replaced by a fresh address (no code, nonce 0, not an owner, distinct); owner/threshold management in the calls is refused; exposed owners left in place are refused unless accepted | `prepareAdminOperation` gates A–D, 04 EC-30/31 |
| Treasury admin operations: only declared (hence replaced) signers' signatures are relayed; the batch must still equal calls + planned rotation; effects are verified from events and post-state (owners in order, threshold, nonce) | `executeAdminOperation`, `verifyAdminExecution`, 04 EC-32…35 |
| The operator client accepts an SDK admin operation into its baseline only when nothing else changed | `settleAdminTransaction`, `ContingencyClient.executeAdminOperation` |
| One pending admin payload: a second is built only as a rotation-only cancel that replaces every signer of the pending one | `buildAdminTransaction`, 04 EC-47 |
| Signed payloads (operator and admin) are stored only sealed by the `PayloadVault`, bound to their record; logs, alerts, halt reasons and errors carry no hex run of signature length or more | `vault.ts`, `custody.test.ts`, 04 EC-45/46 |
| Recovery is never refused for attempt counts; exposure duration of an exposed, still-authorized key (operator or admin signers) raises warning then critical alerts, persisted | `escalateExposure`, 04 EC-43/44 |
| The SDK exposes no signing interface other than building an operation: the active key signs only a `safeTxHash` that passed gates 1–4 and contains the rotation | `build*`, `prepareAndSign` |
| One signed operation at a time: no second payload is built while one is unsettled, except recovery's rotation-only payload at the same nonce, which supersedes it | `build`, 04 EC-36 |
| `settle(txHash)` accepts a transaction only if it is a submission of a pending payload (same calldata to the Operator Safe, or the Operator Safe's `ExecutionSuccess(safeTxHash)` in its receipt), then verifies by events and post-state, never by the submitter's claims | `settle`, 04 EC-39/40, `integrations.test.ts` |

### 3.3 Detected after the fact, not prevented

The SDK cannot stop the holder of the active key from signing something else. It detects it at the next call, halts, and raises a critical alert with ready-to-sign Treasury revocation calls:

- Owner changed outside the SDK → EC-5.
- Nonce advanced outside the SDK (for example, an operation without rotation, or a fallback handler installed) → EC-29.
- Roles/Treasury configuration events since the baseline → EC-8.
- A relayer that mines a different transaction → EC-20.
- Treasury owners signing an administrative transaction with other tooling (and so not replacing themselves) → configuration drift for the client (EC-8). The exposure report then lists them as `exposed_safe_signature` if they signed a direct `execTransaction`. The SDK cannot replace them on its own: only the owners can.

- An application that signs its own raw transactions (`eth_sendRawTransaction`) through the provider: forwarded unchanged; not an SDK operation (04 EC-40).

**The "one signature per key" invariant does not hold for arbitrary transactions submitted outside the SDK.** Neither does the administrative invariant: Treasury owner rotation is SDK-enforced, exactly like operator rotation.

## 4. Scenarios

### Protected

| Scenario | Why | Evidence |
|---|---|---|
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
| Direct execution that bypasses the SDK | The active key can execute within policy without rotating, or keep signing. Detected at the next SDK call (EC-5, EC-29) and revocable by admins, not prevented. V2 (guard) addresses this |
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
| The Operator Safe's current owner can modify its own Safe configuration | It can add owners, change the threshold, add modules or a guard, install a fallback handler, or DELEGATECALL arbitrary code. None of this expands the Treasury's permissions beyond the Zodiac boundary: `test_activeOperatorCanReplaceItsOwnOwner_butNotExpandPermissions`, `test_arbitraryDelegatecallFromOperatorSafeIsStillBounded`, `OperatorSafeTakeover`. It does weaken rotation (for example the fallback-handler path in §5), so the SDK checks the configuration before each operation and treats an out-of-band change as compromise (EC-29) |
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
- `verifyConfiguration()` checks `operator-no-fallback-handler` (and `operator-no-modules`, `operator-no-guard`) before every operation.
- If the active key installs one outside the SDK, the SDK reports compromise (EC-29), not mere drift (`failures.test.ts`).

## 6. Recommendations for production use

- Use a relayer with private order flow. The relayer sees the signature, so it is trusted for confidentiality during the window, not for integrity.
- Use a real KMS/HSM `KeyManager` with non-exportable keys and an audit log; `retireKey` should destroy the key version.
- Back the `PayloadVault` with a KMS key (or a KMS data key held in memory), not with a key stored next to the state directory. Do not log the payloads that `build*`, `recover()` and `finalizeAdminTransaction` return; build immediately before submitting.
- Call `getStatus()` on a schedule and route `EXPOSURE_DURATION` alerts; tune `exposureAlerts` to the expected submission latency.
- Keep Zodiac policies minimal: pin beneficiaries to the avatar (`c.avatar`), cap amounts, use allowances for rate limits.
- Route `onAlert` critical alerts to the Treasury admins with the attached `adminActions`.
- Pick `finality.confirmations` for the chain (Ethereum mainnet: wait for finalized epochs if reorg risk matters).
- Treat Treasury admin keys as the dominant long-term exposure; see `research/01-key-exposure-baseline` for how often such keys are exposed in practice. Run every administrative change through `buildAdminTransaction` / `finalizeAdminTransaction` / `settleAdminTransaction` (or `prepareAdminOperation` / `executeAdminOperation`), so the signing owners are replaced in the same transaction; generate each replacement on the device that will hold it, and never reuse it elsewhere before it signs for the Treasury.
