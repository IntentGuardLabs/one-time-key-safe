# Validation — Versions, Tests, Assumptions, Open Issues

How to reproduce everything here: see [README](../README.md#reproduce). Status as of 2026-12-07 (release candidate v0.1.0-alpha): mandatory rotation enforced on chain by `KeyRotationGuard` on the Operator Safe (tested, internally reviewed, **not audited**). The internal adversarial review found and fixed a bypass in the guard's first version (THREAT_MODEL §5a). Before that, as of 2026-12-06 (Treasury administrative key rotation and the builder API added; the EIP-1193 provider added and removed the same day; review follow-up of the builder API: admin builder, sealed payloads, exposure monitoring; everything else as of 2026-12-05).

## 1. Contract versions (verified, not assumed)

All addresses are Ethereum mainnet canonical deployments. The runtime code of each was fetched from mainnet at block 26,563,984 by `pnpm snapshot:canonical` (`sdk/scripts/snapshot-canonical.ts`). It was checked against the code hash below and stored in [`foundry/canonical/mainnet.json`](../foundry/canonical/mainnet.json).

| Contract | Address | Runtime code hash | Provenance of the expected hash |
|---|---|---|---|
| Safe v1.4.1 (singleton) | `0x41675C099F32341bf84BFc5382aF534df5C7461a` | `0x1fe2df85…e1c4` | `@safe-global/safe-deployments` 1.37.68, canonical |
| SafeProxyFactory v1.4.1 | `0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67` | `0x50c3cdc4…3317` | same |
| MultiSendCallOnly v1.4.1 | `0x9641d764fc13c8B624c04430C7356C1C7C8102e2` | `0xecd5bd14…9939` | same |
| CompatibilityFallbackHandler v1.4.1 | `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99` | `0x7c6007a5…42f9` | same |
| SimulateTxAccessor v1.4.1 | `0x3d4BA2E0884aa488718476ca2FB8Efc291A46199` | `0x91f82615…cf8d` | same |
| Zodiac Roles v2.1.0 (mastercopy) | `0x9646fDAD06d3e24444381f44362a3B0eB343D337` | `0x87911cbc…a7ec` | recompiled with solc 0.8.21 from the deployment's `compilerInput` at zodiac-modifier-roles commit `3a429ab9`: identical except CBOR metadata; Sourcify: exact match |
| Roles Integrity library | `0x6a6Af4b16458Bc39817e4019fB02BD3b26d41049` | `0xee8ec55e…d495` | same recompile, byte-identical |
| Roles Packer library | `0x61C5B1bE435391fDd7BC6703F3740C0d11728a8C` | `0xd22ba4e0…087d` | same recompile, byte-identical |
| ModuleProxyFactory | `0x000000000000aDdB49795b0f9bA5BC298cDda236` | `0x01623cbc…f21e` | `@gnosis-guild/zodiac-core` 4.3.1 init code (runtime part) |
| ERC-2470 SingletonFactory | `0xce0042B868300000d44A59004Da54A005ffdcf9f` | `0xc4d5542b…a807` | EIP-2470 keyless deployment (Roles' `WriteOnce` storage uses it) |

The one contract this repository adds:

| Contract | Address | Runtime code hash | Provenance |
|---|---|---|---|
| `KeyRotationGuard` (`foundry/src/KeyRotationGuard.sol`) | `0x4128c149522BE6496e239a721493cd72482CCc8E` on every chain where it is deployed (ERC-2470 factory, CREATE2 salt 0) | `0xab7b405b…87a5` | built here with solc 0.8.28+commit.7893614a (cancun, optimizer as in `foundry.toml`). **Not deployed on any public network, not audited.** `pnpm sync:guard` copies the build into `sdk/src/guard-artifact.ts`; `unit.test.ts` fails if the two drift; `verifyConfiguration()` checks the deployed code hash (`operator-guard-code`) |

The compiler inputs are kept in `foundry/canonical/roles-v2.1.0-compiler-inputs.json`. Each environment checks the hashes:
- local tests etch only a snapshot whose hashes verify;
- fork tests compare the *live* mainnet code at the fork block (`Base.t.sol::canonical(false)`, `aave.fork.test.ts`);
- `verifyConfiguration()` checks the proxies' singletons and code at run time (`operator-proxy-code`, `operator-singleton`, `roles-canonical`).

Choices:
- **Roles V2.1, not V3.** V3 is not published as a canonical deployment and is BUSL-licensed.
- **`zodiac-roles-sdk` 3.4.8, not 4.x.** 4.x needs the hosted Zodiac API to plan role updates; 3.4.8 encodes V2.1 configuration offline (`processPermissions`, `callsPlannedForApplyRole`, `encodeCalls`).
- **No EIP-7702.** Ephemeral keys never send transactions and never delegate.

Pinned toolchain:
- Node 22.22.0, pnpm, TypeScript 5.9.3, viem 2.58.8, vitest 4.1.12, tsx 4.23.15, `@safe-global/safe-deployments` 1.37.68, `zodiac-roles-sdk` 3.4.8;
- submission compatibility tests and the example only (dev dependencies): web3 4.16.0, ethers 6.17.0;
- Foundry 1.5.1 (solc 0.8.28, EVM cancun), forge-std 1.17.0 (git submodule, commit `15b2df92`).

## 2. Contract-level validation (Foundry, before the SDK)

`foundry/test/`, canonical bytecode; the only non-canonical contracts are `KeyRotationGuard` (under test) and the test-only `MockERC20`. **82 tests.** Run the fork tests with `MAINNET_RPC_URL` or `WEB3_INFURA_PROJECT_ID` set; without one they skip.

| File | Tests | Covers |
|---|---|---|
| `Validation.t.sol` | 11 | deployment; nested path (Operator Safe → Roles → Treasury); atomic op + rotation; consecutive rotations; rotation-only; multi-call batch; Treasury owners unchanged and not signing; `shouldRevert` true vs false; rotation failure reverts the financial call; unsigned simulation |
| `Authorization.t.sol` | 13 | destination, selector, recipient, cap, approval, delegatecall/value rejected; modifying Zodiac permissions, Treasury owners or modules through Roles rejected; direct admin calls rejected; retired signer; replay; ephemeral key is not a member |
| `Atomicity.t.sol` | 5 | insufficient-gas sweep is all-or-nothing; wrong nonce; `safeTxGas ≠ 0` gives receipt success + Safe `ExecutionFailure`; reverted signed tx stays replayable until its nonce is consumed; drop + identical re-broadcast |
| `Adversarial.t.sol` | 7 | operator bypasses rotation; operator replaces its own owner but cannot expand permissions; arbitrary DELEGATECALL from the Operator Safe stays bounded; **fallback handler opens the EIP-1271 signed-module path**; EOA-signed module tx rejected; admins revoke; admins replace the Operator Safe |
| `AdminRotation.t.sol` | 5 | Treasury admin operations that replace their signers: bootstrap configuration + rotation of both signers, then the operator path through it; thresholds 1-of-1, 2-of-3, 3-of-5, 4-of-7, 5-of-5 with signers at head, tail and adjacent list positions (positions preserved); three consecutive operations, each signed by the previous one's replacements; failed rotation (wrong predecessor GS205, duplicate owner GS204) reverts the admin calls too, nonce unconsumed, then superseded by a rotation-only transaction at the same nonce; existing Treasury with a position and policy, all three owners replaced (2 sign), balances/module/policy untouched |
| `RotationGuard.t.sol` | 20 | `KeyRotationGuard` on an Operator Safe whose `setGuard` the bootstrap owner signed and whose bootstrap rotation ran under the guard: installation and registry; operation with rotation; rotation only (MultiSendCallOnly or direct call); every attempt in the table below; nested execution; calling the hooks from inside a transaction (`NoPrecheck` / GS013); direct hook calls by others harmless; failed financial call reverts everything; a rejected signed transaction never passes later; five consecutive operations; defective guard (admins revoke the role and assign a new Operator Safe, assets untouched); module transactions are not guarded (why modules are forbidden) |
| `GuardReview.t.sol` | 19 | adversarial review of the guard (2026-12-07; table below): configuration changes that last only for one batch (module used for an unguarded DELEGATECALL that plants a hidden owner; fallback handler; guard removal), a hidden owner from an earlier history, two rotations in one batch, rotation of a non-signer, `to = 0` entries, successors with code (contract, EIP-7702 delegation), `eth_sign` accepted, approved hash / contract signature / extra signature bytes refused, per-Safe guard state under cross-Safe execution, calls to the guard, every administrative self-call refused before execution, malformed batches, non-standard ABI offsets, configuration predating the guard, ten consecutive operations checked against the full property |
| `ForkAave.t.sol` | 2 | mainnet fork at 26,560,184: wstETH supply/withdraw/WETH borrow with K0→K3 rotation, position stays on the Treasury, retired keys rejected; policy blocks value extraction |

## 3. SDK validation (vitest against Anvil)

`sdk/test/`. Local tests use a fresh Anvil per suite with the verified canonical bytecode etched at mainnet addresses.

| File | Tests | Covers |
|---|---|---|
| `unit.test.ts` | 16 | DER/high-s → low-s r‖s‖v normalization; local key store (encryption at rest, 0600, scoping, retirement tombstones, wrong passphrase); mock KMS (normalization, outages); state store (bigint round-trip, concurrent updates, scope check, locks and stale locks); key state machine; MultiSend encoding; guard artifact equals the Foundry build (creation code, runtime hash, address). (The local EIP-712 hash is cross-checked against `Safe.getTransactionHash` on chain before every signature, gate 4) |
| `lifecycle.test.ts` | 10 | deploy + 26 configuration checks (25 for a V1 deployment); atomic execute + rotate; consecutive/batch/rotation-only; retirement at finality; policy rejections before key generation; unsigned simulation failure; exposure report; no key material in store/logs; replay rejected; mock KMS with DER/high-s signatures |
| `failures.test.ts` | 21 | every case below. EC-19 and EC-29 run on a V1 deployment (`rotationGuard: false`): with the guard, the out-of-band transactions they need revert (`guard.test.ts`) |
| `guard.test.ts` | 4 | rotation guard through the SDK (04 EC-49…53): installed by `deployArchitecture` at its deterministic address, `operator-rotation-guard` / `operator-guard-code` pass, bootstrap owner registered; transactions the active key signs outside the SDK (operation without rotation, fallback handler, module, guard removal, two rotations, rotation to a contract, rotation back to the bootstrap owner) revert with the expected error, nonce and owners unchanged, SDK continues; configuration mismatch (no guard expected, other guard); successor already in the guard registry → `KEY_REUSE` before signing |
| `admin.test.ts` | 15 | Treasury admin operations (04 EC-30…35): bootstrap rotation; existing Treasury with a position, an owner added later (non-trivial list order) and an exposed non-signer (refused, then all replaced; operator works); planner prev pointers; 1-of-1 … 4-of-7; three consecutive operations through the client (no drift; eth_sign and raw signatures); revocation while halted; ten refusal cases + simulation failure; undeclared/duplicate/short signatures; Treasury changed after prepare; mined revert then identical re-broadcast; relayer down then rotation-only supersede; idempotent re-run |
| `custody.test.ts` | 7 | payload custody and exposure monitoring (01 rule 9, 04 EC-43…46): `payloadVault` required; `state.json` holds neither the payload nor the bare signature; the sealed blob opens only with its key and its own record (AAD) and not after tampering; a relayer error quoting the payload is redacted from logs, alerts, the halt reason and the error; recovery after `RECOVERY_FAILED` completes; counters persist across `recover()` calls; cancellation stays pending until the rotation executes; a mined-reverted recovery rotation is handed back identically; `EXPOSURE_DURATION` warning then critical (with revocation actions), once each, persisted across restarts; `getStatus()` read-only while another process holds the lock; vault that cannot open the payload: settle by receipt, recover by rotation-only |
| `admin-builder.test.ts` | 4 | administrative builder (01, 04 EC-47/48): build → owners sign → finalize → viem submits → settle; payload exactly `{ to: Treasury, value: 0n, data }`, sealed, idempotent; signers replaced; baseline re-captured, operator path continues; second build refused while a payload is pending; partial rotation-only refused; rotation-only cancel supersedes, original can never execute; admin signers' exposure alert (no admin actions); unrelated hash; mined revert → identical payload again → settled; refusals (not built by the builder, abandoned by a newer build, undeclared signer); relayer path settles the builder record |
| `integrations.test.ts` | 13 | builder API (04 EC-36…42): payloads built by the SDK, submitted by unmodified ethers / viem / web3.js accounts holding no role, then `settle`; batch with one rotation; forwarder-wrapped submission; non-zero value; `OPERATION_PENDING`; `UNKNOWN_TRANSACTION`; idempotent and post-restart settle; `recover()` hand-back of identical bytes; cancel by rotation-only; mined revert → rotation-only; crash after submission; `execute*` with and without a relayer |
| `fork/aave.fork.test.ts` | 4 | live mainnet bytecode equals snapshot; supply/withdraw/borrow through the SDK; Aave policy rejections; retirement + exposure report (`FORK_TESTS=1`) |

### Required tests → where they are

| Brief requirement | Foundry | SDK |
|---|---|---|
| Initial deployment | `test_architectureDeployment` | lifecycle "deploys and verifies" |
| Delegated execution / atomic rotation | `test_operatorSafeCallsRolesAsMember`, `test_atomicOperationAndRotation` | lifecycle "executes and rotates atomically" |
| Consecutive rotations / rotation only / multi-call | `test_consecutiveRotations`, `test_rotationWithoutFinancialOperation`, `test_multipleFinancialOperationsInOneBatch` | lifecycle "rotates on every operation" |
| Treasury owners unchanged / do not sign | `test_treasuryOwnersDoNotSignRoutineOperations` | lifecycle (Treasury nonce unchanged), post-execution check `treasury-unchanged` |
| Unauthorized destination / selector / recipient / approval | `Authorization.t.sol` | lifecycle "rejects policy violations", fork policy tests |
| Modify Zodiac permissions / Treasury owners / enable modules | `test_modify…`, `test_enableTreasuryModuleThroughRolesRejected` | — (consensus-level) |
| Retired signer / replay | `test_retiredSignerCannotExecute`, `test_previousSignatureCannotBeReplayed` | lifecycle "retired keys cannot sign", "cannot be replayed"; GS026 checks in failures |
| Financial operation reverts | `test_failurePropagates_withShouldRevert` | lifecycle "doomed operations" (EC-2), failures EC-13 (mined revert) |
| Owner replacement reverts | `test_rotationFailure_revertsFinancialOperation` | — (consensus-level) |
| Insufficient gas | `test_insufficientGas_isAllOrNothing` | failures "EC-13 insufficient gas" |
| Incorrect nonce | `test_incorrectNonceRejected` | — |
| Concurrent requests | — | failures EC-25 (in-process), EC-26/27 (lock, stale lock) |
| Dropped transaction | `test_dropAndRebroadcastSameBytes` | failures EC-12 |
| Replaced transaction | `test_revertedSignedTxStaysLive_untilNonceConsumed` | failures EC-19, EC-13 (recovery replaces at same nonce) |
| Crash before / after submission | — | failures EC-16 (while signing), EC-17 (after signing), EC-18 (after broadcast) |
| Successor key unavailable | — | failures EC-3, EC-4 (×2) |
| Chain reorganization | — | failures EC-14 (`anvil_reorg`: rotation reorganized away, re-broadcast, executes exactly once) |
| Receipt success but Safe execution failure | `test_safeTxGasNonZero_receiptSuccessButSafeFailure` | failures EC-20 (receipt success without our `ExecutionSuccess`) |
| Results from events and post-state, not the receipt | — | `settle()` + `verifyExecution()`; EC-20 test |
| Operator bypasses rotation / replaces own owner / no expansion / admins revoke | `Adversarial.t.sol` (V1, no guard); with the guard: `RotationGuard.t.sol` | failures EC-5/28 (detect, alert, admins revoke), EC-29 (V1: fallback handler installed out of band); guard EC-49 (reverted on chain) |

### Mandatory on-chain rotation (`KeyRotationGuard`, 2026-12-07) → where it is

Every row is a transaction signed by the Operator Safe's current owner and submitted directly, outside the SDK.

| Attempt | Expected | Foundry (`RotationGuard.t.sol`) | SDK (`guard.test.ts`) |
|---|---|---|---|
| Execute without rotating | revert `OwnerNotRotated` | `test_executeWithoutRotation_reverts` | EC-49 "financial call without rotation" |
| Rotate to the same key | revert: Safe's `swapOwner` refuses an existing owner (GS204) before the guard is consulted, surfaced as GS013 through MultiSendCallOnly; without that, the guard's `OwnerNotRotated` would apply | `test_rotateToSameKey_reverts` | — |
| Rotate to a previously used key (an earlier operator key, or the bootstrap deployer) | revert `OwnerReused` | `test_rotateToPreviouslyUsedKey_reverts` | EC-49 "rotate back to the bootstrap owner"; EC-52 (Gate 3b refuses such a successor before signing) |
| Remove or replace the guard | revert `SelfCallNotAllowed(setGuard)` before execution | `test_removeOrReplaceGuard_reverts` | EC-49 "remove the guard" |
| Install a module | revert `SelfCallNotAllowed(enableModule)` before execution | `test_enableModule_reverts` | EC-49 "enable a module" |
| Install a fallback handler | revert `SelfCallNotAllowed(setFallbackHandler)` before execution | `test_installFallbackHandler_reverts` | EC-49 "install a fallback handler" |
| Add an owner / change the threshold | revert `SelfCallNotAllowed` before execution | `test_addOwner_reverts` | — |
| DELEGATECALL to anything but MultiSendCallOnly | revert `DelegateCallNotAllowed` | `test_delegatecallToOtherTarget_reverts` | — |
| `safeTxGas` or `gasPrice` ≠ 0 | revert `RefundFieldsNotZero` | `test_refundFields_revert` | — |
| Financial call fails | whole transaction reverts, nonce not consumed | `test_failedFinancialCall_revertsEverything` | — |
| Valid rotation (with or without a financial call) | success; signer registered as used | `test_authorizedOperationWithRotation_succeeds`, `test_rotationOnly_…`, `test_consecutiveOperations_eachRotates` | every SDK test on the default fixture |

### Adversarial review of the guard (2026-12-07) → where it is

Questions raised before publication. They were review questions, not confirmed vulnerabilities; the first one turned out to be a real bypass of the first guard version.

| Question | Finding | Test (`GuardReview.t.sol` unless noted) |
|---|---|---|
| Temporary module installed and removed within one batch | **Real bypass in the first version:** the module's unguarded DELEGATECALL planted a hidden owner that passed every post-state check and could sign indefinitely (THREAT_MODEL §5a). Fixed: self-calls other than one `swapOwner` are refused before execution | `test_temporaryModule_hiddenOwner_rejected` (its proof-of-concept form passed against commit `56c8a94`) |
| Temporary fallback handler | No persistent effect was possible (a handler cannot write Safe storage), but now refused before execution | `test_temporaryFallbackHandler_rejected`, `test_temporaryGuardRemoval_rejected` |
| Multiple owner changes within one batch | An intermediate owner would never have been registered as used. Now refused (`MultipleRotations`); a `swapOwner` must remove the signer (`RotationOfNonSigner`) | `test_twoRotationsInOneBatch_rejected`, `test_rotationOfANonSigner_rejected` |
| Successor addresses that are contracts | A contract owner could authorize through EIP-1271 (any logic, any controller). Now refused: successor must have no code (`SuccessorHasCode`, also EIP-7702 delegations), and only one ECDSA signature is accepted (`SignatureNotEcdsa`) | `test_successorWithCode_rejected`, `test_contractOwnerSignature_rejected`, `test_approvedHash_rejected`, `test_extraSignatureBytes_rejected`, `test_ethSignSignature_accepted` |
| Re-entrant execution and manipulation of the guard's state | Nested execution of the same Safe fails the per-Safe lock (P1); calls to the guard are refused (P6); the registry and lock are per Safe, so another Safe's guarded execution inside the transaction is independent; a hidden owner from an earlier history cannot sign (signer recovered, P5) | `RotationGuard.t.sol::test_nestedExecution_reverts`, `test_callingTheGuardFromInsideATransaction_isRefused`; `test_guardStateIsPerSafe_crossSafeExecutionIsIndependent`, `test_anyCallToTheGuard_rejected`, `test_hiddenOwnerFromEarlierHistory_cannotSign` |
| Is every administrative action other than `swapOwner` prohibited before execution? | Yes: 14 self-call forms (every Safe configuration function, `approveHash`, `execTransactionFromModule`, `simulateAndRevert`, `setup`, empty data, unknown or truncated selectors), each as a batch entry before and after the rotation and as the top-level call; plus a `swapOwner` too short to decode | `test_everySelfCallOtherThanSwapOwner_rejectedBeforeExecution` |
| Can the batch parser be fooled? | Parsed exactly as canonical MultiSendCallOnly v1.4.1 executes it: same ABI decoding (non-standard offsets followed), packed entries bounded, non-CALL entries refused. The review also found that v1.4.1 calls `to = 0` literally (address 0), not "the Safe" as later versions do; the guard mirrors v1.4.1 | `test_malformedBatches_rejected`, `test_nonStandardAbiOffset_parsedLikeMultiSend`, `test_zeroTarget_isACallToAddressZero_notToTheSafe` |
| Do the post-state checks still matter? | Yes, as a second layer: a module or fallback handler that predates the guard (for example a migrated V1 Operator Safe) blocks every transaction | `test_preexistingModuleOrHandler_blocksEveryTransaction` |



### Treasury administrative key rotation (review follow-up, Option B) → where it is

| Requirement | Foundry | SDK |
|---|---|---|
| Admin operations combined atomically with replacement of every participating owner | `test_bootstrapConfigurationReplacesSigningAdmins` | admin "bootstrap", "three admin operations through the client"; gate refusing an unreplaced signer |
| Treasury address, threshold, Zodiac configuration and positions preserved | `test_existingTreasury_partialExposure_…` | admin "existing Treasury …" |
| Existing Treasury with previously exposed owners | `test_existingTreasury_partialExposure_…` | admin "existing Treasury …" (refused until the exposed non-signer is replaced, EC-31) |
| Multiple thresholds | `test_thresholdsAndLinkedListPositions` (1/1 … 5/5) | admin "1-of-1", "2-of-3", "3-of-5", "4-of-7" |
| Linked-list owner ordering | same (head, tail, adjacent) | admin planner test; existing Treasury with owner added at the head |
| Consecutive owner replacements | `test_consecutiveAdminOperationsEachReplaceTheirSigners` | admin "three admin operations through the client" |
| Failed rotation | `test_failedRotationRevertsWholeBatch_thenSupersede` | admin EC-34 (mined revert, relayer down + supersede), EC-33 |
| Partial owner exposure | `test_existingTreasury_partialExposure_…` (non-signer replaced) | admin "existing Treasury …"; `remainingOwners` exposure in every prepared operation |

### Customer submission (builder API) → where it is

| Point | Test (`integrations.test.ts`) |
|---|---|
| Payload is exactly `{ to: Operator Safe, value: 0n, data }` | "payload" |
| Submitted unchanged by ethers / viem / web3.js accounts with no role; settled, verified, rotated | "ethers: signer.sendTransaction(payload)", "viem: walletClient.sendTransaction(payload)…", "web3.js: web3.eth.sendTransaction(…)" |
| Wrapped submission (forwarder contract) | "EC-40 wrapped submission" |
| Non-zero value | "EC-39 non-zero value" |
| One pending operation; unrelated hash; idempotent and post-restart settle | "EC-36/39/41 …" |
| Never submitted → identical bytes handed back, no new signature | "EC-36 never submitted" |
| Cancel → rotation-only at the same nonce; original can never execute | "EC-36 cancel" |
| Mined revert → `EXECUTION_FAILED`, rotation-only hand-back, calls rebuilt | "EC-38 mined revert" |
| Crash after submission → `recover()` settles | "EC-42 crash after submission" |
| `execute*` needs a relayer; with one it is build + submit + settle | "convenience wrappers" |

### Review follow-up of the builder API → where it is

| Review point | Implementation | Test |
|---|---|---|
| Keep one pending operation; keep `recover({ cancel: true })` | unchanged (01 "Concurrency", EC-36) | `integrations.test.ts`; `custody.test.ts` (cancel pending until settled) |
| Allow recovery; persist attempt counters and exposure duration; escalate alerts instead of blocking | `submitAttempts` never reset, `recoveryAttempts`; rotation-only recovery has no attempt limit (EC-44); `EXPOSURE_DURATION` warning / critical (01 "Exposure monitoring", EC-43) | `custody.test.ts` |
| Administrative operations through the same interface | `buildAdminTransaction` → `finalizeAdminTransaction` → customer submits → `settleAdminTransaction` (01, EC-47/48) | `admin-builder.test.ts`, `pnpm example:submit` |
| Signed payloads never in logs | redaction in the logger wrapper, alerts, halt reasons, `SafeOneTimeKeyError` (EC-45) | `custody.test.ts` "EC-45" |
| Pending payloads encrypted at rest | `PayloadVault` (required), `AesGcmPayloadVault`, AAD per record (05 "Sealed payloads") | `custody.test.ts` |
| Unsubmitted payloads trigger exposure alerts | escalation measures from the first signature, submitted or not | `custody.test.ts` "EC-43" |
| Cancellation verified on chain before it is complete | the original stays pending until the rotation-only transaction is settled (01 rule 9) | `custody.test.ts`, `admin-builder.test.ts` "EC-47" |
| Rerun fork demo, deployment scripts, benchmarks | §6 | — |

Results of the final run are in §6.

## 4. Assumptions

1. Safe v1.4.1 and Zodiac Roles V2.1 behave as their verified source code says; their audits are relied on, not repeated.
2. Treasury administrators are honest and their keys are secure (THREAT_MODEL residual risk).
3. The relayer may be malicious for liveness, but it cannot forge Safe signatures.
4. The `KeyManager` generates keys with a CSPRNG, stores them durably before returning, and destroys them on `retireKey`.
5. One SDK instance (process) operates a given Operator Safe at a time. The file lock enforces this on one host only.
6. Finality is approximated by `finality.confirmations` block confirmations plus a block-hash check.
7. Anvil's gas accounting matches mainnet for the measured paths. Fork measurements use mainnet state at block 26,560,184.

## 5. Unresolved issues and limitations

| Issue | Impact | Possible resolution |
|---|---|---|
| `KeyRotationGuard` is not audited | The on-chain rotation invariant depends on it. The internal review already found one bypass in the first version (fixed); more may exist. A defect that rejects valid rotations makes the Operator Safe unusable (admins replace it, EC-51); a defect that accepts a bypass falls back to V1 behaviour (detected after the fact) | Independent audit before production use; formal specification |
| The guard enforces rotation, not freshness | The active key can rotate to a key it controls; the guard accepts any owner this Safe never had | Detected at the next SDK call (EC-5/21), halt, admins revoke. Freshness stays with the `KeyManager` |
| Out-of-band signatures for transactions the guard rejects | Nothing executes and the nonce is not consumed, so the SDK sees nothing; the key has disclosed its public key while still authorized | The SDK's next operation rotates it away; operate on a schedule |
| V1 deployments (`rotationGuard: false`) | Rotation is SDK-enforced only; an active key can execute without rotating, detected at the next SDK call (EC-29), not prevented | Deploy with the guard (the default) |
| Guard gas | About 67,800 gas per operation (one SSTORE in the used-owner registry, view calls into the Safe, signer recovery, batch parsing) | Accepted: the registry is what makes rotating back to an old key impossible |
| EC-19 policy choice: a *different* Safe transaction at our nonce, signed by the active key, is treated as a replacement (rotation-only recovery), not as compromise | The key necessarily signed something outside the SDK; an attacker holding it could race the recovery rotation | Option: treat EC-19 like EC-29 (halt + admin revocation). Kept as recovery so that legitimate external tooling does not force an admin intervention. Needs a decision |
| `roles-config-unchanged` uses one `eth_getLogs` over the range since the baseline | Large ranges can exceed provider limits on mainnet (the Treasury signature scan of the exposure report and of admin operations is paginated in 5,000-block chunks since 2026-12-06) | Paginate it too, or index events with a subgraph or indexer |
| Treasury owner rotation is SDK-enforced (the guard is on the Operator Safe only) | Owners can sign admin transactions with other tooling and skip rotation; the client reports the owner change as drift (EC-8) | Process: all admin changes through `prepareAdminOperation`. An administrative guard on the Treasury could enforce it; deliberately not added, to keep new contract risk away from the Safe that holds the assets |
| Admin exposure the SDK cannot observe | EC-31 sees only sent transactions and signatures in direct `execTransaction` calls; the default scan covers the last 50,000 blocks (`exposureScanFromBlock` widens it) | Replace every owner whose history is unknown |
| Customer submission is outside the SDK | Exposure lasts from build to inclusion; an unsubmitted payload stays executable until its nonce is consumed; recovery without a relayer needs the customer to call `recover()` and submit; copies outside the SDK are not sealed | Build right before submitting, through private order flow; call `getStatus()` on a schedule (alerts escalate) and `recover()` when alerted; or configure a `Relayer` and use `execute*` |
| `AesGcmPayloadVault` only | The examples derive its key from a passphrase or generate it; no KMS-backed vault ships | KMS adapter implementing `PayloadVault` (`Encrypt` / `Decrypt` with the AAD as encryption context) |
| Exposure monitoring runs only when the SDK is called | No call, no alert | Call `getStatus()` from a scheduler; an external monitor can also read `getExposureReport().pendingPayloads` |
| Admin builder: reorg after `settleAdminTransaction` | The record stays `CONFIRMED`; a reorg that drops the transaction is not detected by the client (EC-35 covers re-running the stateless path) | Use finality-aware confirmation before acting on the result |
| Signature-free bootstrap (Option A) not implemented | New Treasuries still need one admin signature round (whose signers are replaced in it) | Investigate Safe `setup()` initialization DELEGATECALL with existing contracts only |
| About 68 JSON-RPC requests per operation (configuration checks dominate) | About 3 s extra per operation at 50 ms RTT | Cache immutable checks; batch with multicall |
| `FileStateStore` lock is host-local | Two hosts could operate the same Operator Safe | Database-backed `StateStore` with a row lock or lease |
| `LocalRelayer` uses the public mempool | Longer exposure window, visible to everyone | Private-orderflow relayer adapter |
| `LocalDevKeyManager` / `MockKmsKeyManager` only | No production key custody | KMS/HSM adapter on the `MockKmsKeyManager` pattern |
| Zodiac allowances (rate limits) not exercised | Policies in tests use parameter conditions only | Add allowance-based policies and tests |
| Persistent approvals outlive rotation | THREAT_MODEL residual risk | Exact-amount approvals; revoke in the same batch |
| Not run on a public testnet | Local and fork only; `KeyRotationGuard` is deployed nowhere public | Sepolia deployment (canonical Safe and Roles exist there; the guard deploys through the ERC-2470 factory) |

## 6. Results of the final run (2026-12-07, v0.1.0-alpha candidate, after the guard review)

Run from a fresh `git clone` of commit `17549e2f` (submodules initialized: forge-std `15b2df92`), Node 22.22.0, pnpm 10.28.0, Foundry 1.5.1, `WEB3_INFURA_PROJECT_ID` set. All steps passed on the first attempt.

| Suite | Command | Result |
|---|---|---|
| Foundry (local + mainnet fork) | `cd foundry && forge build && forge test` | 82 passed, 0 failed, 0 skipped: 43 earlier (unchanged), 20 `RotationGuard.t.sol` (6 now expect the earlier, pre-execution rejection), 19 `GuardReview.t.sol` |
| Guard artifact | `pnpm sync:guard`, then `git diff --exit-code src/guard-artifact.ts` | no drift |
| SDK install / typecheck / build | `pnpm install --frozen-lockfile`, `pnpm typecheck`, `pnpm build` | clean |
| SDK local | `pnpm test` | 90 passed (16 unit, 10 lifecycle, 21 failures, 15 admin, 13 integrations, 7 custody, 4 admin builder, 4 guard), 4 fork tests skipped as designed. EC-19 and EC-29 run on V1 (`rotationGuard: false`) |
| SDK mainnet fork | `pnpm test:fork` | 4 passed (104 s, Infura-backed Anvil fork) |
| Demos | `pnpm demo:local`, `pnpm demo:fork` | complete. Local: 26/26 checks; three payments, each rotating (240,343 gas for the first, which pays the registry's first write; then 223,263 and 223,231); the active key's out-of-band payment without rotation reverted with `OwnerNotRotated()`, nonce unchanged; relayer failure recovered; 0 exposed-and-authorized. Fork (with the guard): Aave approve + supply / withdraw / borrow, one rotation each (432,016 / 352,678 / 501,937 gas); three out-of-policy calls rejected before any key was generated; 0 exposed-and-authorized |
| Submission example | `pnpm example:submit` | complete: ethers / viem / web3.js submissions settled (13/13 checks each), `recover()` hand-back then settled, admin builder (both signing owners replaced, 9/9 checks), nothing pending |
| Deploy script + example app | `pnpm deploy:arch …`, `pnpm app verify / transfer / rotate / status / report` on a fresh Anvil | guard deployed at `0x4128c149…CCc8E` (1,120,815 gas) and installed; 26/26 configuration checks; transfer + rotation; report: 0 exposed-and-authorized, no pending payloads; the state directory contains no unsealed `execTransaction` calldata or signature |
| Benchmarks | `BENCH_FORK=1 pnpm bench` (working tree with the same contract and SDK code; only report text changed afterwards) | [GAS_REPORT.md](GAS_REPORT.md) regenerated. SDK operation 155,373 without the guard, 223,171 with it: **+67,798 gas per operation** (first guard version: +52,194; the review's checks cost about 15,600). Rotation only: +66,425. Fork (Aave withdraw): 284,789 without, 352,646 with the guard. Unchanged: rotation 36,497, nested Safe 28,843, admin rotation ≈ 29.6k per replaced owner |

Not done: an independent audit of `KeyRotationGuard`; formal verification; a public-testnet deployment; the research pipeline was not rerun (only report wording changed: individual positions are no longer named).

### Previous run (2026-12-07, first guard version, commit `56c8a945`)

Foundry 63 passed; SDK 90 passed + 4 fork; demos, submission example, deploy script and example app (26/26 checks) complete; guard +52,194 gas per operation. That guard version was found bypassable afterwards (THREAT_MODEL §5a).

### Previous run (2026-12-06, after the builder review follow-up)

Foundry 43 passed; SDK 85 passed + 4 fork; demos, submission example, deploy script and example app (25/25 checks) complete; benchmarks: SDK operation 155,367, rotation 36,491, nested Safe 28,843.

Defect found while adding admin rotation: the Treasury signature scan (exposure report, now also run before every admin operation) issued one `eth_getLogs` over 50,000 blocks, which the fork's upstream provider rejects (limit 10,000). It now scans in 5,000-block chunks (02 changelog).

Defects found and fixed while building the failure tests (2026-12-05) (blueprints updated first; see the 02/04/05 changelogs):
1. Policy pre-check misclassified "allowed but the call reverts" (`ModuleTransactionFailed`) as `POLICY_VIOLATION`. It is now `SIMULATION_FAILED` (EC-2).
2. `KEY_REUSE` could call `retireKey` on a keyId already tracked by the SDK, potentially the active key (EC-4).
3. A `FAILED` operation left its never-used successor key `GENERATED`, never retired (EC-19/20).
4. A transaction signed by the active key outside the SDK, without an owner change (for example installing a fallback handler), was reported as configuration drift. It is now reported as compromise via the nonce check (EC-29).
