# Architecture — Ephemeral Operator Keys for Safe + Zodiac Roles

Design rationale and security properties: [THREAT_MODEL.md](THREAT_MODEL.md). Verification and test inventory: [VALIDATION.md](VALIDATION.md). Normative specifications: [`blueprints/`](../blueprints/README.md) (lifecycle 01, types 02, contract interfaces 03, failure modes 04, storage 05).

## 1. Contracts (all pre-existing, unmodified)

| Component | Contract | Configuration |
|---|---|---|
| Treasury Safe | Safe v1.4.1 proxy | M-of-N administrators, each replaced by a fresh address in the transaction where it signs; `CompatibilityFallbackHandler`; Roles enabled as a module |
| Zodiac Roles | Roles V2.1.0 proxy (ModuleProxyFactory) | `owner = avatar = target = Treasury`; one role, scoped by the admins |
| Operator Safe | Safe v1.4.1 proxy | threshold 1, one owner; **no modules, no guard, no fallback handler**; sole member of the role |
| Ephemeral key K_n | secp256k1 key in a `KeyManager` | sole Operator Safe owner; holds no ETH; never sends a transaction |
| Submitter | any account or service: the customer's signer, wallet, custodian or relayer | submits the built payload (`OperatorSafe.execTransaction`) and pays gas; holds no role |

The contracts used are Safe singleton, proxy factory, MultiSendCallOnly, CompatibilityFallbackHandler, SimulateTxAccessor, the Roles mastercopy with its Integrity and Packer libraries, ModuleProxyFactory, and the ERC-2470 factory. Each is pinned by address and runtime code hash in [`sdk/src/canonical.ts`](../sdk/src/canonical.ts) and [`foundry/canonical/mainnet.json`](../foundry/canonical/mainnet.json). No new contracts are written. The only Solidity in the repository is a test-only `MockERC20` and test code.

## 2. One operation

```
submitter ──tx──▶ OperatorSafe.execTransaction(
                   to = MultiSendCallOnly, operation = DELEGATECALL, safeTxGas = 0, gasPrice = 0, nonce = n,
                   data = multiSend([
                     CALL Roles.execTransactionWithRole(target, value, data, CALL, roleKey, shouldRevert = true)   ×k
                     CALL OperatorSafe.swapOwner(SENTINEL, K_n, K_n+1)
                   ]),
                   signature = sig_K_n(safeTxHash))
                     │
                     └─ Roles: msg.sender (Operator Safe) is a member → conditions pass → Treasury.execTransactionFromModule(target …)
```

Every call reverts the whole transaction on failure:
- Roles reverts because `shouldRevert = true`;
- MultiSendCallOnly reverts if any call fails;
- Safe reverts with `GS013` because `safeTxGas = 0` and `gasPrice = 0`.

So the financial calls and the owner swap are atomic. `rotateKey()` is the same transaction with k = 0.

## 3. Bootstrap (no CREATE2 circularity)

`deployArchitecture()` in [`sdk/src/deploy.ts`](../sdk/src/deploy.ts):

1. Deploy the Treasury Safe (admins, threshold, fallback handler).
2. Deploy Roles through ModuleProxyFactory, with `owner = avatar = target = Treasury`.
3. Deploy the Operator Safe owned by the deployer, with no fallback handler. Its address is now known.
4. `KeyManager.generateKey({chainId, operatorSafe})` produces K0. The deployer swaps itself out for K0 (`bootstrapRotation`). K0 has never signed.
5. The Treasury admins sign one batch: enable Roles as a module, assign the role to the Operator Safe, scope the permissions (planned offline with `zodiac-roles-sdk` 3.4.8), **and replace every signing admin with a fresh address** (`swapOwner` per signer). This is an ordinary admin operation (§3.1).

The client then runs `initialize(K0)`, which records K0 as `ACTIVE_UNEXPOSED`, captures a configuration baseline and the Operator Safe nonce, and runs `verifyConfiguration()`.

For an **existing** Treasury, steps 2–4 are the same and step 5 is `prepareTreasuryConfiguration()` (enables Roles only if needed). The Treasury address, threshold, modules and positions are kept; the owners who sign are replaced, and so is every other owner that shows exposure (sent a transaction, or signed a direct `execTransaction`), unless the administrators explicitly accept it (`allowExposedRemainingOwners`).

A signature-free bootstrap (deploy and configure everything in one transaction, so the initial owners never sign) is not implemented. Whether it can be done with existing contracts only (for example through Safe `setup()`'s initialization DELEGATECALL, which has to resolve the circular Treasury ↔ Roles addresses) has not been investigated. Rotating in the configuration transaction covers new and existing Treasuries without it.

### 3.1 Treasury administrative operations

Every administrative change (bootstrap, policy change, revocation, owner rotation alone) follows the operator pattern on the Treasury:

```
relayer ──tx──▶ TreasurySafe.execTransaction(
                   to = MultiSendCallOnly, operation = DELEGATECALL, safeTxGas = 0, gasPrice = 0, nonce = n,
                   data = multiSend([
                     CALL <admin call>                                         ×k   (Roles config, revocation, …)
                     CALL TreasurySafe.swapOwner(prev_i, signer_i, fresh_i)    ×m   (every signer, in owner-list order)
                     CALL TreasurySafe.swapOwner(prev_j, owner_j, fresh_j)          (optional: exposed non-signers)
                   ]),
                   signatures = sig_signer_1 ‖ … (sorted by signer address))
```

`prev_i` is the predecessor of `signer_i` in Safe's owner linked list *after* the earlier swaps of the same batch (a swap keeps the position), computed by `planOwnerReplacements`. Owner keys stay with the administrators: the SDK prepares (checks, unsigned simulation, hash cross-check), the administrators sign `safeTxHash` on their own devices, and the SDK verifies the signatures, relays, and verifies events and post-state.

```ts
// builder (no relayer): the administrators keep their own multisig coordination and signing devices
const prepared = await sdk.buildAdminTransaction({ calls, signers, replacements });
// each signer signs prepared.safeTxHash (EIP-712 / raw digest, or eth_sign)
const payload = await sdk.finalizeAdminTransaction(prepared, signatures);   // { to: treasurySafe, value: 0n, data }
const sent = await signer.sendTransaction(payload);                         // any submitter
const result = await sdk.settleAdminTransaction(sent.hash);

// stateless / relayer convenience
const p2 = await prepareAdminOperation(publicClient, { chainId, treasurySafe, calls, signers, replacements });
//   or prepareTreasuryConfiguration(publicClient, { …, zodiacRoles, operatorSafe, roleKey, permissions })
const r2 = await sdk.executeAdminOperation(p2, signatures);                 // or executeAdminOperation(publicClient, relayer, …)
```

The builder records the operation (payload sealed), refuses a second pending admin payload except a rotation-only cancel that replaces its signers, and alerts while signers who signed are still owners. Settling (or `sdk.executeAdminOperation`) also moves the operator client's configuration baseline to the verified post-state, so an SDK-managed admin change is not reported as drift. Failure handling: blueprints/04 EC-30…EC-35, EC-47/48.

## 4. SDK

```
sdk/src/
  client.ts      ContingencyClient: gates, signing, submission, settlement, recovery, finality, alerts
  safe.ts        MultiSend encoding, Safe tx building, EIP-712 hash, simulateAndRevert via SimulateTxAccessor
  roles.ts       Roles call encoding, policy pre-check (eth_call as the Operator Safe), membership slot, revocation actions
  verify.ts      configuration checks (25), baseline, post-execution verification
  exposure.ts    exposure report (key history, windows, Treasury admin exposure, outstanding payloads)
  monitor.ts     exposure durations and alert levels (escalation)
  vault.ts       PayloadVault (AesGcmPayloadVault), payload AADs, redaction of payload-sized hex
  signature.ts   DER → (r, low-s, v) normalization with recovery check
  keys/local.ts  LocalDevKeyManager: scrypt + AES-256-GCM files, 0600, shredded on retire
  keys/mockKms.ts MockHsm + MockKmsKeyManager: non-exportable keys, DER high-s signatures, fault injection
  store/file.ts  FileStateStore: durable JSON (fsync + rename), lock file with stale-pid detection
  state.ts       key state machine (KEY_TRANSITIONS), operation status
  admin.ts       Treasury admin operations: planOwnerReplacements, prepareAdminOperation, prepareTreasuryConfiguration,
                 executeAdminOperation, verifyAdminExecution (shared checks used by the client's admin builder)
  deploy.ts      deployArchitecture (configuration + admin rotation), deployerRelayer, execSafeAsOwners (tests only)
  policy.ts      planRole (zodiac-roles-sdk), forbidden-target check
  canonical.ts   pinned addresses and code hashes
```

### Public API

```ts
const sdk = new ContingencySDK({ chainId, rpcUrl | publicClient, treasurySafe, operatorSafe, zodiacRoles, roleKey,
                                keyManager, stateStore, payloadVault, relayer?,   // ContingencySDK = ContingencyClient
                                exposureAlerts?: { warningAfterMs, criticalAfterMs },
                                finality?: { confirmations }, receiptTimeoutMs?, onAlert?, logger? });
await sdk.initialize(initialKey);
const b = await sdk.buildTransaction(call);   // one FinancialCall {to, value?, data} executed BY the Treasury → { payload, … }
await sdk.buildBatch(calls);                  // several, atomically, one rotation
await sdk.buildRotation();                    // rotation only
await sdk.settle(txHash);                     // after the customer submitted b.payload: verify, reconcile key state
await sdk.recover();                          // reconcile with the chain; returns { submit } when a payload must be (re)submitted
await sdk.simulate(calls);                    // policy check + unsigned whole-batch simulation; signs nothing
await sdk.finalize();                         // retire keys whose removal reached finality
await sdk.verifyConfiguration();              // 25 checks (see VALIDATION.md)
await sdk.getStatus();                        // also the monitoring tick: raises due exposure alerts
await sdk.getExposureReport();                // includes outstanding signed payloads and their age
await sdk.buildAdminTransaction(request);     // admin builder (§3.1): → finalizeAdminTransaction → submit → settleAdminTransaction
await sdk.acceptConfiguration();              // admins re-baseline after reviewing intentional changes
// with a relayer configured:
await sdk.execute(call);                      // = buildTransaction + Relayer.submit + settle (also executeBatch, rotateKey)
await sdk.executeAdminOperation(prepared, signatures);  // Treasury admin op that replaces its signers (§3.1)
```

### 4.1 Integration: build, submit with your own tooling, settle

The SDK is a transaction builder and key lifecycle manager, not a provider or a wallet. A build returns a payload with three fields:

```ts
{ to: operatorSafe, value: 0n, data: encodedExecTransaction }   // the active key's signature is inside `data`
```

The customer submits it with whatever already sends its transactions, then hands the hash back:

| Tooling | Submission |
|---|---|
| ethers 6 | `await signer.sendTransaction(payload)` |
| viem 2 | `await walletClient.sendTransaction(payload)` |
| web3.js 4 | `await web3.eth.sendTransaction({ ...payload, from: relayerAddress })` |
| Custodian, relayer service, smart account, bundler | any transaction that calls the Operator Safe with `data` (a wrapped call is attributed by the Safe's `ExecutionSuccess` event, 04 EC-40) |

```
build*  ──▶ gates 1–4, successor persisted, unsigned simulation, sign ──▶ BuiltOperation { payload, operationId, safeTxHash, signer, successor }
customer ──▶ sendTransaction(payload) ──▶ txHash        (any account; it pays gas and holds no role; it cannot alter what was signed)
settle(txHash) ──▶ attribute, wait, verify events and post-state ──▶ ExecutionResult; successor active
recover() ──▶ chain decides; without a relayer, returns the payload still to submit (identical bytes, or rotation-only)
```

The submitter's own tooling fills `from`, nonce, gas and fees; the payload deliberately carries none of them (a `nonce` field would be read as the submitter's account nonce). Until `settle` or `recover()` runs, the SDK refuses to build another operation (`OPERATION_PENDING`, 04 EC-36). From the moment a build returns, the signed payload is outside the SDK's control and is a bearer authorization: build immediately before submitting. `recover({ cancel: true })` invalidates an unsubmitted payload with a rotation-only transaction at its nonce, which itself has to be submitted; the cancellation is complete only when that transaction is settled. The SDK's own copy is sealed by the `PayloadVault` and never appears in logs, alerts or errors (blueprints/01 rule 9). `recover()` is never refused for attempt counts; the counters are kept, and exposure duration escalates alerts (blueprints/01 "Exposure monitoring"). Runnable example: `pnpm example:submit` ([`sdk/examples/build-and-submit.ts`](../sdk/examples/build-and-submit.ts)).

`execute()`, `executeBatch()` and `rotateKey()` remain as convenience wrappers (build, `Relayer.submit`, settle, immediate recovery) for deployments that configure a `Relayer`.

### Gates, in order (blueprints/01)

0. Lock: an in-process mutex plus a cross-process lock file. Retire keys at finality. A build refuses while a signed operation is unsettled (`OPERATION_PENDING`); `execute*` first reconciles it with the relayer.
1. The on-chain owner is exactly `[active key]`, the threshold is 1, and the nonce equals `expectedOperatorNonce`. Otherwise: `COMPROMISED`, halt.
2. `verifyConfiguration()`. Otherwise: halt with `CONFIGURATION_DRIFT`.
3. Policy pre-check per call. Otherwise: `POLICY_VIOLATION`, and no key is generated.
4. Generate and persist the successor; build the transaction; simulate it unsigned; cross-check the hash. Otherwise: `SIMULATION_FAILED` / `HASH_MISMATCH`, and the successor is abandoned.
5. Sign, then persist the signature and the exact calldata *before* returning the payload.
6. The customer submits the payload (or `Relayer.submit` in `execute*`); `settle(txHash)` attributes the transaction and waits for the receipt.
7. Settle by Safe events and post-state, not by receipt status alone. Run post-execution checks; the successor becomes active.
8. At `finality.confirmations`, check the block hash (reorg detection) and retire the old key.

### Key states

`GENERATED → ACTIVE_UNEXPOSED → SIGNATURE_CREATED → SUBMITTED → CONFIRMED → FINALIZED → RETIRED`

Side states:
- `EXPOSED_AUTHORIZED`: signed but still the owner, after a failure or reorg; recovery is pending.
- `COMPROMISED`: the chain disagrees with the records.
- `ABANDONED`: generated but never activated.

Transitions are enforced by `KEY_TRANSITIONS` in [`sdk/src/state.ts`](../sdk/src/state.ts) and documented in blueprints/01.

### Pluggable interfaces

- **`KeyManager`**: `generateKey(context)`, `getAddress`, `signDigest(keyId, digest)` returning 65-byte low-s r‖s‖v, `retireKey`. Two implementations ship: `LocalDevKeyManager` (development) and `MockKmsKeyManager` (models an institutional KMS: non-exportable keys, DER signatures with random high-s, no recovery id, fault injection). A production adapter for AWS KMS / GCP KMS / an HSM follows the `MockKmsKeyManager` pattern and reuses `toEthereumSignature`.
- **`PayloadVault`** (required): `seal(plaintext, aad)` / `open(sealed, aad)`. `AesGcmPayloadVault` takes a 32-byte key (secret manager, KMS data key); a production deployment can wrap KMS `Encrypt` / `Decrypt` with the AAD as encryption context.
- **`Relayer`** (optional): `submit({to, data, gas?}) → txHash`, used only by `execute*`, `executeAdminOperation` and relayed recovery. Without it, the customer submits payloads with its own tooling. `LocalRelayer` sends from a funded account; production submission should use private order flow either way.
- **`StateStore`**: `read`, `update` (atomic and durable), `lock`. `FileStateStore` ships; a database implementation needs the same semantics (blueprints/05).

## 5. Phases

| Phase | Architecture | New contracts | Status |
|---|---|---|---|
| V1 | Safe + Zodiac + SDK-enforced rotation | 0 | this repository |
| V2 | Mandatory rotation through a dedicated guard | potentially 1 | not started. Motivated by the bypass limitations in THREAT_MODEL.md §3.3 (an active operator can execute without rotating) |
| V3 | Hash-based or post-quantum authorization | depends on implementation | not started |

The Treasury delegates to a persistent contract identity (the Operator Safe), not to an ephemeral key. Changing how that identity authenticates (rotating ECDSA keys now, a guard or a different signature scheme later) never requires changing the Treasury's Zodiac configuration.
