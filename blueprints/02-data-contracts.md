# 02 — Data Contracts (Safe One-Time Key SDK)

## Changelog
- 2026-12-05: Initial version: client config, KeyManager, Relayer, StateStore, records, results, reports.
- 2026-12-05: `OperationRecord.createdAtBlock` (bounds the ExecutionSuccess log search during recovery); error code `SIGNING_FAILED` (04 EC-9).
- 2026-12-05: `StoreState.expectedOperatorNonce` (04 EC-29). `checkPolicy` returns `{ ok: true, callReverts }` when Roles authorizes the call and the call itself reverts (04 EC-2).
- 2026-12-05: `OperationRecord.submitAttempts` (bounds re-broadcasts, counts failed submissions too) and `revertedTxHash` (a mined revert is final for that operation: recovery rotates, never re-executes).
- 2026-12-06: EIP-1193 provider and adapters (01, 03 `eip1193-provider.md`, 04 EC-36…EC-42): `SafeOneTimeKeyProvider`, `SafeOneTimeKeyClient.provider()`, `safeTransactionToCalls`, `executeSafeTransaction`, `rolesCallToFinancialCall`, `executeRolesCalls`; error code `UNSUPPORTED_TRANSACTION`.
- 2026-12-06: Builder API (01 "build → submit → settle", 04 EC-36…EC-42). Replaces the EIP-1193 provider and the Safe / Zodiac adapters of the previous entry, which are removed with error code `UNSUPPORTED_TRANSACTION`. New: `TransactionPayload`, `BuiltOperation`, `RecoverOptions`, `RecoveryResult`; client methods `buildTransaction`, `buildBatch`, `buildRotation`, `settle`, `recover`; error codes `OPERATION_PENDING`, `RECOVERY_REQUIRED`, `UNKNOWN_TRANSACTION`. `SafeOneTimeKeyClientConfig.relayer` is optional (required by `execute*` and `executeAdminOperation`); `stateStore` is accepted as the name of `store`. `SafeOneTimeKeySDK` is exported as an alias of `SafeOneTimeKeyClient`.
- 2026-12-06: Review of the builder API (01 rule 9, "Exposure monitoring", admin builder; 04 EC-43…EC-48). `SafeOneTimeKeyClientConfig.payloadVault` (**required**) and `exposureAlerts`; `PayloadVault`, `SealedPayload`, `AesGcmPayloadVault`. `OperationRecord.signature` and `execCalldata` are replaced by `sealedPayload`; `OperationRecord.recoveryAttempts`; `submitAttempts` is never reset. `KeyRecord.exposureAlert`. `StoreState.adminOperations: AdminOperationRecord[]`. `StatusReport`: per pending operation `signedAt` / `submitAttempts` / `recoveryAttempts`, `exposure`, `pendingAdminOperations`. `ExposureReport.pendingPayloads`. Alert code `EXPOSURE_DURATION`. Client methods `buildAdminTransaction`, `finalizeAdminTransaction`, `settleAdminTransaction`; `AdminTransactionRequest`. Redaction of payload-sized hex in log lines, alerts and `SafeOneTimeKeyError` messages and details. The `verifyConfiguration` function takes `atBlock` (state reads and the Roles log range end there), used to decide the baseline after a settled admin operation.
- 2026-12-06: Treasury administrative operations (01, 04 EC-30…EC-35): `AdminCall`, `OwnerReplacement`, `AdminOperationRequest`, `PreparedAdminOperation`, `AdminExecutionResult`, `prepareTreasuryConfiguration`, `SafeOneTimeKeyClient.executeAdminOperation`; error codes `ADMIN_ROTATION_INVALID`, `ADMIN_STATE_CHANGED`. `deployArchitecture` requires `adminReplacements` and returns `treasuryOwners` + `adminRotation`. `captureBaseline` takes an optional block. `treasuryOwnerExposure` factored out of the exposure report; it scans `eth_getLogs` in 5,000-block chunks (provider range limits).
- 2026-12-07: Rotation guard (01, 03 `key-rotation-guard.md`, 04 EC-49…EC-53). `SafeOneTimeKeyClientConfig.rotationGuard?: Address` and `Deployment.rotationGuard?: Address`: when set, the configuration checks `operator-rotation-guard` (guard slot equals it) and `operator-guard-code` (its runtime code hash equals the SDK's artifact) replace `operator-no-guard`, and post-execution `operator-still-bare` expects that guard. When unset, the deployment is V1 (SDK-enforced rotation) and `operator-no-guard` applies. New exports: `ROTATION_GUARD` (creation code, runtime code hash, deterministic address), `rotationGuardAbi`, `deployRotationGuard(deployer)`, `isUsedByGuard(client, guard, safe, owner)`. `deployArchitecture` takes `rotationGuard?: boolean` (default `true`) and returns `rotationGuard: Address | undefined` plus gas `rotationGuard` (deployment, 0 if it already existed) and `installGuard`. Gate 3b: successor in the guard's used registry → `KEY_REUSE` before signing (EC-52).
- 2026-12-07: Renamed the SDK to Safe One-Time Key: package `@intentguard/safe-one-time-key-sdk`, client `SafeOneTimeKeyClient` (also exported as `SafeOneTimeKeySDK`), config `SafeOneTimeKeyClientConfig`, errors `SafeOneTimeKeyError` / `isSafeOneTimeKeyError`, default local state directory `.safe-one-time-key/`. `AesGcmPayloadVault.fromPassphrase` now derives its key with the domain string `safe-one-time-key-payload-vault|<salt>`: payloads sealed with a passphrase-derived vault before this change cannot be opened. Error codes and shapes are unchanged.

## What This File Covers
The exact TypeScript types at every module boundary of `sdk/src`. `bigint` for on-chain integers, `` `0x${string}` `` (`Address`, `Hex`) for addresses/bytes. Persisted forms are in `05-database-schema.md`.

## Data Flow

```
FinancialCall[] ──► build* ──► (policy check, KeyManager.generateKey, simulate)
                              ──► SafeTransaction + safeTxHash ──► KeyManager.signDigest ──► Hex signature
                              ──► BuiltOperation { payload: { to, value: 0n, data } }
payload ──► customer signer / relayer (or Relayer.submit in execute*) ──► tx hash
tx hash ──► settle ──► attribution + receipt verification ──► ExecutionResult
StateStore persists KeyRecord / OperationRecord / Baseline at every step.
```

---

## Inputs

```typescript
/** A financial operation, executed BY THE TREASURY SAFE through Roles. Operation is always CALL. */
interface FinancialCall {
  to: Address;      // target contract — must be allowed by the Zodiac policy
  value?: bigint;   // ETH from the Treasury (default 0n); the policy must allow Send
  data: Hex;        // calldata
}

interface SafeOneTimeKeyClientConfig {
  chainId: number;                 // must equal the RPC's chain id
  rpcUrl?: string;                 // or publicClient
  publicClient?: PublicClient;
  treasurySafe: Address;
  operatorSafe: Address;
  zodiacRoles: Address;            // Roles V2.1 proxy (EIP-1167 → canonical mastercopy)
  roleKey: Hex;                    // bytes32
  keyManager: KeyManager;
  relayer?: Relayer;               // only for execute / executeBatch / rotateKey / executeAdminOperation and relayed recovery
  payloadVault: PayloadVault;      // REQUIRED: seals signed payloads at rest (01 rule 9); CONFIG_INVALID if missing
  exposureAlerts?: { warningAfterMs?: number; criticalAfterMs?: number };   // default 300_000 / 1_800_000 (01 "Exposure monitoring")
  stateStore?: StateStore;         // one of stateStore / store is required; both must be the same object if both are given
  store?: StateStore;
  finality?: { confirmations: number };   // default { confirmations: 2 }
  receiptTimeoutMs?: number;               // default 180_000
  strictConfiguration?: boolean;           // default true: refuse to sign on any failed configuration check
  rotationGuard?: Address;                 // KeyRotationGuard installed on the Operator Safe (03 key-rotation-guard.md). Set for every
                                           // deployment made by deployArchitecture (default); unset only for V1 Operator Safes without a guard
  onAlert?: (alert: Alert) => void;
  logger?: Logger;                          // receives no key material and no signed payload, ever (01 rule 9)
}
```

## PayloadVault (pluggable)

```typescript
/** Opaque to the SDK; only the vault that sealed it can open it. */
interface SealedPayload { vault: string; sealed: string; }

interface PayloadVault {
  readonly id: string;
  /** Encrypt `plaintext`, authenticated with `aad` (binds the blob to its record). */
  seal(plaintext: Hex, aad: string): Promise<SealedPayload>;
  /** Decrypt; throws if the blob was tampered with, the AAD differs, or the key is unavailable. */
  open(sealed: SealedPayload, aad: string): Promise<Hex>;
}

/** AES-256-GCM with a 32-byte key from a secret manager or a KMS data key. `sealed` = base64(iv ‖ tag ‖ ciphertext). */
class AesGcmPayloadVault implements PayloadVault {
  constructor(key: Hex | Uint8Array, id?: string);              // id default "aes-256-gcm"
  static fromPassphrase(passphrase: string, salt: string): AesGcmPayloadVault;   // scrypt N = 2^15, domain "safe-one-time-key-payload-vault|<salt>"; development
}
```

AAD: operator payloads `op|<chainId>|<operatorSafe>|<operationId>|<safeTxHash>`; admin payloads `admin|<chainId>|<treasurySafe>|<safeTxHash>`. A production deployment wraps its KMS `Encrypt` / `Decrypt` (with the AAD as encryption context) in this interface.

## KeyManager (pluggable)

```typescript
interface KeyContext { chainId: number; operatorSafe: Address; }   // keys are scoped; never shared across scopes
interface KeyReference { keyId: string; address: Address; }

interface KeyManager {
  /** Create a fresh secp256k1 key for `context`. MUST be durably persisted (and recoverable) before resolving. */
  generateKey(context: KeyContext): Promise<KeyReference>;
  getAddress(keyId: string): Promise<Address>;
  /** Sign a 32-byte digest (no prefix). Returns 65 bytes r‖s‖v, low-s, v ∈ {27, 28}. */
  signDigest(keyId: string, digest: Hex): Promise<Hex>;
  /** Destroy key material. Idempotent. Retired keys can never sign again. */
  retireKey(keyId: string): Promise<void>;
}
```

Deviation from the task brief's sketch (`generateKey()` without arguments): the scope argument is required to enforce chain/account key separation at the key-manager level.

Providers that return DER signatures, high-s values or no recovery id are adapted with `toEthereumSignature(digest, rawSignature, expectedAddress)`.

## Relayer

```typescript
interface RelayRequest { to: Address; data: Hex; gas?: bigint; }
interface Relayer {
  readonly id: string;
  submit(req: RelayRequest): Promise<Hex>;   // transaction hash; the relayer pays gas and cannot alter signed content
}
```

## StateStore

```typescript
interface StateStore {
  read(): Promise<StoreState>;
  /** Atomic read-modify-write; the new state is durable when the promise resolves. */
  update<T>(mutator: (state: StoreState) => T): Promise<T>;
  /** Exclusive cross-process lock for (chainId, operatorSafe). Throws SafeOneTimeKeyError('LOCKED'). */
  lock(holder: string): Promise<() => Promise<void>>;
}
```

## Records

```typescript
type KeyState =
  | "GENERATED" | "ACTIVE_UNEXPOSED" | "SIGNATURE_CREATED" | "SUBMITTED"
  | "CONFIRMED" | "FINALIZED" | "RETIRED"
  | "EXPOSED_AUTHORIZED" | "COMPROMISED" | "ABANDONED";

interface KeyRecord {
  keyId: string;
  address: Address;
  chainId: number;
  operatorSafe: Address;
  state: KeyState;
  createdAt: string;              // ISO-8601
  firstSignatureAt?: string;      // exposure start
  deauthorizedAt?: string;        // removal mined (CONFIRMED)
  finalizedAt?: string;
  retiredAt?: string;
  signatures: { operationId: string; safeTxHash: Hex; nonce: bigint; at: string }[];
  history: { state: KeyState; at: string; note?: string }[];
  exposureAlert?: { level: "warning" | "critical"; at: string };   // highest EXPOSURE_DURATION alert raised for this key
}

type OperationStatus = "PREPARED" | "SIGNED" | "SUBMITTED" | "CONFIRMED" | "FINALIZED" | "ABANDONED" | "FAILED" | "SUPERSEDED";

interface SafeTransaction {
  to: Address; value: bigint; data: Hex; operation: 0 | 1;
  safeTxGas: bigint; baseGas: bigint; gasPrice: bigint; gasToken: Address; refundReceiver: Address;
  nonce: bigint;
}

interface OperationRecord {
  id: string;
  kind: "execute" | "rotate" | "recovery";
  calls: FinancialCall[];          // [] for rotate / recovery
  signerKeyId: string;
  successorKeyId: string;
  safeTx: SafeTransaction;
  safeTxHash: Hex;
  createdAtBlock: bigint;          // chain head when the operation was prepared
  sealedPayload?: SealedPayload;   // exact execTransaction calldata (with the signature), sealed; set at SIGNED
  submissions: { txHash: Hex; at: string; relayer: string }[];   // relayer: Relayer.id, or "external" (observed by settle)
  submitAttempts: number;          // successful + failed relayer submissions + submissions observed by settle; never reset
  recoveryAttempts: number;        // recover() / immediate-recovery passes that found it signed and not executed; never reset
  revertedTxHash?: Hex;            // set when a broadcast was mined and reverted
  inclusion?: { txHash: Hex; blockNumber: bigint; blockHash: Hex };
  status: OperationStatus;
  supersedes?: string;             // recovery → original operation id
  error?: string;
  createdAt: string;
  updatedAt: string;
}

interface AdminOperationRecord {
  safeTxHash: Hex;                 // identifier
  prepared: PreparedAdminOperation;
  status: "PREPARED" | "SIGNED" | "SUBMITTED" | "CONFIRMED" | "SUPERSEDED" | "ABANDONED";
  signers?: Address[];             // recovered from the signatures given to finalizeAdminTransaction (exposed from then on)
  signedAt?: string;               // first finalizeAdminTransaction: start of the signers' exposure as the SDK knows it
  sealedPayload?: SealedPayload;   // execTransaction calldata with the sorted signatures
  submissions: { txHash: Hex; at: string; relayer: string }[];
  submitAttempts: number;
  revertedTxHash?: Hex;
  inclusion?: { txHash: Hex; blockNumber: bigint; blockHash: Hex };
  supersedes?: Hex;                // rotation-only cancel → safeTxHash of the pending operation it replaces
  exposureAlert?: { level: "warning" | "critical"; at: string };
  error?: string;
  createdAt: string;
  updatedAt: string;
}

interface Baseline {
  capturedAtBlock: bigint;
  treasuryOwners: Address[];       // sorted
  treasuryThreshold: bigint;
  treasuryModules: Address[];      // sorted
  treasuryGuard: Address;
  rolesOwner: Address;
}
```

## Outputs

```typescript
interface ExecutionResult {
  operationId: string;
  txHash: Hex;
  blockNumber: bigint;
  safeTxHash: Hex;
  previousOwner: Address;          // now exposed, no longer authorized
  newOwner: Address;               // unexposed
  gasUsed: bigint;
  checks: Check[];                 // post-execution verification (all ok)
}

type SimulationReason =
  | { kind: "policy"; status: string; info: Hex }      // Roles ConditionViolation, decoded
  | { kind: "roles"; error: string }                     // NoMembership, NotAuthorized, ModuleTransactionFailed …
  | { kind: "revert"; data: Hex }                        // anything else
  | { kind: "unknown" };

interface SimulationResult {
  ok: boolean;
  gasUsed?: bigint;                // inner batch gas from SimulateTxAccessor
  failedCallIndex?: number;        // index into calls (the rotation call is calls.length)
  reason?: SimulationReason;
}

interface Check { id: string; ok: boolean; detail: string; }
interface ConfigurationReport { ok: boolean; block: bigint; checks: Check[]; }

/** What the customer submits, unchanged. Exactly these fields: no from / nonce / gas (01 rule 7). */
interface TransactionPayload {
  to: Address;                     // the Operator Safe
  value: bigint;                   // always 0n
  data: Hex;                       // execTransaction calldata with the active key's signature
}

interface BuiltOperation {
  payload: TransactionPayload;     // signer.sendTransaction(payload) / walletClient.sendTransaction(payload) / web3.eth.sendTransaction({ ...payload, from })
  operationId: string;
  kind: "execute" | "rotate" | "recovery";
  safeTxHash: Hex;
  operatorNonce: bigint;           // Operator Safe nonce the signature is bound to (NOT the submitter's account nonce)
  signer: Address;                 // key whose signature the payload carries: exposed from now on
  successor: Address;              // owner of the Operator Safe after execution
  simulatedGas?: bigint;           // inner batch gas (SimulateTxAccessor); the submitter's own estimate covers the outer call
  supersedes?: string;             // recovery: the operation whose nonce it consumes
}

interface RecoverOptions {
  /** Hand back a rotation-only payload at the pending operation's nonce instead of its identical bytes (04 EC-36). */
  cancel?: boolean;
}

interface RecoveryResult {
  settled: ExecutionResult[];      // operations recovery found executed (or executed through the relayer) during this call
  submit?: BuiltOperation;         // no relayer: submit this payload, then settle(txHash); recovery stops here
  status: StatusReport;
}

interface StatusReport {
  chainId: number;
  operatorSafe: Address;
  onchain: { owners: Address[]; threshold: bigint; nonce: bigint };
  activeKey?: { keyId: string; address: Address; state: KeyState };
  pendingOperations: {
    id: string; kind: string; status: OperationStatus; nonce: bigint;
    signedAt?: string; submitAttempts: number; recoveryAttempts: number; supersedes?: string;
  }[];
  /** The active key has signed and is still the owner (normal while a payload is in flight). */
  exposure?: { address: Address; state: KeyState; since: string; exposedForMs: number; alertLevel?: "warning" | "critical" };
  pendingAdminOperations: {
    safeTxHash: Hex; status: AdminOperationRecord["status"]; nonce: bigint; signers: Address[];
    signedAt?: string; exposedForMs?: number; submitAttempts: number; alertLevel?: "warning" | "critical";
  }[];
  halted: boolean;
  haltReason?: string;
}

interface ExposureReport {
  generatedAt: string;
  chainId: number;
  operatorSafe: Address;
  currentOwner: { address: Address; exposed: boolean };
  exposedAndAuthorized: Address[];             // must be empty in a healthy system
  keys: {
    address: Address; state: KeyState; signatures: number;
    firstSignatureAt?: string; deauthorizedAt?: string; retiredAt?: string;
    exposureWindowMs?: number;                 // deauthorizedAt − firstSignatureAt
  }[];
  treasuryOwners: { address: Address; exposure: OwnerExposure }[];
  /** Signed payloads the SDK knows are outstanding (operator and admin), with their age. */
  pendingPayloads: {
    kind: "operator" | "admin"; id: string; status: string; signers: Address[];
    signedAt?: string; exposedForMs?: number; submitted: boolean; submitAttempts: number; recoveryAttempts?: number;
  }[];
  notes: string[];
}

interface Alert {
  level: "warning" | "critical";
  code: "EXPOSED_KEY_AUTHORIZED" | "COMPROMISE_SUSPECTED" | "CONFIGURATION_DRIFT" | "RECOVERY_FAILED" | "EXPOSURE_DURATION";
  message: string;
  details: Record<string, unknown>;
  /** Ready-to-sign Treasury Safe calls (Roles) that revoke the Operator Safe (critical operator alerts; [] for admin exposure). */
  adminActions: { to: Address; data: Hex; description: string }[];
}
```

**Redaction (01 rule 9).** In every `Logger` call, in `Alert.message` / `Alert.details` and in `SafeOneTimeKeyError` messages and details, any run of 130 or more hex digits (with or without `0x`) is replaced by `[redacted N bytes]`. A signature is 65 bytes; a signed payload is longer. Addresses and hashes (≤ 64 digits) are kept. `Alert.adminActions` is not redacted.

```typescript

class SafeOneTimeKeyError extends Error { code: ErrorCode; details?: Record<string, unknown>; }
type ErrorCode =
  | "HALTED" | "LOCKED" | "CHAIN_MISMATCH" | "CONFIG_INVALID" | "KEY_MISMATCH" | "POLICY_VIOLATION"
  | "SIMULATION_FAILED" | "HASH_MISMATCH" | "SIGNING_FAILED" | "SIGNATURE_INVALID" | "SUCCESSOR_UNAVAILABLE" | "KEY_REUSE"
  | "SUBMISSION_FAILED" | "EXECUTION_FAILED" | "VERIFICATION_FAILED" | "RECEIPT_TIMEOUT" | "NOT_INITIALIZED"
  | "ADMIN_ROTATION_INVALID"   // 04 EC-30/31: request refused before anything is signed
  | "ADMIN_STATE_CHANGED"      // 04 EC-33: Treasury changed between prepare and execute
  | "OPERATION_PENDING"        // 04 EC-36: a signed operation is unsettled; settle(txHash) or recover() first
  | "RECOVERY_REQUIRED"        // the active key is EXPOSED_AUTHORIZED; recover() first
  | "UNKNOWN_TRANSACTION";     // 04 EC-39: settle(txHash) cannot attribute the transaction to a pending operation
```

After signatures exist, admin-operation errors (`SIGNATURE_INVALID`, `ADMIN_STATE_CHANGED`, `SUBMISSION_FAILED`, `EXECUTION_FAILED`, `RECEIPT_TIMEOUT`) carry `details.exposedAuthorized: Address[]`: the owners whose signatures were disclosed and who are still owners.

---

## Client methods (`sdk/src/client.ts`)

```typescript
class SafeOneTimeKeyClient {                    // also exported as SafeOneTimeKeySDK
  constructor(cfg: SafeOneTimeKeyClientConfig);
  initialize(initialKey: KeyReference): Promise<ConfigurationReport>;

  // primary interface: build, the customer submits, settle
  buildTransaction(call: FinancialCall): Promise<BuiltOperation>;    // = buildBatch([call])
  buildBatch(calls: FinancialCall[]): Promise<BuiltOperation>;       // ≥ 1 call; all-or-nothing, one rotation
  buildRotation(): Promise<BuiltOperation>;                          // rotation only
  settle(txHash: Hex): Promise<ExecutionResult>;                     // idempotent per hash
  recover(options?: RecoverOptions): Promise<RecoveryResult>;
  getStatus(): Promise<StatusReport>;
  verifyConfiguration(): Promise<ConfigurationReport>;

  // convenience: build + Relayer.submit + settle (relayer required, else CONFIG_INVALID)
  execute(call: FinancialCall): Promise<ExecutionResult>;
  executeBatch(calls: FinancialCall[]): Promise<ExecutionResult>;
  rotateKey(): Promise<ExecutionResult>;
  recoverPendingRotation(): Promise<StatusReport>;                   // = (await recover()).status; kept for existing callers

  simulate(calls: FinancialCall | FinancialCall[]): Promise<SimulationResult>;   // signs nothing
  finalize(): Promise<void>;
  acceptConfiguration(): Promise<Baseline>;
  getExposureReport(opts?: { treasuryScanFromBlock?: bigint }): Promise<ExposureReport>;

  // administrative operations: build, owners sign, finalize, the customer submits, settle (01, 04 EC-47/48)
  buildAdminTransaction(request: AdminTransactionRequest): Promise<PreparedAdminOperation>;
  finalizeAdminTransaction(prepared: PreparedAdminOperation, signatures: Hex[]): Promise<TransactionPayload>;   // { to: Treasury, value: 0n, data }
  settleAdminTransaction(txHash: Hex): Promise<AdminExecutionResult>;   // idempotent per hash

  executeAdminOperation(prepared: PreparedAdminOperation, signatures: Hex[]): Promise<AdminExecutionResult>;  // convenience, relayer required
}

/** AdminOperationRequest without chainId / treasurySafe (the client's). */
type AdminTransactionRequest = Omit<AdminOperationRequest, "chainId" | "treasurySafe">;
```

Deviation from the review's sketch `buildAdminTransaction(calls)`: the request also names the signers and their fresh replacement addresses, which come from the administrators' key infrastructure (01 "Treasury administrative operations"). `finalizeAdminTransaction` returns the bare `TransactionPayload` (the sketch passes its result straight to `sendTransaction`); everything else about the operation is in `PreparedAdminOperation`.

Errors of `finalizeAdminTransaction`: `ADMIN_ROTATION_INVALID` (not built by `buildAdminTransaction`, or no longer pending), `SIGNATURE_INVALID` (EC-32), `ADMIN_STATE_CHANGED` (EC-33; EC-35 with `details.executedIn`), `HASH_MISMATCH`. Errors of `settleAdminTransaction`: `UNKNOWN_TRANSACTION`, `RECEIPT_TIMEOUT`, `EXECUTION_FAILED` (with `exposedAuthorized`), `VERIFICATION_FAILED`.

Errors of `build*` before signing (`POLICY_VIOLATION`, `SIMULATION_FAILED`, `HASH_MISMATCH`, `HALTED`, `OPERATION_PENDING`, `RECOVERY_REQUIRED`, `KEY_REUSE`, `SUCCESSOR_UNAVAILABLE`, `SIGNING_FAILED`) disclose nothing. Errors of `settle`: `EXECUTION_FAILED` (key exposed and authorized; `recover()`), `VERIFICATION_FAILED`, `HALTED`, `UNKNOWN_TRANSACTION`, `RECEIPT_TIMEOUT`.

---

## Treasury administrative operations (`sdk/src/admin.ts`)

```typescript
/** Executed BY the Treasury Safe (CALL through MultiSendCallOnly). */
interface AdminCall { to: Address; value?: bigint; data: Hex; }
interface OwnerReplacement { oldOwner: Address; newOwner: Address; }

interface AdminOperationRequest {
  chainId: number;
  treasurySafe: Address;
  calls: AdminCall[];                    // [] = rotation only (e.g. recovery after a failed admin operation)
  signers: Address[];                    // the owners who will sign; ≥ threshold; each must be in replacements
  replacements: OwnerReplacement[];      // fresh addresses; covers every signer; may cover other owners
  allowExposedRemainingOwners?: boolean; // default false (04 EC-31)
  exposureScanFromBlock?: bigint;        // default head − 50 000
}

type OwnerExposure = "exposed_sent_transaction" | "exposed_safe_signature" | "not_observed";

interface PreparedAdminOperation {
  chainId: number;
  treasurySafe: Address;
  calls: AdminCall[];
  signers: Address[];                    // checksummed, sorted ascending
  replacements: OwnerReplacement[];      // execution order (owner-list order)
  ownersBefore: Address[];               // getOwners() order
  ownersAfter: Address[];                // getOwners() order after the batch
  threshold: bigint;
  safeTx: SafeTransaction;               // DELEGATECALL MultiSendCallOnly, all gas fields 0
  safeTxHash: Hex;                       // what each signer signs (= EIP-712 SafeTx hash; cross-checked on chain)
  preparedAtBlock: bigint;
  simulatedGas: bigint;
  remainingOwners: { address: Address; exposure: OwnerExposure }[];   // owners NOT replaced
}

interface AdminExecutionResult {
  txHash: Hex;
  blockNumber: bigint;
  safeTxHash: Hex;
  gasUsed: bigint;
  rotated: OwnerReplacement[];           // replaced owners: disclosed, no longer authorized
  ownersAfter: Address[];
  alreadyExecuted: boolean;              // 04 EC-35: found on chain, nothing submitted
  checks: Check[];
}

function prepareAdminOperation(client: PublicClient, req: AdminOperationRequest): Promise<PreparedAdminOperation>;
/** Bootstrap/config for a new or EXISTING Treasury: enableModule(Roles) if not enabled + role assignment + permissions. */
function prepareTreasuryConfiguration(client: PublicClient, req: Omit<AdminOperationRequest, "calls"> & {
  zodiacRoles: Address; operatorSafe: Address; roleKey: Hex; permissions: Permission[];
}): Promise<PreparedAdminOperation>;
/** Development helper: local accounts sign `safeTxHash` (raw digest, v ∈ {27, 28}). */
function signAdminOperation(prepared: PreparedAdminOperation, accounts: LocalAccount[]): Promise<Hex[]>;
/** Signatures: 65 bytes each, v ∈ {27, 28} (EIP-712 / raw digest) or {31, 32} (eth_sign). Any order. */
function executeAdminOperation(client: PublicClient, relayer: Relayer, prepared: PreparedAdminOperation, signatures: Hex[],
  opts?: { receiptTimeoutMs?: number }): Promise<AdminExecutionResult>;

// SafeOneTimeKeyClient: same, under the client lock; re-captures the baseline at the inclusion block (01).
class SafeOneTimeKeyClient { executeAdminOperation(prepared: PreparedAdminOperation, signatures: Hex[]): Promise<AdminExecutionResult>; }

/** Exposure of Treasury owners (shared by prepareAdminOperation and the exposure report). */
function treasuryOwnerExposure(client: PublicClient, treasury: Address, owners: Address[], fromBlock: bigint, toBlock: bigint):
  Promise<{ address: Address; exposure: OwnerExposure }[]>;
```

`deployArchitecture({ …, admins, threshold, adminReplacements: Address[], rotationGuard?: boolean })`: `adminReplacements[i]` replaces `admins[i]`; length ≥ `threshold` (the signers are `admins.slice(0, threshold)`); extra entries rotate non-signing admins too. `ArchitectureDeployment` adds `treasuryOwners: Address[]` (after rotation) and `adminRotation: OwnerReplacement[]`.

Rotation guard (`rotationGuard` default `true`; 03 `key-rotation-guard.md` "Installation"): deploys `KeyRotationGuard` through the ERC-2470 factory unless code is already at `ROTATION_GUARD.address`, installs it on the Operator Safe with a deployer-signed `setGuard` transaction, then runs the bootstrap rotation deployer → K0 under the guard. `ArchitectureDeployment` adds `rotationGuard: Address | undefined` and gas `rotationGuard` / `installGuard` (0n when not applicable).

```typescript
const ROTATION_GUARD: { address: Address; creationCode: Hex; runtimeCodeHash: Hex; salt: Hex; factory: Address };
function deployRotationGuard(d: Deployer): Promise<{ address: Address; gasUsed: bigint }>;   // idempotent
function isUsedByGuard(client: PublicClient, guard: Address, safe: Address, owner: Address): Promise<boolean>;
```

Configuration checks on the Operator Safe guard (`verifyConfiguration`, `Deployment.rotationGuard`):

| Check id | Deployment with `rotationGuard` | Without (V1) |
|---|---|---|
| `operator-rotation-guard` | guard slot == `rotationGuard` | — |
| `operator-guard-code` | `extcodehash(rotationGuard) == ROTATION_GUARD.runtimeCodeHash` | — |
| `operator-no-guard` | — | guard slot == 0 |
| `operator-still-bare` (post-execution) | no modules, no fallback handler, guard == `rotationGuard` | no modules, no fallback handler, no guard |
