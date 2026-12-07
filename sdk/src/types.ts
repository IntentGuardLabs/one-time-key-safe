/** Types at every module boundary. Authoritative definitions: blueprints/02-data-contracts.md. */
import type { Address, Hex, PublicClient } from "viem";

export type { Address, Hex };

/** A financial operation executed BY THE TREASURY SAFE through Zodiac Roles. Operation is always CALL. */
export interface FinancialCall {
  to: Address;
  value?: bigint;
  data: Hex;
}

// ------------------------------------------------------------------ key management

export interface KeyContext {
  chainId: number;
  operatorSafe: Address;
}

export interface KeyReference {
  keyId: string;
  address: Address;
}

export interface KeyManager {
  /** Create a fresh secp256k1 key for `context`. Must be durably persisted (and recoverable) before resolving. */
  generateKey(context: KeyContext): Promise<KeyReference>;
  getAddress(keyId: string): Promise<Address>;
  /** Sign a 32-byte digest (no prefix). Returns 65 bytes r‖s‖v, low-s, v ∈ {27, 28}. */
  signDigest(keyId: string, digest: Hex): Promise<Hex>;
  /** Destroy key material. Idempotent. */
  retireKey(keyId: string): Promise<void>;
}

// ------------------------------------------------------------------ relaying

export interface RelayRequest {
  to: Address;
  data: Hex;
  gas?: bigint;
}

export interface Relayer {
  readonly id: string;
  /** Broadcast; returns the transaction hash. The relayer pays gas and cannot alter signed content. */
  submit(req: RelayRequest): Promise<Hex>;
}

// ------------------------------------------------------------------ payload custody (blueprints/01 rule 9)

/** Opaque to the SDK; only the vault that sealed it can open it. */
export interface SealedPayload {
  vault: string;
  sealed: string;
}

export interface PayloadVault {
  readonly id: string;
  /** Encrypt `plaintext`, authenticated with `aad` (binds the blob to its record). */
  seal(plaintext: Hex, aad: string): Promise<SealedPayload>;
  /** Decrypt; throws if the blob was tampered with, the AAD differs, or the key is unavailable. */
  open(sealed: SealedPayload, aad: string): Promise<Hex>;
}

export type ExposureAlertLevel = "warning" | "critical";

// ------------------------------------------------------------------ persisted records

export type KeyState =
  | "GENERATED"
  | "ACTIVE_UNEXPOSED"
  | "SIGNATURE_CREATED"
  | "SUBMITTED"
  | "CONFIRMED"
  | "FINALIZED"
  | "RETIRED"
  | "EXPOSED_AUTHORIZED"
  | "COMPROMISED"
  | "ABANDONED";

export interface KeyRecord {
  keyId: string;
  address: Address;
  chainId: number;
  operatorSafe: Address;
  state: KeyState;
  createdAt: string;
  firstSignatureAt?: string;
  deauthorizedAt?: string;
  finalizedAt?: string;
  retiredAt?: string;
  signatures: { operationId: string; safeTxHash: Hex; nonce: bigint; at: string }[];
  history: { state: KeyState; at: string; note?: string }[];
  /** Highest EXPOSURE_DURATION alert raised for this key. */
  exposureAlert?: { level: ExposureAlertLevel; at: string };
}

export type OperationStatus =
  | "PREPARED"
  | "SIGNED"
  | "SUBMITTED"
  | "CONFIRMED"
  | "FINALIZED"
  | "ABANDONED"
  | "FAILED"
  | "SUPERSEDED";

export const PENDING_STATUSES: readonly OperationStatus[] = ["PREPARED", "SIGNED", "SUBMITTED"];

export interface SafeTransaction {
  to: Address;
  value: bigint;
  data: Hex;
  operation: 0 | 1;
  safeTxGas: bigint;
  baseGas: bigint;
  gasPrice: bigint;
  gasToken: Address;
  refundReceiver: Address;
  nonce: bigint;
}

export interface OperationRecord {
  id: string;
  kind: "execute" | "rotate" | "recovery";
  calls: FinancialCall[];
  signerKeyId: string;
  successorKeyId: string;
  safeTx: SafeTransaction;
  safeTxHash: Hex;
  createdAtBlock: bigint;
  /** Exact execTransaction calldata (with the signature), sealed by the PayloadVault. Set at SIGNED. */
  sealedPayload?: SealedPayload;
  /** relayer: Relayer.id, or "external" for a submission observed by settle(). */
  submissions: { txHash: Hex; at: string; relayer: string }[];
  /** Relayer submissions (successful or not) + submissions observed by settle. Never reset. */
  submitAttempts: number;
  /** Recovery passes that found the operation signed and not executed. Never reset. */
  recoveryAttempts: number;
  revertedTxHash?: Hex;
  inclusion?: { txHash: Hex; blockNumber: bigint; blockHash: Hex };
  status: OperationStatus;
  supersedes?: string;
  error?: string;
  createdAt: string;
  updatedAt: string;
}

export interface Baseline {
  capturedAtBlock: bigint;
  treasuryOwners: Address[];
  treasuryThreshold: bigint;
  treasuryModules: Address[];
  treasuryGuard: Address;
  rolesOwner: Address;
}

export type AdminOperationStatus = "PREPARED" | "SIGNED" | "SUBMITTED" | "CONFIRMED" | "SUPERSEDED" | "ABANDONED";

export interface AdminOperationRecord {
  safeTxHash: Hex;
  prepared: PreparedAdminOperation;
  status: AdminOperationStatus;
  /** Recovered from the signatures given to finalizeAdminTransaction: exposed from then on. */
  signers?: Address[];
  signedAt?: string;
  sealedPayload?: SealedPayload;
  submissions: { txHash: Hex; at: string; relayer: string }[];
  submitAttempts: number;
  revertedTxHash?: Hex;
  inclusion?: { txHash: Hex; blockNumber: bigint; blockHash: Hex };
  /** Rotation-only cancel: safeTxHash of the pending operation it replaces. */
  supersedes?: Hex;
  exposureAlert?: { level: ExposureAlertLevel; at: string };
  error?: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoreState {
  version: 1;
  scope: KeyContext;
  activeKeyId?: string;
  keys: Record<string, KeyRecord>;
  operations: OperationRecord[];
  baseline?: Baseline;
  /** Operator Safe nonce after the last SDK-confirmed operation (04 EC-29). */
  expectedOperatorNonce?: bigint;
  halt?: { reason: string; code: Alert["code"]; at: string };
  /** Builder admin operations (absent in older files). */
  adminOperations?: AdminOperationRecord[];
}

export interface StateStore {
  read(): Promise<StoreState>;
  /** Atomic read-modify-write; the new state is durable when the promise resolves. */
  update<T>(mutator: (state: StoreState) => T): Promise<T>;
  /** Exclusive cross-process lock. Throws SafeOneTimeKeyError("LOCKED"). Returns the release function. */
  lock(holder: string): Promise<() => Promise<void>>;
}

// ------------------------------------------------------------------ outputs

export interface Check {
  id: string;
  ok: boolean;
  detail: string;
}

export interface ConfigurationReport {
  ok: boolean;
  block: bigint;
  checks: Check[];
}

export interface ExecutionResult {
  operationId: string;
  txHash: Hex;
  blockNumber: bigint;
  safeTxHash: Hex;
  previousOwner: Address;
  newOwner: Address;
  gasUsed: bigint;
  checks: Check[];
}

export type SimulationReason =
  | { kind: "policy"; status: string; info: Hex }
  | { kind: "roles"; error: string }
  | { kind: "revert"; data: Hex }
  | { kind: "unknown" };

export interface SimulationResult {
  ok: boolean;
  gasUsed?: bigint;
  /** Index into the financial calls; equal to calls.length for the rotation call. */
  failedCallIndex?: number;
  reason?: SimulationReason;
}

/** What the customer submits, unchanged. Exactly these fields: no from / nonce / gas (blueprints/01 rule 7). */
export interface TransactionPayload {
  /** The Operator Safe. */
  to: Address;
  /** Always 0n. */
  value: bigint;
  /** execTransaction calldata carrying the active key's signature. */
  data: Hex;
}

export interface BuiltOperation {
  /** signer.sendTransaction(payload) / walletClient.sendTransaction(payload) / web3.eth.sendTransaction({ ...payload, from }) */
  payload: TransactionPayload;
  operationId: string;
  kind: OperationRecord["kind"];
  safeTxHash: Hex;
  /** Operator Safe nonce the signature is bound to (not the submitter's account nonce). */
  operatorNonce: bigint;
  /** Key whose signature the payload carries: exposed from now on. */
  signer: Address;
  /** Owner of the Operator Safe after execution. */
  successor: Address;
  /** Inner batch gas (SimulateTxAccessor); the submitter's own estimate covers the outer call. */
  simulatedGas?: bigint;
  /** Recovery: the operation whose nonce it consumes. */
  supersedes?: string;
}

export interface RecoverOptions {
  /** Hand back a rotation-only payload at the pending operation's nonce instead of its identical bytes (04 EC-36). */
  cancel?: boolean;
}

export interface RecoveryResult {
  /** Operations recovery found executed, or executed through the relayer, during this call. */
  settled: ExecutionResult[];
  /** No relayer configured: submit this payload, then settle(txHash). Recovery stops here. */
  submit?: BuiltOperation;
  status: StatusReport;
}

export interface StatusReport {
  chainId: number;
  operatorSafe: Address;
  onchain: { owners: Address[]; threshold: bigint; nonce: bigint };
  activeKey?: { keyId: string; address: Address; state: KeyState };
  pendingOperations: {
    id: string;
    kind: OperationRecord["kind"];
    status: OperationStatus;
    nonce: bigint;
    signedAt?: string;
    submitAttempts: number;
    recoveryAttempts: number;
    supersedes?: string;
  }[];
  /** The active key has signed and is still the owner (normal while a payload is in flight). */
  exposure?: { address: Address; state: KeyState; since: string; exposedForMs: number; alertLevel?: ExposureAlertLevel };
  pendingAdminOperations: {
    safeTxHash: Hex;
    status: AdminOperationStatus;
    nonce: bigint;
    signers: Address[];
    signedAt?: string;
    exposedForMs?: number;
    submitAttempts: number;
    alertLevel?: ExposureAlertLevel;
  }[];
  halted: boolean;
  haltReason?: string;
}

export interface ExposureReport {
  generatedAt: string;
  chainId: number;
  operatorSafe: Address;
  currentOwner: { address: Address; exposed: boolean };
  exposedAndAuthorized: Address[];
  keys: {
    address: Address;
    state: KeyState;
    signatures: number;
    firstSignatureAt?: string;
    deauthorizedAt?: string;
    retiredAt?: string;
    exposureWindowMs?: number;
  }[];
  treasuryOwners: { address: Address; exposure: OwnerExposure }[];
  /** Signed payloads the SDK knows are outstanding (operator and admin), with their age. */
  pendingPayloads: {
    kind: "operator" | "admin";
    id: string;
    status: string;
    signers: Address[];
    signedAt?: string;
    exposedForMs?: number;
    submitted: boolean;
    submitAttempts: number;
    recoveryAttempts?: number;
  }[];
  notes: string[];
}

export type OwnerExposure = "exposed_sent_transaction" | "exposed_safe_signature" | "not_observed";

// ---------------------------------------------------------------- Treasury administrative operations (01, 04 EC-30..35)

/** Executed BY the Treasury Safe (CALL through MultiSendCallOnly). */
export interface AdminCall {
  to: Address;
  value?: bigint;
  data: Hex;
}

export interface OwnerReplacement {
  oldOwner: Address;
  newOwner: Address;
}

export interface AdminOperationRequest {
  chainId: number;
  treasurySafe: Address;
  /** [] = rotation only (e.g. recovery after a failed admin operation, 04 EC-34). */
  calls: AdminCall[];
  /** The owners who will sign; at least the threshold; each must be replaced. */
  signers: Address[];
  /** Fresh addresses. Covers every signer; may also cover owners that will not sign. */
  replacements: OwnerReplacement[];
  /** Default false: refuse when an owner left in place shows exposure (04 EC-31). */
  allowExposedRemainingOwners?: boolean;
  /** Start of the Treasury signature scan (default head − 50 000). */
  exposureScanFromBlock?: bigint;
}

export interface PreparedAdminOperation {
  chainId: number;
  treasurySafe: Address;
  calls: AdminCall[];
  /** Checksummed, sorted ascending. */
  signers: Address[];
  /** Execution order (owner-list order). */
  replacements: OwnerReplacement[];
  ownersBefore: Address[];
  ownersAfter: Address[];
  threshold: bigint;
  safeTx: SafeTransaction;
  /** What each signer signs: the EIP-712 SafeTx hash, cross-checked with the Treasury's getTransactionHash. */
  safeTxHash: Hex;
  preparedAtBlock: bigint;
  simulatedGas: bigint;
  /** Owners NOT replaced, with their observed exposure. */
  remainingOwners: { address: Address; exposure: OwnerExposure }[];
}

/** AdminOperationRequest without chainId / treasurySafe (the client's). */
export type AdminTransactionRequest = Omit<AdminOperationRequest, "chainId" | "treasurySafe">;

export interface AdminExecutionResult {
  txHash: Hex;
  blockNumber: bigint;
  safeTxHash: Hex;
  gasUsed: bigint;
  /** Replaced owners: their keys are disclosed and no longer authorized. */
  rotated: OwnerReplacement[];
  ownersAfter: Address[];
  /** 04 EC-35: the operation was found on chain; nothing was submitted. */
  alreadyExecuted: boolean;
  checks: Check[];
}

export interface Alert {
  level: "warning" | "critical";
  code: "EXPOSED_KEY_AUTHORIZED" | "COMPROMISE_SUSPECTED" | "CONFIGURATION_DRIFT" | "RECOVERY_FAILED" | "EXPOSURE_DURATION";
  message: string;
  details: Record<string, unknown>;
  adminActions: { to: Address; data: Hex; description: string }[];
}

export interface Logger {
  info(message: string, fields?: Record<string, unknown>): void;
  warn(message: string, fields?: Record<string, unknown>): void;
  error(message: string, fields?: Record<string, unknown>): void;
}

export interface SafeOneTimeKeyClientConfig {
  chainId: number;
  rpcUrl?: string;
  publicClient?: PublicClient;
  treasurySafe: Address;
  operatorSafe: Address;
  zodiacRoles: Address;
  roleKey: Hex;
  keyManager: KeyManager;
  /** Only for execute / executeBatch / rotateKey / executeAdminOperation and relayed recovery. */
  relayer?: Relayer;
  /** Required: seals signed payloads at rest (blueprints/01 rule 9). */
  payloadVault: PayloadVault;
  /** Exposure-duration alert thresholds (default 5 min / 30 min). */
  exposureAlerts?: { warningAfterMs?: number; criticalAfterMs?: number };
  /** One of stateStore / store is required (same object if both are given). */
  stateStore?: StateStore;
  store?: StateStore;
  finality?: { confirmations: number };
  receiptTimeoutMs?: number;
  strictConfiguration?: boolean;
  /**
   * KeyRotationGuard installed on the Operator Safe (blueprints/03 key-rotation-guard.md): `deployArchitecture` returns
   * it. Unset only for a V1 Operator Safe without a guard (rotation enforced by the SDK only).
   */
  rotationGuard?: Address;
  onAlert?: (alert: Alert) => void;
  logger?: Logger;
}
