/**
 * SafeOneTimeKeyClient — every operation the Operator Safe performs also replaces its owner.
 *
 * Lifecycle: blueprints/01-pipeline-orchestration.md. Failure handling: blueprints/04-edge-cases.md.
 * What is SDK-enforced vs consensus-enforced: docs/THREAT_MODEL.md.
 */
import { randomUUID } from "node:crypto";
import { hostname } from "node:os";
import {
  createPublicClient,
  getAddress,
  http,
  parseEventLogs,
  size,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
} from "viem";
import { generatePrivateKey, privateKeyToAddress } from "viem/accounts";
import { rolesAbi, safeAbi } from "./abi.js";
import {
  adminFailure,
  adminStateUnchanged,
  checkPreparedAdminOperation,
  executeAdminOperation,
  findAdminExecution,
  prepareAdminOperation,
  recoverAdminSignatures,
  verifiedAdminResult,
} from "./admin.js";
import { SafeOneTimeKeyError, isSafeOneTimeKeyError } from "./errors.js";
import { buildExposureReport } from "./exposure.js";
import { isUsedByGuard } from "./guard.js";
import { activeKeyExposure, DEFAULT_EXPOSURE_ALERTS, escalates, exposureLevel, signedAtOf } from "./monitor.js";
import { checkPolicy, encodeRolesCall, revocationActions, ROLES_CONFIG_EVENTS } from "./roles.js";
import {
  buildBatchTransaction,
  encodeExecTransaction,
  encodeSwapOwner,
  onchainSafeTxHash,
  readSafeState,
  safeTxHash,
  simulateSafeTransaction,
  type InnerCall,
} from "./safe.js";
import { toEthereumSignature } from "./signature.js";
import { newKeyRecord, now, setOperationStatus, transitionKey } from "./state.js";
import { adminPayloadAad, operatorPayloadAad, redact, redactDeep } from "./vault.js";
import type {
  AdminExecutionResult,
  AdminOperationRecord,
  AdminOperationStatus,
  AdminTransactionRequest,
  Alert,
  Baseline,
  BuiltOperation,
  ConfigurationReport,
  SafeOneTimeKeyClientConfig,
  ExecutionResult,
  ExposureReport,
  FinancialCall,
  KeyContext,
  KeyRecord,
  KeyReference,
  Logger,
  OperationRecord,
  PayloadVault,
  PreparedAdminOperation,
  RecoverOptions,
  RecoveryResult,
  Relayer,
  SafeTransaction,
  SimulationReason,
  SimulationResult,
  StateStore,
  StatusReport,
  StoreState,
  TransactionPayload,
} from "./types.js";
import { PENDING_STATUSES } from "./types.js";
import { captureBaseline, verifyConfiguration, verifyExecution, type Deployment } from "./verify.js";

const silent: Logger = { info: () => {}, warn: () => {}, error: () => {} };
const MAX_SUBMISSIONS_PER_OPERATION = 3;

export class SafeOneTimeKeyClient {
  readonly publicClient: PublicClient;
  readonly deployment: Deployment;
  private readonly log: Logger;
  private readonly confirmations: number;
  private readonly receiptTimeoutMs: number;
  private readonly strict: boolean;
  private readonly store: StateStore;
  private readonly vault: PayloadVault;
  private readonly exposureAlerts: { warningAfterMs: number; criticalAfterMs: number };
  /** Calls queued or running under exclusive(): getStatus() escalates only when nothing is (01 "Exposure monitoring"). */
  private busy = 0;
  private readonly holder = `${hostname()}:${process.pid}:${randomUUID().slice(0, 8)}`;
  private mutex: Promise<unknown> = Promise.resolve();
  /** Results of operations settled during recovery, so execute() can report an operation recovery completed. */
  private readonly settled = new Map<string, ExecutionResult>();

  constructor(private readonly cfg: SafeOneTimeKeyClientConfig) {
    if (!cfg.publicClient && !cfg.rpcUrl) throw new SafeOneTimeKeyError("CONFIG_INVALID", "rpcUrl or publicClient required");
    if (size(cfg.roleKey) !== 32) throw new SafeOneTimeKeyError("CONFIG_INVALID", "roleKey must be bytes32");
    const store = cfg.stateStore ?? cfg.store;
    if (!store) throw new SafeOneTimeKeyError("CONFIG_INVALID", "stateStore required");
    if (cfg.stateStore && cfg.store && cfg.stateStore !== cfg.store) throw new SafeOneTimeKeyError("CONFIG_INVALID", "stateStore and store differ");
    this.store = store;
    if (!cfg.payloadVault) {
      throw new SafeOneTimeKeyError("CONFIG_INVALID", "payloadVault required: signed payloads are bearer authorizations and are stored only sealed (blueprints/01 rule 9)");
    }
    this.vault = cfg.payloadVault;
    this.exposureAlerts = { ...DEFAULT_EXPOSURE_ALERTS, ...cfg.exposureAlerts };
    if (this.exposureAlerts.criticalAfterMs < this.exposureAlerts.warningAfterMs) {
      throw new SafeOneTimeKeyError("CONFIG_INVALID", "exposureAlerts.criticalAfterMs must be ≥ warningAfterMs");
    }
    this.publicClient = cfg.publicClient ?? createPublicClient({ transport: http(cfg.rpcUrl, { retryCount: 3 }) });
    this.deployment = {
      chainId: cfg.chainId,
      treasurySafe: getAddress(cfg.treasurySafe),
      operatorSafe: getAddress(cfg.operatorSafe),
      zodiacRoles: getAddress(cfg.zodiacRoles),
      roleKey: cfg.roleKey,
      ...(cfg.rotationGuard ? { rotationGuard: getAddress(cfg.rotationGuard) } : {}),
    };
    // No signed payload in any log line (01 rule 9, 04 EC-45)
    const inner = cfg.logger ?? silent;
    this.log = {
      info: (m, f) => inner.info(redact(m), f && redactDeep(f)),
      warn: (m, f) => inner.warn(redact(m), f && redactDeep(f)),
      error: (m, f) => inner.error(redact(m), f && redactDeep(f)),
    };
    this.confirmations = cfg.finality?.confirmations ?? 2;
    this.receiptTimeoutMs = cfg.receiptTimeoutMs ?? 180_000;
    this.strict = cfg.strictConfiguration ?? true;
  }

  private get scope(): KeyContext {
    return { chainId: this.deployment.chainId, operatorSafe: this.deployment.operatorSafe };
  }

  /** In-process mutex + cross-process lock (04 EC-25/26). */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = async () => {
      const release = await this.store.lock(this.holder);
      try {
        return await fn();
      } finally {
        await release();
      }
    };
    this.busy += 1;
    const p = this.mutex.then(run, run).finally(() => void (this.busy -= 1));
    this.mutex = p.catch(() => undefined);
    return p;
  }

  // =================================================================== setup

  /**
   * Register the Operator Safe's current owner (generated by the configured KeyManager and never used to sign)
   * as the active key, and capture the configuration baseline.
   */
  initialize(initialKey: KeyReference): Promise<ConfigurationReport> {
    return this.exclusive(async () => {
      await this.assertChain();
      const address = getAddress(initialKey.address);
      if (getAddress(await this.cfg.keyManager.getAddress(initialKey.keyId)) !== address) {
        throw new SafeOneTimeKeyError("KEY_MISMATCH", "key manager address differs from the provided key reference");
      }
      const onchain = await readSafeState(this.publicClient, this.deployment.operatorSafe);
      if (onchain.owners.length !== 1 || onchain.owners[0] !== address || onchain.threshold !== 1n) {
        throw new SafeOneTimeKeyError("KEY_MISMATCH", `Operator Safe owners ${onchain.owners.join(",")} are not [${address}]`);
      }
      const state = await this.store.read();
      if (state.activeKeyId && state.activeKeyId !== initialKey.keyId) {
        throw new SafeOneTimeKeyError("CONFIG_INVALID", "state store already initialized with another key");
      }
      const baseline = await captureBaseline(this.publicClient, this.deployment);
      await this.store.update((s) => {
        if (!s.keys[initialKey.keyId]) {
          s.keys[initialKey.keyId] = newKeyRecord(initialKey.keyId, address, this.scope.chainId, this.scope.operatorSafe, "ACTIVE_UNEXPOSED", "initial owner");
        }
        s.activeKeyId = initialKey.keyId;
        s.baseline = baseline;
        s.expectedOperatorNonce ??= onchain.nonce;
      });
      const report = await this.verifyConfiguration();
      if (!report.ok) {
        throw new SafeOneTimeKeyError("CONFIG_INVALID", "configuration checks failed", { failed: report.checks.filter((c) => !c.ok) });
      }
      this.log.info("initialized", { operatorSafe: this.deployment.operatorSafe, owner: address });
      return report;
    });
  }

  /** Administrators accept the current Treasury/Roles configuration as the new baseline (after reviewing drift). */
  acceptConfiguration(): Promise<Baseline> {
    return this.exclusive(async () => {
      const baseline = await captureBaseline(this.publicClient, this.deployment);
      await this.store.update((s) => {
        s.baseline = baseline;
        if (s.halt?.code === "CONFIGURATION_DRIFT") delete s.halt;
      });
      return baseline;
    });
  }

  /**
   * Execute a Treasury administrative operation (prepared with `prepareAdminOperation`, signed by the owners it
   * replaces) under this client's lock, then re-capture the baseline at the inclusion block: the change is known and
   * verified, so it is not drift (blueprints/01). Runs while halted (revocation is an admin operation). Drift that
   * predates the operation, or a Roles configuration change by another transaction, is never folded into the baseline.
   */
  async executeAdminOperation(prepared: PreparedAdminOperation, signatures: Hex[]): Promise<AdminExecutionResult> {
    const relayer = this.requireRelayer("executeAdminOperation");
    return this.exclusive(async () => {
      await this.assertChain();
      if (getAddress(prepared.treasurySafe) !== getAddress(this.deployment.treasurySafe)) {
        throw new SafeOneTimeKeyError("CONFIG_INVALID", `prepared for Treasury ${prepared.treasurySafe}, client manages ${this.deployment.treasurySafe}`);
      }
      const result = await executeAdminOperation(this.publicClient, relayer, prepared, signatures, { receiptTimeoutMs: this.receiptTimeoutMs });
      // a builder record for the same hash (finalized, then executed through the relayer instead) is settled too
      if ((await this.store.read()).adminOperations?.some((a) => a.safeTxHash === prepared.safeTxHash && a.status !== "CONFIRMED")) {
        const receipt = await this.publicClient.getTransactionReceipt({ hash: result.txHash });
        await this.store.update((st) => this.confirmAdmin(st, this.adminRecord(st, prepared.safeTxHash), receipt));
      }
      await this.rebaselineAfterAdmin(result);
      return result;
    });
  }

  // =================================================================== administrative builder (01, 04 EC-47/48)

  /**
   * Check and plan a Treasury administrative operation that replaces every signing owner (gates A–D of
   * prepareAdminOperation), and record it. Returns what the owners review and sign (`safeTxHash`). Nothing is signed by
   * the SDK; runs while halted (revocation is an admin operation).
   */
  buildAdminTransaction(request: AdminTransactionRequest): Promise<PreparedAdminOperation> {
    return this.exclusive(async () => {
      await this.assertChain();
      await this.escalateExposure();
      await this.reconcileAdmin();
      const treasury = await readSafeState(this.publicClient, this.deployment.treasurySafe);
      const pending = ((await this.store.read()).adminOperations ?? []).filter(
        (a) => (a.status === "SIGNED" || a.status === "SUBMITTED") && a.prepared.safeTx.nonce === treasury.nonce,
      );
      let supersedes: Hex | undefined;
      if (pending.length) {
        // EC-47: only a rotation-only cancel that replaces every signer of the pending payload(s)
        const replaced = new Set(request.replacements.map((r) => getAddress(r.oldOwner)));
        const exposed = [...new Set(pending.flatMap((a) => a.signers ?? []))];
        if (request.calls.length > 0 || exposed.some((x) => !replaced.has(x))) {
          throw new SafeOneTimeKeyError(
            "OPERATION_PENDING",
            `admin operation ${pending[0]!.safeTxHash} is ${pending[0]!.status}: settleAdminTransaction(txHash) its submission, or cancel it with a rotation-only buildAdminTransaction({ calls: [] }) that replaces its signers (EC-47)`,
            { safeTxHash: pending[0]!.safeTxHash, status: pending[0]!.status, signers: exposed },
          );
        }
        supersedes = pending.at(-1)!.safeTxHash;
      }
      const prepared = await prepareAdminOperation(this.publicClient, { ...request, chainId: this.deployment.chainId, treasurySafe: this.deployment.treasurySafe });
      return this.store.update((st) => {
        st.adminOperations ??= [];
        for (const a of st.adminOperations) {
          if (a.status === "PREPARED" && a.prepared.safeTx.nonce === prepared.safeTx.nonce && a.safeTxHash !== prepared.safeTxHash) {
            setAdminStatus(a, "ABANDONED", "another admin operation was built at the same nonce before signatures were given (EC-47)");
          }
        }
        const existing = st.adminOperations.find((a) => a.safeTxHash === prepared.safeTxHash);
        if (existing && existing.status !== "ABANDONED") return existing.prepared; // the same operation, already recorded
        if (existing) {
          existing.prepared = prepared;
          setAdminStatus(existing, "PREPARED");
          return prepared;
        }
        const at = now();
        st.adminOperations.push({
          safeTxHash: prepared.safeTxHash,
          prepared,
          status: "PREPARED",
          submissions: [],
          submitAttempts: 0,
          ...(supersedes ? { supersedes } : {}),
          createdAt: at,
          updatedAt: at,
        });
        this.log.info("admin operation built", { safeTxHash: prepared.safeTxHash, nonce: prepared.safeTx.nonce, signers: prepared.signers, supersedes });
        return prepared;
      });
    });
  }

  /**
   * Check the owners' signatures for an operation built by buildAdminTransaction and return the payload to submit:
   * `{ to: Treasury, value: 0n, data }`. The signers are recorded as exposed and the payload is stored sealed.
   * Same signatures, same payload (idempotent).
   */
  finalizeAdminTransaction(prepared: PreparedAdminOperation, signatures: Hex[]): Promise<TransactionPayload> {
    return this.exclusive(async () => {
      await this.assertChain();
      const rec = ((await this.store.read()).adminOperations ?? []).find((a) => a.safeTxHash === prepared.safeTxHash);
      if (!rec) throw new SafeOneTimeKeyError("ADMIN_ROTATION_INVALID", `${prepared.safeTxHash} was not built by buildAdminTransaction`);
      if (rec.status === "CONFIRMED") {
        throw new SafeOneTimeKeyError("ADMIN_STATE_CHANGED", `already executed in ${rec.inclusion?.txHash}`, { safeTxHash: rec.safeTxHash, executedIn: rec.inclusion?.txHash });
      }
      if (rec.status === "SUPERSEDED" || rec.status === "ABANDONED") {
        throw new SafeOneTimeKeyError("ADMIN_STATE_CHANGED", `admin operation ${rec.safeTxHash} is ${rec.status}: build a new one`, { safeTxHash: rec.safeTxHash, status: rec.status });
      }
      const p = rec.prepared; // the stored operation is authoritative, not the caller's copy
      const safeTx = checkPreparedAdminOperation(p, this.deployment.chainId);
      const treasury = getAddress(p.treasurySafe);
      const current = await readSafeState(this.publicClient, treasury);
      const { signers, blob } = await recoverAdminSignatures(p, signatures, current.owners);
      // these owners signed: exposed from now on, whatever happens next (EC-43)
      await this.store.update((st) => {
        const r = this.adminRecord(st, p.safeTxHash);
        r.signers = [...new Set([...(r.signers ?? []), ...signers])];
        r.signedAt ??= now();
      });
      const done = await findAdminExecution(this.publicClient, treasury, p.safeTxHash, p.preparedAtBlock);
      if (done) {
        throw adminFailure("ADMIN_STATE_CHANGED", `already executed in ${done.transactionHash}: settleAdminTransaction(${done.transactionHash})`, p, signers, current.owners, {
          executedIn: done.transactionHash,
        });
      }
      if (!adminStateUnchanged(p, current)) {
        throw adminFailure("ADMIN_STATE_CHANGED", "Treasury nonce, owners or threshold changed since build: build a new operation that replaces the signers", p, signers, current.owners, {
          nonce: current.nonce,
          owners: current.owners,
          threshold: current.threshold,
        });
      }
      const data = encodeExecTransaction(safeTx, blob);
      const sealedPayload = await this.vault.seal(data, this.adminAad(p.safeTxHash));
      await this.store.update((st) => {
        const r = this.adminRecord(st, p.safeTxHash);
        r.sealedPayload = sealedPayload;
        if (r.status === "PREPARED") setAdminStatus(r, "SIGNED");
      });
      this.log.info("admin operation finalized", { safeTxHash: p.safeTxHash, signers });
      return { to: treasury, value: 0n, data };
    });
  }

  /**
   * Attribute a submitted admin transaction, wait for its receipt, verify the planned effect (owners replaced, nothing
   * else changed) and re-capture the operator baseline (01 rule 6). Idempotent per hash (EC-48).
   */
  settleAdminTransaction(txHash: Hex): Promise<AdminExecutionResult> {
    return this.exclusive(async () => {
      await this.assertChain();
      const treasury = this.deployment.treasurySafe;
      const records = (await this.store.read()).adminOperations ?? [];
      const done = records.find((a) => a.status === "CONFIRMED" && a.inclusion?.txHash === txHash);
      if (done) return verifiedAdminResult(this.publicClient, done.prepared, await this.publicClient.getTransactionReceipt({ hash: txHash }), false);
      const candidates = records.filter((a) => (a.status === "SIGNED" || a.status === "SUBMITTED") && a.sealedPayload);
      if (!candidates.length) throw new SafeOneTimeKeyError("UNKNOWN_TRANSACTION", `no admin payload is pending; ${txHash} settles nothing`, { txHash });
      const byInput = async (): Promise<AdminOperationRecord | undefined> => {
        const tx = await this.publicClient.getTransaction({ hash: txHash }).catch(() => undefined);
        if (!tx?.to || getAddress(tx.to) !== treasury) return undefined;
        let rec: AdminOperationRecord | undefined;
        for (const a of candidates) if ((await this.tryAdminPayloadOf(a))?.toLowerCase() === tx.input.toLowerCase()) rec = a;
        return rec;
      };
      let rec = await byInput();
      let receipt: TransactionReceipt | undefined;
      if (!rec) {
        receipt = await this.waitReceipt(txHash);
        rec = (await byInput()) ?? candidates.find((a) => this.executedBy(receipt!, treasury, a.safeTxHash));
        if (!rec) {
          throw new SafeOneTimeKeyError("UNKNOWN_TRANSACTION", `${txHash} is not a submission of a pending admin operation`, {
            txHash,
            receiptStatus: receipt.status,
            pending: candidates.map((a) => a.safeTxHash),
          });
        }
      }
      const hash = rec.safeTxHash;
      await this.store.update((st) => {
        const r = this.adminRecord(st, hash);
        if (r.submissions.some((x) => x.txHash === txHash)) return;
        r.submissions.push({ txHash, at: now(), relayer: "external" });
        r.submitAttempts += 1;
        if (r.status === "SIGNED") setAdminStatus(r, "SUBMITTED");
      });
      receipt ??= await this.waitReceipt(txHash);
      return this.settleAdminReceipt(hash, receipt);
    });
  }

  private async settleAdminReceipt(hash: Hex, receipt: TransactionReceipt): Promise<AdminExecutionResult> {
    const rec = this.adminRecord(await this.store.read(), hash);
    const p = rec.prepared;
    if (receipt.status !== "success" || !this.executedBy(receipt, this.deployment.treasurySafe, hash)) {
      await this.store.update((st) => {
        const r = this.adminRecord(st, hash);
        if (receipt.status !== "success") r.revertedTxHash = receipt.transactionHash;
        setAdminStatus(r, "SIGNED", `not executed in ${receipt.transactionHash}`);
      });
      const owners = (await readSafeState(this.publicClient, this.deployment.treasurySafe)).owners;
      throw adminFailure(
        "EXECUTION_FAILED",
        `transaction ${receipt.transactionHash} ${receipt.status === "success" ? "did not execute the admin operation" : "reverted"}; owners unchanged: submit the payload again (finalizeAdminTransaction returns it) or cancel (EC-48)`,
        p,
        rec.signers ?? [],
        owners,
        { txHash: receipt.transactionHash },
      );
    }
    const result = await verifiedAdminResult(this.publicClient, p, receipt, false);
    await this.store.update((st) => this.confirmAdmin(st, this.adminRecord(st, hash), receipt));
    this.log.info("admin operation settled", { safeTxHash: hash, txHash: result.txHash, rotated: result.rotated.length });
    await this.rebaselineAfterAdmin(result);
    return result;
  }

  private confirmAdmin(st: StoreState, r: AdminOperationRecord, receipt: TransactionReceipt): void {
    r.inclusion = { txHash: receipt.transactionHash, blockNumber: receipt.blockNumber, blockHash: receipt.blockHash };
    setAdminStatus(r, "CONFIRMED");
    for (const other of st.adminOperations ?? []) {
      // the nonce is consumed: every other pending admin operation at it can never execute
      if (other !== r && other.prepared.safeTx.nonce === r.prepared.safeTx.nonce && ["PREPARED", "SIGNED", "SUBMITTED"].includes(other.status)) {
        setAdminStatus(other, "SUPERSEDED", `Treasury nonce consumed by ${r.safeTxHash}`);
      }
    }
  }

  /** Stored admin operations whose Treasury nonce was consumed: executed → settled; otherwise SUPERSEDED (EC-47). */
  private async reconcileAdmin(): Promise<void> {
    const records = ((await this.store.read()).adminOperations ?? []).filter((a) => ["PREPARED", "SIGNED", "SUBMITTED"].includes(a.status));
    if (!records.length) return;
    const nonce = (await readSafeState(this.publicClient, this.deployment.treasurySafe)).nonce;
    for (const a of records.filter((x) => x.prepared.safeTx.nonce < nonce)) {
      const receipt = await findAdminExecution(this.publicClient, this.deployment.treasurySafe, a.safeTxHash, a.prepared.preparedAtBlock);
      if (receipt) {
        await this.settleAdminReceipt(a.safeTxHash, receipt).catch((e) => this.log.error("admin reconciliation: verification failed", { safeTxHash: a.safeTxHash, error: (e as Error).message }));
        continue;
      }
      await this.store.update((st) => {
        const r = this.adminRecord(st, a.safeTxHash);
        if (["PREPARED", "SIGNED", "SUBMITTED"].includes(r.status)) setAdminStatus(r, "SUPERSEDED", "Treasury nonce consumed by another transaction");
      });
    }
  }

  /**
   * After a verified admin operation: re-capture the baseline at its inclusion block unless the configuration had
   * drifted before that block, another transaction changed the Roles configuration in it, or it had already executed.
   */
  private async rebaselineAfterAdmin(result: AdminExecutionResult): Promise<void> {
    const s = await this.store.read();
    if (!s.baseline || s.baseline.capturedAtBlock >= result.blockNumber) return; // never move the baseline backwards
    const BASELINE_CHECKS = ["treasury-owners-unchanged", "treasury-threshold-unchanged", "treasury-modules-unchanged", "treasury-guard-unchanged", "roles-owner-unchanged", "roles-config-unchanged"];
    const before = await verifyConfiguration(this.publicClient, this.deployment, { baseline: s.baseline, atBlock: result.blockNumber - 1n });
    const priorDrift = before.checks.filter((c) => BASELINE_CHECKS.includes(c.id) && !c.ok);
    const foreign = (await this.publicClient.getLogs({ address: this.deployment.zodiacRoles, fromBlock: result.blockNumber, toBlock: result.blockNumber })).filter(
      (l) => ROLES_CONFIG_EVENTS.some((e) => e.topic === l.topics[0]) && l.transactionHash !== result.txHash,
    );
    if (priorDrift.length || foreign.length || result.alreadyExecuted) {
      this.log.warn("admin operation executed; baseline NOT updated (review, then acceptConfiguration)", {
        txHash: result.txHash,
        priorDrift: priorDrift.map((c) => c.id),
        foreignRolesEvents: foreign.length,
        alreadyExecuted: result.alreadyExecuted,
      });
      return;
    }
    const baseline = await captureBaseline(this.publicClient, this.deployment, result.blockNumber);
    await this.store.update((st) => {
      st.baseline = baseline;
    });
    this.log.info("admin operation executed; baseline updated", { txHash: result.txHash, rotated: result.rotated.length });
  }

  // =================================================================== build → submit → settle (blueprints/01)

  /**
   * Check, sign and return the payload for one financial call executed by the Treasury through Roles, with the
   * Operator Safe owner rotated in the same transaction. Nothing is submitted: send `payload` with any signer or
   * relayer, then call `settle(txHash)`.
   */
  buildTransaction(call: FinancialCall): Promise<BuiltOperation> {
    return this.buildBatch([call]);
  }

  /** As buildTransaction, for several calls executed atomically with one rotation. */
  async buildBatch(calls: FinancialCall[]): Promise<BuiltOperation> {
    if (calls.length === 0) throw new SafeOneTimeKeyError("CONFIG_INVALID", "buildBatch needs at least one call; use buildRotation()");
    return this.exclusive(() => this.build("execute", calls.map(normalizeCall)));
  }

  /** Rotation without a financial operation. */
  buildRotation(): Promise<BuiltOperation> {
    return this.exclusive(() => this.build("rotate", []));
  }

  /**
   * Attribute a submitted transaction to the pending operation, wait for its receipt, verify the execution and
   * update key state. Idempotent per hash (04 EC-38…EC-42).
   */
  settle(txHash: Hex): Promise<ExecutionResult> {
    return this.exclusive(async () => {
      await this.assertChain();
      await this.escalateExposure();
      const s = await this.store.read();
      if (s.halt?.code === "COMPROMISE_SUSPECTED") throw new SafeOneTimeKeyError("HALTED", `${s.halt.code}: ${s.halt.reason}`);
      const done = s.operations.find((o) => o.inclusion?.txHash === txHash && (o.status === "CONFIRMED" || o.status === "FINALIZED"));
      if (done) return this.settled.get(done.id) ?? (await this.resultFromChain(done));
      const candidates = s.operations.filter((o) => (o.status === "SIGNED" || o.status === "SUBMITTED") && o.sealedPayload);
      const adminHint = (s.adminOperations ?? []).some((a) => a.status === "SIGNED" || a.status === "SUBMITTED") ? " (Treasury admin transactions settle with settleAdminTransaction)" : "";
      if (!candidates.length) throw new SafeOneTimeKeyError("UNKNOWN_TRANSACTION", `no signed operation is pending; ${txHash} settles nothing${adminHint}`, { txHash });
      const byInput = async (): Promise<OperationRecord | undefined> => {
        const tx = await this.publicClient.getTransaction({ hash: txHash }).catch(() => undefined);
        if (!tx?.to || getAddress(tx.to) !== this.deployment.operatorSafe) return undefined;
        let op: OperationRecord | undefined;
        for (const o of candidates) if ((await this.tryPayloadOf(o))?.toLowerCase() === tx.input.toLowerCase()) op = o;
        if (op && tx.value > 0n) {
          this.log.warn("payload submitted with a non-zero value; the ETH stays in the Operator Safe (EC-39)", { operation: op.id, txHash, value: tx.value.toString() });
        }
        return op;
      };
      let op = await byInput();
      if (op) {
        await this.recordSubmission(op.id, txHash);
        return this.awaitAndSettle(op.id, txHash);
      }
      // Not (yet) visible to this RPC, or wrapped by the submitter's infrastructure (EC-40): decide from the receipt
      const receipt = await this.waitReceipt(txHash);
      op = (await byInput()) ?? candidates.find((o) => this.executedIn(receipt, o.safeTxHash));
      if (!op) {
        throw new SafeOneTimeKeyError("UNKNOWN_TRANSACTION", `${txHash} is not a submission of a pending operation${adminHint}`, {
          txHash,
          receiptStatus: receipt.status,
          pending: candidates.map((o) => o.id),
        });
      }
      await this.recordSubmission(op.id, txHash);
      return this.settleReceipt(op.id, receipt);
    });
  }

  /**
   * Reconcile pending operations with the chain (04 EC-11…24, EC-36…42) and clear recoverable halts. With a relayer,
   * any submission recovery needs is made and settled here. Without one, recovery stops at the first payload that must
   * be submitted and returns it in `submit`: send it, then `settle(txHash)`.
   */
  recover(options: RecoverOptions = {}): Promise<RecoveryResult> {
    return this.exclusive(async () => {
      await this.assertChain();
      await this.escalateExposure();
      const known = new Set(this.settled.keys());
      // Never refused for attempt counts (01 "Retries"): counters stay as they are; only the halt is cleared
      await this.store.update((s) => {
        if (s.halt && (s.halt.code === "RECOVERY_FAILED" || s.halt.code === "EXPOSED_KEY_AUTHORIZED")) delete s.halt;
      });
      const awaiting = await this.reconcile(options);
      await this.finalizePending();
      return {
        settled: [...this.settled].filter(([id]) => !known.has(id)).map(([, r]) => r),
        ...(awaiting ? { submit: await this.built(awaiting) } : {}),
        status: await this.status(),
      };
    });
  }

  /** Convenience: build + Relayer.submit + settle for one call (relayer required). */
  execute(call: FinancialCall): Promise<ExecutionResult> {
    return this.executeBatch([call]);
  }

  /** Convenience: build + Relayer.submit + settle (relayer required). */
  async executeBatch(calls: FinancialCall[]): Promise<ExecutionResult> {
    if (calls.length === 0) throw new SafeOneTimeKeyError("CONFIG_INVALID", "executeBatch needs at least one call; use rotateKey()");
    this.requireRelayer("executeBatch");
    return this.exclusive(() => this.runOperation("execute", calls.map(normalizeCall)));
  }

  /** Convenience: rotation without a financial operation, submitted by the relayer. */
  async rotateKey(): Promise<ExecutionResult> {
    this.requireRelayer("rotateKey");
    return this.exclusive(() => this.runOperation("rotate", []));
  }

  /** Policy check + whole-batch simulation against a throwaway successor address. Signs nothing. */
  async simulate(calls: FinancialCall | FinancialCall[]): Promise<SimulationResult> {
    const list = (Array.isArray(calls) ? calls : [calls]).map(normalizeCall);
    for (const [i, call] of list.entries()) {
      const r = await checkPolicy(this.publicClient, this.deployment.zodiacRoles, this.deployment.roleKey, this.deployment.operatorSafe, call);
      if (!r.ok) return { ok: false, failedCallIndex: i, reason: r.reason };
    }
    const onchain = await readSafeState(this.publicClient, this.deployment.operatorSafe);
    const owner = onchain.owners[0];
    if (!owner) throw new SafeOneTimeKeyError("CONFIG_INVALID", "Operator Safe has no owner");
    const throwaway = privateKeyToAddress(generatePrivateKey());
    const inner = this.innerCalls(list, owner, throwaway);
    return this.simulateInner(list, inner, buildBatchTransaction(inner, onchain.nonce));
  }

  /** `(await recover()).status`, kept for existing callers. */
  async recoverPendingRotation(): Promise<StatusReport> {
    return (await this.recover()).status;
  }

  /** Retire keys whose removal has reached finality (also runs at the start of every operation). */
  finalize(): Promise<void> {
    return this.exclusive(async () => {
      await this.escalateExposure();
      await this.finalizePending();
    });
  }

  async verifyConfiguration(): Promise<ConfigurationReport> {
    const s = await this.store.read();
    const active = s.activeKeyId ? s.keys[s.activeKeyId] : undefined;
    return verifyConfiguration(this.publicClient, this.deployment, {
      ...(s.baseline ? { baseline: s.baseline } : {}),
      ...(active ? { expectedOwner: active.address } : {}),
    });
  }

  /**
   * Status, and the monitoring tick: raises due exposure alerts (01 "Exposure monitoring") when it can take the lock
   * without waiting; otherwise read-only (the holder escalates). Call it on a schedule.
   */
  async getStatus(): Promise<StatusReport> {
    if (this.busy === 0) {
      try {
        return await this.exclusive(async () => {
          await this.escalateExposure();
          return this.status();
        });
      } catch (e) {
        if (!isSafeOneTimeKeyError(e, "LOCKED")) throw e;
      }
    }
    return this.status();
  }

  private async status(): Promise<StatusReport> {
    const [s, onchain] = await Promise.all([this.store.read(), readSafeState(this.publicClient, this.deployment.operatorSafe)]);
    const active = s.activeKeyId ? s.keys[s.activeKeyId] : undefined;
    const nowMs = Date.now();
    const exposure = activeKeyExposure(s, nowMs);
    return {
      chainId: this.deployment.chainId,
      operatorSafe: this.deployment.operatorSafe,
      onchain: { owners: onchain.owners, threshold: onchain.threshold, nonce: onchain.nonce },
      ...(active ? { activeKey: { keyId: active.keyId, address: active.address, state: active.state } } : {}),
      pendingOperations: s.operations
        .filter((o) => PENDING_STATUSES.includes(o.status))
        .map((o) => {
          const signedAt = signedAtOf(s, o);
          return {
            id: o.id,
            kind: o.kind,
            status: o.status,
            nonce: o.safeTx.nonce,
            ...(signedAt ? { signedAt } : {}),
            submitAttempts: o.submitAttempts,
            recoveryAttempts: o.recoveryAttempts ?? 0,
            ...(o.supersedes ? { supersedes: o.supersedes } : {}),
          };
        }),
      ...(exposure
        ? {
            exposure: {
              address: exposure.key.address,
              state: exposure.key.state,
              since: exposure.since,
              exposedForMs: exposure.exposedForMs,
              ...(exposure.key.exposureAlert ? { alertLevel: exposure.key.exposureAlert.level } : {}),
            },
          }
        : {}),
      pendingAdminOperations: (s.adminOperations ?? [])
        .filter((a) => a.status === "PREPARED" || a.status === "SIGNED" || a.status === "SUBMITTED")
        .map((a) => ({
          safeTxHash: a.safeTxHash,
          status: a.status,
          nonce: a.prepared.safeTx.nonce,
          signers: a.signers ?? [],
          ...(a.signedAt ? { signedAt: a.signedAt, exposedForMs: Math.max(0, nowMs - Date.parse(a.signedAt)) } : {}),
          submitAttempts: a.submitAttempts,
          ...(a.exposureAlert ? { alertLevel: a.exposureAlert.level } : {}),
        })),
      halted: Boolean(s.halt),
      ...(s.halt ? { haltReason: `${s.halt.code}: ${s.halt.reason}` } : {}),
    };
  }

  async getExposureReport(opts: { treasuryScanFromBlock?: bigint } = {}): Promise<ExposureReport> {
    return buildExposureReport(this.publicClient, this.deployment, await this.store.read(), opts.treasuryScanFromBlock);
  }

  // =================================================================== core

  private innerCalls(calls: FinancialCall[], owner: Address, successor: Address): InnerCall[] {
    return [
      ...calls.map((c) => encodeRolesCall(this.deployment.zodiacRoles, this.deployment.roleKey, c)),
      encodeSwapOwner(this.deployment.operatorSafe, owner, successor),
    ];
  }

  /** build*: gates, successor, simulation, signature; returns the payload. Never submits, never re-broadcasts. */
  private async build(kind: "execute" | "rotate", calls: FinancialCall[]): Promise<BuiltOperation> {
    await this.assertChain();
    await this.escalateExposure();
    await this.finalizePending();
    const s = await this.store.read();
    if (s.halt) throw new SafeOneTimeKeyError("HALTED", `${s.halt.code}: ${s.halt.reason}`);
    // EC-16: a PREPARED operation was never signed (crash before signing); nothing was disclosed
    for (const o of s.operations.filter((x) => x.status === "PREPARED")) await this.abandon(o.id, "abandoned: never signed (EC-16)");
    const pending = s.operations.find((o) => o.status === "SIGNED" || o.status === "SUBMITTED");
    if (pending) {
      throw new SafeOneTimeKeyError(
        "OPERATION_PENDING",
        `operation ${pending.id} is ${pending.status}: settle(txHash) its submission, or recover() (EC-36)`,
        { operationId: pending.id, status: pending.status },
      );
    }
    const { opId, simulatedGas } = await this.prepareAndSign(kind, calls);
    return this.built(opId, simulatedGas);
  }

  /** execute*: reconcile with the relayer, build, submit, settle; immediate recovery on failure (EC-11/13). */
  private async runOperation(kind: "execute" | "rotate", calls: FinancialCall[]): Promise<ExecutionResult> {
    await this.assertChain();
    await this.escalateExposure();
    await this.reconcile();
    await this.finalizePending();
    const { opId } = await this.prepareAndSign(kind, calls);
    try {
      return await this.submitAndSettle(opId);
    } catch (e) {
      // EC-11/13: don't leave an exposed key authorized until the next call
      if (isSafeOneTimeKeyError(e, "EXECUTION_FAILED") || isSafeOneTimeKeyError(e, "SUBMISSION_FAILED")) {
        await this.reconcile().catch((r) => this.log.error("immediate recovery failed", { error: (r as Error).message }));
        // identical bytes re-broadcast by recovery: the operation did execute (exactly once, same nonce)
        const recovered = this.settled.get(opId);
        if (recovered) return recovered;
      }
      throw e;
    }
  }

  /** Gates 1–4, successor, signature (blueprints/01). Returns the SIGNED operation's id. */
  private async prepareAndSign(kind: "execute" | "rotate", calls: FinancialCall[]): Promise<{ opId: string; simulatedGas?: bigint }> {
    const state = await this.store.read();
    if (state.halt) throw new SafeOneTimeKeyError("HALTED", `${state.halt.code}: ${state.halt.reason}`);
    const active = this.activeKey(state);
    if (active.state === "EXPOSED_AUTHORIZED") {
      throw new SafeOneTimeKeyError("RECOVERY_REQUIRED", `active key ${active.address} signed an operation that did not execute; call recover()`);
    }
    if (active.state !== "ACTIVE_UNEXPOSED") {
      throw new SafeOneTimeKeyError("HALTED", `active key ${active.address} is ${active.state}`);
    }

    // Gate 1: the chain agrees with our records
    const onchain = await readSafeState(this.publicClient, this.deployment.operatorSafe);
    if (onchain.owners.length !== 1 || onchain.owners[0] !== active.address || onchain.threshold !== 1n) {
      await this.markCompromised(`Operator Safe owners ${onchain.owners.join(",")} (threshold ${onchain.threshold}) do not match active key ${active.address}`);
      throw new SafeOneTimeKeyError("HALTED", "on-chain owner does not match the active key (EC-5)");
    }
    if (state.expectedOperatorNonce !== undefined && onchain.nonce !== state.expectedOperatorNonce) {
      await this.markCompromised(
        `Operator Safe nonce ${onchain.nonce} != expected ${state.expectedOperatorNonce}: the active key signed outside the SDK`,
      );
      throw new SafeOneTimeKeyError("HALTED", "Operator Safe nonce advanced outside the SDK (EC-29)");
    }

    // Gate 2: configuration invariants
    const report = await this.verifyConfiguration();
    if (!report.ok) {
      const failed = report.checks.filter((c) => !c.ok);
      if (this.strict) {
        await this.halt("CONFIGURATION_DRIFT", "warning", "configuration checks failed", { failed });
        throw new SafeOneTimeKeyError("HALTED", "configuration checks failed (EC-8)", { failed });
      }
      this.log.warn("configuration checks failed (non-strict mode)", { failed });
    }

    // Gate 3: the Zodiac policy allows every call (nothing generated or signed otherwise)
    for (const [i, call] of calls.entries()) {
      const r = await checkPolicy(this.publicClient, this.deployment.zodiacRoles, this.deployment.roleKey, this.deployment.operatorSafe, call);
      if (!r.ok) throw new SafeOneTimeKeyError("POLICY_VIOLATION", `call ${i} rejected by the Zodiac policy`, { callIndex: i, reason: r.reason });
    }

    // Successor: generated and durably persisted before anything is built or signed
    const successor = await this.newSuccessor();
    const createdAtBlock = await this.publicClient.getBlockNumber({ cacheTime: 0 });
    const inner = this.innerCalls(calls, active.address, successor.address);
    const safeTx = buildBatchTransaction(inner, onchain.nonce);
    const hash = safeTxHash(this.deployment.chainId, this.deployment.operatorSafe, safeTx);
    const op = this.newOperation(kind, calls, active.keyId, successor.keyId, safeTx, hash, createdAtBlock);
    await this.store.update((s) => void s.operations.push(op));

    // Gate 4: whole-batch simulation (no signature) and hash cross-check
    let simulatedGas: bigint | undefined;
    try {
      const sim = await this.simulateInner(calls, inner, safeTx);
      simulatedGas = sim.gasUsed;
      if (!sim.ok) {
        throw new SafeOneTimeKeyError("SIMULATION_FAILED", `batch would fail at call ${sim.failedCallIndex ?? "?"}`, { ...sim });
      }
      const onchainHash = await onchainSafeTxHash(this.publicClient, this.deployment.operatorSafe, safeTx);
      if (onchainHash !== hash) {
        throw new SafeOneTimeKeyError("HASH_MISMATCH", "local EIP-712 hash differs from Safe.getTransactionHash", { local: hash, onchain: onchainHash });
      }
    } catch (e) {
      await this.abandon(op.id, (e as Error).message);
      throw e;
    }

    await this.signOperation(op.id);
    return simulatedGas === undefined ? { opId: op.id } : { opId: op.id, simulatedGas };
  }

  /** The payload of a SIGNED operation: exactly { to, value, data } (01 rule 7). */
  private async built(opId: string, simulatedGas?: bigint): Promise<BuiltOperation> {
    const s = await this.store.read();
    const op = this.operation(s, opId);
    return {
      payload: { to: this.deployment.operatorSafe, value: 0n, data: await this.payloadOf(op) },
      operationId: op.id,
      kind: op.kind,
      safeTxHash: op.safeTxHash,
      operatorNonce: op.safeTx.nonce,
      signer: s.keys[op.signerKeyId]!.address,
      successor: s.keys[op.successorKeyId]!.address,
      ...(simulatedGas !== undefined ? { simulatedGas } : {}),
      ...(op.supersedes ? { supersedes: op.supersedes } : {}),
    };
  }

  /** Sign an operation with its signer key and persist signature + exact calldata before broadcasting. */
  private async signOperation(opId: string): Promise<void> {
    const s = await this.store.read();
    const op = this.operation(s, opId);
    const signer = s.keys[op.signerKeyId]!;
    let raw: Hex;
    try {
      raw = await this.cfg.keyManager.signDigest(signer.keyId, op.safeTxHash);
    } catch (e) {
      // EC-9: nothing was produced, nothing disclosed
      if (op.kind !== "recovery") await this.abandon(op.id, `signing failed: ${(e as Error).message}`);
      throw new SafeOneTimeKeyError("SIGNING_FAILED", (e as Error).message);
    }
    let signature: Hex;
    try {
      signature = await toEthereumSignature(op.safeTxHash, raw, signer.address);
    } catch (e) {
      // EC-10: the provider produced *a* signature; treat the signing key as exposed
      await this.store.update((st) => {
        const k = st.keys[signer.keyId]!;
        if (k.state !== "EXPOSED_AUTHORIZED") {
          transitionKey(k, "SIGNATURE_CREATED", "key manager returned an invalid signature");
          transitionKey(k, "EXPOSED_AUTHORIZED");
        }
      });
      if (op.kind !== "recovery") await this.abandon(op.id, `invalid signature: ${(e as Error).message}`);
      await this.alert("warning", "EXPOSED_KEY_AUTHORIZED", "key manager returned an invalid signature; key treated as exposed", { key: signer.address });
      throw new SafeOneTimeKeyError("SIGNATURE_INVALID", (e as Error).message);
    }
    // Sealed before it is persisted, returned or broadcast (01 rules 3 and 9)
    const sealedPayload = await this.vault.seal(encodeExecTransaction(op.safeTx, signature), this.operatorAad(op));
    await this.store.update((st) => {
      const k = st.keys[signer.keyId]!;
      transitionKey(k, "SIGNATURE_CREATED", `operation ${op.id}`);
      k.signatures.push({ operationId: op.id, safeTxHash: op.safeTxHash, nonce: op.safeTx.nonce, at: now() });
      const o = this.operation(st, op.id);
      o.sealedPayload = sealedPayload;
      setOperationStatus(o, "SIGNED");
    });
    this.log.info("signed", { operation: op.id, signer: signer.address, safeTxHash: op.safeTxHash, nonce: op.safeTx.nonce.toString() });
  }

  private async submitAndSettle(opId: string): Promise<ExecutionResult> {
    const relayer = this.requireRelayer("submission");
    const s = await this.store.read();
    const op = this.operation(s, opId);
    const data = await this.payloadOf(op);
    let txHash: Hex;
    await this.store.update((st) => void (this.operation(st, opId).submitAttempts += 1));
    try {
      txHash = await relayer.submit({ to: this.deployment.operatorSafe, data });
    } catch (e) {
      await this.store.update((st) => {
        const k = st.keys[op.signerKeyId]!;
        if (k.state !== "EXPOSED_AUTHORIZED") transitionKey(k, "EXPOSED_AUTHORIZED", "submission failed");
      });
      await this.alert("warning", "EXPOSED_KEY_AUTHORIZED", "submission failed after signing; key exposed and still authorized", {
        operation: opId,
        error: (e as Error).message,
      });
      throw new SafeOneTimeKeyError("SUBMISSION_FAILED", (e as Error).message, { operation: opId });
    }
    await this.store.update((st) => {
      const o = this.operation(st, opId);
      o.submissions.push({ txHash, at: now(), relayer: relayer.id });
      setOperationStatus(o, "SUBMITTED");
      transitionKey(st.keys[o.signerKeyId]!, "SUBMITTED", txHash);
    });
    this.log.info("submitted", { operation: opId, txHash });
    return this.awaitAndSettle(opId, txHash);
  }

  private async awaitAndSettle(opId: string, txHash: Hex): Promise<ExecutionResult> {
    return this.settleReceipt(opId, await this.waitReceipt(txHash, opId));
  }

  private async waitReceipt(txHash: Hex, opId?: string): Promise<TransactionReceipt> {
    try {
      return await this.publicClient.waitForTransactionReceipt({ hash: txHash, timeout: this.receiptTimeoutMs });
    } catch (e) {
      if ((e as Error).name === "WaitForTransactionReceiptTimeoutError") {
        throw new SafeOneTimeKeyError("RECEIPT_TIMEOUT", `no receipt for ${txHash}; call settle(txHash) again or recover() (EC-42)`, {
          txHash,
          ...(opId ? { operation: opId } : {}),
        });
      }
      throw e; // EC-15: state is persisted; recovery reconciles
    }
  }

  /** A submission observed by settle(): recorded before the receipt wait, so recovery knows the hash. */
  private async recordSubmission(opId: string, txHash: Hex): Promise<void> {
    await this.store.update((st) => {
      const o = this.operation(st, opId);
      if (o.submissions.some((x) => x.txHash === txHash)) return;
      o.submissions.push({ txHash, at: now(), relayer: "external" });
      o.submitAttempts += 1;
      setOperationStatus(o, "SUBMITTED");
      const k = st.keys[o.signerKeyId]!;
      if (k.state === "SIGNATURE_CREATED" || k.state === "EXPOSED_AUTHORIZED") transitionKey(k, "SUBMITTED", txHash);
    });
    this.log.info("submission observed", { operation: opId, txHash });
  }

  private executedIn(receipt: TransactionReceipt, hash: Hex): boolean {
    return this.executedBy(receipt, this.deployment.operatorSafe, hash);
  }

  private async preState(block: bigint) {
    return {
      treasury: await readSafeState(this.publicClient, this.deployment.treasurySafe, block - 1n),
      rolesOwner: getAddress(
        await this.publicClient.readContract({ address: this.deployment.zodiacRoles, abi: rolesAbi, functionName: "owner", blockNumber: block - 1n }),
      ),
    };
  }

  /** settle() of an already settled hash after a restart: the result recomputed from the receipt (reads at fixed blocks). */
  private async resultFromChain(op: OperationRecord): Promise<ExecutionResult> {
    const s = await this.store.read();
    const receipt = await this.publicClient.getTransactionReceipt({ hash: op.inclusion!.txHash });
    const signer = s.keys[op.signerKeyId]!.address;
    const successor = s.keys[op.successorKeyId]!.address;
    const checks = await verifyExecution(this.publicClient, this.deployment, op, receipt, signer, successor, await this.preState(receipt.blockNumber));
    const result: ExecutionResult = {
      operationId: op.id,
      txHash: receipt.transactionHash,
      blockNumber: receipt.blockNumber,
      safeTxHash: op.safeTxHash,
      previousOwner: signer,
      newOwner: successor,
      gasUsed: receipt.gasUsed,
      checks,
    };
    this.settled.set(op.id, result);
    return result;
  }

  /** Decide the outcome of an operation from a receipt, by Safe events and post-state (never by status alone). */
  private async settleReceipt(opId: string, receipt: TransactionReceipt): Promise<ExecutionResult> {
    const s = await this.store.read();
    const op = this.operation(s, opId);
    const signer = s.keys[op.signerKeyId]!;
    const successor = s.keys[op.successorKeyId]!;

    if (receipt.status !== "success") {
      // EC-13: signed, disclosed, not executed; the signed bytes stay valid until the nonce is consumed
      await this.store.update((st) => {
        const k = st.keys[signer.keyId]!;
        if (k.state !== "EXPOSED_AUTHORIZED") transitionKey(k, "EXPOSED_AUTHORIZED", `reverted in ${receipt.transactionHash}`);
        const o = this.operation(st, opId);
        o.revertedTxHash = receipt.transactionHash;
        setOperationStatus(o, "SIGNED", `reverted in ${receipt.transactionHash}`);
      });
      await this.alert("warning", "EXPOSED_KEY_AUTHORIZED", "operation reverted; key exposed and still authorized until recovery", {
        operation: opId,
        txHash: receipt.transactionHash,
      });
      throw new SafeOneTimeKeyError("EXECUTION_FAILED", `transaction ${receipt.transactionHash} reverted; key exposed and still authorized: recover()`, {
        operation: opId,
        txHash: receipt.transactionHash,
      });
    }

    if (!this.executedIn(receipt, op.safeTxHash)) {
      // EC-20: receipt success but our Safe transaction did not execute
      const post = await readSafeState(this.publicClient, this.deployment.operatorSafe);
      if (post.owners.length === 1 && post.owners[0] === signer.address) {
        await this.store.update((st) => {
          const k = st.keys[signer.keyId]!;
          if (k.state !== "EXPOSED_AUTHORIZED") transitionKey(k, "EXPOSED_AUTHORIZED", "ExecutionSuccess missing");
          this.fail(st, opId, `no ExecutionSuccess in ${receipt.transactionHash}`);
        });
        await this.alert("critical", "EXPOSED_KEY_AUTHORIZED", "receipt succeeded but the Safe transaction did not execute", {
          operation: opId,
          txHash: receipt.transactionHash,
        });
        throw new SafeOneTimeKeyError("EXECUTION_FAILED", "Safe reported no ExecutionSuccess for this operation", { operation: opId });
      }
      await this.markCompromised(`unexpected Operator Safe owners after ${receipt.transactionHash}: ${post.owners.join(",")}`);
      throw new SafeOneTimeKeyError("HALTED", "unexpected Operator Safe owners (EC-21)");
    }

    const pre = await this.preState(receipt.blockNumber);
    const checks = await verifyExecution(this.publicClient, this.deployment, op, receipt, signer.address, successor.address, pre);
    const ownerOk = checks.find((c) => c.id === "operator-owner-is-successor")?.ok ?? false;
    if (!ownerOk) {
      await this.markCompromised(`Operator Safe owner after ${receipt.transactionHash} is not the successor`);
      throw new SafeOneTimeKeyError("HALTED", "owner after execution is not the successor (EC-21)", { checks });
    }

    await this.store.update((st) => {
      const o = this.operation(st, opId);
      o.inclusion = { txHash: receipt.transactionHash, blockNumber: receipt.blockNumber, blockHash: receipt.blockHash };
      setOperationStatus(o, "CONFIRMED");
      transitionKey(st.keys[o.signerKeyId]!, "CONFIRMED", receipt.transactionHash);
      transitionKey(st.keys[o.successorKeyId]!, "ACTIVE_UNEXPOSED", receipt.transactionHash);
      st.activeKeyId = o.successorKeyId;
      st.expectedOperatorNonce = o.safeTx.nonce + 1n;
      if (o.supersedes) {
        const orig = st.operations.find((x) => x.id === o.supersedes);
        if (orig && (PENDING_STATUSES.includes(orig.status) || orig.status === "FAILED")) {
          setOperationStatus(orig, "SUPERSEDED", `nonce consumed by recovery ${o.id}`);
        }
      }
    });
    this.log.info("confirmed", { operation: opId, txHash: receipt.transactionHash, newOwner: successor.address });

    const failed = checks.filter((c) => !c.ok);
    if (failed.length) {
      await this.halt("CONFIGURATION_DRIFT", "critical", "post-execution verification failed", { operation: opId, failed });
      throw new SafeOneTimeKeyError("VERIFICATION_FAILED", "post-execution verification failed (EC-22/23)", { failed });
    }
    const result: ExecutionResult = {
      operationId: opId,
      txHash: receipt.transactionHash,
      blockNumber: receipt.blockNumber,
      safeTxHash: op.safeTxHash,
      previousOwner: signer.address,
      newOwner: successor.address,
      gasUsed: receipt.gasUsed,
      checks,
    };
    this.settled.set(opId, result);
    return result;
  }

  // =================================================================== recovery

  /**
   * Resolve pending operations until none is left. Returns the id of a SIGNED operation whose payload the caller must
   * submit (no relayer configured), or undefined when nothing is pending.
   */
  private async reconcile(options: RecoverOptions = {}): Promise<string | undefined> {
    for (let round = 0; round < 8; round++) {
      const s = await this.store.read();
      if (s.halt && (s.halt.code === "COMPROMISE_SUSPECTED" || s.halt.code === "RECOVERY_FAILED")) {
        throw new SafeOneTimeKeyError("HALTED", `${s.halt.code}: ${s.halt.reason}`);
      }
      const pending = s.operations.filter((o) => PENDING_STATUSES.includes(o.status)).sort((a, b) => a.createdAt.localeCompare(b.createdAt));
      const active = s.activeKeyId ? s.keys[s.activeKeyId] : undefined;
      const exposedIdle = active?.state === "EXPOSED_AUTHORIZED" && pending.length === 0;
      if (!pending.length && !exposedIdle) return undefined;
      try {
        let awaiting: string | undefined;
        if (pending.length) {
          // resolve the latest pending recovery in the chain before the operation(s) it supersedes
          let target = pending[0]!;
          for (;;) {
            const next = pending.find((o) => o.supersedes === target.id);
            if (!next) break;
            target = next;
          }
          awaiting = await this.resolve(target, options);
        } else {
          awaiting = await this.recoveryRotation(undefined);
        }
        if (awaiting) return awaiting;
      } catch (e) {
        if (isSafeOneTimeKeyError(e, "HALTED")) throw e;
        if (isSafeOneTimeKeyError(e, "EXECUTION_FAILED") || isSafeOneTimeKeyError(e, "SUBMISSION_FAILED")) continue; // next round decides
        await this.halt("RECOVERY_FAILED", "critical", `recovery failed: ${(e as Error).message}`, {});
        throw new SafeOneTimeKeyError("HALTED", `recovery failed: ${(e as Error).message}`);
      }
    }
    await this.halt("RECOVERY_FAILED", "critical", "recovery did not converge", {});
    throw new SafeOneTimeKeyError("HALTED", "recovery did not converge");
  }

  /** Returns the id of an operation whose payload must be submitted by the caller (no relayer), else undefined. */
  private async resolve(op: OperationRecord, options: RecoverOptions = {}): Promise<string | undefined> {
    if (op.status === "PREPARED") {
      // EC-16: never signed, nothing disclosed
      await this.abandon(op.id, "abandoned during recovery (never signed)");
      return undefined;
    }
    this.log.warn("resolving pending operation", { operation: op.id, status: op.status, nonce: op.safeTx.nonce.toString() });

    // 1. Did it execute (maybe while we were not watching)?
    const executedIn = await this.findExecution(op);
    if (executedIn) {
      await this.settleReceipt(op.id, await this.publicClient.getTransactionReceipt({ hash: executedIn }));
      return undefined;
    }
    // 2. Still in flight?
    const last = op.submissions.at(-1);
    if (last) {
      const tx = await this.publicClient.getTransaction({ hash: last.txHash }).catch(() => undefined);
      if (tx && tx.blockNumber === null) {
        await this.awaitAndSettle(op.id, last.txHash);
        return undefined;
      }
      if (tx && tx.blockNumber !== null) {
        const receipt = await this.publicClient.getTransactionReceipt({ hash: last.txHash });
        if (receipt.status === "success") {
          await this.settleReceipt(op.id, receipt); // success without our ExecutionSuccess → handled there
          return undefined;
        }
        if (!op.revertedTxHash) {
          await this.store.update((st) => void (this.operation(st, op.id).revertedTxHash = receipt.transactionHash));
          op.revertedTxHash = receipt.transactionHash;
        }
      }
    }
    // 3. Not executed and not in flight
    const s = await this.store.read();
    const signer = s.keys[op.signerKeyId]!;
    const successor = s.keys[op.successorKeyId]!;
    const onchain = await readSafeState(this.publicClient, this.deployment.operatorSafe);
    if (onchain.owners.length !== 1 || onchain.threshold !== 1n) {
      await this.markCompromised(`Operator Safe owners ${onchain.owners.join(",")} threshold ${onchain.threshold}`);
      throw new SafeOneTimeKeyError("HALTED", "unexpected Operator Safe configuration (EC-21)");
    }
    const owner = onchain.owners[0]!;
    if (onchain.nonce > op.safeTx.nonce) {
      if (owner === successor.address) {
        await this.store.update((st) => setOperationStatus(this.operation(st, op.id), "SUPERSEDED", "nonce consumed; successor is owner"));
        return undefined;
      }
      if (owner === signer.address) {
        // EC-19/20: nonce consumed without rotating; the key is exposed and still the owner
        await this.store.update((st) => {
          const k = st.keys[signer.keyId]!;
          if (k.state !== "EXPOSED_AUTHORIZED") transitionKey(k, "EXPOSED_AUTHORIZED", "nonce consumed without rotation");
          this.fail(st, op.id, "nonce consumed by another Safe transaction");
        });
        await this.alert("warning", "EXPOSED_KEY_AUTHORIZED", "nonce consumed without rotation", { operation: op.id });
        return undefined; // next round: recoveryRotation for the idle exposed key
      }
      await this.markCompromised(`owner ${owner} after nonce ${op.safeTx.nonce} was consumed`);
      throw new SafeOneTimeKeyError("HALTED", "unexpected Operator Safe owner (EC-21)");
    }
    if (onchain.nonce < op.safeTx.nonce || owner !== signer.address) {
      await this.markCompromised(`inconsistent state: owner ${owner}, nonce ${onchain.nonce}, expected ${signer.address} at ${op.safeTx.nonce}`);
      throw new SafeOneTimeKeyError("HALTED", "inconsistent Operator Safe state");
    }
    // The signed bytes are still valid (nonce unchanged). EC-12/13/17.
    await this.store.update((st) => {
      const k = st.keys[signer.keyId]!;
      if (k.state !== "EXPOSED_AUTHORIZED") transitionKey(k, "EXPOSED_AUTHORIZED", "signed but not executed");
      const o = this.operation(st, op.id);
      o.recoveryAttempts = (o.recoveryAttempts ?? 0) + 1; // persisted, never reset (01 "Retries")
    });
    await this.alert("warning", "EXPOSED_KEY_AUTHORIZED", "signed operation not executed; recovering", {
      operation: op.id,
      submitAttempts: op.submitAttempts,
      recoveryAttempts: (op.recoveryAttempts ?? 0) + 1,
    });
    // Operation: identical bytes only while none of them was mined and reverted (a mined revert is final, EC-13) and
    // fewer than 3 submissions failed. A rotation-only recovery: identical bytes always, even after a revert (EC-44),
    // because repeating a rotation has no financial effect. cancel: rotation-only at the nonce instead (EC-36).
    const isRecovery = op.kind === "recovery";
    const cancel = options.cancel === true && !isRecovery;
    if (!cancel && (isRecovery || (!op.revertedTxHash && op.submitAttempts < MAX_SUBMISSIONS_PER_OPERATION))) {
      const payload = await this.tryPayloadOf(op); // EC-46: unopenable → rotation-only with a new signature
      const sim = payload ? await simulateSafeTransaction(this.publicClient, this.deployment.operatorSafe, op.safeTx) : undefined;
      if (sim?.success) {
        if (!this.cfg.relayer) {
          this.log.warn("identical signed bytes handed back for submission", { operation: op.id });
          return op.id;
        }
        this.log.warn("re-broadcasting identical signed bytes", { operation: op.id });
        await this.submitAndSettle(op.id);
        return undefined;
      }
    }
    // A recovery that cannot be re-offered is superseded by another rotation-only at the same nonce (never refused)
    return this.recoveryRotation(op);
  }

  /**
   * Rotation-only transaction at the current nonce, signed by the already-exposed key. Consuming the nonce
   * invalidates any earlier signed-but-unexecuted transaction (Atomicity.t.sol).
   */
  private async recoveryRotation(original: OperationRecord | undefined): Promise<string | undefined> {
    const s = await this.store.read();
    const signer = this.activeKey(s);
    const onchain = await readSafeState(this.publicClient, this.deployment.operatorSafe);
    if (onchain.owners.length !== 1 || onchain.owners[0] !== signer.address) {
      await this.markCompromised(`recovery: owner ${onchain.owners.join(",")} is not ${signer.address}`);
      throw new SafeOneTimeKeyError("HALTED", "unexpected Operator Safe owner during recovery");
    }
    const reuse = original ? s.keys[original.successorKeyId] : undefined;
    const successor = reuse && reuse.state === "GENERATED" ? { keyId: reuse.keyId, address: reuse.address } : await this.newSuccessor();
    const createdAtBlock = await this.publicClient.getBlockNumber({ cacheTime: 0 });
    const inner = this.innerCalls([], signer.address, successor.address);
    const safeTx = buildBatchTransaction(inner, onchain.nonce);
    const hash = safeTxHash(this.deployment.chainId, this.deployment.operatorSafe, safeTx);
    if ((await onchainSafeTxHash(this.publicClient, this.deployment.operatorSafe, safeTx)) !== hash) {
      throw new SafeOneTimeKeyError("HASH_MISMATCH", "recovery hash mismatch");
    }
    const sim = await simulateSafeTransaction(this.publicClient, this.deployment.operatorSafe, safeTx);
    if (!sim.success) throw new Error("rotation-only transaction would fail");
    const op = this.newOperation("recovery", [], signer.keyId, successor.keyId, safeTx, hash, createdAtBlock);
    if (original) op.supersedes = original.id;
    await this.store.update((st) => void st.operations.push(op));
    this.log.warn("recovery rotation", { operation: op.id, supersedes: original?.id, nonce: safeTx.nonce.toString() });
    await this.signOperation(op.id);
    if (!this.cfg.relayer) return op.id; // handed back for submission
    await this.submitAndSettle(op.id);
    return undefined;
  }

  private async findExecution(op: OperationRecord): Promise<Hex | undefined> {
    const logs = await this.publicClient.getContractEvents({
      address: this.deployment.operatorSafe,
      abi: safeAbi,
      eventName: "ExecutionSuccess",
      args: { txHash: op.safeTxHash },
      fromBlock: op.createdAtBlock,
      toBlock: "latest",
    });
    return logs[0]?.transactionHash ?? undefined;
  }

  // =================================================================== finality

  private async finalizePending(): Promise<void> {
    const s = await this.store.read();
    const head = await this.publicClient.getBlockNumber({ cacheTime: 0 });
    for (const op of s.operations.filter((o) => o.status === "CONFIRMED" && o.inclusion)) {
      const inc = op.inclusion!;
      if (head - inc.blockNumber + 1n < BigInt(this.confirmations)) continue;
      const block = await this.publicClient.getBlock({ blockNumber: inc.blockNumber });
      if (block.hash !== inc.blockHash) {
        await this.handleReorg(op);
        continue;
      }
      await this.store.update((st) => {
        setOperationStatus(this.operation(st, op.id), "FINALIZED");
        transitionKey(st.keys[op.signerKeyId]!, "FINALIZED");
      });
      await this.retire(op.signerKeyId);
    }
    for (const k of Object.values((await this.store.read()).keys)) {
      if (k.state === "ABANDONED") await this.retire(k.keyId);
    }
  }

  private async retire(keyId: string): Promise<void> {
    try {
      await this.cfg.keyManager.retireKey(keyId);
      await this.store.update((st) => transitionKey(st.keys[keyId]!, "RETIRED"));
    } catch (e) {
      this.log.error("key retirement failed; will retry", { keyId, error: (e as Error).message });
    }
  }

  /** EC-14: the confirming block is no longer canonical. */
  private async handleReorg(op: OperationRecord): Promise<void> {
    const receipt = await this.publicClient.getTransactionReceipt({ hash: op.inclusion!.txHash }).catch(() => undefined);
    if (receipt && receipt.status === "success") {
      await this.store.update((st) => {
        this.operation(st, op.id).inclusion = { txHash: receipt.transactionHash, blockNumber: receipt.blockNumber, blockHash: receipt.blockHash };
      });
      return; // re-included elsewhere; wait for finality again
    }
    const s = await this.store.read();
    const successor = s.keys[op.successorKeyId]!;
    if (successor.state !== "ACTIVE_UNEXPOSED" || s.activeKeyId !== successor.keyId) {
      await this.halt("RECOVERY_FAILED", "critical", "reorg removed a rotation that later operations built on", { operation: op.id });
      return;
    }
    await this.store.update((st) => {
      const o = this.operation(st, op.id);
      delete o.inclusion;
      setOperationStatus(o, "SIGNED", "confirming block reorganized away");
      transitionKey(st.keys[o.signerKeyId]!, "EXPOSED_AUTHORIZED", "reorg");
      transitionKey(st.keys[o.successorKeyId]!, "GENERATED", "reorg: rotation to this key no longer canonical");
      st.activeKeyId = o.signerKeyId;
      st.expectedOperatorNonce = o.safeTx.nonce;
    });
    await this.alert("warning", "EXPOSED_KEY_AUTHORIZED", "rotation reorganized away; re-broadcasting", { operation: op.id });
  }

  // =================================================================== payload custody (01 rule 9)

  private operatorAad(op: OperationRecord): string {
    return operatorPayloadAad(this.deployment.chainId, this.deployment.operatorSafe, op.id, op.safeTxHash);
  }

  private adminAad(safeTxHash: Hex): string {
    return adminPayloadAad(this.deployment.chainId, this.deployment.treasurySafe, safeTxHash);
  }

  private async payloadOf(op: OperationRecord): Promise<Hex> {
    if (!op.sealedPayload) throw new Error(`operation ${op.id} has no signed payload`);
    return this.vault.open(op.sealedPayload, this.operatorAad(op));
  }

  /** EC-46: undefined (and an error log) when the vault cannot open it. */
  private async tryPayloadOf(op: OperationRecord): Promise<Hex | undefined> {
    try {
      return await this.payloadOf(op);
    } catch (e) {
      this.log.error("sealed payload cannot be opened (EC-46)", { operation: op.id, error: (e as Error).message });
      return undefined;
    }
  }

  private async tryAdminPayloadOf(a: AdminOperationRecord): Promise<Hex | undefined> {
    if (!a.sealedPayload) return undefined;
    try {
      return await this.vault.open(a.sealedPayload, this.adminAad(a.safeTxHash));
    } catch (e) {
      this.log.error("sealed admin payload cannot be opened (EC-46)", { safeTxHash: a.safeTxHash, error: (e as Error).message });
      return undefined;
    }
  }

  // =================================================================== exposure monitoring (01, 04 EC-43)

  /** Raise due EXPOSURE_DURATION alerts, each level once (persisted first). Never throws, never halts. */
  private async escalateExposure(): Promise<void> {
    try {
      const s = await this.store.read();
      const nowMs = Date.now();
      const op = activeKeyExposure(s, nowMs);
      if (op) {
        const level = exposureLevel(op.exposedForMs, this.exposureAlerts);
        if (escalates(level, op.key.exposureAlert?.level)) {
          await this.store.update((st) => void (st.keys[op.key.keyId]!.exposureAlert = { level, at: now() }));
          const pending = s.operations.filter((o) => PENDING_STATUSES.includes(o.status) && o.signerKeyId === op.key.keyId).at(-1);
          await this.alert(level, "EXPOSURE_DURATION", `operator key ${op.key.address} has been exposed and authorized for ${formatMs(op.exposedForMs)}`, {
            key: op.key.address,
            state: op.key.state,
            since: op.since,
            exposedForMs: op.exposedForMs,
            ...(pending
              ? {
                  operation: pending.id,
                  status: pending.status,
                  submitted: pending.submissions.length > 0,
                  submitAttempts: pending.submitAttempts,
                  recoveryAttempts: pending.recoveryAttempts ?? 0,
                }
              : {}),
            action: pending?.submissions.length ? "settle(txHash) or recover()" : "submit the payload and settle(txHash), or recover({ cancel: true })",
          });
        }
      }
      const admin = (s.adminOperations ?? []).filter((a) => a.signers?.length && a.signedAt && a.status !== "CONFIRMED");
      if (admin.length) {
        const owners = (await readSafeState(this.publicClient, this.deployment.treasurySafe)).owners;
        for (const a of admin) {
          const still = a.signers!.filter((x) => owners.includes(x));
          if (!still.length) continue;
          const ms = Math.max(0, nowMs - Date.parse(a.signedAt!));
          const level = exposureLevel(ms, this.exposureAlerts);
          if (!escalates(level, a.exposureAlert?.level)) continue;
          await this.store.update((st) => void (this.adminRecord(st, a.safeTxHash).exposureAlert = { level, at: now() }));
          await this.alert(
            level,
            "EXPOSURE_DURATION",
            `Treasury owners ${still.join(", ")} signed admin operation ${a.safeTxHash} ${formatMs(ms)} ago and are still owners`,
            { safeTxHash: a.safeTxHash, status: a.status, exposedAuthorized: still, since: a.signedAt, exposedForMs: ms, submitAttempts: a.submitAttempts, action: "settleAdminTransaction(txHash), or a rotation-only buildAdminTransaction({ calls: [] }) that replaces them" },
            [],
          );
        }
      }
    } catch (e) {
      this.log.error("exposure monitoring failed", { error: (e as Error).message });
    }
  }

  // =================================================================== helpers

  private executedBy(receipt: TransactionReceipt, safe: Address, hash: Hex): boolean {
    return parseEventLogs({ abi: safeAbi, logs: receipt.logs, eventName: "ExecutionSuccess", strict: false }).some(
      (l) => getAddress(l.address) === getAddress(safe) && l.args.txHash === hash,
    );
  }

  private adminRecord(s: StoreState, safeTxHash: Hex): AdminOperationRecord {
    const r = s.adminOperations?.find((a) => a.safeTxHash === safeTxHash);
    if (!r) throw new Error(`unknown admin operation ${safeTxHash}`);
    return r;
  }

  private requireRelayer(what: string): Relayer {
    if (!this.cfg.relayer) {
      throw new SafeOneTimeKeyError("CONFIG_INVALID", `${what} needs a relayer; without one use build*() → submit → settle(txHash)`);
    }
    return this.cfg.relayer;
  }

  private async assertChain(): Promise<void> {
    const id = await this.publicClient.getChainId();
    if (id !== this.deployment.chainId) throw new SafeOneTimeKeyError("CHAIN_MISMATCH", `RPC chain ${id} != configured ${this.deployment.chainId}`);
  }

  private activeKey(s: StoreState): KeyRecord {
    const k = s.activeKeyId ? s.keys[s.activeKeyId] : undefined;
    if (!k) throw new SafeOneTimeKeyError("NOT_INITIALIZED", "no active key; call initialize()");
    return k;
  }

  private operation(s: StoreState, id: string): OperationRecord {
    const o = s.operations.find((x) => x.id === id);
    if (!o) throw new Error(`unknown operation ${id}`);
    return o;
  }

  private newOperation(
    kind: OperationRecord["kind"],
    calls: FinancialCall[],
    signerKeyId: string,
    successorKeyId: string,
    safeTx: SafeTransaction,
    hash: Hex,
    createdAtBlock: bigint,
  ): OperationRecord {
    const at = now();
    return {
      id: randomUUID(),
      kind,
      calls,
      signerKeyId,
      successorKeyId,
      safeTx,
      safeTxHash: hash,
      createdAtBlock,
      submissions: [],
      submitAttempts: 0,
      recoveryAttempts: 0,
      status: "PREPARED",
      createdAt: at,
      updatedAt: at,
    };
  }

  /** Generate, sanity-check and durably record a successor (04 EC-3/4). */
  private async newSuccessor(): Promise<KeyReference> {
    let ref: KeyReference;
    try {
      ref = await this.cfg.keyManager.generateKey(this.scope);
    } catch (e) {
      throw new SafeOneTimeKeyError("SUCCESSOR_UNAVAILABLE", (e as Error).message);
    }
    const address = getAddress(ref.address);
    const guard = this.deployment.rotationGuard;
    const [kmAddress, code, txCount, s, usedOnChain] = await Promise.all([
      this.cfg.keyManager.getAddress(ref.keyId),
      this.publicClient.getCode({ address }),
      this.publicClient.getTransactionCount({ address }),
      this.store.read(),
      // Gate 3b (04 EC-52): the guard would reject a rotation to an owner it has registered as used
      guard ? isUsedByGuard(this.publicClient, guard, this.deployment.operatorSafe, address) : Promise.resolve(false),
    ]);
    const known = Object.values(s.keys).some((k) => k.address === address || k.keyId === ref.keyId);
    if (known || (code && code !== "0x") || txCount > 0 || usedOnChain || getAddress(kmAddress) !== address) {
      // EC-4: never retire a keyId the SDK already tracks (it may be the active key)
      if (!s.keys[ref.keyId]) await this.cfg.keyManager.retireKey(ref.keyId).catch(() => undefined);
      throw new SafeOneTimeKeyError("KEY_REUSE", `successor ${address} is not fresh`, {
        known,
        hasCode: Boolean(code && code !== "0x"),
        txCount,
        ...(guard ? { usedOnChain } : {}),
      });
    }
    await this.store.update((st) => {
      st.keys[ref.keyId] = newKeyRecord(ref.keyId, address, this.scope.chainId, this.scope.operatorSafe, "GENERATED");
    });
    return { keyId: ref.keyId, address };
  }

  /** Mark an operation FAILED and abandon its unused successor (retired by finalizePending). EC-19/20. */
  private fail(st: StoreState, opId: string, reason: string): void {
    const o = this.operation(st, opId);
    setOperationStatus(o, "FAILED", reason);
    const succ = st.keys[o.successorKeyId];
    if (succ && succ.state === "GENERATED") transitionKey(succ, "ABANDONED", reason);
  }

  private async abandon(opId: string, reason: string): Promise<void> {
    const successorKeyId = await this.store.update((st) => {
      const o = this.operation(st, opId);
      setOperationStatus(o, "ABANDONED", reason);
      const succ = st.keys[o.successorKeyId];
      if (succ && succ.state === "GENERATED") {
        transitionKey(succ, "ABANDONED", reason);
        return succ.keyId;
      }
      return undefined;
    });
    if (successorKeyId) await this.retire(successorKeyId);
  }

  private async simulateInner(calls: FinancialCall[], inner: InnerCall[], tx: SafeTransaction): Promise<SimulationResult> {
    const op = this.deployment.operatorSafe;
    const sim = await simulateSafeTransaction(this.publicClient, op, tx);
    if (sim.success) return { ok: true, gasUsed: sim.gasUsed };
    // MultiSendCallOnly v1.4.1 discards inner revert data: locate the failing call by prefix simulation
    for (let k = 1; k <= inner.length; k++) {
      const r = await simulateSafeTransaction(this.publicClient, op, buildBatchTransaction(inner.slice(0, k), tx.nonce));
      if (!r.success) {
        const idx = k - 1;
        let reason: SimulationReason = { kind: "unknown" };
        if (idx < calls.length) {
          const p = await checkPolicy(this.publicClient, this.deployment.zodiacRoles, this.deployment.roleKey, op, calls[idx]!);
          if (!p.ok) reason = p.reason;
          else if (p.callReverts) reason = p.callReverts;
        }
        return { ok: false, gasUsed: sim.gasUsed, failedCallIndex: idx, reason };
      }
    }
    return { ok: false, gasUsed: sim.gasUsed, reason: { kind: "unknown" } };
  }

  private async markCompromised(reason: string): Promise<void> {
    await this.store.update((st) => {
      for (const k of Object.values(st.keys)) {
        if (["ACTIVE_UNEXPOSED", "SIGNATURE_CREATED", "SUBMITTED", "EXPOSED_AUTHORIZED", "CONFIRMED"].includes(k.state) && k.keyId === st.activeKeyId) {
          transitionKey(k, "COMPROMISED", reason);
        }
      }
    });
    await this.halt("COMPROMISE_SUSPECTED", "critical", reason, {});
  }

  private async halt(code: Alert["code"], level: Alert["level"], reason: string, details: Record<string, unknown>): Promise<void> {
    const safeReason = redact(reason); // persisted: never a payload (04 EC-45)
    await this.store.update((st) => {
      st.halt = { code, reason: safeReason, at: now() };
    });
    await this.alert(level, code, safeReason, details);
  }

  /** adminActions: default = Roles revocation of the Operator Safe for critical alerts. Message and details are redacted. */
  private async alert(
    level: Alert["level"],
    code: Alert["code"],
    message: string,
    details: Record<string, unknown>,
    adminActions?: Alert["adminActions"],
  ): Promise<void> {
    const actions =
      adminActions ??
      (level === "critical"
        ? await revocationActions(this.publicClient, this.deployment.zodiacRoles, this.deployment.roleKey, this.deployment.operatorSafe).catch(() => [])
        : []);
    const alert: Alert = { level, code, message: redact(message), details: redactDeep(details), adminActions: actions };
    (level === "critical" ? this.log.error : this.log.warn)(`alert ${code}: ${alert.message}`, { details: alert.details });
    try {
      this.cfg.onAlert?.(alert);
    } catch (e) {
      this.log.error("onAlert handler threw", { error: (e as Error).message });
    }
  }
}

function setAdminStatus(r: AdminOperationRecord, status: AdminOperationStatus, error?: string): void {
  r.status = status;
  r.updatedAt = now();
  if (error) r.error = error;
}

function formatMs(ms: number): string {
  if (ms < 60_000) return `${Math.round(ms / 1000)} s`;
  if (ms < 3_600_000) return `${Math.round(ms / 60_000)} min`;
  return `${(ms / 3_600_000).toFixed(1)} h`;
}

function normalizeCall(c: FinancialCall): FinancialCall {
  return { to: getAddress(c.to), value: c.value ?? 0n, data: c.data };
}
