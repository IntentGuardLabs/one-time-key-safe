/**
 * Treasury administrative operations with atomic replacement of every signing owner (blueprints/01 "Treasury
 * administrative operations", 04 EC-30…EC-35).
 *
 *   MultiSendCallOnly [ admin calls…, swapOwner(prev, signer → fresh)…, swapOwner(prev, other owner → fresh)… ]
 *
 * Owner keys are held by the administrators, never by the SDK: `prepareAdminOperation` builds and checks the batch
 * and returns the hash to sign; `executeAdminOperation` checks the signatures, relays and verifies. Both are stateless:
 * re-running `executeAdminOperation` with the same inputs is idempotent. The client's builder methods
 * (`buildAdminTransaction` → `finalizeAdminTransaction` → customer submits → `settleAdminTransaction`) use the same
 * checks and persist the operation.
 */
import {
  concatHex,
  encodeFunctionData,
  getAddress,
  parseEventLogs,
  size,
  sliceHex,
  zeroAddress,
  type Address,
  type Hex,
  type LocalAccount,
  type Log,
  type PublicClient,
  type TransactionReceipt,
} from "viem";
import { safeAbi } from "./abi.js";
import { SENTINEL } from "./canonical.js";
import { SafeOneTimeKeyError } from "./errors.js";
import { safeSigners, treasuryOwnerExposure } from "./exposure.js";
import { planRole, type Permission } from "./policy.js";
import {
  buildBatchTransaction,
  encodeExecTransaction,
  onchainSafeTxHash,
  readSafeState,
  safeTxHash,
  simulateSafeTransaction,
  type InnerCall,
} from "./safe.js";
import type {
  AdminCall,
  AdminExecutionResult,
  AdminOperationRequest,
  Check,
  OwnerReplacement,
  PreparedAdminOperation,
  Relayer,
  SafeTransaction,
} from "./types.js";

/** Treasury owner/threshold management: reserved to the planner (04 EC-30). */
export const OWNER_MANAGEMENT_SELECTORS: Readonly<Record<Hex, string>> = {
  "0x0d582f13": "addOwnerWithThreshold",
  "0xf8dc5dd9": "removeOwner",
  "0xe318b52b": "swapOwner",
  "0x694e80c3": "changeThreshold",
};

const sortAsc = (xs: readonly Address[]) => [...xs].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0));
const sameList = (a: readonly Address[], b: readonly Address[]) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * swapOwner calls for `replacements`, in owner-list order. A swap keeps the position in Safe's linked list
 * (SENTINEL → owners[0] → owners[1] → …), so the predecessor of owners[i] is whatever sits at position i − 1 after the
 * earlier swaps of the same batch. Replacements naming a non-owner are ignored here; `prepareAdminOperation` refuses them.
 */
export function planOwnerReplacements(
  safe: Address,
  owners: readonly Address[],
  replacements: readonly OwnerReplacement[],
): { calls: InnerCall[]; ordered: OwnerReplacement[]; ownersAfter: Address[] } {
  const list = owners.map((o) => getAddress(o));
  const byOld = new Map(replacements.map((r) => [getAddress(r.oldOwner), getAddress(r.newOwner)]));
  const calls: InnerCall[] = [];
  const ordered: OwnerReplacement[] = [];
  for (let i = 0; i < list.length; i++) {
    const oldOwner = list[i]!;
    const newOwner = byOld.get(oldOwner);
    if (!newOwner) continue;
    const prev = i === 0 ? SENTINEL : list[i - 1]!;
    calls.push({
      to: getAddress(safe),
      value: 0n,
      data: encodeFunctionData({ abi: safeAbi, functionName: "swapOwner", args: [prev, oldOwner, newOwner] }),
    });
    ordered.push({ oldOwner, newOwner });
    list[i] = newOwner;
  }
  return { calls, ordered, ownersAfter: list };
}

function innerCalls(treasury: Address, calls: readonly AdminCall[], owners: readonly Address[], replacements: readonly OwnerReplacement[]) {
  const plan = planOwnerReplacements(treasury, owners, replacements);
  return {
    ...plan,
    inner: [...calls.map((c) => ({ to: getAddress(c.to), value: c.value ?? 0n, data: c.data })), ...plan.calls],
  };
}

export async function prepareAdminOperation(client: PublicClient, req: AdminOperationRequest): Promise<PreparedAdminOperation> {
  const invalid = (message: string, details?: Record<string, unknown>) => new SafeOneTimeKeyError("ADMIN_ROTATION_INVALID", message, details);
  const chainId = await client.getChainId();
  if (chainId !== req.chainId) throw new SafeOneTimeKeyError("CHAIN_MISMATCH", `rpc chain ${chainId}, request chain ${req.chainId}`);
  const treasury = getAddress(req.treasurySafe);
  const head = await client.getBlockNumber({ cacheTime: 0 });
  const state = await readSafeState(client, treasury, head);
  const owners = state.owners;

  // ---- gate A: signers (04 EC-30)
  const signers = req.signers.map((s) => getAddress(s));
  if (new Set(signers).size !== signers.length) throw invalid("duplicate signer");
  for (const s of signers) if (!owners.includes(s)) throw invalid(`signer ${s} is not a Treasury owner`, { owners });
  if (BigInt(signers.length) < state.threshold) throw invalid(`${signers.length} signer(s) for threshold ${state.threshold}`);

  // ---- gate B: replacements
  const olds = new Set<Address>();
  const news = new Set<Address>();
  for (const r of req.replacements) {
    const oldOwner = getAddress(r.oldOwner);
    const newOwner = getAddress(r.newOwner);
    if (!owners.includes(oldOwner)) throw invalid(`${oldOwner} is not a Treasury owner`, { owners });
    if (olds.has(oldOwner)) throw invalid(`${oldOwner} is replaced twice`);
    if (newOwner === zeroAddress || newOwner === SENTINEL || newOwner === treasury) throw invalid(`invalid new owner ${newOwner}`);
    if (owners.includes(newOwner)) throw invalid(`new owner ${newOwner} is already an owner`);
    if (news.has(newOwner)) throw invalid(`new owner ${newOwner} appears twice`);
    olds.add(oldOwner);
    news.add(newOwner);
  }
  const unrotated = signers.filter((s) => !olds.has(s));
  if (unrotated.length) throw invalid("every signer must be replaced in the same transaction", { unrotated });
  for (const n of news) {
    const [code, nonce] = await Promise.all([client.getCode({ address: n }), client.getTransactionCount({ address: n })]);
    if (code && code !== "0x") throw invalid(`new owner ${n} has code (an externally generated EOA address is required)`);
    if (nonce > 0) throw invalid(`new owner ${n} has sent transactions: its key is exposed`);
  }

  // ---- gate C: calls
  for (const [i, c] of req.calls.entries()) {
    if (size(c.data) >= 4 && getAddress(c.to) === treasury) {
      const name = OWNER_MANAGEMENT_SELECTORS[sliceHex(c.data, 0, 4).toLowerCase() as Hex];
      if (name) throw invalid(`call ${i} is Treasury ${name}: owner management is reserved to the planner`, { index: i });
    }
  }

  // ---- gate D: owners left in place (04 EC-31)
  const from = req.exposureScanFromBlock ?? (head > 50_000n ? head - 50_000n : 0n);
  const remainingOwners = await treasuryOwnerExposure(client, treasury, owners.filter((o) => !olds.has(o)), from, head);
  const exposed = remainingOwners.filter((o) => o.exposure !== "not_observed");
  if (exposed.length && !req.allowExposedRemainingOwners) {
    throw invalid("owners left in place show exposure: add replacements for them (they do not need to sign)", { exposed });
  }

  // ---- plan, simulate (no signature), hash cross-check
  const plan = innerCalls(treasury, req.calls, owners, req.replacements);
  const safeTx = buildBatchTransaction(plan.inner, state.nonce);
  const sim = await simulateSafeTransaction(client, treasury, safeTx);
  if (!sim.success) {
    throw new SafeOneTimeKeyError("SIMULATION_FAILED", "the administrative batch would revert (nothing to sign)", { returnData: sim.returnData });
  }
  const hash = safeTxHash(chainId, treasury, safeTx);
  const onchain = await onchainSafeTxHash(client, treasury, safeTx);
  if (onchain !== hash) throw new SafeOneTimeKeyError("HASH_MISMATCH", `local ${hash}, Treasury ${onchain}`);

  return {
    chainId,
    treasurySafe: treasury,
    calls: req.calls.map((c) => ({ to: getAddress(c.to), value: c.value ?? 0n, data: c.data })),
    signers: sortAsc(signers),
    replacements: plan.ordered,
    ownersBefore: owners,
    ownersAfter: plan.ownersAfter,
    threshold: state.threshold,
    safeTx,
    safeTxHash: hash,
    preparedAtBlock: head,
    simulatedGas: sim.gasUsed,
    remainingOwners,
  };
}

/** Bootstrap or reconfiguration of a new or existing Treasury: enable Roles (if needed), assign the role, scope permissions. */
export async function prepareTreasuryConfiguration(
  client: PublicClient,
  req: Omit<AdminOperationRequest, "calls"> & { zodiacRoles: Address; operatorSafe: Address; roleKey: Hex; permissions: Permission[] },
): Promise<PreparedAdminOperation> {
  const { zodiacRoles, operatorSafe, roleKey, permissions, ...rest } = req;
  const treasury = getAddress(rest.treasurySafe);
  const roles = getAddress(zodiacRoles);
  const enabled = await client.readContract({ address: treasury, abi: safeAbi, functionName: "isModuleEnabled", args: [roles] });
  const calls: AdminCall[] = [
    ...(enabled ? [] : [{ to: treasury, data: encodeFunctionData({ abi: safeAbi, functionName: "enableModule", args: [roles] }) }]),
    ...planRole({ roles, roleKey, members: [getAddress(operatorSafe)], permissions, forbiddenTargets: [treasury, roles, getAddress(operatorSafe)] }).map(
      (c) => ({ to: c.to, data: c.data }),
    ),
  ];
  return prepareAdminOperation(client, { ...rest, calls });
}

/** Development helper: local accounts sign the raw safeTxHash (v ∈ {27, 28}). */
export async function signAdminOperation(prepared: PreparedAdminOperation, accounts: readonly LocalAccount[]): Promise<Hex[]> {
  return Promise.all(accounts.map((a) => a.sign!({ hash: prepared.safeTxHash })));
}

type AdminFailureCode = "SIGNATURE_INVALID" | "ADMIN_STATE_CHANGED" | "SUBMISSION_FAILED" | "RECEIPT_TIMEOUT" | "EXECUTION_FAILED";

/** Error after signatures exist: `exposedAuthorized` = the signers that are still owners (02). */
export function adminFailure(
  code: AdminFailureCode,
  message: string,
  prepared: PreparedAdminOperation,
  signers: readonly Address[],
  currentOwners: readonly Address[],
  extra: Record<string, unknown> = {},
): SafeOneTimeKeyError {
  return new SafeOneTimeKeyError(code, message, { ...extra, exposedAuthorized: signers.filter((x) => currentOwners.includes(x)), safeTxHash: prepared.safeTxHash });
}

/**
 * The prepared object is data from the caller: the signed batch must still be exactly its calls + the planned rotation,
 * and every declared signer must be replaced by it (04 EC-30). Returns the rebuilt Safe transaction.
 */
export function checkPreparedAdminOperation(prepared: PreparedAdminOperation, chainId: number): SafeTransaction {
  if (chainId !== prepared.chainId) throw new SafeOneTimeKeyError("CHAIN_MISMATCH", `rpc chain ${chainId}, prepared for ${prepared.chainId}`);
  const treasury = getAddress(prepared.treasurySafe);
  const plan = innerCalls(treasury, prepared.calls, prepared.ownersBefore, prepared.replacements);
  const expectedTx = buildBatchTransaction(plan.inner, prepared.safeTx.nonce);
  if (expectedTx.data !== prepared.safeTx.data || safeTxHash(chainId, treasury, expectedTx) !== prepared.safeTxHash) {
    throw new SafeOneTimeKeyError("HASH_MISMATCH", "prepared operation does not match its calls and replacements");
  }
  if (!sameList(plan.ownersAfter, prepared.ownersAfter)) throw new SafeOneTimeKeyError("HASH_MISMATCH", "prepared ownersAfter is inconsistent");
  const replaced = new Set(plan.ordered.map((r) => r.oldOwner));
  const unrotated = prepared.signers.filter((x) => !replaced.has(getAddress(x)));
  if (unrotated.length) throw new SafeOneTimeKeyError("ADMIN_ROTATION_INVALID", "every signer must be replaced in the same transaction", { unrotated });
  return expectedTx;
}

/** Recover each signature (04 EC-32): exactly declared signers, no duplicates, ≥ threshold. Returns the sorted blob. */
export async function recoverAdminSignatures(
  prepared: PreparedAdminOperation,
  signatures: readonly Hex[],
  currentOwners: readonly Address[],
): Promise<{ signers: Address[]; blob: Hex }> {
  const recovered: { signer: Address; signature: Hex }[] = [];
  for (const signature of signatures) {
    const [signer] = size(signature) === 65 ? await safeSigners(prepared.safeTxHash, signature) : [];
    if (!signer) {
      throw adminFailure("SIGNATURE_INVALID", "unparseable signature (65 bytes, v ∈ {27, 28, 31, 32})", prepared, recovered.map((r) => r.signer), currentOwners);
    }
    recovered.push({ signer, signature });
  }
  const who = recovered.map((r) => r.signer);
  const undeclared = who.filter((x) => !prepared.signers.includes(x));
  if (undeclared.length) throw adminFailure("SIGNATURE_INVALID", "signature from an address that is not a declared (and replaced) signer", prepared, who, currentOwners, { undeclared });
  if (new Set(who).size !== who.length) throw adminFailure("SIGNATURE_INVALID", "duplicate signer", prepared, who, currentOwners);
  if (BigInt(who.length) < prepared.threshold) throw adminFailure("SIGNATURE_INVALID", `${who.length} signature(s) for threshold ${prepared.threshold}`, prepared, who, currentOwners);
  const blob = concatHex([...recovered].sort((a, b) => (BigInt(a.signer) < BigInt(b.signer) ? -1 : 1)).map((r) => r.signature));
  return { signers: sortAsc(who), blob };
}

/** 04 EC-33: Treasury nonce, owners and threshold as prepared. */
export function adminStateUnchanged(prepared: PreparedAdminOperation, current: { nonce: bigint; owners: Address[]; threshold: bigint }): boolean {
  return current.nonce === prepared.safeTx.nonce && sameList(current.owners, prepared.ownersBefore) && current.threshold === prepared.threshold;
}

export async function executeAdminOperation(
  client: PublicClient,
  relayer: Relayer,
  prepared: PreparedAdminOperation,
  signatures: readonly Hex[],
  opts: { receiptTimeoutMs?: number } = {},
): Promise<AdminExecutionResult> {
  const treasury = getAddress(prepared.treasurySafe);
  const expectedTx = checkPreparedAdminOperation(prepared, await client.getChainId());

  // ---- signatures (04 EC-32)
  const current = await readSafeState(client, treasury);
  const { signers: who, blob } = await recoverAdminSignatures(prepared, signatures, current.owners);
  const fail = (code: AdminFailureCode, message: string, extra: Record<string, unknown> = {}) => adminFailure(code, message, prepared, who, current.owners, extra);

  // ---- already executed? (04 EC-35)
  const done = await findAdminExecution(client, treasury, prepared.safeTxHash, prepared.preparedAtBlock);
  if (done) return verifiedAdminResult(client, prepared, done, true);

  // ---- Treasury unchanged since prepare (04 EC-33)
  if (!adminStateUnchanged(prepared, current)) {
    throw fail("ADMIN_STATE_CHANGED", "Treasury nonce, owners or threshold changed since prepare: prepare a new operation that replaces the signers", {
      nonce: current.nonce,
      owners: current.owners,
      threshold: current.threshold,
    });
  }

  // ---- submit (04 EC-34)
  let txHash: Hex;
  try {
    txHash = await relayer.submit({ to: treasury, data: encodeExecTransaction(expectedTx, blob) }); // the rebuilt transaction, not the caller's copy
  } catch (e) {
    throw fail("SUBMISSION_FAILED", `relayer: ${(e as Error).message}`);
  }
  let receipt: TransactionReceipt;
  try {
    receipt = await client.waitForTransactionReceipt({ hash: txHash, timeout: opts.receiptTimeoutMs ?? 180_000 });
  } catch (e) {
    throw fail("RECEIPT_TIMEOUT", `no receipt for ${txHash}: ${(e as Error).message}`, { txHash });
  }
  if (receipt.status !== "success") throw fail("EXECUTION_FAILED", `transaction ${txHash} reverted; owners unchanged`, { txHash });
  return verifiedAdminResult(client, prepared, receipt, false);
}

export async function findAdminExecution(client: PublicClient, treasury: Address, hash: Hex, fromBlock: bigint): Promise<TransactionReceipt | undefined> {
  const logs = await client.getContractEvents({ address: treasury, abi: safeAbi, eventName: "ExecutionSuccess", args: { txHash: hash }, fromBlock, toBlock: "latest" });
  const log = logs.find((l) => l.args.txHash === hash);
  return log ? client.getTransactionReceipt({ hash: log.transactionHash! }) : undefined;
}

export async function verifiedAdminResult(
  client: PublicClient,
  prepared: PreparedAdminOperation,
  receipt: TransactionReceipt,
  alreadyExecuted: boolean,
): Promise<AdminExecutionResult> {
  const checks = await verifyAdminExecution(client, prepared, receipt);
  const failed = checks.filter((c) => !c.ok);
  if (failed.length) {
    throw new SafeOneTimeKeyError("VERIFICATION_FAILED", "administrative operation did not have the planned effect", { failed, txHash: receipt.transactionHash });
  }
  return {
    txHash: receipt.transactionHash,
    blockNumber: receipt.blockNumber,
    safeTxHash: prepared.safeTxHash,
    gasUsed: receipt.gasUsed,
    rotated: prepared.replacements,
    ownersAfter: prepared.ownersAfter,
    alreadyExecuted,
    checks,
  };
}

/** Effects from Treasury events and post-state at the inclusion block, never from the receipt status alone. */
export async function verifyAdminExecution(client: PublicClient, prepared: PreparedAdminOperation, receipt: TransactionReceipt): Promise<Check[]> {
  const treasury = getAddress(prepared.treasurySafe);
  const checks: Check[] = [];
  const add = (id: string, ok: boolean, detail: string) => checks.push({ id, ok, detail });
  const events = parseEventLogs({ abi: safeAbi, logs: (receipt.logs as Log[]).filter((l) => getAddress(l.address) === treasury), strict: false });
  const has = (name: string, owner: Address) => events.some((e) => e.eventName === name && getAddress((e.args as { owner: Address }).owner) === owner);

  add("receipt-success", receipt.status === "success", receipt.status);
  add(
    "treasury-execution-success",
    events.some((e) => e.eventName === "ExecutionSuccess" && e.args.txHash === prepared.safeTxHash) && !events.some((e) => e.eventName === "ExecutionFailure"),
    `ExecutionSuccess(${prepared.safeTxHash})`,
  );
  for (const r of prepared.replacements) {
    add("owner-replaced", has("RemovedOwner", r.oldOwner) && has("AddedOwner", r.newOwner), `${r.oldOwner} → ${r.newOwner}`);
  }
  add("threshold-not-changed-by-batch", !events.some((e) => e.eventName === "ChangedThreshold"), "no ChangedThreshold");

  const after = await readSafeState(client, treasury, receipt.blockNumber);
  add("treasury-owners-as-planned", sameList(after.owners, prepared.ownersAfter), `owners ${after.owners.join(",")}`);
  add("treasury-threshold-unchanged", after.threshold === prepared.threshold, `threshold ${after.threshold}`);
  add("treasury-nonce-advanced", after.nonce === prepared.safeTx.nonce + 1n, `nonce ${after.nonce}`);
  add(
    "signers-no-longer-owners",
    prepared.signers.every((s) => !after.owners.includes(s)),
    `signers ${prepared.signers.join(",")}`,
  );
  return checks;
}
