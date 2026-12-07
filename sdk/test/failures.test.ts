/**
 * Failure injection: blueprints/04-edge-cases.md. Each test names the EC it exercises.
 * Every test gets its own Anvil + deployment (cheap locally) because many of them leave the client halted.
 */
import { unlinkSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, parseUnits, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAddress } from "viem/accounts";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildBatchTransaction,
  COMPATIBILITY_FALLBACK_HANDLER,
  encodeRolesCall,
  encodeSwapOwner,
  FileStateStore,
  isSafeOneTimeKeyError,
  isRoleMember,
  MockKmsKeyManager,
  safeTxHash,
  toEthereumSignature,
  type InnerCall,
  type KeyContext,
  type KeyManager,
  type KeyReference,
  type OperationRecord,
} from "../src/index.js";
import { rolesAbi } from "../src/abi.js";
import { encodeExecTransaction } from "../src/safe.js";
import { localFixture, ROLE_KEY, type Fixture } from "./helpers/fixture.js";

const amount = parseUnits("10", 18);
const safeOwnerAbi = parseAbi(["function setFallbackHandler(address handler)"]);

let f: Fixture | undefined;
afterEach(async () => {
  await f?.stop();
  f = undefined;
});

async function setup(opts: Parameters<typeof localFixture>[0] = {}): Promise<Fixture> {
  f = await localFixture(opts);
  return f;
}

const lastOp = async (fx: Fixture): Promise<OperationRecord> => (await fx.store.read()).operations.at(-1)!;
const opsOf = async (fx: Fixture, kind: OperationRecord["kind"]) => (await fx.store.read()).operations.filter((o) => o.kind === kind);

async function setTreasuryBalance(fx: Fixture, value: bigint): Promise<void> {
  await fx.anvil.testClient.setStorageAt({
    address: fx.token,
    index: keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [fx.arch.treasurySafe, 3n])),
    value: `0x${value.toString(16).padStart(64, "0")}`,
  });
}

/** eth_call of previously signed calldata: must not execute again. */
async function expectReplayRejected(fx: Fixture, calldata: Hex): Promise<void> {
  await expect(fx.anvil.publicClient.call({ to: fx.arch.operatorSafe, data: calldata })).rejects.toThrow(/GS026|GS025/);
}

/** A transaction signed by the active key OUTSIDE the SDK (bypass / stolen key), executed by the deployer. */
async function outOfBand(fx: Fixture, inner: InnerCall[]): Promise<void> {
  const st = await fx.store.read();
  const active = st.keys[st.activeKeyId!]!;
  const nonce = (await fx.anvil.publicClient.readContract({
    address: fx.arch.operatorSafe,
    abi: parseAbi(["function nonce() view returns (uint256)"]),
    functionName: "nonce",
  })) as bigint;
  const tx = buildBatchTransaction(inner, nonce);
  const hash = safeTxHash(fx.anvil.chainId, fx.arch.operatorSafe, tx);
  const sig = await toEthereumSignature(hash, await fx.keyManager.signDigest(active.keyId, hash), active.address);
  const sent = await fx.deployer.sendTransaction({ to: fx.arch.operatorSafe, data: encodeExecTransaction(tx, sig) });
  const r = await fx.anvil.publicClient.waitForTransactionReceipt({ hash: sent });
  expect(r.status).toBe("success");
}

async function until<T>(fn: () => Promise<T | undefined>, ms = 15_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v !== undefined) return v;
    if (Date.now() > end) throw new Error("condition not reached");
    await new Promise((r) => setTimeout(r, 25));
  }
}

/** KeyManager whose next generateKey() returns a chosen reference (EC-4). */
class ReusingKeyManager implements KeyManager {
  next: KeyReference | undefined;
  hangSigning = false;
  signingStarted = false;
  readonly retired: string[] = [];
  constructor(readonly inner: KeyManager) {}
  generateKey(ctx: KeyContext): Promise<KeyReference> {
    const n = this.next;
    this.next = undefined;
    return n ? Promise.resolve(n) : this.inner.generateKey(ctx);
  }
  getAddress(keyId: string) {
    return this.inner.getAddress(keyId);
  }
  signDigest(keyId: string, digest: Hex): Promise<Hex> {
    if (this.hangSigning) {
      this.signingStarted = true;
      return new Promise<Hex>(() => {});
    }
    return this.inner.signDigest(keyId, digest);
  }
  retireKey(keyId: string) {
    this.retired.push(keyId);
    return this.inner.retireKey(keyId);
  }
}

// ======================================================================= before signing

describe("before signing: nothing disclosed", () => {
  it("EC-9 key manager unavailable at signing: SIGNING_FAILED, successor abandoned, active key unexposed", async () => {
    const fx = await setup({ keyManager: "kms" });
    const km = fx.keyManager as MockKmsKeyManager;
    km.hsm.faults.signingUnavailable = true;
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "SIGNING_FAILED")).toBe(true);
    const st = await fx.store.read();
    const op = st.operations.at(-1)!;
    expect(op.status).toBe("ABANDONED");
    expect(op.sealedPayload).toBeUndefined();
    expect(st.keys[op.successorKeyId]!.state).toBe("RETIRED");
    expect(st.keys[st.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
    expect(await fx.owners()).toEqual([fx.arch.initialKey.address]);
    km.hsm.faults.signingUnavailable = false;
    const ok = await fx.client.execute(fx.transfer(fx.counterparty, amount));
    expect(await fx.owners()).toEqual([ok.newOwner]);
  });

  it("EC-3 successor cannot be generated: SUCCESSOR_UNAVAILABLE, nothing recorded or signed", async () => {
    const fx = await setup({ keyManager: "kms" });
    const km = fx.keyManager as MockKmsKeyManager;
    km.hsm.faults.unavailable = true;
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "SUCCESSOR_UNAVAILABLE")).toBe(true);
    const st = await fx.store.read();
    expect(st.operations).toEqual([]);
    expect(st.keys[st.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
    km.hsm.faults.unavailable = false;
    await fx.client.execute(fx.transfer(fx.counterparty, amount));
  });

  it("EC-4 key manager returns a key already in use: KEY_REUSE, and the tracked key is NOT retired", async () => {
    const km = new ReusingKeyManager(new MockKmsKeyManager());
    const fx = await setup({ keyManager: km });
    const st0 = await fx.store.read();
    const active = st0.keys[st0.activeKeyId!]!;
    km.next = { keyId: active.keyId, address: active.address };
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "KEY_REUSE")).toBe(true);
    expect(km.retired).not.toContain(active.keyId);
    // the active key still works: the next operation signs with it
    const ok = await fx.client.execute(fx.transfer(fx.counterparty, amount));
    expect(ok.previousOwner).toBe(active.address);
  });

  it("EC-4 successor address with on-chain history: KEY_REUSE; the fresh-looking key is retired", async () => {
    const km = new ReusingKeyManager(new MockKmsKeyManager());
    const fx = await setup({ keyManager: km });
    const used = await km.inner.generateKey({ chainId: fx.anvil.chainId, operatorSafe: fx.arch.operatorSafe });
    // give the address a transaction history (nonce > 0)
    await fx.anvil.testClient.setNonce({ address: used.address, nonce: 1 });
    km.next = used;
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "KEY_REUSE")).toBe(true);
    expect(km.retired).toContain(used.keyId);
  });
});

// ======================================================================= after signing

describe("after signing: submission and execution failures", () => {
  it("EC-11 relayer error: SUBMISSION_FAILED is recovered by re-broadcasting the identical signed bytes", async () => {
    const fx = await setup();
    fx.relayer.script = ["throw"];
    const res = await fx.client.execute(fx.transfer(fx.counterparty, amount));
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount); // exactly once
    expect(await fx.owners()).toEqual([res.newOwner]);
    expect(fx.relayer.seen).toHaveLength(2);
    expect(fx.relayer.seen[1]!.data).toBe(fx.relayer.seen[0]!.data); // no second signature
    const op = (await opsOf(fx, "execute"))[0]!;
    expect(op.status).toMatch(/CONFIRMED|FINALIZED/);
    expect(op.submitAttempts).toBe(2);
    expect(fx.alerts.map((a) => a.code)).toContain("EXPOSED_KEY_AUTHORIZED");
  });

  it("EC-11/24 relayer down for good: halted with RECOVERY_FAILED after bounded attempts", async () => {
    const fx = await setup();
    fx.relayer.script = Array(12).fill("throw");
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "SUBMISSION_FAILED") || isSafeOneTimeKeyError(err, "HALTED")).toBe(true);
    const st = await fx.store.read();
    expect(st.halt?.code).toBe("RECOVERY_FAILED");
    expect(fx.alerts.some((a) => a.level === "critical" && a.adminActions.length > 0)).toBe(true);
    expect(st.keys[st.activeKeyId!]!.state).toBe("EXPOSED_AUTHORIZED");
    // relayer back: recoverPendingRotation clears the halt and completes
    fx.relayer.script = [];
    const status = await fx.client.recoverPendingRotation();
    expect(status.halted).toBe(false);
    expect(status.pendingOperations).toEqual([]);
    expect(await fx.balanceOf(fx.counterparty)).toBeLessThanOrEqual(amount);
    const after = await fx.store.read();
    expect(after.keys[after.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
    expect(await fx.owners()).toEqual([after.keys[after.activeKeyId!]!.address]);
  });

  it("EC-12 dropped transaction: RECEIPT_TIMEOUT, then recoverPendingRotation re-broadcasts", async () => {
    const fx = await setup();
    const client = fx.newClient({ receiptTimeoutMs: 1_000 });
    fx.relayer.script = ["drop"];
    const err = await client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "RECEIPT_TIMEOUT")).toBe(true);
    const pending = await client.getStatus();
    expect(pending.pendingOperations).toHaveLength(1);
    expect(pending.activeKey?.state).toBe("SUBMITTED");
    const status = await client.recoverPendingRotation();
    expect(status.pendingOperations).toEqual([]);
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount);
    expect(fx.relayer.seen[1]!.data).toBe(fx.relayer.seen[0]!.data);
  });

  it("EC-19 (V1, no guard) replaced transaction: a different transaction consumed the nonce, owner unchanged: FAILED, rotation at the next nonce", async () => {
    // With the rotation guard the replacement cannot execute without rotating (guard.test.ts, 04 EC-49)
    const fx = await setup({ rotationGuard: false });
    const client = fx.newClient({ receiptTimeoutMs: 1_000 });
    fx.relayer.script = ["drop"];
    const err = await client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "RECEIPT_TIMEOUT")).toBe(true);
    // the same key signs another transaction at the same nonce (e.g. a replacement built by other tooling); it is mined instead
    await outOfBand(fx, [encodeRolesCall(fx.arch.zodiacRoles, ROLE_KEY, fx.transfer(fx.counterparty, 1n))]);
    const status = await client.recoverPendingRotation();
    expect(status.pendingOperations).toEqual([]);
    const st = await fx.store.read();
    const original = st.operations.find((o) => o.kind === "execute")!;
    expect(original.status).toBe("FAILED");
    expect(st.keys[original.successorKeyId]!.state).toBe("RETIRED"); // abandoned, never authorized
    const recovery = st.operations.find((o) => o.kind === "recovery")!;
    expect(recovery.safeTx.nonce).toBe(original.safeTx.nonce + 1n);
    expect(await fx.owners()).toEqual([st.keys[recovery.successorKeyId]!.address]);
    expect(await fx.balanceOf(fx.counterparty)).toBe(1n); // only the replacement executed
    await expectReplayRejected(fx, await fx.payloadOf(original));
    expect(fx.alerts.map((a) => a.message).join("\n")).toMatch(/nonce consumed without rotation/);
    await client.execute(fx.transfer(fx.counterparty, amount)); // expected nonce follows the recovery
  });

  it("EC-13 mined revert (state changed before inclusion): EXECUTION_FAILED, rotation-only recovery, signature invalidated", async () => {
    const fx = await setup();
    const balance = await fx.balanceOf(fx.arch.treasurySafe);
    fx.relayer.script = [
      async (req) => {
        await setTreasuryBalance(fx, 0n); // front-run: the Treasury no longer holds the funds
        return fx.baseRelayer.submit({ ...req, gas: 1_000_000n });
      },
    ];
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "EXECUTION_FAILED")).toBe(true);
    const st = await fx.store.read();
    const original = st.operations.find((o) => o.kind === "execute")!;
    const recovery = st.operations.find((o) => o.kind === "recovery")!;
    expect(original.revertedTxHash).toBeDefined();
    expect(original.status).toBe("SUPERSEDED");
    expect(recovery.supersedes).toBe(original.id);
    expect(recovery.status).toMatch(/CONFIRMED|FINALIZED/);
    expect(recovery.safeTx.nonce).toBe(original.safeTx.nonce); // same nonce: the disclosed signature is dead
    expect(await fx.owners()).toEqual([st.keys[original.successorKeyId]!.address]);
    expect(st.keys[st.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
    await setTreasuryBalance(fx, balance);
    await expectReplayRejected(fx, await fx.payloadOf(original));
    expect(await fx.balanceOf(fx.counterparty)).toBe(0n); // never re-executed
    await fx.client.execute(fx.transfer(fx.counterparty, amount)); // the caller may retry
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount);
  });

  it("EC-13 insufficient gas from the relayer: mined revert, rotation-only recovery", async () => {
    const fx = await setup();
    fx.relayer.script = [{ gas: 70_000n }];
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "EXECUTION_FAILED")).toBe(true);
    const original = (await opsOf(fx, "execute"))[0]!;
    expect(original.revertedTxHash).toBeDefined();
    expect(original.status).toBe("SUPERSEDED");
    await expectReplayRejected(fx, await fx.payloadOf(original));
    expect(await fx.balanceOf(fx.counterparty)).toBe(0n);
    const st = await fx.store.read();
    expect(await fx.owners()).toEqual([st.keys[st.activeKeyId!]!.address]);
  });

  it("EC-20 relayer mines a different transaction and returns its hash: FAILED, rotation with a new successor", async () => {
    const fx = await setup();
    fx.relayer.script = [async () => fx.deployer.sendTransaction({ to: fx.arch.operatorSafe, value: 0n })];
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "EXECUTION_FAILED")).toBe(true);
    expect(fx.alerts.some((a) => a.level === "critical" && a.code === "EXPOSED_KEY_AUTHORIZED")).toBe(true);
    await fx.client.finalize();
    const st = await fx.store.read();
    const original = st.operations.find((o) => o.kind === "execute")!;
    expect(original.status).toBe("FAILED");
    expect(st.keys[original.successorKeyId]!.state).toBe("RETIRED"); // abandoned, never used
    const recovery = st.operations.find((o) => o.kind === "recovery")!;
    expect(recovery.status).toMatch(/CONFIRMED|FINALIZED/);
    expect(await fx.owners()).toEqual([st.keys[recovery.successorKeyId]!.address]);
    // the relayer still holds the original signed bytes; the nonce they need is gone
    await expectReplayRejected(fx, await fx.payloadOf(original));
    expect(await fx.balanceOf(fx.counterparty)).toBe(0n);
  });
});

// ======================================================================= crashes and concurrency

describe("crashes, restarts and concurrency", () => {
  it("EC-17 crash after signing, before broadcast: a new process re-broadcasts the persisted bytes", async () => {
    const fx = await setup();
    fx.relayer.script = ["hang-before-send"];
    void fx.client.execute(fx.transfer(fx.counterparty, amount)).catch(() => undefined); // never settles: "crashed"
    const op = await until(async () => {
      const o = (await fx.store.read()).operations.at(-1);
      return o && o.status === "SIGNED" && o.submitAttempts === 1 ? o : undefined;
    });
    unlinkSync(fx.store.lockFile); // the crashed process's lock (same pid here, so not detectable as stale)
    const restarted = fx.newClient({ store: new FileStateStore(fx.store.dir, fx.store.scope) });
    const status = await restarted.recoverPendingRotation();
    expect(status.pendingOperations).toEqual([]);
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount);
    const done = (await fx.store.read()).operations.find((o) => o.id === op.id)!;
    expect(done.status).toMatch(/CONFIRMED|FINALIZED/);
    expect(fx.relayer.seen.at(-1)!.data).toBe(await fx.payloadOf(op));
  });

  it("EC-18 crash after broadcast (hash never recorded): recovery finds ExecutionSuccess on chain", async () => {
    const fx = await setup();
    fx.relayer.script = ["hang-after-send"];
    void fx.client.execute(fx.transfer(fx.counterparty, amount)).catch(() => undefined);
    const op = await until(async () => {
      const o = (await fx.store.read()).operations.at(-1);
      if (!o || o.status !== "SIGNED") return undefined;
      const owners = await fx.owners();
      return owners[0] !== fx.arch.initialKey.address ? o : undefined;
    });
    expect(op.submissions).toEqual([]);
    unlinkSync(fx.store.lockFile);
    const restarted = fx.newClient({ store: new FileStateStore(fx.store.dir, fx.store.scope) });
    await restarted.recoverPendingRotation();
    const st = await fx.store.read();
    expect(st.operations.find((o) => o.id === op.id)!.status).toMatch(/CONFIRMED|FINALIZED/);
    expect(st.keys[st.activeKeyId!]!.address).toBe((await fx.owners())[0]);
    expect(fx.relayer.seen).toHaveLength(1); // nothing re-broadcast
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount);
  });

  it("EC-16 crash while signing (nothing produced): the prepared operation and its successor are abandoned", async () => {
    const km = new ReusingKeyManager(new MockKmsKeyManager());
    const fx = await setup({ keyManager: km });
    km.hangSigning = true;
    void fx.client.execute(fx.transfer(fx.counterparty, amount)).catch(() => undefined);
    const prepared = await until(async () => {
      const o = (await fx.store.read()).operations.at(-1);
      return o?.status === "PREPARED" && km.signingStarted ? o : undefined;
    });
    km.hangSigning = false;
    unlinkSync(fx.store.lockFile);
    const restarted = fx.newClient({ store: new FileStateStore(fx.store.dir, fx.store.scope) });
    await restarted.recoverPendingRotation();
    const st = await fx.store.read();
    expect(st.operations.find((o) => o.id === prepared.id)!.status).toBe("ABANDONED");
    expect(st.keys[prepared.successorKeyId]!.state).toBe("RETIRED");
    expect(st.keys[st.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
    await restarted.execute(fx.transfer(fx.counterparty, amount));
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount);
  });

  it("EC-25 concurrent calls in one process are serialized; each rotates from the previous owner", async () => {
    const fx = await setup();
    const results = await Promise.all([1n, 2n, 3n].map((n) => fx.client.execute(fx.transfer(fx.counterparty, n))));
    const ordered = [...results].sort((a, b) => Number(a.blockNumber - b.blockNumber));
    for (let i = 1; i < ordered.length; i++) expect(ordered[i]!.previousOwner).toBe(ordered[i - 1]!.newOwner);
    expect(await fx.owners()).toEqual([ordered.at(-1)!.newOwner]);
    expect(await fx.balanceOf(fx.counterparty)).toBe(6n);
  });

  it("EC-26/27 another process holds the lock: LOCKED; a stale lock from a dead process is broken", async () => {
    const fx = await setup();
    const other = new FileStateStore(fx.store.dir, fx.store.scope);
    const release = await other.lock("other-process");
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "LOCKED")).toBe(true);
    await release();
    writeFileSync(fx.store.lockFile, JSON.stringify({ pid: 2 ** 22 + 12345, host: hostname(), holder: "dead" }));
    await fx.client.execute(fx.transfer(fx.counterparty, amount));
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount);
  });
});

// ======================================================================= reorgs

describe("reorgs", () => {
  it("EC-14 the confirming block is reorganized away: re-broadcast identical bytes; executes exactly once", async () => {
    const fx = await setup({ confirmations: 3 });
    const res = await fx.client.execute(fx.transfer(fx.counterparty, amount));
    const opId = res.operationId;
    await fx.anvil.testClient.request({ method: "anvil_reorg" as never, params: [1, []] as never });
    await fx.anvil.testClient.mine({ blocks: 3 });
    await fx.client.finalize();
    const mid = await fx.store.read();
    const op = mid.operations.find((o) => o.id === opId)!;
    // anvil_reorg drops the reorganized transactions: the old key is the owner again
    expect(op.status).toBe("SIGNED");
    expect(await fx.owners()).toEqual([res.previousOwner]);
    expect(mid.keys[mid.activeKeyId!]!.address).toBe(res.previousOwner);
    expect(mid.keys[op.signerKeyId]!.state).toBe("EXPOSED_AUTHORIZED");
    expect(mid.keys[op.successorKeyId]!.state).toBe("GENERATED");
    expect(fx.alerts.map((a) => a.message).join("\n")).toMatch(/reorganized/);
    expect(await fx.balanceOf(fx.counterparty)).toBe(0n);
    await fx.client.recoverPendingRotation();
    await fx.anvil.testClient.mine({ blocks: 3 });
    await fx.client.finalize();
    const st = await fx.store.read();
    expect(st.operations.find((o) => o.id === opId)!.status).toBe("FINALIZED");
    expect(await fx.owners()).toEqual([res.newOwner]);
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount); // exactly once
  });
});

// ======================================================================= compromise and drift

describe("compromise, bypass and configuration drift", () => {
  it("EC-5/28 owner replaced outside the SDK: HALTED, critical alert with admin actions; admins revoke", async () => {
    const fx = await setup();
    const thief = privateKeyToAddress(generatePrivateKey());
    const current = (await fx.owners())[0]!;
    await outOfBand(fx, [encodeSwapOwner(fx.arch.operatorSafe, current, thief)]);
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "HALTED")).toBe(true);
    const alert = fx.alerts.find((a) => a.code === "COMPROMISE_SUSPECTED")!;
    expect(alert.level).toBe("critical");
    expect(alert.adminActions.length).toBe(2);
    const st = await fx.store.read();
    expect(st.keys[st.activeKeyId!]!.state).toBe("COMPROMISED");
    const report = await fx.client.getExposureReport();
    expect(report.exposedAndAuthorized).toEqual([thief]);
    // Treasury admins revoke without operator cooperation
    await fx.asAdmins(alert.adminActions);
    expect(await isRoleMember(fx.anvil.publicClient, fx.arch.zodiacRoles, ROLE_KEY, fx.arch.operatorSafe)).toBe(false);
    expect(isSafeOneTimeKeyError(await fx.client.execute(fx.transfer(fx.counterparty, 1n)).catch((e) => e), "HALTED")).toBe(true);
  });

  it("EC-29 (V1, no guard) active key signs outside the SDK without changing owner (installs a fallback handler): compromise, not drift", async () => {
    // With the rotation guard this transaction reverts on chain (guard.test.ts, 04 EC-49)
    const fx = await setup({ rotationGuard: false });
    const setHandler: InnerCall = {
      to: fx.arch.operatorSafe,
      value: 0n,
      data: encodeFunctionData({ abi: safeOwnerAbi, functionName: "setFallbackHandler", args: [COMPATIBILITY_FALLBACK_HANDLER.address] }),
    };
    await outOfBand(fx, [setHandler]);
    const cfg = await fx.client.verifyConfiguration();
    expect(cfg.checks.find((c) => c.id === "operator-no-fallback-handler")?.ok).toBe(false);
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "HALTED")).toBe(true);
    expect(err.message).toMatch(/EC-29/);
    const st = await fx.store.read();
    expect(st.halt?.code).toBe("COMPROMISE_SUSPECTED");
    expect(st.keys[st.activeKeyId!]!.state).toBe("COMPROMISED");
    expect((await fx.client.getExposureReport()).currentOwner.exposed).toBe(true);
  });

  it("EC-8 administrators change the Roles configuration: HALTED until they accept the new baseline", async () => {
    const fx = await setup();
    const extra = privateKeyToAddress(generatePrivateKey()) as Address;
    await fx.asAdmins([
      { to: fx.arch.zodiacRoles, data: encodeFunctionData({ abi: rolesAbi, functionName: "assignRoles", args: [extra, [ROLE_KEY], [true]] }) },
    ]);
    const err = await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "HALTED")).toBe(true);
    expect((await fx.store.read()).halt?.code).toBe("CONFIGURATION_DRIFT");
    expect(fx.alerts.some((a) => a.code === "CONFIGURATION_DRIFT")).toBe(true);
    expect(isSafeOneTimeKeyError(await fx.client.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e), "HALTED")).toBe(true);
    await fx.client.acceptConfiguration();
    await fx.client.execute(fx.transfer(fx.counterparty, amount));
    expect(await fx.balanceOf(fx.counterparty)).toBe(amount);
  });

  it("EC-7 RPC on the wrong chain: CHAIN_MISMATCH before anything else", async () => {
    const fx = await setup();
    const wrong = fx.newClient({ chainId: fx.anvil.chainId + 1 });
    const err = await wrong.execute(fx.transfer(fx.counterparty, amount)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "CHAIN_MISMATCH") || isSafeOneTimeKeyError(err, "CONFIG_INVALID")).toBe(true);
    expect(await lastOp(fx)).toBeUndefined();
  });
});
