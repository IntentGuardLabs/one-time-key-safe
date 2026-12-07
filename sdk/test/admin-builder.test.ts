/**
 * Administrative operations through the builder (blueprints/01 "Treasury administrative operations", 04 EC-47/48):
 * buildAdminTransaction → owners sign → finalizeAdminTransaction → the customer submits → settleAdminTransaction.
 * Every signing owner is replaced in the transaction that discloses their signatures; no relayer is configured.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createWalletClient, encodeFunctionData, http, type Address, type Hex, type LocalAccount } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  SafeOneTimeKeySDK,
  isSafeOneTimeKeyError,
  prepareAdminOperation,
  readSafeState,
  signAdminOperation,
  type AdminCall,
  type AdminTransactionRequest,
  type SafeOneTimeKeyClient,
  type SafeOneTimeKeyClientConfig,
  type SafeOneTimeKeyError,
  type ErrorCode,
  type TransactionPayload,
} from "../src/index.js";
import { erc20, localFixture, type Fixture } from "./helpers/fixture.js";

const SUBMITTER: Hex = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba"; // anvil account 5

let f: Fixture;
let submitter: ReturnType<typeof createWalletClient>;

function customer(overrides: Partial<SafeOneTimeKeyClientConfig> = {}): SafeOneTimeKeyClient {
  const { relayer: _relayer, store, ...rest } = f.config;
  return new SafeOneTimeKeySDK({ ...rest, stateStore: store!, ...overrides });
}
const fresh = (n: number) => Array.from({ length: n }, () => privateKeyToAccount(generatePrivateKey()));
const request = (calls: AdminCall[], signers: LocalAccount[], next: LocalAccount[]): AdminTransactionRequest => ({
  calls,
  signers: signers.map((a) => a.address),
  replacements: signers.map((a, i) => ({ oldOwner: a.address, newOwner: next[i]!.address })),
});
/** Treasury call: approve(spender, amount) on the mock token, executed by the Treasury. */
const approve = (spender: Address, amount: bigint): AdminCall => ({ to: f.token, data: encodeFunctionData({ abi: erc20, functionName: "approve", args: [spender, amount] }) });
const allowance = (spender: Address) => f.anvil.publicClient.readContract({ address: f.token, abi: erc20, functionName: "allowance", args: [f.arch.treasurySafe, spender] });
const submit = (payload: TransactionPayload, gas?: bigint) =>
  submitter.sendTransaction({ ...payload, ...(gas ? { gas } : {}), account: submitter.account!, chain: f.anvil.publicClient.chain! });
const records = async () => (await f.store.read()).adminOperations ?? [];
async function rejects(p: Promise<unknown>, code: ErrorCode) {
  const e = await p.then(
    () => undefined,
    (x: unknown) => x,
  );
  expect(isSafeOneTimeKeyError(e, code), `expected ${code}, got ${String(e)}`).toBe(true);
  return e as SafeOneTimeKeyError;
}

beforeAll(async () => {
  f = await localFixture();
  submitter = createWalletClient({ account: privateKeyToAccount(SUBMITTER), transport: http(f.anvil.rpcUrl) });
});
afterAll(async () => {
  await f?.stop();
});

describe("administrative builder", () => {
  it("build → owners sign → finalize → customer submits → settle; signers replaced, baseline re-captured", async () => {
    const sdk = customer();
    const spender = fresh(1)[0]!.address;
    const signers = f.admins.slice(0, 2);
    const next = fresh(2);
    const prepared = await sdk.buildAdminTransaction(request([approve(spender, 7n)], signers, next));
    expect(prepared.treasurySafe).toBe(f.arch.treasurySafe);
    expect((await sdk.getStatus()).pendingAdminOperations).toMatchObject([{ safeTxHash: prepared.safeTxHash, status: "PREPARED", signers: [] }]);

    const sigs = await signAdminOperation(prepared, signers);
    const payload = await sdk.finalizeAdminTransaction(prepared, sigs);
    expect(Object.keys(payload).sort()).toEqual(["data", "to", "value"]);
    expect(payload).toMatchObject({ to: f.arch.treasurySafe, value: 0n });
    expect(readFileSync(join(f.store.dir, "state.json"), "utf8").toLowerCase()).not.toContain(payload.data.slice(2).toLowerCase()); // sealed
    expect(await sdk.finalizeAdminTransaction(prepared, sigs)).toEqual(payload); // idempotent
    expect((await sdk.getStatus()).pendingAdminOperations).toMatchObject([{ status: "SIGNED", signers: prepared.signers }]);

    const hash = await submit(payload);
    const r = await sdk.settleAdminTransaction(hash);
    expect(r.rotated).toEqual(prepared.replacements);
    expect(r.checks.every((c) => c.ok)).toBe(true);
    expect((await readSafeState(f.anvil.publicClient, f.arch.treasurySafe)).owners).toEqual(prepared.ownersAfter);
    expect(await allowance(spender)).toBe(7n);
    expect((await sdk.settleAdminTransaction(hash)).txHash).toBe(hash); // idempotent
    expect((await records()).find((a) => a.safeTxHash === prepared.safeTxHash)).toMatchObject({ status: "CONFIRMED", inclusion: { txHash: hash } });
    f.admins.splice(0, 2, ...next);

    // the change is known and verified: not drift; the operator path continues
    expect((await sdk.verifyConfiguration()).ok).toBe(true);
    const b = await sdk.buildRotation();
    await sdk.settle(await submit(b.payload));
    expect((await sdk.getStatus()).pendingAdminOperations).toEqual([]);
  });

  it("EC-47 one pending admin payload; a rotation-only cancel replacing its signers supersedes it; signers' exposure is alerted", async () => {
    const sdk = customer({ exposureAlerts: { warningAfterMs: 0, criticalAfterMs: 3_600_000 } });
    const spender = fresh(1)[0]!.address;
    const signers = f.admins.slice(0, 2);
    const a = await sdk.buildAdminTransaction(request([approve(spender, 9n)], signers, fresh(2)));
    const payloadA = await sdk.finalizeAdminTransaction(a, await signAdminOperation(a, signers));

    await sdk.getStatus(); // monitoring tick: these owners signed and are still owners
    const alert = f.alerts.findLast((x) => x.code === "EXPOSURE_DURATION" && x.details.safeTxHash === a.safeTxHash)!;
    expect(alert).toMatchObject({ level: "warning", adminActions: [] });
    expect(alert.details.exposedAuthorized).toEqual(a.signers);

    await rejects(sdk.buildAdminTransaction(request([approve(spender, 1n)], signers, fresh(2))), "OPERATION_PENDING");
    // rotation-only, but it leaves one exposed signer in place: refused
    const partial = [signers[0]!, f.admins[2]!];
    await rejects(sdk.buildAdminTransaction(request([], partial, fresh(2))), "OPERATION_PENDING");

    const next = fresh(2);
    const cancel = await sdk.buildAdminTransaction(request([], signers, next));
    expect(cancel.safeTx.nonce).toBe(a.safeTx.nonce);
    const payloadC = await sdk.finalizeAdminTransaction(cancel, await signAdminOperation(cancel, signers));
    // cancellation is complete only once it executes (01 rule 9)
    expect((await sdk.getStatus()).pendingAdminOperations.map((x) => x.status)).toEqual(["SIGNED", "SIGNED"]);
    await sdk.settleAdminTransaction(await submit(payloadC));
    f.admins.splice(0, 2, ...next);

    const recs = await records();
    expect(recs.find((x) => x.safeTxHash === a.safeTxHash)!.status).toBe("SUPERSEDED");
    expect(recs.find((x) => x.safeTxHash === cancel.safeTxHash)!.supersedes).toBe(a.safeTxHash);
    expect((await sdk.getStatus()).pendingAdminOperations).toEqual([]);
    await expect(f.anvil.publicClient.call({ account: submitter.account!, to: payloadA.to, data: payloadA.data })).rejects.toThrow(); // nonce consumed
    expect(await allowance(spender)).toBe(0n);
    const tick = f.alerts.length;
    await sdk.getStatus();
    expect(f.alerts.length).toBe(tick); // signers replaced: no further admin exposure
  });

  it("EC-48 unrelated hash, mined revert (identical payload again), then settled", async () => {
    const sdk = customer();
    const spender = fresh(1)[0]!.address;
    const signers = f.admins.slice(0, 2);
    const next = fresh(2);
    const p = await sdk.buildAdminTransaction(request([approve(spender, 11n)], signers, next));
    const sigs = await signAdminOperation(p, signers);
    const payload = await sdk.finalizeAdminTransaction(p, sigs);

    const unrelated = await submitter.sendTransaction({ to: f.counterparty, value: 1n, account: submitter.account!, chain: f.anvil.publicClient.chain! });
    await f.anvil.publicClient.waitForTransactionReceipt({ hash: unrelated });
    await rejects(sdk.settleAdminTransaction(unrelated), "UNKNOWN_TRANSACTION");
    const hint = await rejects(sdk.settle(unrelated), "UNKNOWN_TRANSACTION");
    expect(hint.message).toMatch(/settleAdminTransaction/);

    const bad = await submit(payload, 60_000n);
    expect((await f.anvil.publicClient.waitForTransactionReceipt({ hash: bad })).status).toBe("reverted");
    const e = await rejects(sdk.settleAdminTransaction(bad), "EXECUTION_FAILED");
    expect(e.details?.exposedAuthorized).toEqual(p.signers);
    expect(await sdk.finalizeAdminTransaction(p, sigs)).toEqual(payload); // the same bytes, valid while the nonce is unconsumed

    const r = await sdk.settleAdminTransaction(await submit(payload));
    expect(r.checks.every((c) => c.ok)).toBe(true);
    expect((await records()).find((x) => x.safeTxHash === p.safeTxHash)).toMatchObject({ status: "CONFIRMED", submitAttempts: 2, revertedTxHash: bad });
    expect(await allowance(spender)).toBe(11n);
    f.admins.splice(0, 2, ...next);
  });

  it("refusals: not built by the builder, abandoned by a newer build, undeclared signer; the relayer path settles the record", async () => {
    const sdk = customer();
    const signers = f.admins.slice(0, 2);
    const stateless = await prepareAdminOperation(f.anvil.publicClient, {
      chainId: f.anvil.chainId,
      treasurySafe: f.arch.treasurySafe,
      ...request([approve(f.vault, 1n)], signers, fresh(2)),
    });
    await rejects(sdk.finalizeAdminTransaction(stateless, await signAdminOperation(stateless, signers)), "ADMIN_ROTATION_INVALID");

    const x = await sdk.buildAdminTransaction(request([approve(f.vault, 2n)], signers, fresh(2)));
    const next = fresh(2);
    const y = await sdk.buildAdminTransaction(request([approve(f.vault, 3n)], signers, next));
    expect((await records()).find((r) => r.safeTxHash === x.safeTxHash)!.status).toBe("ABANDONED"); // no signatures were given for it
    await rejects(sdk.finalizeAdminTransaction(x, await signAdminOperation(x, signers)), "ADMIN_STATE_CHANGED");
    await rejects(sdk.finalizeAdminTransaction(y, await signAdminOperation(y, [signers[0]!, f.admins[2]!])), "SIGNATURE_INVALID");

    // executed through the relayer convenience instead: the builder record is settled too
    await f.client.executeAdminOperation(y, await signAdminOperation(y, signers));
    f.admins.splice(0, 2, ...next);
    expect((await records()).find((r) => r.safeTxHash === y.safeTxHash)!.status).toBe("CONFIRMED");
    await rejects(sdk.finalizeAdminTransaction(y, await signAdminOperation(y, signers)), "ADMIN_STATE_CHANGED");
    expect((await sdk.verifyConfiguration()).ok).toBe(true);
  });
});
