/**
 * Payload custody and exposure monitoring (blueprints/01 rule 9 and "Exposure monitoring", 04 EC-43…EC-46, review
 * decisions on attempt counters). A signed payload is a bearer authorization: sealed at rest, never logged, and its
 * age escalates alerts; recovery is never refused because of attempt counts.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createWalletClient, decodeFunctionData, http, parseUnits, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  AesGcmPayloadVault,
  SafeOneTimeKeyError,
  SafeOneTimeKeySDK,
  isSafeOneTimeKeyError,
  type SafeOneTimeKeyClient,
  type SafeOneTimeKeyClientConfig,
  type ErrorCode,
} from "../src/index.js";
import { safeAbi } from "../src/abi.js";
import { operatorPayloadAad } from "../src/vault.js";
import { localFixture, type Fixture } from "./helpers/fixture.js";

const SUBMITTER: Hex = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"; // anvil account 4

let f: Fixture;
let submitter: ReturnType<typeof createWalletClient>;

/** The customer's client: no relayer; optional overrides (alert thresholds, another vault). */
function customer(overrides: Partial<SafeOneTimeKeyClientConfig> = {}): SafeOneTimeKeyClient {
  const { relayer: _relayer, store, ...rest } = f.config;
  return new SafeOneTimeKeySDK({ ...rest, stateStore: store!, ...overrides });
}
const submit = (payload: { to: Hex; value: bigint; data: Hex }, gas?: bigint) =>
  submitter.sendTransaction({ ...payload, ...(gas ? { gas } : {}), account: submitter.account!, chain: f.anvil.publicClient.chain! });
const stateFile = () => readFileSync(join(f.store.dir, "state.json"), "utf8").toLowerCase();
const signatureOf = (data: Hex) => (decodeFunctionData({ abi: safeAbi, data }).args[9] as Hex).slice(2).toLowerCase();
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

describe("payload custody (01 rule 9)", () => {
  it("payloadVault is required", () => {
    const { payloadVault: _v, ...rest } = f.config;
    expect(() => new SafeOneTimeKeySDK(rest as SafeOneTimeKeyClientConfig)).toThrow(/payloadVault required/);
  });

  it("state.json holds the payload only sealed; the blob opens only with its key and its own record", async () => {
    const sdk = customer();
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("1", 18)));
    const text = stateFile();
    expect(text).not.toContain(b.payload.data.slice(2).toLowerCase());
    expect(text).not.toContain(signatureOf(b.payload.data)); // not even the bare signature
    const op = (await f.store.read()).operations.find((o) => o.id === b.operationId)!;
    expect(Object.keys(op)).not.toContain("execCalldata");
    expect(Object.keys(op)).not.toContain("signature");
    expect(await f.payloadOf(op)).toBe(b.payload.data);
    // another key, another record (AAD), or a modified blob: refused
    await expect(new AesGcmPayloadVault(generatePrivateKey()).open(op.sealedPayload!, operatorPayloadAad(f.anvil.chainId, f.arch.operatorSafe, op.id, op.safeTxHash))).rejects.toThrow();
    await expect(f.payloadVault.open(op.sealedPayload!, operatorPayloadAad(f.anvil.chainId, f.arch.operatorSafe, "another-op", op.safeTxHash))).rejects.toThrow();
    const raw = Buffer.from(op.sealedPayload!.sealed, "base64");
    raw[raw.length - 1]! ^= 1;
    await expect(f.payloadVault.open({ ...op.sealedPayload!, sealed: raw.toString("base64") }, operatorPayloadAad(f.anvil.chainId, f.arch.operatorSafe, op.id, op.safeTxHash))).rejects.toThrow();
    await sdk.settle(await submit(b.payload));
  });

  it("EC-45 a relayer error quoting the payload is redacted from logs, alerts, the halt reason and errors", async () => {
    const seen: Hex[] = [];
    const leaky = { id: "leaky", submit: async (req: { data: Hex }) => (seen.push(req.data), Promise.reject(new Error(`send failed. Request Arguments: data: ${req.data}`))) };
    const client = f.newClient({ relayer: leaky });
    const err = (await client.execute(f.transfer(f.counterparty, 1n)).catch((e) => e)) as SafeOneTimeKeyError;
    expect(isSafeOneTimeKeyError(err)).toBe(true);
    const s = await f.store.read();
    expect(s.halt?.code).toBe("RECOVERY_FAILED");
    const secrets = [...new Set(seen)].flatMap((d) => [d.slice(2).toLowerCase(), signatureOf(d)]);
    expect(secrets.length).toBeGreaterThan(1);
    const surfaces = [f.logs.join("\n"), JSON.stringify(f.alerts.map(({ adminActions: _a, ...rest }) => rest)), s.halt!.reason, err.message, JSON.stringify(err.details ?? {})]
      .join("\n")
      .toLowerCase();
    for (const secret of secrets) expect(surfaces).not.toContain(secret);
    expect(surfaces).toMatch(/redacted \d+ bytes/);
    // recovery after RECOVERY_FAILED is never refused (review decision 3): the customer's client finishes it
    const rec = await customer().recover();
    expect(rec.submit?.kind).toBe("recovery");
    await customer().settle(await submit(rec.submit!.payload));
    expect((await customer().getStatus()).pendingOperations).toEqual([]);
  });
});

describe("attempt counters and exposure duration (review decision 3, 04 EC-43/44)", () => {
  it("counters are persisted and never reset by recover(); a mined-reverted recovery rotation is handed back identically (EC-44)", async () => {
    const sdk = customer();
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("2", 18)));
    const first = await sdk.recover();
    expect(first.submit?.operationId).toBe(b.operationId); // identical bytes
    const second = await sdk.recover();
    expect(second.submit?.payload.data).toBe(b.payload.data);
    let st = await sdk.getStatus();
    expect(st.pendingOperations).toMatchObject([{ id: b.operationId, submitAttempts: 0, recoveryAttempts: 2 }]);

    // cancel: rotation-only at the same nonce. Cancellation is complete only once it executes (01 rule 9)
    const cancel = (await sdk.recover({ cancel: true })).submit!;
    expect(cancel.supersedes).toBe(b.operationId);
    st = await sdk.getStatus();
    expect(st.pendingOperations.map((o) => o.id)).toEqual([b.operationId, cancel.operationId]);

    // submitted with too little gas: mined revert
    const reverted = await submit(cancel.payload, 70_000n);
    expect((await f.anvil.publicClient.waitForTransactionReceipt({ hash: reverted })).status).toBe("reverted");
    await rejects(sdk.settle(reverted), "EXECUTION_FAILED");
    // EC-44: the same rotation-only bytes again (no new signature), never refused
    const again = (await sdk.recover()).submit!;
    expect(again.operationId).toBe(cancel.operationId);
    expect(again.payload.data).toBe(cancel.payload.data);
    st = await sdk.getStatus();
    // not reset; the cancel pass counted as the third (later passes resolve the cancel, the latest in the chain)
    expect(st.pendingOperations.find((o) => o.id === b.operationId)?.recoveryAttempts).toBe(3);
    expect(st.pendingOperations.find((o) => o.id === cancel.operationId)).toMatchObject({ submitAttempts: 1, recoveryAttempts: 1 });
    await sdk.settle(await submit(again.payload));
    const s = await f.store.read();
    expect(s.operations.find((o) => o.id === b.operationId)!.status).toBe("SUPERSEDED");
    await expect(f.anvil.publicClient.call({ to: b.payload.to, data: b.payload.data })).rejects.toThrow(); // nonce consumed
  });

  it("EC-43 exposure duration escalates warning → critical, once each, persisted across restarts; status and report show the age", async () => {
    const thresholds = { exposureAlerts: { warningAfterMs: 150, criticalAfterMs: 900 } };
    const sdk = customer(thresholds);
    const b = await sdk.buildRotation();
    const count = () => f.alerts.filter((a) => a.code === "EXPOSURE_DURATION" && a.details.key === b.signer).length;
    const before = count();
    await new Promise((r) => setTimeout(r, 200));
    let st = await sdk.getStatus();
    expect(count()).toBe(before + 1);
    expect(f.alerts.at(-1)).toMatchObject({ level: "warning", code: "EXPOSURE_DURATION", details: { operation: b.operationId, submitted: false } });
    expect(st.exposure).toMatchObject({ address: b.signer, state: "SIGNATURE_CREATED", alertLevel: "warning" });
    expect(st.exposure!.exposedForMs).toBeGreaterThanOrEqual(150);
    expect(st.pendingOperations[0]!.signedAt).toBeDefined();
    await sdk.getStatus();
    expect(count()).toBe(before + 1); // once per level

    await new Promise((r) => setTimeout(r, 800));
    await customer(thresholds).getStatus(); // a restarted process: the level is in the store
    expect(count()).toBe(before + 2);
    const critical = f.alerts.at(-1)!;
    expect(critical.level).toBe("critical");
    expect(critical.adminActions.length).toBeGreaterThan(0); // revocation, ready to sign
    await customer(thresholds).getStatus();
    expect(count()).toBe(before + 2);

    const report = await sdk.getExposureReport();
    expect(report.pendingPayloads).toMatchObject([{ kind: "operator", id: b.operationId, submitted: false, signers: [b.signer] }]);
    expect(report.pendingPayloads[0]!.exposedForMs).toBeGreaterThanOrEqual(900);

    // escalation never blocks: submit, settle, exposure gone
    await sdk.settle(await submit(b.payload));
    st = await sdk.getStatus();
    expect(st.exposure).toBeUndefined();
    expect((await sdk.getExposureReport()).pendingPayloads).toEqual([]);
  });

  it("getStatus() does not wait for a lock held by another process: read-only status", async () => {
    const release = await f.store.lock("another-process");
    try {
      const st = await customer().getStatus();
      expect(st.halted).toBe(false);
    } finally {
      await release();
    }
  });
});

describe("EC-46 vault cannot open the payload", () => {
  it("settle attributes by the receipt; recover() rotates at the same nonce instead of handing back identical bytes", async () => {
    const sdk = customer();
    const wrongVault = customer({ payloadVault: new AesGcmPayloadVault(generatePrivateKey()) });
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, 3n));
    const r = await wrongVault.settle(await submit(b.payload));
    expect(r.operationId).toBe(b.operationId);
    expect(f.logs.join("\n")).toMatch(/sealed payload cannot be opened/);

    const c = await sdk.buildTransaction(f.transfer(f.counterparty, 4n));
    const rec = (await wrongVault.recover()).submit!;
    expect(rec.kind).toBe("recovery");
    expect(rec.supersedes).toBe(c.operationId);
    expect(rec.operatorNonce).toBe(c.operatorNonce);
    await wrongVault.settle(await submit(rec.payload));
    expect((await f.store.read()).operations.find((o) => o.id === c.operationId)!.status).toBe("SUPERSEDED");
  });
});
