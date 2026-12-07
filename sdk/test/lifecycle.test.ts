import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { getAddress, parseUnits, type Hex } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isSafeOneTimeKeyError } from "../src/index.js";
import { safeAbi as abi } from "../src/abi.js";
import { localFixture, type Fixture } from "./helpers/fixture.js";

const amount = parseUnits("10", 18);

describe("lifecycle (local Anvil, canonical bytecode)", () => {
  let f: Fixture;
  beforeAll(async () => {
    f = await localFixture();
  });
  afterAll(async () => f?.stop());

  it("deploys and verifies the architecture", async () => {
    const report = await f.client.verifyConfiguration();
    expect(report.checks.filter((c) => !c.ok)).toEqual([]);
    const ids = report.checks.map((c) => c.id);
    for (const id of [
      "operator-proxy-code",
      "operator-singleton",
      "operator-no-fallback-handler",
      "roles-canonical",
      "operator-is-role-member",
      "policy-forbidden-target",
      "roles-config-unchanged",
    ]) {
      expect(ids).toContain(id);
    }
    const status = await f.client.getStatus();
    expect(status.activeKey?.state).toBe("ACTIVE_UNEXPOSED");
    expect(status.onchain.owners).toEqual([f.arch.initialKey.address]);
  });

  it("executes and rotates atomically", async () => {
    const k0 = f.arch.initialKey.address;
    const treasuryNonce = await f.anvil.publicClient.readContract({ address: f.arch.treasurySafe, abi, functionName: "nonce" });
    const res = await f.client.execute(f.transfer(f.counterparty, amount));
    expect(res.previousOwner).toBe(k0);
    expect(res.newOwner).not.toBe(k0);
    expect(await f.owners()).toEqual([res.newOwner]);
    expect(await f.balanceOf(f.counterparty)).toBe(amount);
    expect(res.checks.every((c) => c.ok)).toBe(true);
    // Treasury owners did not sign anything
    expect(await f.anvil.publicClient.readContract({ address: f.arch.treasurySafe, abi, functionName: "nonce" })).toBe(treasuryNonce);
    const st = await f.store.read();
    expect(st.keys[f.arch.initialKey.keyId]!.state).toMatch(/CONFIRMED|FINALIZED|RETIRED/);
    expect(st.keys[st.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
  });

  it("rotates on every operation: consecutive, batch, rotation-only", async () => {
    const seen = new Set<string>((await f.owners()).map(String));
    for (let i = 0; i < 3; i++) {
      const r = await f.client.execute(f.transfer(f.counterparty, 1n));
      expect(seen.has(r.newOwner)).toBe(false);
      seen.add(r.newOwner);
    }
    const batch = await f.client.executeBatch([f.approve(f.vault, 5n), f.transfer(f.counterparty, 7n)]);
    expect(batch.checks.find((c) => c.id === "financial-calls-succeeded")?.detail).toMatch(/^2\/2/);
    const rot = await f.client.rotateKey();
    expect(rot.checks.find((c) => c.id === "financial-calls-succeeded")?.detail).toMatch(/^0\/0/);
    expect(await f.owners()).toEqual([rot.newOwner]);
  });

  it("retires keys at finality; retired keys cannot sign", async () => {
    await f.anvil.testClient.mine({ blocks: 3 });
    await f.client.finalize();
    const st = await f.store.read();
    const retired = Object.values(st.keys).filter((k) => k.state === "RETIRED");
    expect(retired.length).toBeGreaterThanOrEqual(5);
    await expect(f.keyManager.signDigest(retired[0]!.keyId, `0x${"11".repeat(32)}`)).rejects.toThrow();
    // exactly one key is live and unexposed: the current owner
    const live = Object.values(st.keys).filter((k) => k.state === "ACTIVE_UNEXPOSED");
    expect(live.map((k) => k.address)).toEqual(await f.owners());
  });

  it("rejects policy violations before generating or signing anything", async () => {
    const before = await f.store.read();
    const err = await f.client.execute(f.transfer(f.attacker, 1n)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "POLICY_VIOLATION")).toBe(true);
    expect(err.details.reason).toMatchObject({ kind: "policy", status: "ParameterNotAllowed" });
    const err2 = await f.client.execute(f.approve(f.vault, 2n ** 255n)).catch((e) => e);
    expect(err2.details.reason).toMatchObject({ status: "ParameterGreaterThanAllowed" });
    const err3 = await f.client.execute({ to: f.arch.treasurySafe, data: "0x0d582f13" }).catch((e) => e);
    expect(err3.details.reason).toMatchObject({ status: "TargetAddressNotAllowed" });
    const after = await f.store.read();
    expect(Object.keys(after.keys)).toEqual(Object.keys(before.keys)); // no successor generated
    expect(after.keys[after.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED"); // nothing signed
  });

  it("rejects doomed operations by unsigned simulation; the successor is abandoned and retired", async () => {
    const bal = await f.balanceOf(f.arch.treasurySafe);
    // allowed by policy (≤ LIMIT) but more than the Treasury holds? Use the approve+transfer budget: transfer > balance
    await f.anvil.testClient.setStorageAt({
      address: f.token,
      // MockERC20 storage: name(0) symbol(1) totalSupply(2) balanceOf(3)
      index: (await import("viem")).keccak256((await import("viem")).encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [f.arch.treasurySafe, 3n])),
      value: `0x${(5n).toString(16).padStart(64, "0")}` as Hex,
    });
    const sim = await f.client.simulate(f.transfer(f.counterparty, 100n));
    expect(sim).toMatchObject({ ok: false, failedCallIndex: 0 });
    const err = await f.client.execute(f.transfer(f.counterparty, 100n)).catch((e) => e);
    expect(isSafeOneTimeKeyError(err, "SIMULATION_FAILED"), String(err?.code) + " " + String(err?.message) + " " + JSON.stringify(err?.details, (_, v) => (typeof v === "bigint" ? v.toString() : v))).toBe(true);
    const st = await f.store.read();
    const abandoned = st.operations.at(-1)!;
    expect(abandoned.status).toBe("ABANDONED");
    expect(abandoned.sealedPayload).toBeUndefined();
    expect(st.keys[abandoned.successorKeyId]!.state).toBe("RETIRED");
    expect(st.keys[st.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
    // restore
    await f.anvil.testClient.setStorageAt({
      address: f.token,
      index: (await import("viem")).keccak256((await import("viem")).encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [f.arch.treasurySafe, 3n])),
      value: `0x${bal.toString(16).padStart(64, "0")}` as Hex,
    });
    expect((await f.client.simulate(f.transfer(f.counterparty, 100n))).ok).toBe(true);
  });

  it("exposure report: every used key exposed and deauthorized; current owner unexposed", async () => {
    const r = await f.client.getExposureReport({ treasuryScanFromBlock: 0n });
    expect(r.exposedAndAuthorized).toEqual([]);
    expect(r.currentOwner.exposed).toBe(false);
    const used = r.keys.filter((k) => k.signatures > 0);
    expect(used.length).toBeGreaterThanOrEqual(6);
    for (const k of used) {
      expect(k.exposureWindowMs).toBeGreaterThanOrEqual(0);
      expect(["CONFIRMED", "FINALIZED", "RETIRED"]).toContain(k.state);
    }
    // the two admins who signed the configuration transaction were replaced in it: no current owner is exposed
    expect(r.treasuryOwners.map((o) => o.exposure)).toEqual(["not_observed", "not_observed", "not_observed"]);
    const current = r.treasuryOwners.map((o) => o.address);
    for (const { oldOwner, newOwner } of f.arch.adminRotation) {
      expect(current).not.toContain(oldOwner);
      expect(current).toContain(newOwner);
    }
  });

  it("never writes private key material to the state store or logs", async () => {
    const km = f.keyManager as unknown as { decrypt(id: string): Promise<Hex>; isRetired(id: string): Promise<boolean> };
    const st = await f.store.read();
    const liveKey = st.keys[st.activeKeyId!]!;
    const pk = (await km.decrypt(liveKey.keyId)).slice(2).toLowerCase();
    const stateText = readFileSync(join(f.store.dir, "state.json"), "utf8").toLowerCase();
    expect(stateText).not.toContain(pk);
    expect(f.logs.join("\n").toLowerCase()).not.toContain(pk);
    expect(JSON.stringify(f.alerts).toLowerCase()).not.toContain(pk);
    expect(readdirSync(f.store.dir)).toEqual(["state.json"]); // lock released
  });

  it("previously disclosed signed transactions cannot be replayed", async () => {
    const st = await f.store.read();
    const done = st.operations.find((o) => o.status === "FINALIZED" || o.status === "CONFIRMED")!;
    await expect(
      f.anvil.publicClient.call({ to: f.arch.operatorSafe, data: await f.payloadOf(done) }),
    ).rejects.toThrow(/GS026|GS025/);
  });
});

describe("lifecycle with the mock institutional KMS", () => {
  let f: Fixture;
  beforeAll(async () => {
    f = await localFixture({ keyManager: "kms" });
  });
  afterAll(async () => f?.stop());

  it("executes with DER/high-s provider signatures normalized by the adapter", async () => {
    for (let i = 0; i < 4; i++) {
      const r = await f.client.execute(f.transfer(f.counterparty, 1n));
      expect(await f.owners()).toEqual([r.newOwner]);
    }
    await f.anvil.testClient.mine({ blocks: 2 });
    await f.client.finalize();
    const { MockKmsKeyManager } = await import("../src/index.js");
    expect((f.keyManager as InstanceType<typeof MockKmsKeyManager>).hsm.liveKeyCount()).toBe(1); // only the current owner
  });
});
