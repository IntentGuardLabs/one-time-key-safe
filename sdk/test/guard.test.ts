/**
 * On-chain rotation guard through the SDK (blueprints/03-api-contracts/key-rotation-guard.md, 04 EC-49…EC-53).
 * Contract-level coverage of every attempt is in foundry/test/RotationGuard.t.sol; here: installation by
 * deployArchitecture, configuration checks, out-of-band transactions rejected on chain while the SDK keeps working,
 * and the successor gate against the guard's used registry.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeAbiParameters, encodeFunctionData, keccak256, numberToHex, parseAbi, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAddress } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  buildBatchTransaction,
  COMPATIBILITY_FALLBACK_HANDLER,
  SafeOneTimeKeySDK,
  encodeRolesCall,
  encodeSwapOwner,
  isSafeOneTimeKeyError,
  isUsedByGuard,
  LocalDevKeyManager,
  readSafeState,
  ROTATION_GUARD,
  safeTxHash,
  toEthereumSignature,
  type InnerCall,
  type KeyContext,
  type KeyManager,
  type KeyReference,
} from "../src/index.js";
import { safeAbi } from "../src/abi.js";
import { encodeExecTransaction, revertData } from "../src/safe.js";
import { localFixture, ROLE_KEY, type Fixture } from "./helpers/fixture.js";

/** KeyManager that can run a hook on every generated key before the SDK sees it (EC-52). */
class HookedKeyManager implements KeyManager {
  onGenerate?: (ref: KeyReference) => Promise<void>;
  constructor(readonly inner: KeyManager) {}
  async generateKey(ctx: KeyContext): Promise<KeyReference> {
    const ref = await this.inner.generateKey(ctx);
    await this.onGenerate?.(ref);
    return ref;
  }
  getAddress(keyId: string) {
    return this.inner.getAddress(keyId);
  }
  signDigest(keyId: string, digest: Hex) {
    return this.inner.signDigest(keyId, digest);
  }
  retireKey(keyId: string) {
    return this.inner.retireKey(keyId);
  }
}

const km = new HookedKeyManager(new LocalDevKeyManager({ dir: mkdtempSync(join(tmpdir(), "guard-keys-")), passphrase: "t", scryptN: 2 ** 10 }));
let f: Fixture;
let guard: Address;
const errorSelector = (sig: string) => keccak256(new TextEncoder().encode(sig)).slice(0, 10);

beforeAll(async () => {
  f = await localFixture({ keyManager: km });
  guard = f.arch.rotationGuard!;
});
afterAll(async () => {
  await f?.stop();
});

const owner = async () => (await readSafeState(f.anvil.publicClient, f.arch.operatorSafe)).owners[0]!;
const self = (data: Hex): InnerCall => ({ to: f.arch.operatorSafe, value: 0n, data });

/** Sign `inner` with the SDK's active key OUTSIDE the SDK and submit it; returns the revert data (or undefined). */
async function outOfBand(inner: InnerCall[]): Promise<string | undefined> {
  const st = await f.store.read();
  const active = st.keys[st.activeKeyId!]!;
  const { nonce } = await readSafeState(f.anvil.publicClient, f.arch.operatorSafe);
  const tx = buildBatchTransaction(inner, nonce);
  const hash = safeTxHash(f.anvil.chainId, f.arch.operatorSafe, tx);
  const sig = await toEthereumSignature(hash, await f.keyManager.signDigest(active.keyId, hash), active.address);
  try {
    await f.anvil.publicClient.call({ account: f.deployer.account, to: f.arch.operatorSafe, data: encodeExecTransaction(tx, sig) });
  } catch (e) {
    return revertData(e) ?? `no revert data: ${(e as Error).message}`;
  }
  // it would execute: send it for real
  const sent = await f.deployer.sendTransaction({ to: f.arch.operatorSafe, data: encodeExecTransaction(tx, sig) });
  await f.anvil.publicClient.waitForTransactionReceipt({ hash: sent });
  return undefined;
}

describe("rotation guard installed by deployArchitecture", () => {
  it("guard at its deterministic address, configuration checks, registry seeded by the guarded bootstrap rotation", async () => {
    expect(guard).toBe(ROTATION_GUARD.address);
    expect(f.config.rotationGuard).toBe(guard);
    expect(f.arch.gas.installGuard).toBeGreaterThan(0n);
    const op = await readSafeState(f.anvil.publicClient, f.arch.operatorSafe);
    expect(op.guard).toBe(guard);
    const cfg = await f.client.verifyConfiguration();
    expect(cfg.ok).toBe(true);
    const ids = cfg.checks.map((c) => c.id);
    expect(ids).toEqual(expect.arrayContaining(["operator-rotation-guard", "operator-guard-code"]));
    expect(ids).not.toContain("operator-no-guard");
    // the deployer (bootstrap owner) was registered by the first guarded transaction (04 EC-53)
    expect(await isUsedByGuard(f.anvil.publicClient, guard, f.arch.operatorSafe, f.deployer.account.address)).toBe(true);

    const k0 = await owner();
    expect(await isUsedByGuard(f.anvil.publicClient, guard, f.arch.operatorSafe, k0)).toBe(false);
    const r = await f.client.execute(f.transfer(f.counterparty, 1n));
    expect(r.checks.find((c) => c.id === "operator-still-bare")?.ok).toBe(true);
    expect(await isUsedByGuard(f.anvil.publicClient, guard, f.arch.operatorSafe, k0)).toBe(true);
    expect(await owner()).not.toBe(k0);
  });
});

describe("EC-49 transactions the active key signs outside the SDK", () => {
  it("revert on chain unless they rotate; the nonce is not consumed and the SDK keeps working", async () => {
    const before = await readSafeState(f.anvil.publicClient, f.arch.operatorSafe);
    const fresh = privateKeyToAddress(generatePrivateKey());
    const current = await owner();
    const rotate = encodeSwapOwner(f.arch.operatorSafe, current, fresh);
    const attempts: [string, InnerCall[], string][] = [
      ["financial call without rotation (V1: EC-19)", [encodeRolesCall(f.arch.zodiacRoles, ROLE_KEY, f.transfer(f.counterparty, 1n))], "OwnerNotRotated()"],
      [
        "install a fallback handler (V1: EC-29)",
        [self(encodeFunctionData({ abi: parseAbi(["function setFallbackHandler(address)"]), functionName: "setFallbackHandler", args: [COMPATIBILITY_FALLBACK_HANDLER.address] })), rotate],
        "SelfCallNotAllowed(bytes4)",
      ],
      ["enable a module", [self(encodeFunctionData({ abi: safeAbi, functionName: "enableModule", args: [f.attacker] })), rotate], "SelfCallNotAllowed(bytes4)"],
      ["remove the guard", [self(encodeFunctionData({ abi: safeAbi, functionName: "setGuard", args: ["0x0000000000000000000000000000000000000000"] })), rotate], "SelfCallNotAllowed(bytes4)"],
      ["two rotations in one batch", [rotate, encodeSwapOwner(f.arch.operatorSafe, fresh, privateKeyToAddress(generatePrivateKey()))], "MultipleRotations()"],
      ["rotate to a contract", [encodeSwapOwner(f.arch.operatorSafe, current, f.arch.zodiacRoles)], "SuccessorHasCode(address)"],
      ["rotate back to the bootstrap owner", [encodeSwapOwner(f.arch.operatorSafe, current, f.deployer.account.address)], "OwnerReused(address)"],
    ];
    for (const [what, inner, err] of attempts) {
      const reverted = await outOfBand(inner);
      expect(reverted, what).toBeDefined();
      expect(reverted!.toLowerCase(), what).toContain(errorSelector(err).slice(2));
    }
    const after = await readSafeState(f.anvil.publicClient, f.arch.operatorSafe);
    expect(after.nonce).toBe(before.nonce);
    expect(after.owners).toEqual(before.owners);
    expect(after.fallbackHandler).toBe("0x0000000000000000000000000000000000000000");

    // nothing executed, so the SDK sees no drift and no compromise; its next operation rotates the key away
    await f.client.execute(f.transfer(f.counterparty, 2n));
    expect(await owner()).not.toBe(current);
    expect((await f.store.read()).halt).toBeFalsy();
  });
});

describe("EC-50 guard configuration differs from the client configuration", () => {
  it("a client that expects no guard, or another guard, fails the configuration checks", async () => {
    const { rotationGuard: _g, ...v1 } = f.config;
    const noGuard = await new SafeOneTimeKeySDK(v1).verifyConfiguration();
    expect(noGuard.ok).toBe(false);
    expect(noGuard.checks.find((c) => c.id === "operator-no-guard")).toMatchObject({ ok: false });

    const other = await new SafeOneTimeKeySDK({ ...v1, rotationGuard: f.attacker }).verifyConfiguration();
    expect(other.checks.find((c) => c.id === "operator-rotation-guard")).toMatchObject({ ok: false });
    expect(other.checks.find((c) => c.id === "operator-guard-code")).toMatchObject({ ok: false });
  });
});

describe("EC-52 successor already in the guard's used registry", () => {
  it("KEY_REUSE before anything is signed; the next fresh successor works", async () => {
    // mark the generated successor as used in the guard's storage: _used[operatorSafe][successor] (slot 0)
    km.onGenerate = async (ref) => {
      const inner = keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [f.arch.operatorSafe, 0n]));
      const slot = keccak256(encodeAbiParameters([{ type: "address" }, { type: "bytes32" }], [ref.address, inner]));
      await f.anvil.testClient.setStorageAt({ address: guard, index: slot, value: numberToHex(1n, { size: 32 }) });
    };
    const signedBefore = (await f.store.read()).operations.filter((o) => o.status !== "PREPARED").length;
    const err = await f.client.buildTransaction(f.transfer(f.counterparty, 3n)).catch((e) => e);
    km.onGenerate = undefined;
    expect(isSafeOneTimeKeyError(err, "KEY_REUSE")).toBe(true);
    expect(err.details).toMatchObject({ usedOnChain: true });
    const st = await f.store.read();
    expect(st.operations.filter((o) => o.status !== "PREPARED").length).toBe(signedBefore); // nothing signed
    expect(st.keys[st.activeKeyId!]!.state).toBe("ACTIVE_UNEXPOSED");
    await f.client.execute(f.transfer(f.counterparty, 3n));
  });
});
