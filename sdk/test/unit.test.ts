import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getAddress, keccak256, recoverAddress, stringToHex, toHex, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAddress, sign } from "viem/accounts";
import { describe, expect, it } from "vitest";
import {
  encodeDer,
  encodeMultiSend,
  FileStateStore,
  isSafeOneTimeKeyError,
  KEY_TRANSITIONS,
  LocalDevKeyManager,
  MockHsm,
  MockKmsKeyManager,
  parseDer,
  toEthereumSignature,
  transitionKey,
} from "../src/index.js";
import { SECP256K1_N } from "../src/signature.js";
import { newKeyRecord } from "../src/state.js";
import { deserialize, serialize } from "../src/store/file.js";

const scope = { chainId: 31337, operatorSafe: getAddress("0x00000000000000000000000000000000000000aa") };
const digest = keccak256(stringToHex("digest"));

describe("signature normalization (KMS/HSM adapters)", () => {
  it("accepts DER with high-s, returns low-s r‖s‖v that recovers to the signer", async () => {
    const pk = generatePrivateKey();
    const addr = privateKeyToAddress(pk);
    const sig = await sign({ hash: digest, privateKey: pk });
    const highS = SECP256K1_N - BigInt(sig.s);
    const der = encodeDer(BigInt(sig.r), highS);
    expect(parseDer(der)).toEqual({ r: BigInt(sig.r), s: highS });
    const out = await toEthereumSignature(digest, der, addr);
    expect(BigInt(`0x${out.slice(66, 130)}`) <= SECP256K1_N / 2n).toBe(true);
    expect([27, 28]).toContain(parseInt(out.slice(130), 16));
    expect(getAddress(await recoverAddress({ hash: digest, signature: out }))).toBe(addr);
  });

  it("rejects a signature by another key", async () => {
    const der = encodeDer(...(Object.values(await sign({ hash: digest, privateKey: generatePrivateKey() })).slice(0, 2).map(BigInt) as [bigint, bigint]));
    await expect(toEthereumSignature(digest, der, privateKeyToAddress(generatePrivateKey()))).rejects.toThrow(/does not recover/);
  });
});

describe("LocalDevKeyManager", () => {
  const dir = mkdtempSync(join(tmpdir(), "keys-"));
  const km = new LocalDevKeyManager({ dir, passphrase: "pw", scryptN: 2 ** 10 });

  it("persists an encrypted key (0600) before returning, and signs with it", async () => {
    const ref = await km.generateKey(scope);
    const file = join(dir, `${scope.chainId}-${scope.operatorSafe.toLowerCase()}`, `${ref.keyId.replaceAll(":", "_")}.json`);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    const pk = (await (km as unknown as { decrypt(id: string): Promise<Hex> }).decrypt(ref.keyId)).slice(2);
    expect(readFileSync(file, "utf8")).not.toContain(pk);
    const sig = await km.signDigest(ref.keyId, digest);
    expect(getAddress(await recoverAddress({ hash: digest, signature: sig }))).toBe(ref.address);
  });

  it("scopes key ids by chain and operator Safe", async () => {
    const a = await km.generateKey(scope);
    const b = await km.generateKey({ ...scope, chainId: 1 });
    expect(a.keyId.startsWith("31337:")).toBe(true);
    expect(b.keyId.startsWith("1:")).toBe(true);
    expect(a.address).not.toBe(b.address);
  });

  it("retired keys cannot sign and leave a tombstone", async () => {
    const ref = await km.generateKey(scope);
    await km.retireKey(ref.keyId);
    await km.retireKey(ref.keyId); // idempotent
    await expect(km.signDigest(ref.keyId, digest)).rejects.toThrow(/retired/);
    expect(await km.isRetired(ref.keyId)).toBe(true);
  });

  it("a wrong passphrase cannot decrypt", async () => {
    const ref = await km.generateKey(scope);
    const other = new LocalDevKeyManager({ dir, passphrase: "wrong", scryptN: 2 ** 10 });
    await expect(other.signDigest(ref.keyId, digest)).rejects.toThrow();
  });
});

describe("MockKmsKeyManager", () => {
  it("normalizes provider DER output on every signature", async () => {
    const km = new MockKmsKeyManager();
    const ref = await km.generateKey(scope);
    for (let i = 0; i < 20; i++) {
      const d = keccak256(toHex(i));
      const sig = await km.signDigest(ref.keyId, d);
      expect(getAddress(await recoverAddress({ hash: d, signature: sig }))).toBe(ref.address);
      expect(BigInt(`0x${sig.slice(66, 130)}`) <= SECP256K1_N / 2n).toBe(true);
    }
  });

  it("propagates provider outages and destroyed keys", async () => {
    const hsm = new MockHsm();
    const km = new MockKmsKeyManager(hsm);
    const ref = await km.generateKey(scope);
    hsm.faults.signingUnavailable = true;
    await expect(km.signDigest(ref.keyId, digest)).rejects.toThrow(/unavailable/);
    hsm.faults.signingUnavailable = false;
    await km.retireKey(ref.keyId);
    await expect(km.signDigest(ref.keyId, digest)).rejects.toThrow(/destroyed/);
    expect(hsm.liveKeyCount()).toBe(0);
  });
});

describe("FileStateStore", () => {
  it("round-trips bigint fields and persists durably", async () => {
    const dir = mkdtempSync(join(tmpdir(), "state-"));
    const store = new FileStateStore(dir, scope);
    await store.update((s) => {
      s.keys.k = newKeyRecord("k", scope.operatorSafe, 1, scope.operatorSafe, "GENERATED");
      s.keys.k.signatures.push({ operationId: "o", safeTxHash: digest, nonce: 2n ** 70n, at: "t" });
    });
    const fresh = await new FileStateStore(dir, scope).read();
    expect(fresh.keys.k!.signatures[0]!.nonce).toBe(2n ** 70n);
    expect(deserialize(serialize(fresh))).toEqual(fresh);
  });

  it("serializes concurrent updates (no lost writes)", async () => {
    const store = new FileStateStore(mkdtempSync(join(tmpdir(), "state-")), scope);
    await Promise.all(Array.from({ length: 25 }, (_, i) => store.update((s) => void s.operations.push({ id: String(i) } as never))));
    expect((await store.read()).operations).toHaveLength(25);
  });

  it("refuses a state file from another scope", async () => {
    const dir = mkdtempSync(join(tmpdir(), "state-"));
    await new FileStateStore(dir, scope).update(() => undefined);
    await expect(new FileStateStore(dir, { ...scope, chainId: 1 }).read()).rejects.toSatisfy((e) => isSafeOneTimeKeyError(e, "CONFIG_INVALID"));
  });

  it("exclusive lock; stale locks from dead processes are broken", async () => {
    const dir = mkdtempSync(join(tmpdir(), "state-"));
    const a = new FileStateStore(dir, scope);
    const release = await a.lock("a");
    await expect(new FileStateStore(dir, scope).lock("b")).rejects.toSatisfy((e) => isSafeOneTimeKeyError(e, "LOCKED"));
    await release();
    await (await a.lock("c"))();
    // a lock left behind by a process that no longer exists
    const { hostname } = await import("node:os");
    writeFileSync(join(dir, "state.lock"), JSON.stringify({ pid: 2 ** 22 + 12345, host: hostname(), holder: "dead" }));
    await (await a.lock("d"))();
  });
});

describe("key state machine", () => {
  it("allows only the documented transitions", () => {
    const k = newKeyRecord("k", scope.operatorSafe, 1, scope.operatorSafe, "GENERATED");
    expect(() => transitionKey(k, "RETIRED")).toThrow(/illegal/);
    for (const s of ["ACTIVE_UNEXPOSED", "SIGNATURE_CREATED", "SUBMITTED", "CONFIRMED", "FINALIZED", "RETIRED"] as const) transitionKey(k, s);
    expect(k.firstSignatureAt && k.deauthorizedAt && k.retiredAt).toBeTruthy();
    expect(KEY_TRANSITIONS.RETIRED).toHaveLength(0);
  });

  it("a retired or abandoned key can never sign again", () => {
    for (const s of ["RETIRED", "ABANDONED", "FINALIZED", "CONFIRMED"] as const) {
      expect(KEY_TRANSITIONS[s]).not.toContain("SIGNATURE_CREATED");
    }
  });
});

describe("MultiSend encoding", () => {
  it("packs CALL-only entries", () => {
    const data = encodeMultiSend([{ to: scope.operatorSafe, value: 1n, data: "0xabcd" }]);
    // selector + offset + length + (1 + 20 + 32 + 32 + 2) bytes, padded
    expect(data.slice(0, 10)).toBe("0x8d80ff0a");
    expect(data).toContain(`00${scope.operatorSafe.slice(2).toLowerCase()}${"0".repeat(63)}1${"0".repeat(63)}2abcd`);
  });
});

describe("rotation guard artifact (blueprints/03 key-rotation-guard.md)", () => {
  it("matches the Foundry build of foundry/src/KeyRotationGuard.sol; address follows from the creation code", async () => {
    const { artifact } = await import("./helpers/anvil.js");
    const { readFileSync: read } = await import("node:fs");
    const { resolve } = await import("node:path");
    const { getContractAddress, zeroHash } = await import("viem");
    const { ROTATION_GUARD, ERC2470_SINGLETON_FACTORY } = await import("../src/index.js");
    const built = artifact("KeyRotationGuard");
    expect(ROTATION_GUARD.creationCode, "run `pnpm sync:guard` after changing the contract").toBe(built.bytecode);
    const out = JSON.parse(read(resolve(__dirname, "../../foundry/out/KeyRotationGuard.sol/KeyRotationGuard.json"), "utf8"));
    expect(ROTATION_GUARD.runtimeCodeHash).toBe(keccak256(out.deployedBytecode.object));
    expect(ROTATION_GUARD.address).toBe(
      getContractAddress({ opcode: "CREATE2", from: ERC2470_SINGLETON_FACTORY.address, salt: zeroHash, bytecode: built.bytecode }),
    );
  });
});
