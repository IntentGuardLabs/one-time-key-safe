/**
 * Builder API: the SDK builds and signs, the customer submits with its own tooling, the SDK settles
 * (blueprints/01 "build → submit → settle", 04 EC-36…EC-42). Submitters are unmodified ethers, viem and web3.js
 * accounts that have no role anywhere: the payload is { to: Operator Safe, value: 0n, data } and nothing else.
 */
import { JsonRpcProvider, Wallet } from "ethers";
import { concat, createWalletClient, getAddress, http, parseUnits, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Web3 } from "web3";
import { SafeOneTimeKeySDK, isSafeOneTimeKeyError, type BuiltOperation, type SafeOneTimeKeyClient, type ErrorCode } from "../src/index.js";
import { DEV_KEYS } from "./helpers/anvil.js";
import { erc20, localFixture, type Fixture } from "./helpers/fixture.js";

const VIEM_KEY: Hex = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"; // anvil account 4

const makeViem = (f: Fixture) =>
  createWalletClient({ account: privateKeyToAccount(VIEM_KEY), chain: f.anvil.publicClient.chain!, transport: http(f.anvil.rpcUrl) });

let f: Fixture;
let sdk: SafeOneTimeKeyClient;
let ethersProvider: JsonRpcProvider;
let ethersSigner: Wallet;
let viemWallet: ReturnType<typeof makeViem>;
let web3: Web3;
let web3From: string;

/** The customer's configuration: no relayer. A new instance is also what a restarted process gets. */
function customerSdk(): SafeOneTimeKeyClient {
  const { relayer: _relayer, store, ...rest } = f.config;
  return new SafeOneTimeKeySDK({ ...rest, stateStore: store! });
}

beforeAll(async () => {
  f = await localFixture();
  sdk = customerSdk();
  // cacheTimeout -1: ethers otherwise reuses identical RPC answers (e.g. the account nonce) for 250 ms
  ethersProvider = new JsonRpcProvider(f.anvil.rpcUrl, undefined, { pollingInterval: 50, cacheTimeout: -1 });
  ethersSigner = new Wallet(DEV_KEYS[2], ethersProvider);
  viemWallet = makeViem(f);
  web3 = new Web3(f.anvil.rpcUrl);
  web3From = (await web3.eth.getAccounts())[3]!; // node-managed (unlocked) account
});
afterAll(async () => {
  ethersProvider?.destroy();
  await f?.stop();
});

const pc = () => f.anvil.publicClient;
const state = () => f.store.read();
const keyState = async (a: Address) => Object.values((await state()).keys).find((k) => k.address === a)!.state;
const opStatus = async (id: string) => (await state()).operations.find((o) => o.id === id)!.status;
const keyCount = async () => Object.keys((await state()).keys).length;
const activeSignatures = async () => {
  const s = await state();
  return s.keys[s.activeKeyId!]!.signatures.length;
};
async function rejects(p: Promise<unknown>, code: ErrorCode) {
  const e = await p.then(
    () => undefined,
    (x: unknown) => x,
  );
  expect(isSafeOneTimeKeyError(e, code), `expected ${code}, got ${String(e)}`).toBe(true);
  return e as { details?: Record<string, unknown> };
}
const viaEthers = async (b: BuiltOperation, extra: { gasLimit?: bigint } = {}) => (await ethersSigner.sendTransaction({ ...b.payload, ...extra })).hash as Hex;
const viaViem = (b: BuiltOperation, extra: { value?: bigint } = {}) => viemWallet.sendTransaction({ ...b.payload, ...extra });
const viaWeb3 = async (b: BuiltOperation) => (await web3.eth.sendTransaction({ ...b.payload, from: web3From })).transactionHash as Hex;

async function expectRotated(b: BuiltOperation, r: { previousOwner: Address; newOwner: Address; checks: { ok: boolean }[] }) {
  expect(r.previousOwner).toBe(b.signer);
  expect(r.newOwner).toBe(b.successor);
  expect(r.checks.every((c) => c.ok)).toBe(true);
  expect(await f.owners()).toEqual([b.successor]);
  expect(await keyState(b.signer)).toMatch(/CONFIRMED|FINALIZED|RETIRED/);
  expect(await keyState(b.successor)).toBe("ACTIVE_UNEXPOSED");
}

describe("payload", () => {
  it("has exactly to / value / data: no from, nonce or gas for the submitter's tooling to misread", async () => {
    const b = await sdk.buildRotation();
    expect(Object.keys(b.payload).sort()).toEqual(["data", "to", "value"]);
    expect(b.payload.to).toBe(f.arch.operatorSafe);
    expect(b.payload.value).toBe(0n);
    expect(b.operatorNonce).toBe((await state()).expectedOperatorNonce);
    expect(await keyState(b.signer)).toBe("SIGNATURE_CREATED");
    expect(await keyState(b.successor)).toBe("GENERATED");
    await expectRotated(b, await sdk.settle(await viaViem(b)));
  });
});

describe("unmodified libraries submit the payload; settle() verifies and rotates", () => {
  it("ethers: signer.sendTransaction(payload)", async () => {
    const before = await f.balanceOf(f.counterparty);
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("10", 18)));
    const hash = await viaEthers(b);
    await expectRotated(b, await sdk.settle(hash));
    expect(await f.balanceOf(f.counterparty)).toBe(before + parseUnits("10", 18));
    const tx = await pc().getTransaction({ hash });
    expect(getAddress(tx.from)).toBe(getAddress(ethersSigner.address)); // the customer's account paid; it holds no role
  });

  it("viem: walletClient.sendTransaction(payload), batch of two calls with one rotation", async () => {
    const b = await sdk.buildBatch([f.transfer(f.counterparty, parseUnits("1", 18)), f.approve(f.vault, parseUnits("5", 18))]);
    await expectRotated(b, await sdk.settle(await viaViem(b)));
    const allowance = await pc().readContract({ address: f.token, abi: erc20, functionName: "allowance", args: [f.arch.treasurySafe, f.vault] });
    expect(allowance).toBe(parseUnits("5", 18));
  });

  it("web3.js: web3.eth.sendTransaction({ ...payload, from })", async () => {
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("2", 18)));
    await expectRotated(b, await sdk.settle(await viaWeb3(b)));
  });

  it("EC-40 wrapped submission (a forwarder contract): attributed by the Operator Safe's ExecutionSuccess", async () => {
    // runtime: CALL(gas, operatorSafe, 0, calldata); revert on failure
    const forwarder = privateKeyToAccount(generatePrivateKey()).address;
    await f.anvil.testClient.setCode({ address: forwarder, bytecode: concat(["0x365f5f375f5f365f5f73", f.arch.operatorSafe, "0x5af115602557005b5f5ffd"]) });
    const b = await sdk.buildRotation();
    const hash = await viemWallet.sendTransaction({ to: forwarder, data: b.payload.data });
    await expectRotated(b, await sdk.settle(hash));
    expect((await state()).operations.find((o) => o.id === b.operationId)!.inclusion!.txHash).toBe(hash);
  });

  it("EC-39 non-zero value: settled; the ETH stays in the Operator Safe; warning logged", async () => {
    const b = await sdk.buildRotation();
    await expectRotated(b, await sdk.settle(await viaViem(b, { value: 1n })));
    expect(await pc().getBalance({ address: f.arch.operatorSafe })).toBe(1n);
    expect(f.logs.some((l) => l.includes("non-zero value"))).toBe(true);
  });
});

describe("one pending operation; settle is attributable and idempotent", () => {
  it("EC-36/39/41: second build refused, unrelated hash refused, repeated and post-restart settle return the result", async () => {
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("3", 18)));
    const keys = await keyCount();
    await rejects(sdk.buildRotation(), "OPERATION_PENDING");
    expect(await keyCount()).toBe(keys); // nothing generated, nothing signed

    const unrelated = await viemWallet.sendTransaction({ to: f.counterparty, value: 1n });
    await rejects(sdk.settle(unrelated), "UNKNOWN_TRANSACTION");
    expect(await opStatus(b.operationId)).toBe("SIGNED"); // unchanged

    const hash = await viaEthers(b);
    const r1 = await sdk.settle(hash);
    expect(await sdk.settle(hash)).toEqual(r1);
    const r3 = await customerSdk().settle(hash); // restarted process: recomputed from the receipt
    expect(r3).toEqual(r1);
  });
});

describe("recover() without a relayer hands the payload back", () => {
  it("EC-36 never submitted: identical bytes handed back (no new signature), then submitted and settled", async () => {
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("4", 18)));
    const sigs = await activeSignatures();
    const rec = await sdk.recover();
    expect(rec.submit?.operationId).toBe(b.operationId);
    expect(rec.submit?.payload).toEqual(b.payload);
    expect(await keyState(b.signer)).toBe("EXPOSED_AUTHORIZED");
    expect(f.alerts.at(-1)?.code).toBe("EXPOSED_KEY_AUTHORIZED");
    await rejects(sdk.buildRotation(), "OPERATION_PENDING");
    expect(await activeSignatures()).toBe(sigs);
    await expectRotated(b, await sdk.settle(await viaWeb3(rec.submit!)));
    expect((await sdk.recover()).submit).toBeUndefined();
  });

  it("EC-36 cancel: rotation-only payload at the same nonce; the original can never execute", async () => {
    const before = await f.balanceOf(f.counterparty);
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("5", 18)));
    const cancel = (await sdk.recover({ cancel: true })).submit!;
    expect(cancel.kind).toBe("recovery");
    expect(cancel.supersedes).toBe(b.operationId);
    expect(cancel.operatorNonce).toBe(b.operatorNonce);
    expect(cancel.signer).toBe(b.signer);
    expect(cancel.successor).toBe(b.successor); // the unused successor is reused
    expect(cancel.payload.data).not.toBe(b.payload.data);
    await expectRotated(cancel, await sdk.settle(await viaEthers(cancel)));
    expect(await opStatus(b.operationId)).toBe("SUPERSEDED");
    await expect(pc().call({ to: b.payload.to, data: b.payload.data })).rejects.toThrow(); // nonce consumed
    expect(await f.balanceOf(f.counterparty)).toBe(before);
  });

  it("EC-38 mined revert (too little gas): EXECUTION_FAILED, key exposed; recover() hands back a rotation-only payload", async () => {
    const before = await f.balanceOf(f.counterparty);
    const b = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("6", 18)));
    const hash = await viaEthers(b, { gasLimit: 70_000n });
    expect((await pc().waitForTransactionReceipt({ hash })).status).toBe("reverted");
    const e = await rejects(sdk.settle(hash), "EXECUTION_FAILED");
    expect(e.details?.operation).toBe(b.operationId);
    expect(await keyState(b.signer)).toBe("EXPOSED_AUTHORIZED");
    await rejects(sdk.buildRotation(), "OPERATION_PENDING");

    const rec = await sdk.recover();
    expect(rec.submit?.kind).toBe("recovery"); // a mined revert is final: never the identical bytes (EC-13)
    expect(rec.submit?.supersedes).toBe(b.operationId);
    await expectRotated(rec.submit!, await sdk.settle(await viaViem(rec.submit!)));
    expect(await opStatus(b.operationId)).toBe("SUPERSEDED");
    expect(await f.balanceOf(f.counterparty)).toBe(before);
    // nothing executed: the customer builds the call again
    const again = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("6", 18)));
    await expectRotated(again, await sdk.settle(await viaViem(again)));
    expect(await f.balanceOf(f.counterparty)).toBe(before + parseUnits("6", 18));
  });

  it("EC-42 crash after submission: recover() finds the execution and settles it", async () => {
    const b = await sdk.buildRotation();
    await viaWeb3(b); // mined; settle never called (process died)
    const rec = await customerSdk().recover();
    expect(rec.submit).toBeUndefined();
    expect(rec.settled.map((r) => r.operationId)).toEqual([b.operationId]);
    expect(await f.owners()).toEqual([b.successor]);
  });
});

describe("convenience wrappers", () => {
  it("execute() without a relayer: CONFIG_INVALID before anything is read or generated", async () => {
    const keys = await keyCount();
    await rejects(sdk.execute(f.transfer(f.counterparty, 1n)), "CONFIG_INVALID");
    await rejects(sdk.rotateKey(), "CONFIG_INVALID");
    expect(await keyCount()).toBe(keys);
  });

  it("execute() with a relayer = build + Relayer.submit + settle", async () => {
    const r = await f.client.execute(f.transfer(f.counterparty, parseUnits("1", 18)));
    expect(await f.owners()).toEqual([r.newOwner]);
    expect(f.relayer.seen.at(-1)?.to).toBe(f.arch.operatorSafe);
  });
});
