/**
 * Treasury administrative operations with atomic replacement of every signing owner
 * (blueprints/01 "Treasury administrative operations", 04 EC-30…EC-35).
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeFunctionData, getAddress, hexToNumber, parseAbi, parseUnits, sliceHex, zeroAddress, type Address, type Hex, type LocalAccount } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterEach, describe, expect, it } from "vitest";
import {
  AesGcmPayloadVault,
  c,
  COMPATIBILITY_FALLBACK_HANDLER,
  SafeOneTimeKeyClient,
  deployArchitecture,
  deployerRelayer,
  deploySafe,
  execSafeAsOwners,
  executeAdminOperation,
  FileStateStore,
  isSafeOneTimeKeyError,
  LocalDevKeyManager,
  LocalRelayer,
  planOwnerReplacements,
  prepareAdminOperation,
  readSafeState,
  SENTINEL,
  signAdminOperation,
  type AdminOperationRequest,
  type ErrorCode,
} from "../src/index.js";
import { rolesAbi } from "../src/abi.js";
import { artifact, DEV_KEYS, etchCanonical, startAnvil, wallet, type Anvil } from "./helpers/anvil.js";
import { erc20, LIMIT, localFixture, ROLE_KEY, ScriptedRelayer, type Fixture } from "./helpers/fixture.js";

type Key = { pk: Hex; account: LocalAccount; address: Address };
const freshKeys = (n: number): Key[] =>
  Array.from({ length: n }, () => {
    const pk = generatePrivateKey();
    const account = privateKeyToAccount(pk);
    return { pk, account, address: account.address };
  });
const fresh = (n: number): LocalAccount[] => freshKeys(n).map((k) => k.account);
const addr = (xs: { address: Address }[]) => xs.map((x) => x.address);
const pairs = (olds: { address: Address }[], news: { address: Address }[]) => olds.map((o, i) => ({ oldOwner: o.address, newOwner: news[i]!.address }));
const assignRole = (roles: Address, who: Address) => ({
  to: roles,
  data: encodeFunctionData({ abi: rolesAbi, functionName: "assignRoles", args: [who, [ROLE_KEY], [true]] }),
});

let anvils: Anvil[] = [];
let fixtures: Fixture[] = [];
afterEach(async () => {
  for (const x of fixtures) await x.stop();
  for (const a of anvils) await a.stop();
  fixtures = [];
  anvils = [];
});
async function fixture(): Promise<Fixture> {
  const fx = await localFixture();
  fixtures.push(fx);
  return fx;
}

/** Fresh chain with canonical bytecode and one bare Safe (n owners, threshold t). */
async function bareSafe(n: number, t: bigint) {
  const anvil = await startAnvil();
  anvils.push(anvil);
  await etchCanonical(anvil);
  const pc = anvil.publicClient;
  const deployer = { wallet: wallet(anvil, DEV_KEYS[0]), client: pc };
  const owners = fresh(n);
  const safe = (await deploySafe(deployer, addr(owners), t, COMPATIBILITY_FALLBACK_HANDLER.address, 1n)).address;
  const relayer = new ScriptedRelayer(deployerRelayer(deployer));
  const req = (
    calls: AdminOperationRequest["calls"],
    signers: { address: Address }[],
    replacements: { oldOwner: Address; newOwner: Address }[],
  ): AdminOperationRequest => ({ chainId: anvil.chainId, treasurySafe: safe, calls, signers: addr(signers), replacements });
  return { anvil, pc, deployer, owners, safe, relayer, req };
}

async function rejects(p: Promise<unknown>, code: ErrorCode): Promise<{ message: string; details: Record<string, unknown> }> {
  const e = await p.catch((x) => x);
  expect(isSafeOneTimeKeyError(e, code), String(e)).toBe(true);
  return e as { message: string; details: Record<string, unknown> };
}

// ======================================================================= bootstrap and existing Treasuries

describe("bootstrap and existing Treasuries", () => {
  it("bootstrap: the configuration transaction replaces both signing admins; no current owner is exposed", async () => {
    const fx = await fixture();
    const t = await readSafeState(fx.anvil.publicClient, fx.arch.treasurySafe);
    expect(fx.arch.adminRotation).toHaveLength(2);
    expect(t.owners).toEqual(fx.arch.treasuryOwners);
    expect(t.threshold).toBe(2n);
    expect(t.nonce).toBe(1n); // configuration + rotation: one Treasury transaction
    for (const r of fx.arch.adminRotation) {
      expect(t.owners).not.toContain(r.oldOwner);
      expect(t.owners).toContain(r.newOwner);
    }
    expect((await fx.client.verifyConfiguration()).ok).toBe(true);
    const report = await fx.client.getExposureReport({ treasuryScanFromBlock: 0n });
    expect(report.treasuryOwners.map((o) => o.exposure)).toEqual(["not_observed", "not_observed", "not_observed"]);
  });

  it("existing Treasury (position, non-trivial owner order, exposed non-signer): refused until every exposed owner is replaced (EC-31), then configured + rotated atomically; operator works", async () => {
    const anvil = await startAnvil();
    anvils.push(anvil);
    await etchCanonical(anvil);
    const pc = anvil.publicClient;
    const dw = wallet(anvil, DEV_KEYS[0]);
    const deployer = { wallet: dw, client: pc };
    const { abi, bytecode } = artifact("MockERC20");
    const token = getAddress((await pc.waitForTransactionReceipt({ hash: await dw.deployContract({ abi, bytecode, args: ["Mock USD", "mUSD"] }) })).contractAddress!);

    // A Treasury that lived without the SDK: created 2-of-2 by o0, o1; o2 added later (inserted at the head:
    // owners = [o2, o0, o1]); o0 and o1 signed that; o2 sent a transaction of its own.
    const [o0, o1, o2] = freshKeys(3) as [Key, Key, Key];
    const treasury = (await deploySafe(deployer, [o0.address, o1.address], 2n, COMPATIBILITY_FALLBACK_HANDLER.address, 7n)).address;
    const addOwner = encodeFunctionData({ abi: parseAbi(["function addOwnerWithThreshold(address,uint256)"]), functionName: "addOwnerWithThreshold", args: [o2.address, 2n] });
    await execSafeAsOwners(deployer, treasury, [{ to: treasury, value: 0n, data: addOwner }], [o0.account, o1.account]);
    expect((await readSafeState(pc, treasury)).owners).toEqual([o2.address, o0.address, o1.address]);
    await anvil.testClient.setBalance({ address: o2.address, value: parseUnits("1", 18) });
    await pc.waitForTransactionReceipt({ hash: await wallet(anvil, o2.pk).sendTransaction({ to: o2.address, value: 0n }) });
    await pc.waitForTransactionReceipt({ hash: await dw.writeContract({ address: token, abi: erc20, functionName: "mint", args: [treasury, parseUnits("5000", 18)] }) });

    const counterparty = fresh(1)[0]!.address;
    const permissions = () => [{ targetAddress: token, signature: "transfer(address,uint256)", condition: c.calldataMatches([counterparty, c.lte(LIMIT)], ["address", "uint256"]) }];
    const dir = mkdtempSync(join(tmpdir(), "safe-one-time-key-admin-"));
    const keyManager = new LocalDevKeyManager({ dir: join(dir, "keys"), passphrase: "p", scryptN: 2 ** 10 });
    const base = { deployer, threshold: 2n, keyManager, roleKey: ROLE_KEY, permissions, existingTreasury: treasury };

    // signers o0, o1 replaced, o2 (exposed, not signing) left in place → refused before anything is signed
    const n1 = fresh(2);
    const refused = await rejects(deployArchitecture({ ...base, admins: [o0.account, o1.account, o2.account], adminReplacements: addr(n1), saltNonce: 10n }), "ADMIN_ROTATION_INVALID");
    expect(refused.details.exposed).toEqual([{ address: o2.address, exposure: "exposed_sent_transaction" }]);
    expect((await readSafeState(pc, treasury)).nonce).toBe(1n);

    // all three replaced; o0 and o1 sign (they are adjacent, after o2: prev pointers chain through replacements)
    const n3 = fresh(3);
    const arch = await deployArchitecture({ ...base, admins: [o0.account, o1.account, o2.account], adminReplacements: addr(n3), saltNonce: 20n });
    const after = await readSafeState(pc, treasury);
    expect(arch.treasurySafe).toBe(treasury);
    expect(after.owners).toEqual([n3[2]!.address, n3[0]!.address, n3[1]!.address]); // positions preserved
    expect(after.threshold).toBe(2n);
    expect(await pc.readContract({ address: token, abi: erc20, functionName: "balanceOf", args: [treasury] })).toBe(parseUnits("5000", 18));

    const client = new SafeOneTimeKeyClient({
      chainId: anvil.chainId,
      publicClient: pc,
      treasurySafe: treasury,
      operatorSafe: arch.operatorSafe,
      zodiacRoles: arch.zodiacRoles,
      roleKey: ROLE_KEY,
      ...(arch.rotationGuard ? { rotationGuard: arch.rotationGuard } : {}),
      keyManager,
      relayer: new LocalRelayer(wallet(anvil, DEV_KEYS[1]), pc),
      store: new FileStateStore(join(dir, "state"), { chainId: anvil.chainId, operatorSafe: arch.operatorSafe }),
      payloadVault: new AesGcmPayloadVault(generatePrivateKey()),
      finality: { confirmations: 1 },
    });
    await client.initialize(arch.initialKey);
    await client.execute({ to: token, data: encodeFunctionData({ abi: erc20, functionName: "transfer", args: [counterparty, parseUnits("10", 18)] }) });
    expect(await pc.readContract({ address: token, abi: erc20, functionName: "balanceOf", args: [treasury] })).toBe(parseUnits("4990", 18));
    const report = await client.getExposureReport({ treasuryScanFromBlock: 0n });
    expect(report.treasuryOwners.every((o) => o.exposure === "not_observed")).toBe(true);
    expect(report.exposedAndAuthorized).toEqual([]);
  });
});

// ======================================================================= owner list mechanics

describe("thresholds and owner-list ordering", () => {
  it("planner: prev pointers follow in-place replacements, whatever order the replacements are given in", () => {
    const [a, b, c2, d] = fresh(4).map((x) => x.address) as [Address, Address, Address, Address];
    const [x, y, z] = fresh(3).map((k) => k.address) as [Address, Address, Address];
    const safe = fresh(1)[0]!.address;
    const plan = planOwnerReplacements(safe, [a, b, c2, d], [
      { oldOwner: d, newOwner: z },
      { oldOwner: b, newOwner: y },
      { oldOwner: a, newOwner: x },
    ]);
    expect(plan.ordered).toEqual([{ oldOwner: a, newOwner: x }, { oldOwner: b, newOwner: y }, { oldOwner: d, newOwner: z }]);
    expect(plan.ownersAfter).toEqual([x, y, c2, z]);
    const prevs = plan.calls.map((call) => getAddress(sliceHex(call.data, 4 + 12, 36)));
    expect(prevs).toEqual([getAddress(SENTINEL), x, c2]);
  });

  for (const [t, n, positions] of [
    [1n, 1, [0]],
    [2n, 3, [2, 0]],
    [3n, 5, [4, 0, 1]],
    [4n, 7, [6, 0, 1, 2]],
  ] as [bigint, number, number[]][]) {
    it(`${t}-of-${n}: signers at positions ${positions.join(",")} replaced in place; the replaced keys cannot sign again`, async () => {
      const s = await bareSafe(n, t);
      const signers = positions.map((i) => s.owners[i]!);
      const news = fresh(signers.length);
      const prepared = await prepareAdminOperation(s.pc, s.req([], signers, pairs(signers, news)));
      expect(prepared.remainingOwners.every((o) => o.exposure === "not_observed")).toBe(true);
      const r = await executeAdminOperation(s.pc, s.relayer, prepared, await signAdminOperation(prepared, signers));
      const expected = s.owners.map((o) => o.address);
      positions.forEach((p, i) => (expected[p] = news[i]!.address));
      expect((await readSafeState(s.pc, s.safe)).owners).toEqual(expected);
      expect(r.ownersAfter).toEqual(expected);
      expect(r.checks.every((ch) => ch.ok)).toBe(true);
      // the old signers are no longer owners: they cannot even prepare a new operation as signers
      await rejects(prepareAdminOperation(s.pc, s.req([], signers, pairs(signers, fresh(signers.length)))), "ADMIN_ROTATION_INVALID");
    });
  }
});

// ======================================================================= through the client

describe("client: consecutive admin operations", () => {
  it("three admin operations through the client, each signed by the previous one's new owners: no drift, operator keeps working; eth_sign signatures accepted", async () => {
    const fx = await fixture();
    const pc = fx.anvil.publicClient;
    for (let round = 0; round < 3; round++) {
      const signers = fx.admins.slice(0, 2);
      const news = fresh(2);
      const member = fresh(1)[0]!.address;
      const prepared = await prepareAdminOperation(pc, {
        chainId: fx.anvil.chainId,
        treasurySafe: fx.arch.treasurySafe,
        calls: [assignRole(fx.arch.zodiacRoles, member)],
        signers: addr(signers),
        replacements: pairs(signers, news),
      });
      // signer 0 uses eth_sign (personal_sign over the hash, v + 4), signer 1 a raw-digest / EIP-712 signature
      const ethSign = await signers[0]!.signMessage({ message: { raw: prepared.safeTxHash } });
      const v = hexToNumber(sliceHex(ethSign, 64, 65)) + 4;
      const sigs = [`${sliceHex(ethSign, 0, 64)}${v.toString(16)}` as Hex, await signers[1]!.sign!({ hash: prepared.safeTxHash })];
      const r = await fx.client.executeAdminOperation(prepared, sigs);
      expect(r.alreadyExecuted).toBe(false);
      fx.admins.splice(0, 2, ...news);
      const owners = (await readSafeState(pc, fx.arch.treasurySafe)).owners;
      for (const s of signers) expect(owners).not.toContain(s.address);
      expect((await fx.client.verifyConfiguration()).ok).toBe(true); // baseline moved with the verified change
      await fx.client.execute(fx.transfer(fx.counterparty, 1n));
    }
    expect(fx.alerts.filter((a) => a.code === "CONFIGURATION_DRIFT")).toEqual([]);
    expect(await fx.balanceOf(fx.counterparty)).toBe(3n);
  });

  it("revocation while halted is an admin operation too: it replaces its signers", async () => {
    const fx = await fixture();
    await fx.store.update((s) => {
      s.halt = { code: "COMPROMISE_SUSPECTED", reason: "test", at: new Date().toISOString() };
    });
    const signers = fx.admins.slice(0, 2);
    const news = fresh(2);
    const revoke = { to: fx.arch.zodiacRoles, data: encodeFunctionData({ abi: rolesAbi, functionName: "assignRoles", args: [fx.arch.operatorSafe, [ROLE_KEY], [false]] }) };
    const prepared = await prepareAdminOperation(fx.anvil.publicClient, {
      chainId: fx.anvil.chainId,
      treasurySafe: fx.arch.treasurySafe,
      calls: [revoke],
      signers: addr(signers),
      replacements: pairs(signers, news),
    });
    const r = await fx.client.executeAdminOperation(prepared, await signAdminOperation(prepared, signers));
    expect(r.rotated.map((x) => x.oldOwner)).toEqual(expect.arrayContaining(addr(signers)));
    expect((await fx.client.getStatus()).halted).toBe(true);
  });
});

// ======================================================================= refusals and failures

describe("refusals before signing (EC-30, EC-31)", () => {
  it("refuses requests that would leave a signer in place or are malformed; nothing to sign", async () => {
    const s = await bareSafe(3, 2n);
    const [o0, o1, o2] = s.owners as [LocalAccount, LocalAccount, LocalAccount];
    const [n0, n1] = fresh(2) as [LocalAccount, LocalAccount];
    const ok = pairs([o0, o1], [n0, n1]);
    const changeThreshold = { to: s.safe, data: encodeFunctionData({ abi: parseAbi(["function changeThreshold(uint256)"]), functionName: "changeThreshold", args: [1n] }) };
    const outsider = fresh(1)[0]!;
    const used = freshKeys(1)[0]!;
    await s.anvil.testClient.setBalance({ address: used.address, value: parseUnits("1", 18) });
    await s.pc.waitForTransactionReceipt({ hash: await wallet(s.anvil, used.pk).sendTransaction({ to: used.address, value: 0n }) });

    const cases: [string, AdminOperationRequest, RegExp][] = [
      ["signer not replaced", s.req([], [o0, o1], [ok[0]!]), /every signer must be replaced/],
      ["fewer signers than threshold", s.req([], [o0], [ok[0]!]), /threshold/],
      ["signer is not an owner", s.req([], [o0, outsider], [ok[0]!]), /not a Treasury owner/],
      ["replacement is an owner", s.req([], [o0, o1], [ok[0]!, { oldOwner: o1.address, newOwner: o2.address }]), /already an owner/],
      ["replacement duplicated", s.req([], [o0, o1], [ok[0]!, { oldOwner: o1.address, newOwner: n0.address }]), /appears twice/],
      ["replacement is zero", s.req([], [o0, o1], [ok[0]!, { oldOwner: o1.address, newOwner: zeroAddress }]), /invalid new owner/],
      ["replacement is the Treasury", s.req([], [o0, o1], [ok[0]!, { oldOwner: o1.address, newOwner: s.safe }]), /invalid new owner/],
      ["replacement has code", s.req([], [o0, o1], [ok[0]!, { oldOwner: o1.address, newOwner: COMPATIBILITY_FALLBACK_HANDLER.address }]), /has code/],
      ["replacement already sent a transaction", s.req([], [o0, o1], [ok[0]!, { oldOwner: o1.address, newOwner: used.address }]), /sent transactions/],
      ["owner management inside calls", s.req([changeThreshold], [o0, o1], ok), /changeThreshold/],
    ];
    for (const [name, request, msg] of cases) {
      const e = await rejects(prepareAdminOperation(s.pc, request), "ADMIN_ROTATION_INVALID");
      expect(e.message, name).toMatch(msg);
    }
    // a batch that would revert is refused by the unsigned simulation
    const failing = { to: s.safe, data: encodeFunctionData({ abi: parseAbi(["function disableModule(address,address)"]), functionName: "disableModule", args: [SENTINEL, outsider.address] }) };
    await rejects(prepareAdminOperation(s.pc, s.req([failing], [o0, o1], ok)), "SIMULATION_FAILED");
    expect((await readSafeState(s.pc, s.safe)).nonce).toBe(0n);
    expect(s.relayer.seen).toEqual([]);
  });
});

describe("after signing (EC-32…EC-35)", () => {
  it("EC-32 signatures that do not match the declaration: refused, nothing submitted, exposed owners reported", async () => {
    const s = await bareSafe(3, 2n);
    const [o0, o1, o2] = s.owners as [LocalAccount, LocalAccount, LocalAccount];
    const prepared = await prepareAdminOperation(s.pc, s.req([], [o0, o1], pairs([o0, o1], fresh(2))));
    const undeclared = await rejects(executeAdminOperation(s.pc, s.relayer, prepared, await signAdminOperation(prepared, [o0, o2])), "SIGNATURE_INVALID");
    expect(undeclared.details.exposedAuthorized).toEqual(expect.arrayContaining([o0.address, o2.address]));
    await rejects(executeAdminOperation(s.pc, s.relayer, prepared, await signAdminOperation(prepared, [o0])), "SIGNATURE_INVALID");
    await rejects(executeAdminOperation(s.pc, s.relayer, prepared, await signAdminOperation(prepared, [o0, o0])), "SIGNATURE_INVALID");
    await rejects(executeAdminOperation(s.pc, s.relayer, prepared, ["0x1234"]), "SIGNATURE_INVALID");
    expect(s.relayer.seen).toEqual([]);
    // a tampered prepared object (rotation dropped) is refused before anything else
    await rejects(executeAdminOperation(s.pc, s.relayer, { ...prepared, replacements: [] }, await signAdminOperation(prepared, [o0, o1])), "HASH_MISMATCH");
  });

  it("EC-33 Treasury changed between prepare and execute: refused; the still-authorized signers are reported", async () => {
    const s = await bareSafe(3, 2n);
    const [o0, o1, o2] = s.owners as [LocalAccount, LocalAccount, LocalAccount];
    const a = await prepareAdminOperation(s.pc, s.req([], [o0, o1], pairs([o0, o1], fresh(2))));
    const b = await prepareAdminOperation(s.pc, s.req([], [o0, o2], pairs([o0, o2], fresh(2))));
    await executeAdminOperation(s.pc, s.relayer, a, await signAdminOperation(a, [o0, o1]));
    const e = await rejects(executeAdminOperation(s.pc, s.relayer, b, await signAdminOperation(b, [o0, o2])), "ADMIN_STATE_CHANGED");
    expect(e.details.exposedAuthorized).toEqual([o2.address]); // o0 was replaced by `a`; o2 signed `b` and is still an owner
  });

  it("EC-34 mined revert (out of gas): owners unchanged, signers reported; re-running with the same signatures executes", async () => {
    const s = await bareSafe(3, 2n);
    const [o0, o1] = s.owners as [LocalAccount, LocalAccount];
    const prepared = await prepareAdminOperation(s.pc, s.req([], [o0, o1], pairs([o0, o1], fresh(2))));
    const sigs = await signAdminOperation(prepared, [o0, o1]);
    s.relayer.script = [{ gas: 70_000n }];
    const e = await rejects(executeAdminOperation(s.pc, s.relayer, prepared, sigs), "EXECUTION_FAILED");
    expect(e.details.exposedAuthorized).toEqual(expect.arrayContaining([o0.address, o1.address]));
    expect((await readSafeState(s.pc, s.safe)).owners).toEqual(addr(s.owners));
    const r = await executeAdminOperation(s.pc, s.relayer, prepared, sigs);
    expect(r.alreadyExecuted).toBe(false);
    expect(s.relayer.seen[0]!.data).toBe(s.relayer.seen[1]!.data); // identical bytes
  });

  it("EC-34 relayer down: superseded by a rotation-only operation at the same nonce; the disclosed signatures become unusable", async () => {
    const s = await bareSafe(3, 2n);
    const [o0, o1] = s.owners as [LocalAccount, LocalAccount];
    const news = fresh(2);
    const target = fresh(1)[0]!.address; // an administrative call (here: a plain CALL to an address)
    const original = await prepareAdminOperation(s.pc, s.req([{ to: target, data: "0x" }], [o0, o1], pairs([o0, o1], news)));
    const sigs = await signAdminOperation(original, [o0, o1]);
    s.relayer.script = ["throw"];
    const e = await rejects(executeAdminOperation(s.pc, s.relayer, original, sigs), "SUBMISSION_FAILED");
    expect(e.details.exposedAuthorized).toEqual(expect.arrayContaining([o0.address, o1.address]));

    const recovery = await prepareAdminOperation(s.pc, s.req([], [o0, o1], pairs([o0, o1], news)));
    expect(recovery.safeTx.nonce).toBe(original.safeTx.nonce);
    await executeAdminOperation(s.pc, s.relayer, recovery, await signAdminOperation(recovery, [o0, o1]));
    await rejects(executeAdminOperation(s.pc, s.relayer, original, sigs), "ADMIN_STATE_CHANGED");
    const calldata = s.relayer.seen[0]!.data;
    await expect(s.pc.call({ to: s.safe, data: calldata })).rejects.toThrow(/GS026|GS025|GS013/);
  });

  it("EC-35 re-run after execution: verified and returned, nothing submitted", async () => {
    const s = await bareSafe(2, 2n);
    const [o0, o1] = s.owners as [LocalAccount, LocalAccount];
    const prepared = await prepareAdminOperation(s.pc, s.req([], [o0, o1], pairs([o0, o1], fresh(2))));
    const sigs = await signAdminOperation(prepared, [o1, o0]); // any order
    const first = await executeAdminOperation(s.pc, s.relayer, prepared, sigs);
    const again = await executeAdminOperation(s.pc, s.relayer, prepared, sigs);
    expect(again.alreadyExecuted).toBe(true);
    expect(again.txHash).toBe(first.txHash);
    expect(s.relayer.seen).toHaveLength(1);
  });
});
