/**
 * Ethereum mainnet fork (block 26,560,184): canonical Safe v1.4.1 + Zodiac Roles V2.1 as deployed on mainnet,
 * Treasury Safe operating an Aave V3 wstETH position through the SDK, rotating the Operator Safe key every time.
 * Runs only with FORK_TESTS=1 and a mainnet RPC (MAINNET_RPC_URL / ETH_RPC_URL / WEB3_INFURA_PROJECT_ID).
 */
import { keccak256, parseUnits, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CANONICAL_CONTRACTS, isSafeOneTimeKeyError, type ArchitectureDeployment, type SafeOneTimeKeyClient, type ExecutionResult } from "../../src/index.js";
import { A_WSTETH, aave, APPROVAL_CAP, balanceOf, FORK_BLOCK, POOL, poolAbi, WETH, WSTETH } from "../../examples/lib/aave.js";
import { setupForkAave } from "../../examples/lib/fork.js";
import type { Anvil } from "../helpers/anvil.js";

const enabled = process.env.FORK_TESTS === "1";

describe.skipIf(!enabled)("mainnet fork: Aave V3 wstETH through the SDK", () => {
  let anvil: Anvil;
  let arch: ArchitectureDeployment;
  let client: SafeOneTimeKeyClient;
  const results: ExecutionResult[] = [];

  beforeAll(async () => {
    ({ anvil, arch, client } = await setupForkAave());
  }, 300_000);
  afterAll(async () => anvil?.stop());

  it("uses the contracts deployed on mainnet, byte-identical to the verified snapshot", async () => {
    for (const c of CANONICAL_CONTRACTS) {
      const code = await anvil.publicClient.getCode({ address: c.address });
      expect(code && keccak256(code), c.name).toBe(c.codeHash);
    }
    const report = await client.verifyConfiguration();
    expect(report.checks.filter((c) => !c.ok)).toEqual([]);
  }, 300_000);

  it("supply, withdraw and borrow: one rotation per operation; the position stays on the Treasury", async () => {
    const t = arch.treasurySafe;
    const pc = anvil.publicClient;
    results.push(await client.executeBatch([aave.approve(parseUnits("60", 18)), aave.supply(parseUnits("60", 18), t)]));
    expect(await balanceOf(pc, A_WSTETH, t)).toBeGreaterThanOrEqual(parseUnits("60", 18) - 2n);
    expect(await balanceOf(pc, WSTETH, t)).toBe(parseUnits("40", 18));

    results.push(await client.execute(aave.withdraw(parseUnits("20", 18), t)));
    expect(await balanceOf(pc, WSTETH, t)).toBe(parseUnits("60", 18));

    results.push(await client.execute(aave.borrow(parseUnits("1", 18), t)));
    expect(await balanceOf(pc, WETH, t)).toBe(parseUnits("1", 18));
    const [, debt, , , , hf] = await pc.readContract({ address: POOL, abi: poolAbi, functionName: "getUserAccountData", args: [t] });
    expect(debt).toBeGreaterThan(0n);
    expect(hf).toBeGreaterThan(10n ** 18n);

    // a fresh owner each time, chained
    const owners = [arch.initialKey.address, ...results.map((r) => r.newOwner)];
    expect(new Set(owners).size).toBe(owners.length);
    for (const [i, r] of results.entries()) expect(r.previousOwner).toBe(owners[i]);
    // the Operator Safe never holds the position
    expect(await balanceOf(pc, A_WSTETH, arch.operatorSafe)).toBe(0n);
    for (const r of results) expect(r.checks.every((c) => c.ok)).toBe(true);
    console.log(
      "fork gas:",
      results.map((r) => r.gasUsed.toString()),
    );
  }, 300_000);

  it("rejects calls outside the Aave policy before generating a key", async () => {
    const attacker = privateKeyToAccount(generatePrivateKey()).address;
    for (const call of [
      aave.supply(parseUnits("1", 18), attacker), // position credited to someone else
      aave.withdraw(parseUnits("1", 18), attacker), // funds out to someone else
      aave.borrow(parseUnits("1", 18), attacker), // debt / proceeds elsewhere
      aave.approve(APPROVAL_CAP + 1n), // over the cap
      aave.approve(1n, attacker), // wrong spender
    ]) {
      const err = await client.execute(call).catch((e) => e);
      expect(isSafeOneTimeKeyError(err, "POLICY_VIOLATION")).toBe(true);
    }
  }, 300_000);

  it("retires used keys at finality and reports no exposed key still authorized", async () => {
    await anvil.testClient.mine({ blocks: 2 });
    await client.finalize();
    const report = await client.getExposureReport({ treasuryScanFromBlock: FORK_BLOCK });
    expect(report.exposedAndAuthorized).toEqual([]);
    expect(report.currentOwner.exposed).toBe(false);
    expect(report.keys.filter((k) => k.state === "RETIRED").length).toBeGreaterThanOrEqual(3);
  }, 300_000);
});
