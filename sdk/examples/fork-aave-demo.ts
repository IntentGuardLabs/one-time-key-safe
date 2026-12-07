/**
 * Mainnet-fork demo: a Treasury Safe holding wstETH supplies to Aave V3, withdraws, and borrows WETH, operated
 * through Zodiac Roles by an Operator Safe whose signing key is replaced in every transaction.
 * Uses the Safe v1.4.1 and Zodiac Roles V2.1 contracts deployed on Ethereum mainnet (fork at block 26,560,184).
 *
 * Needs a mainnet archive RPC: MAINNET_RPC_URL, ETH_RPC_URL or WEB3_INFURA_PROJECT_ID.
 * Run: pnpm demo:fork
 */
import { parseUnits, type Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { isSafeOneTimeKeyError } from "../src/index.js";
import { A_WSTETH, aave, balanceOf, FORK_BLOCK, POOL, poolAbi, WETH, WSTETH } from "./lib/aave.js";
import { setupForkAave } from "./lib/fork.js";

const fmt = (x: bigint) => (Number(x) / 1e18).toFixed(4);
const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;

async function main() {
  console.log(`Forking Ethereum mainnet at block ${FORK_BLOCK} …`);
  const { anvil, arch, client } = await setupForkAave();
  const pc = anvil.publicClient;
  const t = arch.treasurySafe;
  const show = async (label: string) => {
    const [, debt, , , , hf] = await pc.readContract({ address: POOL, abi: poolAbi, functionName: "getUserAccountData", args: [t] });
    console.log(
      `   ${label.padEnd(34)} wstETH ${fmt(await balanceOf(pc, WSTETH, t))}  aWstETH ${fmt(await balanceOf(pc, A_WSTETH, t))}  WETH ${fmt(
        await balanceOf(pc, WETH, t),
      )}  debt(base) ${debt}  HF ${debt === 0n ? "∞" : fmt(hf)}`,
    );
  };
  console.log(`Treasury ${t}\nRoles    ${arch.zodiacRoles}\nOperator ${arch.operatorSafe}`);
  await show("start");

  const ops: [string, () => ReturnType<typeof client.execute>][] = [
    ["approve + supply 60 wstETH", () => client.executeBatch([aave.approve(parseUnits("60", 18)), aave.supply(parseUnits("60", 18), t)])],
    ["withdraw 20 wstETH", () => client.execute(aave.withdraw(parseUnits("20", 18), t))],
    ["borrow 1 WETH", () => client.execute(aave.borrow(parseUnits("1", 18), t))],
  ];
  for (const [label, run] of ops) {
    const r = await run();
    console.log(`\n${label}: owner ${short(r.previousOwner)} → ${short(r.newOwner)}, gas ${r.gasUsed}`);
    await show("after");
  }

  console.log("\nOutside the policy (rejected by Roles in simulation; no key generated, nothing signed):");
  const stranger: Address = privateKeyToAccount(generatePrivateKey()).address;
  for (const [label, call] of [
    ["supply on behalf of a stranger", aave.supply(parseUnits("1", 18), stranger)],
    ["withdraw to a stranger", aave.withdraw(parseUnits("1", 18), stranger)],
    ["approve 101 wstETH (cap 100)", aave.approve(parseUnits("101", 18))],
  ] as const) {
    const err = await client.execute(call).catch((e) => e);
    console.log(`   ${label}: ${isSafeOneTimeKeyError(err, "POLICY_VIOLATION") ? `POLICY_VIOLATION (${(err.details?.reason as { status?: string }).status})` : err}`);
  }

  await anvil.testClient.mine({ blocks: 1 });
  await client.finalize();
  const report = await client.getExposureReport({ treasuryScanFromBlock: FORK_BLOCK });
  console.log(`\nKeys used: ${report.keys.filter((k) => k.signatures > 0).length}; exposed and still authorized: ${report.exposedAndAuthorized.length}`);
  console.log(`Current Operator Safe owner ${report.currentOwner.address} — exposed: ${report.currentOwner.exposed}`);
  await anvil.stop();
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
