/**
 * Aave V3 (Ethereum mainnet) wstETH position managed by a Treasury Safe through Zodiac Roles.
 * Shared by examples/fork-aave-demo.ts and test/fork/aave.fork.test.ts. Addresses as in foundry/test/ForkAave.t.sol.
 */
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, parseUnits, type Address, type Hex, type PublicClient, type TestClient } from "viem";
import { c, type FinancialCall, type Permission } from "../../src/index.js";

/** Mainnet fork block used by the fork tests, demos and benchmark. */
export const FORK_BLOCK = 26_560_184n;
export const POOL: Address = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2";
export const WSTETH: Address = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0";
export const A_WSTETH: Address = "0x0B925eD163218f6662a35e0f0371Ac234f9E9371";
export const WETH: Address = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
export const APPROVAL_CAP = parseUnits("100", 18);

export const erc20Abi = parseAbi([
  "function balanceOf(address) view returns (uint256)",
  "function approve(address spender, uint256 amount) returns (bool)",
]);
export const poolAbi = parseAbi([
  "function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode)",
  "function withdraw(address asset, uint256 amount, address to) returns (uint256)",
  "function borrow(address asset, uint256 amount, uint256 interestRateMode, uint16 referralCode, address onBehalfOf)",
  "function getUserAccountData(address user) view returns (uint256 totalCollateralBase, uint256 totalDebtBase, uint256 availableBorrowsBase, uint256 currentLiquidationThreshold, uint256 ltv, uint256 healthFactor)",
]);

/**
 * The role: approve wstETH to the Pool (capped), supply/withdraw wstETH for the Treasury only, borrow WETH to the
 * Treasury only. `c.avatar` pins the beneficiary to the Treasury Safe (the Roles avatar).
 */
export function aavePermissions(): Permission[] {
  return [
    { targetAddress: WSTETH, signature: "approve(address,uint256)", condition: c.calldataMatches([POOL, c.lte(APPROVAL_CAP)], ["address", "uint256"]) },
    {
      targetAddress: POOL,
      signature: "supply(address,uint256,address,uint16)",
      condition: c.calldataMatches([WSTETH, undefined, c.avatar, undefined], ["address", "uint256", "address", "uint16"]),
    },
    {
      targetAddress: POOL,
      signature: "withdraw(address,uint256,address)",
      condition: c.calldataMatches([WSTETH, undefined, c.avatar], ["address", "uint256", "address"]),
    },
    {
      targetAddress: POOL,
      signature: "borrow(address,uint256,uint256,uint16,address)",
      condition: c.calldataMatches([WETH, undefined, undefined, undefined, c.avatar], ["address", "uint256", "uint256", "uint16", "address"]),
    },
  ];
}

export const aave = {
  approve: (amount: bigint, spender: Address = POOL): FinancialCall => ({
    to: WSTETH,
    data: encodeFunctionData({ abi: erc20Abi, functionName: "approve", args: [spender, amount] }),
  }),
  supply: (amount: bigint, onBehalfOf: Address): FinancialCall => ({
    to: POOL,
    data: encodeFunctionData({ abi: poolAbi, functionName: "supply", args: [WSTETH, amount, onBehalfOf, 0] }),
  }),
  withdraw: (amount: bigint, to: Address): FinancialCall => ({
    to: POOL,
    data: encodeFunctionData({ abi: poolAbi, functionName: "withdraw", args: [WSTETH, amount, to] }),
  }),
  borrow: (amount: bigint, onBehalfOf: Address): FinancialCall => ({
    to: POOL,
    data: encodeFunctionData({ abi: poolAbi, functionName: "borrow", args: [WETH, amount, 2n, 0, onBehalfOf] }),
  }),
};

export const balanceOf = (client: PublicClient, token: Address, who: Address) =>
  client.readContract({ address: token, abi: erc20Abi, functionName: "balanceOf", args: [who] });

/** Set an ERC-20 balance on a fork by locating the balances mapping slot (like forge-std `deal`). */
export async function dealErc20(client: PublicClient, test: TestClient, token: Address, who: Address, amount: bigint): Promise<void> {
  const value = `0x${amount.toString(16).padStart(64, "0")}` as Hex;
  for (let slot = 0n; slot < 64n; slot++) {
    const index = keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [who, slot]));
    const before = await client.getStorageAt({ address: token, slot: index });
    await test.setStorageAt({ address: token, index, value });
    if ((await balanceOf(client, token, who)) === amount) return;
    await test.setStorageAt({ address: token, index, value: before ?? `0x${"0".repeat(64)}` });
  }
  throw new Error(`balance slot of ${token} not found`);
}
