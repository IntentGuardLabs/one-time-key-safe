/**
 * Policy: the operator may transfer one ERC-20 to one payee, at most LIMIT per call.
 * TOKEN defaults to the --mock-token deployed by scripts/deploy.ts; PAYEE is required.
 */
import { getAddress, parseUnits, type Address } from "viem";
import { c, type Permission } from "../../src/index.js";
import type { PolicyContext } from "../../scripts/deploy.js";

export function permissions(ctx: PolicyContext): Permission[] {
  const token = (process.env.TOKEN as Address | undefined) ?? ctx.token;
  if (!token) throw new Error("set TOKEN or pass --mock-token");
  if (!process.env.PAYEE) throw new Error("set PAYEE (the only allowed recipient)");
  const limit = parseUnits(process.env.LIMIT ?? "1000", Number(process.env.DECIMALS ?? 18));
  return [
    {
      targetAddress: getAddress(token),
      signature: "transfer(address,uint256)",
      condition: c.calldataMatches([getAddress(process.env.PAYEE), c.lte(limit)], ["address", "uint256"]),
    },
  ];
}
