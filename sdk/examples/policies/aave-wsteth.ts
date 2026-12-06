/** Policy: Aave V3 wstETH supply/withdraw and WETH borrow for the Treasury only; wstETH approval to the Pool capped at 100. */
import type { Permission } from "../../src/index.js";
import type { PolicyContext } from "../../scripts/deploy.js";
import { aavePermissions } from "../lib/aave.js";

export function permissions(_ctx: PolicyContext): Permission[] {
  return aavePermissions();
}
