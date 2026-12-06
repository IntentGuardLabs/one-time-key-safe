/**
 * Zodiac policy authoring with the official zodiac-roles-sdk (v3.4.8, the last line that encodes Roles V2.1
 * configuration offline). Produces the Roles calls the Treasury Safe administrators execute.
 */
import { callsPlannedForApplyRole, encodeCalls, processPermissions, type Permission } from "zodiac-roles-sdk";
import { getAddress, type Address, type Hex } from "viem";

export type { Permission };
export { c } from "zodiac-roles-sdk";

type Role = Parameters<typeof callsPlannedForApplyRole>[0];

/** Calls that turn an empty role into `{ members, permissions }`. Fails if a permission targets an admin contract. */
export function planRole(args: {
  roles: Address;
  roleKey: Hex;
  members: Address[];
  permissions: Permission[];
  forbiddenTargets: Address[];
}): { to: Address; data: Hex }[] {
  const { targets } = processPermissions(args.permissions);
  const forbidden = new Set(args.forbiddenTargets.map((a) => getAddress(a)));
  for (const t of targets) {
    if (forbidden.has(getAddress(t.address))) {
      throw new Error(`policy must not target ${t.address} (administrative contract)`);
    }
  }
  const empty: Role = { key: args.roleKey, members: [], targets: [], annotations: [], lastUpdate: 0 };
  const calls = callsPlannedForApplyRole(empty, { ...empty, members: args.members, targets });
  return encodeCalls(calls, args.roles) as { to: Address; data: Hex }[];
}
