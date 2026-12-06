/** Zodiac Roles V2.1 helpers: call encoding, membership, error decoding, config events, admin actions. */
import {
  decodeErrorResult,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  keccak256,
  toEventSelector,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { rolesAbi, ROLES_STATUS } from "./abi.js";
import { ROLES_V2_ROLES_SLOT, SENTINEL } from "./canonical.js";
import { CALL, revertData, type InnerCall } from "./safe.js";
import type { FinancialCall, SimulationReason } from "./types.js";

/** The Roles call the Operator Safe makes for one financial operation: CALL only, shouldRevert = true. */
export function encodeRolesCall(roles: Address, roleKey: Hex, call: FinancialCall): InnerCall {
  return {
    to: roles,
    value: 0n,
    data: encodeFunctionData({
      abi: rolesAbi,
      functionName: "execTransactionWithRole",
      args: [call.to, call.value ?? 0n, call.data, CALL, roleKey, true],
    }),
  };
}

/** Storage slot of `roles[roleKey].members[member]` (Roles V2.1 layout). */
export function membershipSlot(roleKey: Hex, member: Address): Hex {
  const roleSlot = keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "uint256" }], [roleKey, ROLES_V2_ROLES_SLOT]));
  return keccak256(encodeAbiParameters([{ type: "address" }, { type: "bytes32" }], [member, roleSlot]));
}

export async function isRoleMember(client: PublicClient, roles: Address, roleKey: Hex, member: Address): Promise<boolean> {
  const word = await client.getStorageAt({ address: roles, slot: membershipSlot(roleKey, member) });
  return word !== undefined && BigInt(word) !== 0n;
}

export function decodeRolesError(data: Hex | undefined): SimulationReason {
  if (!data || data === "0x") return { kind: "unknown" };
  try {
    const err = decodeErrorResult({ abi: rolesAbi, data });
    if (err.errorName === "ConditionViolation") {
      const [status, info] = err.args as readonly [number, Hex];
      return { kind: "policy", status: ROLES_STATUS[status] ?? `Status(${status})`, info };
    }
    return { kind: "roles", error: err.errorName };
  } catch {
    return { kind: "revert", data };
  }
}

/**
 * Ask Roles, as the Operator Safe, whether it would authorize `call` (eth_call; no signature).
 * Note: checks the policy against current state, not against effects of earlier calls in the same batch.
 */
export async function checkPolicy(
  client: PublicClient,
  roles: Address,
  roleKey: Hex,
  operatorSafe: Address,
  call: FinancialCall,
): Promise<{ ok: true; callReverts?: SimulationReason } | { ok: false; reason: SimulationReason }> {
  const { data } = encodeRolesCall(roles, roleKey, call);
  try {
    await client.call({ account: operatorSafe, to: roles, data });
    return { ok: true };
  } catch (e) {
    const reason = decodeRolesError(revertData(e));
    // 04 EC-2: the policy allowed the call and the call itself reverted (shouldRevert = true)
    if (reason.kind === "roles" && reason.error === "ModuleTransactionFailed") return { ok: true, callReverts: reason };
    return { ok: false, reason };
  }
}

/** Events only the Roles owner (the Treasury) can cause: any one after the baseline is configuration drift. */
export const ROLES_CONFIG_EVENTS = [
  "AssignRoles(address,bytes32[],bool[])",
  "AllowTarget(bytes32,address,uint8)",
  "RevokeTarget(bytes32,address)",
  "ScopeTarget(bytes32,address)",
  "AllowFunction(bytes32,address,bytes4,uint8)",
  "RevokeFunction(bytes32,address,bytes4)",
  "ScopeFunction(bytes32,address,bytes4,(uint8,uint8,uint8,bytes)[],uint8)",
  "SetAllowance(bytes32,uint128,uint128,uint128,uint64,uint64)",
  "SetUnwrapAdapter(address,bytes4,address)",
  "SetDefaultRole(address,bytes32)",
  "EnabledModule(address)",
  "DisabledModule(address)",
  "OwnershipTransferred(address,address)",
  "AvatarSet(address,address)",
  "TargetSet(address,address)",
].map((sig) => ({ sig, topic: toEventSelector(`event ${sig}`) }));

/** Safe events that change who controls a Safe. */
export const SAFE_CONFIG_EVENTS = [
  "AddedOwner(address)",
  "RemovedOwner(address)",
  "ChangedThreshold(uint256)",
  "EnabledModule(address)",
  "DisabledModule(address)",
  "ChangedGuard(address)",
  "ChangedFallbackHandler(address)",
].map((sig) => ({ sig, topic: toEventSelector(`event ${sig}`) }));

/** Ready-to-sign Treasury Safe calls that cut the Operator Safe off (for alerts / escalation). */
export async function revocationActions(
  client: PublicClient,
  roles: Address,
  roleKey: Hex,
  operatorSafe: Address,
): Promise<{ to: Address; data: Hex; description: string }[]> {
  const actions = [
    {
      to: roles,
      data: encodeFunctionData({ abi: rolesAbi, functionName: "assignRoles", args: [operatorSafe, [roleKey], [false]] }),
      description: `Roles.assignRoles(${operatorSafe}, [role], [false]) — revoke the Operator Safe's role`,
    },
  ];
  // disableModule needs the predecessor in Roles' module list
  try {
    const [modules] = await client.readContract({
      address: roles,
      abi: rolesAbi,
      functionName: "getModulesPaginated",
      args: [SENTINEL, 100n],
    });
    const list = modules.map((m) => getAddress(m));
    const i = list.indexOf(getAddress(operatorSafe));
    if (i >= 0) {
      const prev = i === 0 ? SENTINEL : list[i - 1]!;
      actions.push({
        to: roles,
        data: encodeFunctionData({ abi: rolesAbi, functionName: "disableModule", args: [prev, operatorSafe] }),
        description: `Roles.disableModule(${prev}, ${operatorSafe}) — remove the Operator Safe as a Roles module`,
      });
    }
  } catch {
    /* best effort: the role revocation alone already blocks execution */
  }
  return actions;
}
