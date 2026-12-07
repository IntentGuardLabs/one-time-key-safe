/**
 * Configuration invariants (verifyConfiguration) and post-execution verification (verifyExecution).
 * Effects are verified from Safe events and post-state, never from the outer receipt status alone.
 */
import {
  getAddress,
  keccak256,
  parseEventLogs,
  zeroAddress,
  type Address,
  type Hex,
  type Log,
  type PublicClient,
  type TransactionReceipt,
} from "viem";
import { rolesAbi, safeAbi } from "./abi.js";
import { ROTATION_GUARD } from "./guard.js";
import {
  eip1167Code,
  ROLES_V2_MASTERCOPY,
  SAFE_PROXY_RUNTIME_CODEHASH,
  SAFE_SINGLETON,
} from "./canonical.js";
import { checkPolicy, isRoleMember, ROLES_CONFIG_EVENTS, SAFE_CONFIG_EVENTS } from "./roles.js";
import { readSafeState, type SafeState } from "./safe.js";
import type { Baseline, Check, ConfigurationReport, OperationRecord } from "./types.js";

export interface Deployment {
  chainId: number;
  treasurySafe: Address;
  operatorSafe: Address;
  zodiacRoles: Address;
  roleKey: Hex;
  /** KeyRotationGuard on the Operator Safe; undefined for a V1 deployment (no guard). */
  rotationGuard?: Address;
}

const sorted = (xs: readonly Address[]) => [...xs].map((x) => getAddress(x)).sort();
const same = (a: readonly Address[], b: readonly Address[]) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));

export async function captureBaseline(client: PublicClient, d: Deployment, atBlock?: bigint): Promise<Baseline> {
  const block = atBlock ?? (await client.getBlockNumber({ cacheTime: 0 }));
  const t = await readSafeState(client, d.treasurySafe, block);
  const rolesOwner = await client.readContract({ address: d.zodiacRoles, abi: rolesAbi, functionName: "owner", blockNumber: block });
  return {
    capturedAtBlock: block,
    treasuryOwners: sorted(t.owners),
    treasuryThreshold: t.threshold,
    treasuryModules: sorted(t.modules),
    treasuryGuard: t.guard,
    rolesOwner: getAddress(rolesOwner),
  };
}

export async function verifyConfiguration(
  client: PublicClient,
  d: Deployment,
  opts: { baseline?: Baseline; expectedOwner?: Address; atBlock?: bigint } = {},
): Promise<ConfigurationReport> {
  const checks: Check[] = [];
  const add = (id: string, ok: boolean, detail: string) => checks.push({ id, ok, detail });
  // atBlock: state reads and the Roles log range end there (policy eth_calls stay at latest)
  const block = opts.atBlock ?? (await client.getBlockNumber({ cacheTime: 0 }));

  const chainId = await client.getChainId();
  add("chain-id", chainId === d.chainId, `rpc chain ${chainId}, configured ${d.chainId}`);

  // ---- Operator Safe: canonical code, 1-of-1, nothing else attached
  const op = await readSafeState(client, d.operatorSafe, block);
  const opCode = await client.getCode({ address: d.operatorSafe, blockNumber: block });
  add("operator-proxy-code", !!opCode && keccak256(opCode) === SAFE_PROXY_RUNTIME_CODEHASH, "Operator Safe is a canonical SafeProxy v1.4.1");
  const singletonCode = await client.getCode({ address: op.singleton, blockNumber: block });
  add(
    "operator-singleton",
    op.singleton === SAFE_SINGLETON.address && !!singletonCode && keccak256(singletonCode) === SAFE_SINGLETON.codeHash,
    `singleton ${op.singleton}`,
  );
  add("operator-threshold-1", op.threshold === 1n, `threshold ${op.threshold}`);
  add("operator-single-owner", op.owners.length === 1, `owners ${op.owners.join(",")}`);
  if (opts.expectedOwner) {
    add("operator-owner-is-active-key", op.owners.length === 1 && op.owners[0] === getAddress(opts.expectedOwner), `expected ${opts.expectedOwner}`);
  }
  add("operator-no-modules", op.modules.length === 0, `modules ${op.modules.join(",") || "none"}`);
  if (d.rotationGuard) {
    // 03 key-rotation-guard.md: rotation is enforced on chain by this guard; it cannot be removed through the Safe
    const expected = getAddress(d.rotationGuard);
    add("operator-rotation-guard", op.guard === expected, `guard ${op.guard}, expected ${expected}`);
    const guardCode = await client.getCode({ address: expected, blockNumber: block });
    add(
      "operator-guard-code",
      !!guardCode && keccak256(guardCode) === ROTATION_GUARD.runtimeCodeHash,
      `KeyRotationGuard runtime code ${guardCode ? keccak256(guardCode) : "missing"}`,
    );
  } else {
    add("operator-no-guard", op.guard === zeroAddress, `guard ${op.guard} (V1 deployment: rotation enforced by the SDK only)`);
  }
  add(
    "operator-no-fallback-handler",
    op.fallbackHandler === zeroAddress,
    `fallback handler ${op.fallbackHandler} (a handler would let the owner authorize Roles calls via EIP-1271 without rotation)`,
  );

  // ---- Roles: canonical proxy, owned by and acting for the Treasury
  const rolesCode = await client.getCode({ address: d.zodiacRoles, blockNumber: block });
  const mcCode = await client.getCode({ address: ROLES_V2_MASTERCOPY.address, blockNumber: block });
  add(
    "roles-canonical",
    rolesCode?.toLowerCase() === eip1167Code(ROLES_V2_MASTERCOPY.address) && !!mcCode && keccak256(mcCode) === ROLES_V2_MASTERCOPY.codeHash,
    "Roles proxy → Roles v2.1.0 mastercopy",
  );
  const [rOwner, rAvatar, rTarget] = await Promise.all(
    (["owner", "avatar", "target"] as const).map((fn) =>
      client.readContract({ address: d.zodiacRoles, abi: rolesAbi, functionName: fn, blockNumber: block }),
    ),
  );
  add("roles-owner-is-treasury", getAddress(rOwner!) === getAddress(d.treasurySafe), `owner ${rOwner}`);
  add(
    "roles-avatar-target-treasury",
    getAddress(rAvatar!) === getAddress(d.treasurySafe) && getAddress(rTarget!) === getAddress(d.treasurySafe),
    `avatar ${rAvatar}, target ${rTarget}`,
  );
  add("operator-is-role-member", await isRoleMember(client, d.zodiacRoles, d.roleKey, d.operatorSafe), "membership slot");

  // ---- Treasury: Roles enabled; the Operator Safe has no direct authority
  const t = await readSafeState(client, d.treasurySafe, block);
  add("roles-enabled-on-treasury", t.modules.includes(getAddress(d.zodiacRoles)), `treasury modules ${t.modules.join(",")}`);
  add("operator-not-treasury-owner", !t.owners.includes(getAddress(d.operatorSafe)), "");
  add("operator-not-treasury-module", !t.modules.includes(getAddress(d.operatorSafe)), "");

  // ---- Policy must not reach administrative contracts (eth_call as the Operator Safe)
  const forbidden = [d.treasurySafe, d.zodiacRoles, d.operatorSafe, ...t.modules.filter((m) => m !== getAddress(d.zodiacRoles))];
  for (const target of forbidden) {
    const r = await checkPolicy(client, d.zodiacRoles, d.roleKey, d.operatorSafe, { to: target, data: "0x00000000" });
    const ok = !r.ok && r.reason.kind === "policy" && r.reason.status === "TargetAddressNotAllowed";
    add("policy-forbidden-target", ok, `${target}: ${r.ok ? "ALLOWED" : JSON.stringify(r.reason)}`);
  }

  // ---- Baseline: nothing administrative changed since it was accepted
  if (opts.baseline) {
    const b = opts.baseline;
    add("treasury-owners-unchanged", same(t.owners, b.treasuryOwners), `owners ${sorted(t.owners).join(",")}`);
    add("treasury-threshold-unchanged", t.threshold === b.treasuryThreshold, `threshold ${t.threshold}`);
    add("treasury-modules-unchanged", same(t.modules, b.treasuryModules), `modules ${sorted(t.modules).join(",")}`);
    add("treasury-guard-unchanged", t.guard === b.treasuryGuard, `guard ${t.guard}`);
    add("roles-owner-unchanged", getAddress(rOwner!) === b.rolesOwner, "");
    if (block > b.capturedAtBlock) {
      const logs = await client.request({
        method: "eth_getLogs",
        params: [
          {
            address: d.zodiacRoles,
            fromBlock: `0x${(b.capturedAtBlock + 1n).toString(16)}`,
            toBlock: `0x${block.toString(16)}`,
            topics: [ROLES_CONFIG_EVENTS.map((e) => e.topic)],
          },
        ],
      });
      add("roles-config-unchanged", logs.length === 0, `${logs.length} Roles configuration event(s) since block ${b.capturedAtBlock}`);
    } else {
      add("roles-config-unchanged", true, "no blocks since baseline");
    }
  }

  return { ok: checks.every((c) => c.ok), block, checks };
}

/** Pre-state the post-execution check compares against. */
export async function snapshotForExecution(client: PublicClient, d: Deployment) {
  const [treasury, rolesOwner] = await Promise.all([
    readSafeState(client, d.treasurySafe),
    client.readContract({ address: d.zodiacRoles, abi: rolesAbi, functionName: "owner" }),
  ]);
  return { treasury, rolesOwner: getAddress(rolesOwner) };
}

export async function verifyExecution(
  client: PublicClient,
  d: Deployment,
  op: OperationRecord,
  receipt: TransactionReceipt,
  previousOwner: Address,
  newOwner: Address,
  pre: { treasury: SafeState; rolesOwner: Address },
): Promise<Check[]> {
  const checks: Check[] = [];
  const add = (id: string, ok: boolean, detail: string) => checks.push({ id, ok, detail });
  const logs = receipt.logs as Log[];
  const from = (a: Address) => logs.filter((l) => getAddress(l.address) === getAddress(a));
  const safeEvents = (a: Address) => parseEventLogs({ abi: safeAbi, logs: from(a), strict: false });

  add("receipt-success", receipt.status === "success", receipt.status);

  const opEvents = safeEvents(d.operatorSafe);
  const success = opEvents.some((e) => e.eventName === "ExecutionSuccess" && e.args.txHash === op.safeTxHash);
  const failure = opEvents.some((e) => e.eventName === "ExecutionFailure");
  add("operator-execution-success", success && !failure, `ExecutionSuccess(${op.safeTxHash})`);
  add(
    "owner-removed",
    opEvents.some((e) => e.eventName === "RemovedOwner" && getAddress(e.args.owner as Address) === getAddress(previousOwner)),
    `RemovedOwner(${previousOwner})`,
  );
  add(
    "owner-added",
    opEvents.some((e) => e.eventName === "AddedOwner" && getAddress(e.args.owner as Address) === getAddress(newOwner)),
    `AddedOwner(${newOwner})`,
  );

  const tEvents = safeEvents(d.treasurySafe);
  const okCount = tEvents.filter(
    (e) => e.eventName === "ExecutionFromModuleSuccess" && getAddress(e.args.module as Address) === getAddress(d.zodiacRoles),
  ).length;
  const failCount = tEvents.filter((e) => e.eventName === "ExecutionFromModuleFailure").length;
  add("financial-calls-succeeded", okCount === op.calls.length && failCount === 0, `${okCount}/${op.calls.length} module executions, ${failCount} failures`);

  // No administrative change anywhere in this transaction
  const topic0 = (l: Log) => l.topics[0];
  const safeCfg = new Set(SAFE_CONFIG_EVENTS.map((e) => e.topic));
  const rolesCfg = new Set(ROLES_CONFIG_EVENTS.map((e) => e.topic));
  const treasuryCfg = from(d.treasurySafe).filter((l) => safeCfg.has(topic0(l)!));
  const rolesCfgLogs = from(d.zodiacRoles).filter((l) => rolesCfg.has(topic0(l)!));
  const ownerEvents = new Set(SAFE_CONFIG_EVENTS.filter((e) => e.sig.startsWith("AddedOwner") || e.sig.startsWith("RemovedOwner")).map((e) => e.topic));
  const operatorCfg = from(d.operatorSafe).filter((l) => safeCfg.has(topic0(l)!) && !ownerEvents.has(topic0(l)!));
  add("no-treasury-config-change", treasuryCfg.length === 0, `${treasuryCfg.length} Treasury configuration event(s)`);
  add("no-roles-config-change", rolesCfgLogs.length === 0, `${rolesCfgLogs.length} Roles configuration event(s)`);
  add("no-operator-config-change", operatorCfg.length === 0, `${operatorCfg.length} other Operator Safe configuration event(s)`);

  // Post-state at the inclusion block
  const at = receipt.blockNumber;
  const [opState, tState, rolesOwner] = await Promise.all([
    readSafeState(client, d.operatorSafe, at),
    readSafeState(client, d.treasurySafe, at),
    client.readContract({ address: d.zodiacRoles, abi: rolesAbi, functionName: "owner", blockNumber: at }),
  ]);
  add(
    "operator-owner-is-successor",
    opState.owners.length === 1 && opState.owners[0] === getAddress(newOwner) && opState.threshold === 1n,
    `owners ${opState.owners.join(",")}, threshold ${opState.threshold}`,
  );
  add("operator-nonce-advanced", opState.nonce === op.safeTx.nonce + 1n, `nonce ${opState.nonce}`);
  add(
    "treasury-unchanged",
    same(tState.owners, pre.treasury.owners) &&
      tState.threshold === pre.treasury.threshold &&
      same(tState.modules, pre.treasury.modules) &&
      tState.guard === pre.treasury.guard,
    "owners, threshold, modules, guard",
  );
  add("roles-owner-unchanged", getAddress(rolesOwner) === pre.rolesOwner, `owner ${rolesOwner}`);
  add(
    "operator-still-bare",
    opState.modules.length === 0 && opState.guard === (d.rotationGuard ? getAddress(d.rotationGuard) : zeroAddress) && opState.fallbackHandler === zeroAddress,
    d.rotationGuard ? "no modules or fallback handler; rotation guard in place" : "no modules, guard or fallback handler",
  );
  return checks;
}
