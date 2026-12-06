/** Safe v1.4.1 transaction construction, hashing, state reads and unsigned simulation. */
import {
  concatHex,
  decodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  getAddress,
  hashTypedData,
  numberToHex,
  size,
  zeroAddress,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { multiSendAbi, safeAbi, simulateTxAccessorAbi } from "./abi.js";
import { MULTI_SEND_CALL_ONLY, SAFE_SLOTS, SENTINEL, SIMULATE_TX_ACCESSOR } from "./canonical.js";
import type { SafeTransaction } from "./types.js";

export const CALL = 0 as const;
export const DELEGATECALL = 1 as const;

export interface InnerCall {
  to: Address;
  value: bigint;
  data: Hex;
}

/** MultiSend packed encoding: operation(uint8) ‖ to(address) ‖ value(uint256) ‖ dataLength(uint256) ‖ data. CALL only. */
export function encodeMultiSend(calls: readonly InnerCall[]): Hex {
  const packed = calls.map((c) =>
    encodePacked(["uint8", "address", "uint256", "uint256", "bytes"], [CALL, c.to, c.value, BigInt(size(c.data)), c.data]),
  );
  return encodeFunctionData({ abi: multiSendAbi, functionName: "multiSend", args: [concatHex(packed)] });
}

/** One Operator Safe transaction: DELEGATECALL into canonical MultiSendCallOnly; gas/refund fields all zero. */
export function buildBatchTransaction(calls: readonly InnerCall[], nonce: bigint): SafeTransaction {
  return {
    to: MULTI_SEND_CALL_ONLY.address,
    value: 0n,
    data: encodeMultiSend(calls),
    operation: DELEGATECALL,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce,
  };
}

export function encodeSwapOwner(safe: Address, oldOwner: Address, newOwner: Address): InnerCall {
  return {
    to: safe,
    value: 0n,
    data: encodeFunctionData({ abi: safeAbi, functionName: "swapOwner", args: [SENTINEL, oldOwner, newOwner] }),
  };
}

const SAFE_TX_TYPES = {
  SafeTx: [
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "data", type: "bytes" },
    { name: "operation", type: "uint8" },
    { name: "safeTxGas", type: "uint256" },
    { name: "baseGas", type: "uint256" },
    { name: "gasPrice", type: "uint256" },
    { name: "gasToken", type: "address" },
    { name: "refundReceiver", type: "address" },
    { name: "nonce", type: "uint256" },
  ],
} as const;

/** EIP-712 SafeTx hash (Safe ≥ 1.3.0 domain: chainId + verifyingContract). */
export function safeTxHash(chainId: number, safe: Address, tx: SafeTransaction): Hex {
  return hashTypedData({
    domain: { chainId, verifyingContract: safe },
    types: SAFE_TX_TYPES,
    primaryType: "SafeTx",
    message: tx,
  });
}

export async function onchainSafeTxHash(client: PublicClient, safe: Address, tx: SafeTransaction): Promise<Hex> {
  return client.readContract({
    address: safe,
    abi: safeAbi,
    functionName: "getTransactionHash",
    args: [tx.to, tx.value, tx.data, tx.operation, tx.safeTxGas, tx.baseGas, tx.gasPrice, tx.gasToken, tx.refundReceiver, tx.nonce],
  });
}

export function encodeExecTransaction(tx: SafeTransaction, signatures: Hex): Hex {
  return encodeFunctionData({
    abi: safeAbi,
    functionName: "execTransaction",
    args: [tx.to, tx.value, tx.data, tx.operation, tx.safeTxGas, tx.baseGas, tx.gasPrice, tx.gasToken, tx.refundReceiver, signatures],
  });
}

export interface SafeState {
  owners: Address[];
  threshold: bigint;
  nonce: bigint;
  modules: Address[];
  singleton: Address;
  guard: Address;
  fallbackHandler: Address;
}

function slotToAddress(word: Hex | undefined): Address {
  return getAddress(`0x${(word ?? "0x").slice(2).padStart(64, "0").slice(24)}`);
}

export async function readSafeState(client: PublicClient, safe: Address, blockNumber?: bigint): Promise<SafeState> {
  const at = blockNumber === undefined ? {} : { blockNumber };
  const [owners, threshold, nonce, modulesPage, singleton, guard, fallbackHandler] = await Promise.all([
    client.readContract({ address: safe, abi: safeAbi, functionName: "getOwners", ...at }),
    client.readContract({ address: safe, abi: safeAbi, functionName: "getThreshold", ...at }),
    client.readContract({ address: safe, abi: safeAbi, functionName: "nonce", ...at }),
    client.readContract({ address: safe, abi: safeAbi, functionName: "getModulesPaginated", args: [SENTINEL, 50n], ...at }),
    client.getStorageAt({ address: safe, slot: numberToHex(SAFE_SLOTS.singleton, { size: 32 }), ...at }),
    client.getStorageAt({ address: safe, slot: numberToHex(SAFE_SLOTS.guard, { size: 32 }), ...at }),
    client.getStorageAt({ address: safe, slot: numberToHex(SAFE_SLOTS.fallbackHandler, { size: 32 }), ...at }),
  ]);
  return {
    owners: owners.map((o) => getAddress(o)),
    threshold,
    nonce,
    modules: modulesPage[0].map((m) => getAddress(m)),
    singleton: slotToAddress(singleton),
    guard: slotToAddress(guard),
    fallbackHandler: slotToAddress(fallbackHandler),
  };
}

export interface SafeSimulation {
  success: boolean;
  gasUsed: bigint;
  returnData: Hex;
}

/**
 * Execute `tx` in the Safe's own context via StorageAccessible.simulateAndRevert + SimulateTxAccessor.
 * No signature is involved, so nothing is disclosed. Revert data is raw words: success ‖ returndatasize ‖ returndata.
 */
export async function simulateSafeTransaction(
  client: PublicClient,
  safe: Address,
  tx: Pick<SafeTransaction, "to" | "value" | "data" | "operation">,
): Promise<SafeSimulation> {
  const payload = encodeFunctionData({
    abi: simulateTxAccessorAbi,
    functionName: "simulate",
    args: [tx.to, tx.value, tx.data, tx.operation],
  });
  const data = encodeFunctionData({
    abi: safeAbi,
    functionName: "simulateAndRevert",
    args: [SIMULATE_TX_ACCESSOR.address, payload],
  });
  let raw: Hex | undefined;
  try {
    await client.call({ to: safe, data });
  } catch (e) {
    raw = revertData(e);
  }
  if (!raw || size(raw) < 64) throw new Error("simulateAndRevert did not revert with simulation data");
  const accessorOk = BigInt(`0x${raw.slice(2, 66)}`) === 1n;
  const len = Number(BigInt(`0x${raw.slice(66, 130)}`));
  const response = `0x${raw.slice(130, 130 + len * 2)}` as Hex;
  if (!accessorOk) throw new Error(`SimulateTxAccessor failed: ${response}`);
  const [estimate, success, returnData] = decodeAbiParameters(
    [{ type: "uint256" }, { type: "bool" }, { type: "bytes" }],
    response,
  );
  return { success, gasUsed: estimate, returnData };
}

/** Extract revert data from a viem error (walks the cause chain). */
export function revertData(e: unknown): Hex | undefined {
  let cur: unknown = e;
  for (let i = 0; i < 10 && cur; i++) {
    const c = cur as { data?: unknown; raw?: unknown; cause?: unknown };
    if (typeof c.raw === "string" && c.raw.startsWith("0x")) return c.raw as Hex;
    if (typeof c.data === "string" && c.data.startsWith("0x")) return c.data as Hex;
    if (c.data && typeof c.data === "object" && typeof (c.data as { data?: unknown }).data === "string") {
      return (c.data as { data: Hex }).data;
    }
    cur = c.cause;
  }
  return undefined;
}
