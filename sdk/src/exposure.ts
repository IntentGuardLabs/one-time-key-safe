/**
 * Exposure report. "Exposed" means a signature, hence the public key, has been disclosed. It indicates
 * dependence on the hardness of secp256k1 discrete logarithms for that key; it is NOT evidence that the
 * private key can currently be recovered (same convention as research/01-key-exposure-baseline).
 */
import {
  decodeFunctionData,
  getAddress,
  hashMessage,
  recoverAddress,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { safeAbi } from "./abi.js";
import { pendingPayloads } from "./monitor.js";
import { readSafeState } from "./safe.js";
import { EXPOSED_STATES } from "./state.js";
import type { ExposureReport, OwnerExposure, StoreState } from "./types.js";
import type { Deployment } from "./verify.js";

/** Recover the ECDSA signers of a Safe signature blob for `safeTxHash` (v 27/28 and eth_sign v > 30). */
export async function safeSigners(safeTxHash: Hex, signatures: Hex): Promise<Address[]> {
  const out: Address[] = [];
  const bytes = signatures.slice(2);
  for (let i = 0; i + 130 <= bytes.length; i += 130) {
    const chunk = bytes.slice(i, i + 130);
    const v = parseInt(chunk.slice(128, 130), 16);
    const rs = chunk.slice(0, 128);
    try {
      if (v === 27 || v === 28) {
        out.push(await recoverAddress({ hash: safeTxHash, signature: `0x${rs}${chunk.slice(128)}` }));
      } else if (v > 30) {
        const vv = (v - 4).toString(16).padStart(2, "0");
        out.push(await recoverAddress({ hash: hashMessage({ raw: safeTxHash }), signature: `0x${rs}${vv}` }));
      }
      // v = 0 (contract signature) and v = 1 (approved hash) disclose no ECDSA signature
    } catch {
      /* malformed chunk: skip */
    }
  }
  return out.map((a) => getAddress(a));
}

/** Block range per eth_getLogs request (providers commonly cap ranges at 10,000 blocks). */
const LOG_CHUNK = 5_000n;

/**
 * Observed exposure of Treasury owners: a sent transaction (nonce > 0), or an ECDSA signature in a direct
 * `execTransaction` call to the Treasury between `fromBlock` and `toBlock`. Relayed or bundled signatures are not
 * scanned, so "not_observed" is not a guarantee of non-exposure.
 */
export async function treasuryOwnerExposure(
  client: PublicClient,
  treasury: Address,
  owners: readonly Address[],
  fromBlock: bigint,
  toBlock: bigint,
): Promise<{ address: Address; exposure: OwnerExposure }[]> {
  const signedOnchain = new Set<Address>();
  const execs = [];
  for (let start = fromBlock; start <= toBlock; start += LOG_CHUNK) {
    const end = start + LOG_CHUNK - 1n < toBlock ? start + LOG_CHUNK - 1n : toBlock;
    execs.push(...(await client.getContractEvents({ address: treasury, abi: safeAbi, eventName: "ExecutionSuccess", fromBlock: start, toBlock: end })));
  }
  for (const log of execs) {
    const tx = await client.getTransaction({ hash: log.transactionHash! });
    if (!tx.to || getAddress(tx.to) !== getAddress(treasury)) continue; // relayed through another contract: not scanned
    try {
      const { functionName, args } = decodeFunctionData({ abi: safeAbi, data: tx.input });
      if (functionName !== "execTransaction") continue;
      for (const a of await safeSigners(log.args.txHash as Hex, args[9] as Hex)) signedOnchain.add(a);
    } catch {
      /* not decodable */
    }
  }
  const out: { address: Address; exposure: OwnerExposure }[] = [];
  for (const owner of owners.map((o) => getAddress(o))) {
    const sent = (await client.getTransactionCount({ address: owner })) > 0;
    out.push({ address: owner, exposure: sent ? "exposed_sent_transaction" : signedOnchain.has(owner) ? "exposed_safe_signature" : "not_observed" });
  }
  return out;
}

export async function buildExposureReport(
  client: PublicClient,
  d: Deployment,
  state: StoreState,
  treasuryScanFromBlock?: bigint,
): Promise<ExposureReport> {
  const notes: string[] = [
    "Exposed = a signature (hence the secp256k1 public key) was disclosed. This is dependence on an exposed assumption, not evidence that the private key can be recovered.",
    "A key is treated as exposed from the moment it produced a signature, whether or not the transaction executed.",
  ];
  const [op, head] = await Promise.all([readSafeState(client, d.operatorSafe), client.getBlockNumber({ cacheTime: 0 })]);
  const byAddress = new Map(Object.values(state.keys).map((k) => [k.address, k]));

  const current = op.owners[0] ?? ("0x0000000000000000000000000000000000000000" as Address);
  const currentRec = byAddress.get(current);
  const exposedAndAuthorized = op.owners.filter((o) => {
    const r = byAddress.get(o);
    return !r || EXPOSED_STATES.includes(r.state) || r.state === "COMPROMISED";
  });
  if (op.owners.some((o) => !byAddress.has(o))) notes.push("An on-chain owner is not in the SDK's records: treated as exposed and authorized.");

  const keys = Object.values(state.keys)
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
    .map((k) => ({
      address: k.address,
      state: k.state,
      signatures: k.signatures.length,
      ...(k.firstSignatureAt ? { firstSignatureAt: k.firstSignatureAt } : {}),
      ...(k.deauthorizedAt ? { deauthorizedAt: k.deauthorizedAt } : {}),
      ...(k.retiredAt ? { retiredAt: k.retiredAt } : {}),
      ...(k.firstSignatureAt && k.deauthorizedAt
        ? { exposureWindowMs: Date.parse(k.deauthorizedAt) - Date.parse(k.firstSignatureAt) }
        : {}),
    }));

  // Treasury administrators: sent transactions, or ECDSA signatures in direct execTransaction calls.
  const treasury = await readSafeState(client, d.treasurySafe);
  const from = treasuryScanFromBlock ?? (head > 50_000n ? head - 50_000n : 0n);
  const treasuryOwners = await treasuryOwnerExposure(client, d.treasurySafe, treasury.owners, from, head);
  notes.push(
    "Pending payloads: signed transactions the SDK built and has not seen executed. Each is a bearer authorization, executable by whoever holds a copy until its nonce is consumed.",
  );
  notes.push(
    `Treasury owners: sent transactions, and signatures in direct execTransaction calls since block ${from}. Relayed or bundled admin signatures are not scanned; "not_observed" is not a guarantee of non-exposure.`,
  );

  return {
    generatedAt: new Date().toISOString(),
    chainId: d.chainId,
    operatorSafe: d.operatorSafe,
    currentOwner: { address: current, exposed: !currentRec || EXPOSED_STATES.includes(currentRec.state) || currentRec.state === "COMPROMISED" },
    exposedAndAuthorized,
    keys,
    treasuryOwners,
    pendingPayloads: pendingPayloads(state, Date.now()),
    notes,
  };
}
