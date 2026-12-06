/**
 * Pull the runtime bytecode of every canonical contract from Ethereum mainnet, verify it against the pinned
 * code hashes (src/canonical.ts), and write foundry/canonical/mainnet.json.
 *
 * The snapshot lets the Foundry and Anvil suites run the *identical* audited bytecode at the *identical*
 * addresses without a fork. Tests re-verify each hash before etching.
 *
 *   MAINNET_RPC_URL=... pnpm snapshot:canonical                 (latest block)
 *   MAINNET_RPC_URL=... SNAPSHOT_BLOCK=26563984 pnpm snapshot:canonical
 *
 * `contracts`: what the architecture executes through (order fixed: foundry/test/Base.t.sol reads it by index).
 */
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createPublicClient, http, keccak256 } from "viem";
import { mainnet } from "viem/chains";
import { CANONICAL_CONTRACTS, type CanonicalContract } from "../src/canonical.js";
import { mainnetRpcUrl } from "./env.js";

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(here, "../../foundry/canonical/mainnet.json");

const client = createPublicClient({ chain: mainnet, transport: http(mainnetRpcUrl()) });
const blockNumber = process.env.SNAPSHOT_BLOCK ? BigInt(process.env.SNAPSHOT_BLOCK) : await client.getBlockNumber();

async function snapshot(list: readonly CanonicalContract[]) {
  const out = [];
  for (const c of list) {
    const code = await client.getCode({ address: c.address, blockNumber });
    if (!code || code === "0x") throw new Error(`${c.name}: no code at ${c.address}`);
    const hash = keccak256(code);
    if (hash !== c.codeHash) throw new Error(`${c.name}: code hash ${hash} != pinned ${c.codeHash}`);
    out.push({ name: c.name, address: c.address, codeHash: c.codeHash, provenance: c.provenance, code });
    console.log(`ok  ${c.name.padEnd(30)} ${c.address} ${(code.length - 2) / 2} bytes`);
  }
  return out;
}
const contracts = await snapshot(CANONICAL_CONTRACTS);

writeFileSync(
  out,
  JSON.stringify({ chainId: 1, blockNumber: Number(blockNumber), contracts }, null, 1) + "\n",
);
console.log(`wrote ${out} (block ${blockNumber})`);
