import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  http,
  keccak256,
  type Address,
  type Hex,
  type PublicClient,
  type TestClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry, mainnet } from "viem/chains";

const here = dirname(fileURLToPath(import.meta.url));
export const FOUNDRY_DIR = resolve(here, "../../../foundry");

/** Anvil's well-known dev accounts (funded with 10k ETH on a fresh local chain). */
export const DEV_KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
] as const satisfies readonly Hex[];

async function freePort(): Promise<number> {
  return new Promise((res, rej) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port;
      srv.close(() => res(port));
    });
    srv.on("error", rej);
  });
}

export interface Anvil {
  rpcUrl: string;
  chainId: number;
  publicClient: PublicClient;
  testClient: TestClient;
  stop(): Promise<void>;
}

export async function startAnvil(opts: { forkUrl?: string; forkBlock?: bigint } = {}): Promise<Anvil> {
  const port = await freePort();
  const args = ["--port", String(port), "--silent"];
  if (opts.forkUrl) args.push("--fork-url", opts.forkUrl, "--no-rate-limit");
  if (opts.forkBlock !== undefined) args.push("--fork-block-number", opts.forkBlock.toString());
  const proc: ChildProcess = spawn("anvil", args, { stdio: "ignore" });
  const rpcUrl = `http://127.0.0.1:${port}`;
  const chain = opts.forkUrl ? { ...mainnet, rpcUrls: { default: { http: [rpcUrl] } } } : foundry;
  const publicClient = createPublicClient({ chain, transport: http(rpcUrl), pollingInterval: 50 });
  for (let i = 0; i < 200; i++) {
    try {
      await publicClient.getBlockNumber();
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
    if (i === 199) throw new Error("anvil did not start");
  }
  const testClient = createTestClient({ chain, mode: "anvil", transport: http(rpcUrl) });
  return {
    rpcUrl,
    chainId: await publicClient.getChainId(),
    publicClient: publicClient as PublicClient,
    testClient: testClient as unknown as TestClient,
    stop: async () => {
      proc.kill("SIGTERM");
    },
  };
}

/** Etch the verified canonical runtime bytecode at canonical addresses (identical to mainnet). */
export async function etchCanonical(anvil: Anvil): Promise<void> {
  const snap = JSON.parse(readFileSync(resolve(FOUNDRY_DIR, "canonical/mainnet.json"), "utf8")) as {
    contracts: { name: string; address: Address; codeHash: Hex; code: Hex }[];
  };
  for (const c of snap.contracts) {
    if (keccak256(c.code) !== c.codeHash) throw new Error(`snapshot hash mismatch for ${c.name}`);
    await anvil.testClient.setCode({ address: c.address, bytecode: c.code });
  }
}

export function wallet(anvil: Anvil, key: Hex) {
  const chain = anvil.publicClient.chain!;
  return createWalletClient({ account: privateKeyToAccount(key), chain, transport: http(anvil.rpcUrl) });
}

export function artifact(name: string): { abi: unknown[]; bytecode: Hex } {
  const j = JSON.parse(readFileSync(resolve(FOUNDRY_DIR, `out/${name}.sol/${name}.json`), "utf8"));
  return { abi: j.abi, bytecode: j.bytecode.object };
}
