/**
 * Example application: an operator CLI over a deployment created by scripts/deploy.ts.
 *
 *   pnpm app status
 *   pnpm app verify
 *   pnpm app simulate <to> <calldata>
 *   pnpm app exec <to> <calldata> [<to> <calldata> …]     one atomic batch, one rotation
 *   pnpm app transfer <token> <to> <amount>               ERC-20 transfer from the Treasury (18 decimals)
 *   pnpm app rotate
 *   pnpm app recover
 *   pnpm app finalize
 *   pnpm app report
 *
 * Environment: DEPLOYMENT (default deployment.json), RELAYER_PRIVATE_KEY (default on 31337: Anvil dev account 1),
 * KEYSTORE_PASSPHRASE (default "dev-passphrase"), CONFIRMATIONS (default 2; 1 on 31337).
 */
import { readFileSync } from "node:fs";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  http,
  parseAbi,
  parseUnits,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  AesGcmPayloadVault,
  SafeOneTimeKeyClient,
  FileStateStore,
  isSafeOneTimeKeyError,
  LocalDevKeyManager,
  LocalRelayer,
  type FinancialCall,
} from "../../src/index.js";

const RELAYER_DEV_KEY: Hex = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const json = (v: unknown) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x), 2);

function client(): SafeOneTimeKeyClient {
  const d = JSON.parse(readFileSync(process.env.DEPLOYMENT ?? "deployment.json", "utf8")) as {
    chainId: number;
    rpcUrl: string;
    treasurySafe: Address;
    zodiacRoles: Address;
    operatorSafe: Address;
    rotationGuard?: Address | null;
    roleKey: Hex;
    keyStoreDir: string;
    stateDir: string;
  };
  const transport = http(process.env.RPC_URL ?? d.rpcUrl);
  const chain = defineChain({ id: d.chainId, name: `chain-${d.chainId}`, nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [d.rpcUrl] } } });
  const pc = createPublicClient({ chain, transport, pollingInterval: d.chainId === 31337 ? 100 : 4_000 }) as PublicClient;
  const relayerKey = (process.env.RELAYER_PRIVATE_KEY as Hex | undefined) ?? (d.chainId === 31337 ? RELAYER_DEV_KEY : undefined);
  if (!relayerKey) throw new Error("RELAYER_PRIVATE_KEY is required outside chain 31337");
  return new SafeOneTimeKeyClient({
    chainId: d.chainId,
    publicClient: pc,
    treasurySafe: d.treasurySafe,
    operatorSafe: d.operatorSafe,
    zodiacRoles: d.zodiacRoles,
    roleKey: d.roleKey,
    ...(d.rotationGuard ? { rotationGuard: d.rotationGuard } : {}),
    keyManager: new LocalDevKeyManager({ dir: d.keyStoreDir, passphrase: process.env.KEYSTORE_PASSPHRASE ?? "dev-passphrase" }),
    relayer: new LocalRelayer(createWalletClient({ account: privateKeyToAccount(relayerKey), chain, transport }), pc),
    store: new FileStateStore(d.stateDir, { chainId: d.chainId, operatorSafe: d.operatorSafe }),
    // signed payloads are sealed at rest; production: a KMS-backed PayloadVault (blueprints/02)
    payloadVault: AesGcmPayloadVault.fromPassphrase(process.env.PAYLOAD_VAULT_PASSPHRASE ?? process.env.KEYSTORE_PASSPHRASE ?? "dev-passphrase", `${d.chainId}:${d.operatorSafe.toLowerCase()}`),
    finality: { confirmations: Number(process.env.CONFIRMATIONS ?? (d.chainId === 31337 ? 1 : 2)) },
    onAlert: (a) => console.error(`ALERT [${a.level}] ${a.code}: ${a.message}${a.adminActions.length ? `\n  admin actions:\n${a.adminActions.map((x) => `   - ${x.description}\n     to ${x.to}\n     data ${x.data}`).join("\n")}` : ""}`),
  });
}

function pairs(args: string[]): FinancialCall[] {
  if (args.length === 0 || args.length % 2) throw new Error("expected <to> <calldata> pairs");
  const out: FinancialCall[] = [];
  for (let i = 0; i < args.length; i += 2) out.push({ to: args[i] as Address, data: args[i + 1] as Hex });
  return out;
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  const c = client();
  switch (cmd) {
    case "status":
      return console.log(json(await c.getStatus()));
    case "verify": {
      const r = await c.verifyConfiguration();
      for (const ch of r.checks) console.log(`${ch.ok ? "ok  " : "FAIL"} ${ch.id.padEnd(34)} ${ch.detail}`);
      return void (process.exitCode = r.ok ? 0 : 1);
    }
    case "simulate":
      return console.log(json(await c.simulate(pairs(args))));
    case "exec":
      return console.log(json(await c.executeBatch(pairs(args))));
    case "transfer": {
      const [token, to, amount] = args;
      if (!token || !to || !amount) throw new Error("transfer <token> <to> <amount>");
      const data = encodeFunctionData({ abi: parseAbi(["function transfer(address,uint256)"]), functionName: "transfer", args: [to as Address, parseUnits(amount, 18)] });
      return console.log(json(await c.execute({ to: token as Address, data })));
    }
    case "rotate":
      return console.log(json(await c.rotateKey()));
    case "recover":
      return console.log(json(await c.recoverPendingRotation()));
    case "finalize":
      await c.finalize();
      return console.log(json(await c.getStatus()));
    case "report":
      return console.log(json(await c.getExposureReport()));
    default:
      console.log("commands: status | verify | simulate | exec | transfer | rotate | recover | finalize | report");
      process.exitCode = 2;
  }
}

main().catch((e) => {
  if (isSafeOneTimeKeyError(e)) console.error(`${e.code}: ${e.message}${e.details ? `\n${json(e.details)}` : ""}`);
  else console.error(e);
  process.exit(1);
});
