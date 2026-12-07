/**
 * Deploy and configure the architecture on any RPC, then initialize the SDK state.
 *
 *   pnpm deploy:arch --rpc http://127.0.0.1:8545 --policy examples/policies/erc20-transfer.ts --mock-token --out deployment.json
 *
 * Environment:
 *   DEPLOYER_PRIVATE_KEY   pays for deployment (default on chain 31337: Anvil dev account 0)
 *   ADMIN_PRIVATE_KEYS     comma-separated Treasury admin keys (default on 31337: three random keys, printed once)
 *   THRESHOLD              Treasury threshold (default 2)
 *   REPLACEMENT_ADMIN_ADDRESSES  comma-separated fresh addresses; entry i replaces admin i in the configuration
 *                          transaction (at least THRESHOLD entries: every signing admin is replaced). Default on 31337:
 *                          fresh random keys, printed once
 *   NO_ROTATION_GUARD=1    deploy without KeyRotationGuard (V1: rotation enforced by the SDK only; not recommended)
 *   ALLOW_EXPOSED_REMAINING_OWNERS=1  existing Treasury only: accept non-replaced owners that show exposure (04 EC-31)
 *   KEYSTORE_DIR, KEYSTORE_PASSPHRASE  LocalDevKeyManager location/passphrase (defaults: ./.safe-one-time-key/keys, "dev-passphrase")
 *   STATE_DIR              FileStateStore location (default ./.safe-one-time-key/state)
 *
 * DEVELOPMENT ONLY: admin private keys in environment variables are acceptable for a local chain or a fork. For a real
 * Treasury, use `prepareTreasuryConfiguration` and let the admins sign `safeTxHash` on their own devices, then
 * `executeAdminOperation` (blueprints/01 "Treasury administrative operations").
 * On chain 31337 with no Safe code present, the verified canonical bytecode is etched at the mainnet addresses first.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  defineChain,
  getAddress,
  http,
  keccak256,
  parseAbi,
  parseUnits,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  AesGcmPayloadVault,
  CANONICAL_CONTRACTS,
  SafeOneTimeKeyClient,
  deployArchitecture,
  FileStateStore,
  LocalDevKeyManager,
  SAFE_SINGLETON,
  type Permission,
  type Relayer,
} from "../src/index.js";

const ANVIL_DEV_KEY: Hex = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const FOUNDRY_DIR = resolve(dirname(new URL(import.meta.url).pathname), "../../foundry");

export interface PolicyContext {
  treasury: Address;
  chainId: number;
  /** set when --mock-token deployed a MockERC20 */
  token?: Address;
}
export type PolicyModule = { permissions(ctx: PolicyContext): Permission[] };

async function main() {
  const { values } = parseArgs({
    options: {
      rpc: { type: "string", default: process.env.RPC_URL ?? "http://127.0.0.1:8545" },
      policy: { type: "string" },
      role: { type: "string", default: "operator" },
      "mock-token": { type: "boolean", default: false },
      out: { type: "string", default: "deployment.json" },
    },
  });
  if (!values.policy) throw new Error("--policy <module> is required (see examples/policies/)");
  const transport = http(values.rpc);
  const probe = createPublicClient({ transport });
  const chainId = await probe.getChainId();
  const chain = defineChain({ id: chainId, name: `chain-${chainId}`, nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [values.rpc] } } });
  const pc = createPublicClient({ chain, transport }) as PublicClient;
  const local = chainId === 31337;

  const deployerKey = (process.env.DEPLOYER_PRIVATE_KEY as Hex | undefined) ?? (local ? ANVIL_DEV_KEY : undefined);
  if (!deployerKey) throw new Error("DEPLOYER_PRIVATE_KEY is required outside chain 31337");
  const deployer = createWalletClient({ account: privateKeyToAccount(deployerKey), chain, transport });

  const adminKeys = process.env.ADMIN_PRIVATE_KEYS?.split(",").map((k) => k.trim() as Hex) ?? (local ? [0, 1, 2].map(() => generatePrivateKey()) : undefined);
  if (!adminKeys) throw new Error("ADMIN_PRIVATE_KEYS is required outside chain 31337 (development only; see header)");
  const admins = adminKeys.map((k) => privateKeyToAccount(k));
  const threshold = BigInt(process.env.THRESHOLD ?? "2");
  const generatedReplacements = process.env.REPLACEMENT_ADMIN_ADDRESSES ? [] : local ? adminKeys.slice(0, Number(threshold)).map(() => generatePrivateKey()) : undefined;
  if (!generatedReplacements) throw new Error("REPLACEMENT_ADMIN_ADDRESSES is required outside chain 31337: every signing admin is replaced");
  const adminReplacements = process.env.REPLACEMENT_ADMIN_ADDRESSES
    ? process.env.REPLACEMENT_ADMIN_ADDRESSES.split(",").map((a) => getAddress(a.trim()))
    : generatedReplacements.map((k) => privateKeyToAccount(k).address);

  // canonical contracts: etch on a bare local chain, otherwise require them to be present and byte-identical
  const singletonCode = await pc.getCode({ address: SAFE_SINGLETON.address });
  if (local && (!singletonCode || singletonCode === "0x")) {
    const snap = JSON.parse(readFileSync(resolve(FOUNDRY_DIR, "canonical/mainnet.json"), "utf8")) as { contracts: { name: string; address: Address; codeHash: Hex; code: Hex }[] };
    const test = createTestClient({ chain, mode: "anvil", transport });
    for (const c of snap.contracts) {
      if (keccak256(c.code) !== c.codeHash) throw new Error(`snapshot hash mismatch for ${c.name}`);
      await test.setCode({ address: c.address, bytecode: c.code });
    }
    console.log(`etched ${snap.contracts.length} canonical contracts (verified snapshot)`);
  }
  for (const c of CANONICAL_CONTRACTS) {
    const code = await pc.getCode({ address: c.address });
    if (!code || keccak256(code) !== c.codeHash) throw new Error(`${c.name} at ${c.address} is missing or not the canonical bytecode`);
  }

  // optional mock token (local demos)
  let token: Address | undefined;
  if (values["mock-token"]) {
    const art = JSON.parse(readFileSync(resolve(FOUNDRY_DIR, "out/MockERC20.sol/MockERC20.json"), "utf8"));
    const hash = await deployer.deployContract({ abi: art.abi, bytecode: art.bytecode.object, args: ["Mock USD", "mUSD"] });
    token = getAddress((await pc.waitForTransactionReceipt({ hash })).contractAddress!);
  }

  const policy = (await import(pathToFileURL(resolve(values.policy)).href)) as PolicyModule;
  const keyDir = process.env.KEYSTORE_DIR ?? ".safe-one-time-key/keys";
  const keyManager = new LocalDevKeyManager({ dir: keyDir, passphrase: process.env.KEYSTORE_PASSPHRASE ?? "dev-passphrase" });
  const roleKey = stringToHex(values.role, { size: 32 });

  const arch = await deployArchitecture({
    deployer: { wallet: deployer, client: pc },
    admins,
    threshold,
    adminReplacements,
    ...(process.env.ALLOW_EXPOSED_REMAINING_OWNERS === "1" ? { allowExposedRemainingOwners: true } : {}),
    rotationGuard: process.env.NO_ROTATION_GUARD !== "1",
    keyManager,
    roleKey,
    permissions: (treasury) => policy.permissions({ treasury, chainId, ...(token ? { token } : {}) }),
    saltNonce: BigInt(Date.now()),
  });
  if (token) {
    const hash = await deployer.writeContract({
      address: token,
      abi: parseAbi(["function mint(address to, uint256 amount)"]),
      functionName: "mint",
      args: [arch.treasurySafe, parseUnits("10000", 18)],
    });
    await pc.waitForTransactionReceipt({ hash });
  }

  // initialize the SDK state for this Operator Safe (no relayer needed for initialization)
  const stateDir = process.env.STATE_DIR ?? ".safe-one-time-key/state";
  const noRelayer: Relayer = { id: "none", submit: () => Promise.reject(new Error("not used during deployment")) };
  const client = new SafeOneTimeKeyClient({
    chainId,
    publicClient: pc,
    treasurySafe: arch.treasurySafe,
    operatorSafe: arch.operatorSafe,
    zodiacRoles: arch.zodiacRoles,
    roleKey,
    ...(arch.rotationGuard ? { rotationGuard: arch.rotationGuard } : {}),
    keyManager,
    relayer: noRelayer,
    store: new FileStateStore(stateDir, { chainId, operatorSafe: arch.operatorSafe }),
    payloadVault: AesGcmPayloadVault.fromPassphrase(process.env.PAYLOAD_VAULT_PASSPHRASE ?? process.env.KEYSTORE_PASSPHRASE ?? "dev-passphrase", `${chainId}:${arch.operatorSafe.toLowerCase()}`),
  });
  const report = await client.initialize(arch.initialKey);

  const deployment = {
    chainId,
    rpcUrl: values.rpc,
    treasurySafe: arch.treasurySafe,
    zodiacRoles: arch.zodiacRoles,
    operatorSafe: arch.operatorSafe,
    rotationGuard: arch.rotationGuard ?? null,
    roleKey,
    initialKey: arch.initialKey,
    treasuryOwners: arch.treasuryOwners,
    adminRotation: arch.adminRotation,
    threshold: threshold.toString(),
    ...(token ? { token } : {}),
    keyStoreDir: resolve(keyDir),
    stateDir: resolve(stateDir),
    gas: Object.fromEntries(Object.entries(arch.gas).map(([k, v]) => [k, v.toString()])),
    deployedAt: new Date().toISOString(),
  };
  mkdirSync(dirname(resolve(values.out)), { recursive: true });
  writeFileSync(values.out, JSON.stringify(deployment, null, 2));
  console.log(JSON.stringify(deployment, null, 2));
  console.log(`configuration checks: ${report.checks.filter((c) => c.ok).length}/${report.checks.length} pass → ${values.out}`);
  console.log(`\nTreasury admins who signed the configuration were replaced in the same transaction: ${arch.adminRotation.map((r) => `${r.oldOwner} → ${r.newOwner}`).join(", ")}`);
  // local chain only: print the keys nobody else has (needed to revoke or reconfigure; each is replaced when it signs)
  const printable = [...generatedReplacements, ...(process.env.ADMIN_PRIVATE_KEYS ? [] : adminKeys.slice(adminReplacements.length))];
  if (local && printable.length) {
    console.log("Current Treasury owner keys generated here (random, local chain only):");
    for (const k of printable) console.log(`  ${k}`);
  }
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
