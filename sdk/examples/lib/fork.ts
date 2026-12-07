/**
 * Mainnet-fork environment: Anvil forked at FORK_BLOCK, the full architecture deployed against the canonical
 * mainnet contracts, a Treasury holding 100 wstETH, and an initialized SafeOneTimeKeyClient.
 * Shared by examples/fork-aave-demo.ts, scripts/bench.ts (BENCH_FORK=1) and test/fork/aave.fork.test.ts.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseUnits, stringToHex, type Hex, type LocalAccount } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  AesGcmPayloadVault,
  SafeOneTimeKeyClient,
  deployArchitecture,
  FileStateStore,
  LocalDevKeyManager,
  LocalRelayer,
  type ArchitectureDeployment,
  type SafeOneTimeKeyClientConfig,
} from "../../src/index.js";
import { mainnetRpcUrl } from "../../scripts/env.js";
import { DEV_KEYS, startAnvil, wallet, type Anvil } from "../../test/helpers/anvil.js";
import { aavePermissions, dealErc20, FORK_BLOCK, WSTETH } from "./aave.js";

export const AAVE_ROLE_KEY: Hex = stringToHex("aave-operator", { size: 32 });

export interface ForkEnv {
  anvil: Anvil;
  arch: ArchitectureDeployment;
  client: SafeOneTimeKeyClient;
  config: SafeOneTimeKeyClientConfig;
  admins: LocalAccount[];
  deployer: ReturnType<typeof wallet>;
  stateDir: string;
}

export async function setupForkAave(
  opts: { rpcUrl?: string; keyDir?: string; passphrase?: string; /** default true; false = V1 (no guard) */ rotationGuard?: boolean } = {},
): Promise<ForkEnv> {
  const anvil = await startAnvil({ forkUrl: opts.rpcUrl ?? mainnetRpcUrl(), forkBlock: FORK_BLOCK });
  const pc = anvil.publicClient;
  const deployer = wallet(anvil, DEV_KEYS[0]);
  const stateDir = mkdtempSync(join(tmpdir(), "safe-one-time-key-fork-"));
  const keyManager = new LocalDevKeyManager({
    dir: opts.keyDir ?? join(stateDir, "keys"),
    passphrase: opts.passphrase ?? "fork-demo-passphrase",
    scryptN: 2 ** 12,
  });
  // Treasury administrators (2-of-3). In production these are hardware wallets / institutional signers.
  // The two signing admins are replaced by fresh keys in the configuration transaction itself.
  const admins = [0, 1, 2].map(() => privateKeyToAccount(generatePrivateKey()));
  const replacements = [0, 1].map(() => privateKeyToAccount(generatePrivateKey()));
  const arch = await deployArchitecture({
    deployer: { wallet: deployer, client: pc },
    admins,
    threshold: 2n,
    adminReplacements: replacements.map((a) => a.address),
    keyManager,
    roleKey: AAVE_ROLE_KEY,
    permissions: aavePermissions,
    saltNonce: BigInt(Date.now()),
    rotationGuard: opts.rotationGuard ?? true,
  });
  admins.splice(0, 2, ...replacements); // `admins` = current Treasury owners' keys
  await dealErc20(pc, anvil.testClient, WSTETH, arch.treasurySafe, parseUnits("100", 18));
  const config: SafeOneTimeKeyClientConfig = {
    chainId: anvil.chainId,
    publicClient: pc,
    treasurySafe: arch.treasurySafe,
    operatorSafe: arch.operatorSafe,
    zodiacRoles: arch.zodiacRoles,
    roleKey: AAVE_ROLE_KEY,
    ...(arch.rotationGuard ? { rotationGuard: arch.rotationGuard } : {}),
    keyManager,
    relayer: new LocalRelayer(wallet(anvil, DEV_KEYS[1]), pc),
    store: new FileStateStore(join(stateDir, "state"), { chainId: anvil.chainId, operatorSafe: arch.operatorSafe }),
    payloadVault: new AesGcmPayloadVault(generatePrivateKey()),
    finality: { confirmations: 1 },
  };
  const client = new SafeOneTimeKeyClient(config);
  await client.initialize(arch.initialKey);
  return { anvil, arch, client, config, admins, deployer, stateDir };
}
