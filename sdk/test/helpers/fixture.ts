import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  encodeFunctionData,
  getAddress,
  parseAbi,
  parseUnits,
  stringToHex,
  type Address,
  type Hex,
  type LocalAccount,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { operatorPayloadAad } from "../../src/vault.js";
import {
  c,
  SafeOneTimeKeyClient,
  deployArchitecture,
  deployerRelayer,
  executeAdminOperation,
  FileStateStore,
  LocalDevKeyManager,
  LocalRelayer,
  MockKmsKeyManager,
  prepareAdminOperation,
  signAdminOperation,
  type AdminExecutionResult,
  AesGcmPayloadVault,
  type Alert,
  type ArchitectureDeployment,
  type SafeOneTimeKeyClientConfig,
  type FinancialCall,
  type KeyManager,
  type OperationRecord,
  type Logger,
  type Relayer,
  type RelayRequest,
} from "../../src/index.js";
import { artifact, DEV_KEYS, etchCanonical, startAnvil, wallet, type Anvil } from "./anvil.js";

export const LIMIT = parseUnits("1000", 18);
export const ROLE_KEY: Hex = stringToHex("operator", { size: 32 });
export const erc20 = parseAbi([
  "function transfer(address to, uint256 amount) returns (bool)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function transferFrom(address from, address to, uint256 amount) returns (bool)",
  "function mint(address to, uint256 amount)",
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address, address) view returns (uint256)",
]);

/** Relayer whose behaviour per submission is scripted (failure injection). */
export type Step =
  | "ok"
  | "throw"
  | "drop" // pretend to send; return a hash that never gets mined
  | "hang-before-send" // process "crashes" before broadcasting
  | "hang-after-send" // process "crashes" after broadcasting
  | { gas: bigint }
  | ((req: RelayRequest) => Promise<Hex>);

export class ScriptedRelayer implements Relayer {
  readonly id = "scripted";
  readonly seen: RelayRequest[] = [];
  constructor(
    readonly inner: Relayer,
    public script: Step[] = [],
  ) {}
  async submit(req: RelayRequest): Promise<Hex> {
    this.seen.push(req);
    const step = this.script.shift() ?? "ok";
    if (step === "ok") return this.inner.submit(req);
    if (step === "throw") throw new Error("relayer unavailable");
    if (step === "drop") return generatePrivateKey(); // 32 random bytes: a hash nobody will ever mine
    if (step === "hang-before-send") return new Promise<Hex>(() => {});
    if (step === "hang-after-send") {
      await this.inner.submit(req);
      return new Promise<Hex>(() => {});
    }
    if (typeof step === "function") return step(req);
    return this.inner.submit({ ...req, gas: step.gas });
  }
}

export interface Fixture {
  anvil: Anvil;
  client: SafeOneTimeKeyClient;
  arch: ArchitectureDeployment;
  token: Address;
  counterparty: Address;
  vault: Address;
  attacker: Address;
  /** CURRENT Treasury owners' keys (test-only): replaced in place whenever they sign. */
  admins: LocalAccount[];
  keyManager: KeyManager;
  store: FileStateStore;
  stateDir: string;
  relayer: ScriptedRelayer;
  baseRelayer: LocalRelayer;
  alerts: Alert[];
  logs: string[];
  config: SafeOneTimeKeyClientConfig;
  deployer: ReturnType<typeof wallet>;
  transfer(to: Address, amount: bigint): FinancialCall;
  approve(spender: Address, amount: bigint): FinancialCall;
  balanceOf(who: Address): Promise<bigint>;
  owners(): Promise<Address[]>;
  newClient(overrides?: Partial<SafeOneTimeKeyClientConfig>): SafeOneTimeKeyClient;
  payloadVault: AesGcmPayloadVault;
  /** Test-only: open an operation's sealed payload (the store holds no plaintext). */
  payloadOf(op: OperationRecord): Promise<Hex>;
  /** Admin operation with other tooling than the client (drift for the client): admins[0..1] sign and are replaced. */
  asAdmins(calls: { to: Address; data: Hex }[]): Promise<AdminExecutionResult>;
  stop(): Promise<void>;
}

export async function localFixture(
  opts: {
    keyManager?: "local" | "kms" | KeyManager;
    confirmations?: number;
    receiptTimeoutMs?: number;
    /** Install KeyRotationGuard (default true); false = V1 deployment, rotation enforced by the SDK only. */
    rotationGuard?: boolean;
  } = {},
): Promise<Fixture> {
  const anvil = await startAnvil();
  await etchCanonical(anvil);
  const pc = anvil.publicClient;
  const deployer = wallet(anvil, DEV_KEYS[0]);
  const relayerWallet = wallet(anvil, DEV_KEYS[1]);
  const admins = [0, 1, 2].map(() => privateKeyToAccount(generatePrivateKey()));
  const replacements = [0, 1].map(() => privateKeyToAccount(generatePrivateKey()));
  const counterparty = privateKeyToAccount(generatePrivateKey()).address;
  const vault = privateKeyToAccount(generatePrivateKey()).address;
  const attacker = privateKeyToAccount(generatePrivateKey()).address;

  const { abi, bytecode } = artifact("MockERC20");
  const deployHash = await deployer.deployContract({ abi, bytecode, args: ["Mock USD", "mUSD"] });
  const token = getAddress((await pc.waitForTransactionReceipt({ hash: deployHash })).contractAddress!);

  const stateDir = mkdtempSync(join(tmpdir(), "safe-one-time-key-"));
  const keyManager: KeyManager =
    opts.keyManager === "kms"
      ? new MockKmsKeyManager()
      : typeof opts.keyManager === "object"
        ? opts.keyManager
        : new LocalDevKeyManager({ dir: join(stateDir, "keys"), passphrase: "test-passphrase", scryptN: 2 ** 10 });

  const arch = await deployArchitecture({
    deployer: { wallet: deployer, client: pc },
    admins,
    threshold: 2n,
    adminReplacements: replacements.map((a) => a.address),
    keyManager,
    roleKey: ROLE_KEY,
    permissions: () => [
      {
        targetAddress: token,
        signature: "transfer(address,uint256)",
        condition: c.calldataMatches([counterparty, c.lte(LIMIT)], ["address", "uint256"]),
      },
      {
        targetAddress: token,
        signature: "approve(address,uint256)",
        condition: c.calldataMatches([vault, c.lte(LIMIT)], ["address", "uint256"]),
      },
    ],
    saltNonce: 1n,
    rotationGuard: opts.rotationGuard ?? true,
  });
  admins.splice(0, 2, ...replacements); // the signing admins were replaced by the configuration transaction
  await pc.waitForTransactionReceipt({
    hash: await deployer.writeContract({ address: token, abi: erc20, functionName: "mint", args: [arch.treasurySafe, parseUnits("10000", 18)] }),
  });

  const store = new FileStateStore(join(stateDir, "state"), { chainId: anvil.chainId, operatorSafe: arch.operatorSafe });
  const baseRelayer = new LocalRelayer(relayerWallet, pc);
  const relayer = new ScriptedRelayer(baseRelayer);
  const alerts: Alert[] = [];
  const logs: string[] = [];
  const payloadVault = new AesGcmPayloadVault(generatePrivateKey());
  const logger: Logger = {
    info: (m, f) => logs.push(JSON.stringify({ level: "info", m, f }, (_, v) => (typeof v === "bigint" ? v.toString() : v))),
    warn: (m, f) => logs.push(JSON.stringify({ level: "warn", m, f }, (_, v) => (typeof v === "bigint" ? v.toString() : v))),
    error: (m, f) => logs.push(JSON.stringify({ level: "error", m, f }, (_, v) => (typeof v === "bigint" ? v.toString() : v))),
  };
  const config: SafeOneTimeKeyClientConfig = {
    chainId: anvil.chainId,
    publicClient: pc,
    treasurySafe: arch.treasurySafe,
    operatorSafe: arch.operatorSafe,
    zodiacRoles: arch.zodiacRoles,
    roleKey: ROLE_KEY,
    ...(arch.rotationGuard ? { rotationGuard: arch.rotationGuard } : {}),
    keyManager,
    relayer,
    store,
    payloadVault,
    finality: { confirmations: opts.confirmations ?? 1 },
    receiptTimeoutMs: opts.receiptTimeoutMs ?? 20_000,
    onAlert: (a) => alerts.push(a),
    logger,
  };
  const client = new SafeOneTimeKeyClient(config);
  await client.initialize(arch.initialKey);

  return {
    anvil,
    client,
    arch,
    token,
    counterparty,
    vault,
    attacker,
    admins,
    keyManager,
    store,
    stateDir,
    relayer,
    baseRelayer,
    alerts,
    logs,
    config,
    deployer,
    transfer: (to, amount) => ({ to: token, data: encodeFunctionData({ abi: erc20, functionName: "transfer", args: [to, amount] }) }),
    approve: (spender, amount) => ({ to: token, data: encodeFunctionData({ abi: erc20, functionName: "approve", args: [spender, amount] }) }),
    balanceOf: (who) => pc.readContract({ address: token, abi: erc20, functionName: "balanceOf", args: [who] }),
    owners: async () =>
      (await pc.readContract({ address: arch.operatorSafe, abi: parseAbi(["function getOwners() view returns (address[])"]), functionName: "getOwners" })).map(
        (a) => getAddress(a),
      ),
    newClient: (overrides = {}) => new SafeOneTimeKeyClient({ ...config, ...overrides }),
    payloadVault,
    payloadOf: (op) => payloadVault.open(op.sealedPayload!, operatorPayloadAad(anvil.chainId, arch.operatorSafe, op.id, op.safeTxHash)),
    asAdmins: async (calls) => {
      const signers = admins.slice(0, 2);
      const fresh = signers.map(() => privateKeyToAccount(generatePrivateKey()));
      const prepared = await prepareAdminOperation(pc, {
        chainId: anvil.chainId,
        treasurySafe: arch.treasurySafe,
        calls,
        signers: signers.map((a) => a.address),
        replacements: signers.map((a, i) => ({ oldOwner: a.address, newOwner: fresh[i]!.address })),
      });
      const r = await executeAdminOperation(pc, deployerRelayer({ wallet: deployer, client: pc }), prepared, await signAdminOperation(prepared, signers));
      admins.splice(0, 2, ...fresh);
      return r;
    },
    stop: () => anvil.stop(),
  };
}
