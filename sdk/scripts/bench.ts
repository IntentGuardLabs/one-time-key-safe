/**
 * Gas and latency measurements → docs/GAS_REPORT.md (and docs/bench-results.json).
 *
 * Local (always): fresh Anvil with canonical bytecode, MockERC20 transfer as the financial operation.
 * Fork (BENCH_FORK=1): Aave V3 wstETH withdraw on a mainnet fork.
 *
 * Compared paths for the same financial call:
 *   A. direct EOA role member     EOA → Roles.execTransactionWithRole → Treasury → target        (no Operator Safe, no rotation)
 *   B. Operator Safe, no rotation relayer → OperatorSafe.execTransaction(CALL Roles) → …            (nested path only; possible only without the guard)
 *   C. SDK operation              relayer → OperatorSafe.execTransaction(DELEGATECALL MultiSendCallOnly[Roles call, swapOwner])
 *   D. SDK rotation only          relayer → OperatorSafe.execTransaction(DELEGATECALL MultiSendCallOnly[swapOwner])
 * A, B, C, D run on a V1 deployment (no guard); C and D are repeated on a deployment with KeyRotationGuard (the default),
 * so the guard's own cost is C(guard) − C. B and A are run after C/D: they bypass the SDK.
 */
import { execSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { createPublicClient, encodeFunctionData, http, parseUnits, type Address, type Hex, type PublicClient } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  buildBatchTransaction,
  encodeRolesCall,
  execSafeAsOwners,
  encodeSwapOwner,
  LocalDevKeyManager,
  MockKmsKeyManager,
  readSafeState,
  safeTxHash,
  simulateSafeTransaction,
  toEthereumSignature,
  type SafeOneTimeKeyClient,
  type FinancialCall,
  type KeyManager,
  type SafeTransaction,
} from "../src/index.js";
import { rolesAbi } from "../src/abi.js";
import { encodeExecTransaction } from "../src/safe.js";
import { DEV_KEYS, wallet, type Anvil } from "../test/helpers/anvil.js";
import { localFixture } from "../test/helpers/fixture.js";
import { adminOperation } from "../examples/lib/admin.js";

const here = dirname(fileURLToPath(import.meta.url));
const DOCS = resolve(here, "../../docs");
const N = Number(process.env.BENCH_N ?? 10);

type Stats = { n: number; median: number; min: number; max: number };
const stats = (xs: number[]): Stats => {
  const s = [...xs].sort((a, b) => a - b);
  const mid = s.length % 2 ? s[(s.length - 1) / 2]! : (s[s.length / 2 - 1]! + s[s.length / 2]!) / 2;
  return { n: s.length, median: mid, min: s[0]!, max: s.at(-1)! };
};
async function time<T>(fn: () => Promise<T>): Promise<[T, number]> {
  const t0 = performance.now();
  const v = await fn();
  return [v, performance.now() - t0];
}

/** A publicClient on the same RPC that counts JSON-RPC requests (no batching). */
function countingClient(anvil: Anvil): { client: PublicClient; count: () => number; reset: () => void } {
  let n = 0;
  const client = createPublicClient({
    chain: anvil.publicClient.chain!,
    transport: http(anvil.rpcUrl, { onFetchRequest: () => void n++ }),
    pollingInterval: 50,
  }) as PublicClient;
  return { client, count: () => n, reset: () => void (n = 0) };
}

interface PathResult {
  gas: Stats;
  wallMs?: Stats;
  rpcCalls?: Stats;
}

async function sdkLoop(client: SafeOneTimeKeyClient, rpc: ReturnType<typeof countingClient>, op: () => Promise<{ gasUsed: bigint }>, n: number): Promise<PathResult> {
  const gas: number[] = [];
  const wall: number[] = [];
  const calls: number[] = [];
  for (let i = 0; i < n; i++) {
    rpc.reset();
    const [r, ms] = await time(op);
    gas.push(Number(r.gasUsed));
    wall.push(ms);
    calls.push(rpc.count());
  }
  return { gas: stats(gas), wallMs: stats(wall), rpcCalls: stats(calls) };
}

/** Path B: Operator Safe executes the Roles call without rotating (signed by the current key, outside the SDK). */
async function operatorNoRotation(
  pc: PublicClient,
  relayerWallet: ReturnType<typeof wallet>,
  km: KeyManager,
  keyId: string,
  owner: Address,
  chainId: number,
  operatorSafe: Address,
  roles: Address,
  roleKey: Hex,
  call: FinancialCall,
  n: number,
): Promise<PathResult> {
  const gas: number[] = [];
  for (let i = 0; i < n; i++) {
    const st = await readSafeState(pc, operatorSafe);
    const inner = encodeRolesCall(roles, roleKey, call);
    const tx: SafeTransaction = { to: inner.to, value: 0n, data: inner.data, operation: 0, safeTxGas: 0n, baseGas: 0n, gasPrice: 0n, gasToken: "0x0000000000000000000000000000000000000000" as Address, refundReceiver: "0x0000000000000000000000000000000000000000" as Address, nonce: st.nonce };
    const h = safeTxHash(chainId, operatorSafe, tx);
    const sig = await toEthereumSignature(h, await km.signDigest(keyId, h), owner);
    const hash = await relayerWallet.sendTransaction({ to: operatorSafe, data: encodeExecTransaction(tx, sig) });
    const r = await pc.waitForTransactionReceipt({ hash });
    if (r.status !== "success") throw new Error("path B reverted");
    gas.push(Number(r.gasUsed));
  }
  return { gas: stats(gas) };
}

/** Path A: an EOA that is itself the role member calls Roles directly. */
async function eoaMember(pc: PublicClient, eoa: ReturnType<typeof wallet>, roles: Address, roleKey: Hex, call: FinancialCall, n: number): Promise<PathResult> {
  const gas: number[] = [];
  for (let i = 0; i < n; i++) {
    const hash = await eoa.sendTransaction({
      to: roles,
      data: encodeFunctionData({ abi: rolesAbi, functionName: "execTransactionWithRole", args: [call.to, call.value ?? 0n, call.data, 0, roleKey, true] }),
    });
    const r = await pc.waitForTransactionReceipt({ hash });
    if (r.status !== "success") throw new Error("path A reverted");
    gas.push(Number(r.gasUsed));
  }
  return { gas: stats(gas) };
}

async function primitives() {
  const dir = mkdtempSync(join(tmpdir(), "safe-one-time-key-bench-"));
  const ctx = { chainId: 1, operatorSafe: "0x000000000000000000000000000000000000dEaD" as Address };
  const digest = `0x${"ab".repeat(32)}` as Hex;
  const out: Record<string, Stats> = {};
  const managers: [string, KeyManager, number][] = [
    ["LocalDevKeyManager (scrypt N=2^15, AES-256-GCM, fsync)", new LocalDevKeyManager({ dir, passphrase: "bench" }), Math.min(N, 10)],
    ["MockKmsKeyManager (in-memory HSM, DER → low-s/v)", new MockKmsKeyManager(), N * 5],
  ];
  for (const [name, km, n] of managers) {
    const gen: number[] = [];
    const sign: number[] = [];
    const retire: number[] = [];
    for (let i = 0; i < n; i++) {
      const [ref, g] = await time(() => km.generateKey(ctx));
      gen.push(g);
      const [raw, s] = await time(() => km.signDigest(ref.keyId, digest));
      await toEthereumSignature(digest, raw, ref.address);
      sign.push(s);
      const [, r] = await time(() => km.retireKey(ref.keyId));
      retire.push(r);
    }
    out[`${name}: generateKey`] = stats(gen);
    out[`${name}: signDigest`] = stats(sign);
    out[`${name}: retireKey`] = stats(retire);
  }
  // pure construction: encode Roles call + swapOwner + MultiSend + EIP-712 hash
  const build: number[] = [];
  const a = privateKeyToAccount(generatePrivateKey()).address;
  for (let i = 0; i < 1000; i++) {
    const t0 = performance.now();
    const inner = [encodeRolesCall(a, `0x${"01".repeat(32)}`, { to: a, value: 0n, data: "0xa9059cbb" }), encodeSwapOwner(a, a, a)];
    safeTxHash(1, a, buildBatchTransaction(inner, BigInt(i)));
    build.push(performance.now() - t0);
  }
  out["transaction construction (encode + EIP-712 hash)"] = stats(build);
  return out;
}

/**
 * Treasury admin operations (2-of-3): the same administrative call (assign a role to a new address) signed by two
 * owners, without rotation (measurement only: leaves both signers exposed) and with both signers replaced; plus
 * rotation-only operations replacing 2 and 3 owners.
 */
async function adminPaths(f: Awaited<ReturnType<typeof localFixture>>) {
  const pc = f.anvil.publicClient;
  const n = Math.min(N, 3);
  const call = () => ({
    to: f.arch.zodiacRoles,
    data: encodeFunctionData({ abi: rolesAbi, functionName: "assignRoles", args: [privateKeyToAccount(generatePrivateKey()).address, [f.config.roleKey], [true]] }),
  });
  const plain: number[] = [];
  const rotated: number[] = [];
  const only2: number[] = [];
  const only3: number[] = [];
  for (let i = 0; i < n; i++) {
    const c = call();
    const r = await execSafeAsOwners({ wallet: f.deployer, client: pc }, f.arch.treasurySafe, [{ ...c, value: 0n }], f.admins.slice(0, 2));
    plain.push(Number(r.gasUsed));
    rotated.push(Number((await f.asAdmins([call()])).gasUsed));
    only2.push(Number((await f.asAdmins([])).gasUsed));
    only3.push(Number((await adminOperation(pc, { wallet: f.deployer, client: pc }, f.arch.treasurySafe, f.admins, [], { alsoReplace: 3 })).gasUsed));
  }
  return { plain: stats(plain), rotated: stats(rotated), rotationOnly2: stats(only2), rotationOnly3: stats(only3) };
}

/** C and D on the default deployment (KeyRotationGuard installed). */
async function guardedLocal() {
  const g = await localFixture({ confirmations: 1 });
  const rpc = countingClient(g.anvil);
  const client = g.newClient({ publicClient: rpc.client });
  const call = g.transfer(g.counterparty, 1n);
  await client.execute(call); // warm, as in local()
  const C = await sdkLoop(client, rpc, () => client.execute(call), N);
  const C2 = await sdkLoop(client, rpc, () => client.executeBatch([g.approve(g.vault, 1n), call]), N);
  const D = await sdkLoop(client, rpc, () => client.rotateKey(), N);
  const deployGas = Object.fromEntries(Object.entries(g.arch.gas).map(([k, v]) => [k, Number(v)]));
  await g.stop();
  return { C, C2, D, deployGas };
}

async function local() {
  const f = await localFixture({ confirmations: 1, rotationGuard: false }); // path B needs an Operator Safe without the guard
  const pc = f.anvil.publicClient;
  const rpc = countingClient(f.anvil);
  const client = f.newClient({ publicClient: rpc.client });
  const call = f.transfer(f.counterparty, 1n);
  await client.execute(f.transfer(f.counterparty, 1n)); // warm: counterparty balance non-zero, so every path pays the same SSTORE
  const sim: number[] = [];
  for (let i = 0; i < N; i++) {
    const [, ms] = await time(() => client.simulate(call));
    sim.push(ms);
  }
  const C = await sdkLoop(client, rpc, () => client.execute(call), N);
  const C2 = await sdkLoop(client, rpc, () => client.executeBatch([f.approve(f.vault, 1n), call]), N);
  const D = await sdkLoop(client, rpc, () => client.rotateKey(), N);
  // the SDK's read path cost per operation, as a pre-flight-only measurement
  const st = await f.store.read();
  const active = st.keys[st.activeKeyId!]!;
  const B = await operatorNoRotation(pc, f.deployer, f.keyManager, active.keyId, active.address, f.anvil.chainId, f.arch.operatorSafe, f.arch.zodiacRoles, f.config.roleKey, call, N);
  const eoa = wallet(f.anvil, DEV_KEYS[2]);
  await f.asAdmins([
    { to: f.arch.zodiacRoles, data: encodeFunctionData({ abi: rolesAbi, functionName: "assignRoles", args: [eoa.account.address, [f.config.roleKey], [true]] }) },
  ]);
  const A = await eoaMember(pc, eoa, f.arch.zodiacRoles, f.config.roleKey, call, N);
  const admin = await adminPaths(f);
  const simulateMs = stats(sim);
  await f.stop();
  const guarded = await guardedLocal();
  return { A, B, C, C2, D, admin, deployGas: guarded.deployGas, simulateMs, guarded };
}

async function fork() {
  const { setupForkAave } = await import("../examples/lib/fork.js");
  const { aave } = await import("../examples/lib/aave.js");
  const env = await setupForkAave({ rotationGuard: false }); // path B needs an Operator Safe without the guard
  const pc = env.anvil.publicClient;
  const t = env.arch.treasurySafe;
  const rpc = countingClient(env.anvil);
  const { SafeOneTimeKeyClient } = await import("../src/index.js");
  const client = new SafeOneTimeKeyClient({ ...env.config, publicClient: rpc.client });
  await client.executeBatch([aave.approve(parseUnits("60", 18)), aave.supply(parseUnits("60", 18), t)]);
  const call = aave.withdraw(parseUnits("0.1", 18), t);
  const n = Math.min(N, 5);
  const C = await sdkLoop(client, rpc, () => client.execute(call), n);
  const st = await env.config.store!.read();
  const active = st.keys[st.activeKeyId!]!;
  const B = await operatorNoRotation(pc, env.deployer, env.config.keyManager, active.keyId, active.address, env.anvil.chainId, env.arch.operatorSafe, env.arch.zodiacRoles, env.config.roleKey, call, n);
  const eoa = wallet(env.anvil, DEV_KEYS[2]);
  const { adminOperation } = await import("../examples/lib/admin.js");
  await adminOperation(pc, { wallet: env.deployer, client: pc }, t, env.admins, [
    { to: env.arch.zodiacRoles, data: encodeFunctionData({ abi: rolesAbi, functionName: "assignRoles", args: [eoa.account.address, [env.config.roleKey], [true]] }) },
  ]);
  const A = await eoaMember(pc, eoa, env.arch.zodiacRoles, env.config.roleKey, call, n);
  await env.anvil.stop();

  // C again on the default deployment (KeyRotationGuard installed)
  const genv = await setupForkAave();
  const grpc = countingClient(genv.anvil);
  const gclient = new SafeOneTimeKeyClient({ ...genv.config, publicClient: grpc.client });
  const gt = genv.arch.treasurySafe;
  await gclient.executeBatch([aave.approve(parseUnits("60", 18)), aave.supply(parseUnits("60", 18), gt)]);
  const CG = await sdkLoop(gclient, grpc, () => gclient.execute(aave.withdraw(parseUnits("0.1", 18), gt)), n);
  await genv.anvil.stop();
  return { A, B, C, CG };
}

const g = (s: Stats) => (s.min === s.max ? `${s.median}` : `${s.median} (${s.min}–${s.max})`);
const ms = (s: Stats) => `${s.median.toFixed(s.median < 1 ? 3 : 1)} (${s.min.toFixed(s.min < 1 ? 3 : 1)}–${s.max.toFixed(s.max < 1 ? 3 : 1)})`;
const delta = (x: Stats, base: Stats) => `+${x.median - base.median} (+${(((x.median - base.median) / base.median) * 100).toFixed(1)}%)`;

async function main() {
  const anvilVersion = execSync("anvil --version").toString().split("\n")[0]!.trim();
  console.log(`bench: N=${N}, ${anvilVersion}, node ${process.version}`);
  const prim = await primitives();
  const loc = await local();
  const fk = process.env.BENCH_FORK === "1" ? await fork() : undefined;
  const results = { generatedAt: new Date().toISOString(), N, anvil: anvilVersion, node: process.version, platform: `${process.platform}-${process.arch}`, primitives: prim, local: loc, fork: fk };
  mkdirSync(DOCS, { recursive: true });
  writeFileSync(resolve(DOCS, "bench-results.json"), JSON.stringify(results, null, 2));

  const lines: string[] = [];
  const p = (s = "") => lines.push(s);
  p("# Gas and Latency Report");
  p();
  p(`Generated by \`pnpm bench\` (sdk/scripts/bench.ts) on ${results.generatedAt.slice(0, 10)}: N=${N} per path, ${anvilVersion}, Node ${process.version}, ${results.platform}. Raw numbers: [bench-results.json](bench-results.json).`);
  p("Values are `median (min–max)`. Gas is `receipt.gasUsed` (includes the 21,000 base and calldata). Re-run to reproduce; gas is deterministic up to signature byte content, latency is machine-dependent.");
  p();
  p("## Compared paths");
  p();
  p("| Path | Transaction | Rotation |");
  p("|---|---|---|");
  p("| A. Direct EOA role member | EOA → `Roles.execTransactionWithRole` → Treasury → target | none (the EOA key is long-lived and exposed by its first transaction) |");
  p("| B. Operator Safe, no rotation | relayer → `OperatorSafe.execTransaction(CALL Roles)` | none (isolates the cost of the nested Safe) |");
  p("| C. SDK operation | relayer → `OperatorSafe.execTransaction(DELEGATECALL MultiSendCallOnly[Roles call, swapOwner])` | atomic |");
  p("| D. SDK rotation only | relayer → `OperatorSafe.execTransaction(DELEGATECALL MultiSendCallOnly[swapOwner])` | atomic |");
  p();
  p("Each of C and D is measured twice: on a V1 Operator Safe (no guard, rotation enforced by the SDK only) and on the default deployment with `KeyRotationGuard` (rotation enforced on chain; blueprints/03-api-contracts/key-rotation-guard.md). B can only be measured without the guard, which rejects it.");
  p();
  p("## Local chain — ERC-20 transfer (MockERC20, warm balances)");
  p();
  p("| Path | Gas | vs A | SDK wall time ms (local Anvil) | JSON-RPC requests by the SDK |");
  p("|---|---|---|---|---|");
  p(`| A. Direct EOA role member | ${g(loc.A.gas)} | — | — | — |`);
  p(`| B. Operator Safe, no rotation | ${g(loc.B.gas)} | ${delta(loc.B.gas, loc.A.gas)} | — | — |`);
  const G = loc.guarded;
  p(`| C. SDK operation (1 call), no guard | ${g(loc.C.gas)} | ${delta(loc.C.gas, loc.A.gas)} | ${ms(loc.C.wallMs!)} | ${g(loc.C.rpcCalls!)} |`);
  p(`| **C. SDK operation (1 call), rotation guard** | **${g(G.C.gas)}** | ${delta(G.C.gas, loc.A.gas)} | ${ms(G.C.wallMs!)} | ${g(G.C.rpcCalls!)} |`);
  p(`| C. SDK operation (2-call batch: approve + transfer), no guard | ${g(loc.C2.gas)} | — | ${ms(loc.C2.wallMs!)} | ${g(loc.C2.rpcCalls!)} |`);
  p(`| C. SDK operation (2-call batch), rotation guard | ${g(G.C2.gas)} | — | ${ms(G.C2.wallMs!)} | ${g(G.C2.rpcCalls!)} |`);
  p(`| D. SDK rotation only, no guard | ${g(loc.D.gas)} | — | ${ms(loc.D.wallMs!)} | ${g(loc.D.rpcCalls!)} |`);
  p(`| D. SDK rotation only, rotation guard | ${g(G.D.gas)} | — | ${ms(G.D.wallMs!)} | ${g(G.D.rpcCalls!)} |`);
  p();
  p(`Cost of rotation inside an operation (C − B): **${loc.C.gas.median - loc.B.gas.median} gas**. Cost of the nested Operator Safe (B − A): **${loc.B.gas.median - loc.A.gas.median} gas**. Cost of the rotation guard (C with guard − C without): **${G.C.gas.median - loc.C.gas.median} gas** per operation (rotation only: ${G.D.gas.median - loc.D.gas.median}). Unsigned \`simulate()\`: ${ms(loc.simulateMs)} ms.`);
  p();
  p("SDK wall time uses the test fixture's LocalDevKeyManager (scrypt N=2^10); with the default N=2^15 add the generateKey + signDigest latencies from the key management table below. It is measured on a local Anvil with automine: it is the SDK's own overhead (pre-flight reads, policy check, simulation, signing, persistence, post-execution verification) plus instant inclusion. On a public network, add block inclusion (~12 s on Ethereum mainnet, plus `finality.confirmations`) and RPC round-trips: the request count above times the RPC latency (e.g. 60 requests × 50 ms ≈ 3 s).");
  p();
  if (fk) {
    p("## Mainnet fork — Aave V3 `withdraw(wstETH, 0.1)` (block 26,560,184)");
    p();
    p("| Path | Gas | vs A | SDK wall time ms | JSON-RPC requests |");
    p("|---|---|---|---|---|");
    p(`| A. Direct EOA role member | ${g(fk.A.gas)} | — | — | — |`);
    p(`| B. Operator Safe, no rotation | ${g(fk.B.gas)} | ${delta(fk.B.gas, fk.A.gas)} | — | — |`);
    p(`| C. SDK operation, no guard | ${g(fk.C.gas)} | ${delta(fk.C.gas, fk.A.gas)} | ${ms(fk.C.wallMs!)} | ${g(fk.C.rpcCalls!)} |`);
    p(`| **C. SDK operation, rotation guard** | **${g(fk.CG.gas)}** | ${delta(fk.CG.gas, fk.A.gas)} | ${ms(fk.CG.wallMs!)} | ${g(fk.CG.rpcCalls!)} |`);
    p();
    p("Wall time on a fork includes the fork's lazy state fetches from the upstream RPC on first access.");
    p();
  } else {
    p("_Mainnet-fork section not generated in this run (set `BENCH_FORK=1` with a mainnet RPC)._");
    p();
  }
  p("## One-time setup gas (local, default deployment with the rotation guard)");
  p();
  p("| Step | Gas |");
  p("|---|---|");
  for (const [k, v] of Object.entries(loc.deployGas)) p(`| ${k} | ${v} |`);
  p();
  p("`rotationGuard` deploys `KeyRotationGuard` once per chain through the ERC-2470 factory (0 when it already exists); `installGuard` is the Operator Safe's `setGuard` transaction.");
  p();
  p("`zodiacConfiguration` is the Treasury admins' single MultiSendCallOnly transaction: enable Roles as a module, assign the role to the Operator Safe, scope two functions (ERC-20 `transfer` and `approve` with parameter conditions), and replace the two signing admins with fresh addresses (`swapOwner` ×2). It grows with the size of the policy.");
  p();
  p("## Treasury administrative operations (2-of-3, local)");
  p();
  p("| Admin transaction | Gas | vs no rotation |");
  p("|---|---|---|");
  p(`| One admin call (assign a role), 2 signatures, no rotation (outside the SDK; leaves both signers exposed) | ${g(loc.admin.plain)} | — |`);
  p(`| Same call + both signers replaced (SDK admin operation) | ${g(loc.admin.rotated)} | ${delta(loc.admin.rotated, loc.admin.plain)} |`);
  p(`| Rotation only, 2 owners replaced | ${g(loc.admin.rotationOnly2)} | — |`);
  p(`| Rotation only, all 3 owners replaced (2 sign) | ${g(loc.admin.rotationOnly3)} | — |`);
  p();
  p(`Replacing the signers costs about ${Math.round((loc.admin.rotated.median - loc.admin.plain.median) / 2)} gas per replaced owner. Admin operations are rare (bootstrap, policy changes, revocation), so this is a one-off cost per administrative change, not per financial operation.`);
  p();
  p("## Key management and construction latency");
  p();
  p("| Primitive | ms |");
  p("|---|---|");
  for (const [k, v] of Object.entries(prim)) p(`| ${k} | ${ms(v)} |`);
  p();
  p("The local development key store derives the file key with scrypt on every `generateKey` and `signDigest` (that dominates its latency, deliberately). The mock KMS is in-memory; a real KMS/HSM adds a network round-trip per call (typically 10–100 ms), twice per operation (generate successor, sign).");
  p();
  p("## Reading these numbers");
  p();
  p("- A is cheaper because it has no Safe signature check and no rotation, but its key is permanent: after its first transaction the public key is on chain for as long as it holds the role. C pays for one fresh key per operation.");
  p("- The rotation cost is dominated by `swapOwner` storage writes (new owner slot zero→non-zero, old slot cleared) and the MultiSendCallOnly DELEGATECALL frame.");
  p("- The guard's cost is one zero→non-zero SSTORE per operation (the signer's entry in the used-owner registry, which makes rotating back to an old key impossible), its view calls into the Safe (owners, threshold, nonce, transaction hash, modules, guard and fallback-handler slots), signer recovery (`ecrecover`), and parsing the batch to check its structure before execution.");
  p("- Gas is paid by the relayer account, never by the ephemeral keys (they hold no ETH and never send transactions).");
  writeFileSync(resolve(DOCS, "GAS_REPORT.md"), lines.join("\n") + "\n");
  console.log(lines.join("\n"));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
