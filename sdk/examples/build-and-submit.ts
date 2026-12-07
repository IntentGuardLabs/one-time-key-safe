/**
 * The SDK builds and signs; you submit with the tooling you already have; the SDK settles.
 *
 *   pnpm example:submit
 *
 * Runs on a local Anvil chain with the verified canonical bytecode (Treasury Safe, Zodiac Roles, Operator Safe, a mock
 * token; the policy allows transfer(counterparty, ≤ 1000) and approve(vault, ≤ 1000)). The submitting accounts below
 * hold no role anywhere: the signature inside the payload is the authorization.
 */
import { JsonRpcProvider, Wallet } from "ethers";
import { createWalletClient, encodeFunctionData, formatUnits, http, parseUnits, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { Web3 } from "web3";
import { SafeOneTimeKeySDK, signAdminOperation } from "../src/index.js";
import { DEV_KEYS } from "../test/helpers/anvil.js";
import { erc20, localFixture } from "../test/helpers/fixture.js";

const f = await localFixture();
try {
  const { relayer: _none, store, ...cfg } = f.config;
  // Your configuration: chain, Safes, Roles, role key, KMS adapter, state store and payload vault. No relayer.
  // (cfg.payloadVault seals signed payloads at rest: a signed payload is a bearer authorization.)
  const sdk = new SafeOneTimeKeySDK({ ...cfg, stateStore: store! });

  const show = async (label: string, built: { operationId: string; signer: string; successor: string }, txHash: Hex) => {
    const r = await sdk.settle(txHash);
    console.log(`${label.padEnd(8)} tx ${txHash}  owner ${r.previousOwner} → ${r.newOwner}  gas ${r.gasUsed}  checks ${r.checks.filter((c) => c.ok).length}/${r.checks.length}`);
  };

  // ethers
  const provider = new JsonRpcProvider(f.anvil.rpcUrl, undefined, { cacheTimeout: -1 });
  const signer = new Wallet(DEV_KEYS[2], provider);
  const a = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("10", 18)));
  console.log("payload  ", { to: a.payload.to, value: a.payload.value, data: `${a.payload.data.slice(0, 42)}… (${(a.payload.data.length - 2) / 2} bytes)` });
  await show("ethers", a, (await signer.sendTransaction(a.payload)).hash as Hex);
  provider.destroy();

  // viem
  const walletClient = createWalletClient({ account: privateKeyToAccount(DEV_KEYS[2]), chain: f.anvil.publicClient.chain!, transport: http(f.anvil.rpcUrl) });
  const b = await sdk.buildBatch([f.transfer(f.counterparty, parseUnits("1", 18)), f.approve(f.vault, parseUnits("5", 18))]);
  await show("viem", b, await walletClient.sendTransaction(b.payload));

  // web3.js
  const web3 = new Web3(f.anvil.rpcUrl);
  const relayerAddress = (await web3.eth.getAccounts())[3]!;
  const c = await sdk.buildRotation();
  await show("web3.js", c, (await web3.eth.sendTransaction({ ...c.payload, from: relayerAddress })).transactionHash as Hex);

  // A payload that is never submitted: recover() hands back the identical signed bytes (or, with { cancel: true },
  // a rotation-only payload at the same nonce that invalidates it).
  const d = await sdk.buildTransaction(f.transfer(f.counterparty, parseUnits("2", 18)));
  const rec = await sdk.recover();
  console.log(`recover  hands back ${rec.submit?.operationId === d.operationId ? "the identical payload" : "?"}; key ${d.signer} is exposed and authorized until it executes`);
  await show("viem", rec.submit!, await walletClient.sendTransaction(rec.submit!.payload));

  // Treasury administration, same split: build, the owners sign with their own tooling, finalize, you submit, settle.
  // Every owner who signs is replaced by a fresh address in the same transaction.
  const signers = f.admins.slice(0, 2);
  const fresh = signers.map(() => privateKeyToAccount(generatePrivateKey()));
  const prepared = await sdk.buildAdminTransaction({
    calls: [{ to: f.token, data: encodeFunctionData({ abi: erc20, functionName: "approve", args: [f.vault, parseUnits("1", 18)] }) }],
    signers: signers.map((a) => a.address),
    replacements: signers.map((a, i) => ({ oldOwner: a.address, newOwner: fresh[i]!.address })),
  });
  const adminPayload = await sdk.finalizeAdminTransaction(prepared, await signAdminOperation(prepared, signers));
  const admin = await sdk.settleAdminTransaction(await walletClient.sendTransaction(adminPayload));
  console.log(`admin    tx ${admin.txHash}  owners replaced ${admin.rotated.map((r) => `${r.oldOwner} → ${r.newOwner}`).join(", ")}  checks ${admin.checks.filter((c) => c.ok).length}/${admin.checks.length}`);

  const status = await sdk.getStatus();
  console.log(
    `counterparty balance ${formatUnits(await f.balanceOf(f.counterparty), 18)}; active key ${status.activeKey?.state}; pending ${status.pendingOperations.length} operator, ${status.pendingAdminOperations.length} admin`,
  );
} finally {
  await f.stop();
}
