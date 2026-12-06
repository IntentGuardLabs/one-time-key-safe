/**
 * Development helper: a Treasury administrative operation signed by local keys, with every signer replaced by a
 * fresh key in the same transaction (blueprints/01 "Treasury administrative operations"). `admins` holds the CURRENT
 * owners' keys and is updated in place. In production the owners sign `prepared.safeTxHash` on their own devices.
 */
import type { Address, Hex, LocalAccount, PublicClient } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  deployerRelayer,
  executeAdminOperation,
  prepareAdminOperation,
  signAdminOperation,
  type AdminExecutionResult,
  type Deployer,
} from "../../src/index.js";

export async function adminOperation(
  pc: PublicClient,
  deployer: Deployer,
  treasury: Address,
  admins: LocalAccount[],
  calls: { to: Address; value?: bigint; data: Hex }[],
  opts: { signers?: number; alsoReplace?: number } = {},
): Promise<AdminExecutionResult> {
  const signers = admins.slice(0, opts.signers ?? 2);
  const replaced = admins.slice(0, Math.max(signers.length, opts.alsoReplace ?? 0));
  const fresh = replaced.map(() => privateKeyToAccount(generatePrivateKey()));
  const prepared = await prepareAdminOperation(pc, {
    chainId: await pc.getChainId(),
    treasurySafe: treasury,
    calls,
    signers: signers.map((a) => a.address),
    replacements: replaced.map((a, i) => ({ oldOwner: a.address, newOwner: fresh[i]!.address })),
  });
  const r = await executeAdminOperation(pc, deployerRelayer(deployer), prepared, await signAdminOperation(prepared, signers));
  admins.splice(0, fresh.length, ...fresh);
  return r;
}
