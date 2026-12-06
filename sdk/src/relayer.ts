/**
 * Relayers pay gas for the Operator Safe transaction, so ephemeral keys never need ETH (an ephemeral key that sent
 * its own transaction would expose itself a second way and would need funding).
 *
 * `LocalRelayer` sends from a funded account through any RPC. For production, prefer a relayer with private
 * order flow (e.g. a private-mempool RPC) to shorten the window in which a disclosed signature is visible before
 * inclusion; the signature is exposed to the relayer either way (docs/THREAT_MODEL.md).
 */
import type { Account, Chain, PublicClient, Transport, WalletClient } from "viem";
import type { Hex, Relayer, RelayRequest } from "./types.js";

export class LocalRelayer implements Relayer {
  readonly id: string;

  constructor(
    private readonly wallet: WalletClient<Transport, Chain, Account>,
    private readonly client: PublicClient,
    private readonly gasMultiplierPct = 130n,
  ) {
    this.id = `local:${wallet.account.address}`;
  }

  async submit(req: RelayRequest): Promise<Hex> {
    const gas =
      req.gas ??
      ((await this.client.estimateGas({ account: this.wallet.account, to: req.to, data: req.data })) * this.gasMultiplierPct) / 100n;
    return this.wallet.sendTransaction({ to: req.to, data: req.data, gas, account: this.wallet.account, chain: this.wallet.chain });
  }
}
