/** Mainnet RPC for snapshotting and forking: MAINNET_RPC_URL, else ETH_RPC_URL, else Infura from WEB3_INFURA_PROJECT_ID. */
export function mainnetRpcUrl(): string {
  const url =
    process.env.MAINNET_RPC_URL ??
    process.env.ETH_RPC_URL ??
    (process.env.WEB3_INFURA_PROJECT_ID
      ? `https://mainnet.infura.io/v3/${process.env.WEB3_INFURA_PROJECT_ID}`
      : undefined);
  if (!url) throw new Error("Set MAINNET_RPC_URL (or ETH_RPC_URL / WEB3_INFURA_PROJECT_ID) for mainnet access");
  return url;
}
