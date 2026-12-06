# Cryptographic Contingency Kit

Two pieces of work on the same question: how long do Ethereum signing keys whose public keys are already on chain keep authority over DeFi assets, and how can that time be shortened without new smart contracts?

| | What | Where |
|---|---|---|
| Study 01 | Measurement: how much wstETH supplied to Aave V3 and SparkLend is controlled by signing authorities with exposed secp256k1 public keys | [`research/01-key-exposure-baseline/`](research/01-key-exposure-baseline/README.md) |
| Contingency SDK (PoC) | Ephemeral operator keys for a Safe Treasury operated through Zodiac Roles: the signing key is replaced in the same transaction that discloses it. Treasury administrators are replaced the same way whenever they sign | [`sdk/`](sdk/), [`foundry/`](foundry/), [`docs/`](docs/) |

"Exposed" means the public key is known because the key has signed something. That is a dependency on the hardness of secp256k1 discrete logarithms. It is **not** evidence that the private key can be recovered. Neither piece of work assumes that any reported cryptanalytic breakthrough has been independently confirmed.

## Contingency SDK in one picture

```
Treasury Safe (M-of-N admins) ── module ──▶ Zodiac Roles V2.1 (owner = avatar = Treasury; scoped policy)
                                                 ▲ role member (persistent contract identity)
                                       Operator Safe v1.4.1 (1-of-1; no modules, guard or fallback handler)
                                                 ▲ sole owner
                                       ephemeral key K_n ── signs ONE transaction:
                                           MultiSendCallOnly[ Roles.execTransactionWithRole(…, shouldRevert=true)…,
                                                              swapOwner(K_n → K_n+1) ]

Treasury admins sign only administrative batches, and every signer is replaced in that same batch:
    MultiSendCallOnly[ admin calls (enable Roles, scope policy, revoke, …)…, swapOwner(admin_i → fresh_i)… ]
```

- **No new contracts.** Only canonical Safe v1.4.1 and Zodiac Roles V2.1, verified by code hash ([VALIDATION.md](docs/VALIDATION.md)).
- **Atomic.** The financial calls and the owner rotation succeed or fail together.
- **Bounded.** Whoever holds the Operator Safe key can never exceed the Zodiac policy, and Treasury admins can revoke it at any time.
- **Admins rotate too.** The bootstrap configuration and every later admin operation replace the owners who sign them, keeping the Treasury address, threshold, policy and positions. This works for new and existing Treasuries; owners left in place that show exposure are refused unless replaced.
- **SDK-enforced rotation (V1).** An operator that bypasses the SDK can skip rotation. The SDK detects it, halts, and alerts the admins. Admins who sign with other tooling skip their own rotation too; the client reports that as drift ([THREAT_MODEL.md](docs/THREAT_MODEL.md)).

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | contracts, transaction anatomy, bootstrap, SDK modules and API, key states, phases |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | consensus-enforced vs SDK-enforced properties, protected scenarios, residual risks, the fallback-handler finding |
| [docs/VALIDATION.md](docs/VALIDATION.md) | verified contract versions, test inventory mapped to requirements, assumptions, open issues |
| [docs/GAS_REPORT.md](docs/GAS_REPORT.md) | gas and latency vs direct EOA-member Zodiac execution |
| [blueprints/](blueprints/README.md) | normative specs: lifecycle, data contracts, contract interfaces, edge cases EC-1…EC-35, storage |

## Reproduce

Requirements: Node ≥ 22.12 with pnpm, and Foundry 1.5.x (`forge`, `anvil`). The mainnet-fork parts also need an archive RPC: set `MAINNET_RPC_URL`, or `WEB3_INFURA_PROJECT_ID`.

```bash
# contract-level validation (canonical bytecode; fork tests skip without an RPC)
cd foundry && forge test

# SDK
cd sdk && pnpm install
pnpm typecheck
pnpm test                      # unit + lifecycle + failure injection on local Anvil
pnpm test:fork                 # Aave V3 wstETH on a mainnet fork (block 26,560,184)

# demonstrations
pnpm demo:local                # local chain, mock ERC-20, rotation, policy rejections, relayer failure + recovery
pnpm demo:fork                 # Aave V3: supply, withdraw, borrow, one rotation each
pnpm example:submit            # build with the SDK, submit with ethers / viem / web3.js, settle; recover() hand-back; admin builder

# gas and latency report → docs/GAS_REPORT.md
BENCH_FORK=1 pnpm bench

# re-verify the canonical contracts against live mainnet and rewrite foundry/canonical/mainnet.json
pnpm snapshot:canonical
```

### Deploy, then operate with the example application

```bash
anvil &                                                      # or any RPC; see sdk/scripts/deploy.ts for env vars
cd sdk
PAYEE=0x1111111111111111111111111111111111111111 \
  pnpm deploy:arch --rpc http://127.0.0.1:8545 --policy examples/policies/erc20-transfer.ts --mock-token
pnpm app verify                                              # 25 configuration checks
pnpm app transfer <token> 0x1111111111111111111111111111111111111111 5
pnpm app rotate
pnpm app status
pnpm app report                                              # exposure report
```

`deploy:arch` writes `deployment.json` and initializes the SDK state in `.contingency/`. On a bare local chain it first etches the verified canonical bytecode. The admins who sign the configuration are replaced in it: pass fresh addresses in `REPLACEMENT_ADMIN_ADDRESSES` (on chain 31337, fresh keys are generated and printed once). Admin keys passed in environment variables are for local and fork use only.

### Use the SDK

```ts
import { AesGcmPayloadVault, ContingencySDK, FileStateStore } from "@intentguard/contingency-sdk";

const sdk = new ContingencySDK({
  chainId, rpcUrl, treasurySafe, operatorSafe, zodiacRoles, roleKey,
  keyManager: kmsAdapter,           // KeyManager: KMS/HSM adapter (LocalDevKeyManager / MockKmsKeyManager included)
  stateStore: new FileStateStore(dir, { chainId, operatorSafe }),
  payloadVault: new AesGcmPayloadVault(dataKey), // required: signed payloads are bearer authorizations, sealed at rest
  finality: { confirmations: 2 },
  onAlert: (a) => page(a),          // critical alerts carry ready-to-sign Treasury revocation calls
});
await sdk.initialize(initialKey);

// The SDK builds and signs; you submit with the tooling you already use; the SDK settles.
const { payload } = await sdk.buildTransaction({ to: pool, data });  // { to: operatorSafe, value: 0n, data }
const tx = await signer.sendTransaction(payload);                    // ethers; viem: walletClient.sendTransaction(payload)
const r = await sdk.settle(tx.hash);                                 // executed by the Treasury through Roles; key rotated
// payload never submitted, or the submission reverted: sdk.recover() returns what to submit next
// (build right before you submit: anyone holding the payload can submit it until its nonce is used)

// Treasury administrative operation, same split: every owner who signs is replaced in the same transaction
const prepared = await sdk.buildAdminTransaction({
  calls: [revokeOrReconfigure],
  signers: [admin1, admin2],
  replacements: [{ oldOwner: admin1, newOwner: fresh1 }, { oldOwner: admin2, newOwner: fresh2 }],
});
// admin1 and admin2 sign prepared.safeTxHash with their own multisig tooling
const adminPayload = await sdk.finalizeAdminTransaction(prepared, [sig1, sig2]);   // { to: treasurySafe, value: 0n, data }
const sent = await signer.sendTransaction(adminPayload);
await sdk.settleAdminTransaction(sent.hash);                         // verified; the operator baseline follows

// monitoring: call on a schedule; raises EXPOSURE_DURATION alerts (warning at 5 min, critical at 30 min by default)
await sdk.getStatus();
```

## Results (2026-12-06)

- **Contract level.** 43 Foundry tests pass, including the mainnet fork. The nested path works with canonical contracts only, owner rotation is atomic with the financial calls, and the operator cannot exceed the policy even when it bypasses the SDK. Admins revoke independently. Treasury admin batches replace their signers atomically: a failed swap reverts the administrative calls too, and the list position, threshold, policy and balances are preserved (`AdminRotation.t.sol`).
- **SDK.** 85 vitest tests pass on local Anvil (15 unit, 10 lifecycle, 21 failure injection, 15 admin rotation, 13 customer submission: payloads built by the SDK and submitted by unmodified ethers 6.17, viem 2.58 and web3.js 4.16, a forwarder contract, never-submitted / cancelled / reverted payloads; 7 payload custody and exposure monitoring; 4 administrative builder), plus 4 mainnet-fork tests. See [VALIDATION.md](docs/VALIDATION.md) §6.
- **Gas.** The SDK operation (with rotation) costs about +65k gas over a direct EOA role member: about 29k for the nested Operator Safe and about 36k for the rotation. That is +73% on a bare ERC-20 transfer (155k vs 90k) and about +31–34% on an Aave V3 withdraw (279–285k vs 213k, varying with Aave state). Replacing a Treasury owner in an admin transaction costs about 29.6k gas per owner, once per administrative change. Numbers in [GAS_REPORT.md](docs/GAS_REPORT.md).
- **Finding.** The Operator Safe must have **no fallback handler**. With `CompatibilityFallbackHandler`, its owner can authorize Roles calls through EIP-1271 signed module transactions without an Operator Safe transaction, and therefore without rotation ([THREAT_MODEL.md](docs/THREAT_MODEL.md) §5).

## Repository layout

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full tree and how the blueprints govern development.
