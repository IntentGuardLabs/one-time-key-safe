# Cryptographic Contingency Kit

Two pieces of work on the same question: how long do Ethereum signing keys whose public keys are already on chain keep authority over DeFi assets, and how can that time be shortened with unmodified Safe and Zodiac contracts plus one narrowly scoped guard?

| | What | Where |
|---|---|---|
| Study 01 | Measurement: how much wstETH supplied to Aave V3 and SparkLend is controlled by signing authorities with exposed secp256k1 public keys | [`research/01-key-exposure-baseline/`](research/01-key-exposure-baseline/README.md) |
| Contingency SDK (PoC) | Ephemeral operator keys for a Safe Treasury operated through Zodiac Roles: the signing key is replaced in the same transaction that discloses it, enforced on chain by a rotation guard on the Operator Safe. Treasury administrators are replaced the same way whenever they sign | [`sdk/`](sdk/), [`foundry/`](foundry/), [`docs/`](docs/) |

"Exposed" means the public key is known because the key has signed something. That is a dependency on the hardness of secp256k1 discrete logarithms. It is **not** evidence that the private key can be recovered. Neither piece of work assumes that any reported cryptanalytic breakthrough has been independently confirmed.

## Contingency SDK in one picture

```
Treasury Safe (M-of-N admins) ── module ──▶ Zodiac Roles V2.1 (owner = avatar = Treasury; scoped policy)
                                                 ▲ role member (persistent contract identity)
                                       Operator Safe v1.4.1 (1-of-1; no modules or fallback handler)
                                                 │ guard: KeyRotationGuard (no transaction executes without rotating)
                                                 ▲ sole owner
                                       ephemeral key K_n ── signs ONE transaction:
                                           MultiSendCallOnly[ Roles.execTransactionWithRole(…, shouldRevert=true)…,
                                                              swapOwner(K_n → K_n+1) ]

Treasury admins sign only administrative batches, and every signer is replaced in that same batch:
    MultiSendCallOnly[ admin calls (enable Roles, scope policy, revoke, …)…, swapOwner(admin_i → fresh_i)… ]
```

- **One new contract, on the Operator Safe only.** Canonical Safe v1.4.1 and Zodiac Roles V2.1, unmodified and verified by code hash, plus `KeyRotationGuard` ([`foundry/src/KeyRotationGuard.sol`](foundry/src/KeyRotationGuard.sol); [VALIDATION.md](docs/VALIDATION.md)). The Treasury Safe that holds the assets gets no new contract.
- **Atomic.** The financial calls and the owner rotation succeed or fail together.
- **Bounded.** Whoever holds the Operator Safe key can never exceed the Zodiac policy, and Treasury admins can revoke it at any time.
- **Admins rotate too.** The bootstrap configuration and every later admin operation replace the owners who sign them, keeping the Treasury address, threshold, policy and positions. This works for new and existing Treasuries; owners left in place that show exposure are refused unless replaced.
- **Mandatory rotation, on chain.** No Operator Safe transaction executes unless it replaces the owner that signed it with an owner the Safe never had, and the Safe keeps no other authorization path (no module, no fallback handler, no other owner, guard not removable). This holds for transactions built outside the SDK too. It does not make successors fresh: the active key could rotate to a key it controls, which the SDK detects at its next call. **The guard is tested but not audited.** V1 deployments without it (`rotationGuard: false`) remain supported, with rotation enforced by the SDK only.
- **Admin rotation stays SDK-enforced.** Admins who sign with other tooling skip their own rotation; the client reports that as drift ([THREAT_MODEL.md](docs/THREAT_MODEL.md)).

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | contracts, transaction anatomy, bootstrap, SDK modules and API, key states, phases |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | on-chain (Safe, Zodiac, rotation guard) vs SDK-enforced properties, protected scenarios, residual risks, the fallback-handler finding |
| [docs/VALIDATION.md](docs/VALIDATION.md) | verified contract versions, test inventory mapped to requirements, assumptions, open issues |
| [docs/GAS_REPORT.md](docs/GAS_REPORT.md) | gas and latency vs direct EOA-member Zodiac execution |
| [blueprints/](blueprints/README.md) | normative specs: lifecycle, data contracts, contract interfaces, edge cases EC-1…EC-53, storage; [`03-api-contracts/key-rotation-guard.md`](blueprints/03-api-contracts/key-rotation-guard.md) specifies the guard |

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
pnpm app verify                                              # 26 configuration checks (rotation guard included)
pnpm app transfer <token> 0x1111111111111111111111111111111111111111 5
pnpm app rotate
pnpm app status
pnpm app report                                              # exposure report
```

`deploy:arch` deploys `KeyRotationGuard` through the ERC-2470 factory if the chain does not have it yet and installs it on the Operator Safe (`NO_ROTATION_GUARD=1` for a V1 deployment). It writes `deployment.json` and initializes the SDK state in `.contingency/`. On a bare local chain it first etches the verified canonical bytecode. The admins who sign the configuration are replaced in it: pass fresh addresses in `REPLACEMENT_ADMIN_ADDRESSES` (on chain 31337, fresh keys are generated and printed once). Admin keys passed in environment variables are for local and fork use only.

### Use the SDK

```ts
import { AesGcmPayloadVault, ContingencySDK, FileStateStore, ROTATION_GUARD } from "@intentguard/contingency-sdk";

const sdk = new ContingencySDK({
  chainId, rpcUrl, treasurySafe, operatorSafe, zodiacRoles, roleKey,
  rotationGuard: ROTATION_GUARD.address, // the Operator Safe's guard, checked by verifyConfiguration(); omit for V1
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

## Results (2026-12-07)

- **Contract level.** 63 Foundry tests pass, including the mainnet fork. The nested path works with canonical contracts only, owner rotation is atomic with the financial calls, and the operator cannot exceed the policy even when it bypasses the SDK. Admins revoke independently. Treasury admin batches replace their signers atomically: a failed swap reverts the administrative calls too, and the list position, threshold, policy and balances are preserved (`AdminRotation.t.sol`). `KeyRotationGuard` rejects, for any transaction signed by the active key: executing without rotating, rotating to the same or a previously used key (the bootstrap deployer included), removing or replacing the guard, enabling a module, setting a fallback handler, adding an owner, DELEGATECALL other than MultiSendCallOnly, and refund parameters. A failed financial call reverts the whole transaction (`RotationGuard.t.sol`, 20 tests).
- **SDK.** 90 vitest tests pass on local Anvil (16 unit, 10 lifecycle, 21 failure injection, 15 admin rotation, 13 customer submission: payloads built by the SDK and submitted by unmodified ethers 6.17, viem 2.58 and web3.js 4.16, a forwarder contract, never-submitted / cancelled / reverted payloads; 7 payload custody and exposure monitoring; 4 administrative builder; 4 rotation guard), plus 4 mainnet-fork tests. See [VALIDATION.md](docs/VALIDATION.md) §6.
- **Gas.** The SDK operation (with rotation) costs about +65k gas over a direct EOA role member: about 29k for the nested Operator Safe and about 36k for the rotation. That is +73% on a bare ERC-20 transfer (155k vs 90k) and about +31–34% on an Aave V3 withdraw (279–285k vs 213k, varying with Aave state). The rotation guard adds about 52k gas per operation (one storage write in its used-owner registry, plus reads of the Safe's state): 208k on the bare transfer, about 337k on the Aave V3 withdraw. Replacing a Treasury owner in an admin transaction costs about 29.6k gas per owner, once per administrative change. Numbers in [GAS_REPORT.md](docs/GAS_REPORT.md).
- **Finding.** The Operator Safe must have **no fallback handler**. With `CompatibilityFallbackHandler`, its owner can authorize Roles calls through EIP-1271 signed module transactions without an Operator Safe transaction, and therefore without rotation ([THREAT_MODEL.md](docs/THREAT_MODEL.md) §5). The rotation guard now rejects installing one.

## Repository layout

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full tree and how the blueprints govern development.
