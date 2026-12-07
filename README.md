# Cryptographic Contingency

Cryptographic contingency architecture for Ethereum custody and DeFi positions. It uses on-chain-enforced ephemeral signing keys and atomic key rotation, built on Safe and Zodiac Roles. No new cryptographic primitives or protocol upgrades are needed.

Emerging cryptanalytic threats, including AI-assisted advances and quantum computing, are a reason to shorten how long an exposed elliptic-curve signing key keeps authority. "Exposed" means the public key is known because the key has signed something. That makes the account dependent on the hardness of the secp256k1 discrete logarithm problem. It is **not** evidence that the private key can be recovered. This project does not assume that any reported attack against secp256k1 has been independently confirmed. It does not claim that ECDSA is broken, and it does not provide post-quantum security.

The approach does not replace ECDSA. Each operation executes the financial calls and revokes the key that signed them in the same transaction. Assets, account addresses and existing DeFi positions stay where they are, and existing ECDSA signing infrastructure (KMS, HSM) is reused.

**Status: v0.1.0-alpha, research reference implementation.** It is not audited and not production-certified. An independent audit is required before production use. Formal verification of the guard is the next research milestone.

| Component | Status |
|---|---|
| Treasury Safe (holds assets and positions) | Safe v1.4.1, unmodified, no new contract |
| Zodiac Roles (financial permissions) | V2.1, unmodified |
| Operator Safe | Safe v1.4.1, unmodified |
| `KeyRotationGuard` ([source](foundry/src/KeyRotationGuard.sol)) | **New, tested, internally reviewed, unaudited.** On the Operator Safe only |
| Operational key rotation | Enforced on chain by the guard |
| Administrative key rotation (Treasury owners) | Enforced by the SDK |
| ECDSA signing infrastructure | Reused (`KeyManager` interface) |
| Protocol upgrades | None required |

## Architecture

```
Treasury Safe (M-of-N admins; holds assets and DeFi positions)
    │ owns and enables (module)
    ▼
Zodiac Roles V2.1 (scoped financial permissions)
    ▲ persistent role member
Operator Safe v1.4.1 (1-of-1; no modules, no fallback handler)
    │ guard: KeyRotationGuard (no transaction executes without rotating)
    ▲ sole owner
Ephemeral ECDSA key K_n ── signs exactly one transaction:
    MultiSendCallOnly[ Roles.execTransactionWithRole(…, shouldRevert = true)…, swapOwner(K_n → K_n+1) ]
```

The Treasury Safe holds the assets. Zodiac Roles limits what the Operator Safe may do with them. The Operator Safe stays the role member, while its sole owner key changes with every operation. Treasury admins do not sign routine operations.

Each operation is one atomic Operator Safe transaction:
1. execute the authorized financial calls through Zodiac Roles;
2. replace owner K_n with a fresh owner K_n+1.

The successor key is generated and persisted off chain before anything is signed; only its address goes into the rotation. If any call fails, the whole transaction reverts, rotation included, and the signed key stays exposed and authorized until the SDK recovers.

**The guard makes rotation mandatory on chain.** It is a Safe v1.4.1 transaction guard installed on the Operator Safe. It accepts a transaction only if:
- one ECDSA signature by the sole owner authorizes it (the signer is recovered, not assumed);
- during execution, the Safe's only change to its own configuration is one `swapOwner` that replaces that signer. No module, fallback handler, guard, owner or threshold change is possible, not even temporarily;
- afterwards, the new owner is one this Operator Safe never had and has no code, and the Safe is still 1-of-1 with the guard, no module and no fallback handler.

This holds for every transaction, including those built without the SDK. The guard is **isolated from the Treasury Safe**: it holds nothing, and if it ever malfunctions, the Treasury admins revoke the Operator Safe's role and assign a new one, without moving assets. It is not placed on the Treasury, because a Safe guard does not see module transactions, which is the Zodiac path.

Treasury administrative operations (bootstrap, policy changes, revocation) use the same pattern: every owner who signs is replaced in the same transaction. That is enforced by the SDK, not on chain.

## Integration

The SDK is a transaction builder and key lifecycle manager. It is not a wallet, a provider or a custody service. You pass it ordinary calls. It returns a payload that your existing signer or relayer submits, then it verifies the result.

```ts
import { AesGcmPayloadVault, ContingencySDK, FileStateStore, ROTATION_GUARD } from "@intentguard/contingency-sdk";

const sdk = new ContingencySDK({
  chainId, rpcUrl, treasurySafe, operatorSafe, zodiacRoles, roleKey,
  rotationGuard: ROTATION_GUARD.address,             // checked by verifyConfiguration()
  keyManager,                                        // your KMS/HSM adapter (LocalDevKeyManager / MockKmsKeyManager included)
  stateStore: new FileStateStore(dir, { chainId, operatorSafe }),
  payloadVault: new AesGcmPayloadVault(dataKey),     // signed payloads are sealed at rest
  onAlert: (a) => page(a),
});
await sdk.initialize(initialKey);

const { payload } = await sdk.buildTransaction({ to: target, value: 0n, data: calldata }); // { to: operatorSafe, value: 0n, data }
const sent = await signer.sendTransaction(payload);  // ethers; viem: walletClient.sendTransaction(payload)
await sdk.settle(sent.hash);                         // verified from events and post-state; key rotated
```

The payload contains only `to`, `value` and `data`. The key manager produces the inner Safe signature. Your signer authorizes the outer Ethereum transaction and pays gas; it needs no role. Complete examples, including recovery and the administrative flow: [`sdk/examples/build-and-submit.ts`](sdk/examples/build-and-submit.ts) (`pnpm example:submit`).

| Method | Purpose |
|---|---|
| `buildTransaction`, `buildBatch` | Build and sign an operation with atomic owner rotation |
| `buildRotation` | Build a rotation-only operation |
| `settle` | Verify on-chain execution and update key state |
| `recover` | Hand back what to submit for a pending operation; `{ cancel: true }` supersedes it with a rotation |
| `finalize` | Retire keys once the rotation that removed them is final |
| `buildAdminTransaction`, `finalizeAdminTransaction`, `settleAdminTransaction` | Treasury admin operation in which every signing owner is replaced |
| `getStatus`, `getExposureReport`, `verifyConfiguration` | Status, exposure monitoring and alerts, configuration checks (26 with the guard) |

`execute`, `executeBatch` and `rotateKey` combine build, relayer submission and settle when a `Relayer` is configured. Only one operation can be pending at a time. A cancellation takes effect only once its replacement executes on chain.

## Security model

| Property | Enforced by |
|---|---|
| Assets move only within the Zodiac policy; the operator cannot change the policy or the Treasury | Zodiac Roles, Safe (on chain) |
| Financial calls and rotation are all-or-nothing | Safe + MultiSendCallOnly (on chain) |
| Every Operator Safe transaction revokes its signer, rotates to a never-used, code-less key, and adds no other authorization path | `KeyRotationGuard` (on chain), **assuming the guard is correct** |
| Successors are fresh and persisted before signing; nothing is signed unless the policy check and simulation pass | SDK |
| Treasury owners who sign an admin operation are replaced in it | SDK |
| Treasury admins can revoke the Operator Safe at any time | Zodiac Roles (on chain) |

Limits (details in the [threat model](docs/THREAT_MODEL.md)):
- **The exposure window is shortened, not eliminated.** A key is exposed from the moment its signature is disclosed until the rotating transaction is included (and final). An attacker who can recover a key inside that window can use it, within the policy. Failed, dropped or reorganized transactions extend the window until recovery.
- **The guard enforces rotation, not freshness.** A compromised active key can rotate to a key it controls. The SDK detects this at its next call and halts; the admins revoke.
- A signature for a transaction the guard rejects still discloses the key, which stays authorized until the next rotation.
- Concealment requires keys that never signed or revealed their public key elsewhere. An unused address alone does not prove that.
- Signed payloads are bearer authorizations until their nonce is consumed. Do not log or share them.
- Rotation does not revoke approvals, credit delegation or other protocol-level authorities.
- Treasury admins who sign with other tooling skip their own rotation; the client reports it as drift.

## Validation

| Suite | Result |
|---|---|
| Foundry, canonical bytecode (local + mainnet fork) | 82/82, including 20 guard tests and 19 adversarial-review tests |
| SDK on local Anvil | 90/90 (4 fork tests skipped by design) |
| SDK on a mainnet fork (Aave V3 wstETH) | 4/4 |
| Demos, submission example (ethers / viem / web3.js), deploy script + example app | complete |

The internal adversarial review found a real bypass in the guard's first version: a module enabled and disabled within one batch could plant a hidden owner, and the final state still passed every check. It was fixed by checking the transaction's structure before execution and recovering the signer ([THREAT_MODEL §5a](docs/THREAT_MODEL.md)). The mainnet-fork demonstration supplies, withdraws and borrows on Aave V3, rotating the key each time, while the position stays on the Treasury.

Gas (local ERC-20 transfer, [GAS_REPORT.md](docs/GAS_REPORT.md)):

| Path | Gas |
|---|---|
| Direct EOA as Zodiac role member (baseline, permanent key) | 90,033 |
| SDK operation, no guard (rotation enforced by the SDK only) | 155,373 (+65,340) |
| **SDK operation with `KeyRotationGuard`** | **223,171 (+133,138)** |

The guard adds about 67,800 gas per operation. On an Aave V3 withdraw on the fork, the same three paths cost 213,175, 284,789 and 352,646. Exact versions, the test inventory and open issues are in [VALIDATION.md](docs/VALIDATION.md).

## Reproduction

Requirements: Node ≥ 22.12 with pnpm, and Foundry 1.5.x. For the mainnet-fork parts, set an archive RPC in `MAINNET_RPC_URL` or `WEB3_INFURA_PROJECT_ID`.

```bash
git clone --recurse-submodules <repository>
cd foundry && forge test                 # contract level; fork tests skip without an RPC

cd ../sdk && pnpm install --frozen-lockfile
pnpm typecheck && pnpm build
pnpm test                                # local Anvil
pnpm test:fork                           # Aave V3 on a mainnet fork (block 26,560,184)
pnpm demo:local                          # rotation, policy rejection, the guard rejecting an out-of-band payment, recovery
pnpm demo:fork                           # Aave V3 supply / withdraw / borrow
pnpm example:submit                      # build with the SDK, submit with ethers / viem / web3.js, settle
BENCH_FORK=1 pnpm bench                  # regenerates docs/GAS_REPORT.md
```

Deploy on a local chain and operate the example application:

```bash
anvil &
cd sdk
PAYEE=0x1111111111111111111111111111111111111111 \
  pnpm deploy:arch --rpc http://127.0.0.1:8545 --policy examples/policies/erc20-transfer.ts --mock-token
pnpm app verify                          # 26 configuration checks
pnpm app transfer <token> 0x1111111111111111111111111111111111111111 5
pnpm app status && pnpm app report
```

`deploy:arch` deploys `KeyRotationGuard` through the ERC-2470 factory if the chain does not have it yet, then installs it on the Operator Safe (`NO_ROTATION_GUARD=1` gives a deployment without the guard). Use development keys on a local chain or fork only. The bundled key managers, payload vault and state store are reference components, not production custody.

## Scope

This repository provides the architecture, reusable code and reproducible demonstrations. Integrating institutions provide production infrastructure:
- KMS/HSM adapters;
- key-generation policy;
- a database-backed state store with distributed locking;
- private-orderflow relaying;
- monitoring;
- finality handling.

Not done yet:
- public testnet deployment;
- reorg handling after an admin settle;
- an audit of the guard;
- formal verification of the guard's property. That means two separate proofs: one for the abstract model, for example in Lean, and one showing the Solidity implementation matches it ([spec](blueprints/03-api-contracts/key-rotation-guard.md#formal-verification-target)).

Bitcoin and Ethereum consensus-layer signatures are out of scope. This is not a substitute for protocol-level post-quantum migration.

## Research

[`research/01-key-exposure-baseline/`](research/01-key-exposure-baseline/README.md) measures how much wstETH supplied to Aave V3 and SparkLend is controlled by signing authorities with exposed public keys. It publishes aggregate findings only; per-address data is not part of this repository.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): contracts, transaction anatomy, bootstrap, SDK modules and API
- [Threat model](docs/THREAT_MODEL.md): on-chain vs SDK-enforced properties, residual risks, findings
- [Validation](docs/VALIDATION.md): versions, test inventory mapped to requirements, review, open issues
- [Gas report](docs/GAS_REPORT.md)
- [Blueprints](blueprints/README.md): normative specifications, including the [guard](blueprints/03-api-contracts/key-rotation-guard.md) and edge cases EC-1…EC-56
- [Repository layout](ARCHITECTURE.md)

## License

MIT ([LICENSE](LICENSE)). Redistributed third-party material keeps its own license, notably the LGPL-3.0 Zodiac and Safe sources and bytecode in `foundry/canonical/`: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
