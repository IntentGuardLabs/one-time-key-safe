# One-Time Key Safe

A practical, near-term mitigation against quantum and AI-assisted cryptanalytic risks for Ethereum custody. Keep your existing Safe, assets and DeFi positions while rotating operational signing keys after every successful transaction. No new cryptographic primitives or Ethereum protocol upgrades are required.

> **Status: v0.1.0-alpha — research reference implementation.** `KeyRotationGuard` is tested and internally reviewed, but not independently audited. Not for production use before an audit. This is an exposure-reduction mechanism, not a post-quantum signature scheme.

## The problem: long-lived public key exposure

On December 3, 2026, Ethereum Foundation researcher Justin Drake warned of a potential AI-assisted improvement in classical attacks against elliptic-curve cryptography. This comes alongside ongoing research into quantum attacks against Ethereum's cryptography.

Ethereum accounts use ECDSA over secp256k1. An address does not directly reveal its public key, but once an ECDSA signature is disclosed, the public key can be recovered. As long as that key retains signing authority, an attacker who can solve the underlying elliptic-curve discrete logarithm problem can potentially recover its private key and authorize transactions.

For an operational wallet that uses the same key for months or years, this creates a persistent exposure window. A key may remain vulnerable long after its first transaction.

> The reported classical attack has not been independently established by publicly available evidence reviewed here. We do not assume that ECDSA is broken. The question is what institutions can do today to reduce their exposure while post-quantum alternatives mature.

## The solution: one-time operational keys

Instead of keeping a signing key active after it has been exposed, revoke its authority as part of the very transaction that uses it.

```
Conventional wallet

K0 signs TX 1 ─────── K0 signs TX 2 ─────── K0 signs TX 3 ───────▶
   └──────────── K0 remains exposed and authorized ─────────────▶

One-Time Key Safe

K0 signs TX 1        K1 signs TX 2        K2 signs TX 3
     │                    │                    │
     ▼                    ▼                    ▼
Execute + K0 → K1    Execute + K1 → K2    Execute + K2 → K3
          │                    │                    │
     K0 revoked           K1 revoked           K2 revoked
```

Each operation executes the intended financial calls and replaces the signing key in a single atomic transaction. A new, previously unexposed key is generated off chain before signing. Only its address is needed on chain.

A successful operation leaves the old key without authority over the Operator Safe. Recovering that retired key later does not restore its permissions.

### Why this helps — and where it stops

A cryptanalytic improvement does not necessarily make private-key recovery instantaneous. Even if recovering a secp256k1 private key becomes computationally feasible, the time required to recover it still matters.

A long-lived signing key gives an attacker time to work on its public key long after the first signature. A one-time operational key changes that equation: an attacker targeting the disclosed public key must recover the private key and get a competing transaction executed before the legitimate rotation takes effect. Once the rotation is final, recovering the retired key no longer grants authority over the Operator Safe.

For example, reducing a year of continuous exposure to a 12-second disclosure-to-inclusion window gives an attacker roughly 2.6 million times less elapsed time to act. This is an illustration of the time-window reduction, not a measured inclusion latency or an increase in cryptographic security bits. Ethereum inclusion is not guaranteed within one slot.

The protection has explicit limits:

- **Fast attacks:** if private-key recovery is fast enough to win that race, the attacker can still execute operations within the Zodiac policy or choose a malicious successor.
- **Delayed rotation:** signing, relaying, failed or dropped transactions and reorganizations can extend exposure until rotation takes effect and is final. A rejected transaction can disclose a key without revoking it.
- **Freshness:** keys must not have disclosed their public keys elsewhere. The guard prevents historical owner reuse within this Safe, not external exposure or attacks directly targeting the address hash.
- **Scope:** Treasury administrative owners remain a separate trust boundary. Their rotation is SDK-enforced, not guard-enforced. Key rotation also does not protect against a compromised key manager or revoke persistent financial permissions.

This is therefore a near-term exposure-reduction mechanism, not post-quantum security. It buys time against attacks whose recovery cost is still significant, while reusing existing ECDSA signing infrastructure through KMS/HSM adapters. It does not replace the need for independently validated post-quantum cryptography.

See the [threat model](docs/THREAT_MODEL.md) for the full assumptions and residual risks.

## Architecture

The design separates custody, financial permissions and operational signing authority. It uses standard Safe v1.4.1 contracts, Zodiac Roles V2.1 and one new contract: `KeyRotationGuard`.

```mermaid
flowchart BT
    K["Ephemeral ECDSA key · Kₙ"] -->|"Signs operation"| O["Operator Safe · 1-of-1"]
    O -->|"Authorized financial calls"| Z["Zodiac Roles V2.1"]
    Z -->|"Executes within policy"| T["Treasury Safe · M-of-N<br/>Assets and DeFi positions"]
    A["Treasury administrators"] -->|"Configure / revoke permissions"| T
    G["KeyRotationGuard"] -.->|"Enforces Kₙ → Kₙ₊₁"| O
```

| Component | Responsibility |
|---|---|
| Treasury Safe | Holds the assets and DeFi positions. Existing Safe address and multisig threshold are preserved. |
| Zodiac Roles | Restricts the Operator Safe to authorized targets, functions, parameters and allowances. |
| Operator Safe | A separate 1-of-1 Safe that remains the persistent Zodiac role member while its owner changes after every successful operation. Holds no treasury assets. |
| `KeyRotationGuard` | Enforces mandatory owner rotation on the Operator Safe. Transactions that violate the rotation rules revert on chain. |
| SDK / `KeyManager` | Generates and persists successor keys, constructs transactions, manages signing, settlement and recovery. |

Treasury administrators retain control over the assets and can revoke the Operator Safe's permissions independently. The custom guard is never installed on the Treasury Safe. Neither Safe nor Zodiac contracts are modified.

### One atomic operation

The SDK builds a single Operator Safe transaction using `MultiSendCallOnly`:

```
OperatorSafe.execTransaction(...)
  └── MultiSendCallOnly
       ├── ZodiacRoles.execTransactionWithRole(financialCall, ..., shouldRevert = true)
       ├── ... additional authorized calls ...
       └── OperatorSafe.swapOwner(previousOwner, Kₙ, Kₙ₊₁)
```

The current key authorizes the operation. Financial calls and owner rotation either succeed together or revert together. On success, the next operation must be signed by the successor.

### Why rotation is enforced on chain

An SDK alone cannot prevent someone from using another transaction builder and skipping rotation. [`KeyRotationGuard`](foundry/src/KeyRotationGuard.sol) enforces the lifecycle regardless of which tooling constructs the transaction.

The guard checks the signer, the permitted transaction structure and the resulting state. It requires exactly one owner replacement, rejects previously used owner addresses and prevents alternative authorization paths, including temporary configuration changes. The Operator Safe must remain 1-of-1, with the original guard, no modules and no fallback handler.

The guard enforces one successful operation per operational key; it cannot prevent a key from producing multiple signatures off chain or prove that a successor's public key has never been exposed elsewhere.

See the [architecture](docs/ARCHITECTURE.md), [guard specification](blueprints/03-api-contracts/key-rotation-guard.md) and [threat model](docs/THREAT_MODEL.md) for the precise invariants and assumptions.

## Getting started

### 1. Configure your existing Safe

You do not need to migrate your assets or deploy a replacement Treasury Safe.

1. Enable Zodiac Roles on your existing Treasury Safe, or use its existing compatible Roles configuration.
2. Define the financial permissions the operator needs. Keep targets, recipients, amounts and allowances narrowly scoped.
3. Deploy a separate 1-of-1 Operator Safe with no modules or fallback handler, and install `KeyRotationGuard` during bootstrap.
4. Assign the Operator Safe the appropriate Zodiac role, and initialize it with a fresh operational ECDSA key managed by your key infrastructure.
5. Rotate exposed Treasury administrative owners through an SDK-managed administrative transaction and verify the resulting configuration before operating.

The Treasury owners must authorize the configuration changes. Follow the [architecture and bootstrap guide](docs/ARCHITECTURE.md) for the existing-Treasury flow and administrative transaction details.

### 2. Try the deployment script locally

The repository includes a deployment script and example application to reproduce the architecture on a local chain before integrating an existing Safe. Requirements: Node.js ≥ 22.12, pnpm and Foundry 1.5.x.

```bash
git clone --recurse-submodules https://github.com/IntentGuardLabs/one-time-key-safe.git
cd one-time-key-safe/sdk
pnpm install --frozen-lockfile
pnpm build
```

Start `anvil` in a separate terminal, then run:

```bash
PAYEE=0x1111111111111111111111111111111111111111 \
  pnpm deploy:arch --rpc http://127.0.0.1:8545 \
  --policy examples/policies/erc20-transfer.ts --mock-token

pnpm app verify
pnpm app transfer <token> 0x1111111111111111111111111111111111111111 5
pnpm app status
pnpm app report
```

`deploy:arch` deploys the reference architecture and installs the rotation guard. It deploys the guard through the ERC-2470 factory if needed. Replace `<token>` with the mock token address from deployment. This example creates a local test setup; it is not an instruction to run development keys against a live Treasury.

For existing Treasury configuration, use the bootstrap and administrative flow documented in [ARCHITECTURE.md](docs/ARCHITECTURE.md). The example policy is in [`erc20-transfer.ts`](sdk/examples/policies/erc20-transfer.ts).

### 3. Integrate the SDK with your application

The SDK is a transaction builder and key lifecycle manager. Keep your existing Ethereum submission stack: ethers, viem, web3.js or your own relayer.

```ts
import {
  AesGcmPayloadVault, SafeOneTimeKeySDK, FileStateStore, ROTATION_GUARD,
} from "@intentguard/safe-one-time-key-sdk";

const sdk = new SafeOneTimeKeySDK({
  chainId, rpcUrl, treasurySafe, operatorSafe, zodiacRoles, roleKey,
  rotationGuard: ROTATION_GUARD.address,
  keyManager, // your KMS/HSM adapter
  stateStore: new FileStateStore(dir, { chainId, operatorSafe }),
  payloadVault: new AesGcmPayloadVault(dataKey),
  onAlert: (a) => page(a),
});
await sdk.initialize(initialKey);

const { payload } = await sdk.buildTransaction({
  to: target, value: 0n, data: calldata,
});
const sent = await signer.sendTransaction(payload);
await sdk.settle(sent.hash);
```

The SDK generates the successor, constructs and signs the inner Safe transaction, and returns a standard `{ to, value, data }` payload. Your existing signer or relayer submits the outer Ethereum transaction and pays gas; it needs no Treasury role. `settle` verifies the execution and updates the key lifecycle state. Finalization retires the removed key according to the configured confirmation policy.

See the complete [build-and-submit script](sdk/examples/build-and-submit.ts), including recovery and the administrative flow, or run `pnpm example:submit`. The [SDK documentation](docs/ARCHITECTURE.md) describes batching, rotation-only operations, cancellation, recovery, monitoring and configuration verification.

## Security model and limitations

| Property | Enforcement |
|---|---|
| Financial permissions | Zodiac Roles |
| Atomic execution and rotation | Safe + `MultiSendCallOnly` |
| Mandatory operational rotation and no historical owner reuse (Operator Safe) | `KeyRotationGuard`, on chain, assuming correctness |
| Generation of fresh keys, simulation and recovery | SDK + `KeyManager` |
| Administrative owner rotation (Treasury Safe) | SDK only, not enforced on chain |
| Independent revocation of the operator | Treasury administrators + Zodiac Roles |

- **Not post-quantum security.** An adversary who recovers the active key before its revocation can authorize in-policy operations and choose an attacker-controlled successor. The guard enforces rotation, not cryptographic freshness.
- **Signature disclosure matters.** Failed, delayed, rejected or reorganized transactions leave the key exposed until a successful rotation is included. Finality and recovery must be handled correctly; signed payloads must be protected.
- **Treasury keys remain critical.** SDK-managed administrative operations replace signing owners atomically, but other tools can bypass this. Fresh administrative keys and threshold security are essential.
- **Permissions remain critical.** Rotation does not revoke token allowances, credit delegation or other persistent protocol-level authorities. An overly broad Zodiac role remains dangerous.
- **Guard isolation.** If the guard prevents legitimate operations, Treasury administrators can revoke and replace the Operator Safe without moving Treasury assets.

Full assumptions, attack scenarios and residual risks: [THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Validation and cost

The current implementation has been tested with canonical Safe and Zodiac bytecode, local Anvil and an Ethereum mainnet fork.

| Suite | Reported result |
|---|---|
| Foundry contract tests (including 20 guard and 19 adversarial-review tests) | 82/82 |
| SDK local tests | 90/90 |
| SDK mainnet-fork tests | 4/4 |
| Local/fork demos, submission example and deployment app | Passed |

The adversarial review identified a temporary-configuration bypass in the initial guard. The implementation was revised to check transaction structure before execution and recover the actual signer. See the [validation record](docs/VALIDATION.md) and [threat model](docs/THREAT_MODEL.md).

The Aave V3 mainnet-fork demo performs supply, withdrawal and borrowing operations while rotating the signing key and keeping the position on the Treasury Safe.

| Execution path | ERC-20 transfer | Aave V3 withdrawal |
|---|---:|---:|
| Persistent EOA as Zodiac role member | 90,033 | 213,175 |
| SDK rotation, without guard | 155,373 | 284,789 |
| SDK rotation, with guard | 223,171 | 352,646 |

See [GAS_REPORT.md](docs/GAS_REPORT.md) for the benchmark setup and results.

### Reproduce the tests

From the repository root:

```bash
cd foundry && forge test
cd ../sdk
pnpm install --frozen-lockfile
pnpm typecheck && pnpm build
pnpm test
pnpm demo:local
pnpm example:submit
```

For mainnet-fork tests, set `MAINNET_RPC_URL` (archive RPC) or `WEB3_INFURA_PROJECT_ID`, then run `pnpm test:fork` and `pnpm demo:fork` from `sdk/`. Use `BENCH_FORK=1 pnpm bench` to regenerate the gas report. The mainnet-fork tests use block 26,560,184.

## Research and next steps

The [key exposure baseline study](research/01-key-exposure-baseline/README.md) examines public-key exposure among authorities controlling wstETH positions in Aave V3 and SparkLend. Only aggregate findings are published.

Before production adoption, the guard requires independent auditing. Formal verification of the abstract invariant and its correspondence to Solidity, public testnet deployment and post-settlement administrative reorg handling remain open work.

Integrating institutions are responsible for production KMS/HSM adapters, fresh-key generation policy, distributed state and locking, payload confidentiality, private-orderflow relaying, monitoring and finality handling. The included development components are reference implementations, not production custody infrastructure.

## Documentation

- [Architecture and integration](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Validation](docs/VALIDATION.md)
- [Gas report](docs/GAS_REPORT.md)
- [Blueprints and specifications](blueprints/README.md)
- [Repository layout](ARCHITECTURE.md)

## License

MIT ([LICENSE](LICENSE)). Redistributed third-party material retains its own licenses, including the LGPL-3.0 Safe and Zodiac sources and bytecode in `foundry/canonical/`. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
