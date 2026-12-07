# 03 — On-chain Contract: KeyRotationGuard (Safe v1.4.1 transaction guard, Operator Safe only)

## Changelog
- 2026-12-07: Initial version. Mandatory rotation moves from an SDK convention to an on-chain check: the guard rejects any Operator Safe transaction that does not atomically replace the signing owner. This is the only contract the architecture adds. It is installed on the **Operator Safe only**; the Treasury Safe, Safe and Zodiac stay unmodified.

## Purpose and scope

**Invariant enforced on chain.** No Operator Safe transaction executes successfully unless, when it finishes:
- the owner that authorized it has been replaced;
- the new owner was never an owner of this Operator Safe before;
- the Operator Safe is still 1-of-1, with this guard, no modules and no fallback handler.

This holds for every transaction submitted to the Operator Safe, whoever builds it (SDK, other tooling, a modified SDK, an attacker holding the active key). Before 2026-12-07 rotation was enforced by the SDK only (THREAT_MODEL §3.2).

**What it does not do.**
- It does not choose or verify the successor key's freshness beyond this Safe's history. "Never an owner here" is not "never signed anywhere" or "not known to an attacker". Key generation stays with the `KeyManager` (02).
- It does not restrict financial calls; Zodiac Roles does.
- It does not prevent a signature from being disclosed off chain.
- It is not installed on the Treasury Safe. A Safe v1.4.1 guard does not intercept module transactions (`execTransactionFromModule`), so it could not cover the Zodiac path there. Treasury admin rotation stays SDK-enforced (01 "Treasury administrative operations").

## Deployment

| Item | Value |
|---|---|
| Source | `foundry/src/KeyRotationGuard.sol`, solc 0.8.28, EVM cancun (transient storage), optimizer 200 runs |
| Deployment | `SingletonFactory(0xce0042B868300000d44A59004Da54A005ffdcf9f).deploy(creationCode, salt = 0x0)` (ERC-2470, CREATE2). The address depends only on the exact creation code, so it is the same on every chain where the factory exists. One instance serves every Operator Safe; its state is keyed by `msg.sender` (the Safe) |
| SDK artifact | `sdk/src/guard-artifact.ts`, generated from the Foundry build by `pnpm sync:guard`; a unit test fails if it differs from the compiled contract |
| Dependencies | `MULTI_SEND_CALL_ONLY = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2` (canonical Safe v1.4.1, a constant, so the runtime code has no immutables). Chains without the canonical MultiSendCallOnly at this address are out of scope |
| Constructor | none; no owner, no admin function, not upgradeable |

## Safe v1.4.1 hook semantics relied on

In `execTransaction`: signatures are checked and the nonce is incremented, then `guard = getGuard()` is read **once**. `guard.checkTransaction(…, msg.sender)` runs before execution, and `guard.checkAfterExecution(txHash, success)` runs afterwards **on the same address**, even if the transaction changed the guard. A revert in either hook reverts the whole transaction: the financial calls, the owner change, and the nonce increment. `setGuard` requires `supportsInterface(0xe6d7a83a)` (GS300). Module transactions are not guarded. Each point is checked by `foundry/test/RotationGuard.t.sol` against the canonical bytecode.

## Calls

| Function | Caller | Checks (custom error on failure) |
|---|---|---|
| `checkTransaction(to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signatures, msgSender)` | the Safe, from `execTransaction` | **P1** no guarded execution of this Safe is in progress (transient lock) `NestedExecution()`. **P2** `operation == CALL`, or `operation == DELEGATECALL && to == MULTI_SEND_CALL_ONLY` `DelegateCallNotAllowed(to)`. **P3** `safeTxGas == 0 && gasPrice == 0`, so a failed inner call reverts the Safe transaction (GS013) and pays no refund `RefundFieldsNotZero()`. **P4** `getOwners().length == 1` `NotSingleOwner()`. Effects: lock set; the current owner (the signer) recorded in transient storage and marked **used** in `used[safe][owner]` (persistent) |
| `checkAfterExecution(txHash, success)` | the Safe, after execution | **Q0** the lock is set `NoPrecheck()`, then cleared. **Q1** `success` `ExecutionFailed()`. **Q2** `getOwners().length == 1` `NotSingleOwner()`, `getThreshold() == 1` `ThresholdNotOne()`. **Q3** the owner differs from the recorded signer `OwnerNotRotated()`. **Q4** `!used[safe][owner]` `OwnerReused(owner)`. **Q5** guard slot `== address(this)` `GuardChanged()`. **Q6** `getModulesPaginated(0x1, 1)` is empty `ModuleEnabled()`. **Q7** fallback-handler slot `== 0` `FallbackHandlerSet()` |
| `isUsed(safe, owner)` | view | true once `owner` has authorized a guarded transaction of `safe` (and that transaction executed) |
| `supportsInterface(id)` | view (Safe `setGuard`) | true for `0xe6d7a83a` (Safe v1.4.1 `Guard`) and `0x01ffc9a7` (ERC-165) |
| `MULTI_SEND_CALL_ONLY()` | view | the constant above |

Storage: `mapping(address safe => mapping(address owner => bool)) used` at slot 0 (persistent). Transient (EIP-1153), keyed by the Safe: lock, signer.

Anyone can call the two hooks directly. With `msg.sender` as the key, a direct caller can only add entries to its own namespace or trip its own lock. A Safe transaction that calls the hooks of its own Safe can at most mark more owners used, or clear the lock early. If it clears the lock early, the real `checkAfterExecution` fails Q0 and the transaction reverts.

## Installation (02 `deployArchitecture`, `rotationGuard` default on)

1. Deploy the Operator Safe (1-of-1, bootstrap owner = deployer, no fallback handler).
2. Deployer signs `setGuard(guard)` (CALL to the Safe itself). The guard is not active during this transaction (it is read before execution and was unset).
3. Deployer signs the bootstrap rotation `swapOwner(deployer → K0)`. This is the first guarded transaction: the deployer is marked used, and K0 must be unused.

From then on every Operator Safe transaction passes the guard. The guard cannot be removed through the Operator Safe (Q5). The way out of a defective guard is on the Treasury: the admins revoke the Operator Safe's role and assign a new Operator Safe (04 EC-51). No assets move, because the Operator Safe holds none.

## Attempts and results (what the guard must enforce)

| Attempt (signed by the active key, built by anyone) | Result |
|---|---|
| Execute without rotating (Roles call only, or any call) | revert `OwnerNotRotated` |
| Rotate to the same key | revert (Safe GS204 before the guard) |
| Rotate to any previous owner (including the deployer) | revert `OwnerReused` |
| Remove the guard, or replace it, together with a rotation | revert `GuardChanged` |
| Enable a module | revert `ModuleEnabled` |
| Install a fallback handler (the EIP-1271 signed-module path, THREAT_MODEL §5) | revert `FallbackHandlerSet` |
| Add an owner, change the threshold | revert `NotSingleOwner` / `ThresholdNotOne` |
| DELEGATECALL anything but MultiSendCallOnly | revert `DelegateCallNotAllowed` |
| `safeTxGas ≠ 0` or `gasPrice ≠ 0` | revert `RefundFieldsNotZero` |
| Re-enter `execTransaction` from inside a guarded transaction | revert `NestedExecution` |
| Authorized financial calls + `swapOwner(K_n → fresh K_n+1)` | success; K_n marked used |
| Rotation only (`swapOwner` through MultiSendCallOnly, or a direct CALL to the Safe) | success |

A reverted attempt does not consume the nonce. Its signature stays valid but cannot pass the guard, now or later: replaying it reverts the same way, because the outcome depends only on the signed content and the Safe's state, and the used registry only grows. The key that produced it has still disclosed a signature: THREAT_MODEL residual risks.

## Gas

Measured by `pnpm bench` (docs/GAS_REPORT.md): one cold zero→non-zero SSTORE (the used flag), plus five view calls into the Safe.
