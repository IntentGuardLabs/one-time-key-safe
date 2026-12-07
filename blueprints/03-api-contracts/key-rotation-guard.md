# 03 — On-chain Contract: KeyRotationGuard (Safe v1.4.1 transaction guard, Operator Safe only)

## Changelog
- 2026-12-07 (adversarial review): **post-state checks alone were not sufficient.** A batch could enable a module, use it to run an unguarded DELEGATECALL (module transactions bypass the guard), and disable it again before the end. That DELEGATECALL could write `owners[x]` without linking `x` into the owner list: a hidden owner that Safe accepts as a signer but `getOwners()` does not return. The guard identified the signer as `getOwners()[0]`, so the hidden key could sign transactions indefinitely without ever being rotated or registered. Proof of concept: `foundry/test/GuardReview.t.sol::test_temporaryModule_hiddenOwner_rejected` (it passed against the first version). Fix, all before execution: (P5) the signer is **recovered from the signature** and must be the sole listed owner; only a single 65-byte ECDSA signature is accepted (no contract signatures, no approved hashes); (P6) the transaction **structure** is checked: the only call the Safe may make to itself is one `swapOwner(…, signer, …)`, and no call may target the guard; batches are parsed exactly as MultiSendCallOnly executes them and must be well formed. All refund fields must be zero (P3 extended to `baseGas`, `gasToken`, `refundReceiver`). After execution, the successor must have no code (Q8). The deterministic address and runtime code hash change (now `0x4128c149522BE6496e239a721493cd72482CCc8E`, runtime hash `0xab7b405b…87a5`).
- 2026-12-07: Initial version. Mandatory rotation moves from an SDK convention to an on-chain check: the guard rejects any Operator Safe transaction that does not atomically replace the signing owner. This is the only contract the architecture adds. It is installed on the **Operator Safe only**; the Treasury Safe, Safe and Zodiac stay unmodified.

## Purpose and scope

**Invariant enforced on chain.** No Operator Safe transaction executes successfully unless:
- it was authorized by one ECDSA signature of the sole listed owner (recovered, not assumed);
- during execution, the Safe changes its own configuration only through one `swapOwner` that removes that signer: no module, fallback handler, guard, owner or threshold change, not even temporarily, and no DELEGATECALL other than MultiSendCallOnly (which only makes CALLs);
- when it finishes, the signer has been replaced by an owner that was never an owner of this Operator Safe and has no code, and the Safe is still 1-of-1, with this guard, no modules and no fallback handler.

The structure check enforces what happens *during* execution; the post-state check enforces the result. Either alone is insufficient (see the changelog).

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
| `checkTransaction(to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signatures, msgSender)` | the Safe, from `execTransaction` | **P1** no guarded execution of this Safe is in progress (transient lock) `NestedExecution()`. **P2** `operation == CALL`, or `operation == DELEGATECALL && to == MULTI_SEND_CALL_ONLY` `DelegateCallNotAllowed(to)`. **P3** `safeTxGas`, `baseGas`, `gasPrice` are 0 and `gasToken`, `refundReceiver` are the zero address, so a failed inner call reverts the Safe transaction (GS013) and no refund exists `RefundFieldsNotZero()`. **P4** `getOwners().length == 1` `NotSingleOwner()`, `getThreshold() == 1` `ThresholdNotOne()`. **P5** `signatures` is exactly 65 bytes with `v ∈ {27, 28}` (plain ECDSA) or `v ∈ {31, 32}` (`eth_sign`) `SignatureNotEcdsa()`; the address recovered from `getTransactionHash(…, nonce − 1)` (Safe has already incremented the nonce) is the sole listed owner `SignerNotOwner(recovered)`. **P6** structure: every call the transaction will make is enumerated: the top-level CALL, or each entry of the MultiSendCallOnly batch, decoded with the same ABI rules and packed layout as MultiSendCallOnly (MultiSendCallOnly v1.4.1 calls `to` as given: `to == 0` is a call to address(0), not to the Safe; the "zero means self" default belongs to a later Safe version); an entry whose header or data runs past the end, or whose operation is not CALL, `MalformedBatch()`). A call to the Safe itself must be `swapOwner(prev, signer, new)` `SelfCallNotAllowed(selector)` / `RotationOfNonSigner()`, at most once `MultipleRotations()`. A call to the guard `CallToGuard()`. Effects: lock set; the signer recorded in transient storage and marked **used** in `used[safe][signer]` (persistent) |
| `checkAfterExecution(txHash, success)` | the Safe, after execution | **Q0** the lock is set `NoPrecheck()`, then cleared. **Q1** `success` `ExecutionFailed()`. **Q2** `getOwners().length == 1` `NotSingleOwner()`, `getThreshold() == 1` `ThresholdNotOne()`. **Q3** the owner differs from the recorded signer `OwnerNotRotated()`. **Q4** `!used[safe][owner]` `OwnerReused(owner)`. **Q5** guard slot `== address(this)` `GuardChanged()`. **Q6** `getModulesPaginated(0x1, 1)` is empty `ModuleEnabled()`. **Q7** fallback-handler slot `== 0` `FallbackHandlerSet()`. **Q8** the new owner has no code `SuccessorHasCode(owner)` (excludes contract owners and EIP-7702-delegated accounts) |
| `isUsed(safe, owner)` | view | true once `owner` has authorized a guarded transaction of `safe` (and that transaction executed) |
| `supportsInterface(id)` | view (Safe `setGuard`) | true for `0xe6d7a83a` (Safe v1.4.1 `Guard`) and `0x01ffc9a7` (ERC-165) |
| `MULTI_SEND_CALL_ONLY()` | view | the constant above |

Storage: `mapping(address safe => mapping(address owner => bool)) used` at slot 0 (persistent). Transient (EIP-1153), keyed by the Safe: lock, signer.

Anyone can call the two hooks directly. With `msg.sender` as the key, a direct caller can only add entries to its own namespace or trip its own lock. A Safe transaction cannot call the guard at all (P6).

Why P6 covers every way a transaction can change the Safe's configuration (Safe v1.4.1): the configuration functions (`addOwnerWithThreshold`, `removeOwner`, `swapOwner`, `changeThreshold`, `enableModule`, `disableModule`, `setGuard`, `setFallbackHandler`) require `msg.sender == address(this)`, which only a call from the Safe to itself satisfies; MultiSendCallOnly makes only CALLs; storage can be written directly only by a DELEGATECALL, which P2 limits to MultiSendCallOnly and which a module could otherwise perform, but no module can be enabled (P6) and none exists before (Q6). Calls into the Safe from other contracts reach `execTransaction` (P1), `approveHash` (needs an owner as caller; useless under P5), `execTransactionFromModule` (needs a module) or the fallback (no handler).

## Installation (02 `deployArchitecture`, `rotationGuard` default on)

1. Deploy the Operator Safe (1-of-1, bootstrap owner = deployer, no fallback handler).
2. Deployer signs `setGuard(guard)` (CALL to the Safe itself). The guard is not active during this transaction (it is read before execution and was unset).
3. Deployer signs the bootstrap rotation `swapOwner(deployer → K0)`. This is the first guarded transaction: the deployer is marked used, and K0 must be unused.

From then on every Operator Safe transaction passes the guard. The guard cannot be removed through the Operator Safe (Q5). The way out of a defective guard is on the Treasury: the admins revoke the Operator Safe's role and assign a new Operator Safe (04 EC-51). No assets move, because the Operator Safe holds none.

## Attempts and results (what the guard must enforce)

| Attempt (signed by the active key, built by anyone) | Result |
|---|---|
| Execute without rotating (Roles call only, or any call) | revert `OwnerNotRotated` |
| Enable a module, use it (unguarded DELEGATECALL, for example to plant a hidden owner) and disable it in the same batch | revert `SelfCallNotAllowed` (before execution) |
| Install a fallback handler and remove it in the same batch | revert `SelfCallNotAllowed` |
| Two `swapOwner` calls in one batch (for example through an intermediate owner) | revert `MultipleRotations` |
| An entry addressed to `to = 0` (in later MultiSend versions, "the Safe itself") | MultiSendCallOnly v1.4.1 calls address(0): nothing happens, and the guard parses it the same way (a rotation addressed there does not rotate: `OwnerNotRotated`) |
| Malformed batch (entry running past the end, non-CALL entry) | revert `MalformedBatch` |
| Call the guard from inside the transaction | revert `CallToGuard` |
| Signed by an address that is not the sole listed owner (for example a hidden owner from an earlier history) | revert `SignerNotOwner` |
| Contract signature (`v = 0`), approved hash (`v = 1`), or more than one signature | revert `SignatureNotEcdsa` |
| Rotate to a contract (or an EIP-7702-delegated account) | revert `SuccessorHasCode` |
| Rotate to the same key | revert (Safe GS204 before the guard) |
| Rotate to any previous owner (including the deployer) | revert `OwnerReused` |
| Remove the guard, or replace it, together with a rotation | revert `SelfCallNotAllowed` (P6; Q5 would also reject it) |
| Enable a module | revert `SelfCallNotAllowed` (P6; Q6 would also reject it) |
| Install a fallback handler (the EIP-1271 signed-module path, THREAT_MODEL §5) | revert `SelfCallNotAllowed` (P6; Q7 would also reject it) |
| Add an owner, change the threshold | revert `SelfCallNotAllowed` (P6; Q2 would also reject it) |
| DELEGATECALL anything but MultiSendCallOnly | revert `DelegateCallNotAllowed` |
| `safeTxGas ≠ 0` or `gasPrice ≠ 0` | revert `RefundFieldsNotZero` |
| Re-enter `execTransaction` from inside a guarded transaction | revert `NestedExecution` |
| Authorized financial calls + `swapOwner(K_n → fresh K_n+1)` | success; K_n marked used |
| Rotation only (`swapOwner` through MultiSendCallOnly, or a direct CALL to the Safe) | success |

A reverted attempt does not consume the nonce. Its signature stays valid but cannot pass the guard, now or later: replaying it reverts the same way, because the outcome depends only on the signed content and the Safe's state, and the used registry only grows. The key that produced it has still disclosed a signature: THREAT_MODEL residual risks.

## Gas

About +67,800 gas per operation over an unguarded Operator Safe (+15,600 over the first version, for P5 and P6), measured by `pnpm bench` (docs/GAS_REPORT.md): one cold zero→non-zero SSTORE (the used flag), the batch parse, one `ecrecover`, and seven view calls into the Safe (including `getTransactionHash`, which re-hashes the data).

## Formal verification target

The property is narrow enough to state and prove:

> For every Operator Safe transaction that executes successfully under the guard, starting from a state where the Safe is 1-of-1 with this guard, no module and no fallback handler: the transaction was authorized by an ECDSA signature of the sole owner `s`; afterwards the sole owner is `o ≠ s` with `o` never an owner before and without code; `s` is in the used set; the Safe is again 1-of-1 with this guard, no module and no fallback handler; and no other configuration change happened during execution.

Two separate proofs are needed, and they should not be conflated:
1. **The model.** In an abstract model of Safe v1.4.1 (owner list, modules, guard and handler slots, the configuration functions, MultiSendCallOnly, module and fallback paths), the guard's checks (P1–P6, Q0–Q8) imply the property. This is where a Lean (or similar) proof fits, and where a missing check such as the one in the changelog would show up.
2. **The implementation.** The deployed bytecode implements those checks: the MultiSendCallOnly parser matches the canonical contract, the signer recovery matches Safe's `checkNSignatures` for `v ∈ {27, 28, 31, 32}`, and storage and transient slots are as specified. This is a Solidity/EVM-level verification (for example SMT-based or K/Certora-style), separate from (1).

Neither proof exists yet; both are research milestones, and neither replaces an audit.
