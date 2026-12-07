# 03 — On-chain Contract: Safe v1.4.1 (+ MultiSendCallOnly, SimulateTxAccessor)

## Changelog
- 2026-12-05: Initial version; behaviour verified by `foundry/test/*`.
- 2026-12-06: `execTransaction` caller: any account (the payload the builder API returns is submitted by the customer's own signer or relayer). It is `payable`.
- 2026-12-06: Treasury owner rotation: `swapOwner` with a computed `prevOwner`; owner-management selectors refused in admin calls (04 EC-30).
- 2026-12-07: Guard hooks (`setGuard`, `checkTransaction`, `checkAfterExecution`) used on the Operator Safe for the rotation guard (03 `key-rotation-guard.md`).

## Deployments (Ethereum mainnet, canonical; code hashes from `@safe-global/safe-deployments@1.37.68`)

| Contract | Address |
|---|---|
| Safe (L1 singleton) | `0x41675C099F32341bf84BFc5382aF534df5C7461a` |
| SafeProxyFactory | `0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67` |
| MultiSendCallOnly | `0x9641d764fc13c8B624c04430C7356C1C7C8102e2` |
| CompatibilityFallbackHandler | `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99` (Treasury only; never on the Operator Safe) |
| SimulateTxAccessor | `0x3d4BA2E0884aa488718476ca2FB8Efc291A46199` |

## Calls used

| Call | Shape | Used for |
|---|---|---|
| `execTransaction(to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signatures)` | Operator Safe: `to` = MultiSendCallOnly, `operation` = 1, gas fields 0. No restriction on `msg.sender`: the signature is the authorization, so any account may submit it and pays its gas. `payable`: ETH sent with the outer transaction stays in the Operator Safe (04 EC-39) | The single operational transaction; the builder payload is `{ to: Operator Safe, value: 0, data: execTransaction calldata }` |
| `getTransactionHash(..., nonce)` | view | Cross-check of the locally computed EIP-712 hash |
| `swapOwner(prevOwner = 0x…01, oldOwner, newOwner)` | `authorized` (self-call) | Rotation, inside the batch |
| `swapOwner(prevOwner, oldOwner, newOwner)` on the Treasury | `authorized` (self-call); `prevOwner` = predecessor of `oldOwner` in the linked list `0x…01 → getOwners()[0] → …`, read after the earlier swaps of the same batch (a swap keeps the position). Reverts: GS203 (new owner 0/sentinel/self), GS204 (new owner already an owner), GS205 (wrong `prevOwner`/`oldOwner`) | Treasury admin rotation, last calls of every admin batch |
| `addOwnerWithThreshold` `0x0d582f13`, `removeOwner` `0xf8dc5dd9`, `swapOwner` `0xe318b52b`, `changeThreshold` `0x694e80c3` | `authorized` | Refused inside admin `calls` (04 EC-30) |
| `getOwners()`, `getThreshold()`, `nonce()`, `getModulesPaginated(0x…01, n)`, `isOwner(a)` | view | State checks |
| `getStorageAt(slot, 1)` / `eth_getStorageAt` | singleton slot 0; guard `keccak256("guard_manager.guard.address")`; handler `keccak256("fallback_manager.handler.address")` | Configuration checks |
| `simulateAndRevert(accessor, simulate(to, value, data, operation))` | always reverts | Pre-signing simulation. It does **not** run the guard (no `execTransaction`): the SDK checks the guard's preconditions itself (01 rules 4/6, Gate 3b) |
| `setGuard(guard)` | `authorized`; requires `guard.supportsInterface(0xe6d7a83a)` (GS300) | Operator Safe only, once, at installation (its own transaction, before the bootstrap rotation) |
| guard hooks | `execTransaction` reads the guard once after the signature check and nonce increment; calls `checkTransaction(…, msg.sender)` before and `checkAfterExecution(txHash, success)` after execution on that same address; a revert in either reverts everything. Module transactions are not guarded | Rotation guard (03 `key-rotation-guard.md`) |

## EIP-712

Domain `EIP712Domain(uint256 chainId, address verifyingContract)`; `SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)`. Signature for a 1-of-1: `r‖s‖v`, v ∈ {27, 28}.

## Events (all `indexed` as listed)

`ExecutionSuccess(bytes32 indexed txHash, uint256 payment)`, `ExecutionFailure(bytes32 indexed txHash, uint256 payment)`, `AddedOwner(address indexed owner)`, `RemovedOwner(address indexed owner)`, `ChangedThreshold(uint256)`, `EnabledModule(address indexed)`, `DisabledModule(address indexed)`, `ChangedGuard(address indexed)`, `ChangedFallbackHandler(address indexed)`, `ExecutionFromModuleSuccess(address indexed module)`, `ExecutionFromModuleFailure(address indexed module)`.

## Quirks (verified)

| Quirk | Consequence | Test |
|---|---|---|
| With safeTxGas = gasPrice = 0, an inner failure reverts `"GS013"` and the nonce is **not** consumed | Atomic; but the signed transaction **remains valid** until its nonce is consumed | `Atomicity.t.sol::test_revertedSignedTxStaysLive_untilNonceConsumed` |
| With safeTxGas ≠ 0, an inner failure emits `ExecutionFailure`, consumes the nonce, returns false, and the outer receipt succeeds | Never build such transactions; verify `ExecutionSuccess(safeTxHash)` | `test_safeTxGasNonZero_receiptSuccessButSafeFailure` |
| MultiSendCallOnly v1.4.1 reverts with `revert(0, 0)` | Inner reasons are lost; obtain them from Roles directly | `Validation.t.sol::test_unsignedSimulationRevealsInnerReason` |
| `simulateAndRevert` revert data is raw words `success ‖ returndatasize ‖ returndata`, not ABI-encoded | Decode manually; accessor returns `(uint256 estimate, bool success, bytes returnData)` | same |
| Signatures recovering to a non-owner revert `"GS026"` | Retired keys and replays fail | `Authorization.t.sol` |
| A Safe with a fallback handler answers EIP-1271 for its owners | Zodiac signed-module-tx path (see Roles contract) | `Adversarial.t.sol::test_fallbackHandlerOpensSignedModuleTxPath` |
