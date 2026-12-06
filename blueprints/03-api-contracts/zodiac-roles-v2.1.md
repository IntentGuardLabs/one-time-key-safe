# 03 — On-chain Contract: Zodiac Roles Modifier v2.1.0

## Changelog
- 2026-12-05: Initial version; behaviour verified by `foundry/test/*`.

## Deployments (Ethereum mainnet)

| Contract | Address | Verification |
|---|---|---|
| Roles mastercopy v2.1.0 | `0x9646fDAD06d3e24444381f44362a3B0eB343D337` | solc 0.8.21 recompile of the deployed compiler input: byte-identical except CBOR metadata; Sourcify exact match |
| Integrity (linked library) | `0x6a6Af4b16458Bc39817e4019fB02BD3b26d41049` | byte-identical recompile |
| Packer (linked library) | `0x61C5B1bE435391fDd7BC6703F3740C0d11728a8C` | byte-identical recompile |
| ModuleProxyFactory | `0x000000000000aDdB49795b0f9bA5BC298cDda236` | equals init code in `@gnosis-guild/zodiac-core@4.3.1` |
| ERC-2470 SingletonFactory (used by Roles `WriteOnce`) | `0xce0042B868300000d44A59004Da54A005ffdcf9f` | equals EIP-2470 keyless deployment |

Roles **V3** (main branch since Oct 2026, BUSL-1.1) has no published mainnet mastercopy at the time of writing; this project targets V2.1 (LGPL-3.0). `zodiac-roles-sdk@3.4.8` is the last SDK line that encodes V2.1 permissions offline; v4 applies configuration through the hosted Zodiac API.

## Setup

`ModuleProxyFactory.deployModule(mastercopy, setUp(abi.encode(owner, avatar, target)), saltNonce)` with owner = avatar = target = Treasury Safe. Treasury then `enableModule(roles)`.

## Calls used

| Call | Caller | Notes |
|---|---|---|
| `execTransactionWithRole(to, value, data, operation, roleKey, shouldRevert)` | Operator Safe (role member) | SDK: operation 0, shouldRevert true |
| `assignRoles(member, roleKeys[], memberOf[])` | Treasury (owner) | Also **enables the member as a Roles module** if not already |
| `scopeTarget`, `scopeFunction(roleKey, target, selector, ConditionFlat[], ExecutionOptions)`, `allowTarget`, `allowFunction`, `setAllowance`, `setTransactionUnwrapper`, `setDefaultRole`, `disableModule`, `enableModule` | Treasury (owner) | Configuration; never targets of the policy |
| `owner()`, `avatar()`, `target()`, `isModuleEnabled(a)` | view | Configuration checks |

Membership has no public getter: `roles` is storage slot 4 (`mapping(bytes32 => Role)`), `Role.members` is the struct's first field, so `members[member]` lives at `keccak256(member ‖ keccak256(roleKey ‖ 4))`.

## Errors

`NoMembership()`, `ConditionViolation(uint8 status, bytes32 info)` (status enum in `foundry/test/interfaces/IRoles.sol`), `ModuleTransactionFailed()`, `NotAuthorized(address)`, `OwnableUnauthorizedAccount(address)`, `FunctionSignatureTooShort()`, `MalformedMultiEntrypoint()`.

## Config events (any after the baseline ⇒ configuration drift)

`AssignRoles`, `AllowTarget`, `RevokeTarget`, `ScopeTarget`, `AllowFunction`, `RevokeFunction`, `ScopeFunction`, `SetAllowance`, `SetUnwrapAdapter`, `SetDefaultRole`, `EnabledModule`, `DisabledModule`, `OwnershipTransferred`, `AvatarSet`, `TargetSet`.

## Quirk: signed module transactions

`moduleOnly` also accepts calldata with an appended signature from a module (EIP-712 ECDSA, or EIP-1271 with `v = 0`), relayed by anyone, replay-protected per hash. For a Safe member, EIP-1271 is answered by its fallback handler: with `CompatibilityFallbackHandler`, the Operator Safe's current owner could authorize Roles calls **without an Operator Safe transaction, hence without rotation**. The Operator Safe must have **no fallback handler**; the SDK verifies this before every operation.
