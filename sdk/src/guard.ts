/**
 * KeyRotationGuard: the one contract this architecture adds (blueprints/03-api-contracts/key-rotation-guard.md).
 * A Safe v1.4.1 transaction guard on the Operator Safe only: no Operator Safe transaction executes unless it is signed
 * (ECDSA) by the sole owner, changes the Safe's configuration only through one swapOwner of that signer, and replaces
 * the signer with a code-less owner the Safe never had. Deployed once per chain through the ERC-2470 factory (CREATE2,
 * salt 0), so its address follows from its creation code.
 */
import { getContractAddress, parseAbi, zeroHash, type Address, type Hex, type PublicClient } from "viem";
import { ERC2470_SINGLETON_FACTORY } from "./canonical.js";
import { GUARD_CREATION_CODE, GUARD_RUNTIME_CODE_HASH } from "./guard-artifact.js";

export const rotationGuardAbi = parseAbi([
  "function isUsed(address safe, address owner) view returns (bool)",
  "function MULTI_SEND_CALL_ONLY() view returns (address)",
  "function supportsInterface(bytes4 interfaceId) view returns (bool)",
  "error NestedExecution()",
  "error DelegateCallNotAllowed(address to)",
  "error RefundFieldsNotZero()",
  "error NotSingleOwner()",
  "error NoPrecheck()",
  "error ExecutionFailed()",
  "error ThresholdNotOne()",
  "error OwnerNotRotated()",
  "error OwnerReused(address owner)",
  "error GuardChanged()",
  "error ModuleEnabled()",
  "error FallbackHandlerSet()",
  "error SignatureNotEcdsa()",
  "error SignerNotOwner(address recovered)",
  "error MalformedBatch()",
  "error SelfCallNotAllowed(bytes4 selector)",
  "error MultipleRotations()",
  "error RotationOfNonSigner()",
  "error CallToGuard()",
  "error SuccessorHasCode(address owner)",
]);

export const singletonFactoryAbi = parseAbi(["function deploy(bytes initCode, bytes32 salt) returns (address createdContract)"]);

export const ROTATION_GUARD: { address: Address; creationCode: Hex; runtimeCodeHash: Hex; salt: Hex; factory: Address } = {
  address: getContractAddress({ opcode: "CREATE2", from: ERC2470_SINGLETON_FACTORY.address, salt: zeroHash, bytecode: GUARD_CREATION_CODE }),
  creationCode: GUARD_CREATION_CODE,
  runtimeCodeHash: GUARD_RUNTIME_CODE_HASH,
  salt: zeroHash,
  factory: ERC2470_SINGLETON_FACTORY.address,
};

/** True once `owner` has authorized an executed transaction of `safe` under the guard (04 EC-52). */
export function isUsedByGuard(client: PublicClient, guard: Address, safe: Address, owner: Address): Promise<boolean> {
  return client.readContract({ address: guard, abi: rotationGuardAbi, functionName: "isUsed", args: [safe, owner] });
}
