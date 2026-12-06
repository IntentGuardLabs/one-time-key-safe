/**
 * Canonical, audited contracts this SDK builds on. Nothing here is deployed by us.
 *
 * Safe v1.4.1 expectations are read from the pinned `@safe-global/safe-deployments` package (address + codeHash).
 * Zodiac expectations are pinned below; provenance and the reproducible check are in docs/VALIDATION.md:
 *   - Roles V2.1 mastercopy + linked libraries: runtime bytecode recompiled from the deployed compiler input
 *     (foundry/canonical/roles-v2.1.0-compiler-inputs.json, solc 0.8.21) is byte-identical to mainnet except the
 *     CBOR metadata hash; Sourcify reports an exact (creation + runtime) match for the mastercopy.
 *   - ModuleProxyFactory: runtime bytecode equals the init code published in @gnosis-guild/zodiac-core@4.3.1.
 */
import {
  getCompatibilityFallbackHandlerDeployments,
  getMultiSendCallOnlyDeployments,
  getProxyFactoryDeployments,
  getSafeSingletonDeployments,
  getSimulateTxAccessorDeployments,
  type SingletonDeploymentV2,
} from "@safe-global/safe-deployments";
import { getAddress, type Address, type Hex } from "viem";

export const SAFE_VERSION = "1.4.1" as const;

export interface CanonicalContract {
  name: string;
  address: Address;
  codeHash: Hex;
  provenance: string;
}

function fromSafeDeployments(name: string, d: SingletonDeploymentV2 | undefined): CanonicalContract {
  if (!d) throw new Error(`safe-deployments has no ${name} v${SAFE_VERSION}`);
  const canonical = d.deployments.canonical;
  if (!canonical) throw new Error(`safe-deployments has no canonical ${name} v${SAFE_VERSION}`);
  return {
    name,
    address: getAddress(canonical.address),
    codeHash: canonical.codeHash as Hex,
    provenance: `@safe-global/safe-deployments v${SAFE_VERSION} ${d.contractName} (canonical)`,
  };
}

const filter = { version: SAFE_VERSION, network: "1", released: true };

export const SAFE_SINGLETON = fromSafeDeployments("Safe", getSafeSingletonDeployments(filter));
export const SAFE_PROXY_FACTORY = fromSafeDeployments("SafeProxyFactory", getProxyFactoryDeployments(filter));
export const MULTI_SEND_CALL_ONLY = fromSafeDeployments("MultiSendCallOnly", getMultiSendCallOnlyDeployments(filter));
export const COMPATIBILITY_FALLBACK_HANDLER = fromSafeDeployments(
  "CompatibilityFallbackHandler",
  getCompatibilityFallbackHandlerDeployments(filter),
);
export const SIMULATE_TX_ACCESSOR = fromSafeDeployments("SimulateTxAccessor", getSimulateTxAccessorDeployments(filter));

export const ROLES_V2_MASTERCOPY: CanonicalContract = {
  name: "Roles",
  address: "0x9646fDAD06d3e24444381f44362a3B0eB343D337",
  codeHash: "0x87911cbc6aa0496e6bcb07dab2462b9c76daea130dede6dcc57d0adf307fa7ec",
  provenance: "zodiac-modifier-roles v2.1.0 mastercopy (solc 0.8.21 recompile + Sourcify exact match)",
};
export const ROLES_V2_INTEGRITY: CanonicalContract = {
  name: "Integrity",
  address: "0x6a6Af4b16458Bc39817e4019fB02BD3b26d41049",
  codeHash: "0xee8ec55ea4ac609a3fc768eccf3f0479631454fe0a802e4a4b8132102d10d495",
  provenance: "zodiac-modifier-roles v2.1.0 linked library (solc 0.8.21 recompile, byte-identical)",
};
export const ROLES_V2_PACKER: CanonicalContract = {
  name: "Packer",
  address: "0x61C5B1bE435391fDd7BC6703F3740C0d11728a8C",
  codeHash: "0xd22ba4e0e51926cd6562bcb9709899789662a165e2ef7669e9a16602313f087d",
  provenance: "zodiac-modifier-roles v2.1.0 linked library (solc 0.8.21 recompile, byte-identical)",
};
export const MODULE_PROXY_FACTORY: CanonicalContract = {
  name: "ModuleProxyFactory",
  address: "0x000000000000aDdB49795b0f9bA5BC298cDda236",
  codeHash: "0x01623cbcf010a1c326230f1b2d5f48a66b440232ee49096102bc84967dc5f21e",
  provenance: "@gnosis-guild/zodiac-core@4.3.1 factory/proxyFactory.js init code (runtime part)",
};

/** Roles' WriteOnce library stores condition buffers as contract code through the EIP-2470 singleton factory. */
export const ERC2470_SINGLETON_FACTORY: CanonicalContract = {
  name: "ERC2470SingletonFactory",
  address: "0xce0042B868300000d44A59004Da54A005ffdcf9f",
  codeHash: "0xc4d5542b53a8b779595a20a8ddd60e58a6c49d3c3decc2df83ced1c69c8ca807",
  provenance: "EIP-2470 keyless deployment transaction (runtime part), as published in @gnosis-guild/zodiac-core@4.3.1",
};

/** Everything the architecture executes through. Order is the snapshot order. */
export const CANONICAL_CONTRACTS: readonly CanonicalContract[] = [
  SAFE_SINGLETON,
  SAFE_PROXY_FACTORY,
  MULTI_SEND_CALL_ONLY,
  COMPATIBILITY_FALLBACK_HANDLER,
  SIMULATE_TX_ACCESSOR,
  ROLES_V2_MASTERCOPY,
  ROLES_V2_INTEGRITY,
  ROLES_V2_PACKER,
  MODULE_PROXY_FACTORY,
  ERC2470_SINGLETON_FACTORY,
];

/** Runtime code of every proxy created by SafeProxyFactory v1.4.1 (verified by the Foundry fork test). */
export const SAFE_PROXY_RUNTIME_CODEHASH: Hex = "0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c";

/** EIP-1167 minimal proxy runtime code for a Roles proxy created by ModuleProxyFactory. */
export function eip1167Code(implementation: Address): Hex {
  return `0x363d3d373d3d3d363d73${implementation.slice(2).toLowerCase()}5af43d82803e903d91602b57fd5bf3`;
}

/** Roles V2.1 storage: `mapping(bytes32 => Role) roles` is slot 4; `Role.members` is the struct's first member. */
export const ROLES_V2_ROLES_SLOT = 4n;

export const SENTINEL: Address = "0x0000000000000000000000000000000000000001";
/** Safe storage slots (v1.3.0+). */
export const SAFE_SLOTS = {
  singleton: 0n,
  /** keccak256("guard_manager.guard.address") */
  guard: 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8n,
  /** keccak256("fallback_manager.handler.address") */
  fallbackHandler: 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5n,
} as const;
