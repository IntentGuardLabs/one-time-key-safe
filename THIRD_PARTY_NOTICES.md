# Third-party notices

The code and documentation written for this project are MIT-licensed ([LICENSE](LICENSE)). The following material is redistributed unmodified under its own license and is **not** covered by the MIT license.

| Path | Contents | License | Source |
|---|---|---|---|
| `foundry/canonical/roles-v2.1.0-compiler-inputs.json` | Solidity compiler inputs of Zodiac Roles v2.1.0 (38 files LGPL-3.0-only, 6 MIT, as declared in each file's SPDX header) | LGPL-3.0-only / MIT | [gnosisguild/zodiac-modifier-roles](https://github.com/gnosisguild/zodiac-modifier-roles), commit `3a429ab9` |
| `foundry/canonical/mainnet.json` | Runtime bytecode of the canonical Ethereum mainnet deployments of Safe v1.4.1 (singleton, proxy factory, MultiSendCallOnly, CompatibilityFallbackHandler, SimulateTxAccessor), Zodiac Roles v2.1.0 (mastercopy and libraries), ModuleProxyFactory and the ERC-2470 SingletonFactory, as read from mainnet | Safe contracts: LGPL-3.0-only; Zodiac: LGPL-3.0-only; ERC-2470 factory: CC0 (EIP) | [safe-global/safe-smart-account](https://github.com/safe-global/safe-smart-account), Zodiac, [EIP-2470](https://eips.ethereum.org/EIPS/eip-2470) |
| `foundry/lib/forge-std` (git submodule, not vendored) | Foundry standard library | MIT OR Apache-2.0 | [foundry-rs/forge-std](https://github.com/foundry-rs/forge-std) |

Package dependencies are installed by the package managers, not vendored. Runtime dependencies of the SDK (`sdk/package.json`):

| Package | License |
|---|---|
| `viem` | MIT |
| `@safe-global/safe-deployments` | MIT |
| `zodiac-roles-sdk` (and its dependency `zodiac-roles-deployments`) | LGPL-3.0-or-later |

The SDK uses `zodiac-roles-sdk` as an unmodified library dependency. Anyone who bundles the SDK into a distributed artifact should comply with the LGPL for that library. All other transitive runtime dependencies are MIT, ISC, BSD, Apache-2.0 or 0BSD (`pnpm licenses list --prod`). Research dependencies (`research/01-key-exposure-baseline/requirements.txt`) are MIT, Apache-2.0, BSD and PSF-based (matplotlib).
