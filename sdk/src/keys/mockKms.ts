/**
 * Mock institutional KMS/HSM and its adapter.
 *
 * `MockHsm` models what real providers typically expose: keys are created and held inside the device and never
 * exported; `sign` returns a DER-encoded ECDSA signature over a raw digest, with no recovery id and, here, a
 * randomly high or low `s`. `MockKmsKeyManager` is the adapter: it converts provider output into the Ethereum
 * form the Safe expects (low-s, v ∈ {27, 28}, proven by recovery). Real adapters (AWS KMS ECC_SECG_P256K1,
 * Google Cloud KMS EC_SIGN_SECP256K1_SHA256, Azure Key Vault P-256K, HSMs, custody APIs) follow the same shape,
 * but differ in key creation latency, idempotency, audit and deletion semantics (scheduled deletion windows).
 */
import { randomUUID } from "node:crypto";
import { getAddress, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAddress, sign } from "viem/accounts";
import { encodeDer, SECP256K1_N, toEthereumSignature } from "../signature.js";
import type { KeyContext, KeyManager, KeyReference } from "../types.js";

export interface HsmFaults {
  /** Every call throws (provider outage). */
  unavailable?: boolean;
  /** Only signing throws. */
  signingUnavailable?: boolean;
  latencyMs?: number;
}

export class MockHsm {
  readonly faults: HsmFaults = {};
  // Key material lives only inside this closure-held map; nothing exposes it.
  readonly #keys = new Map<string, { pk: Hex; destroyed: boolean; label: string }>();

  private async gate(signing = false): Promise<void> {
    if (this.faults.latencyMs) await new Promise((r) => setTimeout(r, this.faults.latencyMs));
    if (this.faults.unavailable || (signing && this.faults.signingUnavailable)) throw new Error("HSM unavailable");
  }

  async createKey(label: string): Promise<{ handle: string; address: Address }> {
    await this.gate();
    const handle = `hsm-${randomUUID()}`;
    const pk = generatePrivateKey();
    this.#keys.set(handle, { pk, destroyed: false, label });
    return { handle, address: privateKeyToAddress(pk) };
  }

  async publicAddress(handle: string): Promise<Address> {
    await this.gate();
    const k = this.#keys.get(handle);
    if (!k) throw new Error("unknown key handle");
    return privateKeyToAddress(k.pk);
  }

  /** DER(r, s), s randomly high or low, no recovery id. */
  async sign(handle: string, digest: Hex): Promise<Uint8Array> {
    await this.gate(true);
    const k = this.#keys.get(handle);
    if (!k || k.destroyed) throw new Error("key destroyed or unknown");
    const sig = await sign({ hash: digest, privateKey: k.pk });
    let s = BigInt(sig.s);
    if (Math.random() < 0.5) s = SECP256K1_N - s; // providers do not normalize
    return encodeDer(BigInt(sig.r), s);
  }

  async destroy(handle: string): Promise<void> {
    await this.gate();
    const k = this.#keys.get(handle);
    if (k) {
      k.destroyed = true;
      k.pk = "0x" as Hex;
    }
  }

  /** Test helper: how many live (non-destroyed) keys the device holds. */
  liveKeyCount(): number {
    return [...this.#keys.values()].filter((k) => !k.destroyed).length;
  }
}

export class MockKmsKeyManager implements KeyManager {
  private readonly meta = new Map<string, { handle: string; address: Address; scope: string }>();

  constructor(readonly hsm: MockHsm = new MockHsm()) {}

  async generateKey(ctx: KeyContext): Promise<KeyReference> {
    const scope = `${ctx.chainId}:${getAddress(ctx.operatorSafe)}`;
    const { handle, address } = await this.hsm.createKey(scope);
    const keyId = `kms:${scope}:${handle}`;
    this.meta.set(keyId, { handle, address, scope });
    return { keyId, address };
  }

  private entry(keyId: string) {
    const m = this.meta.get(keyId);
    if (!m) throw new Error(`unknown key ${keyId}`);
    return m;
  }

  async getAddress(keyId: string): Promise<Address> {
    return this.hsm.publicAddress(this.entry(keyId).handle);
  }

  async signDigest(keyId: string, digest: Hex): Promise<Hex> {
    const m = this.entry(keyId);
    const der = await this.hsm.sign(m.handle, digest);
    return toEthereumSignature(digest, der, m.address);
  }

  async retireKey(keyId: string): Promise<void> {
    const m = this.meta.get(keyId);
    if (m) await this.hsm.destroy(m.handle);
  }
}
