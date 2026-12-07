/**
 * Custody of signed payloads (blueprints/01 rule 9, 02 "PayloadVault"). A signed payload is a bearer authorization:
 * the SDK stores it only sealed, bound to its record by the AAD, and never logs it.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { getAddress, hexToBytes, isHex, type Address, type Hex } from "viem";
import type { PayloadVault, SealedPayload } from "./types.js";

/** AES-256-GCM with a 32-byte key (secret manager, KMS data key). `sealed` = base64(iv ‖ tag ‖ ciphertext). */
export class AesGcmPayloadVault implements PayloadVault {
  private readonly key: Buffer;

  constructor(
    key: Hex | Uint8Array,
    readonly id = "aes-256-gcm",
  ) {
    const bytes = typeof key === "string" ? hexToBytes(key) : key;
    if (bytes.length !== 32) throw new Error("AesGcmPayloadVault needs a 32-byte key");
    this.key = Buffer.from(bytes);
  }

  /** Development: key derived from a passphrase (scrypt, N = 2^15). */
  static fromPassphrase(passphrase: string, salt: string, id?: string): AesGcmPayloadVault {
    if (!passphrase) throw new Error("passphrase required");
    return new AesGcmPayloadVault(scryptSync(passphrase, `safe-one-time-key-payload-vault|${salt}`, 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }), id);
  }

  async seal(plaintext: Hex, aad: string): Promise<SealedPayload> {
    if (!isHex(plaintext)) throw new Error("seal: hex expected");
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.key, iv);
    c.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([c.update(Buffer.from(plaintext.slice(2), "hex")), c.final()]);
    return { vault: this.id, sealed: Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64") };
  }

  async open(sealed: SealedPayload, aad: string): Promise<Hex> {
    if (sealed.vault !== this.id) throw new Error(`payload sealed by vault ${sealed.vault}, this is ${this.id}`);
    const raw = Buffer.from(sealed.sealed, "base64");
    const d = createDecipheriv("aes-256-gcm", this.key, raw.subarray(0, 12));
    d.setAAD(Buffer.from(aad));
    d.setAuthTag(raw.subarray(12, 28));
    return `0x${Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString("hex")}`;
  }
}

/** AAD of an operator payload. */
export function operatorPayloadAad(chainId: number, operatorSafe: Address, operationId: string, safeTxHash: Hex): string {
  return `op|${chainId}|${getAddress(operatorSafe)}|${operationId}|${safeTxHash.toLowerCase()}`;
}

/** AAD of an administrative payload. */
export function adminPayloadAad(chainId: number, treasurySafe: Address, safeTxHash: Hex): string {
  return `admin|${chainId}|${getAddress(treasurySafe)}|${safeTxHash.toLowerCase()}`;
}

// ------------------------------------------------------------------ redaction (04 EC-45)

/** A signature is 65 bytes (130 hex digits); a signed payload is longer. Addresses and hashes are shorter. */
const LONG_HEX = /(?:0x)?[0-9a-fA-F]{130,}/g;

export function redact(text: string): string {
  return text.replace(LONG_HEX, (m) => `[redacted ${Math.floor((m.startsWith("0x") ? m.length - 2 : m.length) / 2)} bytes]`);
}

/** Deep copy with every string redacted (bigints and other primitives unchanged). */
export function redactDeep<T>(value: T, depth = 0): T {
  if (typeof value === "string") return redact(value) as T;
  if (depth > 8 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, depth + 1)) as T;
  if (value instanceof Error) return redact(value.message) as T;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) out[k] = redactDeep(v, depth + 1);
  return out as T;
}
