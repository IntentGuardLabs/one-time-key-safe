/**
 * Normalize signatures from heterogeneous providers (KMS/HSM: DER encoding, high-s, no recovery id) into the
 * 65-byte r‖s‖v form Safe expects, and prove they recover to the expected address.
 */
import { getAddress, hexToBytes, isHex, recoverAddress, serializeSignature, toHex, type Address, type Hex } from "viem";

export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HALF_N = SECP256K1_N / 2n;

/** Parse a DER `SEQUENCE { INTEGER r, INTEGER s }`. */
export function parseDer(der: Uint8Array): { r: bigint; s: bigint } {
  let i = 0;
  const expect = (b: number) => {
    if (der[i++] !== b) throw new Error("invalid DER signature");
  };
  const len = () => {
    let l = der[i++]!;
    if (l & 0x80) {
      const n = l & 0x7f;
      l = 0;
      for (let k = 0; k < n; k++) l = (l << 8) | der[i++]!;
    }
    return l;
  };
  const int = () => {
    expect(0x02);
    const l = len();
    const v = der.slice(i, i + l);
    i += l;
    return BigInt(toHex(v));
  };
  expect(0x30);
  const total = len();
  if (total + i !== der.length) throw new Error("invalid DER length");
  const r = int();
  const s = int();
  return { r, s };
}

export function encodeDer(r: bigint, s: bigint): Uint8Array {
  const int = (x: bigint) => {
    let b = hexToBytes(toHex(x));
    if (b[0]! & 0x80) b = new Uint8Array([0, ...b]);
    return [0x02, b.length, ...b];
  };
  const body = [...int(r), ...int(s)];
  return new Uint8Array([0x30, body.length, ...body]);
}

/**
 * Accepts 65-byte r‖s‖v (v ∈ {0,1,27,28}), 64-byte r‖s, or DER. Returns low-s r‖s‖v with v ∈ {27,28} that recovers
 * to `expected` for `digest`; throws otherwise.
 */
export async function toEthereumSignature(digest: Hex, raw: Hex | Uint8Array, expected: Address): Promise<Hex> {
  const bytes = typeof raw === "string" ? hexToBytes(raw) : raw;
  let r: bigint;
  let s: bigint;
  if (bytes.length === 65 || bytes.length === 64) {
    r = BigInt(toHex(bytes.slice(0, 32)));
    s = BigInt(toHex(bytes.slice(32, 64)));
  } else if (bytes[0] === 0x30) {
    ({ r, s } = parseDer(bytes));
  } else {
    throw new Error(`unrecognized signature encoding (${bytes.length} bytes)`);
  }
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s >= SECP256K1_N) throw new Error("signature out of range");
  if (s > HALF_N) s = SECP256K1_N - s; // EIP-2: low-s only
  for (const yParity of [0, 1] as const) {
    const sig = serializeSignature({ r: toHex(r, { size: 32 }), s: toHex(s, { size: 32 }), yParity });
    const who = await recoverAddress({ hash: digest, signature: sig });
    if (getAddress(who) === getAddress(expected)) return sig;
  }
  throw new Error(`signature does not recover to ${expected}`);
}

export function isDigest(h: string): h is Hex {
  return isHex(h) && h.length === 66;
}
