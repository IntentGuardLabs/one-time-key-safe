/**
 * Local development key store. Each key is one file, encrypted with scrypt + AES-256-GCM, mode 0600, written
 * durably before generateKey resolves. Retirement shreds the file and records a tombstone.
 *
 * DEVELOPMENT ONLY: key material passes through process memory as JS strings (not zeroizable), and file
 * shredding does not guarantee erasure on SSD / copy-on-write filesystems. Use an HSM/KMS adapter in production.
 */
import { createCipheriv, createDecipheriv, randomBytes, randomUUID, scrypt as scryptCb, type ScryptOptions } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { getAddress, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAddress, sign } from "viem/accounts";
import { serializeSignature } from "viem";
import { shredFile, writeFileDurable } from "../durable.js";
import type { KeyContext, KeyManager, KeyReference } from "../types.js";

function scrypt(password: string, salt: Buffer, keylen: number, opts: ScryptOptions): Promise<Buffer> {
  return new Promise((res, rej) => scryptCb(password, salt, keylen, opts, (e, k) => (e ? rej(e) : res(k))));
}

interface KeyFile {
  keyId: string;
  address: Address;
  chainId: number;
  operatorSafe: Address;
  createdAt: string;
  kdf: "scrypt";
  kdfParams: { N: number; r: number; p: number; salt: string };
  cipher: "aes-256-gcm";
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface LocalDevKeyManagerOptions {
  dir: string;
  passphrase: string;
  /** scrypt cost; default 2^15. Tests may lower it. */
  scryptN?: number;
}

export class LocalDevKeyManager implements KeyManager {
  private readonly N: number;

  constructor(private readonly opts: LocalDevKeyManagerOptions) {
    if (!opts.passphrase) throw new Error("LocalDevKeyManager requires a passphrase");
    this.N = opts.scryptN ?? 2 ** 15;
  }

  private scopeDir(ctx: KeyContext): string {
    return join(this.opts.dir, `${ctx.chainId}-${getAddress(ctx.operatorSafe).toLowerCase()}`);
  }

  private pathOf(keyId: string): { dir: string; file: string } {
    const [chainId, safe] = keyId.split(":");
    if (!chainId || !safe) throw new Error(`malformed keyId ${keyId}`);
    const dir = join(this.opts.dir, `${chainId}-${safe}`);
    return { dir, file: join(dir, `${keyId.replaceAll(":", "_")}.json`) };
  }

  async generateKey(ctx: KeyContext): Promise<KeyReference> {
    const keyId = `${ctx.chainId}:${getAddress(ctx.operatorSafe).toLowerCase()}:${randomUUID()}`;
    const pk = generatePrivateKey();
    const address = privateKeyToAddress(pk);
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const kdfParams = { N: this.N, r: 8, p: 1 };
    const key = await scrypt(this.opts.passphrase, salt, 32, { ...kdfParams, maxmem: 256 * this.N * 8 });
    const c = createCipheriv("aes-256-gcm", key, iv);
    c.setAAD(Buffer.from(`${keyId}|${address}`));
    const ciphertext = Buffer.concat([c.update(Buffer.from(pk.slice(2), "hex")), c.final()]);
    const file: KeyFile = {
      keyId,
      address,
      chainId: ctx.chainId,
      operatorSafe: getAddress(ctx.operatorSafe),
      createdAt: new Date().toISOString(),
      kdf: "scrypt",
      kdfParams: { ...kdfParams, salt: salt.toString("hex") },
      cipher: "aes-256-gcm",
      iv: iv.toString("hex"),
      tag: c.getAuthTag().toString("hex"),
      ciphertext: ciphertext.toString("hex"),
    };
    await writeFileDurable(this.pathOf(keyId).file, JSON.stringify(file, null, 1), 0o600);
    // read-back check: persisted and decryptable before anyone relies on this key
    const back = await this.decrypt(keyId);
    if (privateKeyToAddress(back) !== address) throw new Error("key store read-back mismatch");
    return { keyId, address };
  }

  private async readKeyFile(keyId: string): Promise<KeyFile> {
    if (await this.isRetired(keyId)) throw new Error(`key ${keyId} is retired`);
    return JSON.parse(await readFile(this.pathOf(keyId).file, "utf8")) as KeyFile;
  }

  private async decrypt(keyId: string): Promise<Hex> {
    const f = await this.readKeyFile(keyId);
    const { N, r, p, salt } = f.kdfParams;
    const key = await scrypt(this.opts.passphrase, Buffer.from(salt, "hex"), 32, { N, r, p, maxmem: 256 * N * 8 });
    const d = createDecipheriv("aes-256-gcm", key, Buffer.from(f.iv, "hex"));
    d.setAAD(Buffer.from(`${f.keyId}|${f.address}`));
    d.setAuthTag(Buffer.from(f.tag, "hex"));
    const pk = Buffer.concat([d.update(Buffer.from(f.ciphertext, "hex")), d.final()]);
    return `0x${pk.toString("hex")}`;
  }

  async getAddress(keyId: string): Promise<Address> {
    return getAddress((await this.readKeyFile(keyId)).address);
  }

  async signDigest(keyId: string, digest: Hex): Promise<Hex> {
    const pk = await this.decrypt(keyId);
    return serializeSignature(await sign({ hash: digest, privateKey: pk }));
  }

  async retireKey(keyId: string): Promise<void> {
    const { dir, file } = this.pathOf(keyId);
    const tombstones = await this.tombstones(dir);
    if (!tombstones[keyId]) {
      let address: string | undefined;
      try {
        address = (JSON.parse(await readFile(file, "utf8")) as KeyFile).address;
      } catch {
        /* file already gone */
      }
      tombstones[keyId] = { address, retiredAt: new Date().toISOString() };
      await writeFileDurable(join(dir, "retired.json"), JSON.stringify(tombstones, null, 1), 0o600);
    }
    await shredFile(file);
  }

  private async tombstones(dir: string): Promise<Record<string, { address?: string; retiredAt: string }>> {
    try {
      return JSON.parse(await readFile(join(dir, "retired.json"), "utf8"));
    } catch {
      return {};
    }
  }

  async isRetired(keyId: string): Promise<boolean> {
    return Boolean((await this.tombstones(this.pathOf(keyId).dir))[keyId]);
  }
}
