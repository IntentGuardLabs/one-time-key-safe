/** File-based StateStore (blueprints/05-database-schema.md). One directory per (chainId, operatorSafe). */
import { mkdir, open, readFile, unlink } from "node:fs/promises";
import { hostname } from "node:os";
import { join } from "node:path";
import { getAddress } from "viem";
import { writeFileDurable } from "../durable.js";
import { SafeOneTimeKeyError } from "../errors.js";
import type { KeyContext, StateStore, StoreState } from "../types.js";

const BIGINT_PREFIX = "n:";

export function serialize(state: StoreState): string {
  return JSON.stringify(state, (_, v) => (typeof v === "bigint" ? `${BIGINT_PREFIX}${v.toString()}` : v), 1);
}

export function deserialize(text: string): StoreState {
  return JSON.parse(text, (_, v) =>
    typeof v === "string" && v.startsWith(BIGINT_PREFIX) && /^n:-?\d+$/.test(v) ? BigInt(v.slice(2)) : v,
  ) as StoreState;
}

export function emptyState(scope: KeyContext): StoreState {
  return { version: 1, scope: { chainId: scope.chainId, operatorSafe: getAddress(scope.operatorSafe) }, keys: {}, operations: [] };
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

export class FileStateStore implements StateStore {
  readonly file: string;
  readonly lockFile: string;
  private chain: Promise<unknown> = Promise.resolve();

  constructor(
    readonly dir: string,
    readonly scope: KeyContext,
  ) {
    this.file = join(dir, "state.json");
    this.lockFile = join(dir, "state.lock");
  }

  async read(): Promise<StoreState> {
    let state: StoreState;
    try {
      state = deserialize(await readFile(this.file, "utf8"));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return emptyState(this.scope);
      throw e;
    }
    if (state.scope.chainId !== this.scope.chainId || getAddress(state.scope.operatorSafe) !== getAddress(this.scope.operatorSafe)) {
      throw new SafeOneTimeKeyError("CONFIG_INVALID", `state file ${this.file} belongs to another scope`, { scope: state.scope });
    }
    return state;
  }

  update<T>(mutator: (state: StoreState) => T): Promise<T> {
    const run = async () => {
      const state = await this.read();
      const result = mutator(state);
      await writeFileDurable(this.file, serialize(state), 0o600);
      return result;
    };
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => undefined);
    return next;
  }

  async lock(holder: string): Promise<() => Promise<void>> {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await writeLock(this.lockFile, JSON.stringify({ pid: process.pid, host: hostname(), holder, at: new Date().toISOString() }));
        return async () => {
          await unlink(this.lockFile).catch(() => undefined);
        };
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
        let info: { pid?: number; host?: string; holder?: string } = {};
        try {
          info = JSON.parse(await readFile(this.lockFile, "utf8"));
        } catch {
          /* unreadable lock: treat as held */
        }
        // EC-27: a lock left by a dead process on this host is stale
        if (attempt === 0 && info.host === hostname() && typeof info.pid === "number" && !processAlive(info.pid)) {
          await unlink(this.lockFile).catch(() => undefined);
          continue;
        }
        throw new SafeOneTimeKeyError("LOCKED", `operator ${this.scope.operatorSafe} is locked by ${info.holder ?? "?"} (pid ${info.pid ?? "?"})`, info);
      }
    }
    throw new SafeOneTimeKeyError("LOCKED", "could not acquire lock");
  }
}

async function writeLock(path: string, content: string): Promise<void> {
  const fd = await open(path, "wx", 0o600);
  try {
    await fd.writeFile(content);
    await fd.sync();
  } finally {
    await fd.close();
  }
}
