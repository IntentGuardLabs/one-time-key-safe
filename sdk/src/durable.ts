/** write(tmp) → fsync(tmp) → rename → fsync(dir). The write is durable when the promise resolves. */
import { randomBytes } from "node:crypto";
import { mkdir, open, rename, stat, unlink } from "node:fs/promises";
import { dirname, join } from "node:path";

async function fsyncDir(dir: string): Promise<void> {
  const fd = await open(dir, "r");
  try {
    await fd.sync();
  } finally {
    await fd.close();
  }
}

export async function writeFileDurable(path: string, data: string | Uint8Array, mode = 0o600): Promise<void> {
  const dir = dirname(path);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, `.${randomBytes(6).toString("hex")}.tmp`);
  const fd = await open(tmp, "w", mode);
  try {
    await fd.writeFile(data);
    await fd.sync();
  } finally {
    await fd.close();
  }
  await rename(tmp, path);
  await fsyncDir(dir);
}

/** Overwrite with random bytes, fsync, unlink, fsync dir. Not a guarantee of physical erasure on SSD/CoW filesystems. */
export async function shredFile(path: string): Promise<void> {
  let length: number;
  try {
    length = (await stat(path)).size;
  } catch {
    return; // already gone
  }
  const fd = await open(path, "r+");
  try {
    await fd.write(randomBytes(Math.max(length, 1)), 0, Math.max(length, 1), 0);
    await fd.sync();
  } finally {
    await fd.close();
  }
  await unlink(path);
  await fsyncDir(dirname(path));
}
