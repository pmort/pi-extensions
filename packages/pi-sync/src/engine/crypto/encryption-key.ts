import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { isPathInside } from "../paths.js";
import {
  createSnapshotEncryptionKeys,
  SNAPSHOT_ENCRYPTION_KEY_BYTES,
  SnapshotEncryptionError,
  type SnapshotEncryptionProvider,
} from "./snapshot-encryption.js";

const MAX_KEY_FILE_BYTES = 4_096;

export function resolveEncryptionKeyFile(keyFile: string) {
  return path.resolve(keyFile.startsWith("~/") ? path.join(os.homedir(), keyFile.slice(2)) : keyFile);
}

/**
 * Reads a 256-bit key from a file that must live outside every synchronized root.
 * Accepted encodings: 64 hex characters, or base64/base64url of exactly 32 bytes. Surrounding whitespace is ignored.
 */
export async function loadEncryptionKey(keyFile: string, synchronizedRoots: readonly string[]) {
  const resolved = resolveEncryptionKeyFile(keyFile);
  let handle: fs.FileHandle;
  try {
    handle = await fs.open(resolved, "r");
  } catch (error) {
    throw unavailable(
      `Pi Sync encryption key file cannot be read (${(error as NodeJS.ErrnoException).code ?? "error"}): ${resolved}. No data was transferred.`,
      error,
    );
  }
  let material: Buffer | undefined;
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw unavailable(`Pi Sync encryption key path is not a regular file: ${resolved}.`);
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0)
      throw unavailable(
        `Pi Sync encryption key file is readable by other users: ${resolved}. Run chmod 600 on it and retry.`,
      );
    if (stat.size > MAX_KEY_FILE_BYTES) throw unavailable(`Pi Sync encryption key file is too large: ${resolved}.`);
    // Compare real paths so a symlink cannot place the key inside synchronized content.
    const real = await fs.realpath(resolved);
    for (const root of synchronizedRoots) {
      const realRoot = await fs.realpath(root).catch((): string => path.resolve(root));
      if (isPathInside(realRoot, real) || isPathInside(root, resolved))
        throw unavailable(
          `Pi Sync encryption key file must be stored outside synchronized content (${realRoot}): ${resolved}.`,
        );
    }
    material = await handle.readFile();
    const key = parseKey(material.toString("utf8"));
    if (!key)
      throw unavailable(
        `Pi Sync encryption key file must contain exactly ${SNAPSHOT_ENCRYPTION_KEY_BYTES} random bytes encoded as base64 or hex: ${resolved}.`,
      );
    try {
      return createSnapshotEncryptionKeys(key);
    } finally {
      key.fill(0);
    }
  } finally {
    material?.fill(0);
    await handle.close();
  }
}

/** Memoizes a successful load for one backend instance; failures are retried on the next operation. */
export function encryptionKeyProvider(
  keyFile: string,
  synchronizedRoots: () => readonly string[],
): SnapshotEncryptionProvider {
  let loaded: ReturnType<typeof loadEncryptionKey> | undefined;
  return () => {
    if (!loaded) {
      const attempt = loadEncryptionKey(keyFile, synchronizedRoots());
      loaded = attempt;
      attempt.then(undefined, () => {
        if (loaded === attempt) loaded = undefined;
      });
    }
    return loaded;
  };
}

function parseKey(text: string) {
  const value = text.trim();
  if (/^[0-9a-fA-F]{64}$/u.test(value)) return Buffer.from(value, "hex");
  if (!/^[A-Za-z0-9+/_-]{43}=?$/u.test(value)) return undefined;
  const key = Buffer.from(value.replace(/-/gu, "+").replace(/_/gu, "/"), "base64");
  return key.byteLength === SNAPSHOT_ENCRYPTION_KEY_BYTES ? key : undefined;
}

function unavailable(message: string, cause?: unknown) {
  return new SnapshotEncryptionError("key-unavailable", message, cause === undefined ? undefined : { cause });
}
