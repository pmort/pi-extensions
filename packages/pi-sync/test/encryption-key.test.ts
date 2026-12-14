import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, test } from "vitest";
import { encryptionKeyProvider, loadEncryptionKey } from "../src/engine/crypto/encryption-key.js";
import { createSnapshotEncryptionKeys, SnapshotEncryptionError } from "../src/engine/crypto/snapshot-encryption.js";

const posix = process.platform !== "win32";
let root: string;
let agentDir: string;
let keyDir: string;

beforeEach(async () => {
  root = await realpath(await mkdtemp(path.join(os.tmpdir(), "pi-sync-key-")));
  agentDir = path.join(root, "agent");
  keyDir = path.join(root, "keys");
  await mkdir(agentDir);
  await mkdir(keyDir);
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

async function keyFile(content: string | Buffer, name = "sync.key", directory = keyDir, mode = 0o600) {
  const file = path.join(directory, name);
  await writeFile(file, content, { mode });
  await chmod(file, mode);
  return file;
}

function unavailable(pattern: RegExp) {
  return (error: unknown) => {
    assert.ok(error instanceof SnapshotEncryptionError, String(error));
    assert.equal(error.failure, "key-unavailable");
    assert.match(error.message, pattern);
    return true;
  };
}

test("loads base64, base64url, and hex keys to the same key id", async () => {
  const key = randomBytes(32);
  const expected = createSnapshotEncryptionKeys(key).keyId;
  const encodings = [
    `${key.toString("base64")}\n`,
    key.toString("base64").replace(/=+$/u, ""),
    `  ${key.toString("base64url")}  \n`,
    key.toString("hex"),
    `${key.toString("hex").toUpperCase()}\r\n`,
  ];
  for (const [index, encoding] of encodings.entries()) {
    const loaded = await loadEncryptionKey(await keyFile(encoding, `key-${index}`), [agentDir]);
    assert.equal(loaded.keyId, expected, encoding);
  }
});

test("rejects key files that do not hold exactly 256 bits", async () => {
  for (const [index, content] of [
    "",
    "password",
    randomBytes(16).toString("base64"),
    randomBytes(31).toString("hex"),
    randomBytes(33).toString("base64"),
    randomBytes(64).toString("hex"),
    `${randomBytes(32).toString("base64")}\n${randomBytes(32).toString("base64")}`,
  ].entries()) {
    await assert.rejects(
      loadEncryptionKey(await keyFile(content, `bad-${index}`), [agentDir]),
      unavailable(/exactly 32 random bytes/u),
    );
  }
  await assert.rejects(
    loadEncryptionKey(await keyFile(randomBytes(8_192), "huge"), [agentDir]),
    unavailable(/too large/u),
  );
});

test("error messages never include key material", async () => {
  const almost = `${randomBytes(32).toString("hex")}zz`;
  await assert.rejects(loadEncryptionKey(await keyFile(almost), [agentDir]), (error: unknown) => {
    assert.ok(error instanceof Error);
    assert.equal(error.message.includes(almost.slice(0, 16)), false);
    return true;
  });
});

test("refuses a key stored inside synchronized content, including through a symlink", async () => {
  const content = randomBytes(32).toString("base64");
  const inside = await keyFile(content, "sync.key", agentDir);
  await assert.rejects(loadEncryptionKey(inside, [agentDir]), unavailable(/outside synchronized content/u));

  const nested = path.join(agentDir, "skills", "private");
  await mkdir(nested, { recursive: true });
  await assert.rejects(
    loadEncryptionKey(await keyFile(content, "k", nested), [agentDir]),
    unavailable(/outside synchronized content/u),
  );

  if (posix) {
    // The configured path is outside, but it resolves into the agent directory.
    const link = path.join(keyDir, "link.key");
    await symlink(inside, link);
    await assert.rejects(loadEncryptionKey(link, [agentDir]), unavailable(/outside synchronized content/u));
    // The configured path is inside the agent directory, pointing at an outside file.
    const outside = await keyFile(content, "real.key");
    const inward = path.join(agentDir, "inward.key");
    await symlink(outside, inward);
    await assert.rejects(loadEncryptionKey(inward, [agentDir]), unavailable(/outside synchronized content/u));
  }
  // A sibling whose name merely starts with the agent directory name is fine.
  const sibling = path.join(root, "agent-keys");
  await mkdir(sibling);
  await assert.doesNotReject(loadEncryptionKey(await keyFile(content, "k", sibling), [agentDir]));
});

test.skipIf(!posix)("refuses key files readable by group or others", async () => {
  const content = randomBytes(32).toString("base64");
  for (const mode of [0o644, 0o640, 0o604, 0o660]) {
    await assert.rejects(
      loadEncryptionKey(await keyFile(content, `mode-${mode.toString(8)}`, keyDir, mode), [agentDir]),
      unavailable(/chmod 600/u),
    );
  }
  await assert.doesNotReject(loadEncryptionKey(await keyFile(content, "ro", keyDir, 0o400), [agentDir]));
});

test("reports missing files and directories without transferring", async () => {
  await assert.rejects(
    loadEncryptionKey(path.join(keyDir, "absent.key"), [agentDir]),
    unavailable(/cannot be read \(ENOENT\).*No data was transferred/u),
  );
  await assert.rejects(loadEncryptionKey(keyDir, [agentDir]), unavailable(/not a regular file|cannot be read/u));
});

test("expands ~/ against the home directory", async () => {
  const previous = process.env.HOME;
  process.env.HOME = root;
  try {
    const key = randomBytes(32);
    await keyFile(key.toString("base64"));
    const loaded = await loadEncryptionKey("~/keys/sync.key", [agentDir]);
    assert.equal(loaded.keyId, createSnapshotEncryptionKeys(key).keyId);
  } finally {
    if (previous === undefined) delete process.env.HOME;
    else process.env.HOME = previous;
  }
});

test("provider caches a loaded key and retries after a failure", async () => {
  const file = path.join(keyDir, "later.key");
  const provider = encryptionKeyProvider(file, () => [agentDir]);
  await assert.rejects(provider(), unavailable(/ENOENT/u));
  const key = randomBytes(32);
  await keyFile(key.toString("hex"), "later.key");
  const loaded = await provider();
  assert.equal(loaded.keyId, createSnapshotEncryptionKeys(key).keyId);
  await rm(file);
  assert.equal(await provider(), loaded);
});
