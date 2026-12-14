import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { test } from "vitest";
import { createMockContext } from "../../../test/support.js";
import { S3SyncBackend } from "../src/backends/s3/s3-backend.js";
import { expectedRemoteHead, type SyncBackend } from "../src/backends/sync-backend.js";
import { WebDavSyncBackend } from "../src/backends/webdav/webdav-backend.js";
import type { CommandOptions } from "../src/commands/command-types.js";
import { createSyncBackend } from "../src/engine/backends/backend-factory.js";
import type { LatestPointer } from "../src/engine/backends/backend-types.js";
import {
  createSnapshotEncryptionKeys,
  isEncryptedSnapshot,
  SnapshotEncryptionError,
  type SnapshotEncryptionFailure,
  type SnapshotEncryptionProvider,
} from "../src/engine/crypto/snapshot-encryption.js";
import { pull, push } from "../src/engine/sync/sync-operations.js";
import { loadConfig } from "../src/settings/config.js";
import { localConfigPath } from "../src/settings/config-file.js";
import { validateSettingsDocument } from "../src/settings/settings-validation.js";
import { snapshot, v3S3Settings, withTempHome } from "./helpers.js";
import { MockWebDavServer, webDavConfig } from "./mock-webdav-server.js";
import { s3ClientConfig, startS3TestServer } from "./s3-http-test-helpers.js";

const MARKER = "PLAINTEXT-MARKER-7f3a";
const files = [
  { path: "settings.json", content: Buffer.from(`{"note":"${MARKER}"}\n`) },
  { path: "skills/private-skill/SKILL.md", content: Buffer.from(`# ${MARKER}\n`) },
];

function provider(fill: number): SnapshotEncryptionProvider {
  const keys = createSnapshotEncryptionKeys(Buffer.alloc(32, fill));
  return async () => keys;
}

function failure(expected: SnapshotEncryptionFailure) {
  return (error: unknown) => {
    assert.ok(error instanceof SnapshotEncryptionError, String(error));
    assert.equal(error.failure, expected);
    return true;
  };
}

function sha256(value: Buffer) {
  return createHash("sha256").update(value).digest("hex");
}

/** A remote store an attacker can read and rewrite, with a backend factory per key. */
interface Remote {
  url: string;
  backend(encryption?: SnapshotEncryptionProvider): SyncBackend;
  get(suffix: string): Buffer;
  set(suffix: string, body: Buffer): void;
  keys(): string[];
  puts(): string[];
  close(): Promise<void>;
}

async function s3Remote(): Promise<Remote> {
  const objects = new Map<string, { body: Buffer; etag: string }>();
  const etagOf = (body: Buffer) => `"${sha256(body)}"`;
  const server = await startS3TestServer((request, response) => {
    const current = objects.get(request.path);
    if (request.method === "GET" || request.method === "HEAD") {
      if (!current) return void response.writeHead(404).end();
      return void response
        .writeHead(200, { etag: current.etag })
        .end(request.method === "GET" ? current.body : undefined);
    }
    if (request.method === "DELETE") {
      objects.delete(request.path);
      return void response.writeHead(204).end();
    }
    if (
      (current && request.headers["if-none-match"] === "*") ||
      (request.headers["if-match"] && request.headers["if-match"] !== current?.etag)
    ) {
      return void response.writeHead(412).end();
    }
    objects.set(request.path, { body: request.body, etag: etagOf(request.body) });
    response.writeHead(200, { etag: etagOf(request.body) }).end();
  });
  const find = (suffix: string) => {
    const key = [...objects.keys()].find((candidate) => candidate.endsWith(suffix));
    assert.ok(key, `missing remote object ${suffix}`);
    return key;
  };
  return {
    url: server.url,
    backend: (encryption) => new S3SyncBackend(s3ClientConfig(server.url), undefined, encryption),
    get: (suffix) => Buffer.from(objects.get(find(suffix))?.body ?? Buffer.alloc(0)),
    set: (suffix, body) => void objects.set(find(suffix), { body, etag: etagOf(body) }),
    keys: () => [...objects.keys()],
    puts: () => server.requests.filter((request) => request.method === "PUT").map((request) => request.path),
    close: () => server.close(),
  };
}

async function webDavRemote(): Promise<Remote> {
  const server = await new MockWebDavServer().start();
  const find = (suffix: string) => {
    const key = [...server.resources.keys()].find((candidate) => candidate.endsWith(suffix));
    assert.ok(key, `missing remote resource ${suffix}`);
    return key;
  };
  return {
    url: server.url,
    backend: (encryption) => new WebDavSyncBackend(webDavConfig(server.url), undefined, encryption),
    get: (suffix) => Buffer.from(server.resources.get(find(suffix)) ?? Buffer.alloc(0)),
    set: (suffix, body) => void server.resources.set(find(suffix), body),
    keys: () => [...server.resources.keys()],
    puts: () => server.requests.filter((request) => request.method === "PUT").map((request) => request.path),
    close: () => server.close(),
  };
}

const remotes = [s3Remote, webDavRemote] as const;

function readPointer(remote: Remote, name = "latest.json") {
  return JSON.parse(remote.get(name).toString("utf8")) as LatestPointer;
}

for (const open of remotes) {
  const label = open === s3Remote ? "S3" : "WebDAV";

  test(`${label}: encrypted publication round-trips and stores no plaintext`, async () => {
    const remote = await open();
    try {
      const first = snapshot(files);
      const backend = remote.backend(provider(1));
      const published = await backend.publishSnapshot(first, { kind: "missing" });
      const second = { ...snapshot([{ path: "settings.json", content: Buffer.from("{}\n") }]), id: "second" };
      const next = await backend.publishSnapshot(second, expectedRemoteHead(published.head));

      const stored = remote.get(`${first.id}.json.gz`);
      assert.equal(isEncryptedSnapshot(stored), true);
      assert.throws(() => gunzipSync(stored));
      for (const key of remote.keys().filter((candidate) => candidate.includes("/snapshots/"))) {
        const body = remote.get(key);
        assert.equal(body.includes(Buffer.from(MARKER)), false, key);
        assert.equal(body.includes(Buffer.from("private-skill")), false, key);
        assert.equal(body.includes(Buffer.from("settings.json")), false, key);
      }
      const pointer = readPointer(remote);
      assert.equal(pointer.sha256, sha256(remote.get("second.json.gz")));
      assert.equal(pointer.encryption?.algorithm, "AES-256-GCM");

      // A second device with the same key reads everything, including History.
      const reader = remote.backend(provider(1));
      assert.deepEqual(await reader.readHead(), next.head);
      assert.deepEqual(await reader.readSnapshot(next.head.snapshotRef), second);
      assert.deepEqual(await reader.readSnapshot(first.id), first);
      assert.deepEqual(
        (await reader.listHistory()).map((entry) => entry.snapshotId),
        [first.id, "second"],
      );
      const diagnostics = await reader.diagnose();
      assert.ok(
        diagnostics.some((item) => item.key === "encryption" && /AES-256-GCM, key id [0-9a-f]{16}/u.test(item.message)),
      );
      assert.equal(JSON.stringify(diagnostics).includes(Buffer.alloc(32, 1).toString("hex")), false);
    } finally {
      await remote.close();
    }
  });

  test(`${label}: an incorrect key cannot read or publish over encrypted storage`, async () => {
    const remote = await open();
    try {
      const first = snapshot(files);
      const published = await remote.backend(provider(1)).publishSnapshot(first, { kind: "missing" });
      const before = remote.get("latest.json");
      const wrong = remote.backend(provider(2));

      await assert.rejects(wrong.readHead(), failure("wrong-key"));
      await assert.rejects(wrong.readSnapshot(first.id), failure("wrong-key"));
      await assert.rejects(wrong.listHistory(), failure("wrong-key"));
      await assert.rejects(
        wrong.publishSnapshot({ ...snapshot([]), id: "intruder" }, expectedRemoteHead(published.head)),
        failure("wrong-key"),
      );
      assert.deepEqual(remote.get("latest.json"), before);
    } finally {
      await remote.close();
    }
  });

  test(`${label}: a setup without a key refuses encrypted storage`, async () => {
    const remote = await open();
    try {
      const first = snapshot(files);
      const published = await remote.backend(provider(1)).publishSnapshot(first, { kind: "missing" });
      const before = remote.get("latest.json");
      const plain = remote.backend();

      await assert.rejects(plain.readHead(), failure("unexpected-encryption"));
      await assert.rejects(plain.readSnapshot(first.id), failure("unexpected-encryption"));
      await assert.rejects(
        plain.publishSnapshot({ ...snapshot([]), id: "plaintext" }, expectedRemoteHead(published.head)),
        failure("unexpected-encryption"),
      );
      assert.deepEqual(remote.get("latest.json"), before);
    } finally {
      await remote.close();
    }
  });

  test(`${label}: plaintext storage is refused once encryption is required (no downgrade)`, async () => {
    const remote = await open();
    try {
      const first = snapshot(files);
      const published = await remote.backend().publishSnapshot(first, { kind: "missing" });
      const encrypted = remote.backend(provider(1));

      await assert.rejects(encrypted.readHead(), failure("not-encrypted"));
      await assert.rejects(encrypted.readSnapshot(first.id), failure("not-encrypted"));
      await assert.rejects(
        encrypted.publishSnapshot({ ...snapshot([]), id: "upgrade" }, expectedRemoteHead(published.head)),
        failure("not-encrypted"),
      );
    } finally {
      await remote.close();
    }
  });

  test(`${label}: modified ciphertext is rejected, even when the attacker fixes the pointer checksum`, async () => {
    const remote = await open();
    try {
      const first = snapshot(files);
      await remote.backend(provider(1)).publishSnapshot(first, { kind: "missing" });
      const original = remote.get(`${first.id}.json.gz`);
      const tampered = Buffer.from(original);
      tampered[tampered.length - 20] ^= 0x01;

      remote.set(`${first.id}.json.gz`, tampered);
      await assert.rejects(remote.backend(provider(1)).readSnapshot(first.id), /checksum mismatch/iu);

      // The attacker also rewrites the checksum in latest.json and history.json.
      for (const name of ["latest.json", "history.json"]) {
        remote.set(name, Buffer.from(remote.get(name).toString("utf8").replaceAll(sha256(original), sha256(tampered))));
      }
      const reader = remote.backend(provider(1));
      await assert.rejects(reader.readHead(), failure("authentication-failed"));
      await assert.rejects(reader.readSnapshot(first.id), failure("authentication-failed"));
    } finally {
      await remote.close();
    }
  });

  test(`${label}: modified pointer and history metadata is rejected`, async () => {
    const remote = await open();
    try {
      const first = snapshot(files);
      await remote.backend(provider(1)).publishSnapshot(first, { kind: "missing" });
      const original = readPointer(remote);
      const originalBytes = remote.get("latest.json");
      const changes: Partial<LatestPointer>[] = [
        { machine: "attacker" },
        { createdAt: "2001-01-01T00:00:00.000Z" },
        { syncSessions: true },
        { selection: { version: 1, include: ["settings.json", "sessions"] } },
      ];
      for (const change of changes) {
        remote.set("latest.json", Buffer.from(JSON.stringify({ ...original, ...change })));
        await assert.rejects(remote.backend(provider(1)).readHead(), failure("authentication-failed"));
      }
      const { encryption: _seal, ...unsealed } = original;
      remote.set("latest.json", Buffer.from(JSON.stringify(unsealed)));
      await assert.rejects(remote.backend(provider(1)).readHead(), failure("not-encrypted"));

      remote.set("latest.json", originalBytes);
      const history = JSON.parse(remote.get("history.json").toString("utf8")) as { snapshots: LatestPointer[] };
      history.snapshots[0] = { ...history.snapshots[0], machine: "attacker" } as LatestPointer;
      remote.set("history.json", Buffer.from(JSON.stringify(history)));
      await assert.rejects(remote.backend(provider(1)).listHistory(), failure("authentication-failed"));
    } finally {
      await remote.close();
    }
  });

  test(`${label}: a valid ciphertext cannot be replayed under another snapshot id`, async () => {
    const remote = await open();
    try {
      const backend = remote.backend(provider(1));
      const first = snapshot(files);
      const published = await backend.publishSnapshot(first, { kind: "missing" });
      const second = { ...snapshot([{ path: "settings.json", content: Buffer.from("{}\n") }]), id: "second" };
      await backend.publishSnapshot(second, expectedRemoteHead(published.head));

      // Swap the two authentic objects. Checksums are bypassed by a client that has not seen the pointers.
      const firstBody = remote.get(`${first.id}.json.gz`);
      const secondBody = remote.get("second.json.gz");
      remote.set(`${first.id}.json.gz`, secondBody);
      remote.set("second.json.gz", firstBody);
      const keys = createSnapshotEncryptionKeys(Buffer.alloc(32, 1));
      assert.throws(
        () => keys.decrypt(remote.get("second.json.gz"), { namespace: "default", snapshotId: "second" }),
        failure("authentication-failed"),
      );
      await assert.rejects(remote.backend(provider(1)).readSnapshot("second"), /checksum mismatch/iu);
    } finally {
      await remote.close();
    }
  });

  test(`${label}: republishing the same snapshot reuses the stored ciphertext`, async () => {
    const remote = await open();
    try {
      const first = snapshot(files);
      const published = await remote.backend(provider(1)).publishSnapshot(first, { kind: "missing" });
      const stored = remote.get(`${first.id}.json.gz`);

      const again = await remote.backend(provider(1)).publishSnapshot(first, expectedRemoteHead(published.head));
      assert.deepEqual(remote.get(`${first.id}.json.gz`), stored);
      assert.equal(readPointer(remote).sha256, sha256(stored));
      assert.deepEqual(await remote.backend(provider(1)).readSnapshot(again.head.snapshotRef), first);

      // Different content under the same id is still a conflict.
      await assert.rejects(
        remote
          .backend(provider(1))
          .publishSnapshot(
            { ...snapshot([{ path: "settings.json", content: Buffer.from("other") }]), id: first.id },
            expectedRemoteHead(again.head),
          ),
        /already exists with different content/u,
      );
    } finally {
      await remote.close();
    }
  });

  test(`${label}: a missing key stops the operation before any request`, async () => {
    const remote = await open();
    try {
      const missing: SnapshotEncryptionProvider = async () => {
        throw new SnapshotEncryptionError("key-unavailable", "Pi Sync encryption key file cannot be read.");
      };
      const backend = remote.backend(missing);
      await assert.rejects(backend.publishSnapshot(snapshot(files), { kind: "missing" }), failure("key-unavailable"));
      await assert.rejects(backend.readHead(), failure("key-unavailable"));
      await assert.rejects(backend.readSnapshot("snap"), failure("key-unavailable"));
      await assert.rejects(backend.listHistory(), failure("key-unavailable"));
      assert.deepEqual(remote.keys(), []);
      assert.deepEqual(remote.puts(), []);
    } finally {
      await remote.close();
    }
  });
}

function encryptedSettings(endpoint: string, keyFile: string, skipSecretScan = false) {
  const settings = v3S3Settings({ skipSecretScan });
  return {
    ...settings,
    version: 10,
    storageConnections: { r2: { ...settings.storageConnections.r2, endpoint } },
    syncSetups: { home: { ...settings.syncSetups.home, encryption: { keyFile } } },
  };
}

function commandOptions(): CommandOptions {
  return { yes: true, force: false, stale: false, silent: false, reload: false, auto: false, args: [] };
}

function writeKey(directory: string, fill = 9) {
  mkdirSync(directory, { recursive: true });
  const keyFile = path.join(directory, "pi-sync.key");
  writeFileSync(keyFile, `${Buffer.alloc(32, fill).toString("base64")}\n`, { mode: 0o600 });
  chmodSync(keyFile, 0o600);
  return keyFile;
}

test("secret scanning still blocks a push before anything is encrypted or uploaded", async () => {
  const remote = await s3Remote();
  try {
    await withTempHome(async (agentDir) => {
      const keyFile = writeKey(path.join(path.dirname(path.dirname(agentDir)), "keys"));
      mkdirSync(agentDir, { recursive: true });
      writeFileSync(path.join(agentDir, "settings.json"), '{"OPENAI_API_KEY":"sk-123456789012345678901234567890"}\n');
      writeFileSync(localConfigPath(), JSON.stringify(encryptedSettings(remote.url, keyFile)));
      const config = await loadConfig();
      assert.deepEqual(config.encryption, { keyFile });
      const { ctx } = createMockContext({ hasUI: true });

      await assert.rejects(
        push(ctx, commandOptions(), undefined, createSyncBackend),
        /Refusing to push possible secrets/u,
      );
      assert.deepEqual(remote.puts(), []);
      assert.deepEqual(remote.keys(), []);

      // Without the secret the same setup publishes, and only ciphertext leaves the machine.
      writeFileSync(path.join(agentDir, "settings.json"), `{"note":"${MARKER}"}\n`);
      await push(ctx, commandOptions(), undefined, createSyncBackend);
      const snapshots = remote.keys().filter((key) => key.includes("/snapshots/"));
      assert.equal(snapshots.length, 1);
      for (const key of snapshots) {
        assert.equal(isEncryptedSnapshot(remote.get(key)), true);
        assert.equal(remote.get(key).includes(Buffer.from(MARKER)), false);
      }
      assert.equal(readPointer(remote).encryption?.keyId, createSnapshotEncryptionKeys(Buffer.alloc(32, 9)).keyId);
      // The key never appears in settings or in remote storage.
      const keyText = Buffer.alloc(32, 9).toString("base64");
      assert.equal(readFileSync(localConfigPath(), "utf8").includes(keyText), false);
      for (const key of remote.keys()) assert.equal(remote.get(key).includes(Buffer.from(keyText)), false);

      // The device decrypts its own publication on pull.
      writeFileSync(path.join(agentDir, "settings.json"), '{"local":"edit"}\n');
      await pull(ctx, { ...commandOptions(), force: true }, createSyncBackend);
      assert.equal(readFileSync(path.join(agentDir, "settings.json"), "utf8"), `{"note":"${MARKER}"}\n`);
    });
  } finally {
    await remote.close();
  }
});

test("a key file inside the agent directory is refused before any upload", async () => {
  const remote = await s3Remote();
  try {
    await withTempHome(async (agentDir) => {
      mkdirSync(agentDir, { recursive: true });
      const keyFile = writeKey(path.join(agentDir, "keys"));
      writeFileSync(path.join(agentDir, "settings.json"), "{}\n");
      writeFileSync(localConfigPath(), JSON.stringify(encryptedSettings(remote.url, keyFile)));
      const { ctx } = createMockContext({ hasUI: true });

      await assert.rejects(push(ctx, commandOptions(), undefined, createSyncBackend), /outside synchronized content/u);
      assert.deepEqual(remote.puts(), []);
    });
  } finally {
    await remote.close();
  }
});

test("settings accept encryption only at version 10, with a safe key path, on object storage", () => {
  const valid = encryptedSettings("https://example.r2.cloudflarestorage.com", "~/.config/pi-sync/home.key");
  assert.doesNotThrow(() => validateSettingsDocument(structuredClone(valid)));
  assert.doesNotThrow(() =>
    validateSettingsDocument(encryptedSettings("https://example.r2.cloudflarestorage.com", "/etc/pi-sync/home.key")),
  );
  assert.doesNotThrow(() => validateSettingsDocument({ ...v3S3Settings(), version: 10 }));

  assert.throws(
    () => validateSettingsDocument({ ...structuredClone(valid), version: 9 }),
    /requires explicit settings version 10/u,
  );
  for (const keyFile of [
    "keys/home.key",
    "./home.key",
    "~",
    "~/",
    "",
    "   ",
    42,
    null,
    "~other/home.key",
    "/tmp/a\nb",
  ]) {
    assert.throws(
      () => validateSettingsDocument(encryptedSettings("https://example.r2.cloudflarestorage.com", keyFile as string)),
      /encryption\.keyFile|encryption for/u,
      JSON.stringify(keyFile),
    );
  }
  const inline = structuredClone(valid) as unknown as { syncSetups: { home: { encryption: Record<string, unknown> } } };
  inline.syncSetups.home.encryption.key = Buffer.alloc(32, 1).toString("base64");
  assert.throws(() => validateSettingsDocument(inline as never), /unsupported field “key”/u);

  const git = {
    version: 10,
    activeSyncSetup: "home",
    onSwitch: "ask-before-pull",
    storageConnections: { repo: { type: "git", remote: "git@github.com:user/pi-sync.git" } },
    syncSetups: {
      home: {
        storage: { connection: "repo", branch: "main", path: "pi-sync/home" },
        sync: { include: ["settings.json"], automatic: false },
        encryption: { keyFile: "~/.config/pi-sync/home.key" },
      },
    },
  };
  assert.throws(() => validateSettingsDocument(git), /Git storage, which does not support client-side encryption/u);
});
