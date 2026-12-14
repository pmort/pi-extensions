import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "vitest";
import type { LatestPointer } from "../src/engine/backends/backend-types.js";
import {
  checkPointerEncryption,
  createSnapshotEncryptionKeys,
  isEncryptedSnapshot,
  SNAPSHOT_ENCRYPTION_OVERHEAD_BYTES,
  SnapshotEncryptionError,
  type SnapshotEncryptionFailure,
} from "../src/engine/crypto/snapshot-encryption.js";

const context = { namespace: "home", snapshotId: "snapshot-1" };
const plaintext = Buffer.from("PLAINTEXT-MARKER settings and session content ".repeat(64));
// Envelope layout: magic 0..7, key id 8..15, salt 16..47, nonce 48..59, ciphertext, tag (last 16).
const KEY_ID = 8;
const SALT = 16;
const NONCE = 48;
const BODY = 60;

function keys(fill?: number) {
  return createSnapshotEncryptionKeys(fill === undefined ? randomBytes(32) : Buffer.alloc(32, fill));
}

function failure(expected: SnapshotEncryptionFailure) {
  return (error: unknown) => {
    assert.ok(error instanceof SnapshotEncryptionError, String(error));
    assert.equal(error.failure, expected);
    assert.equal(error.code, "SYNC_ENCRYPTION");
    return true;
  };
}

function flipped(source: Buffer, offset: number) {
  const copy = Buffer.from(source);
  copy[offset < 0 ? copy.length + offset : offset] ^= 0x01;
  return copy;
}

test("AES-256-GCM envelope round-trips and hides the plaintext", () => {
  const key = keys();
  const envelope = key.encrypt(plaintext, context);

  assert.equal(isEncryptedSnapshot(envelope), true);
  assert.equal(isEncryptedSnapshot(plaintext), false);
  assert.equal(envelope.byteLength, plaintext.byteLength + SNAPSHOT_ENCRYPTION_OVERHEAD_BYTES);
  assert.equal(envelope.includes(Buffer.from("PLAINTEXT-MARKER")), false);
  assert.equal(envelope.subarray(KEY_ID, SALT).toString("hex"), key.keyId);
  assert.deepEqual(key.decrypt(envelope, context), plaintext);
  assert.deepEqual(key.decrypt(key.encrypt(Buffer.alloc(0), context), context), Buffer.alloc(0));
});

test("every envelope uses a fresh salt and nonce, so identical input never repeats ciphertext", () => {
  const key = keys();
  const salts = new Set<string>();
  const nonces = new Set<string>();
  const bodies = new Set<string>();
  for (let index = 0; index < 512; index += 1) {
    const envelope = key.encrypt(plaintext, context);
    salts.add(envelope.subarray(SALT, NONCE).toString("hex"));
    nonces.add(envelope.subarray(NONCE, BODY).toString("hex"));
    bodies.add(envelope.subarray(BODY, BODY + 32).toString("hex"));
  }
  assert.equal(salts.size, 512);
  assert.equal(nonces.size, 512);
  assert.equal(bodies.size, 512);
});

test("the same key material always derives the same key id, and different keys differ", () => {
  assert.equal(keys(7).keyId, keys(7).keyId);
  assert.notEqual(keys(7).keyId, keys(8).keyId);
  assert.match(keys().keyId, /^[0-9a-f]{16}$/u);
  // The key id is derived, not a prefix of the key.
  assert.notEqual(keys(7).keyId, Buffer.alloc(8, 7).toString("hex"));
});

test("tampering with any envelope region is detected", () => {
  const key = keys();
  const envelope = key.encrypt(plaintext, context);

  assert.throws(() => key.decrypt(flipped(envelope, 0), context), failure("not-encrypted"));
  assert.throws(() => key.decrypt(flipped(envelope, KEY_ID), context), failure("wrong-key"));
  for (const [label, offset] of [
    ["salt", SALT],
    ["salt end", NONCE - 1],
    ["nonce", NONCE],
    ["nonce end", BODY - 1],
    ["first ciphertext byte", BODY],
    ["middle ciphertext byte", BODY + Math.floor(plaintext.length / 2)],
    ["last ciphertext byte", -17],
    ["first tag byte", -16],
    ["last tag byte", -1],
  ] as const) {
    assert.throws(() => key.decrypt(flipped(envelope, offset), context), failure("authentication-failed"), label);
  }
});

test("truncated, extended, and spliced envelopes are rejected", () => {
  const key = keys();
  const envelope = key.encrypt(plaintext, context);
  const other = key.encrypt(Buffer.from("another snapshot"), context);

  assert.throws(
    () => key.decrypt(envelope.subarray(0, envelope.length - 1), context),
    failure("authentication-failed"),
  );
  assert.throws(() => key.decrypt(envelope.subarray(0, BODY + 40), context), failure("authentication-failed"));
  assert.throws(() => key.decrypt(envelope.subarray(0, 40), context), failure("malformed"));
  assert.throws(
    () => key.decrypt(Buffer.concat([envelope, Buffer.from([0])]), context),
    failure("authentication-failed"),
  );
  // Header from one envelope, body from another.
  assert.throws(
    () => key.decrypt(Buffer.concat([envelope.subarray(0, BODY), other.subarray(BODY)]), context),
    failure("authentication-failed"),
  );
  assert.throws(() => key.decrypt(Buffer.alloc(0), context), failure("not-encrypted"));
});

test("an incorrect key cannot decrypt, with or without a matching key id", () => {
  const right = keys(1);
  const wrong = keys(2);
  const envelope = right.encrypt(plaintext, context);

  assert.throws(() => wrong.decrypt(envelope, context), failure("wrong-key"));
  assert.throws(() => wrong.decrypt(envelope, context), /different key/u);
  // Forge the key id so the attempt reaches GCM: authentication must still fail.
  const forged = Buffer.from(envelope);
  Buffer.from(wrong.keyId, "hex").copy(forged, KEY_ID);
  assert.throws(() => wrong.decrypt(forged, context), failure("authentication-failed"));
  assert.doesNotThrow(() => right.decrypt(envelope, context));
});

test("ciphertext is bound to its snapshot id and namespace", () => {
  const key = keys();
  const envelope = key.encrypt(plaintext, context);

  assert.throws(
    () => key.decrypt(envelope, { ...context, snapshotId: "snapshot-2" }),
    failure("authentication-failed"),
  );
  assert.throws(() => key.decrypt(envelope, { ...context, namespace: "work" }), failure("authentication-failed"));
  // Field boundaries are unambiguous: moving characters between fields changes the context.
  assert.throws(
    () => key.decrypt(envelope, { namespace: "homes", snapshotId: "napshot-1" }),
    failure("authentication-failed"),
  );
});

test("unencrypted data is refused when a key is configured (no downgrade)", () => {
  assert.throws(() => keys().decrypt(Buffer.from([0x1f, 0x8b, 0x08, 0x00]), context), failure("not-encrypted"));
});

test("keys must be exactly 256 bits", () => {
  for (const size of [0, 16, 31, 33, 64]) {
    assert.throws(() => createSnapshotEncryptionKeys(Buffer.alloc(size, 1)), failure("key-unavailable"));
  }
});

const pointer: LatestPointer = {
  version: 1,
  profile: "home",
  snapshot: "snapshot-1",
  sha256: "a".repeat(64),
  createdAt: "2026-01-01T00:00:00.000Z",
  machine: "laptop",
  syncSessions: true,
  selection: { version: 1, include: ["settings.json", "sessions"] },
};

test("pointer metadata is sealed deterministically and verifies regardless of key order", () => {
  const key = keys(3);
  const sealed = key.sealPointer(pointer);

  assert.deepEqual(sealed.encryption, {
    version: 1,
    algorithm: "AES-256-GCM",
    keyId: key.keyId,
    mac: sealed.encryption?.mac,
  });
  assert.match(sealed.encryption?.mac ?? "", /^[0-9a-f]{64}$/u);
  assert.deepEqual(key.sealPointer(pointer), sealed);
  assert.deepEqual(key.sealPointer(sealed), sealed);
  assert.doesNotThrow(() => key.verifyPointer(sealed));
  const reordered = Object.fromEntries(Object.entries(sealed).reverse()) as unknown as LatestPointer;
  assert.doesNotThrow(() => key.verifyPointer(reordered));
  // The seal must not expose the key.
  assert.equal(JSON.stringify(sealed).includes(Buffer.alloc(32, 3).toString("hex")), false);
});

test("changing, adding, or removing any pointer field breaks the seal", () => {
  const key = keys();
  const sealed = key.sealPointer(pointer);
  const changes: [string, Partial<LatestPointer> & Record<string, unknown>][] = [
    ["snapshot", { snapshot: "snapshot-0" }],
    ["sha256", { sha256: "b".repeat(64) }],
    ["createdAt", { createdAt: "2027-01-01T00:00:00.000Z" }],
    ["machine", { machine: "attacker" }],
    ["profile", { profile: "work" }],
    ["syncSessions", { syncSessions: false }],
    ["selection", { selection: { version: 1, include: ["settings.json"] } }],
    ["removed selection", { selection: undefined }],
    ["added field", { extra: true }],
  ];
  for (const [label, change] of changes) {
    assert.throws(() => key.verifyPointer({ ...sealed, ...change }), failure("authentication-failed"), label);
  }
});

test("pointer seals from another key, forged seals, and missing seals are rejected", () => {
  const key = keys(4);
  const other = keys(5);
  const sealed = key.sealPointer(pointer);
  const seal = sealed.encryption;
  assert.ok(seal);

  assert.throws(() => other.verifyPointer(sealed), failure("wrong-key"));
  assert.throws(() => key.verifyPointer(pointer), failure("not-encrypted"));
  assert.throws(
    () => key.verifyPointer({ ...sealed, encryption: { ...seal, mac: "0".repeat(64) } }),
    failure("authentication-failed"),
  );
  // A seal copied from the other key's pointer with only the key id rewritten.
  const foreign = other.sealPointer(pointer).encryption;
  assert.ok(foreign);
  assert.throws(
    () => key.verifyPointer({ ...pointer, encryption: { ...foreign, keyId: key.keyId } }),
    failure("authentication-failed"),
  );
  for (const malformed of [
    null,
    [],
    "sealed",
    { ...seal, version: 2 },
    { ...seal, algorithm: "AES-128-GCM" },
    { ...seal, keyId: "short" },
    { ...seal, mac: "xyz" },
    { ...seal, extra: 1 },
  ]) {
    assert.throws(
      () => key.verifyPointer({ ...pointer, encryption: malformed as never }),
      failure("malformed"),
      JSON.stringify(malformed),
    );
  }
});

test("a setup without a key refuses sealed pointers instead of ignoring the seal", () => {
  const sealed = keys().sealPointer(pointer);
  assert.doesNotThrow(() => checkPointerEncryption(pointer, undefined));
  assert.throws(() => checkPointerEncryption(sealed, undefined), failure("unexpected-encryption"));
  assert.throws(() => checkPointerEncryption({ ...pointer, encryption: {} as never }, undefined), failure("malformed"));
});
