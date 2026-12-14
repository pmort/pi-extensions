import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, timingSafeEqual } from "node:crypto";
import type { LatestPointer, PointerEncryption } from "../backends/backend-types.js";

/**
 * Client-side encryption for object-store snapshots.
 *
 * Envelope (all lengths in bytes):
 *
 *   magic "PISYNCE1" (8) | key id (8) | HKDF salt (32) | GCM nonce (12) | ciphertext | GCM tag (16)
 *
 * - The content key is HKDF-SHA256(master key, salt, info) with a fresh random salt per envelope, so a
 *   (key, nonce) pair cannot repeat even if two random 96-bit nonces collide.
 * - Additional authenticated data is the 60-byte header followed by the canonical storage context
 *   (namespace and snapshot id). A ciphertext cannot be replayed under another id or namespace.
 * - The plaintext is the existing gzip snapshot encoding; secret scanning runs on the snapshot before it
 *   reaches a backend, so it is unaffected by encryption.
 */
export const SNAPSHOT_ENCRYPTION_ALGORITHM = "AES-256-GCM";
export const SNAPSHOT_ENCRYPTION_KEY_BYTES = 32;
const MAGIC = Buffer.from("PISYNCE1", "ascii");
const KEY_ID_BYTES = 8;
const SALT_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = MAGIC.length + KEY_ID_BYTES + SALT_BYTES + NONCE_BYTES;
export const SNAPSHOT_ENCRYPTION_OVERHEAD_BYTES = HEADER_BYTES + TAG_BYTES;

const KEY_ID_INFO = "pi-sync/v1/key-id";
const CONTENT_KEY_INFO = "pi-sync/v1/snapshot/aes-256-gcm";
const POINTER_MAC_INFO = "pi-sync/v1/pointer/hmac-sha256";
const SNAPSHOT_CONTEXT = "pi-sync/v1/snapshot";
const POINTER_CONTEXT = "pi-sync/v1/pointer";
const POINTER_ENCRYPTION_VERSION = 1;

export type SnapshotEncryptionFailure =
  | "key-unavailable"
  | "not-encrypted"
  | "unexpected-encryption"
  | "wrong-key"
  | "authentication-failed"
  | "malformed";

export class SnapshotEncryptionError extends Error {
  readonly code = "SYNC_ENCRYPTION";
  constructor(
    readonly failure: SnapshotEncryptionFailure,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "SnapshotEncryptionError";
  }
}

export interface SnapshotContext {
  namespace: string;
  snapshotId: string;
}

/** Derived key material. Never serialize this object. */
export interface SnapshotEncryptionKeys {
  readonly keyId: string;
  encrypt(plaintext: Buffer, context: SnapshotContext): Buffer;
  decrypt(envelope: Buffer, context: SnapshotContext): Buffer;
  sealPointer(pointer: LatestPointer): LatestPointer;
  verifyPointer(pointer: LatestPointer): void;
}

/** Resolves keys on demand so a missing key file fails the operation instead of backend construction. */
export type SnapshotEncryptionProvider = () => Promise<SnapshotEncryptionKeys>;

export function createSnapshotEncryptionKeys(masterKey: Buffer): SnapshotEncryptionKeys {
  if (!Buffer.isBuffer(masterKey) || masterKey.byteLength !== SNAPSHOT_ENCRYPTION_KEY_BYTES)
    throw new SnapshotEncryptionError(
      "key-unavailable",
      `Pi Sync encryption key must be exactly ${SNAPSHOT_ENCRYPTION_KEY_BYTES} bytes.`,
    );
  const master = Buffer.from(masterKey);
  const keyIdBytes = derive(master, Buffer.alloc(0), KEY_ID_INFO, KEY_ID_BYTES);
  const keyId = keyIdBytes.toString("hex");
  const pointerMacKey = derive(master, Buffer.alloc(0), POINTER_MAC_INFO, 32);

  const pointerMac = (pointer: LatestPointer) => {
    const { encryption: _omitted, ...unsealed } = pointer;
    return createHmac("sha256", pointerMacKey)
      .update(
        canonicalJson([
          POINTER_CONTEXT,
          { version: POINTER_ENCRYPTION_VERSION, algorithm: SNAPSHOT_ENCRYPTION_ALGORITHM, keyId },
          unsealed,
        ]),
      )
      .digest();
  };

  return {
    keyId,
    encrypt(plaintext, context) {
      const salt = randomBytes(SALT_BYTES);
      const nonce = randomBytes(NONCE_BYTES);
      const header = Buffer.concat([MAGIC, keyIdBytes, salt, nonce], HEADER_BYTES);
      const contentKey = derive(master, salt, CONTENT_KEY_INFO, 32);
      try {
        const cipher = createCipheriv("aes-256-gcm", contentKey, nonce, { authTagLength: TAG_BYTES });
        cipher.setAAD(associatedData(header, context));
        const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
        return Buffer.concat([header, ciphertext, cipher.getAuthTag()]);
      } finally {
        contentKey.fill(0);
      }
    },
    decrypt(envelope, context) {
      if (!isEncryptedSnapshot(envelope))
        throw new SnapshotEncryptionError(
          "not-encrypted",
          "Remote snapshot is not encrypted, but this sync setup requires client-side encryption. Nothing was applied.",
        );
      if (envelope.byteLength < SNAPSHOT_ENCRYPTION_OVERHEAD_BYTES)
        throw new SnapshotEncryptionError("malformed", "Encrypted remote snapshot is truncated.");
      const header = envelope.subarray(0, HEADER_BYTES);
      const envelopeKeyId = header.subarray(MAGIC.length, MAGIC.length + KEY_ID_BYTES);
      if (!timingSafeEqual(envelopeKeyId, keyIdBytes))
        throw new SnapshotEncryptionError(
          "wrong-key",
          `Remote snapshot was encrypted with a different key (remote key id ${envelopeKeyId.toString("hex")}, local key id ${keyId}).`,
        );
      const salt = header.subarray(MAGIC.length + KEY_ID_BYTES, MAGIC.length + KEY_ID_BYTES + SALT_BYTES);
      const nonce = header.subarray(HEADER_BYTES - NONCE_BYTES);
      const tag = envelope.subarray(envelope.byteLength - TAG_BYTES);
      const ciphertext = envelope.subarray(HEADER_BYTES, envelope.byteLength - TAG_BYTES);
      const contentKey = derive(master, salt, CONTENT_KEY_INFO, 32);
      try {
        const decipher = createDecipheriv("aes-256-gcm", contentKey, nonce, { authTagLength: TAG_BYTES });
        decipher.setAAD(associatedData(header, context));
        decipher.setAuthTag(tag);
        return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      } catch (error) {
        throw new SnapshotEncryptionError(
          "authentication-failed",
          "Encrypted remote snapshot failed authentication: it was modified, belongs to a different snapshot or storage location, or the key is wrong. Nothing was applied.",
          { cause: error },
        );
      } finally {
        contentKey.fill(0);
      }
    },
    sealPointer(pointer) {
      const { encryption: _omitted, ...unsealed } = pointer;
      return {
        ...unsealed,
        encryption: {
          version: POINTER_ENCRYPTION_VERSION,
          algorithm: SNAPSHOT_ENCRYPTION_ALGORITHM,
          keyId,
          mac: pointerMac(pointer).toString("hex"),
        },
      };
    },
    verifyPointer(pointer) {
      const seal = requirePointerEncryption(pointer.encryption);
      if (!seal)
        throw new SnapshotEncryptionError(
          "not-encrypted",
          "Remote snapshot metadata is not authenticated, but this sync setup requires client-side encryption.",
        );
      if (seal.keyId !== keyId)
        throw new SnapshotEncryptionError(
          "wrong-key",
          `Remote snapshot metadata was sealed with a different key (remote key id ${seal.keyId}, local key id ${keyId}).`,
        );
      const expected = pointerMac(pointer);
      const actual = Buffer.from(seal.mac, "hex");
      if (actual.byteLength !== expected.byteLength || !timingSafeEqual(actual, expected))
        throw new SnapshotEncryptionError(
          "authentication-failed",
          "Remote snapshot metadata failed authentication: it was modified or the key is wrong.",
        );
    },
  };
}

export function isEncryptedSnapshot(value: Buffer) {
  return value.byteLength >= MAGIC.length && value.subarray(0, MAGIC.length).equals(MAGIC);
}

/** Structural check shared by setups with and without a key. Returns undefined when the pointer is unsealed. */
export function requirePointerEncryption(value: unknown): PointerEncryption | undefined {
  if (value === undefined) return undefined;
  const seal = value as Partial<PointerEncryption> | null;
  if (
    !seal ||
    typeof seal !== "object" ||
    Array.isArray(seal) ||
    seal.version !== POINTER_ENCRYPTION_VERSION ||
    seal.algorithm !== SNAPSHOT_ENCRYPTION_ALGORITHM ||
    typeof seal.keyId !== "string" ||
    !/^[0-9a-f]{16}$/u.test(seal.keyId) ||
    typeof seal.mac !== "string" ||
    !/^[0-9a-f]{64}$/u.test(seal.mac) ||
    Object.keys(seal).length !== 4
  )
    throw new SnapshotEncryptionError("malformed", "Remote snapshot encryption metadata is malformed.");
  return seal as PointerEncryption;
}

/**
 * Pointer policy for both object-store backends. With keys, every pointer must carry a valid seal. Without
 * keys, a sealed pointer is refused so an unencrypted client cannot read around or overwrite encrypted state.
 */
export function checkPointerEncryption(pointer: LatestPointer, keys: SnapshotEncryptionKeys | undefined) {
  if (keys) {
    keys.verifyPointer(pointer);
    return;
  }
  if (requirePointerEncryption(pointer.encryption))
    throw new SnapshotEncryptionError(
      "unexpected-encryption",
      "Remote storage is client-side encrypted, but this sync setup has no encryption key file configured.",
    );
}

function associatedData(header: Buffer, context: SnapshotContext) {
  if (typeof context.namespace !== "string" || typeof context.snapshotId !== "string")
    throw new SnapshotEncryptionError("malformed", "Invalid snapshot encryption context.");
  // The header has a fixed length, so the concatenation is unambiguous.
  return Buffer.concat([
    header,
    Buffer.from(canonicalJson([SNAPSHOT_CONTEXT, context.namespace, context.snapshotId]), "utf8"),
  ]);
}

function derive(master: Buffer, salt: Buffer, info: string, length: number) {
  return Buffer.from(hkdfSync("sha256", master, salt, Buffer.from(info, "utf8"), length));
}

/** Key-order-independent JSON so the MAC and AAD do not depend on how a pointer was serialized. */
function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, item: unknown) =>
    item && typeof item === "object" && !Array.isArray(item)
      ? Object.fromEntries(
          Object.keys(item)
            .sort()
            .map((key) => [key, (item as Record<string, unknown>)[key]]),
        )
      : item,
  );
}
