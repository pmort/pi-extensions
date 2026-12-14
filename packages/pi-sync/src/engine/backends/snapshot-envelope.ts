import {
  checkPointerEncryption,
  isEncryptedSnapshot,
  SNAPSHOT_ENCRYPTION_ALGORITHM,
  SNAPSHOT_ENCRYPTION_OVERHEAD_BYTES,
  type SnapshotContext,
  SnapshotEncryptionError,
  type SnapshotEncryptionKeys,
  type SnapshotEncryptionProvider,
} from "../crypto/snapshot-encryption.js";
import type { LatestPointer } from "./backend-types.js";
import type { BackendDiagnostic } from "./sync-backend.js";

/**
 * Per-backend encryption policy for object stores. Without a provider every method is a pass-through that
 * still refuses encrypted remote state; with one, plaintext remote state is refused (no downgrade).
 */
export class SnapshotEnvelope {
  private keys?: SnapshotEncryptionKeys;

  constructor(private readonly provider?: SnapshotEncryptionProvider) {}

  /** Await at the start of every backend operation, before any remote request. */
  async load() {
    if (this.provider && !this.keys) this.keys = await this.provider();
  }

  get contentType() {
    return this.provider ? "application/octet-stream" : "application/gzip";
  }

  downloadLimit(maxBytes: number | undefined) {
    return maxBytes === undefined || !this.provider ? maxBytes : maxBytes + SNAPSHOT_ENCRYPTION_OVERHEAD_BYTES;
  }

  seal(encoded: Buffer, context: SnapshotContext) {
    const keys = this.current();
    return keys ? keys.encrypt(encoded, context) : encoded;
  }

  open(stored: Buffer, context: SnapshotContext) {
    const keys = this.current();
    if (keys) return keys.decrypt(stored, context);
    if (isEncryptedSnapshot(stored))
      throw new SnapshotEncryptionError(
        "unexpected-encryption",
        "Remote snapshot is client-side encrypted, but this sync setup has no encryption key file configured.",
      );
    return stored;
  }

  /** True when an already stored object decrypts to the same encoding, so a retried publication can reuse it. */
  holds(stored: Buffer, encoded: Buffer, context: SnapshotContext) {
    const keys = this.current();
    if (!keys) return false;
    try {
      return keys.decrypt(stored, context).equals(encoded);
    } catch (error) {
      if (error instanceof SnapshotEncryptionError) return false;
      throw error;
    }
  }

  sealPointer(pointer: LatestPointer) {
    const keys = this.current();
    return keys ? keys.sealPointer(pointer) : pointer;
  }

  checkPointer(pointer: LatestPointer) {
    checkPointerEncryption(pointer, this.current());
    return pointer;
  }

  /** Reported only for encrypted setups so unencrypted diagnostics are unchanged. */
  diagnostics(): BackendDiagnostic[] {
    const keys = this.current();
    if (!keys) return [];
    return [
      {
        key: "encryption",
        level: "info",
        message: `client-side encryption: ${SNAPSHOT_ENCRYPTION_ALGORITHM}, key id ${keys.keyId}. Snapshot contents and file paths are encrypted; snapshot ids, timestamps, machine name, and the selected-path list in latest.json/history.json are authenticated but readable.`,
      },
    ];
  }

  private current() {
    if (this.provider && !this.keys)
      throw new SnapshotEncryptionError("key-unavailable", "Pi Sync encryption key was not loaded.");
    return this.keys;
  }
}
