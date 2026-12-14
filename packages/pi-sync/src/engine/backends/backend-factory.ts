import type { AnySyncConfig } from "../settings/settings-types.js";
import type { SyncBackend } from "./sync-backend.js";

export type SyncBackendFactory = {
  bivarianceHack(config: AnySyncConfig): SyncBackend | Promise<SyncBackend>;
}["bivarianceHack"];

export const createSyncBackend: SyncBackendFactory = async (config) => {
  const encryption = config.encryption ? await encryptionFor(config.encryption.keyFile) : undefined;
  switch (config.backend.type) {
    case "s3": {
      const { S3SyncBackend } = await import("./s3/s3-backend.js");
      return new S3SyncBackend(config.backend, undefined, encryption);
    }
    case "webdav": {
      const { WebDavSyncBackend } = await import("./webdav/webdav-backend.js");
      return new WebDavSyncBackend(config.backend, undefined, encryption);
    }
    case "git": {
      // Fail closed: Git stores one blob per file, so the snapshot envelope cannot protect it.
      if (encryption)
        throw new Error(
          "Client-side encryption is not supported for Git storage. Use R2, S3-compatible, or WebDAV storage.",
        );
      const { GitSyncBackend } = await import("./git/git-backend.js");
      return new GitSyncBackend(config.backend);
    }
  }
};

async function encryptionFor(keyFile: string) {
  const [{ encryptionKeyProvider }, { getEngineRoot }] = await Promise.all([
    import("../crypto/encryption-key.js"),
    import("../host.js"),
  ]);
  // The agent directory is the synchronized root; a key stored there could be published with the data.
  return encryptionKeyProvider(keyFile, () => [getEngineRoot()]);
}
