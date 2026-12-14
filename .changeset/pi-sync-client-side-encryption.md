---
"@narumitw/pi-sync": minor
---

Add optional client-side encryption for R2, S3-compatible, and WebDAV setups. Set `encryption.keyFile` on a sync setup with settings version 10 to publish AES-256-GCM snapshots with authenticated pointer and history metadata. The key is read from a file outside the agent directory and is never stored in settings. Secret scanning still runs before encryption. Encrypted setups refuse unencrypted remote data, setups without a key refuse encrypted data, and Git storage rejects the option.
