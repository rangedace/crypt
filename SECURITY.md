# Security

## Reporting a vulnerability

Contact the repository owner privately using their GitHub profile contact information, or use the repository's **Security → Report a vulnerability** option when enabled. Include the Crypt version, operating system, expected behavior and a description using disposable test data. Keep passwords, confidential files and sensitive incident details out of public issues.

## Protection boundary

Crypt protects the contents of a file against readers who lack its password and verifies the integrity of the encrypted stream. Anyone who knows the password can generate a valid replacement file. An older valid encrypted file can also be replayed. Keep trusted backups and use independent signatures if provenance or rollback detection matters.

Choose a high-entropy password. Argon2id raises the cost of each offline guess. There is no password reset or recovery key. File size and format parameters are public. The original source remains on disk after each successful operation.

The v1 AES-GCM format has no key commitment. Keep password-based decryption local. A service that accepts untrusted ciphertexts and exposes decryption outcomes under a secret password introduces a different threat model.

## Local system and interruptions

Use a trusted computer and a destination directory where other users cannot replace files. During decryption, authenticated chunks can reach the temporary file before the final record is checked. On Windows, Crypt creates plaintext with a protected DACL granting full access to the owner and Local System. This ACL also applies to the published plaintext on NTFS. Volumes such as FAT and exFAT cannot enforce it. Unix output files allow access only to the owner.

Crypt reads redirected passwords into a bounded buffer and requests zeroization of its password, key material, Argon2 workspace and streaming buffer. It sets the Unix core-file size limit to zero and disables Linux process dumpability before parsing arguments. The OS, shell, dependencies, process arguments, swap and external crash collectors can retain copies. Cleanup unlinks temporary files and cannot promise physical erasure on disk.

Ctrl+C during processing requests cancellation. Pending key derivation or synchronous I/O can delay acknowledgment. A second interrupt forces exit and can leave a `.crypt-*` file, as can a hard kill, system shutdown or power loss. Ordinary cancellation discards the temporary output before publication. Unix also syncs the parent directory after publication. An error at this last step identifies the already published output. Inspect leftovers only after confirming the corresponding process has exited. Use encrypted storage when plaintext remnants are a concern.

Use a stable source file on a trusted filesystem throughout the operation. Concurrent writes can produce inconsistent source contents, especially on Unix. The no-overwrite operation protects an existing output at publication time. Network shares and unusual filesystems may provide different durability guarantees.

CI checks dependency advisories. An independent audit is still outstanding. The repository records the findings of its [internal security review](AUDIT-SECURITE.md).
