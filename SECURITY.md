# Security

## Reporting a vulnerability

Contact the repository owner privately using their GitHub profile contact information, or use the repository's **Security → Report a vulnerability** option when enabled. Include the Crypt version, operating system, expected behavior and a description using disposable test data. Keep passwords, confidential files and sensitive incident details out of public issues.

## Protection boundary

Crypt protects the contents of a file against readers who lack its password and verifies the integrity of the encrypted stream. Anyone who knows the password can generate a valid replacement file. An older valid encrypted file can also be replayed. Keep trusted backups and use independent signatures if provenance or rollback detection matters.

Choose a high-entropy password. Argon2id raises the cost of each offline guess. There is no password reset or recovery key. File size and format parameters are public. The original source remains on disk after each successful operation.

## Local system and interruptions

Use a trusted computer and a destination directory whose permissions restrict other users' access and ability to replace files. This is especially important on Windows, where temporary files inherit directory access controls. During decryption, successfully authenticated chunks can exist in the temporary file before the final record is checked.

Crypt requests zeroization of its password, key material, Argon2 workspace and streaming buffer. The OS, shell, dependencies, process arguments, swap and crash dumps can retain other copies. Cleanup unlinks temporary files and cannot promise physical erasure on disk.

Ctrl+C during processing requests cancellation. Pending key derivation or synchronous I/O can delay acknowledgment. Errors and handled cancellations discard temporary output. A hard kill, system shutdown or power loss can leave a `.crypt-*` file in the destination directory. Inspect leftovers only after confirming the corresponding process has exited. Use encrypted storage when plaintext remnants are a concern.

Use a stable source file on a trusted filesystem throughout the operation. Concurrent writes can produce inconsistent source contents, especially on Unix. The no-overwrite operation protects an existing output at publication time. Network shares and unusual filesystems may provide different durability guarantees.

Dependency advisories are checked by CI. Crypt 1.0.0 has not undergone an independent security audit.
