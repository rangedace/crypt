# Changelog

## 1.0.1 — 2026-12-10

- Strip one leading UTF-8 BOM from piped passwords. To recover a 1.0.0 file whose password included a BOM, send two leading BOMs on stdin. The binary format stays at v1.
- Warn on short encryption passwords, clear redirected input buffers and restrict Unix core dumps.
- Protect restored Windows files with an owner and Local System ACL, sync Unix directory entries after publication and handle repeated interrupts.
- Pin Rust, enable MSVC Control Flow Guard and release overflow checks, verify source-path remapping and configure signed archive provenance and dependency checks.

## 1.0.0 — 2026-12-09

- Initial CLI for password-based encryption and decryption of a single file.
- Format v1 uses Argon2id and AES-256-GCM in authenticated 1 MiB STREAM records.
- Added hidden password prompts, password input from a pipe, progress reporting and no-overwrite publication.
- Added Windows, Linux and macOS builds and SHA-256 manifests for manual releases.
