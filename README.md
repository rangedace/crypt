# Crypt

Crypt encrypts a single file with a password and can restore its contents on Windows, Linux or macOS. The Windows x64 release is a standalone console executable for Windows 10 and 11. It runs offline as a regular user.

## First use

Place `crypt.exe` in a directory of your choice. In PowerShell, compare the following hash with the entry for `crypt.exe` in the release's `SHA256SUMS.txt`.

```powershell
Get-FileHash .\crypt.exe -Algorithm SHA256
```

Encrypt a file. Crypt asks for the password twice with keyboard echo disabled and creates `test.png.enc` beside the original.

```powershell
.\crypt.exe -f test.png
```

Decrypt with a single hidden prompt. With the original still present, choose a fresh destination.

```powershell
.\crypt.exe -d -f test.png.enc -o restored.png
```

If `test.png` is absent, `.\crypt.exe -d -f test.png.enc` restores that name. For an encrypted file without the lowercase `.enc` suffix, supply `-o`.

## Options

| Option | Meaning |
| --- | --- |
| `-f, --file <FILE>` | Required source path. Quote paths containing spaces. |
| `-d, --decrypt` | Decrypt. Encryption is the default. |
| `-o, --output <OUTPUT>` | Create this new file in an existing directory. |
| `-p, --password <PASSWORD>` | Supply the password as a process argument. Emits a warning. |
| `--password-stdin` | Read one password line from a pipe or redirected standard input. |
| `-q, --quiet` | Suppress progress and success output. Errors, prompts and the argument warning remain visible. |
| `-h, --help` | Print help. |
| `-V, --version` | Print the version. |

```powershell
.\crypt.exe -f "holiday photo.jpg" -o encrypted.enc
.\crypt.exe -f test.png -p "example-only"
.\crypt.exe -d -f test.png.enc -p "example-only" -o copy.png
```

Process arguments can be inspected and shells may save literal passwords in history. For automation, pipe a secret manager's output directly to Crypt. For example, with PowerShell 7 and an existing SecretManagement vault entry:

```powershell
Get-Secret -Name CryptPassword -AsPlainText | .\crypt.exe -q -f test.png --password-stdin
```

The two noninteractive password options are mutually exclusive and require no confirmation. Stdin accepts 1–4096 password bytes, removes a terminating LF or CRLF and preserves spaces. Use UTF-8 without a BOM to match interactive Unicode passwords. Encoding settings on the producing shell can change those bytes. The interactive and argument forms also limit passwords to 4096 UTF-8 bytes.

Progress appears on an interactive terminal. The summary reports total processing time from key derivation through publication and average throughput in plaintext MiB/s. Status and errors go to stderr. Success exits with code 0. Automation should treat any nonzero code as failure.

## Security and resource use

- Argon2id derives a fresh 256-bit file key from the password and a random 128-bit salt. Its fixed profile uses 64 MiB, three passes and one lane. Strict header checks bound the cost before key derivation.
- RustCrypto AES-256-GCM and STREAM-BE32 authenticate the complete header, each record's position and the final record. The OS supplies fresh randomness for every salt and 56-bit nonce prefix. AES uses hardware acceleration on supported CPUs.
- Data passes through a reusable 1 MiB buffer. Version 1 accepts empty files and files up to 64 GiB. Free space in the output directory must accommodate the complete result.
- Crypt writes a temporary file in the output directory and publishes it with a no-overwrite operation. Decryption verifies all tags and the end of the stream before publication. Source files are preserved. Use a private destination directory, as the temporary file contains decrypted bytes during restoration.
- Use a long, unique passphrase and keep a recoverable copy of it. Anyone with a copy of the ciphertext can guess passwords offline. Password loss prevents recovery. The format exposes file length, and the default output path reveals the original filename.

The byte layout, nonce construction and record boundaries are specified in the [binary format](docs/FORMAT.md). Operational limits and vulnerability reporting are described in [SECURITY.md](SECURITY.md).

## Build and test

Install current stable Rust with rustup. Windows source builds need the x64 MSVC linker and Windows SDK, available through the Visual Studio C++ Build Tools. The Windows release links the C runtime statically. Linux and macOS builds use their native toolchains.

```sh
rustup update stable
rustup default stable
rustup component add rustfmt clippy
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo install cargo-audit --locked
cargo audit
cargo build --release --locked
```

On Windows, build the release for the explicit target:

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release --locked --target x86_64-pc-windows-msvc
.\target\x86_64-pc-windows-msvc\release\crypt.exe --version
```

The lockfile records the dependency versions. Building and auditing require access to crates and advisory data unless already provisioned. The installed CLI has no network or telemetry functionality.

CI formats, lints, tests and builds on all three platforms, and checks the lockfile against RustSec advisories. Pushing a version tag matching the package version (for example `v1.0.0`) builds per-platform tarballs with the executable, MIT license and a binary SHA-256 manifest. Each Actions artifact also contains the archive's SHA-256 checksum. Download the artifacts from the workflow run to attach them to a manual GitHub release.
