# Crypt binary format v1

A file consists of one fixed 55-byte header followed immediately by one or more authenticated records. All header integers are unsigned and little-endian. Offsets are measured in bytes from the start of the file.

| Offset | Bytes | Field | Value in v1 |
| ---: | ---: | --- | --- |
| 0 | 8 | Magic | ASCII `CRYPTENC` |
| 8 | 1 | Format version | 1 |
| 9 | 1 | Cipher suite | 1 = AES-256-GCM with STREAM-BE32 |
| 10 | 1 | KDF | 1 = Argon2id version 0x13 |
| 11 | 1 | Reserved flags | 0 |
| 12 | 4 | Argon2 memory in KiB | 65536 |
| 16 | 4 | Argon2 passes | 3 |
| 20 | 4 | Argon2 lanes | 1 |
| 24 | 16 | Salt | Random per file |
| 40 | 7 | Nonce prefix | Random per file |
| 47 | 8 | Plaintext length L in bytes | 0 through 2^36 inclusive |

Readers reject unknown identifiers, flags and KDF values before deriving a key. The profile fixes CPU and memory cost even for attacker-supplied headers. Each encryption draws the salt and prefix together from the OS CSPRNG. Apply Argon2id to the password bytes and salt to derive exactly 32 bytes, used directly as the AES key. Argon2 secret and associated data are empty.

## Records

Let C = 1,048,576. The record count is N = max(1, ceil(L / C)). Each record contains ciphertext in plaintext order followed by its full 16-byte GCM tag. The first N − 1 records each cover C plaintext bytes. The last covers L − (N − 1) × C bytes. For an empty file there is one final tag with an empty ciphertext. A positive exact multiple of C ends with a full final record.

Use the RustCrypto STREAM-BE32 construction. The 12-byte GCM nonce is the 7-byte prefix, the zero-based record index as a **big-endian** 32-bit integer, then one byte equal to 1 for the last record or 0 otherwise. Every invocation uses the entire original 55-byte header as associated data. There is no padding, record-length word or footer. File size must equal 55 + L + 16 × N, and EOF must immediately follow the last tag.

Nonce indices are unique within each file. Across files, safety depends on fresh random salts and prefixes from a functioning OS RNG. The 64 GiB limit bounds data processed under one derived key and keeps record counters far below exhaustion. Header binding, index binding and the final flag detect tampering, reordered records and shortened streams. A decoder verifies every tag and EOF before publishing any destination file.

The format carries file contents only. Names, timestamps, permissions and filesystem-specific streams are outside the format. Plaintext length and KDF settings are visible in the header.

## Compatibility vector

The ASCII password `format-v1-test`, salt `000102030405060708090a0b0c0d0e0f` and nonce prefix `10111213141516` give the key `e6bdeef1b2b129c8c9f05be61d82e5f9352fbc14deab99cfc780743877a22506`. The five ASCII plaintext bytes `Crypt` produce the following complete v1 file in hex. The CLI integration suite checks this vector against an independent Node.js/OpenSSL calculation.

```text
4352595054454e4301010100000001000300000001000000
000102030405060708090a0b0c0d0e0f10111213141516
0500000000000000a17c524994f76451d845ab8e1b518cf7674f04f741
```

## References

- [RustCrypto AEAD-STREAM](https://docs.rs/aead-stream/0.6.0/aead_stream/)
- [Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance](https://eprint.iacr.org/2015/189)
- [Argon2 specification, RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)
