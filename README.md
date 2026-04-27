# pqenc

Learning CLI for post-quantum file encryption with **ML-KEM-768** (FIPS 203,
formerly Kyber) as the key-encapsulation mechanism and **AES-256-GCM** as the
data-encapsulation mechanism. Implemented in Rust.

---

## Disclaimer

This is a **learning and experimentation tool**. Do not use it for production
data, third-party data, or anything you cannot afford to lose. The on-disk
`.pqe` format is private to this project; there are **no interoperability
guarantees** with `age`, PGP, OpenSSL, or any other tool. The format is
versioned and may change between releases. See
`docs/superpowers/specs/2026-04-25-pqenc-design.md` (§1) for the full
position statement.

---

## Build

```
cargo build --release
```

MSRV: Rust 1.75. No C toolchain or external build dependencies required.

### Windows note

On Windows the `windows-msvc` Rust target needs Visual Studio 2022 Build Tools
with the C++ workload (provides `link.exe` and the Windows SDK). Install once
with:

```
winget install Microsoft.VisualStudio.2022.BuildTools `
  --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Then in any new PowerShell session, dot-source `setenv.ps1` to import the MSVC
environment and switch rustup to `stable-msvc`:

```
. .\setenv.ps1
cargo build --release
```

The `windows-gnu` target (default on some rustup installs) additionally needs
a working MinGW with `dlltool.exe`; using MSVC is the path of least resistance
on Windows.

---

## Usage

### Generate a keypair

```
pqenc keygen --out alice                        # writes alice.pqpub + alice.pqsec
pqenc keygen --out alice --password             # secret key wrapped with Argon2id + AES-GCM
pqenc keygen --from-password --out alice        # only alice.pqpub is written;
                                                # the secret key is reconstructed
                                                # from the passphrase on demand
```

### Encrypt with a public key

```
pqenc encrypt --pubkey alice.pqpub --in notes.md
pqenc encrypt --pubkey alice.pqpub --in project/ --out project.pqe --explain
```

If `--in` is a directory, the contents are packed as a TAR archive in memory
before encryption (`FLAGS.is_archive = 1`).

### Encrypt with a passphrase-derived key

```
pqenc encrypt --from-password --in notes.md
```

Sender and receiver must share the passphrase. No key files are touched.

### Decrypt

```
pqenc decrypt --seckey alice.pqsec --in notes.md.pqe
pqenc decrypt --from-password --in notes.md.pqe --out notes.md --force
```

### Inspect a `.pqe` header

```
pqenc inspect notes.md.pqe
```

Reads only the header; never opens the AEAD payload, never needs a secret key.

---

## File format `.pqe`

Full details: `docs/superpowers/specs/2026-04-25-pqenc-design.md` §3.

| Offset  | Length | Field            | Description                                |
|---------|--------|------------------|--------------------------------------------|
| 0       | 4      | `MAGIC`          | ASCII `"PQE1"` (magic + format version 1)  |
| 4       | 1      | `ALGO_ID`        | `0x01` = ML-KEM-768 + AES-256-GCM          |
| 5       | 1      | `FLAGS`          | bit 0 = `is_archive` (TAR inside)          |
| 6       | 2      | `RESERVED`       | `0x0000`                                   |
| 8       | 1088   | `KEM_CIPHERTEXT` | ML-KEM-768 ciphertext                      |
| 1096    | 12     | `AEAD_NONCE`     | GCM nonce, derived via HKDF, stored        |
| 1108    | 32     | `HKDF_SALT`      | random per file                            |
| 1140    | 8      | `PAYLOAD_LEN`    | u64 little-endian (AEAD ciphertext length) |
| 1148    | N      | `AEAD_CT`        | AES-256-GCM ciphertext                     |
| 1148+N  | 16     | `AEAD_TAG`       | GCM auth tag                               |

Total size: `1164 + N` bytes.

---

## Security discipline

(Spec §7, condensed.)

- Secret keys are never logged; secret types implement neither `Debug` nor
  `Display` and zeroize on drop.
- AEAD-tag comparison is delegated to the `aes-gcm` crate; no hand-rolled
  equality checks on key material.
- Randomness comes exclusively from `rand::rngs::OsRng`.
- Passphrases are hashed with Argon2id (`m = 19 MiB, t = 2, p = 1`), salt
  16 bytes from `OsRng`. Context strings: `b"pqenc v1 kdf"` (HKDF info),
  `b"pqenc v1 seed"` (Argon2 secret).
- Every encryption uses a fresh KEM encapsulation and a fresh 32-byte HKDF
  salt; no key reuse.
- Passphrases are read interactively via `rpassword`; never from CLI args,
  environment variables, or files.
- Output writes are atomic (`tempfile::NamedTempFile::persist`).
- Existing outputs are never overwritten without `--force`.
- Decryption errors collapse to a single `DecryptionFailed` to avoid
  oracle-style side channels.

---

## Non-goals

(Spec §10.)

- Streaming / chunked encryption for files larger than RAM.
- Digital signatures (ML-DSA, Falcon, SPHINCS+).
- Multi-recipient encryption.
- Interoperability with `age`, PGP, OpenSSL, or any other tool.
- Key servers, web-of-trust, key distribution.
- GUI, daemon mode, file watching.
- Passphrases from environment variables, files, or CLI arguments.
- Hybrid schemes (ML-KEM + X25519). The `ALGO_ID` byte leaves room for
  this; v1 does not implement it.

---

## Testing

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all
cargo audit
```

`cargo audit` is wired into the CI workflow at `.github/workflows/ci.yml`.

The KAT integration test (`tests/kat.rs`) skips when the NIST response file
`tests/kat/ml_kem_768.rsp` is absent. See `tests/kat/ml_kem_768_README.md`
for where to obtain the official vectors.

---

## License

Licensed under either of

- MIT license
- Apache License, Version 2.0

at your option.
