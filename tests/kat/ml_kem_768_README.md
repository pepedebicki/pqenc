# NIST KAT vectors for ML-KEM-768

This directory holds optional Known-Answer-Test response files used by
`tests/kat.rs`. The vector file itself is **not** checked into the repository;
download it from NIST and place it here:

```
tests/kat/ml_kem_768.rsp
```

The integration test in `tests/kat.rs` skips this layer automatically (with a
stderr notice and a passing exit) when the file is absent. An additional
inline regression vector hard-coded in `tests/kat.rs` runs unconditionally and
catches accidental crypto-output drift across `ml-kem` crate upgrades.

## Where to get the vectors

ML-KEM is standardized in **FIPS 203** (August 2024). KAT response files are
published by NIST as part of CAVP / the FIPS 203 reference material:

- FIPS 203 landing page: https://csrc.nist.gov/pubs/fips/203/final
- Cryptographic Algorithm Validation Program (CAVP):
  https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program

Look for the ML-KEM-768 KeyGen / Encap / Decap response files (a `.rsp` file
in the post-quantum reference bundle). Older "Kyber768" round-3 vectors from
the NIST PQC project are *not* a substitute — the algorithm names match but
the byte outputs do not.

## Format expected by `tests/kat.rs`

The parser handles the modern ACVP / NIST `.rsp` grammar with the FIPS-203
seed split into `d` / `z` / `m`:

```
[any bracketed parameter blocks — ignored]

count = 0
d  = <64 hex chars>     # KeyGen seed half
z  = <64 hex chars>     # KeyGen seed half
m  = <64 hex chars>     # Encap randomness
pk = <hex>              # alias: ek
sk = <hex>              # alias: dk
ct = <hex>              # alias: c
ss = <hex>              # aliases: ssk, k

count = 1
...
```

Records are separated by blank lines. Lines beginning with `#` or `[` are
ignored. The legacy 48-byte `seed` field from the older NIST PQC KAT
generator is parsed but not used for KeyGen (it seeds AES-CTR_DRBG, not
`d || z` directly).

A record that supplies only `(sk, ct, ss)` is verified via decap-only.

## What the test verifies

When the file is present, every record is checked end-to-end:

1. `keygen_deterministic(d, z)` → byte-equal to `pk` and `sk`.
2. `encapsulate_deterministic(pk, m)` → byte-equal to `ct` and `ss`.
3. `decapsulate(sk, ct)` → byte-equal to `ss`.

Any mismatch fails the test.
