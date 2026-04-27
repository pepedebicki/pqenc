# NIST KAT vectors for ML-KEM-768

This directory holds the official Known-Answer-Test response file used by
`tests/kat.rs`. The file is **not** checked into the repository; download it
from NIST and place it here:

```
tests/kat/ml_kem_768.rsp
```

The integration test in `tests/kat.rs` skips automatically (with a stderr
notice and a passing exit) when this file is absent, so the test suite
remains green on machines that do not have it.

## Where to get the vectors

ML-KEM is standardized in **FIPS 203** (August 2024). The KAT response
files are published by NIST as part of CAVP / the FIPS 203 reference
material:

- FIPS 203 landing page: https://csrc.nist.gov/pubs/fips/203/final
- Cryptographic Algorithm Validation Program (CAVP):
  https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program

Look for the ML-KEM-768 KeyGen / Encap / Decap response files
(historically a `.rsp` file in the post-quantum reference bundle). Older
"Kyber768" round-3 vectors from the NIST PQC project are *not* a
substitute — the algorithm names match but bytes do not.

## Format expected by `tests/kat.rs`

The parser handles the standard NIST `.rsp` grammar:

```
[any header / parameter blocks in brackets — ignored]

count = 0
seed  = <hex>
pk    = <hex>
sk    = <hex>
ct    = <hex>
ss    = <hex>

count = 1
...
```

Records are separated by blank lines. Any of `pk`/`ek`, `sk`/`dk`, `ss`/`ssk`
aliases are accepted. Lines beginning with `#` or `[` are ignored.

## Status

The current test only validates record lengths (1184 / 2400 / 1088 / 32
bytes). The deterministic-API comparison against the vectors is left as a
TODO in `tests/kat.rs`; it requires enabling the `deterministic` feature
on the `ml-kem` crate.
