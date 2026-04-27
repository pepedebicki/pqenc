//! NIST KAT integration test scaffold for ML-KEM-768 (spec §8.4).
//!
//! This test is intentionally tolerant of a missing vector file: when
//! `tests/kat/ml_kem_768.rsp` is absent the test logs a skip message and
//! returns successfully. The vector file is *not* checked into the repo;
//! see `tests/kat/ml_kem_768_README.md` for where to download it.
//!
//! Why this is a scaffold (not a fully wired check): the deterministic
//! KeyGen / Encap entry points of the `ml-kem` crate live behind the
//! crate's `deterministic` Cargo feature, which is not currently enabled
//! in this project's `Cargo.toml`. Wiring up the actual byte-by-byte
//! comparison therefore needs either a build config change or a separate
//! KAT-only test crate. For now we parse the file (if it exists) and
//! TODO out the cryptographic comparison so that the skip path remains
//! reliable on every developer machine.

use std::fs;
use std::path::PathBuf;

#[test]
fn ml_kem_768_kat_vectors() {
    let path: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("kat")
        .join("ml_kem_768.rsp");

    if !path.exists() {
        eprintln!(
            "KAT vector file missing at {} — skipping (see tests/kat/ml_kem_768_README.md)",
            path.display()
        );
        return;
    }

    let text = fs::read_to_string(&path).expect("read .rsp file");
    let records = parse_rsp(&text);
    assert!(
        !records.is_empty(),
        "parsed zero KAT records from {}",
        path.display()
    );

    for rec in &records {
        run_one(rec);
    }

    eprintln!("ML-KEM-768 KAT: {} record(s) processed", records.len());
}

#[derive(Debug, Default)]
struct KatRecord {
    count: Option<u32>,
    seed: Option<Vec<u8>>,
    pk: Option<Vec<u8>>,
    sk: Option<Vec<u8>>,
    ct: Option<Vec<u8>>,
    ss: Option<Vec<u8>>,
}

/// Parse the NIST `.rsp` format. Records are separated by blank lines and
/// consist of `key = hex_value` pairs. Lines starting with `#` or `[`
/// (header / parameter blocks) are ignored.
fn parse_rsp(text: &str) -> Vec<KatRecord> {
    let mut out = Vec::new();
    let mut cur = KatRecord::default();
    let mut have_any = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if have_any {
                out.push(std::mem::take(&mut cur));
                have_any = false;
            }
            continue;
        }
        if line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "count" => {
                cur.count = val.parse().ok();
                have_any = true;
            }
            "seed" => {
                cur.seed = hex_decode(val);
                have_any = true;
            }
            "pk" | "ek" => {
                cur.pk = hex_decode(val);
                have_any = true;
            }
            "sk" | "dk" => {
                cur.sk = hex_decode(val);
                have_any = true;
            }
            "ct" => {
                cur.ct = hex_decode(val);
                have_any = true;
            }
            "ss" | "ssk" => {
                cur.ss = hex_decode(val);
                have_any = true;
            }
            _ => {}
        }
    }
    if have_any {
        out.push(cur);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    hex::decode(s).ok()
}

/// Per-record KAT verification.
///
/// TODO: enable the `deterministic` feature on the `ml-kem` dependency and
/// wire this up to:
///   1. `MlKem768::generate_deterministic(d, z)` from the seed → assert pk/sk.
///   2. `EncapsulationKey::encapsulate_deterministic(m)` → assert ct/ss.
///   3. `DecapsulationKey::decapsulate(ct)` → assert ss.
///
/// Until then we only sanity-check that the parsed lengths are plausible.
fn run_one(rec: &KatRecord) {
    if let Some(pk) = &rec.pk {
        assert_eq!(pk.len(), 1184, "pk length mismatch (expected 1184)");
    }
    if let Some(sk) = &rec.sk {
        assert_eq!(sk.len(), 2400, "sk length mismatch (expected 2400)");
    }
    if let Some(ct) = &rec.ct {
        assert_eq!(ct.len(), 1088, "ct length mismatch (expected 1088)");
    }
    if let Some(ss) = &rec.ss {
        assert_eq!(ss.len(), 32, "ss length mismatch (expected 32)");
    }
    // Cryptographic equality checks intentionally not yet wired up; see TODO above.
    let _ = rec.count;
    let _ = &rec.seed;
}
