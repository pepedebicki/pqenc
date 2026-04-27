//! In-memory encrypt → decrypt demo that mirrors the `--explain` output of
//! the CLI. Run with:
//!
//! ```text
//! cargo run --example explain_demo
//! ```
//!
//! No files are written; everything happens in memory. The intent is to make
//! the KEM-DEM data flow concrete and inspectable.

use pqenc::crypto::{dem, kdf, kem};
use pqenc::explain::Explainer;
use pqenc::format::{Header, HEADER_LEN, KEM_CT_LEN, NONCE_LEN, SALT_LEN, TAG_LEN};
use pqenc::{ALGO_ML_KEM_768_AES256_GCM, HKDF_INFO};

use rand::rngs::OsRng;
use rand::RngCore;
use std::io;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let plaintext: &[u8] = b"The quick brown fox jumps over the lazy dog.\n";

    let stderr = io::stderr();
    let mut handle = stderr.lock();
    let mut ex = Explainer::new(&mut handle);

    ex.step(1, 5, "KEM keygen (ML-KEM-768)");
    let (pk, sk) = kem::keygen();
    ex.kv("public key", format!("{} bytes", kem::PUBLIC_KEY_LEN));
    ex.kv(
        "secret key",
        format!("{} bytes (not shown)", kem::SECRET_KEY_LEN),
    );

    ex.step(2, 5, "KEM encapsulation");
    let (kem_ct, ss) = kem::encapsulate(&pk)?;
    ex.kv("ciphertext", format!("{} bytes", KEM_CT_LEN));
    ex.kv(
        "shared secret",
        format!("{} bytes (not shown)", kem::SHARED_SECRET_LEN),
    );

    ex.step(3, 5, "HKDF-SHA256");
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let derived = kdf::derive_aes_key_nonce(ss.expose_secret(), &salt);
    ex.kv("salt", format!("{} bytes (random per file)", SALT_LEN));
    ex.kv(
        "info",
        format!("{:?}", std::str::from_utf8(HKDF_INFO).unwrap()),
    );
    ex.kv("output", "32 B key + 12 B nonce");

    ex.step(4, 5, "AES-256-GCM encrypt");
    let aead = dem::encrypt(&derived.key, &derived.nonce, plaintext)?;
    let payload_len = (aead.len() - TAG_LEN) as u64;
    ex.kv("plaintext", format!("{} bytes", plaintext.len()));
    ex.kv("ciphertext", format!("{} bytes", payload_len));
    ex.kv("auth tag", format!("{} bytes", TAG_LEN));

    ex.step(5, 5, "Assemble .pqe blob (in memory)");
    let header = Header {
        algo_id: ALGO_ML_KEM_768_AES256_GCM,
        flags: 0,
        kem_ct,
        nonce: derived.nonce,
        salt,
        payload_len,
    };
    let mut blob = Vec::with_capacity(HEADER_LEN + aead.len());
    header.write(&mut blob);
    blob.extend_from_slice(&aead);
    ex.kv("header", format!("{} bytes", HEADER_LEN));
    ex.kv("kem_ct", format!("{} bytes", KEM_CT_LEN));
    ex.kv("nonce", format!("{} bytes", NONCE_LEN));
    ex.kv("salt", format!("{} bytes", SALT_LEN));
    ex.kv("total", format!("{} bytes", blob.len()));

    // --- Decrypt path -------------------------------------------------------
    eprintln!();
    let mut ex = Explainer::new(&mut handle);
    ex.step(1, 3, "Parse header");
    let (parsed, rest) = Header::parse(&blob)?;
    ex.kv("algo_id", format!("0x{:02x}", parsed.algo_id));
    ex.kv("payload_len", parsed.payload_len);

    ex.step(2, 3, "KEM decapsulate + HKDF");
    let ss2 = kem::decapsulate(&sk, &parsed.kem_ct)?;
    let derived2 = kdf::derive_aes_key_nonce(ss2.expose_secret(), &parsed.salt);
    let nonce_match = derived2.nonce == parsed.nonce;
    ex.kv(
        "derived nonce vs header",
        if nonce_match { "match" } else { "MISMATCH" },
    );

    ex.step(3, 3, "AES-256-GCM decrypt");
    let needed = parsed.payload_len as usize + TAG_LEN;
    let recovered = dem::decrypt(&derived2.key, &derived2.nonce, &rest[..needed])?;
    ex.kv("recovered", format!("{} bytes", recovered.len()));

    assert_eq!(recovered, plaintext, "roundtrip mismatch");
    eprintln!("\nroundtrip OK");
    Ok(())
}
