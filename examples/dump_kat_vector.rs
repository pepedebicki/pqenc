//! Helper: generate a self-consistent ML-KEM-768 KAT vector from fixed seeds.
//!
//! Used once to seed `tests/kat.rs`'s inline regression vector. Run with:
//!   cargo run --example dump_kat_vector
//!
//! The output is intentionally deterministic: the seeds (`D`, `Z`, `M`) are
//! hard-coded so the vector reproduces byte-for-byte across builds of the
//! same `ml-kem` crate version. This is *not* a NIST conformance test — for
//! that, drop a real `tests/kat/ml_kem_768.rsp` into place.

use pqenc::crypto::kem::{decapsulate, encapsulate_deterministic, keygen_deterministic};

fn main() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];

    let (pk, sk) = keygen_deterministic(&d, &z);
    let (ct, ss_sender) = encapsulate_deterministic(&pk, &m).expect("encap");
    let ss_receiver = decapsulate(&sk, &ct).expect("decap");
    assert_eq!(ss_sender.expose_secret(), ss_receiver.expose_secret());

    println!("D    = {}", hex::encode(d));
    println!("Z    = {}", hex::encode(z));
    println!("M    = {}", hex::encode(m));
    println!("PK   = {}", hex::encode(pk.to_bytes()));
    println!("SK   = {}", hex::encode(sk.to_bytes()));
    println!("CT   = {}", hex::encode(ct));
    println!("SS   = {}", hex::encode(ss_sender.expose_secret()));
}
