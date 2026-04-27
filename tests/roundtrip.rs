//! Integration tests covering the full Encrypt → Decrypt roundtrip via
//! the library API (no CLI). Spec §8.2.

use pqenc::archive;
use pqenc::crypto::{dem, kdf, kem};
use pqenc::format::{FLAG_IS_ARCHIVE, HEADER_LEN, Header, SALT_LEN, TAG_LEN};
use pqenc::key;
use pqenc::{ALGO_ML_KEM_768_AES256_GCM, Error, MAGIC};

use rand::RngCore;
use rand::rngs::OsRng;
use std::fs;
use tempfile::tempdir;

/// Encrypt `plaintext` to a `.pqe` byte vector using `pk`. Mirrors the
/// production code path in `src/main.rs::encrypt`.
fn encrypt_bytes(pk: &kem::PublicKey, plaintext: &[u8], is_archive: bool) -> Vec<u8> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let (kem_ct, ss) = kem::encapsulate(pk).expect("encapsulate");
    let derived = kdf::derive_aes_key_nonce(ss.expose_secret(), &salt);
    let aead = dem::encrypt(&derived.key, &derived.nonce, plaintext).expect("aead encrypt");

    let header = Header {
        algo_id: ALGO_ML_KEM_768_AES256_GCM,
        flags: if is_archive { FLAG_IS_ARCHIVE } else { 0 },
        kem_ct,
        nonce: derived.nonce,
        salt,
        payload_len: (aead.len() - TAG_LEN) as u64,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + aead.len());
    header.write(&mut out);
    out.extend_from_slice(&aead);
    out
}

/// Decrypt a `.pqe` byte slice using `sk`. Returns `(plaintext, header)`.
fn decrypt_bytes(sk: &kem::SecretKey, blob: &[u8]) -> pqenc::Result<(Vec<u8>, Header)> {
    let (header, rest) = Header::parse(blob)?;
    let needed = header.payload_len as usize + TAG_LEN;
    let aead = &rest[..needed];
    let ss = kem::decapsulate(sk, &header.kem_ct)?;
    let derived = kdf::derive_aes_key_nonce(ss.expose_secret(), &header.salt);
    let pt = dem::decrypt(&derived.key, &derived.nonce, aead)?;
    Ok((pt, header))
}

#[test]
fn roundtrip_small_file() {
    let (pk, sk) = kem::keygen();
    let plaintext = b"hello pqenc!";
    let blob = encrypt_bytes(&pk, plaintext, false);
    let (pt, header) = decrypt_bytes(&sk, &blob).unwrap();
    assert_eq!(pt, plaintext);
    assert!(!header.is_archive());
}

#[test]
fn roundtrip_empty_file() {
    let (pk, sk) = kem::keygen();
    let blob = encrypt_bytes(&pk, b"", false);
    let (pt, _) = decrypt_bytes(&sk, &blob).unwrap();
    assert!(pt.is_empty());
}

#[test]
fn roundtrip_large_10mib_random() {
    let (pk, sk) = kem::keygen();
    let mut plaintext = vec![0u8; 10 * 1024 * 1024];
    OsRng.fill_bytes(&mut plaintext);
    let blob = encrypt_bytes(&pk, &plaintext, false);
    let (pt, _) = decrypt_bytes(&sk, &blob).unwrap();
    assert_eq!(pt.len(), plaintext.len());
    assert_eq!(pt, plaintext);
}

#[test]
fn roundtrip_directory_with_subdirs() {
    let (pk, sk) = kem::keygen();

    let src = tempdir().unwrap();
    let inner = src.path().join("inner");
    let deeper = inner.join("deep");
    fs::create_dir_all(&deeper).unwrap();
    fs::write(src.path().join("a.txt"), b"alpha").unwrap();
    fs::write(inner.join("b.txt"), b"bravo").unwrap();
    fs::write(deeper.join("c.txt"), b"charlie").unwrap();

    let tar_bytes = archive::pack_dir(src.path()).unwrap();
    let blob = encrypt_bytes(&pk, &tar_bytes, true);

    let (pt, header) = decrypt_bytes(&sk, &blob).unwrap();
    assert!(header.is_archive());
    assert_eq!(pt, tar_bytes);

    let dst = tempdir().unwrap();
    archive::unpack(&pt, dst.path()).unwrap();

    // Find the (single) extracted root directory.
    let roots: Vec<_> = fs::read_dir(dst.path()).unwrap().collect();
    assert_eq!(roots.len(), 1);
    let root = roots.into_iter().next().unwrap().unwrap().path();
    assert_eq!(fs::read(root.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(root.join("inner/b.txt")).unwrap(), b"bravo");
    assert_eq!(fs::read(root.join("inner/deep/c.txt")).unwrap(), b"charlie");
}

#[test]
fn roundtrip_from_password_mode() {
    let (pk, sk) = key::derive_keypair_from_passphrase("correct horse battery staple").unwrap();
    let plaintext = b"passphrase-derived keys still work";
    let blob = encrypt_bytes(&pk, plaintext, false);
    let (pt, _) = decrypt_bytes(&sk, &blob).unwrap();
    assert_eq!(pt, plaintext);
}

#[test]
fn from_password_decrypt_with_wrong_passphrase_fails() {
    let (pk, _sk) = key::derive_keypair_from_passphrase("right one").unwrap();
    let blob = encrypt_bytes(&pk, b"top secret", false);

    // Recover sk from a *different* passphrase.
    let (_pk2, sk_wrong) = key::derive_keypair_from_passphrase("wrong one").unwrap();
    match decrypt_bytes(&sk_wrong, &blob) {
        Err(Error::DecryptionFailed) => {}
        other => panic!("expected DecryptionFailed, got {other:?}"),
    }
}

#[test]
fn wrong_secret_key_yields_decryption_failed() {
    let (pk, _sk) = kem::keygen();
    let (_pk2, sk_other) = kem::keygen();
    let blob = encrypt_bytes(&pk, b"secret", false);
    match decrypt_bytes(&sk_other, &blob) {
        Err(Error::DecryptionFailed) => {}
        other => panic!("expected DecryptionFailed, got {other:?}"),
    }
}

#[test]
fn bit_flip_in_aead_ciphertext_yields_decryption_failed() {
    let (pk, sk) = kem::keygen();
    let mut blob = encrypt_bytes(&pk, b"hello pqenc!", false);
    // Flip a bit inside the AEAD ciphertext (right after the header).
    let idx = HEADER_LEN + 1;
    blob[idx] ^= 0x01;
    match decrypt_bytes(&sk, &blob) {
        Err(Error::DecryptionFailed) => {}
        other => panic!("expected DecryptionFailed, got {other:?}"),
    }
}

#[test]
fn bit_flip_in_aead_tag_yields_decryption_failed() {
    let (pk, sk) = kem::keygen();
    let mut blob = encrypt_bytes(&pk, b"hello pqenc!", false);
    let last = blob.len() - 1;
    blob[last] ^= 0x80;
    match decrypt_bytes(&sk, &blob) {
        Err(Error::DecryptionFailed) => {}
        other => panic!("expected DecryptionFailed, got {other:?}"),
    }
}

#[test]
fn tampered_magic_yields_format_error() {
    let (pk, sk) = kem::keygen();
    let mut blob = encrypt_bytes(&pk, b"hi", false);
    assert_eq!(&blob[..4], MAGIC);
    blob[0] = b'X';
    match decrypt_bytes(&sk, &blob) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}

#[test]
fn tampered_version_byte_in_magic_yields_format_error() {
    // The `1` in "PQE1" is the format version; bumping it makes the magic
    // unrecognizable. We get Error::Format("bad magic ...").
    let (pk, sk) = kem::keygen();
    let mut blob = encrypt_bytes(&pk, b"hi", false);
    blob[3] = b'2';
    match decrypt_bytes(&sk, &blob) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}

#[test]
fn tampered_algo_id_yields_unsupported_algo() {
    let (pk, sk) = kem::keygen();
    let mut blob = encrypt_bytes(&pk, b"hi", false);
    blob[4] = 0xEE;
    match decrypt_bytes(&sk, &blob) {
        Err(Error::UnsupportedAlgo(0xEE)) => {}
        other => panic!("expected UnsupportedAlgo, got {other:?}"),
    }
}

#[test]
fn tampered_reserved_bytes_yield_format_error() {
    let (pk, sk) = kem::keygen();
    let mut blob = encrypt_bytes(&pk, b"hi", false);
    blob[6] = 0x42;
    match decrypt_bytes(&sk, &blob) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}
