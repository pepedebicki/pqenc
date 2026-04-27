//! AES-256-GCM data encapsulation wrapper.

use crate::{Error, Result};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};

/// Encrypt `plaintext` with AES-256-GCM. Returns `ciphertext || 16-byte tag`.
pub fn encrypt(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| Error::Key("AEAD encrypt failed".into()))
}

/// Decrypt `ciphertext_with_tag` with AES-256-GCM. Any error → `DecryptionFailed`.
pub fn decrypt(key: &[u8; 32], nonce: &[u8; 12], ciphertext_with_tag: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, ciphertext_with_tag)
        .map_err(|_| Error::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = [9u8; 32];
        let nonce = [4u8; 12];
        let pt = b"hello pqenc";
        let ct = encrypt(&key, &nonce, pt).unwrap();
        // GCM appends a 16-byte tag.
        assert_eq!(ct.len(), pt.len() + 16);
        let pt2 = decrypt(&key, &nonce, &ct).unwrap();
        assert_eq!(pt2, pt);
    }

    #[test]
    fn tamper_detected() {
        let key = [9u8; 32];
        let nonce = [4u8; 12];
        let mut ct = encrypt(&key, &nonce, b"hello pqenc").unwrap();
        ct[0] ^= 1;
        match decrypt(&key, &nonce, &ct) {
            Err(Error::DecryptionFailed) => {}
            other => panic!("expected DecryptionFailed, got {other:?}"),
        }
    }

    #[test]
    fn wrong_key_detected() {
        let key = [9u8; 32];
        let nonce = [4u8; 12];
        let ct = encrypt(&key, &nonce, b"hello pqenc").unwrap();
        let mut bad = key;
        bad[0] ^= 1;
        match decrypt(&bad, &nonce, &ct) {
            Err(Error::DecryptionFailed) => {}
            other => panic!("expected DecryptionFailed, got {other:?}"),
        }
    }
}
