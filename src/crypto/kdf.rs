//! Key-derivation functions: HKDF-SHA256 + Argon2id.

use crate::{ARGON2_CONTEXT, HKDF_INFO, Result, error::Error};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

/// Output of [`derive_aes_key_nonce`]: 32 bytes AES-256 key + 12 bytes GCM nonce.
pub struct DerivedKeyNonce {
    pub key: [u8; 32],
    pub nonce: [u8; 12],
}

impl Drop for DerivedKeyNonce {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

/// HKDF-SHA256 expand the KEM shared secret into AES-256 key + GCM nonce.
///
/// `info` is fixed to `b"pqenc v1 kdf"` (spec §7).
pub fn derive_aes_key_nonce(shared_secret: &[u8], salt: &[u8; 32]) -> DerivedKeyNonce {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut okm = [0u8; 44];
    hk.expand(HKDF_INFO, &mut okm)
        .expect("44 bytes is well within HKDF-SHA256 output limit");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    okm.zeroize();
    DerivedKeyNonce { key, nonce }
}

/// Argon2id parameters per spec §7: m = 19 MiB, t = 2, p = 1.
pub fn argon2_params() -> Params {
    Params::new(19 * 1024, 2, 1, Some(32))
        .expect("hard-coded Argon2 params are well-formed")
}

/// Derive a 32-byte seed from a passphrase via Argon2id.
///
/// `salt` must be at least 8 bytes (we use 16 in this project).
pub fn derive_seed_from_passphrase(passphrase: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    let argon = Argon2::new_with_secret(
        ARGON2_CONTEXT,
        Algorithm::Argon2id,
        Version::V0x13,
        argon2_params(),
    )
    .map_err(|e| Error::Key(format!("argon2 init: {e}")))?;
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|e| Error::Key(format!("argon2: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_output_length() {
        let ss = [1u8; 32];
        let salt = [2u8; 32];
        let d = derive_aes_key_nonce(&ss, &salt);
        assert_eq!(d.key.len(), 32);
        assert_eq!(d.nonce.len(), 12);
    }

    #[test]
    fn hkdf_deterministic() {
        let ss = [1u8; 32];
        let salt = [2u8; 32];
        let a = derive_aes_key_nonce(&ss, &salt);
        let b = derive_aes_key_nonce(&ss, &salt);
        assert_eq!(a.key, b.key);
        assert_eq!(a.nonce, b.nonce);
    }

    #[test]
    fn hkdf_differs_with_salt() {
        let ss = [1u8; 32];
        let a = derive_aes_key_nonce(&ss, &[2u8; 32]);
        let b = derive_aes_key_nonce(&ss, &[3u8; 32]);
        assert_ne!(a.key, b.key);
    }

    #[test]
    fn argon2id_seed_deterministic() {
        let salt = b"sixteen-byte-salt"; // 17 — fine, >= 8
        let a = derive_seed_from_passphrase(b"hunter2", salt).unwrap();
        let b = derive_seed_from_passphrase(b"hunter2", salt).unwrap();
        assert_eq!(a, b);
        let c = derive_seed_from_passphrase(b"hunter3", salt).unwrap();
        assert_ne!(a, c);
    }
}
