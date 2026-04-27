//! ML-KEM-768 wrapper.
//!
//! Provides a thin, project-specific API on top of the `ml-kem` crate so the
//! rest of the codebase only sees fixed-length byte slices and our own error
//! type.

use crate::{Error, Result};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{
    array::Array,
    kem::{DecapsulationKey, EncapsulationKey},
    EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768,
};
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PUBLIC_KEY_LEN: usize = 1184;
pub const SECRET_KEY_LEN: usize = 2400;
pub const CIPHERTEXT_LEN: usize = 1088;
pub const SHARED_SECRET_LEN: usize = 32;

type Inner768 = MlKem768;
type Ek = EncapsulationKey<ml_kem::MlKem768Params>;
type Dk = DecapsulationKey<ml_kem::MlKem768Params>;

/// ML-KEM-768 public (encapsulation) key.
pub struct PublicKey(Ek);

/// ML-KEM-768 secret (decapsulation) key. Zeroizes its bytes on drop.
pub struct SecretKey(Dk);

impl ZeroizeOnDrop for SecretKey {}

/// 32-byte shared secret, zeroized on drop. Not `Debug`/`Display`.
pub struct SharedSecret([u8; SHARED_SECRET_LEN]);

impl SharedSecret {
    pub fn expose_secret(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PublicKey {
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(self.0.as_bytes().as_slice());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::Key(format!(
                "public key has wrong length: {} (expected {})",
                bytes.len(),
                PUBLIC_KEY_LEN
            )));
        }
        let arr: Array<u8, _> = Array::try_from(bytes)
            .map_err(|_| Error::Key("public-key array conversion failed".into()))?;
        Ok(Self(Ek::from_bytes(&arr)))
    }
}

impl SecretKey {
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LEN] {
        let mut out = [0u8; SECRET_KEY_LEN];
        out.copy_from_slice(self.0.as_bytes().as_slice());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_LEN {
            return Err(Error::Key(format!(
                "secret key has wrong length: {} (expected {})",
                bytes.len(),
                SECRET_KEY_LEN
            )));
        }
        let arr: Array<u8, _> = Array::try_from(bytes)
            .map_err(|_| Error::Key("secret-key array conversion failed".into()))?;
        Ok(Self(Dk::from_bytes(&arr)))
    }
}

/// Generate a fresh ML-KEM-768 keypair using `OsRng`.
pub fn keygen() -> (PublicKey, SecretKey) {
    let mut rng = OsRng;
    let (dk, ek) = <Inner768 as KemCore>::generate(&mut rng);
    (PublicKey(ek), SecretKey(dk))
}

/// Encapsulate a fresh shared secret to `pk`.
///
/// Returns the 1088-byte ciphertext + the 32-byte shared secret.
pub fn encapsulate(pk: &PublicKey) -> Result<([u8; CIPHERTEXT_LEN], SharedSecret)> {
    let mut rng = OsRng;
    let (ct, ss) =
        pk.0.encapsulate(&mut rng)
            .map_err(|_| Error::Key("KEM encapsulation failed".into()))?;
    let mut ct_out = [0u8; CIPHERTEXT_LEN];
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = [0u8; SHARED_SECRET_LEN];
    ss_out.copy_from_slice(ss.as_slice());
    Ok((ct_out, SharedSecret(ss_out)))
}

/// Decapsulate `ct` using `sk`. Failure is mapped to [`Error::DecryptionFailed`]
/// to avoid leaking the failure cause.
pub fn decapsulate(sk: &SecretKey, ct: &[u8; CIPHERTEXT_LEN]) -> Result<SharedSecret> {
    let arr: Array<u8, _> = Array::try_from(&ct[..]).map_err(|_| Error::DecryptionFailed)?;
    let ss =
        sk.0.decapsulate(&arr)
            .map_err(|_| Error::DecryptionFailed)?;
    let mut ss_out = [0u8; SHARED_SECRET_LEN];
    ss_out.copy_from_slice(ss.as_slice());
    Ok(SharedSecret(ss_out))
}

/// Deterministic key generation from FIPS 203 seeds `d` and `z` (each 32 B).
///
/// **Test / KAT use only.** Not part of the public CLI surface — production
/// code MUST go through [`keygen`] which sources entropy from `OsRng`.
#[doc(hidden)]
pub fn keygen_deterministic(d: &[u8; 32], z: &[u8; 32]) -> (PublicKey, SecretKey) {
    let d_arr: Array<u8, _> = Array::try_from(&d[..]).expect("32-byte seed");
    let z_arr: Array<u8, _> = Array::try_from(&z[..]).expect("32-byte seed");
    let (dk, ek) = <Inner768 as KemCore>::generate_deterministic(&d_arr, &z_arr);
    (PublicKey(ek), SecretKey(dk))
}

/// Deterministic encapsulation from FIPS 203 randomness `m` (32 B).
///
/// **Test / KAT use only.** See [`keygen_deterministic`].
#[doc(hidden)]
pub fn encapsulate_deterministic(
    pk: &PublicKey,
    m: &[u8; 32],
) -> Result<([u8; CIPHERTEXT_LEN], SharedSecret)> {
    let m_arr: Array<u8, _> = Array::try_from(&m[..]).expect("32-byte m");
    let (ct, ss) =
        pk.0.encapsulate_deterministic(&m_arr)
            .map_err(|_| Error::Key("KEM deterministic encapsulation failed".into()))?;
    let mut ct_out = [0u8; CIPHERTEXT_LEN];
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = [0u8; SHARED_SECRET_LEN];
    ss_out.copy_from_slice(ss.as_slice());
    Ok((ct_out, SharedSecret(ss_out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_size_constants_match_crate() {
        let (pk, sk) = keygen();
        assert_eq!(pk.to_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(sk.to_bytes().len(), SECRET_KEY_LEN);
    }

    #[test]
    fn encap_then_decap_roundtrips() {
        let (pk, sk) = keygen();
        let (ct, ss1) = encapsulate(&pk).unwrap();
        let ss2 = decapsulate(&sk, &ct).unwrap();
        assert_eq!(ss1.expose_secret(), ss2.expose_secret());
        assert_eq!(ct.len(), CIPHERTEXT_LEN);
    }

    #[test]
    fn pubkey_bytes_roundtrip() {
        let (pk, _sk) = keygen();
        let bytes = pk.to_bytes();
        let pk2 = PublicKey::from_bytes(&bytes).unwrap();
        assert_eq!(pk2.to_bytes(), bytes);
    }

    #[test]
    fn seckey_bytes_roundtrip() {
        let (_pk, sk) = keygen();
        let bytes = sk.to_bytes();
        let sk2 = SecretKey::from_bytes(&bytes).unwrap();
        assert_eq!(sk2.to_bytes(), bytes);
    }
}
