//! Key file (`.pqpub`/`.pqsec`) ASCII-armor parsing/writing and
//! passphrase-wrapping for secret keys.

use crate::crypto::{dem, kdf, kem};
use crate::{Error, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

const PUB_BEGIN: &str = "-----BEGIN PQENC PUBLIC KEY-----";
const PUB_END: &str = "-----END PQENC PUBLIC KEY-----";
const SEC_BEGIN: &str = "-----BEGIN PQENC SECRET KEY-----";
const SEC_END: &str = "-----END PQENC SECRET KEY-----";

const ARGON_SALT_LEN: usize = 16;
const WRAP_NONCE_LEN: usize = 12;
const WRAP_TAG_LEN: usize = 16;

/// Encode a public key file as ASCII-armored text.
pub fn write_public(pk: &kem::PublicKey, comment: Option<&str>) -> String {
    armor(PUB_BEGIN, PUB_END, &pk.to_bytes(), comment)
}

/// Encode a secret key file as ASCII-armored text. If `passphrase` is `Some`,
/// the body is Argon2id+AES-GCM wrapped per spec §3.3.
pub fn write_secret(sk: &kem::SecretKey, passphrase: Option<&str>) -> Result<String> {
    let body: Vec<u8> = if let Some(pw) = passphrase {
        wrap_secret(&sk.to_bytes(), pw)?
    } else {
        sk.to_bytes().to_vec()
    };
    Ok(armor(SEC_BEGIN, SEC_END, &body, None))
}

/// Parse an armored public key.
pub fn read_public(text: &str) -> Result<kem::PublicKey> {
    let body = unarmor(text, PUB_BEGIN, PUB_END)?;
    kem::PublicKey::from_bytes(&body)
}

/// Parse an armored secret key. If the body is wrapped, `passphrase` must be `Some`.
pub fn read_secret(text: &str, passphrase: Option<&str>) -> Result<kem::SecretKey> {
    let body = unarmor(text, SEC_BEGIN, SEC_END)?;
    let raw = if body.len() == kem::SECRET_KEY_LEN {
        body
    } else {
        let pw = passphrase.ok_or(Error::PassphraseRequired)?;
        unwrap_secret(&body, pw)?
    };
    kem::SecretKey::from_bytes(&raw)
}

fn armor(begin: &str, end: &str, body: &[u8], comment: Option<&str>) -> String {
    let mut s = String::new();
    s.push_str(begin);
    s.push('\n');
    if let Some(c) = comment {
        s.push_str("Comment: ");
        s.push_str(c);
        s.push('\n');
    }
    let b64 = B64.encode(body);
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).expect("base64 alphabet is ASCII"));
        s.push('\n');
    }
    s.push_str(end);
    s.push('\n');
    s
}

fn unarmor(text: &str, begin: &str, end: &str) -> Result<Vec<u8>> {
    let mut in_body = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line == begin {
            in_body = true;
            continue;
        }
        if line == end {
            break;
        }
        if !in_body {
            continue;
        }
        if line.starts_with("Comment:") || line.is_empty() {
            continue;
        }
        b64.push_str(line);
    }
    if b64.is_empty() {
        return Err(Error::Key("missing armor body".into()));
    }
    B64.decode(b64.as_bytes())
        .map_err(|e| Error::Key(format!("base64: {e}")))
}

/// Wrap layout: `[16 B argon2 salt][12 B nonce][wrapped][16 B tag]`.
fn wrap_secret(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; ARGON_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; WRAP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let mut key = kdf::derive_seed_from_passphrase(passphrase.as_bytes(), &salt)?;
    let ct = dem::encrypt(&key, &nonce, plaintext)?;
    key.zeroize();
    let mut out = Vec::with_capacity(ARGON_SALT_LEN + WRAP_NONCE_LEN + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unwrap_secret(blob: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let min = ARGON_SALT_LEN + WRAP_NONCE_LEN + WRAP_TAG_LEN;
    if blob.len() < min {
        return Err(Error::Key("wrapped secret too short".into()));
    }
    let salt = &blob[..ARGON_SALT_LEN];
    let nonce_slice = &blob[ARGON_SALT_LEN..ARGON_SALT_LEN + WRAP_NONCE_LEN];
    let mut nonce = [0u8; WRAP_NONCE_LEN];
    nonce.copy_from_slice(nonce_slice);
    let ct = &blob[ARGON_SALT_LEN + WRAP_NONCE_LEN..];
    let mut key = kdf::derive_seed_from_passphrase(passphrase.as_bytes(), salt)?;
    let pt = dem::decrypt(&key, &nonce, ct);
    key.zeroize();
    pt
}

/// Derive a deterministic ML-KEM-768 keypair from a passphrase per §3.4.
///
/// Since `ml-kem` 0.2 only exposes `generate_deterministic` behind the
/// `deterministic` feature, we instead seed a CSPRNG (`StdRng` =
/// ChaCha12) with the 32-byte Argon2 output and call the regular
/// `generate`. Result is fully deterministic in the passphrase.
pub fn derive_keypair_from_passphrase(
    passphrase: &str,
) -> Result<(kem::PublicKey, kem::SecretKey)> {
    use ml_kem::EncodedSizeUser;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    let salt = b"pqenc-v1-seed-sa"; // 16 B literal — deterministic per design
    let seed = kdf::derive_seed_from_passphrase(passphrase.as_bytes(), salt)?;
    let mut rng = StdRng::from_seed(seed);
    let (dk, ek) = <ml_kem::MlKem768 as ml_kem::KemCore>::generate(&mut rng);
    let pk_bytes = ek.as_bytes();
    let sk_bytes = dk.as_bytes();
    Ok((
        kem::PublicKey::from_bytes(pk_bytes.as_slice())?,
        kem::SecretKey::from_bytes(sk_bytes.as_slice())?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pub_armor_roundtrip() {
        let (pk, _sk) = kem::keygen();
        let armored = write_public(&pk, Some("test"));
        let pk2 = read_public(&armored).unwrap();
        assert_eq!(pk.to_bytes(), pk2.to_bytes());
    }

    #[test]
    fn sec_armor_unwrapped_roundtrip() {
        let (_pk, sk) = kem::keygen();
        let armored = write_secret(&sk, None).unwrap();
        let sk2 = read_secret(&armored, None).unwrap();
        assert_eq!(sk.to_bytes(), sk2.to_bytes());
    }

    #[test]
    fn sec_armor_wrapped_roundtrip() {
        let (_pk, sk) = kem::keygen();
        let armored = write_secret(&sk, Some("hunter2")).unwrap();
        let sk2 = read_secret(&armored, Some("hunter2")).unwrap();
        assert_eq!(sk.to_bytes(), sk2.to_bytes());
    }

    #[test]
    fn sec_armor_wrong_passphrase_fails() {
        let (_pk, sk) = kem::keygen();
        let armored = write_secret(&sk, Some("hunter2")).unwrap();
        match read_secret(&armored, Some("wrong-pw")) {
            Err(Error::DecryptionFailed) => {}
            Err(e) => panic!("expected DecryptionFailed, got error: {e}"),
            Ok(_) => panic!("expected DecryptionFailed, got Ok"),
        }
    }

    #[test]
    fn sec_armor_missing_passphrase_fails() {
        let (_pk, sk) = kem::keygen();
        let armored = write_secret(&sk, Some("hunter2")).unwrap();
        match read_secret(&armored, None) {
            Err(Error::PassphraseRequired) => {}
            Err(e) => panic!("expected PassphraseRequired, got error: {e}"),
            Ok(_) => panic!("expected PassphraseRequired, got Ok"),
        }
    }

    #[test]
    fn from_passphrase_is_deterministic() {
        let a = derive_keypair_from_passphrase("correct horse").unwrap();
        let b = derive_keypair_from_passphrase("correct horse").unwrap();
        assert_eq!(a.0.to_bytes(), b.0.to_bytes());
        assert_eq!(a.1.to_bytes(), b.1.to_bytes());
        let c = derive_keypair_from_passphrase("battery staple").unwrap();
        assert_ne!(a.0.to_bytes(), c.0.to_bytes());
    }
}
