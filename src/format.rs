//! `.pqe` binary file-format header parser/writer.
//!
//! Layout (spec §3.1):
//!
//! | Off | Len  | Field            |
//! |-----|------|------------------|
//! | 0   | 4    | MAGIC = "PQE1"   |
//! | 4   | 1    | ALGO_ID = 0x01   |
//! | 5   | 1    | FLAGS (bit0 = is_archive) |
//! | 6   | 2    | RESERVED = 0     |
//! | 8   | 1088 | KEM_CIPHERTEXT   |
//! | 1096| 12   | AEAD_NONCE       |
//! | 1108| 32   | HKDF_SALT        |
//! | 1140| 8    | PAYLOAD_LEN (u64 LE) |
//! | 1148| N    | AEAD_CT          |
//! | …+N | 16   | AEAD_TAG         |

use crate::{ALGO_ML_KEM_768_AES256_GCM, Error, MAGIC, Result};

pub const KEM_CT_LEN: usize = 1088;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 8 + KEM_CT_LEN + NONCE_LEN + SALT_LEN + 8;
pub const FLAG_IS_ARCHIVE: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub algo_id: u8,
    pub flags: u8,
    pub kem_ct: [u8; KEM_CT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub salt: [u8; SALT_LEN],
    pub payload_len: u64,
}

impl Header {
    pub fn is_archive(&self) -> bool {
        self.flags & FLAG_IS_ARCHIVE != 0
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(MAGIC);
        out.push(self.algo_id);
        out.push(self.flags);
        out.extend_from_slice(&[0, 0]); // RESERVED
        out.extend_from_slice(&self.kem_ct);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.payload_len.to_le_bytes());
    }

    /// Parse a header from `bytes`, returning the rest (AEAD CT||tag) too.
    pub fn parse(bytes: &[u8]) -> Result<(Self, &[u8])> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Format("file too short".into()));
        }
        if &bytes[0..4] != MAGIC {
            return Err(Error::Format("bad magic (not a .pqe file)".into()));
        }
        let algo_id = bytes[4];
        if algo_id != ALGO_ML_KEM_768_AES256_GCM {
            return Err(Error::UnsupportedAlgo(algo_id));
        }
        let flags = bytes[5];
        // RESERVED at 6..8 — currently must be zero.
        if bytes[6] != 0 || bytes[7] != 0 {
            return Err(Error::Format("non-zero reserved bytes".into()));
        }
        let mut kem_ct = [0u8; KEM_CT_LEN];
        kem_ct.copy_from_slice(&bytes[8..8 + KEM_CT_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[1096..1096 + NONCE_LEN]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[1108..1108 + SALT_LEN]);
        let payload_len = u64::from_le_bytes(
            bytes[1140..1148]
                .try_into()
                .expect("8-byte slice into u64 array is infallible"),
        );
        let rest = &bytes[HEADER_LEN..];
        // Sanity: rest must hold ciphertext + 16-byte tag.
        let needed = (payload_len as usize)
            .checked_add(TAG_LEN)
            .ok_or_else(|| Error::Format("payload len overflow".into()))?;
        if rest.len() < needed {
            return Err(Error::Format("truncated payload".into()));
        }
        Ok((
            Self {
                algo_id,
                flags,
                kem_ct,
                nonce,
                salt,
                payload_len,
            },
            rest,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            algo_id: ALGO_ML_KEM_768_AES256_GCM,
            flags: FLAG_IS_ARCHIVE,
            kem_ct: [7u8; KEM_CT_LEN],
            nonce: [3u8; NONCE_LEN],
            salt: [9u8; SALT_LEN],
            payload_len: 42,
        }
    }

    #[test]
    fn header_roundtrip() {
        let h = sample();
        let mut buf = Vec::new();
        h.write(&mut buf);
        // Append fake payload + tag of length payload_len + TAG_LEN.
        buf.extend_from_slice(&vec![0xAA; 42 + TAG_LEN]);
        let (parsed, rest) = Header::parse(&buf).unwrap();
        assert_eq!(parsed, h);
        assert_eq!(rest.len(), 42 + TAG_LEN);
        assert!(parsed.is_archive());
    }

    #[test]
    fn rejects_bad_magic() {
        let h = sample();
        let mut buf = Vec::new();
        h.write(&mut buf);
        buf.extend_from_slice(&vec![0; 100]);
        buf[0] = b'X';
        match Header::parse(&buf) {
            Err(Error::Format(_)) => {}
            other => panic!("expected Format error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_algo() {
        let h = sample();
        let mut buf = Vec::new();
        h.write(&mut buf);
        buf.extend_from_slice(&vec![0; 100]);
        buf[4] = 0x99;
        match Header::parse(&buf) {
            Err(Error::UnsupportedAlgo(0x99)) => {}
            other => panic!("expected UnsupportedAlgo, got {other:?}"),
        }
    }

    #[test]
    fn rejects_truncated_file() {
        let buf = vec![0u8; 10];
        match Header::parse(&buf) {
            Err(Error::Format(_)) => {}
            other => panic!("expected Format error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_truncated_payload() {
        let h = sample();
        let mut buf = Vec::new();
        h.write(&mut buf);
        // payload_len=42 but only 5 bytes follow.
        buf.extend_from_slice(&[0u8; 5]);
        match Header::parse(&buf) {
            Err(Error::Format(_)) => {}
            other => panic!("expected Format error, got {other:?}"),
        }
    }

    #[test]
    fn header_size_is_1148() {
        assert_eq!(HEADER_LEN, 1148);
    }
}
