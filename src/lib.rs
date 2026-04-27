//! pqenc — Post-quantum file encryption (ML-KEM-768 + AES-256-GCM).
//!
//! See `docs/superpowers/specs/2026-04-25-pqenc-design.md`.

pub mod archive;
pub mod cli;
pub mod crypto;
pub mod error;
pub mod explain;
pub mod format;
pub mod key;

pub use error::{Error, Result};

/// Magic bytes / format version (`"PQE1"`).
pub const MAGIC: &[u8; 4] = b"PQE1";

/// Algorithm identifier for ML-KEM-768 + AES-256-GCM.
pub const ALGO_ML_KEM_768_AES256_GCM: u8 = 0x01;

/// HKDF info parameter (per spec §7).
pub const HKDF_INFO: &[u8] = b"pqenc v1 kdf";

/// Argon2 context for password-derived seeds (per spec §7).
pub const ARGON2_CONTEXT: &[u8] = b"pqenc v1 seed";
