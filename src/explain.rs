//! `--explain` formatting helpers. Sensitive material is never printed —
//! only sizes, offsets, and structural information.

use crate::format;
use std::io::Write;

/// Write a structured explanation to `out` (typically stderr).
pub struct Explainer<'a, W: Write> {
    out: &'a mut W,
}

impl<'a, W: Write> Explainer<'a, W> {
    pub fn new(out: &'a mut W) -> Self {
        Self { out }
    }

    pub fn step(&mut self, n: u32, total: u32, label: &str) {
        let _ = writeln!(self.out, "[{n}/{total}] {label}");
    }

    pub fn kv(&mut self, k: &str, v: impl std::fmt::Display) {
        let _ = writeln!(self.out, "        {k:<20} {v}");
    }
}

/// Render a parsed header for the `inspect` subcommand.
pub fn format_inspect(h: &format::Header, total_size: u64) -> String {
    let archive = if h.is_archive() { "yes" } else { "no" };
    format!(
        "pqenc file
  magic ............ PQE1
  algo_id .......... 0x{:02x} (ML-KEM-768 + AES-256-GCM)
  flags ............ 0x{:02x} (is_archive={})
  kem_ciphertext ... {} bytes
  aead_nonce ....... {} bytes
  hkdf_salt ........ {} bytes
  payload_len ...... {} bytes
  total_size ....... {} bytes\n",
        h.algo_id,
        h.flags,
        archive,
        format::KEM_CT_LEN,
        format::NONCE_LEN,
        format::SALT_LEN,
        h.payload_len,
        total_size,
    )
}
