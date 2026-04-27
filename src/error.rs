//! Error type covering all pqenc failure modes.

use std::result;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid file format: {0}")]
    Format(String),

    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),

    #[error("unsupported algorithm id: 0x{0:02x}")]
    UnsupportedAlgo(u8),

    #[error("decryption failed (wrong key or corrupted data)")]
    DecryptionFailed,

    #[error("key file error: {0}")]
    Key(String),

    #[error("passphrase required")]
    PassphraseRequired,

    #[error("output exists (use --force to overwrite)")]
    OutputExists,
}

pub type Result<T> = result::Result<T, Error>;

impl Error {
    /// Map this error to a CLI exit code per spec §5.6.
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Io(_) => 3,
            Error::Format(_)
            | Error::UnsupportedVersion(_)
            | Error::UnsupportedAlgo(_)
            | Error::DecryptionFailed => 2,
            Error::Key(_) | Error::PassphraseRequired | Error::OutputExists => 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec() {
        assert_eq!(Error::OutputExists.exit_code(), 1);
        assert_eq!(Error::DecryptionFailed.exit_code(), 2);
        assert_eq!(Error::UnsupportedAlgo(0xFF).exit_code(), 2);
        assert_eq!(
            Error::Io(std::io::Error::other("x")).exit_code(),
            3
        );
    }

    #[test]
    fn decrypt_error_does_not_leak_reason() {
        let s = format!("{}", Error::DecryptionFailed);
        assert!(s.contains("decryption failed"));
        // Should be the exact, non-leaking message.
        assert_eq!(s, "decryption failed (wrong key or corrupted data)");
    }
}
