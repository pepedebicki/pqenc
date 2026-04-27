//! Command-line interface (clap derive).

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "pqenc",
    version,
    about = "Post-quantum file encryption (ML-KEM-768 + AES-256-GCM)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,

    /// Increase log verbosity.
    #[arg(short, long, global = true)]
    pub verbose: bool,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Generate a new keypair.
    Keygen(KeygenArgs),
    /// Encrypt a file or directory.
    Encrypt(EncryptArgs),
    /// Decrypt a `.pqe` file.
    Decrypt(DecryptArgs),
    /// Print header metadata of a `.pqe` file.
    Inspect(InspectArgs),
}

#[derive(clap::Args, Debug)]
pub struct KeygenArgs {
    /// Output filename stem; writes `<stem>.pqpub` and `<stem>.pqsec`.
    #[arg(long)]
    pub out: PathBuf,
    /// Wrap the secret key with an interactively prompted passphrase.
    #[arg(long, conflicts_with = "from_password")]
    pub password: bool,
    /// Derive a deterministic keypair from a passphrase. Only `<stem>.pqpub`
    /// is written (the secret key is reconstructed from the passphrase).
    #[arg(long = "from-password")]
    pub from_password: bool,
    /// Overwrite existing files.
    #[arg(long)]
    pub force: bool,
}

#[derive(clap::Args, Debug)]
pub struct EncryptArgs {
    /// Public key file (`*.pqpub`).
    #[arg(long, conflicts_with = "from_password")]
    pub pubkey: Option<PathBuf>,
    /// Use a passphrase-derived public key.
    #[arg(long = "from-password")]
    pub from_password: bool,
    /// Input file or directory.
    #[arg(long = "in")]
    pub input: PathBuf,
    /// Output file (default: `<input>.pqe`).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Print didactic intermediate-step info to stderr.
    #[arg(long)]
    pub explain: bool,
    /// Overwrite existing output.
    #[arg(long)]
    pub force: bool,
}

#[derive(clap::Args, Debug)]
pub struct DecryptArgs {
    /// Secret key file (`*.pqsec`).
    #[arg(long, conflicts_with = "from_password")]
    pub seckey: Option<PathBuf>,
    /// Use a passphrase-derived secret key.
    #[arg(long = "from-password")]
    pub from_password: bool,
    /// Input `.pqe` file.
    #[arg(long = "in")]
    pub input: PathBuf,
    /// Output path. Default: `<input without .pqe>` for files,
    /// `<input>.unpacked/` for archives.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Print didactic intermediate-step info to stderr.
    #[arg(long)]
    pub explain: bool,
    /// Overwrite existing output.
    #[arg(long)]
    pub force: bool,
}

#[derive(clap::Args, Debug)]
pub struct InspectArgs {
    /// `.pqe` file to inspect.
    pub file: PathBuf,
}
