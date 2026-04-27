//! Binary entrypoint. Thin: parse CLI, run the right command, map errors to
//! exit codes per spec §5.6.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use rand::rngs::OsRng;
use rand::RngCore;

use pqenc::archive;
use pqenc::cli::{Cli, Cmd, DecryptArgs, EncryptArgs, InspectArgs, KeygenArgs};
use pqenc::crypto::{dem, kdf, kem};
use pqenc::explain::{format_inspect, Explainer};
use pqenc::format::{self, Header, FLAG_IS_ARCHIVE, HEADER_LEN, TAG_LEN};
use pqenc::key;
use pqenc::{Error, Result, ALGO_ML_KEM_768_AES256_GCM};

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            // Help/version → exit 0; any other parse error → exit 1 (spec §5.6).
            use clap::error::ErrorKind;
            let kind = e.kind();
            let _ = e.print();
            return match kind {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => ExitCode::from(0),
                _ => ExitCode::from(1),
            };
        }
    };
    match run(cli) {
        Ok(()) => ExitCode::from(0),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Keygen(a) => keygen(a),
        Cmd::Encrypt(a) => encrypt(a),
        Cmd::Decrypt(a) => decrypt(a),
        Cmd::Inspect(a) => inspect(a),
    }
}

fn refuse_existing(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        return Err(Error::OutputExists);
    }
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

fn with_ext(stem: &Path, ext: &str) -> PathBuf {
    let mut p = stem.as_os_str().to_owned();
    p.push(".");
    p.push(ext);
    PathBuf::from(p)
}

fn prompt_passphrase_twice() -> Result<String> {
    let pw = rpassword::prompt_password("Passphrase: ")
        .map_err(|e| Error::Key(format!("read passphrase: {e}")))?;
    let pw2 = rpassword::prompt_password("Passphrase (again): ")
        .map_err(|e| Error::Key(format!("read passphrase: {e}")))?;
    if pw != pw2 {
        return Err(Error::Key("passphrases do not match".into()));
    }
    Ok(pw)
}

fn keygen(a: KeygenArgs) -> Result<()> {
    let pub_path = with_ext(&a.out, "pqpub");
    let sec_path = with_ext(&a.out, "pqsec");

    if a.from_password {
        refuse_existing(&pub_path, a.force)?;
        let pw = prompt_passphrase_twice()?;
        let (pk, _sk) = key::derive_keypair_from_passphrase(&pw)?;
        atomic_write(
            &pub_path,
            key::write_public(&pk, Some("from-password")).as_bytes(),
        )?;
        eprintln!("wrote {}", pub_path.display());
        return Ok(());
    }

    refuse_existing(&pub_path, a.force)?;
    refuse_existing(&sec_path, a.force)?;

    let (pk, sk) = kem::keygen();
    let passphrase = if a.password {
        Some(prompt_passphrase_twice()?)
    } else {
        None
    };

    atomic_write(&pub_path, key::write_public(&pk, None).as_bytes())?;
    atomic_write(
        &sec_path,
        key::write_secret(&sk, passphrase.as_deref())?.as_bytes(),
    )?;
    eprintln!("wrote {}\nwrote {}", pub_path.display(), sec_path.display());
    Ok(())
}

fn read_pubkey(args: &EncryptArgs) -> Result<kem::PublicKey> {
    if args.from_password {
        let pw = rpassword::prompt_password("Passphrase: ")
            .map_err(|e| Error::Key(format!("read passphrase: {e}")))?;
        let (pk, _sk) = key::derive_keypair_from_passphrase(&pw)?;
        Ok(pk)
    } else {
        let path = args
            .pubkey
            .as_ref()
            .ok_or_else(|| Error::Key("--pubkey or --from-password is required".into()))?;
        let text = fs::read_to_string(path)?;
        key::read_public(&text)
    }
}

fn read_seckey(args: &DecryptArgs) -> Result<kem::SecretKey> {
    if args.from_password {
        let pw = rpassword::prompt_password("Passphrase: ")
            .map_err(|e| Error::Key(format!("read passphrase: {e}")))?;
        let (_pk, sk) = key::derive_keypair_from_passphrase(&pw)?;
        Ok(sk)
    } else {
        let path = args
            .seckey
            .as_ref()
            .ok_or_else(|| Error::Key("--seckey or --from-password is required".into()))?;
        let text = fs::read_to_string(path)?;
        match key::read_secret(&text, None) {
            Ok(sk) => Ok(sk),
            Err(Error::PassphraseRequired) => {
                let pw = rpassword::prompt_password("Passphrase: ")
                    .map_err(|e| Error::Key(format!("read passphrase: {e}")))?;
                key::read_secret(&text, Some(&pw))
            }
            Err(e) => Err(e),
        }
    }
}

fn encrypt(a: EncryptArgs) -> Result<()> {
    let pk = read_pubkey(&a)?;
    let out_path = a.out.clone().unwrap_or_else(|| with_ext(&a.input, "pqe"));
    refuse_existing(&out_path, a.force)?;

    let (plaintext, is_archive) = if a.input.is_dir() {
        (archive::pack_dir(&a.input)?, true)
    } else {
        (fs::read(&a.input)?, false)
    };

    let mut salt = [0u8; format::SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    let (kem_ct, ss) = kem::encapsulate(&pk)?;
    let derived = kdf::derive_aes_key_nonce(ss.expose_secret(), &salt);
    let aead = dem::encrypt(&derived.key, &derived.nonce, &plaintext)?;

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

    if a.explain {
        let mut err = std::io::stderr();
        let mut x = Explainer::new(&mut err);
        x.step(1, 5, "Read input");
        x.kv("plaintext", format!("{} bytes", plaintext.len()));
        x.kv("is_archive", is_archive);
        x.step(2, 5, "KEM encapsulation (ML-KEM-768)");
        x.kv("public_key", format!("{} bytes", kem::PUBLIC_KEY_LEN));
        x.kv("kem_ciphertext", format!("{} bytes", format::KEM_CT_LEN));
        x.kv("shared_secret", "32 bytes (not shown)");
        x.step(3, 5, "HKDF-SHA256");
        x.kv("salt", format!("{} bytes (random)", format::SALT_LEN));
        x.kv("info", "\"pqenc v1 kdf\"");
        x.kv("output", "32 B key + 12 B nonce");
        x.step(4, 5, "AES-256-GCM");
        x.kv("plaintext", format!("{} bytes", plaintext.len()));
        x.kv("ciphertext", format!("{} bytes", aead.len() - TAG_LEN));
        x.kv("auth_tag", format!("{} bytes", TAG_LEN));
        x.step(5, 5, "Write output");
        x.kv("path", out_path.display());
        x.kv("size", format!("{} bytes", out.len()));
    }

    atomic_write(&out_path, &out)?;
    Ok(())
}

fn decrypt(a: DecryptArgs) -> Result<()> {
    let sk = read_seckey(&a)?;
    let bytes = fs::read(&a.input)?;
    let (header, rest) = Header::parse(&bytes)?;

    let needed = header.payload_len as usize + TAG_LEN;
    let aead = &rest[..needed];

    let ss = kem::decapsulate(&sk, &header.kem_ct)?;
    let derived = kdf::derive_aes_key_nonce(ss.expose_secret(), &header.salt);

    if a.explain {
        let mut err = std::io::stderr();
        let mut x = Explainer::new(&mut err);
        x.step(1, 4, "Parse header");
        x.kv("algo_id", format!("0x{:02x}", header.algo_id));
        x.kv("is_archive", header.is_archive());
        x.kv("payload_len", header.payload_len);
        x.step(2, 4, "KEM decapsulation");
        x.kv("kem_ciphertext", format!("{} bytes", format::KEM_CT_LEN));
        x.kv("shared_secret", "32 bytes (not shown)");
        x.step(3, 4, "HKDF-SHA256");
        let nonce_match = derived.nonce == header.nonce;
        x.kv(
            "derived_nonce_matches_header",
            if nonce_match { "yes" } else { "no" },
        );
        x.step(4, 4, "AES-256-GCM decrypt");
        x.kv("aead_input", format!("{} bytes", aead.len()));
    }

    let plaintext = dem::decrypt(&derived.key, &derived.nonce, aead)?;

    if header.is_archive() {
        let dest = a.out.clone().unwrap_or_else(|| {
            let mut s = a.input.clone().into_os_string();
            s.push(".unpacked");
            PathBuf::from(s)
        });
        if dest.exists() && !a.force {
            return Err(Error::OutputExists);
        }
        archive::unpack(&plaintext, &dest)?;
        eprintln!("unpacked → {}", dest.display());
    } else {
        let dest = a.out.clone().unwrap_or_else(|| {
            let mut p = a.input.clone();
            if p.extension().and_then(|s| s.to_str()) == Some("pqe") {
                p.set_extension("");
            } else {
                let mut s = p.into_os_string();
                s.push(".out");
                p = PathBuf::from(s);
            }
            p
        });
        refuse_existing(&dest, a.force)?;
        atomic_write(&dest, &plaintext)?;
        eprintln!("wrote {}", dest.display());
    }
    Ok(())
}

fn inspect(a: InspectArgs) -> Result<()> {
    let f = fs::File::open(&a.file)?;
    let total_size = f.metadata()?.len();
    let mut buf = Vec::with_capacity(HEADER_LEN);
    f.take(HEADER_LEN as u64).read_to_end(&mut buf)?;
    if buf.len() < HEADER_LEN {
        return Err(Error::Format("file too short".into()));
    }
    // Append a dummy payload+tag so the parser's length-sanity check passes
    // even though we only read the header. We never decrypt.
    let payload_len = u64::from_le_bytes(
        buf[1140..1148]
            .try_into()
            .expect("8-byte slice into u64 array is infallible"),
    );
    let mut full = buf.clone();
    full.extend_from_slice(&vec![0u8; payload_len as usize + TAG_LEN]);
    let (header, _) = Header::parse(&full)?;
    print!("{}", format_inspect(&header, total_size));
    Ok(())
}
