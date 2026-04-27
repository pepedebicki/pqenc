//! CLI integration tests. Spec §8.3.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

fn pqenc() -> Command {
    Command::cargo_bin("pqenc").expect("pqenc binary exists")
}

#[test]
fn version_flag_prints_crate_version() {
    pqenc()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn encrypt_without_args_exits_1_with_required() {
    pqenc()
        .arg("encrypt")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("required"));
}

#[test]
fn encrypt_without_force_on_existing_output_exits_1() {
    let dir = tempdir().unwrap();

    // Generate a keypair via the CLI.
    let key_stem = dir.path().join("k");
    pqenc()
        .arg("keygen")
        .arg("--out")
        .arg(&key_stem)
        .assert()
        .success();

    // Plaintext input.
    let input = dir.path().join("plain.txt");
    fs::write(&input, b"hello").unwrap();

    // Pre-create the output file so the next encrypt collides without --force.
    let output = dir.path().join("out.pqe");
    fs::write(&output, b"already here").unwrap();

    let pubkey = dir.path().join("k.pqpub");
    pqenc()
        .arg("encrypt")
        .args(["--pubkey".as_ref(), pubkey.as_os_str()])
        .args(["--in".as_ref(), input.as_os_str()])
        .args(["--out".as_ref(), output.as_os_str()])
        .assert()
        .failure()
        .code(1);
}

#[test]
fn decrypt_with_wrong_key_exits_2_with_decryption_failed() {
    let dir = tempdir().unwrap();

    // Two unrelated keypairs.
    let stem_a = dir.path().join("a");
    let stem_b = dir.path().join("b");
    pqenc()
        .arg("keygen")
        .arg("--out")
        .arg(&stem_a)
        .assert()
        .success();
    pqenc()
        .arg("keygen")
        .arg("--out")
        .arg(&stem_b)
        .assert()
        .success();

    // Encrypt with A's pubkey.
    let input = dir.path().join("in.bin");
    fs::write(&input, b"hello pqenc").unwrap();
    let blob = dir.path().join("out.pqe");
    pqenc()
        .arg("encrypt")
        .args(["--pubkey".as_ref(), dir.path().join("a.pqpub").as_os_str()])
        .args(["--in".as_ref(), input.as_os_str()])
        .args(["--out".as_ref(), blob.as_os_str()])
        .assert()
        .success();

    // Decrypt with B's seckey → must fail with exit 2.
    let recovered = dir.path().join("recovered.bin");
    pqenc()
        .arg("decrypt")
        .args(["--seckey".as_ref(), dir.path().join("b.pqsec").as_os_str()])
        .args(["--in".as_ref(), blob.as_os_str()])
        .args(["--out".as_ref(), recovered.as_os_str()])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("decryption failed"));
}

#[test]
fn inspect_on_valid_pqe_prints_algo_and_version_info() {
    let dir = tempdir().unwrap();

    let stem = dir.path().join("k");
    pqenc()
        .arg("keygen")
        .arg("--out")
        .arg(&stem)
        .assert()
        .success();

    let input = dir.path().join("in.txt");
    fs::write(&input, b"inspect me").unwrap();
    let blob = dir.path().join("out.pqe");
    pqenc()
        .arg("encrypt")
        .args(["--pubkey".as_ref(), dir.path().join("k.pqpub").as_os_str()])
        .args(["--in".as_ref(), input.as_os_str()])
        .args(["--out".as_ref(), blob.as_os_str()])
        .assert()
        .success();

    pqenc()
        .arg("inspect")
        .arg(&blob)
        .assert()
        .success()
        .stdout(predicate::str::contains("PQE1"))
        .stdout(predicate::str::contains("ML-KEM-768"))
        .stdout(predicate::str::contains("AES-256-GCM"))
        .stdout(predicate::str::contains("algo_id"));
}
