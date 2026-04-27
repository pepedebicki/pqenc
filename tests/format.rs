//! Header / `.pqe` format integration tests beyond the inline unit-tests.

use pqenc::format::{
    FLAG_IS_ARCHIVE, HEADER_LEN, Header, KEM_CT_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};
use pqenc::{ALGO_ML_KEM_768_AES256_GCM, Error, MAGIC};

fn fixture(payload_len: u64, flags: u8) -> Header {
    Header {
        algo_id: ALGO_ML_KEM_768_AES256_GCM,
        flags,
        kem_ct: [0x11; KEM_CT_LEN],
        nonce: [0x22; NONCE_LEN],
        salt: [0x33; SALT_LEN],
        payload_len,
    }
}

#[test]
fn header_roundtrip_via_public_api() {
    let h = fixture(123, FLAG_IS_ARCHIVE);
    let mut buf = Vec::new();
    h.write(&mut buf);
    assert_eq!(buf.len(), HEADER_LEN);
    assert_eq!(&buf[..4], MAGIC);
    // Append fake payload + tag so length-sanity check passes.
    buf.extend_from_slice(&vec![0xAB; 123 + TAG_LEN]);

    let (parsed, rest) = Header::parse(&buf).unwrap();
    assert_eq!(parsed, h);
    assert_eq!(rest.len(), 123 + TAG_LEN);
    assert!(parsed.is_archive());
}

#[test]
fn header_roundtrip_zero_payload() {
    let h = fixture(0, 0);
    let mut buf = Vec::new();
    h.write(&mut buf);
    buf.extend_from_slice(&[0u8; TAG_LEN]);
    let (parsed, _rest) = Header::parse(&buf).unwrap();
    assert_eq!(parsed, h);
    assert!(!parsed.is_archive());
}

#[test]
fn rejects_truncated_below_header_length() {
    // Header alone is 1148 bytes; chop it.
    let buf = vec![0u8; HEADER_LEN - 1];
    match Header::parse(&buf) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}

#[test]
fn rejects_truncated_payload_after_header() {
    let h = fixture(100, 0);
    let mut buf = Vec::new();
    h.write(&mut buf);
    // Only 50 bytes of the promised 100 + 16 follow.
    buf.extend_from_slice(&[0xCD; 50]);
    match Header::parse(&buf) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}

#[test]
fn rejects_wrong_magic_pqe2() {
    let h = fixture(0, 0);
    let mut buf = Vec::new();
    h.write(&mut buf);
    buf.extend_from_slice(&[0u8; TAG_LEN]);
    // Replace "PQE1" with "PQE2".
    buf[..4].copy_from_slice(b"PQE2");
    match Header::parse(&buf) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}

#[test]
fn rejects_completely_garbage_magic() {
    let mut buf = vec![0u8; HEADER_LEN + TAG_LEN];
    buf[..4].copy_from_slice(b"JUNK");
    match Header::parse(&buf) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}

#[test]
fn rejects_empty_input() {
    match Header::parse(&[]) {
        Err(Error::Format(_)) => {}
        other => panic!("expected Format, got {other:?}"),
    }
}
