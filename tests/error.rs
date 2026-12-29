use std::error::Error;
use std::path::Path;

use pgp::composed::{Deserializable, SignedPublicKey};

use super::*;

fn pgp_error() -> CipherError {
    SignedPublicKey::from_bytes(&b"not a key"[..])
        .expect_err("not a key")
        .into()
}

#[test]
fn gives_every_error_a_code_and_a_message() {
    let path = Path::new("/srv/storage/file").to_path_buf();
    let errors = [
        (CipherError::WrongPassword, "wrong_password"),
        (CipherError::NoMatchingKey, "no_matching_key"),
        (CipherError::Damaged, "damaged"),
        (CipherError::NotEncrypted, "not_encrypted"),
        (CipherError::AlreadyEncrypted, "already_encrypted"),
        (CipherError::NotAFile(path.clone()), "not_a_file"),
        (CipherError::TargetExists(path), "target_exists"),
        (CipherError::TooLarge, "too_large"),
        (CipherError::InvalidPhrase, "invalid_phrase"),
        (CipherError::PhraseMismatch, "phrase_mismatch"),
        (CipherError::InvalidKeyName, "invalid_key_name"),
        (CipherError::Cancelled, "cancelled"),
        (io::Error::other("disk gone").into(), "io"),
        (
            io::Error::from(io::ErrorKind::PermissionDenied).into(),
            "access_denied",
        ),
        (pgp_error(), "pgp"),
    ];
    for (error, code) in errors {
        assert_eq!(error.code(), code);
        assert!(!error.to_string().is_empty(), "{code}");
    }
}

#[test]
fn keeps_the_cause_of_file_and_library_errors() {
    let io: CipherError = io::Error::other("disk gone").into();
    assert!(io.to_string().contains("disk gone"));
    assert!(io.source().is_some());
    assert!(pgp_error().source().is_some());
    assert!(CipherError::Damaged.source().is_none());
    assert!(CipherError::NotAFile("/srv/x".into())
        .to_string()
        .contains("/srv/x"));
}
