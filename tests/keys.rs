use super::*;
use crate::support::{key, password};
use pgp::composed::Deserializable;

fn zero_phrase() -> RecoveryPhrase {
    RecoveryPhrase::from_entropy([0; 32])
}

#[test]
fn derives_the_same_recovery_key_from_the_same_phrase() {
    let first = recovery(&zero_phrase()).expect("recovery key");
    let second = recovery(&zero_phrase()).expect("recovery key");
    let other = recovery(&RecoveryPhrase::from_entropy([1; 32])).expect("recovery key");

    assert_eq!(first.fingerprint(), second.fingerprint());
    assert_ne!(first.fingerprint(), other.fingerprint());
}

// A different value means a new rPGP derives other keys from the same words, and the phrases
// already written down would stop opening the files.
#[test]
fn keeps_the_fingerprint_of_the_recovery_key_stable() {
    let key = recovery(&zero_phrase()).expect("recovery key");
    assert_eq!(
        key.fingerprint().to_string(),
        "749881f38f2b123632aeb19722ca8a157370ff73"
    );
}

#[test]
fn checks_the_phrase_against_the_public_part_kept_on_the_nas() {
    let expected = public(&recovery(&zero_phrase()).expect("recovery key"));
    assert!(UnlockedKey::recovery(&zero_phrase(), &expected).is_ok());

    let other = RecoveryPhrase::from_entropy([1; 32]);
    assert!(matches!(
        UnlockedKey::recovery(&other, &expected),
        Err(CipherError::PhraseMismatch)
    ));
}

#[test]
fn unlocks_only_with_the_right_password() {
    let key = key();
    assert!(UnlockedKey::unlock(&key, &password()).is_ok());
    assert!(matches!(
        UnlockedKey::unlock(&key, &Password::from("wrong")),
        Err(CipherError::WrongPassword)
    ));
}

#[test]
fn changes_the_password_after_checking_the_current_one() {
    let key = key();
    let new = Password::from("a new long password for the key");
    assert!(matches!(
        change_password(&mut rand::rng(), &key, &Password::from("wrong"), &new),
        Err(CipherError::WrongPassword)
    ));

    let changed = change_password(&mut rand::rng(), &key, &password(), &new).expect("changed");
    assert_eq!(changed.fingerprint(), key.fingerprint());
    assert!(UnlockedKey::unlock(&changed, &new).is_ok());
    assert!(UnlockedKey::unlock(&changed, &password()).is_err());
}

#[test]
fn exports_the_key_file_still_locked() {
    let key = key();
    let text = armored(&key).expect("armored key");
    assert!(text.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----"));

    let (read, _) = SignedSecretKey::from_armor_single(text.as_bytes()).expect("parse");
    assert!(UnlockedKey::unlock(&read, &password()).is_ok());
    assert!(UnlockedKey::unlock(&read, &Password::from("wrong")).is_err());
}

#[test]
fn names_the_encryption_subkey() {
    let public = public(&key());
    let subkey = encryption_subkey(&public).expect("subkey");
    assert!(subkey.algorithm().can_encrypt());
    assert_eq!(key_id(&public).expect("id"), subkey.legacy_key_id());
    assert_ne!(key_id(&public).expect("id"), public.legacy_key_id());
}
