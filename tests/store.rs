use std::os::unix::fs::PermissionsExt;

use pgp::types::KeyDetails;

use super::*;
use crate::keys;
use crate::keys::UnlockedKey;
use crate::support::{key, password, TempDir};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn keeps_both_parts_of_a_key_readable_by_the_owner_only() {
    let dir = TempDir::new();
    let store = KeyStore::new(dir.path().join("keys"));
    let key = key();
    store.save_secret("default", &key).expect("saved");

    let read = store.secret("default").expect("read").expect("present");
    assert_eq!(read.fingerprint(), key.fingerprint());
    assert!(UnlockedKey::unlock(&read, &password()).is_ok());
    let public = store.public("default").expect("read").expect("present");
    assert_eq!(public.fingerprint(), key.fingerprint());

    assert_eq!(mode(&dir.path().join("keys")), 0o700);
    assert_eq!(mode(&dir.path().join("keys/default.key")), 0o600);
    assert_eq!(mode(&dir.path().join("keys/default.pub")), 0o600);
}

#[test]
fn replaces_a_key_and_removes_it() {
    let dir = TempDir::new();
    let store = KeyStore::new(dir.path());
    store.save_secret("rule-1", &key()).expect("saved");
    let second = key();
    store.save_secret("rule-1", &second).expect("replaced");
    let read = store.secret("rule-1").expect("read").expect("present");
    assert_eq!(read.fingerprint(), second.fingerprint());

    store
        .save_public("recovery", &keys::public(&key()))
        .expect("saved");
    assert!(store.secret("recovery").expect("read").is_none());

    store.remove("rule-1").expect("removed");
    store.remove("rule-1").expect("removing twice is fine");
    assert!(store.public("rule-1").expect("read").is_none());
    assert_eq!(dir.names(), ["recovery.pub"]);
}

#[test]
fn lists_the_stored_keys_by_name() {
    let dir = TempDir::new();
    let store = KeyStore::new(dir.path().join("keys"));
    assert!(store.names().expect("listed").is_empty());

    store.save_secret("rule-2", &key()).expect("saved");
    store
        .save_public("recovery", &keys::public(&key()))
        .expect("saved");
    store.save_secret("default", &key()).expect("saved");
    fs::write(dir.path().join("keys/Not.Valid.pub"), b"x").expect("stray file");
    fs::write(dir.path().join("keys/notes.txt"), b"x").expect("stray file");

    assert_eq!(
        store.names().expect("listed"),
        ["default", "recovery", "rule-2"]
    );
}

#[test]
fn refuses_names_that_are_not_plain_file_names() {
    let dir = TempDir::new();
    let store = KeyStore::new(dir.path());
    let long = "a".repeat(65);
    for name in [
        "",
        "../escape",
        "Upper",
        "-flag",
        "with space",
        "dot.ted",
        long.as_str(),
    ] {
        assert!(matches!(
            store.public(name),
            Err(CipherError::InvalidKeyName)
        ));
    }
}
