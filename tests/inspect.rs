use std::sync::atomic::AtomicBool;

use super::*;
use crate::keys;
use crate::phrase::RecoveryPhrase;
use crate::seal::{seal, Recipients};
use crate::support::{key, TempDir};
use crate::{Control, Password};

#[test]
fn lists_who_can_open_the_file() {
    let dir = TempDir::new();
    let nas = keys::public(&key());
    let recovery =
        keys::public(&keys::recovery(&RecoveryPhrase::from_entropy([5; 32])).expect("recovery"));
    let other = keys::public(&key());
    let own = Password::from("own password");
    let recipients = Recipients {
        keys: vec![&nas, &recovery],
        password: Some(&own),
    };
    let source = dir.file("a.txt", b"text");
    let sealed = dir.path().join("a.txt.gpg");
    let cancel = AtomicBool::new(false);
    let progress = |_: u64, _: u64| {};
    seal(
        &source,
        &sealed,
        &recipients,
        &Control::new(&progress, &cancel),
    )
    .expect("sealed");

    let envelope = inspect(&sealed).expect("inspected").expect("encrypted");
    assert!(envelope.password);
    assert_eq!(
        envelope.key_ids,
        [
            keys::key_id(&nas).expect("id"),
            keys::key_id(&recovery).expect("id")
        ]
    );
    assert!(envelope.is_for(&nas));
    assert!(envelope.is_for(&recovery));
    assert!(!envelope.is_for(&other));
    assert!(looks_encrypted(&sealed).expect("read"));
}

#[test]
fn does_not_trust_the_extension() {
    let dir = TempDir::new();
    let renamed = dir.file("holiday.gpg", b"plain text with a misleading name");
    let empty = dir.file("empty.gpg", b"");
    for path in [&renamed, &empty] {
        assert!(!looks_encrypted(path).expect("read"));
        assert_eq!(inspect(path).expect("inspected"), None);
    }

    let armored = dir.file(
        "armored.asc",
        b"-----BEGIN PGP MESSAGE-----\n\nnot really\n",
    );
    assert!(looks_encrypted(&armored).expect("read"));
    assert!(matches!(inspect(&armored), Err(CipherError::Damaged)));
}
