use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::Ordering;

use super::*;
use crate::keys::{self, UnlockedKey};
use crate::open::{open, Opener};
use crate::phrase::RecoveryPhrase;
use crate::support::{content, key, password, TempDir, Watch};
use crate::with_control;

#[test]
fn opens_with_the_key_of_the_nas_and_with_the_recovery_key() {
    let dir = TempDir::new();
    let data = content(300_000);
    let source = dir.file("photo.jpg", &data);
    fs::set_permissions(&source, fs::Permissions::from_mode(0o640)).expect("permissions");
    let nas = key();
    let recovery = keys::recovery(&RecoveryPhrase::from_entropy([3; 32])).expect("recovery");
    let (nas_public, recovery_public) = (keys::public(&nas), keys::public(&recovery));
    let recipients = Recipients {
        keys: vec![&nas_public, &recovery_public],
        password: None,
    };

    let target = dir.path().join("photo.jpg.gpg");
    with_control!(Watch::new(), |control| seal(
        &source,
        &target,
        &recipients,
        &control
    ))
    .expect("sealed");
    assert_eq!(
        fs::metadata(&target)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o640
    );

    let unlocked = UnlockedKey::unlock(&nas, &password()).expect("unlocked");
    let by_nas = dir.path().join("by-nas");
    with_control!(Watch::new(), |control| open(
        &target,
        &by_nas,
        &Opener::Key(&unlocked),
        &control
    ))
    .expect("opened by the NAS key");
    assert_eq!(fs::read(&by_nas).expect("read"), data);

    let expected = keys::public(&recovery);
    let phrase = RecoveryPhrase::from_entropy([3; 32]);
    let recovered = UnlockedKey::recovery(&phrase, &expected).expect("recovery");
    let by_recovery = dir.path().join("by-recovery");
    with_control!(Watch::new(), |control| open(
        &target,
        &by_recovery,
        &Opener::Key(&recovered),
        &control
    ))
    .expect("opened by the recovery key");
    assert_eq!(fs::read(&by_recovery).expect("read"), data);
}

#[test]
fn opens_with_its_own_password() {
    let dir = TempDir::new();
    let data = content(10_000);
    let source = dir.file("notes.txt", &data);
    let own = Password::from("a password of this file only");
    let recipients = Recipients {
        keys: Vec::new(),
        password: Some(&own),
    };
    let target = dir.path().join("notes.txt.gpg");
    with_control!(Watch::new(), |control| seal(
        &source,
        &target,
        &recipients,
        &control
    ))
    .expect("sealed");

    let opened = dir.path().join("opened");
    let wrong = Password::from("not this one");
    assert!(matches!(
        with_control!(Watch::new(), |control| open(
            &target,
            &opened,
            &Opener::Password(&wrong),
            &control
        )),
        Err(CipherError::WrongPassword)
    ));
    with_control!(Watch::new(), |control| open(
        &target,
        &opened,
        &Opener::Password(&own),
        &control
    ))
    .expect("opened");
    assert_eq!(fs::read(&opened).expect("read"), data);
}

#[test]
fn reports_the_progress_of_writing_and_checking() {
    let dir = TempDir::new();
    let source = dir.file("data.bin", &content(200_000));
    let public = keys::public(&key());
    let recipients = Recipients {
        keys: vec![&public],
        password: None,
    };
    let watch = Watch::new();
    with_control!(watch, |control| seal(
        &source,
        &dir.path().join("data.bin.gpg"),
        &recipients,
        &control
    ))
    .expect("sealed");
    assert_eq!(watch.total.load(Ordering::Relaxed), 400_000);
    assert_eq!(watch.done.load(Ordering::Relaxed), 400_000);
}

#[test]
fn replaces_the_original_when_sealing_in_place() {
    let dir = TempDir::new();
    let source = dir.file("report.pdf", b"content of the report");
    let public = keys::public(&key());
    let recipients = Recipients {
        keys: vec![&public],
        password: None,
    };
    let target = with_control!(Watch::new(), |control| seal_in_place(
        &source,
        &recipients,
        &control
    ))
    .expect("sealed");
    assert_eq!(target, dir.path().join("report.pdf.gpg"));
    assert_eq!(dir.names(), ["report.pdf.gpg"]);
}

#[test]
fn refuses_what_it_should_not_encrypt() {
    let dir = TempDir::new();
    let public = keys::public(&key());
    let recipients = Recipients {
        keys: vec![&public],
        password: None,
    };
    let source = dir.file("a.txt", b"text");
    let sealed = dir.path().join("a.txt.gpg");
    with_control!(Watch::new(), |control| seal(
        &source,
        &sealed,
        &recipients,
        &control
    ))
    .expect("sealed");

    let again = with_control!(Watch::new(), |control| seal(
        &sealed,
        &dir.path().join("twice.gpg"),
        &recipients,
        &control
    ));
    assert!(matches!(again, Err(CipherError::AlreadyEncrypted)));

    let existing = with_control!(Watch::new(), |control| seal(
        &source,
        &sealed,
        &recipients,
        &control
    ));
    assert!(matches!(existing, Err(CipherError::TargetExists(_))));

    let link = dir.path().join("link");
    symlink(&source, &link).expect("symlink");
    let linked = with_control!(Watch::new(), |control| seal(
        &link,
        &dir.path().join("link.gpg"),
        &recipients,
        &control
    ));
    assert!(matches!(linked, Err(CipherError::NotAFile(_))));

    let nobody = Recipients {
        keys: Vec::new(),
        password: None,
    };
    let empty = with_control!(Watch::new(), |control| seal(
        &source,
        &dir.path().join("nobody.gpg"),
        &nobody,
        &control
    ));
    assert!(matches!(empty, Err(CipherError::NoMatchingKey)));
    assert_eq!(dir.names(), ["a.txt", "a.txt.gpg", "link"]);
}

#[test]
fn leaves_the_original_alone_when_cancelled() {
    let dir = TempDir::new();
    let data = content(500_000);
    let source = dir.file("movie.mkv", &data);
    let public = keys::public(&key());
    let recipients = Recipients {
        keys: vec![&public],
        password: None,
    };
    let watch = Watch::new();
    watch.cancel.store(true, Ordering::Relaxed);
    let result = with_control!(watch, |control| seal_in_place(
        &source,
        &recipients,
        &control
    ));
    assert!(matches!(result, Err(CipherError::Cancelled)));
    assert_eq!(dir.names(), ["movie.mkv"]);
    assert_eq!(fs::read(&source).expect("read"), data);
}

#[test]
fn names_the_sealed_file_after_the_original() {
    assert_eq!(
        sealed_path(Path::new("/data/photo.jpg")).expect("path"),
        Path::new("/data/photo.jpg.gpg")
    );
}
