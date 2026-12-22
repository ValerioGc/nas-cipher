use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use super::*;
use crate::keys;
use crate::seal::{seal, Recipients};
use crate::support::{content, key, password, TempDir, Watch, PASSWORD};
use crate::with_control;
use crate::SignedSecretKey;

fn sealed_for(dir: &TempDir, name: &str, data: &[u8], key: &SignedSecretKey) -> PathBuf {
    let source = dir.file(name, data);
    let public = keys::public(key);
    let recipients = Recipients {
        keys: vec![&public],
        password: None,
    };
    let target = dir.path().join(format!("{name}.gpg"));
    with_control!(Watch::new(), |control| seal(
        &source,
        &target,
        &recipients,
        &control
    ))
    .expect("sealed");
    fs::remove_file(&source).expect("remove the original");
    target
}

fn open_with(source: &Path, target: &Path, key: &UnlockedKey) -> Result<()> {
    with_control!(Watch::new(), |control| open(
        source,
        target,
        &Opener::Key(key),
        &control
    ))
}

#[test]
fn refuses_a_key_the_file_was_not_encrypted_for() {
    let dir = TempDir::new();
    let sealed = sealed_for(&dir, "a.txt", b"text", &key());
    let other = UnlockedKey::unlock(&key(), &password()).expect("unlocked");
    assert!(matches!(
        open_with(&sealed, &dir.path().join("a.txt"), &other),
        Err(CipherError::NoMatchingKey)
    ));
}

#[test]
fn refuses_a_damaged_or_truncated_file_and_leaves_nothing_behind() {
    let dir = TempDir::new();
    let nas = key();
    let sealed = sealed_for(&dir, "big.bin", &content(300_000), &nas);
    let unlocked = UnlockedKey::unlock(&nas, &password()).expect("unlocked");
    let bytes = fs::read(&sealed).expect("read");

    let mut damaged = bytes.clone();
    damaged[150_000] ^= 0x55;
    let damaged_path = dir.file("damaged.gpg", &damaged);
    let truncated_path = dir.file("truncated.gpg", &bytes[..bytes.len() / 2]);

    for path in [&damaged_path, &truncated_path] {
        assert!(matches!(
            open_with(path, &dir.path().join("out"), &unlocked),
            Err(CipherError::Damaged)
        ));
    }
    assert_eq!(dir.names(), ["big.bin.gpg", "damaged.gpg", "truncated.gpg"]);
}

#[test]
fn refuses_a_plain_file_and_an_existing_target() {
    let dir = TempDir::new();
    let nas = key();
    let unlocked = UnlockedKey::unlock(&nas, &password()).expect("unlocked");
    let plain = dir.file("plain.txt", b"not encrypted");
    assert!(matches!(
        open_with(&plain, &dir.path().join("out"), &unlocked),
        Err(CipherError::NotEncrypted)
    ));

    let sealed = sealed_for(&dir, "doc.txt", b"text", &nas);
    assert!(matches!(
        open_with(&sealed, &plain, &unlocked),
        Err(CipherError::TargetExists(_))
    ));
}

#[test]
fn opens_in_place_and_removes_the_encrypted_file() {
    let dir = TempDir::new();
    let nas = key();
    let sealed = sealed_for(&dir, "song.mp3", b"music", &nas);
    let unlocked = UnlockedKey::unlock(&nas, &password()).expect("unlocked");
    let opened = with_control!(Watch::new(), |control| open_in_place(
        &sealed,
        &Opener::Key(&unlocked),
        &control
    ))
    .expect("opened");
    assert_eq!(opened, dir.path().join("song.mp3"));
    assert_eq!(dir.names(), ["song.mp3"]);
    assert_eq!(fs::read(&opened).expect("read"), b"music");
}

#[test]
fn opens_into_memory_within_the_limit_only() {
    let dir = TempDir::new();
    let nas = key();
    let data = content(100_000);
    let sealed = sealed_for(&dir, "picture.png", &data, &nas);
    let unlocked = UnlockedKey::unlock(&nas, &password()).expect("unlocked");
    let opener = Opener::Key(&unlocked);

    assert_eq!(
        open_to_memory(&sealed, &opener, 200_000).expect("opened"),
        data
    );
    assert_eq!(
        open_to_memory(&sealed, &opener, 100_000).expect("opened at the limit"),
        data
    );
    assert!(matches!(
        open_to_memory(&sealed, &opener, 10_000),
        Err(CipherError::TooLarge)
    ));

    let mut damaged = fs::read(&sealed).expect("read");
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    let damaged = dir.file("damaged.gpg", &damaged);
    assert!(matches!(
        open_to_memory(&damaged, &opener, 200_000),
        Err(CipherError::Damaged)
    ));
    assert_eq!(dir.names(), ["damaged.gpg", "picture.png.gpg"]);
}

#[test]
fn works_with_names_close_to_the_file_system_limit() {
    let dir = TempDir::new();
    let nas = key();
    let name = format!("{}.txt", "n".repeat(240));
    let sealed = sealed_for(&dir, &name, b"long name", &nas);
    let unlocked = UnlockedKey::unlock(&nas, &password()).expect("unlocked");
    open_with(&sealed, &dir.path().join(&name), &unlocked).expect("opened");
    assert_eq!(dir.names().len(), 2);
}

#[test]
fn names_the_opened_file_after_the_encrypted_one() {
    let cases = [
        ("/d/photo.jpg.gpg", "/d/photo.jpg"),
        ("/d/ARCHIVE.GPG", "/d/ARCHIVE"),
        ("/d/file", "/d/file.decrypted"),
        ("/d/.gpg", "/d/.gpg.decrypted"),
    ];
    for (source, expected) in cases {
        assert_eq!(
            opened_path(Path::new(source)).expect("path"),
            Path::new(expected)
        );
    }
}

/// A keyring of its own for GnuPG, whose agent never keeps a password.
struct GnuPg {
    home: TempDir,
}

impl GnuPg {
    fn new() -> Self {
        let home = TempDir::new();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        home.file(
            "gpg-agent.conf",
            b"allow-loopback-pinentry\ndefault-cache-ttl 0\nmax-cache-ttl 0\n",
        );
        Self { home }
    }

    fn run(&self, args: &[&str]) -> Output {
        let output = Command::new("gpg")
            .env("GNUPGHOME", self.home.path())
            .args(["--batch", "--yes", "--quiet", "--pinentry-mode", "loopback"])
            .args(["--trust-model", "always", "--no-symkey-cache"])
            .args(args)
            .output()
            .expect("GnuPG is required by the compatibility tests");
        assert!(
            output.status.success(),
            "gpg {args:?} failed, {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
}

impl Drop for GnuPg {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.home.path())
            .args(["--kill", "gpg-agent"])
            .output();
    }
}

#[test]
fn gnupg_opens_the_files_of_the_engine() {
    let dir = TempDir::new();
    let gpg = GnuPg::new();
    let nas = key();
    let data = content(200_000);
    let sealed = sealed_for(&dir, "shared.bin", &data, &nas);
    let key_file = dir.file("nas.asc", keys::armored(&nas).expect("armored").as_bytes());
    gpg.run(&[
        "--passphrase",
        PASSWORD,
        "--import",
        key_file.to_str().expect("path"),
    ]);

    let out = dir.path().join("by-gpg");
    gpg.run(&[
        "--passphrase",
        PASSWORD,
        "-o",
        out.to_str().expect("path"),
        "-d",
        sealed.to_str().expect("path"),
    ]);
    assert_eq!(fs::read(&out).expect("read"), data);

    let own = Password::from("password of one file");
    let source = dir.file("own.txt", b"own password");
    let recipients = Recipients {
        keys: Vec::new(),
        password: Some(&own),
    };
    let own_sealed = dir.path().join("own.txt.gpg");
    with_control!(Watch::new(), |control| seal(
        &source,
        &own_sealed,
        &recipients,
        &control
    ))
    .expect("sealed");
    let fresh = GnuPg::new();
    let own_out = dir.path().join("own-by-gpg");
    fresh.run(&[
        "--passphrase",
        "password of one file",
        "-o",
        own_out.to_str().expect("path"),
        "-d",
        own_sealed.to_str().expect("path"),
    ]);
    assert_eq!(fs::read(&own_out).expect("read"), b"own password");
}

#[test]
fn reports_a_damaged_file_opened_by_its_password_as_a_wrong_password() {
    let dir = TempDir::new();
    let secret = Password::from("password of the letter");
    let source = dir.file("letter.txt", &content(200_000));
    let sealed = dir.path().join("letter.txt.gpg");
    let recipients = Recipients {
        keys: Vec::new(),
        password: Some(&secret),
    };
    with_control!(Watch::new(), |control| seal(
        &source,
        &sealed,
        &recipients,
        &control
    ))
    .expect("sealed");
    let mut bytes = fs::read(&sealed).expect("read");
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    let damaged = dir.file("damaged.gpg", &bytes);
    let opener = Opener::Password(&secret);

    assert!(matches!(
        with_control!(Watch::new(), |control| open(
            &damaged,
            &dir.path().join("out"),
            &opener,
            &control
        )),
        Err(CipherError::WrongPassword)
    ));
    assert!(matches!(
        open_to_memory(&damaged, &opener, 300_000),
        Err(CipherError::WrongPassword)
    ));
    assert_eq!(dir.names(), ["damaged.gpg", "letter.txt", "letter.txt.gpg"]);
}

#[test]
fn the_engine_opens_the_files_of_gnupg() {
    let dir = TempDir::new();
    let gpg = GnuPg::new();
    let nas = key();
    let public = dir.path().join("nas.pub");
    let mut file = fs::File::create(&public).expect("create");
    pgp::ser::Serialize::to_writer(&keys::public(&nas), &mut file).expect("write");
    gpg.run(&["--import", public.to_str().expect("path")]);

    let data = content(150_000);
    let source = dir.file("from-gpg.bin", &data);
    let for_key = dir.path().join("for-key.gpg");
    gpg.run(&[
        "-r",
        "test@localhost",
        "-o",
        for_key.to_str().expect("path"),
        "-e",
        source.to_str().expect("path"),
    ]);
    let unlocked = UnlockedKey::unlock(&nas, &password()).expect("unlocked");
    let by_key = dir.path().join("by-key");
    open_with(&for_key, &by_key, &unlocked).expect("opened by the key");
    assert_eq!(fs::read(&by_key).expect("read"), data);

    let with_password = dir.path().join("with-password.gpg");
    gpg.run(&[
        "--passphrase",
        "symmetric secret",
        "-o",
        with_password.to_str().expect("path"),
        "-c",
        source.to_str().expect("path"),
    ]);
    let wrong = Password::from("not the secret");
    assert!(matches!(
        with_control!(Watch::new(), |control| open(
            &with_password,
            &dir.path().join("wrong"),
            &Opener::Password(&wrong),
            &control
        )),
        Err(CipherError::WrongPassword)
    ));
    let secret = Password::from("symmetric secret");
    let by_password = dir.path().join("by-password");
    with_control!(Watch::new(), |control| open(
        &with_password,
        &by_password,
        &Opener::Password(&secret),
        &control
    ))
    .expect("opened by the password");
    assert_eq!(fs::read(&by_password).expect("read"), data);
}
