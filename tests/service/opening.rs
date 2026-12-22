use std::fs;
use std::time::Duration;

use super::*;
use crate::keys;
use crate::phrase::RecoveryPhrase;
use crate::seal::seal;
use crate::support::{key, TempDir, Watch, PASSWORD};
use crate::{with_control, Password};

const OTHER_PASSWORD: &str = "another long password";

/// An activated engine with the default key, one rule and the recovery key of `phrase()`.
struct Engine {
    dir: TempDir,
    state: Arc<ServiceState>,
}

fn phrase() -> RecoveryPhrase {
    RecoveryPhrase::from_entropy([7; 32])
}

fn secret(text: &str) -> Secret {
    serde_json::from_value(serde_json::Value::from(text)).expect("a JSON string")
}

impl Engine {
    fn new() -> Self {
        let dir = TempDir::new();
        let state = Arc::new(ServiceState::new(
            dir.path().join("keys"),
            dir.path().to_path_buf(),
        ));
        state
            .store
            .save_secret(DEFAULT_KEY, &key())
            .expect("default key");
        state
            .store
            .save_secret("rule-photos", &key())
            .expect("rule key");
        let recovery = keys::recovery(&phrase()).expect("recovery key");
        state
            .store
            .save_public(RECOVERY_KEY, &keys::public(&recovery))
            .expect("recovery key");
        Self { dir, state }
    }

    fn public(&self, name: &str) -> SignedPublicKey {
        self.state.store.public(name).unwrap().unwrap()
    }

    /// Writes an encrypted file for the given keys and password.
    fn sealed(&self, name: &str, keys: &[&str], password: Option<&str>) -> PathBuf {
        let source = self.dir.file(&format!("{name}.plain"), name.as_bytes());
        let target = self.dir.path().join(name);
        let publics: Vec<SignedPublicKey> = keys.iter().map(|key| self.public(key)).collect();
        let password = password.map(Password::from);
        let recipients = Recipients {
            keys: publics.iter().collect(),
            password: password.as_ref(),
        };
        with_control!(Watch::new(), |control| seal(
            &source,
            &target,
            &recipients,
            &control
        ))
        .expect("sealed");
        fs::remove_file(source).expect("plain copy removed");
        target
    }

    fn opening(&self, password: Option<&str>, words: bool, remember: bool) -> Opening {
        let keyring = self.state.keyring().expect("active");
        let recovery =
            words.then(|| UnlockedKey::recovery(&phrase(), &keyring.recovery).expect("recovery"));
        Opening::new(
            self.state.clone(),
            keyring,
            password.map(secret),
            recovery,
            remember,
        )
    }
}

fn read(opening: &Opening, path: &Path) -> Result<Vec<u8>, &'static str> {
    opening
        .with_opener(path, |opener| {
            crate::open::open_to_memory(path, opener, 1024)
        })
        .map_err(|error| error.code())
}

#[test]
fn tells_who_can_open_a_file() {
    let engine = Engine::new();
    let keyring = engine.state.keyring().expect("active");
    let lock = |path: &Path| keyring.lock(&inspect::inspect(path).unwrap().unwrap());

    let stranger = keys::public(&key());
    let other = engine.dir.path().join("other");
    let source = engine.dir.file("other.plain", b"x");
    let recipients = Recipients {
        keys: vec![&stranger],
        password: None,
    };
    with_control!(Watch::new(), |control| seal(
        &source,
        &other,
        &recipients,
        &control
    ))
    .expect("sealed");

    assert_eq!(
        lock(&engine.sealed("default", &[DEFAULT_KEY, RECOVERY_KEY], None)),
        Lock::Default
    );
    assert_eq!(
        lock(&engine.sealed("rule", &["rule-photos", RECOVERY_KEY], None)),
        Lock::Rule {
            id: "photos".to_string()
        }
    );
    assert_eq!(
        lock(&engine.sealed("password", &[RECOVERY_KEY], Some(PASSWORD))),
        Lock::Password
    );
    assert_eq!(
        lock(&engine.sealed("recovery", &[RECOVERY_KEY], None)),
        Lock::Recovery
    );
    assert_eq!(lock(&other), Lock::Other);
}

#[test]
fn opens_with_the_password_of_the_key_and_remembers_it_when_asked() {
    let engine = Engine::new();
    let file = engine.sealed("file", &[DEFAULT_KEY, RECOVERY_KEY], None);

    let forgetful = engine.opening(Some(PASSWORD), false, false);
    assert_eq!(read(&forgetful, &file), Ok(b"file".to_vec()));
    assert!(engine.state.remembered.key(DEFAULT_KEY).is_none());

    let remembering = engine.opening(Some(PASSWORD), false, true);
    assert_eq!(read(&remembering, &file), Ok(b"file".to_vec()));
    let later = engine.opening(None, false, false);
    assert_eq!(read(&later, &file), Ok(b"file".to_vec()));
}

#[test]
fn needs_a_password_unless_the_words_are_given() {
    let engine = Engine::new();
    let file = engine.sealed("file", &[DEFAULT_KEY, RECOVERY_KEY], None);
    let protected = engine.sealed("protected", &[RECOVERY_KEY], Some(PASSWORD));

    let empty = engine.opening(None, false, false);
    assert_eq!(read(&empty, &file), Err("password_required"));
    assert_eq!(read(&empty, &protected), Err("password_required"));

    let words = engine.opening(None, true, false);
    assert_eq!(read(&words, &protected), Ok(b"protected".to_vec()));
    assert_eq!(read(&words, &file), Ok(b"file".to_vec()));
}

#[test]
fn counts_a_wrong_password_once_per_request() {
    let engine = Engine::new();
    let first = engine.sealed("first", &[DEFAULT_KEY, RECOVERY_KEY], None);
    let second = engine.sealed("second", &[DEFAULT_KEY, RECOVERY_KEY], None);

    let wrong = engine.opening(Some(OTHER_PASSWORD), false, false);
    assert_eq!(read(&wrong, &first), Err("wrong_password"));
    assert_eq!(read(&wrong, &second), Err("wrong_password"));
    wrong.settle_password();
    assert_eq!(engine.state.throttle.delay(), Duration::from_secs(1));

    let right = engine.opening(Some(PASSWORD), false, false);
    assert_eq!(read(&right, &first), Ok(b"first".to_vec()));
    right.settle_password();
    assert_eq!(engine.state.throttle.delay(), Duration::ZERO);
}

#[test]
fn tries_the_remembered_passwords_of_files() {
    let engine = Engine::new();
    let protected = engine.sealed("protected", &[RECOVERY_KEY], Some(PASSWORD));

    let wrong = engine.opening(Some(OTHER_PASSWORD), false, true);
    assert_eq!(read(&wrong, &protected), Err("wrong_password"));
    assert!(engine.state.remembered.passwords().is_empty());

    let right = engine.opening(Some(PASSWORD), false, true);
    assert_eq!(read(&right, &protected), Ok(b"protected".to_vec()));
    assert_eq!(engine.state.remembered.passwords().len(), 1);

    let given_wrong = engine.opening(Some(OTHER_PASSWORD), false, false);
    assert_eq!(read(&given_wrong, &protected), Ok(b"protected".to_vec()));
    let none = engine.opening(None, false, false);
    assert_eq!(read(&none, &protected), Ok(b"protected".to_vec()));

    engine.state.remembered.forget();
    engine
        .state
        .remembered
        .keep_password(&secret(OTHER_PASSWORD));
    assert_eq!(read(&none, &protected), Err("wrong_password"));
}

#[test]
fn refuses_files_it_cannot_open() {
    let engine = Engine::new();
    let only_recovery = engine.sealed("recovery", &[RECOVERY_KEY], None);
    let plain = engine.dir.file("plain.txt", b"plain");
    let file = engine.sealed("file", &["rule-photos", RECOVERY_KEY], None);
    engine.state.store.remove("rule-photos").expect("removed");

    let opening = engine.opening(Some(PASSWORD), false, false);

    assert_eq!(read(&opening, &only_recovery), Err("no_matching_key"));
    assert_eq!(read(&opening, &plain), Err("not_encrypted"));
    assert_eq!(read(&opening, &file), Err("no_matching_key"));
    let mismatched = engine.sealed("mismatched", &[DEFAULT_KEY], None);
    let lost = Keyring {
        keys: vec![("rule-lost".to_string(), engine.public(DEFAULT_KEY))],
        recovery: engine.public(RECOVERY_KEY),
    };
    let without_key = Opening::new(
        engine.state.clone(),
        lost,
        Some(secret(PASSWORD)),
        None,
        false,
    );
    assert_eq!(read(&without_key, &mismatched), Err("key_not_found"));
}

#[test]
fn works_on_files_in_place_and_skips_the_others() {
    let engine = Engine::new();
    let plain = engine.dir.file("notes.txt", b"notes");
    let watch = Watch::new();

    let seal_work = SealWork {
        keys: vec![engine.public(DEFAULT_KEY), engine.public(RECOVERY_KEY)],
        password: None,
    };
    let sealed = with_control!(watch, |control| seal_work.run(&plain, &control))
        .expect("sealed")
        .expect("written");
    assert_eq!(sealed, engine.dir.path().join("notes.txt.gpg"));
    let again = with_control!(watch, |control| seal_work.run(&sealed, &control));
    assert_eq!(again, Ok(None));

    let open_work = OpenWork(engine.opening(Some(PASSWORD), false, false));
    let opened = with_control!(watch, |control| open_work.run(&sealed, &control))
        .expect("opened")
        .expect("written");
    assert_eq!(fs::read(&opened).expect("read"), b"notes");
    let plain_again = with_control!(watch, |control| open_work.run(&opened, &control));
    assert_eq!(plain_again, Ok(None));
    open_work.finish();
    assert_eq!(engine.state.throttle.delay(), Duration::ZERO);

    let missing = engine.dir.path().join("missing");
    let failed = with_control!(watch, |control| open_work.run(&missing, &control));
    assert_eq!(failed, Err("io"));
}
