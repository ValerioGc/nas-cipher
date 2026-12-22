use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rand::RngExt;

use crate::{keys, Password, SignedSecretKey};

pub const PASSWORD: &str = "correct horse battery staple";

/// A folder of its own for one test, removed when the test ends.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let suffix: u64 = rand::rng().random();
        let path = std::env::temp_dir().join(format!("nas-cipher-test-{suffix:016x}"));
        fs::create_dir(&path).expect("create the test folder");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).expect("write the test file");
        path
    }

    /// Names in the folder, sorted, to check that nothing was left behind.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .expect("read the test folder")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Progress and cancel flag of one operation, with the last progress seen.
pub struct Watch {
    pub cancel: AtomicBool,
    pub done: AtomicU64,
    pub total: AtomicU64,
}

impl Watch {
    pub fn new() -> Self {
        Self {
            cancel: AtomicBool::new(false),
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
        }
    }

    pub fn record(&self, done: u64, total: u64) {
        self.done.store(done, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }
}

/// Runs `work` with a `Control` that records into `watch`.
#[macro_export]
macro_rules! with_control {
    ($watch:expr, |$control:ident| $work:expr) => {{
        let watch = &$watch;
        let progress = |done: u64, total: u64| watch.record(done, total);
        let $control = $crate::Control::new(&progress, &watch.cancel);
        $work
    }};
}

pub fn password() -> Password {
    Password::from(PASSWORD)
}

pub fn key() -> SignedSecretKey {
    keys::create(&mut rand::rng(), "Test <test@localhost>", &password()).expect("create a key")
}

/// Random bytes, except a first byte that no OpenPGP packet starts with, so that the content is
/// never taken for an encrypted file.
pub fn content(size: usize) -> Vec<u8> {
    let mut data = vec![0u8; size];
    rand::rng().fill(&mut data[..]);
    if let Some(first) = data.first_mut() {
        *first = 0;
    }
    data
}
