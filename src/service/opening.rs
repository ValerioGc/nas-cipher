use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use super::error::ApiError;
use super::jobs::Work;
use super::secrets::Secret;
use super::ServiceState;
use crate::inspect::{self, Envelope};
use crate::keys::UnlockedKey;
use crate::open::{open_in_place, Opener};
use crate::seal::{seal, seal_in_place, Recipients};
use crate::{CipherError, Control, SignedPublicKey};

pub const DEFAULT_KEY: &str = "default";
pub const RECOVERY_KEY: &str = "recovery";
pub const RULE_PREFIX: &str = "rule-";

/// The public keys of the NAS, the ones files are encrypted for.
pub struct Keyring {
    pub keys: Vec<(String, SignedPublicKey)>,
    pub recovery: SignedPublicKey,
}

/// Who can open a file, as the interface shows it.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Lock {
    Default,
    Rule { id: String },
    Password,
    Recovery,
    Other,
}

impl Keyring {
    pub fn lock(&self, envelope: &Envelope) -> Lock {
        if let Some(name) = self.key_for(envelope) {
            return match name.strip_prefix(RULE_PREFIX) {
                Some(id) => Lock::Rule { id: id.to_string() },
                None => Lock::Default,
            };
        }
        if envelope.password {
            Lock::Password
        } else if envelope.is_for(&self.recovery) {
            Lock::Recovery
        } else {
            Lock::Other
        }
    }

    fn key_for(&self, envelope: &Envelope) -> Option<&str> {
        self.keys
            .iter()
            .find(|(_, public)| envelope.is_for(public))
            .map(|(name, _)| name.as_str())
    }
}

/// Opens files with the password, the recovery key and the remembered secrets of one request.
/// The recovery key comes first when the words are given, then the keys of the NAS, then the
/// passwords of files.
pub struct Opening {
    state: Arc<ServiceState>,
    keyring: Keyring,
    password: Option<Secret>,
    recovery: Option<UnlockedKey>,
    remember: bool,
    /// Keys unlocked during this request, and `None` for those the password did not unlock.
    unlocked: Mutex<HashMap<String, Option<Arc<UnlockedKey>>>>,
    wrong: AtomicBool,
    right: AtomicBool,
}

impl Opening {
    pub fn new(
        state: Arc<ServiceState>,
        keyring: Keyring,
        password: Option<Secret>,
        recovery: Option<UnlockedKey>,
        remember: bool,
    ) -> Self {
        Self {
            state,
            keyring,
            password,
            recovery,
            remember,
            unlocked: Mutex::new(HashMap::new()),
            wrong: AtomicBool::new(false),
            right: AtomicBool::new(false),
        }
    }

    /// Finds what opens `path` and runs `act` with it.
    pub fn with_opener<T>(
        &self,
        path: &Path,
        act: impl Fn(&Opener<'_>) -> crate::Result<T>,
    ) -> Result<T, ApiError> {
        let envelope = inspect::inspect(path)?.ok_or(CipherError::NotEncrypted)?;
        if let Some(recovery) = &self.recovery {
            if envelope.is_for(&self.keyring.recovery) {
                return Ok(act(&Opener::Key(recovery))?);
            }
        }
        if let Some(name) = self.keyring.key_for(&envelope) {
            let key = self.unlocked(name)?;
            return Ok(act(&Opener::Key(&key))?);
        }
        if envelope.password {
            return self.with_password(act);
        }
        Err(CipherError::NoMatchingKey.into())
    }

    fn with_password<T>(
        &self,
        act: impl Fn(&Opener<'_>) -> crate::Result<T>,
    ) -> Result<T, ApiError> {
        if let Some(secret) = &self.password {
            match act(&Opener::Password(&secret.password())) {
                Err(CipherError::WrongPassword) => self.wrong.store(true, Ordering::Relaxed),
                result => {
                    self.right.store(true, Ordering::Relaxed);
                    if self.remember {
                        self.state.remembered.keep_password(secret);
                    }
                    return Ok(result?);
                }
            }
        }
        let remembered = self.state.remembered.passwords();
        if self.password.is_none() && remembered.is_empty() {
            return Err(ApiError::PasswordRequired);
        }
        for password in &remembered {
            match act(&Opener::Password(password)) {
                Err(CipherError::WrongPassword) => {}
                result => return Ok(result?),
            }
        }
        Err(CipherError::WrongPassword.into())
    }

    fn unlocked(&self, name: &str) -> Result<Arc<UnlockedKey>, ApiError> {
        if let Some(key) = self.state.remembered.key(name) {
            return Ok(key);
        }
        let secret = self.password.as_ref().ok_or(ApiError::PasswordRequired)?;
        let mut unlocked = self
            .unlocked
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(known) = unlocked.get(name) {
            return known.clone().ok_or(CipherError::WrongPassword.into());
        }
        let key = self
            .state
            .store
            .secret(name)?
            .ok_or(ApiError::KeyNotFound)?;
        match UnlockedKey::unlock(&key, &secret.password()) {
            Ok(key) => {
                self.right.store(true, Ordering::Relaxed);
                let key = Arc::new(key);
                if self.remember {
                    self.state.remembered.keep_key(name, key.clone());
                }
                unlocked.insert(name.to_string(), Some(key.clone()));
                Ok(key)
            }
            Err(CipherError::WrongPassword) => {
                self.wrong.store(true, Ordering::Relaxed);
                unlocked.insert(name.to_string(), None);
                Err(CipherError::WrongPassword.into())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Records whether the password of the request was right, to slow down the next attempts
    /// after a wrong one.
    pub fn settle_password(&self) {
        if self.right.load(Ordering::Relaxed) {
            self.state.throttle.succeeded();
        } else if self.wrong.load(Ordering::Relaxed) {
            self.state.throttle.failed();
        }
    }
}

pub struct OpenWork(pub Opening);

impl Work for OpenWork {
    fn run(&self, path: &Path, control: &Control<'_>) -> Result<Option<PathBuf>, &'static str> {
        if !inspect::looks_encrypted(path).map_err(|error| error.code())? {
            return Ok(None);
        }
        self.0
            .with_opener(path, |opener| open_in_place(path, opener, control))
            .map(Some)
            .map_err(|error| error.code())
    }

    fn finish(&self) {
        self.0.settle_password();
    }
}

pub struct SealWork {
    pub keys: Vec<SignedPublicKey>,
    pub password: Option<Secret>,
}

impl SealWork {
    /// Seals `path` for the recipients of the operation, into `target` or else beside itself. A
    /// file already encrypted is left as it is.
    fn seal(
        &self,
        path: &Path,
        target: Option<&Path>,
        control: &Control<'_>,
    ) -> Result<Option<PathBuf>, &'static str> {
        if inspect::looks_encrypted(path).map_err(|error| error.code())? {
            return Ok(None);
        }
        let password = self.password.as_ref().map(Secret::password);
        let recipients = Recipients {
            keys: self.keys.iter().collect(),
            password: password.as_ref(),
        };
        let sealed = match target {
            Some(target) => seal(path, target, &recipients, control).map(|()| target.to_path_buf()),
            None => seal_in_place(path, &recipients, control),
        };
        sealed.map(Some).map_err(|error| error.code())
    }
}

impl Work for SealWork {
    fn run(&self, path: &Path, control: &Control<'_>) -> Result<Option<PathBuf>, &'static str> {
        self.seal(path, None, control)
    }
}

/// Seals copies of files elsewhere, leaving the originals as they are.
pub struct CopyWork {
    pub seal: SealWork,
    /// Where the copy of each original goes.
    pub targets: HashMap<PathBuf, PathBuf>,
}

impl Work for CopyWork {
    fn run(&self, path: &Path, control: &Control<'_>) -> Result<Option<PathBuf>, &'static str> {
        let target = self.targets.get(path).ok_or("invalid_path")?;
        self.seal.seal(path, Some(target), control)
    }
}

#[cfg(test)]
#[path = "../../tests/service/opening.rs"]
mod tests;
