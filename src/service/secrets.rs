use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::keys::UnlockedKey;
use crate::Password;

/// How long a password or an unlocked key is remembered when asked to.
pub const REMEMBER_FOR: Duration = Duration::from_secs(5 * 60);

/// Shortest password accepted for new keys and files.
pub const MIN_PASSWORD: usize = 14;

const MAX_DELAY: Duration = Duration::from_secs(30);
const FAILURES_FORGOTTEN_AFTER: Duration = Duration::from_secs(15 * 60);

/// A password received in a request, wiped from memory when dropped.
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn password(&self) -> Password {
        Password::from(self.0.as_str())
    }

    pub fn is_strong(&self) -> bool {
        self.0.chars().count() >= MIN_PASSWORD
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

/// Unlocked keys and passwords remembered for a few minutes, only in the memory of the service.
#[derive(Default)]
pub struct Remembered {
    keys: Mutex<Vec<(String, std::sync::Arc<UnlockedKey>, Instant)>>,
    passwords: Mutex<VecDeque<(Zeroizing<String>, Instant)>>,
}

impl Remembered {
    pub fn key(&self, name: &str) -> Option<std::sync::Arc<UnlockedKey>> {
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        keys.retain(|(_, _, until)| *until > Instant::now());
        keys.iter()
            .find(|(stored, _, _)| stored == name)
            .map(|(_, key, _)| key.clone())
    }

    pub fn keep_key(&self, name: &str, key: std::sync::Arc<UnlockedKey>) {
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        keys.retain(|(stored, _, _)| stored != name);
        keys.push((name.to_string(), key, Instant::now() + REMEMBER_FOR));
    }

    pub fn passwords(&self) -> Vec<Password> {
        let mut passwords = self
            .passwords
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        passwords.retain(|(_, until)| *until > Instant::now());
        passwords
            .iter()
            .map(|(text, _)| Password::from(text.as_str()))
            .collect()
    }

    pub fn keep_password(&self, secret: &Secret) {
        let mut passwords = self
            .passwords
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        passwords.retain(|(text, _)| text.as_str() != secret.as_str());
        passwords.push_back((
            Zeroizing::new(secret.as_str().to_string()),
            Instant::now() + REMEMBER_FOR,
        ));
        while passwords.len() > 8 {
            passwords.pop_front();
        }
    }

    pub fn forget(&self) {
        self.keys
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        self.passwords
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
    }
}

/// Slows down requests after wrong passwords, doubling the wait up to 30 seconds.
#[derive(Default)]
pub struct Throttle {
    failures: Mutex<(u32, Option<Instant>)>,
}

impl Throttle {
    pub fn delay(&self) -> Duration {
        let mut failures = self
            .failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if failures
            .1
            .is_some_and(|last| last.elapsed() > FAILURES_FORGOTTEN_AFTER)
        {
            *failures = (0, None);
        }
        match failures.0 {
            0 => Duration::ZERO,
            count => Duration::from_secs(1u64 << (count - 1).min(5)).min(MAX_DELAY),
        }
    }

    pub fn failed(&self) {
        let mut failures = self
            .failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        failures.0 = failures.0.saturating_add(1);
        failures.1 = Some(Instant::now());
    }

    pub fn succeeded(&self) {
        *self
            .failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = (0, None);
    }
}

#[cfg(test)]
#[path = "../../tests/service/secrets.rs"]
mod tests;
