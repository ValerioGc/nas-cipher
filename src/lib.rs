//! Encryption engine of the NAS. Files are OpenPGP messages, opened by a password, by a key of
//! the NAS unlocked with its password, or by the recovery key derived from 24 words.

mod error;
pub mod inspect;
pub mod keys;
pub mod open;
pub mod phrase;
pub mod seal;
pub mod service;
pub mod store;
mod stream;

pub use error::{CipherError, Result};
pub use pgp::composed::{SignedPublicKey, SignedSecretKey};
pub use pgp::types::Password;
pub use stream::Control;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;
