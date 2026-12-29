use std::fmt;
use std::io;
use std::path::PathBuf;

#[derive(Debug)]
pub enum CipherError {
    /// The password does not open the key or the file.
    WrongPassword,
    /// The file is encrypted, but none of its recipients is the given key.
    NoMatchingKey,
    /// The file fails its integrity check or is not a complete OpenPGP message.
    Damaged,
    /// The file is not an encrypted OpenPGP message.
    NotEncrypted,
    /// The file is already an encrypted OpenPGP message.
    AlreadyEncrypted,
    /// The source is not a regular file.
    NotAFile(PathBuf),
    /// The result would replace a file that already exists.
    TargetExists(PathBuf),
    /// The file is larger than the limit given for reading it into memory.
    TooLarge,
    /// The words do not form a valid recovery phrase.
    InvalidPhrase,
    /// The phrase is valid but belongs to another recovery key.
    PhraseMismatch,
    /// The key name contains characters that cannot form a file name.
    InvalidKeyName,
    /// The operation was interrupted on request.
    Cancelled,
    Io(io::Error),
    /// The OpenPGP library refused the operation.
    Pgp(pgp::errors::Error),
}

impl CipherError {
    /// Stable identifier for the API and the interface.
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongPassword => "wrong_password",
            Self::NoMatchingKey => "no_matching_key",
            Self::Damaged => "damaged",
            Self::NotEncrypted => "not_encrypted",
            Self::AlreadyEncrypted => "already_encrypted",
            Self::NotAFile(_) => "not_a_file",
            Self::TargetExists(_) => "target_exists",
            Self::TooLarge => "too_large",
            Self::InvalidPhrase => "invalid_phrase",
            Self::PhraseMismatch => "phrase_mismatch",
            Self::InvalidKeyName => "invalid_key_name",
            Self::Cancelled => "cancelled",
            Self::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => "access_denied",
            Self::Io(_) => "io",
            Self::Pgp(_) => "pgp",
        }
    }
}

impl fmt::Display for CipherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("wrong password"),
            Self::NoMatchingKey => f.write_str("the file is not encrypted for this key"),
            Self::Damaged => f.write_str("the encrypted file is damaged"),
            Self::NotEncrypted => f.write_str("the file is not encrypted"),
            Self::AlreadyEncrypted => f.write_str("the file is already encrypted"),
            Self::NotAFile(path) => write!(f, "{} is not a regular file", path.display()),
            Self::TargetExists(path) => write!(f, "{} already exists", path.display()),
            Self::TooLarge => f.write_str("the file is too large to open in memory"),
            Self::InvalidPhrase => f.write_str("invalid recovery phrase"),
            Self::PhraseMismatch => f.write_str("the phrase belongs to another recovery key"),
            Self::InvalidKeyName => f.write_str("invalid key name"),
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::Io(error) => write!(f, "file access failed, {error}"),
            Self::Pgp(error) => write!(f, "OpenPGP error, {error}"),
        }
    }
}

impl std::error::Error for CipherError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Pgp(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for CipherError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<pgp::errors::Error> for CipherError {
    fn from(error: pgp::errors::Error) -> Self {
        Self::Pgp(error)
    }
}

pub type Result<T> = std::result::Result<T, CipherError>;

#[cfg(test)]
#[path = "../tests/error.rs"]
mod tests;
