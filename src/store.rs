use std::fs::{self, DirBuilder, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::ser::Serialize;

use crate::error::{CipherError, Result};
use crate::stream::TempFile;

const MAX_NAME: usize = 64;

/// The keys of the NAS in one folder, readable by the service only. A private key is always
/// locked by its password, except the recovery key, of which only the public part is kept.
pub struct KeyStore {
    dir: PathBuf,
}

impl KeyStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Stores a private key and its public part.
    pub fn save_secret(&self, name: &str, key: &SignedSecretKey) -> Result<()> {
        self.write(&self.path(name, "key")?, |out| Ok(key.to_writer(out)?))?;
        self.save_public(name, &SignedPublicKey::from(key.clone()))
    }

    pub fn save_public(&self, name: &str, key: &SignedPublicKey) -> Result<()> {
        self.write(&self.path(name, "pub")?, |out| Ok(key.to_writer(out)?))
    }

    pub fn secret(&self, name: &str) -> Result<Option<SignedSecretKey>> {
        let Some(file) = open(&self.path(name, "key")?)? else {
            return Ok(None);
        };
        let (key, _) = SignedSecretKey::from_reader_single(BufReader::new(file))?;
        Ok(Some(key))
    }

    pub fn public(&self, name: &str) -> Result<Option<SignedPublicKey>> {
        let Some(file) = open(&self.path(name, "pub")?)? else {
            return Ok(None);
        };
        let (key, _) = SignedPublicKey::from_reader_single(BufReader::new(file))?;
        Ok(Some(key))
    }

    /// Names of the stored keys, sorted. A missing folder holds no keys.
    pub fn names(&self) -> Result<Vec<String>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut names = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            let Some(name) = name.to_str().and_then(|name| name.strip_suffix(".pub")) else {
                continue;
            };
            if self.path(name, "pub").is_ok() {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Removes both parts of a key. A key that does not exist is not an error.
    pub fn remove(&self, name: &str) -> Result<()> {
        for extension in ["key", "pub"] {
            match fs::remove_file(self.path(name, extension)?) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
        Ok(())
    }

    fn path(&self, name: &str, extension: &str) -> Result<PathBuf> {
        let valid = !name.is_empty()
            && name.len() <= MAX_NAME
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !valid {
            return Err(CipherError::InvalidKeyName);
        }
        Ok(self.dir.join(format!("{name}.{extension}")))
    }

    fn write(
        &self,
        target: &Path,
        serialize: impl FnOnce(&mut BufWriter<File>) -> Result<()>,
    ) -> Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        let (temp, file) = TempFile::beside(target)?;
        let mut writer = BufWriter::new(file);
        serialize(&mut writer)?;
        writer.flush()?;
        drop(writer);
        temp.replace(target)
    }
}

fn open(path: &Path) -> Result<Option<File>> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
#[path = "../tests/store.rs"]
mod tests;
