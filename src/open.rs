use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use pgp::composed::{DecryptionOptions, Message, TheRing};
use pgp::types::{Password, Seipdv1ReadMode};

use crate::error::{CipherError, Result};
use crate::inspect;
use crate::keys::UnlockedKey;
use crate::seal::EXTENSION;
use crate::stream::{self, Control, ProgressReader, TempFile};

const BUFFER: usize = 1 << 16;

/// What opens the file.
pub enum Opener<'a> {
    Key(&'a UnlockedKey),
    Password(&'a Password),
}

/// Decrypts `source` into `target`. `target` appears only once the integrity check at the end of
/// the file has passed, and never replaces an existing file.
pub fn open(
    source: &Path,
    target: &Path,
    opener: &Opener<'_>,
    control: &Control<'_>,
) -> Result<()> {
    let (file, metadata) = stream::open_source(source)?;
    if !inspect::looks_encrypted(source)? {
        return Err(CipherError::NotEncrypted);
    }
    stream::refuse_existing(target)?;

    let (temp, out) = TempFile::beside(target)?;
    let reader = ProgressReader::new(file, 0, metadata.len(), control);
    let mut plain = decrypt(reader, opener, Seipdv1ReadMode::Streaming)?;
    let mut writer = BufWriter::with_capacity(BUFFER, out);
    control.settle(copy(&mut plain, &mut writer, opener))?;
    writer.flush()?;
    drop(writer);
    stream::copy_attributes(&metadata, temp.path())?;
    temp.persist(target)
}

/// Decrypts `source` beside itself, without the extension, and removes the encrypted file.
pub fn open_in_place(source: &Path, opener: &Opener<'_>, control: &Control<'_>) -> Result<PathBuf> {
    let target = opened_path(source)?;
    open(source, &target, opener, control)?;
    fs::remove_file(source)?;
    Ok(target)
}

/// Decrypts a file of at most `limit` bytes into memory, for showing it without writing it in
/// clear on the disk. Nothing is returned before the integrity check has passed.
pub fn open_to_memory(source: &Path, opener: &Opener<'_>, limit: u64) -> Result<Vec<u8>> {
    let (file, metadata) = stream::open_source(source)?;
    if !inspect::looks_encrypted(source)? {
        return Err(CipherError::NotEncrypted);
    }
    // The encrypted file is slightly larger than its content.
    let encrypted_limit = limit.saturating_add(BUFFER as u64);
    if metadata.len() > encrypted_limit {
        return Err(CipherError::TooLarge);
    }
    let max_message_size = usize::try_from(encrypted_limit).map_err(|_| CipherError::TooLarge)?;
    let mode = Seipdv1ReadMode::CheckFirst { max_message_size };
    let plain = decrypt(BufReader::new(file), opener, mode)?;
    let mut content = Vec::new();
    plain
        .take(limit.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|_| unreadable(opener))?;
    if content.len() as u64 > limit {
        return Err(CipherError::TooLarge);
    }
    Ok(content)
}

/// Name of the decrypted file, the encrypted name without its extension.
pub fn opened_path(source: &Path) -> Result<PathBuf> {
    let name = source
        .file_name()
        .ok_or_else(|| CipherError::NotAFile(source.to_path_buf()))?
        .to_string_lossy();
    let suffix = format!(".{EXTENSION}");
    let stem = name
        .len()
        .checked_sub(suffix.len())
        .filter(|&cut| cut > 0 && name[cut..].eq_ignore_ascii_case(&suffix))
        .map(|cut| name[..cut].to_string());
    Ok(source.with_file_name(stem.unwrap_or_else(|| format!("{name}.decrypted"))))
}

fn decrypt<'a, R>(reader: R, opener: &Opener<'_>, mode: Seipdv1ReadMode) -> Result<Message<'a>>
where
    R: Read + Send + std::fmt::Debug + 'a,
{
    let reader = BufReader::with_capacity(BUFFER, reader);
    let (message, _) = Message::from_reader(reader).map_err(|_| CipherError::Damaged)?;
    let options = DecryptionOptions::new()
        .enable_gnupg_aead()
        .set_seipdv1_read_mode(mode);
    let empty = Password::empty();
    let ring = match opener {
        Opener::Key(key) => TheRing {
            secret_keys: vec![key.secret()],
            key_passwords: vec![&empty],
            decrypt_options: options,
            ..Default::default()
        },
        Opener::Password(password) => TheRing {
            message_password: vec![password],
            decrypt_options: options,
            ..Default::default()
        },
    };
    let (plain, _) =
        message
            .decrypt_the_ring(ring, true)
            .map_err(|error| match (error, opener) {
                (pgp::errors::Error::MissingKey, Opener::Key(_)) => CipherError::NoMatchingKey,
                _ => unreadable(opener),
            })?;
    if plain.is_compressed() {
        return plain.decompress().map_err(|_| unreadable(opener));
    }
    Ok(plain)
}

/// What a file whose content cannot be read is reported as. rPGP leaves out the quick check of
/// the session key, as RFC 9580 advises, so when a password opens the file a wrong password and a
/// damaged file look the same. A mistyped password must not look like a lost file.
fn unreadable(opener: &Opener<'_>) -> CipherError {
    match opener {
        Opener::Password(_) => CipherError::WrongPassword,
        Opener::Key(_) => CipherError::Damaged,
    }
}

/// Copies the plaintext, telling an unreadable file apart from a failing destination.
fn copy(plain: &mut impl Read, out: &mut impl Write, opener: &Opener<'_>) -> Result<()> {
    let mut buffer = vec![0u8; BUFFER];
    loop {
        let count = plain.read(&mut buffer).map_err(|_| unreadable(opener))?;
        if count == 0 {
            return Ok(());
        }
        out.write_all(&buffer[..count])?;
    }
}

#[cfg(test)]
#[path = "../tests/open.rs"]
mod tests;
