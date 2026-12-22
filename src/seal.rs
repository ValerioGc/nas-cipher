use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use pgp::composed::{
    DecryptionOptions, Message, MessageBuilder, PlainSessionKey, RawSessionKey, SignedPublicKey,
    TheRing,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{Password, Seipdv1ReadMode, StringToKey};

use crate::error::{CipherError, Result};
use crate::inspect;
use crate::keys;
use crate::stream::{self, Control, ProgressReader, TempFile};

/// Extension of the files written by the engine.
pub const EXTENSION: &str = "gpg";

const BUFFER: usize = 1 << 16;
const SYM_ALG: SymmetricKeyAlgorithm = SymmetricKeyAlgorithm::AES256;

/// Highest iteration count of the OpenPGP iterated and salted S2K, the one GnuPG also reads.
const S2K_COUNT: u8 = 255;

/// Who will be able to open the file.
pub struct Recipients<'a> {
    pub keys: Vec<&'a SignedPublicKey>,
    pub password: Option<&'a Password>,
}

/// Encrypts `source` into `target`, then reads the result back and compares it with the source.
/// `target` appears only once the check has passed, and never replaces an existing file.
pub fn seal(
    source: &Path,
    target: &Path,
    recipients: &Recipients<'_>,
    control: &Control<'_>,
) -> Result<()> {
    if recipients.keys.is_empty() && recipients.password.is_none() {
        return Err(CipherError::NoMatchingKey);
    }
    let (file, metadata) = stream::open_source(source)?;
    if inspect::looks_encrypted(source)? {
        return Err(CipherError::AlreadyEncrypted);
    }
    stream::refuse_existing(target)?;

    let total = metadata.len().saturating_mul(2);
    let (temp, out) = TempFile::beside(target)?;
    let session = control.settle(write(source, file, out, recipients, total, control))?;
    control.settle(verify(
        temp.path(),
        source,
        session,
        metadata.len(),
        total,
        control,
    ))?;
    stream::copy_attributes(&metadata, temp.path())?;
    temp.persist(target)
}

/// Encrypts `source` beside itself, adding the extension, and removes the original.
pub fn seal_in_place(
    source: &Path,
    recipients: &Recipients<'_>,
    control: &Control<'_>,
) -> Result<PathBuf> {
    let target = sealed_path(source)?;
    seal(source, &target, recipients, control)?;
    fs::remove_file(source)?;
    Ok(target)
}

pub fn sealed_path(source: &Path) -> Result<PathBuf> {
    let name = source
        .file_name()
        .ok_or_else(|| CipherError::NotAFile(source.to_path_buf()))?;
    let mut name = name.to_os_string();
    name.push(".");
    name.push(EXTENSION);
    Ok(source.with_file_name(name))
}

fn write(
    source: &Path,
    file: File,
    out: File,
    recipients: &Recipients<'_>,
    total: u64,
    control: &Control<'_>,
) -> Result<RawSessionKey> {
    let mut rng = rand::rng();
    let name = source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let reader = ProgressReader::new(BufReader::with_capacity(BUFFER, file), 0, total, control);
    let mut builder = MessageBuilder::from_reader(name, reader).seipd_v1(&mut rng, SYM_ALG);
    for key in &recipients.keys {
        builder.encrypt_to_key(&mut rng, keys::encryption_subkey(key)?)?;
    }
    if let Some(password) = recipients.password {
        let s2k = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, S2K_COUNT);
        builder.encrypt_with_password(s2k, password)?;
    }
    let session = builder.session_key().clone();
    let mut writer = BufWriter::with_capacity(BUFFER, out);
    builder.to_writer(&mut rng, &mut writer)?;
    writer.flush()?;
    Ok(session)
}

fn verify(
    sealed: &Path,
    source: &Path,
    session: RawSessionKey,
    size: u64,
    total: u64,
    control: &Control<'_>,
) -> Result<()> {
    let reader = BufReader::with_capacity(BUFFER, File::open(sealed)?);
    let (message, _) = Message::from_reader(reader).map_err(|_| CipherError::Damaged)?;
    let ring = TheRing {
        session_keys: vec![PlainSessionKey::V3_4 {
            sym_alg: SYM_ALG,
            key: session,
        }],
        decrypt_options: DecryptionOptions::new().set_seipdv1_read_mode(Seipdv1ReadMode::Streaming),
        ..Default::default()
    };
    let (plain, _) = message
        .decrypt_the_ring(ring, true)
        .map_err(|_| CipherError::Damaged)?;
    let mut plain = ProgressReader::new(plain, size, total, control);
    let mut original = BufReader::with_capacity(BUFFER, File::open(source)?);

    let mut decrypted = vec![0u8; BUFFER];
    let mut expected = vec![0u8; BUFFER];
    loop {
        let count = plain
            .read(&mut decrypted)
            .map_err(|_| CipherError::Damaged)?;
        if count == 0 {
            let mut rest = [0u8; 1];
            return match original.read(&mut rest)? {
                0 => Ok(()),
                _ => Err(CipherError::Damaged),
            };
        }
        original.read_exact(&mut expected[..count])?;
        if decrypted[..count] != expected[..count] {
            return Err(CipherError::Damaged);
        }
    }
}

#[cfg(test)]
#[path = "../tests/seal.rs"]
mod tests;
