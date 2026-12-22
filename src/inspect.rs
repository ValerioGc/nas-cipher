use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use pgp::composed::{Esk, Message, SignedPublicKey};
use pgp::types::KeyId;

use crate::error::{CipherError, Result};
use crate::keys;

const ARMOR: &[u8] = b"-----BEGIN PGP MESSAGE-----";
const TAG_PKESK: u8 = 1;
const TAG_SKESK: u8 = 3;

/// What an encrypted file says about who can open it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Encryption keys the file was encrypted for.
    pub key_ids: Vec<KeyId>,
    /// Whether a password opens the file.
    pub password: bool,
}

impl Envelope {
    pub fn is_for(&self, key: &SignedPublicKey) -> bool {
        keys::key_id(key).is_ok_and(|id| self.key_ids.contains(&id))
    }
}

/// Tells from the first bytes, without trusting the extension, whether a file looks like an
/// encrypted OpenPGP message.
pub fn looks_encrypted(path: &Path) -> Result<bool> {
    let mut head = [0u8; ARMOR.len()];
    let mut file = File::open(path)?;
    let mut filled = 0;
    while filled < head.len() {
        match file.read(&mut head[filled..])? {
            0 => break,
            count => filled += count,
        }
    }
    let head = &head[..filled];
    if head.starts_with(ARMOR) {
        return Ok(true);
    }
    Ok(head.first().is_some_and(|&byte| {
        let tag = match byte & 0xC0 {
            0xC0 => byte & 0x3F,
            0x80 => (byte >> 2) & 0x0F,
            _ => return false,
        };
        tag == TAG_PKESK || tag == TAG_SKESK
    }))
}

/// Reads the recipients of an encrypted file, or `None` when the file is not encrypted.
pub fn inspect(path: &Path) -> Result<Option<Envelope>> {
    if !looks_encrypted(path)? {
        return Ok(None);
    }
    let reader = BufReader::new(File::open(path)?);
    let (message, _) = Message::from_reader(reader).map_err(|_| CipherError::Damaged)?;
    let Message::Encrypted { esk, .. } = message else {
        return Ok(None);
    };
    let mut envelope = Envelope {
        key_ids: Vec::new(),
        password: false,
    };
    for packet in &esk {
        match packet {
            Esk::PublicKeyEncryptedSessionKey(pkesk) => {
                if let Ok(id) = pkesk.id() {
                    envelope.key_ids.push(*id);
                }
            }
            Esk::SymKeyEncryptedSessionKey(_) => envelope.password = true,
        }
    }
    Ok(Some(envelope))
}

#[cfg(test)]
#[path = "../tests/inspect.rs"]
mod tests;
