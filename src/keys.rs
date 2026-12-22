use std::convert::Infallible;

use pgp::composed::{
    ArmorOptions, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey,
    SignedPublicSubKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, KeyId, Password, S2kParams, StringToKey, Timestamp};
use rand::{CryptoRng, TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::error::{CipherError, Result};
use crate::phrase::RecoveryPhrase;

/// Creation time of every recovery key, fixed so that a phrase always gives the same fingerprint.
pub const RECOVERY_CREATED: u32 = 1_767_225_600;

const RECOVERY_UID: &str = "NAS recovery key";
const RECOVERY_DOMAIN: &[u8] = b"nas-cipher recovery key v1";

/// Highest iteration count of the OpenPGP iterated and salted S2K, the one GnuPG also reads.
const S2K_COUNT: u8 = 255;

/// Creates a key pair whose private part is locked by `password`.
pub fn create<R: CryptoRng + ?Sized>(
    rng: &mut R,
    uid: &str,
    password: &Password,
) -> Result<SignedSecretKey> {
    let mut key = build(rng, uid, Timestamp::now())?;
    lock(rng, &mut key, password)?;
    Ok(key)
}

/// Derives the recovery key from its phrase. The private part is not locked.
pub fn recovery(phrase: &RecoveryPhrase) -> Result<SignedSecretKey> {
    let mut rng = PhraseRng::new(phrase);
    build(
        &mut rng,
        RECOVERY_UID,
        Timestamp::from_secs(RECOVERY_CREATED),
    )
}

pub fn public(key: &SignedSecretKey) -> SignedPublicKey {
    SignedPublicKey::from(key.clone())
}

/// The key file for GnuPG, still locked by the password it had on the NAS.
pub fn armored(key: &SignedSecretKey) -> Result<String> {
    Ok(key.to_armored_string(ArmorOptions::default())?)
}

/// Gives the key a new password, after checking the current one.
pub fn change_password<R: CryptoRng + ?Sized>(
    rng: &mut R,
    key: &SignedSecretKey,
    current: &Password,
    new: &Password,
) -> Result<SignedSecretKey> {
    let mut key = UnlockedKey::unlock(key, current)?.0;
    lock(rng, &mut key, new)?;
    Ok(key)
}

pub fn encryption_subkey(key: &SignedPublicKey) -> Result<&SignedPublicSubKey> {
    key.public_subkeys
        .iter()
        .find(|subkey| subkey.algorithm().can_encrypt())
        .ok_or(CipherError::NoMatchingKey)
}

/// Identifier written in the files encrypted for `key`.
pub fn key_id(key: &SignedPublicKey) -> Result<KeyId> {
    Ok(encryption_subkey(key)?.legacy_key_id())
}

/// A private key whose password has been removed in memory, ready to open many files.
pub struct UnlockedKey(SignedSecretKey);

impl UnlockedKey {
    pub fn unlock(key: &SignedSecretKey, password: &Password) -> Result<Self> {
        let mut key = key.clone();
        key.primary_key
            .remove_password(password)
            .map_err(|_| CipherError::WrongPassword)?;
        for subkey in &mut key.secret_subkeys {
            subkey
                .key
                .remove_password(password)
                .map_err(|_| CipherError::WrongPassword)?;
        }
        Ok(Self(key))
    }

    /// Derives the recovery key and checks it against the public part kept on the NAS.
    pub fn recovery(phrase: &RecoveryPhrase, expected: &SignedPublicKey) -> Result<Self> {
        let key = recovery(phrase)?;
        if key.fingerprint() != expected.fingerprint() {
            return Err(CipherError::PhraseMismatch);
        }
        Ok(Self(key))
    }

    pub(crate) fn secret(&self) -> &SignedSecretKey {
        &self.0
    }
}

fn build<R: CryptoRng + ?Sized>(
    rng: &mut R,
    uid: &str,
    created: Timestamp,
) -> Result<SignedSecretKey> {
    let mut subkey = SubkeyParamsBuilder::default();
    subkey
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false)
        .created_at(created)
        .s2k(Some(S2kParams::Unprotected));
    let subkey = subkey.build().map_err(invalid_params)?;

    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(false)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(uid.into())
        .created_at(created)
        .s2k(Some(S2kParams::Unprotected))
        .subkeys(vec![subkey]);
    let params = params.build().map_err(invalid_params)?;
    Ok(params.generate(rng)?)
}

fn lock<R: CryptoRng + ?Sized>(
    rng: &mut R,
    key: &mut SignedSecretKey,
    password: &Password,
) -> Result<()> {
    key.primary_key
        .set_password_with_s2k(password, protection(rng))?;
    for subkey in &mut key.secret_subkeys {
        subkey
            .key
            .set_password_with_s2k(password, protection(rng))?;
    }
    Ok(())
}

fn protection<R: CryptoRng + ?Sized>(rng: &mut R) -> S2kParams {
    let sym_alg = SymmetricKeyAlgorithm::AES256;
    let mut iv = vec![0u8; sym_alg.block_size()];
    rng.fill_bytes(&mut iv);
    S2kParams::Cfb {
        sym_alg,
        s2k: StringToKey::new_iterated(rng, HashAlgorithm::Sha256, S2K_COUNT),
        iv: iv.into(),
    }
}

fn invalid_params(error: impl std::fmt::Display) -> CipherError {
    CipherError::Pgp(pgp::errors::Error::Message {
        message: error.to_string(),
        backtrace: None,
    })
}

/// Byte stream derived from the phrase, which stands in for randomness when the recovery key is
/// generated, so that the same words always give the same key.
struct PhraseRng {
    seed: Zeroizing<[u8; 32]>,
    counter: u64,
    block: Zeroizing<Vec<u8>>,
    used: usize,
}

impl PhraseRng {
    fn new(phrase: &RecoveryPhrase) -> Self {
        Self {
            seed: Zeroizing::new(*phrase.entropy()),
            counter: 0,
            block: Zeroizing::new(Vec::new()),
            used: 0,
        }
    }

    fn refill(&mut self) {
        let mut input = Zeroizing::new(Vec::with_capacity(RECOVERY_DOMAIN.len() + 40));
        input.extend_from_slice(RECOVERY_DOMAIN);
        input.extend_from_slice(&*self.seed);
        input.extend_from_slice(&self.counter.to_be_bytes());
        self.block = Zeroizing::new(
            HashAlgorithm::Sha256
                .digest(&input)
                .expect("SHA-256 is always available"),
        );
        self.counter += 1;
        self.used = 0;
    }
}

impl TryRng for PhraseRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Infallible> {
        for byte in dst {
            if self.used >= self.block.len() {
                self.refill();
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for PhraseRng {}

#[cfg(test)]
#[path = "../tests/keys.rs"]
mod tests;
