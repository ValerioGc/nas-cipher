use std::sync::OnceLock;

use pgp::crypto::hash::HashAlgorithm;
use rand::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{CipherError, Result};

const WORDLIST: &str = include_str!("../assets/bip39-english.txt");

/// Number of words in a recovery phrase, 256 bits of entropy and an 8 bit checksum.
pub const WORD_COUNT: usize = 24;

const ENTROPY_LEN: usize = 32;
const BITS_PER_WORD: usize = 11;

fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| WORDLIST.lines().collect())
}

/// The 24 words, in the BIP39 English list, from which the recovery key is derived.
pub struct RecoveryPhrase {
    entropy: Zeroizing<[u8; ENTROPY_LEN]>,
}

impl RecoveryPhrase {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        rng.fill_bytes(&mut *entropy);
        Self { entropy }
    }

    pub fn from_entropy(entropy: [u8; ENTROPY_LEN]) -> Self {
        Self {
            entropy: Zeroizing::new(entropy),
        }
    }

    /// Reads a phrase typed by a person, ignoring case and extra spaces.
    pub fn parse(text: &str) -> Result<Self> {
        let words = wordlist();
        let indexes = text
            .split_whitespace()
            .map(|word| {
                words
                    .binary_search(&word.to_lowercase().as_str())
                    .map_err(|_| CipherError::InvalidPhrase)
            })
            .collect::<Result<Vec<usize>>>()?;
        if indexes.len() != WORD_COUNT {
            return Err(CipherError::InvalidPhrase);
        }

        let mut bits = Zeroizing::new([0u8; ENTROPY_LEN + 1]);
        for (position, index) in indexes.iter().enumerate() {
            for bit in 0..BITS_PER_WORD {
                if index >> (BITS_PER_WORD - 1 - bit) & 1 == 1 {
                    let offset = position * BITS_PER_WORD + bit;
                    bits[offset / 8] |= 0x80 >> (offset % 8);
                }
            }
        }

        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        entropy.copy_from_slice(&bits[..ENTROPY_LEN]);
        if checksum(&entropy) != bits[ENTROPY_LEN] {
            return Err(CipherError::InvalidPhrase);
        }
        Ok(Self { entropy })
    }

    pub fn words(&self) -> Vec<&'static str> {
        let words = wordlist();
        let mut bits = Zeroizing::new([0u8; ENTROPY_LEN + 1]);
        bits[..ENTROPY_LEN].copy_from_slice(&*self.entropy);
        bits[ENTROPY_LEN] = checksum(&self.entropy);

        (0..WORD_COUNT)
            .map(|position| {
                let index = (0..BITS_PER_WORD).fold(0usize, |index, bit| {
                    let offset = position * BITS_PER_WORD + bit;
                    let set = bits[offset / 8] & (0x80 >> (offset % 8)) != 0;
                    index << 1 | usize::from(set)
                });
                words[index]
            })
            .collect()
    }

    pub(crate) fn entropy(&self) -> &[u8; ENTROPY_LEN] {
        &self.entropy
    }
}

fn checksum(entropy: &[u8; ENTROPY_LEN]) -> u8 {
    HashAlgorithm::Sha256
        .digest(entropy)
        .expect("SHA-256 is always available")[0]
}

#[cfg(test)]
#[path = "../tests/phrase.rs"]
mod tests;
