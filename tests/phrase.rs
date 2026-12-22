use super::*;
use crate::CipherError;

const ZERO_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
     abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
     abandon abandon abandon abandon art";

// Test vector of BIP39 for 32 bytes of 0x7f.
const LEGAL_PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner \
     thank year wave sausage worth useful legal winner thank year wave sausage worth title";

#[test]
fn matches_the_bip39_test_vectors() {
    assert_eq!(
        RecoveryPhrase::from_entropy([0; 32]).words().join(" "),
        ZERO_PHRASE
    );
    assert_eq!(
        RecoveryPhrase::from_entropy([0x7f; 32]).words().join(" "),
        LEGAL_PHRASE
    );
}

#[test]
fn reads_back_the_words_it_writes() {
    let phrase = RecoveryPhrase::generate(&mut rand::rng());
    let words = phrase.words();
    assert_eq!(words.len(), WORD_COUNT);

    let parsed = RecoveryPhrase::parse(&words.join(" ")).expect("valid phrase");
    assert_eq!(parsed.entropy(), phrase.entropy());
}

#[test]
fn ignores_case_and_extra_spaces() {
    let typed = format!("  {}  ", LEGAL_PHRASE.to_uppercase().replace(' ', "   "));
    let parsed = RecoveryPhrase::parse(&typed).expect("valid phrase");
    assert_eq!(parsed.entropy(), &[0x7f; 32]);
}

#[test]
fn refuses_unknown_words_wrong_lengths_and_bad_checksums() {
    let unknown = ZERO_PHRASE.replace("art", "arte");
    let short = ZERO_PHRASE.replacen("abandon ", "", 1);
    let bad_checksum = ZERO_PHRASE.replace("art", "abandon");

    for text in [unknown.as_str(), short.as_str(), bad_checksum.as_str(), ""] {
        assert!(matches!(
            RecoveryPhrase::parse(text),
            Err(CipherError::InvalidPhrase)
        ));
    }
}
