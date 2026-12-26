//! Random passwords and passphrases, and an estimate of how guessable one is.

use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroizing;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&*+-./:;=?@_~";
/// Easily confused when read or typed.
const AMBIGUOUS: &str = "0O1lI";

/// EFF large word list, 7776 words, CC BY 3.0 US, see `THIRD_PARTY_NOTICES.md`.
static WORDS: &str = include_str!("eff_large_wordlist.txt");

/// Why nothing was generated.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GeneratorError {
    /// No characters selected, or a length out of range.
    #[error("the rules for the password are invalid")]
    InvalidRules,
    /// No randomness.
    #[error("secure random data is unavailable")]
    Random,
}

/// What a random password consists of.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct PasswordRules {
    /// Number of characters, 8 to 128.
    pub length: usize,
    /// a to z.
    pub lowercase: bool,
    /// A to Z.
    pub uppercase: bool,
    /// 0 to 9.
    pub digits: bool,
    /// Punctuation that most websites accept.
    pub symbols: bool,
    /// Leaves out characters that look alike.
    pub avoid_ambiguous: bool,
}

/// What a random passphrase consists of.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PassphraseRules {
    /// Number of words, 3 to 20.
    pub words: usize,
    /// Between the words, up to 3 characters.
    pub separator: String,
    /// Starts every word with a capital letter.
    pub capitalize: bool,
    /// Adds a digit to one word.
    pub number: bool,
}

/// An unbiased random number below `limit`.
fn below(limit: usize) -> Result<usize, GeneratorError> {
    let limit = u32::try_from(limit).map_err(|_| GeneratorError::InvalidRules)?;
    if limit == 0 {
        return Err(GeneratorError::InvalidRules);
    }
    // Values from the incomplete last range would favour small results.
    let accepted = u32::MAX - u32::MAX % limit;
    loop {
        let value = getrandom::u32().map_err(|_| GeneratorError::Random)?;
        if value < accepted {
            return Ok((value % limit) as usize);
        }
    }
}

/// Creates a password that contains every selected kind of character.
pub fn generate_password(rules: &PasswordRules) -> Result<SecretString, GeneratorError> {
    let kinds: Vec<Vec<char>> = [
        (rules.lowercase, LOWERCASE),
        (rules.uppercase, UPPERCASE),
        (rules.digits, DIGITS),
        (rules.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(selected, _)| *selected)
    .map(|(_, characters)| {
        characters
            .chars()
            .filter(|c| !rules.avoid_ambiguous || !AMBIGUOUS.contains(*c))
            .collect()
    })
    .collect();
    if kinds.is_empty() || !(8..=128).contains(&rules.length) {
        return Err(GeneratorError::InvalidRules);
    }
    let all: Vec<char> = kinds.concat();
    // Drawing again keeps all acceptable passwords equally likely. Placing one of
    // each kind at a fixed position would not.
    loop {
        let mut password = Zeroizing::new(String::with_capacity(rules.length));
        for _ in 0..rules.length {
            password.push(all[below(all.len())?]);
        }
        if kinds.iter().all(|kind| password.contains(kind.as_slice())) {
            return Ok(SecretString::from(password.as_str()));
        }
    }
}

/// Creates a passphrase. Every word adds almost 13 bits.
pub fn generate_passphrase(rules: &PassphraseRules) -> Result<SecretString, GeneratorError> {
    if !(3..=20).contains(&rules.words) || rules.separator.chars().count() > 3 {
        return Err(GeneratorError::InvalidRules);
    }
    let words: Vec<&str> = WORDS.lines().collect();
    let numbered = below(rules.words)?;
    let mut phrase = Zeroizing::new(String::with_capacity(rules.words * 16));
    for position in 0..rules.words {
        if position > 0 {
            phrase.push_str(&rules.separator);
        }
        let mut letters = words[below(words.len())?].chars();
        if let (true, Some(first)) = (rules.capitalize, letters.clone().next()) {
            phrase.push(first.to_ascii_uppercase());
            letters.next();
        }
        phrase.extend(letters);
        if rules.number && position == numbered {
            phrase.push(DIGITS.as_bytes()[below(10)?].into());
        }
    }
    Ok(SecretString::from(phrase.as_str()))
}

/// Estimates how hard a password is to guess, from 0 (trivial) to 4 (strong). Knows
/// common passwords, words, names, dates and keyboard patterns. `related` are values
/// an attacker would try first, such as the user name.
///
/// An estimate only: it cannot know whether a password has leaked.
#[must_use]
pub fn password_strength(password: &str, related: &[&str]) -> u8 {
    if password.is_empty() {
        return 0;
    }
    zxcvbn::zxcvbn(password, related).score().into()
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    const ALL: PasswordRules = PasswordRules {
        length: 20,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: true,
    };

    #[test]
    fn passwords_follow_the_rules() {
        for length in [8, 20, 128] {
            for _ in 0..200 {
                let password = generate_password(&PasswordRules { length, ..ALL }).unwrap();
                let password = password.expose_secret();
                assert_eq!(password.len(), length);
                for kind in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                    assert!(password.contains(|c| kind.contains(c)), "{password}");
                }
                assert!(!password.contains(|c| AMBIGUOUS.contains(c)), "{password}");
            }
        }
        let digits = PasswordRules {
            lowercase: false,
            uppercase: false,
            symbols: false,
            avoid_ambiguous: false,
            ..ALL
        };
        let pin = generate_password(&digits).unwrap();
        assert!(pin.expose_secret().bytes().all(|b| b.is_ascii_digit()));
        for invalid in [
            PasswordRules { length: 7, ..ALL },
            PasswordRules { length: 129, ..ALL },
            PasswordRules {
                digits: false,
                ..digits
            },
        ] {
            assert_eq!(
                generate_password(&invalid).err(),
                Some(GeneratorError::InvalidRules)
            );
        }
    }

    #[test]
    fn random_numbers_are_unbiased() {
        let mut counts = [0_u32; 10];
        for _ in 0..100_000 {
            counts[below(10).unwrap()] += 1;
        }
        // More than six standard deviations: practically never by chance.
        for count in counts {
            assert!(count.abs_diff(10_000) < 600, "{counts:?}");
        }
        assert!(below(0).is_err());
    }

    #[test]
    fn passphrases_follow_the_rules() {
        assert_eq!(WORDS.lines().count(), 7776);
        let rules = PassphraseRules {
            words: 6,
            separator: "_".into(),
            capitalize: true,
            number: true,
        };
        for _ in 0..200 {
            let phrase = generate_passphrase(&rules).unwrap();
            let phrase = phrase.expose_secret();
            let words: Vec<_> = phrase.split('_').collect();
            assert_eq!(words.len(), 6);
            assert_eq!(phrase.bytes().filter(u8::is_ascii_digit).count(), 1);
            for word in words {
                assert!(word.starts_with(|c: char| c.is_ascii_uppercase()), "{word}");
                let word = word.trim_end_matches(|c: char| c.is_ascii_digit());
                assert!(WORDS.lines().any(|known| known.eq_ignore_ascii_case(word)));
            }
        }
        for words in [2, 21] {
            let rules = PassphraseRules {
                words,
                ..rules.clone()
            };
            assert!(generate_passphrase(&rules).is_err());
        }
    }

    #[test]
    fn strength_recognizes_guessable_passwords() {
        for weak in ["", "password", "Qwerty123!", "P@ssw0rd2024"] {
            assert!(password_strength(weak, &[]) < 3, "{weak}");
        }
        // A related value counts as guessed at once, with small changes as well. Several of
        // them joined are rated like other combinations of words.
        assert!(password_strength("vault.example.com", &[]) >= 3);
        for weak in ["vault.example.com", "Vault.Example.com1"] {
            assert!(
                password_strength(weak, &["vault.example.com"]) < 3,
                "{weak}"
            );
        }
        let strong = generate_password(&ALL).unwrap();
        assert_eq!(password_strength(strong.expose_secret(), &[]), 4);
    }
}
