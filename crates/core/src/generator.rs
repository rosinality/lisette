//! Password and passphrase generation.
//!
//! Every choice is uniform: random bytes come from the operating system
//! (`getrandom`), and a number below `n` is drawn by rejection sampling, never
//! by a bare `% n`, which would favour the first characters of the alphabet.
//! When every chosen character class must appear, the whole password is
//! drawn again until it does, so the result is uniform over the passwords
//! that satisfy the rules. Patching chosen positions instead, as some
//! generators do, makes some passwords likelier than others.

use zeroize::Zeroizing;

use crate::{Error, Result};

/// Where random bytes come from. [`OsRandom`] in use; tests substitute
/// their own to reach the rejection paths.
pub trait RandomSource {
    /// Fills `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// The operating system's random generator.
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        getrandom::fill(buf).map_err(|_| Error::Random)
    }
}

/// A uniform number in `0..n` (`n > 0`).
pub fn below(rng: &mut dyn RandomSource, n: u32) -> Result<u32> {
    assert!(n > 0, "below(0)");
    // The largest multiple of n that fits: values at or above it are
    // drawn again, so every remainder is equally likely.
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let mut b = [0u8; 4];
        rng.fill(&mut b)?;
        let x = u32::from_le_bytes(b);
        if x < zone {
            return Ok(x % n);
        }
    }
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
/// Bitwarden's symbol set: accepted by most sites' password rules.
const SYMBOLS: &str = "!@#$%^&*";
/// Characters easily misread for one another.
const AMBIGUOUS: &str = "IlO01";

/// The rules for a random password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordRules {
    /// How many characters (4 to 128).
    pub length: usize,
    /// Lowercase letters.
    pub lower: bool,
    /// Uppercase letters.
    pub upper: bool,
    /// Digits.
    pub digits: bool,
    /// Symbols (`!@#$%^&*`).
    pub symbols: bool,
    /// Leave out `I l O 0 1`.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordRules {
    /// 20 characters from all four classes: about 122 bits.
    fn default() -> Self {
        Self {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

/// The shortest and longest passwords offered.
pub const PASSWORD_LENGTHS: std::ops::RangeInclusive<usize> = 4..=128;

impl PasswordRules {
    /// The chosen classes, each without the ambiguous characters if asked.
    fn classes(&self) -> Vec<Vec<char>> {
        [
            (self.lower, LOWER),
            (self.upper, UPPER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, set)| {
            set.chars()
                .filter(|c| !(self.avoid_ambiguous && AMBIGUOUS.contains(*c)))
                .collect()
        })
        .collect()
    }

    /// Why these rules cannot make a password, if they cannot.
    pub fn problem(&self) -> Option<&'static str> {
        let classes = self.classes();
        if classes.is_empty() {
            Some("choose at least one kind of character")
        } else if !PASSWORD_LENGTHS.contains(&self.length) {
            Some("the length must be between 4 and 128")
        } else if self.length < classes.len() {
            Some("too short to hold every kind of character chosen")
        } else {
            None
        }
    }

    /// The password's strength in bits: log2 of how many passwords the
    /// rules allow, counted exactly (inclusion-exclusion over the classes
    /// that must appear).
    pub fn entropy_bits(&self) -> f64 {
        if self.problem().is_some() {
            return 0.0;
        }
        let sizes: Vec<f64> = self.classes().iter().map(|c| c.len() as f64).collect();
        let k = sizes.len();
        // Passwords using every class = sum over subsets S of the classes
        // left out, (-1)^|S| * (alphabet without S)^length. Computed in
        // log space relative to the full alphabet to stay finite.
        let total: f64 = sizes.iter().sum();
        let n = self.length as f64;
        let mut ratio = 0.0;
        for mask in 0u32..(1 << k) {
            let left_out: f64 = (0..k)
                .filter(|i| mask & (1 << i) != 0)
                .map(|i| sizes[i])
                .sum();
            let sign = if mask.count_ones() % 2 == 0 {
                1.0
            } else {
                -1.0
            };
            ratio += sign * ((total - left_out) / total).powf(n);
        }
        n * total.log2() + ratio.log2()
    }
}

/// A random password following `rules`.
pub fn password(rules: &PasswordRules, rng: &mut dyn RandomSource) -> Result<Zeroizing<String>> {
    if let Some(p) = rules.problem() {
        return Err(Error::NotAllowed(p));
    }
    let classes = rules.classes();
    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    loop {
        let mut out = Zeroizing::new(String::with_capacity(rules.length));
        for _ in 0..rules.length {
            out.push(alphabet[below(rng, alphabet.len() as u32)? as usize]);
        }
        if classes
            .iter()
            .all(|class| out.chars().any(|c| class.contains(&c)))
        {
            return Ok(out);
        }
    }
}

/// The EFF long word list: 7776 words, so each word is 12.9 bits.
/// From <https://www.eff.org/dice>, CC BY 3.0 US, Electronic Frontier
/// Foundation.
pub fn words() -> &'static [&'static str] {
    static WORDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    WORDS.get_or_init(|| include_str!("eff_large_wordlist.txt").lines().collect())
}

/// The rules for a passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseRules {
    /// How many words (3 to 20).
    pub words: usize,
    /// Put between the words.
    pub separator: String,
    /// Capitalize each word's first letter.
    pub capitalize: bool,
    /// Add one digit to the end of one word.
    pub number: bool,
}

impl Default for PassphraseRules {
    /// Five words with hyphens: about 65 bits.
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".into(),
            capitalize: false,
            number: false,
        }
    }
}

/// The fewest and most words offered.
pub const PASSPHRASE_WORDS: std::ops::RangeInclusive<usize> = 3..=20;

impl PassphraseRules {
    /// The passphrase's strength in bits (capitalizing adds none).
    pub fn entropy_bits(&self) -> f64 {
        if !PASSPHRASE_WORDS.contains(&self.words) {
            return 0.0;
        }
        let n = self.words as f64;
        let words = n * (words().len() as f64).log2();
        if self.number {
            words + (10.0 * n).log2()
        } else {
            words
        }
    }
}

/// A random passphrase following `rules`.
pub fn passphrase(
    rules: &PassphraseRules,
    rng: &mut dyn RandomSource,
) -> Result<Zeroizing<String>> {
    if !PASSPHRASE_WORDS.contains(&rules.words) {
        return Err(Error::NotAllowed(
            "the number of words must be between 3 and 20",
        ));
    }
    let list = words();
    let with_number = if rules.number {
        Some((below(rng, rules.words as u32)? as usize, below(rng, 10)?))
    } else {
        None
    };
    let mut out = Zeroizing::new(String::new());
    for i in 0..rules.words {
        if i > 0 {
            out.push_str(&rules.separator);
        }
        let word = list[below(rng, list.len() as u32)? as usize];
        let mut chars = word.chars();
        if rules.capitalize
            && let Some(first) = chars.next()
        {
            out.extend(first.to_uppercase());
            out.push_str(chars.as_str());
        } else {
            out.push_str(word);
        }
        if let Some((at, digit)) = with_number
            && at == i
        {
            out.push(char::from(b'0' + digit as u8));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plays back the given 32-bit values, then repeats the last.
    struct Script(Vec<u32>, usize);

    impl RandomSource for Script {
        fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
            let v = self.0[self.1.min(self.0.len() - 1)];
            self.1 += 1;
            buf.copy_from_slice(&v.to_le_bytes());
            Ok(())
        }
    }

    #[test]
    fn below_rejects_the_biased_zone() {
        // For n = 10 the zone ends at 4294967290: the six values above it
        // would favour 0..5 and must be drawn again.
        let mut rng = Script(vec![u32::MAX, 4_294_967_290, 4_294_967_289], 0);
        assert_eq!(below(&mut rng, 10).unwrap(), 9);
        assert_eq!(rng.1, 3, "two rejected draws, then the third taken");
        let mut rng = Script(vec![7], 0);
        assert_eq!(below(&mut rng, 1).unwrap(), 0);
    }

    #[test]
    fn below_is_uniform() {
        let mut counts = [0u32; 7];
        for _ in 0..70_000 {
            counts[below(&mut OsRandom, 7).unwrap() as usize] += 1;
        }
        // Expected 10000 each; 5 sigma is about 460.
        assert!(
            counts.iter().all(|&c| (9_500..10_500).contains(&c)),
            "{counts:?}"
        );
    }

    #[test]
    fn passwords_follow_the_rules() {
        for rules in [
            PasswordRules::default(),
            PasswordRules {
                length: 4,
                ..Default::default()
            },
            PasswordRules {
                length: 128,
                symbols: false,
                avoid_ambiguous: true,
                ..Default::default()
            },
            PasswordRules {
                length: 6,
                lower: false,
                upper: false,
                symbols: false,
                ..Default::default()
            },
        ] {
            for _ in 0..200 {
                let p = password(&rules, &mut OsRandom).unwrap();
                assert_eq!(p.chars().count(), rules.length);
                for class in rules.classes() {
                    assert!(p.chars().any(|c| class.contains(&c)), "{rules:?}");
                }
                let allowed: Vec<char> = rules.classes().concat();
                assert!(p.chars().all(|c| allowed.contains(&c)));
                if rules.avoid_ambiguous {
                    assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
                }
            }
        }
    }

    #[test]
    fn a_password_missing_a_class_is_drawn_again_whole() {
        // Length 2, digits and lowercase: the first draw gives "aa" (no
        // digit), so both characters are drawn again. Alphabet: 26 lower
        // then 10 digits; index 26 is '0'.
        let rules = PasswordRules {
            length: 2,
            upper: false,
            symbols: false,
            ..Default::default()
        };
        let mut rng = Script(vec![0, 0, 26, 1], 0);
        // Length 2 is below the minimum offered, so check the loop directly
        // with the minimum and a matching script instead.
        assert!(password(&rules, &mut rng).is_err());
        let rules = PasswordRules { length: 4, ..rules };
        let mut rng = Script(vec![0, 0, 0, 0, 26, 1, 2, 3], 0);
        assert_eq!(password(&rules, &mut rng).unwrap().as_str(), "0bcd");
        assert_eq!(rng.1, 8);
    }

    #[test]
    fn impossible_rules_are_refused() {
        let none = PasswordRules {
            lower: false,
            upper: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert!(password(&none, &mut OsRandom).is_err());
        let long = PasswordRules {
            length: 129,
            ..Default::default()
        };
        assert!(password(&long, &mut OsRandom).is_err());
        assert_eq!(long.entropy_bits(), 0.0);
    }

    #[test]
    fn entropy_counts_exactly() {
        // One class: plain length * log2(size).
        let digits = PasswordRules {
            length: 6,
            lower: false,
            upper: false,
            symbols: false,
            ..Default::default()
        };
        assert!((digits.entropy_bits() - 6.0 * 10f64.log2()).abs() < 1e-9);
        // Two classes, length 4, sizes 26 and 10: 36^4 - 26^4 - 10^4.
        let two = PasswordRules {
            length: 4,
            upper: false,
            symbols: false,
            ..Default::default()
        };
        let exact = (36f64.powi(4) - 26f64.powi(4) - 10f64.powi(4)).log2();
        assert!((two.entropy_bits() - exact).abs() < 1e-9);
        // The default: 20 * log2(70) = 122.6, a little less for the classes.
        let d = PasswordRules::default().entropy_bits();
        assert!((122.0..122.6).contains(&d), "{d}");
    }

    #[test]
    fn passphrases() {
        assert_eq!(words().len(), 7776);
        assert_eq!((words()[0], words()[7775]), ("abacus", "zoom"));
        let rules = PassphraseRules {
            words: 4,
            separator: ".".into(),
            capitalize: true,
            number: true,
        };
        // Number goes after word 2 (of 0..4), digit 7; words 0, 1, 7775, 2.
        let mut rng = Script(vec![2, 7, 0, 1, 7775, 2], 0);
        assert_eq!(
            passphrase(&rules, &mut rng).unwrap().as_str(),
            "Abacus.Abdomen.Zoom7.Abdominal"
        );
        let p = passphrase(&PassphraseRules::default(), &mut OsRandom).unwrap();
        assert_eq!(p.split('-').count(), 5);
        assert!(p.split('-').all(|w| words().contains(&w)));
        let bits = PassphraseRules::default().entropy_bits();
        assert!((64.0..65.0).contains(&bits), "{bits}");
        assert!(
            passphrase(
                &PassphraseRules {
                    words: 2,
                    ..Default::default()
                },
                &mut OsRandom
            )
            .is_err()
        );
    }
}
