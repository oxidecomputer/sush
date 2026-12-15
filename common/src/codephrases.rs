// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Random code phrases like `abstract misery favorite ordinary moon talk`.
//!
//! These are intended to serve not as secrets, but as representations
//! of up to 384 bits of entropy (e.g., identifiers, signature scalars)
//! that must be readily transmissible over low bandwidth channels (e.g.,
//! email, voice, printed or handwritten notes, etc.).

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use crypto_bigint::{CheckedAdd as _, Encoding as _, Limb, NonZeroLimb, Reciprocal, U384};
use rand::RngCore;
use rand_core::OsRng;
use schemars::JsonSchema;
use thiserror::Error;

use crate::hash::Hash;
use crate::wordlist::{WORDLIST, WORDLIST_LEN};

/// The BIP-39 word list contains no punctuation of any kind, so we are
/// free to use ASCII hyphen (`-`) as the default word separator. Decoding
/// will also accept arbitrary ASCII whitespace as word separators.
const WORD_SEPARATOR: &str = "-";

/// Random code phrase like `abstract misery favorite ordinary moon talk`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Codephrase<L: CodephraseLen> {
    value: U384,
    _phantom: PhantomData<L>,
}

impl<L: CodephraseLen> Codephrase<L> {
    fn new(value: U384) -> Self {
        Self {
            value: L::mask(value),
            _phantom: PhantomData,
        }
    }

    /// Generate a new random codephrase.
    pub fn random() -> Self {
        let mut bytes = [0; 48];
        OsRng.fill_bytes(&mut bytes);
        Self::new(U384::from_be_bytes(bytes.into()))
    }

    /// Construct a codephrase from a small integer.
    pub fn from_u64(value: u64) -> Self {
        Self::new(U384::from_u64(value))
    }

    pub fn from_hash(hash: Hash) -> Self {
        let bytes = hash.as_bytes();
        Self::new(U384::from_be_slice_truncated(bytes, bytes.len() as u32 * 8))
    }
}

impl Codephrase<Codephrase384> {
    /// Construct a codephrase from its big-endian byte representation.
    pub fn from_be_bytes(bytes: [u8; Codephrase384::ARRAY_LEN]) -> Self {
        Self::new(U384::from_be_bytes(bytes.into()))
    }

    /// Construct a codephrase from its big-endian byte representation, erroring out if truncated.
    pub fn from_be_bytes_checked(
        bytes: [u8; Codephrase384::ARRAY_LEN],
    ) -> Result<Self, InvalidCodephrase> {
        Ok(Self::from_be_bytes(bytes))
    }

    /// Get the underlying big-endian byte representation of the codephrase.
    pub fn to_be_bytes(&self) -> [u8; Codephrase384::ARRAY_LEN] {
        self.value.to_be_bytes().into()
    }
}

impl Codephrase<Codephrase256> {
    /// Construct a codephrase from its big-endian byte representation.
    pub fn from_be_bytes(bytes: [u8; Codephrase256::ARRAY_LEN]) -> Self {
        Self::new(U384::from_be_slice_truncated(
            &bytes,
            Codephrase256::ARRAY_LEN as u32 * 8,
        ))
    }

    /// Construct a codephrase from its big-endian byte representation, erroring out if truncated.
    pub fn from_be_bytes_checked(
        bytes: [u8; Codephrase256::ARRAY_LEN],
    ) -> Result<Self, InvalidCodephrase> {
        let codephrase = Self::from_be_bytes(bytes);
        if codephrase.to_be_bytes() != bytes {
            return Err(InvalidCodephrase);
        }
        Ok(codephrase)
    }

    /// Get the underlying big-endian byte representation of the codephrase.
    pub fn to_be_bytes(&self) -> [u8; Codephrase256::ARRAY_LEN] {
        let (low, high) = self.value.split_mixed::<4, 2>();
        assert!(high.is_zero_vartime(), "truncation didn't happen correctly");
        low.to_be_bytes().into()
    }
}

impl Codephrase<Codephrase88> {
    /// Construct a codephrase from its big-endian byte representation.
    pub fn from_be_bytes(bytes: [u8; Codephrase88::ARRAY_LEN]) -> Self {
        Self::new(U384::from_be_slice_truncated(
            &bytes,
            Codephrase88::ARRAY_LEN as u32 * 8,
        ))
    }

    /// Construct a codephrase from its big-endian byte representation, erroring out if truncated.
    pub fn from_be_bytes_checked(
        bytes: [u8; Codephrase88::ARRAY_LEN],
    ) -> Result<Self, InvalidCodephrase> {
        let codephrase = Self::from_be_bytes(bytes);
        if codephrase.to_be_bytes() != bytes {
            return Err(InvalidCodephrase);
        }
        Ok(codephrase)
    }

    /// Get the underlying big-endian byte representation of the codephrase.
    pub fn to_be_bytes(&self) -> [u8; Codephrase88::ARRAY_LEN] {
        let (low, high) = self.value.split_mixed::<2, 4>();
        assert!(high.is_zero_vartime(), "truncation didn't happen correctly");
        low.to_be_bytes().into()
    }
}

impl Codephrase<Codephrase44> {
    /// Construct a codephrase from its big-endian byte representation.
    pub fn from_be_bytes(bytes: [u8; Codephrase44::ARRAY_LEN]) -> Self {
        Self::new(U384::from_be_slice_truncated(
            &bytes,
            Codephrase44::ARRAY_LEN as u32 * 8,
        ))
    }

    /// Construct a codephrase from its big-endian byte representation, erroring out if truncated.
    pub fn from_be_bytes_checked(
        bytes: [u8; Codephrase44::ARRAY_LEN],
    ) -> Result<Self, InvalidCodephrase> {
        let codephrase = Self::from_be_bytes(bytes);
        if codephrase.to_be_bytes() != bytes {
            return Err(InvalidCodephrase);
        }
        Ok(codephrase)
    }

    /// Get the underlying big-endian byte representation of the codephrase.
    pub fn to_be_bytes(&self) -> [u8; Codephrase44::ARRAY_LEN] {
        let (low, high) = self.value.split_mixed::<1, 5>();
        assert!(high.is_zero_vartime(), "truncation didn't happen correctly");
        low.to_be_bytes().into()
    }

    /// Return the underlying value of this codephrase.
    pub fn to_u64(&self) -> u64 {
        u64::from_be_bytes(self.to_be_bytes())
    }
}

impl<L: CodephraseLen> fmt::Display for Codephrase<L> {
    /// Encode the value as an un-padded big-endian code phrase.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = Reciprocal::new(
            NonZeroLimb::new(Limb(WORDLIST_LEN as u64)).expect("should have some words"),
        );
        let mut n = self.value;
        let mut r;
        let mut words = Vec::with_capacity(L::WORDS);
        while n > U384::ZERO {
            (n, r) = n.div_rem_limb_with_reciprocal(&b);
            words.push(word(r.0 as usize)); // accumulate little-endian
        }
        words.reverse(); // emit big-endian

        f.write_str(&words.join(WORD_SEPARATOR))
    }
}

impl<L: CodephraseLen> fmt::Debug for Codephrase<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Codephrase")
            .field(&format_args!("{self}"))
            .finish()
    }
}

impl<L: CodephraseLen> FromStr for Codephrase<L> {
    type Err = InvalidCodephrase;

    /// Decode a big endian code phrase into a value of `L::BITS` bits.
    ///
    /// Decoding is non-injective, or "liberal" in the sense that it will
    /// accept non-canonical codephrases, e.g., ones with spaces instead of
    /// separators, words in mixed case, or without leading zeros. This is
    /// for the comfort of humans that may have to transmit such phrases.
    /// It rejects phrases that no entropy encodes to: unknown words, more
    /// than `PHRASE_WORDS_256` words, or a value of 256 bits or more.
    /// The empty phrase decodes to zero. Callers that must distinguish
    /// absent input from zero should check before decoding.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let b = U384::from_u64(WORDLIST_LEN as u64);
        let mut n = U384::ZERO;
        let mut words = 0;
        for word in value
            .to_ascii_lowercase()
            .replace(WORD_SEPARATOR, " ")
            .split_ascii_whitespace()
        {
            words += 1;
            if words > L::WORDS {
                return Err(InvalidCodephrase);
            }
            let r = U384::from_u64(index(word)? as u64);
            n = Option::from(n.checked_mul(&b)).ok_or(InvalidCodephrase)?;
            n = Option::from(n.checked_add(&r)).ok_or(InvalidCodephrase)?;
        }

        // Check whether truncation happened.
        let codephrase = Self::new(n);
        if codephrase.value != n {
            return Err(InvalidCodephrase);
        }

        Ok(codephrase)
    }
}

/// Treat a codephrase as a string in JSON schemas.
impl<L: CodephraseLen> JsonSchema for Codephrase<L> {
    fn schema_name() -> String {
        String::schema_name()
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(generator)
    }

    fn is_referenceable() -> bool {
        String::is_referenceable()
    }

    fn schema_id() -> Cow<'static, str> {
        String::schema_id()
    }
}

pub trait CodephraseLen {
    const BITS: u32;
    const WORDS: usize;
    const ARRAY_LEN: usize;

    fn mask(value: U384) -> U384 {
        if Self::BITS == U384::BITS {
            return value;
        }
        let mask = U384::from_u8(1)
            .shl(Self::BITS)
            .saturating_sub(&U384::from_u8(1));
        value.bitand(&mask)
    }
}

/// A codephrase containing 384 bits of information.
///
/// Since 2048<sup>34</sup> < 2<sup>384</sup> < 2048<sup>35</sup>,
/// 35 words suffice to represent 384 bits with no redundancy.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Codephrase384;

impl CodephraseLen for Codephrase384 {
    const BITS: u32 = 384;
    const WORDS: usize = 35;
    const ARRAY_LEN: usize = 48;
}

/// A codephrase containing 256 bits of information.
///
/// Since 2048<sup>23</sup> < 2<sup>256</sup> < 2048<sup>24</sup>,
/// 24 words suffice to represent 256 bits with no redundancy.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Codephrase256;

impl CodephraseLen for Codephrase256 {
    const BITS: u32 = 256;
    const WORDS: usize = 24;
    const ARRAY_LEN: usize = 32;
}

/// With 2048 words, an 8 word code phrase has 88 bits of entropy,
/// making it suitable for use as a unique, hard-to-guess identifier,
/// but not a secret.
///
/// Note that the security of the Support Shell protocol (RFD 620) does
/// *not* rely on such identifiers being unguessable; it relies only on
/// the strength of the signatures produced over these phrases.
///
/// Since 2048<sup>8</sup> == 2<sup>88</sup>, 8 words suffice to
/// represent 88 bits with no redundancy.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Codephrase88;

impl CodephraseLen for Codephrase88 {
    const BITS: u32 = 88;
    const WORDS: usize = 8;
    const ARRAY_LEN: usize = 16;
}

/// A four-word phrase carries 44 bits. Not enough for an identifier,
/// but room enough for a small ordered value, like a Unix time in
/// milliseconds.
///
/// Since 2048<sup>4</sup> == 2<sup>44</sup>, 4 words suffice to
/// represent 44 bits with no redundancy.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Codephrase44;

impl CodephraseLen for Codephrase44 {
    const BITS: u32 = 44;
    const WORDS: usize = 4;
    const ARRAY_LEN: usize = 8;
}

#[macro_export]
macro_rules! codephrase_newtype {
    ($(#[$meta:meta])* $vis:vis struct $name:ident = $len:ident;) => {
        $(#[$meta])*
        $vis struct $name($crate::codephrases::Codephrase<$crate::codephrases::$len>);

        impl $name {
            #[allow(unused)]
            $vis fn random() -> Self {
                Self($crate::codephrases::Codephrase::random())
            }

            #[allow(unused)]
            $vis fn from_hash(hash: $crate::hash::Hash) -> Self {
                Self($crate::codephrases::Codephrase::from_hash(hash))
            }

            #[allow(unused)]
            $vis fn from_be_bytes(bytes: [u8; <$crate::codephrases::$len as $crate::codephrases::CodephraseLen>::ARRAY_LEN]) -> Self {
                Self($crate::codephrases::Codephrase::<$crate::codephrases::$len>::from_be_bytes(bytes))
            }

            #[allow(unused, clippy::wrong_self_convention)]
            $vis fn to_be_bytes(&self) -> [u8; <$crate::codephrases::$len as $crate::codephrases::CodephraseLen>::ARRAY_LEN] {
                self.0.to_be_bytes()
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                <$crate::codephrases::Codephrase<$crate::codephrases::$len> as std::fmt::Display>::fmt(&self.0, f)
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::codephrases::InvalidCodephrase;

            fn from_str(s: &str) -> Result<$name, Self::Err> {
                Ok(Self(s.parse::<$crate::codephrases::Codephrase<$crate::codephrases::$len>>()?))
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                // Phrases for humans, raw big-endian bytes for binary formats.
                if serializer.is_human_readable() {
                    serializer.serialize_str(&self.to_string())
                } else {
                    serializer.serialize_bytes(&self.to_be_bytes())
                }
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                use std::str::FromStr;
                use serde::de::Error as _;
                use $crate::codephrases::CodephraseLen;

                if deserializer.is_human_readable() {
                    let string = <String as serde::Deserialize>::deserialize(deserializer)?;
                    Self::from_str(&string).map_err(D::Error::custom)
                } else {
                    let bytes = deserializer.deserialize_bytes($crate::wire::ExactBytes::<{ $crate::codephrases::$len::ARRAY_LEN }>)?;
                    Ok(Self($crate::codephrases::Codephrase::<$crate::codephrases::$len>::from_be_bytes_checked(bytes).map_err(D::Error::custom)?))
                }
            }
        }
    }
}

/// Decoding a phrase failed.
#[derive(Debug, Error)]
#[error("invalid or non-canonical code phrase")]
pub struct InvalidCodephrase;

/// Look up a word in the word list.
#[inline]
fn word(index: usize) -> &'static str {
    WORDLIST[index]
}

/// Find the index of a word in the word list.
#[inline]
fn index(word: &str) -> Result<usize, InvalidCodephrase> {
    WORDLIST.binary_search(&word).map_err(|_| InvalidCodephrase)
}

#[cfg(test)]
mod test {
    use super::*;
    use sha3::{Digest as _, Sha3_384};
    use std::collections::HashSet;

    codephrase_newtype! {
        #[derive(PartialEq, Eq, Hash, Clone, Copy)]
        struct TestCodephrase = Codephrase384;
    }

    fn round_trip(entropy: U384) -> String {
        let codephrase = TestCodephrase::from_be_bytes(entropy.to_be_bytes().into());
        let decoded: TestCodephrase = codephrase.to_string().parse().unwrap();
        assert_eq!(codephrase, decoded);
        codephrase.to_string()
    }

    fn hash384(data: &[u8]) -> U384 {
        U384::from_be_slice(&Sha3_384::digest(data))
    }

    #[test]
    fn trivial_codephrases() {
        let b = WORDLIST_LEN as u64;
        assert_eq!(round_trip(U384::ZERO), "");
        assert_eq!(round_trip(U384::ONE), "ability");
        assert_eq!(round_trip(U384::from_u64(b - 1)), "zoo");
        assert_eq!(round_trip(U384::from_u64(b)), "ability-abandon");
        assert_eq!(round_trip(U384::from_u64(b + 1)), "ability-ability");
        assert_eq!(
            round_trip(U384::from_u64(b.pow(2))),
            "ability-abandon-abandon"
        );
        assert_eq!(
            round_trip(U384::from_u64(b.pow(3))),
            "ability-abandon-abandon-abandon"
        );
        assert_eq!(
            round_trip(U384::from_u64(b.pow(3) + 1)),
            "ability-abandon-abandon-ability"
        );
        assert_eq!(
            round_trip(U384::from_u64(b.pow(3) + b - 1)),
            "ability-abandon-abandon-zoo"
        );
        round_trip(U384::MAX);
    }

    #[test]
    fn non_phrases() {
        // Unknown words, wherever they appear.
        assert!(TestCodephrase::from_str("plugh").is_err());
        assert!(TestCodephrase::from_str("abandon-plugh").is_err());

        // More words than any entropy encodes to.
        let long = [word(0); Codephrase384::WORDS + 1].join(WORD_SEPARATOR);
        assert!(TestCodephrase::from_str(&long).is_err());

        // 35-word values of 384 bits or more: the smallest, exactly
        // 2^384, and the largest.
        let mut smallest = vec![word(1024)];
        smallest.extend([word(0); Codephrase384::WORDS - 1]);
        assert!(TestCodephrase::from_str(&smallest.join(WORD_SEPARATOR)).is_err());
        let largest = [word(WORDLIST_LEN - 1); Codephrase384::WORDS].join(WORD_SEPARATOR);
        assert!(TestCodephrase::from_str(&largest).is_err());
    }

    #[test]
    fn wide_values_reject_where_truncated() {
        use crate::jobs::JobId;
        use crate::keys::Ecc256R;

        let wide = Ecc256R::from_be_bytes([0xff; 32]).to_string();
        assert!(wide.parse::<Ecc256R>().is_ok());
        assert!(wide.parse::<JobId>().is_err());
        assert!(serde_json::from_value::<JobId>(serde_json::json!(wide)).is_err());

        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&Ecc256R::from_be_bytes([0xff; 32]), &mut bytes).unwrap();
        assert!(ciborium::de::from_reader::<Ecc256R, _>(bytes.as_slice()).is_ok());
        assert!(ciborium::de::from_reader::<JobId, _>(bytes.as_slice()).is_err());

        let canonical = JobId::from_be_bytes([0xff; 16]);
        assert_eq!(canonical.to_string().parse::<JobId>().unwrap(), canonical);
    }

    #[test]
    fn constant_codephrases() {
        assert_eq!(
            round_trip(hash384(b"test phrase one")),
            "culture-mosquito-donkey-record-vault-sick-use-\
             spirit-suggest-unveil-sing-account-despair-shock-\
             jacket-crane-torch-secret-cinnamon-onion-puzzle-\
             gravity-various-invite-system-barrel-spell-\
             chronic-index-ostrich-core-cycle-math-region-\
             heart"
        );
        assert_eq!(
            round_trip(hash384(b"another test phrase")),
            "aerobic-final-spider-divide-music-erode-sunset-\
             earn-join-robust-belt-route-other-blind-illegal-\
             problem-repeat-candy-tell-day-coach-frozen-wear-\
             plate-urge-beef-slim-pitch-rather-know-robot-\
             outside-social-still-fabric"
        );
        assert_eq!(
            round_trip(hash384(b"one more for luck!")),
            "announce-rural-tooth-equal-monkey-verb-insect-\
             excuse-call-discover-chuckle-evil-damp-trim-\
             often-medal-because-giraffe-agent-aerobic-animal-\
             fox-mail-dawn-sting-endorse-evil-belt-danger-\
             moral-help-indoor-help-mystery-any"
        );
    }

    #[test]
    fn random_codephrases() {
        let mut seen = HashSet::new();

        // Although this test is probabilistic, you should be able to set
        // the iteration count arbitrarily high and never see a failure
        // (though you may run out of memory or time). The current value
        // was chosen to run in < 1 second on a modest development system.
        for _ in 0..10_000 {
            let mut random = [0; 48];
            OsRng.fill_bytes(&mut random);
            let nonce = U384::from_be_bytes(random.into());

            let codephrase = round_trip(nonce);
            let n = codephrase.split(WORD_SEPARATOR).count();

            // Because we're using un-padded phrases, we have to guess at a
            // lower bound for the number of words here. 27 should be safe;
            // if you've hit that, congratulations! You've found a highly
            // unlikely run of leading zeros in your "entropy"! Realistically,
            // phrases with 34 words are easy to find, 33 much harder. Below
            // that, you should be mining for ₿ instead of running this test.
            assert!(n > 27 && n <= 35, "{codephrase} has {n} words");

            // If this assertion fails, congratulations are again in order:
            // you've found two distinct sets of 384 bits of "entropy" that
            // are exactly the same! Either something is deeply wrong with
            // the universe or our understanding of it, this code is broken,
            // or your OS RNG is not so R after all.
            assert!(
                seen.insert(codephrase.clone()),
                "duplicate codephrase {codephrase}"
            );
        }
    }

    #[test]
    fn id_phrases() {
        let mut seen = HashSet::new();
        for _ in 0..10_000 {
            let id = TestCodephrase::random();
            assert!(seen.insert(id), "duplicate ID {id}");

            let roundtrip = TestCodephrase::from_str(&id.to_string()).unwrap();
            assert_eq!(id, roundtrip);
        }
    }

    #[test]
    fn leading_zeros_after_truncation() {
        let truncated = Codephrase::<Codephrase88>::random();
        assert_eq!(
            U384::from_u8(0),
            truncated.value.shr(Codephrase88::BITS as _)
        );
    }
}
