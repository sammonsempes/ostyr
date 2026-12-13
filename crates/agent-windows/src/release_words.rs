//! The release version as the four 16-bit words of a PE version resource; also compiled into `build.rs`.

use std::fmt;
use std::num::ParseIntError;


/// The number of 16-bit words of a PE file version.
pub const WORD_COUNT: usize = 4;


/// The release text has this many numeric parts (`MAJOR.MINOR.PATCH`); the fourth word is 0.
pub const RELEASE_PARTS: usize = 3;


/// Why a release version cannot be written as a PE file version.
#[derive(Debug, Eq, PartialEq)]
pub enum WordsError {
    PartCount(usize),
    NotANumber(String, ParseIntError),
    AbovePeLimit(String),
}


impl fmt::Display for WordsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PartCount(count) => write!(formatter, "release version has {count} parts, expected {RELEASE_PARTS}"),
            Self::NotANumber(part, source) => write!(formatter, "release version part {part:?} is not a number: {source}"),
            Self::AbovePeLimit(part) => write!(formatter, "release version part {part} is above 65535, the PE version word limit"),
        }
    }
}


impl std::error::Error for WordsError {}


fn one_word(part: &str) -> Result<u16, WordsError> {
    part.parse::<u64>()
        .map_err(|source| WordsError::NotANumber(part.to_string(), source))
        .and_then(|number| u16::try_from(number).map_err(|_| WordsError::AbovePeLimit(part.to_string())))
}


/// Splits `MAJOR.MINOR.PATCH` into `[major, minor, patch, 0]`; a part above 65 535 is refused by name.
pub fn version_words(text: &str) -> Result<[u16; WORD_COUNT], WordsError> {
    let numbers = text.split('.').map(one_word).collect::<Result<Vec<u16>, WordsError>>()?;
    match numbers.as_slice() {
        [major, minor, patch] => Ok([*major, *minor, *patch, 0]),
        other => Err(WordsError::PartCount(other.len())),
    }
}


/// The 64-bit `FILEVERSION` value `windres` takes: the four words, the major in the top 16 bits.
pub fn packed_version(words: [u16; WORD_COUNT]) -> u64 {
    words.iter().fold(0u64, |packed, word| (packed << u16::BITS) | u64::from(*word))
}
