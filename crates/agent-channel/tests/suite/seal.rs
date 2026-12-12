use crate::types::TestResult;
use agent_channel::seal::{
    aad_of, cipher_of, decode_body, is_sealed, key_from_bytes, open_body, open_line, open_line_with, open_with, seal_bytes, seal_line, seal_with,
    sealed_len, system_random, Opened, SealError, SpoolKey, KEY_BYTES, KEY_FILE_BYTES, KEY_ID_BYTES, MAX_SEALED_LINE_BYTES, MAX_SEALS_PER_KEY,
    MAX_SEAL_PLAIN_BYTES, NONCE_BYTES, SEAL_PREFIX, TAG_BYTES,
};
use secrecy::SecretBox;


const KEY_ID: [u8; KEY_ID_BYTES] = [1, 2, 3, 4, 5, 6, 7, 8];


const FOREIGN_BYTE: u8 = 9;


const FILLER: u8 = 7;


const SPLIT_AFTER: usize = 2;


const INVALID_UTF8: &[u8] = &[0xff, 0xfe];


const KEY_START: u8 = 0x20;


const NONCE_START: u8 = 0xa0;


const BIG_TEXT_BYTES: usize = 100 * 1024 * 1024;


const KNOWN_ANSWER: &str = "OSEAL1:AQIDBAUGBwigoaKjpKWmp6ipqqsy2nGqpsbzehmyOCEKN9-NDi8UFndcOvqWJaE";


const OTHER_AAD_ANSWER: &str = "OSEAL1:AQIDBAUGBwigoaKjpKWmp6ipqqsy2nGqpsbzehmyOA-KvGGLYAEjJMLtOj9KaCw";


const SEALS_PER_KEY: u64 = 4_294_967_296;


const PINNED_LENGTHS: [(usize, usize); 5] = [(0, 55), (1, 57), (2, 58), (3, 59), (1_048_576, 1_398_157)];


const ROUND_TRIP_LENGTHS: [usize; 4] = [0, 1, 1_000, MAX_SEAL_PLAIN_BYTES];


const SPECIAL_LINES: [&str; 3] = ["a\0b", "emoji \u{1F600} line", "OSEAL1:AAAA"];


pub fn test_key() -> SpoolKey {
    let mut secret = [0u8; KEY_BYTES];
    secret.iter_mut().zip(KEY_START..).for_each(|(byte, value)| *byte = value);
    SpoolKey {
        id: KEY_ID,
        secret: SecretBox::new(Box::new(secret)),
    }
}


pub fn counting_random(buffer: &mut [u8]) -> Result<(), SealError> {
    buffer.iter_mut().zip(NONCE_START..).for_each(|(byte, value)| *byte = value);
    Ok(())
}


pub fn failing_random(_buffer: &mut [u8]) -> Result<(), SealError> {
    Err(SealError::Random)
}


pub fn failing_decoder(_text: &str) -> Result<Vec<u8>, data_encoding::DecodeError> {
    decode_body("!")
}


pub fn sealed_of(key: &SpoolKey, line: &str) -> Result<String, SealError> {
    seal_line(key, system_random, line)
}


#[test]
fn lines_of_every_size_and_odd_content_round_trip() -> TestResult {
    let key = test_key();
    ROUND_TRIP_LENGTHS.iter().try_for_each(|length| {
        let line = "x".repeat(*length);
        let sealed = sealed_of(&key, &line)?;
        assert_eq!(open_line(&key, &sealed)?, Opened::Sealed(line));
        Ok::<(), SealError>(())
    })?;
    SPECIAL_LINES.iter().try_for_each(|line| {
        let sealed = sealed_of(&key, line)?;
        assert!(is_sealed(&sealed));
        assert_eq!(open_line(&key, &sealed)?, Opened::Sealed((*line).to_owned()));
        Ok::<(), SealError>(())
    })?;
    Ok(())
}


#[test]
fn a_sealed_text_is_one_ascii_line_of_the_exact_length() -> TestResult {
    let key = test_key();
    let line = "some line\nwith newline and \u{e9}";
    let sealed = sealed_of(&key, line)?;
    assert!(sealed.starts_with(SEAL_PREFIX));
    assert!(sealed.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_:-".contains(&byte)));
    assert_eq!(sealed.len(), sealed_len(line.len()));
    PINNED_LENGTHS
        .iter()
        .for_each(|(plain, sealed_length)| assert_eq!(sealed_len(*plain), *sealed_length));
    assert_eq!(MAX_SEALED_LINE_BYTES, sealed_len(MAX_SEAL_PLAIN_BYTES));
    assert_eq!(MAX_SEALS_PER_KEY, SEALS_PER_KEY);
    Ok(())
}


#[test]
fn flipping_any_byte_never_gives_a_changed_plaintext() -> TestResult {
    let key = test_key();
    let sealed = sealed_of(&key, "hi")?;
    sealed.bytes().enumerate().try_for_each(|(position, _)| {
        let mut bytes = sealed.clone().into_bytes();
        bytes.get_mut(position).iter_mut().for_each(|byte| **byte ^= 1);
        let text = String::from_utf8(bytes)?;
        let opened = open_line(&key, &text);
        if position < SEAL_PREFIX.len() {
            assert_eq!(opened?, Opened::Plain(text.as_str()));
        } else {
            assert!(
                matches!(opened, Err(SealError::Authentication | SealError::Malformed)),
                "position {position}"
            );
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn two_seals_differ_and_a_fixed_nonce_gives_the_known_answer() -> TestResult {
    let key = test_key();
    assert_ne!(sealed_of(&key, "same")?, sealed_of(&key, "same")?);
    assert_eq!(seal_line(&key, counting_random, "hello spool")?, KNOWN_ANSWER);
    assert_eq!(open_line(&key, KNOWN_ANSWER)?, Opened::Sealed("hello spool".to_owned()));
    Ok(())
}


#[test]
fn a_line_sealed_under_another_version_does_not_open() -> TestResult {
    let key = test_key();
    assert!(matches!(open_line(&key, OTHER_AAD_ANSWER), Err(SealError::Authentication)));
    assert_eq!(aad_of(&KEY_ID).len(), "ostyr-spool-line-v1".len() + KEY_ID_BYTES);
    Ok(())
}


#[test]
fn a_text_over_the_limit_is_refused_by_its_length_before_any_decoding() -> TestResult {
    let key = test_key();
    let huge = format!("{SEAL_PREFIX}{}", "A".repeat(BIG_TEXT_BYTES));
    assert!(matches!(open_line_with(&key, &huge, failing_decoder), Err(SealError::TooLong)));
    let limit = format!("{SEAL_PREFIX}{}", "A".repeat(MAX_SEALED_LINE_BYTES - SEAL_PREFIX.len()));
    assert!(matches!(open_line_with(&key, &limit, failing_decoder), Err(SealError::Malformed)));
    let over = "x".repeat(MAX_SEAL_PLAIN_BYTES + 1);
    assert!(matches!(sealed_of(&key, &over), Err(SealError::TooLong)));
    assert!(matches!(open_line(&key, &huge), Err(SealError::TooLong)));
    Ok(())
}


#[test]
fn a_failing_random_generator_seals_nothing() -> TestResult {
    let key = test_key();
    assert!(matches!(seal_line(&key, failing_random, "x"), Err(SealError::Random)));
    let mut buffer = [0u8; NONCE_BYTES];
    system_random(&mut buffer)?;
    Ok(())
}


#[test]
fn bodies_of_the_wrong_shape_are_refused() -> TestResult {
    let key = test_key();
    let short = [KEY_ID.as_slice(), &[0u8; NONCE_BYTES + TAG_BYTES - 1]].concat();
    assert!(matches!(open_body(&key, short), Err(SealError::Malformed)));
    let empty_tag = [KEY_ID.as_slice(), &[0u8; NONCE_BYTES + TAG_BYTES]].concat();
    assert!(matches!(open_body(&key, empty_tag), Err(SealError::Authentication)));
    let foreign_id = [[FOREIGN_BYTE; KEY_ID_BYTES].as_slice(), &[0u8; NONCE_BYTES + TAG_BYTES]].concat();
    assert!(matches!(open_body(&key, foreign_id), Err(SealError::Authentication)));
    assert!(matches!(open_line(&key, SEAL_PREFIX), Err(SealError::Malformed)));
    assert!(matches!(open_line(&key, "OSEAL1:AAAA"), Err(SealError::Malformed)));
    Ok(())
}


#[test]
fn only_the_canonical_base64_form_is_accepted() -> TestResult {
    let key = test_key();
    let sealed = sealed_of(&key, "canonical")?;
    let padded = format!("{sealed}=");
    let spaced = format!("{sealed} ");
    let (head, tail) = sealed.split_at(SEAL_PREFIX.len() + SPLIT_AFTER);
    let inner = format!("{head} {tail}");
    let newline = format!("{sealed}\n");
    [padded, spaced, inner, newline]
        .iter()
        .for_each(|text| assert!(matches!(open_line(&key, text), Err(SealError::Malformed)), "{text:?}"));
    assert!(decode_body("AA").is_ok());
    assert!(decode_body("AA==").is_err());
    Ok(())
}


#[test]
fn another_key_with_the_same_id_does_not_open_the_line() -> TestResult {
    let key = test_key();
    let sealed = sealed_of(&key, "secret")?;
    let other = SpoolKey {
        id: KEY_ID,
        secret: SecretBox::new(Box::new([0u8; KEY_BYTES])),
    };
    assert!(matches!(open_line(&other, &sealed), Err(SealError::Authentication)));
    Ok(())
}


#[test]
fn a_sealed_line_that_is_not_text_is_malformed() -> TestResult {
    let key = test_key();
    let sealed = seal_bytes(&key, system_random, INVALID_UTF8)?;
    assert!(matches!(open_line(&key, &sealed), Err(SealError::Malformed)));
    Ok(())
}


#[test]
fn a_plain_line_is_returned_as_it_is() -> TestResult {
    let key = test_key();
    assert_eq!(open_line(&key, "{\"event\":1}")?, Opened::Plain("{\"event\":1}"));
    assert!(!is_sealed("{}"));
    Ok(())
}


#[test]
fn a_cipher_key_of_the_wrong_length_is_refused() -> TestResult {
    assert!(matches!(cipher_of(&[0u8; KEY_BYTES - 1]), Err(SealError::KeyLength)));
    assert!(cipher_of(&[0u8; KEY_BYTES]).is_ok());
    Ok(())
}


#[test]
fn key_bytes_are_exactly_one_id_and_one_key() -> TestResult {
    [0, KEY_FILE_BYTES - 1, KEY_FILE_BYTES + 1].iter().for_each(|length| {
        assert!(matches!(key_from_bytes(&vec![1u8; *length]), Err(SealError::KeyLength)));
    });
    let key = key_from_bytes(&[FILLER; KEY_FILE_BYTES])?;
    assert_eq!(key.id, [FILLER; KEY_ID_BYTES]);
    assert!(format!("{key:?}").contains("REDACTED"));
    let text = SealError::KeyLength.to_string();
    assert!(!text.is_empty());
    Ok(())
}


#[test]
fn a_raw_key_of_the_wrong_length_is_refused_at_both_ends() -> TestResult {
    let short = [0u8; KEY_BYTES - 1];
    assert!(matches!(seal_with(&short, &KEY_ID, counting_random, b"x"), Err(SealError::KeyLength)));
    let body = [KEY_ID.as_slice(), &[0u8; NONCE_BYTES + TAG_BYTES]].concat();
    assert!(matches!(open_with(&short, &KEY_ID, body), Err(SealError::KeyLength)));
    Ok(())
}
