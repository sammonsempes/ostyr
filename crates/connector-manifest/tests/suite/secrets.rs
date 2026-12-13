use crate::common::types::{Failure, TestResult};
use crate::common::VALID_MANIFEST;
use connector_manifest::error::ConnectorError;
use connector_manifest::manifest::parse_manifest;
use connector_manifest::model::Manifest;
use connector_manifest::secrets::{
    check_secrets, encode_request, shown_secret_name, RunSecret, INVALID_NAME_TEXT, MAX_REQUEST_BYTES, MAX_SECRETS, MAX_SECRET_BYTES,
};
use secrecy::SecretString;
use std::error::Error;
use zeroize::Zeroizing;


const MARKER: &str = "secret-value-marker-8812";


const TOO_LONG_NAME: usize = 65;


const QUOTES: usize = 2;


const ESCAPE: char = '\u{1b}';


const PREFIX: &str = "{\"action\":\"a\",\"params\":";


const SUFFIX: &str = ",\"secrets\":{}}\n";


fn secret(name: &str, value: &str) -> RunSecret {
    RunSecret {
        name: name.to_owned(),
        value: SecretString::from(value),
    }
}


fn manifest() -> Result<Manifest, Failure> {
    Ok(parse_manifest(VALID_MANIFEST.as_bytes())?)
}


fn optional_manifest() -> Result<Manifest, Failure> {
    let text = VALID_MANIFEST.replacen("kind: secret_file\n    required: true", "kind: secret_file\n    required: false", 1);
    Ok(parse_manifest(text.as_bytes())?)
}


fn everything_shown(error: &ConnectorError) -> String {
    let sources =
        std::iter::successors(error.source(), |inner: &&(dyn Error + 'static)| (*inner).source()).map(|inner| format!(" {inner} {inner:?}"));
    format!("{error} {error:?}{}", sources.collect::<String>())
}


#[test]
fn a_secret_of_the_manifest_passes_and_an_optional_one_may_be_absent() -> TestResult {
    check_secrets(&manifest()?, &[secret("token-file", MARKER)])?;
    check_secrets(&optional_manifest()?, &[])?;
    Ok(())
}


#[test]
fn a_required_secret_that_is_missing_is_named() -> TestResult {
    assert!(matches!(check_secrets(&manifest()?, &[]), Err(ConnectorError::MissingSecret { name }) if name == "token-file"));
    Ok(())
}


#[test]
fn a_name_that_is_not_a_secret_file_field_is_refused_and_shown_only_when_it_is_a_valid_name() -> TestResult {
    let manifest = manifest()?;
    let shown = |name: &str| -> Result<String, Failure> {
        match check_secrets(&manifest, &[secret("token-file", MARKER), secret(name, MARKER)]) {
            Err(ConnectorError::UnknownSecret { name: echoed }) => Ok(echoed),
            other => Err(format!("{name:?}: {other:?}").into()),
        }
    };
    assert_eq!(shown("base-url")?, "base-url", "a string field is not a secret");
    assert_eq!(shown("nope")?, "nope");
    assert_eq!(shown("Token")?, INVALID_NAME_TEXT);
    assert_eq!(shown("a\nb")?, INVALID_NAME_TEXT);
    assert_eq!(shown(&format!("x{ESCAPE}[31m"))?, INVALID_NAME_TEXT);
    assert_eq!(shown(&"a".repeat(TOO_LONG_NAME))?, INVALID_NAME_TEXT);
    assert_eq!(shown_secret_name("fine-name"), "fine-name");
    Ok(())
}


#[test]
fn the_count_length_duplicate_and_text_bounds_are_named_refusals() -> TestResult {
    let manifest = manifest()?;
    let many: Vec<RunSecret> = (0..=MAX_SECRETS).map(|index| secret(&format!("s{index}"), "v")).collect();
    assert!(matches!(
        check_secrets(&manifest, &many),
        Err(ConnectorError::SecretBound { bound: "count" })
    ));
    let long = secret("token-file", &"a".repeat(MAX_SECRET_BYTES + 1));
    assert!(matches!(
        check_secrets(&manifest, &[long]),
        Err(ConnectorError::SecretBound { bound: "length" })
    ));
    check_secrets(&manifest, &[secret("token-file", &"a".repeat(MAX_SECRET_BYTES))])?;
    let nul = secret("token-file", &format!("{MARKER}\0"));
    assert!(matches!(check_secrets(&manifest, &[nul]), Err(ConnectorError::SecretNotText)));
    let twice = [secret("token-file", "a"), secret("token-file", "b")];
    assert!(matches!(
        check_secrets(&manifest, &twice),
        Err(ConnectorError::SecretBound { bound: "duplicate" })
    ));
    let exactly = (0..MAX_SECRETS).map(|index| secret(&format!("s{index}"), "v")).collect::<Vec<_>>();
    assert!(
        matches!(check_secrets(&manifest, &exactly), Err(ConnectorError::UnknownSecret { .. })),
        "16 are within the count bound"
    );
    Ok(())
}


#[test]
fn no_refusal_shows_a_secret_value_in_display_debug_or_a_source() -> TestResult {
    let manifest = manifest()?;
    let value_cases = [
        vec![secret("token-file", &format!("{MARKER}\0"))],
        vec![secret("token-file", &MARKER.repeat(MAX_SECRET_BYTES))],
        vec![secret("token-file", MARKER), secret("token-file", MARKER)],
        (0..=MAX_SECRETS).map(|index| secret(&format!("s{index}"), MARKER)).collect(),
        vec![secret("token-file", MARKER), secret("nope", MARKER)],
    ];
    value_cases.iter().try_for_each(|secrets| -> TestResult {
        let error = check_secrets(&manifest, secrets).err().ok_or("accepted")?;
        let shown = everything_shown(&error);
        assert!(!shown.contains(MARKER), "{shown}");
        Ok(())
    })?;
    ["a\nb", "a\u{1b}[31m", "a\0b"].iter().try_for_each(|name| -> TestResult {
        let error = check_secrets(&manifest, &[secret("token-file", MARKER), secret(name, MARKER)])
            .err()
            .ok_or("accepted")?;
        let shown = everything_shown(&error);
        assert!(!shown.contains(MARKER) && !shown.contains(['\n', '\u{1b}', '\0']), "{shown}");
        Ok(())
    })?;
    assert!(
        !format!("{:?}", secret("token-file", MARKER)).contains(MARKER),
        "the redacted Debug of the value"
    );
    Ok(())
}


#[test]
fn the_request_is_one_line_of_escaped_json_with_the_secrets_object() -> TestResult {
    let none = encode_request("restart-service", "{\"a\":1}", &[], None)?;
    assert_eq!(
        String::from_utf8(none.to_vec())?,
        "{\"action\":\"restart-service\",\"params\":{\"a\":1},\"secrets\":{}}\n"
    );
    let two = [secret("one", "va\"lue\\x"), secret("two", &format!("e{ESCAPE}\nz"))];
    let request = encode_request("a", "null", &two, None)?;
    assert_eq!(
        String::from_utf8(request.to_vec())?,
        "{\"action\":\"a\",\"params\":null,\"secrets\":{\"one\":\"va\\\"lue\\\\x\",\"two\":\"e\\u001b\\nz\"}}\n"
    );
    assert_eq!(request.iter().filter(|byte| **byte == b'\n').count(), 1, "one line, the final newline");
    Ok(())
}


fn assert_zeroizing(_buffer: &Zeroizing<Vec<u8>>) {}


#[test]
fn the_request_buffer_is_zeroizing_and_never_grows_past_the_cap() -> TestResult {
    assert_zeroizing(&encode_request("a", "null", &[], None)?);
    let room = MAX_REQUEST_BYTES - PREFIX.len() - SUFFIX.len();
    let exact = format!("\"{}\"", "x".repeat(room - QUOTES));
    assert_eq!(encode_request("a", &exact, &[], None)?.len(), MAX_REQUEST_BYTES);
    let over = format!("\"{}\"", "x".repeat(room - QUOTES + 1));
    assert!(matches!(
        encode_request("a", &over, &[], None),
        Err(ConnectorError::RequestTooLarge { max: MAX_REQUEST_BYTES })
    ));
    let heavy: Vec<RunSecret> = (0..MAX_SECRETS)
        .map(|index| secret(&format!("s{index}"), &ESCAPE.to_string().repeat(MAX_SECRET_BYTES)))
        .collect();
    assert!(
        matches!(encode_request("a", "null", &heavy, None), Err(ConnectorError::RequestTooLarge { .. })),
        "16 maximal secrets of control characters overflow the cap"
    );
    Ok(())
}
