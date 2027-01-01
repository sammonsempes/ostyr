use crate::support::{hex_of, row_under, store_key, FAR_EXPIRES, KEY_BYTES, KEY_FILL, OTHER_KEY_FILL, TENANT, USER};
use passkey_enrol::code::digest_of;
use passkey_enrol::error::EnrolError;
use passkey_enrol::seal::{check_row, code_key, sign_code, ClaimedRow, REASON_EXPIRED, REASON_NOT_OURS, REASON_UNSIGNED};
use passkey_enrol::types::CodeKey;
use ring::hmac::{sign, Key, HMAC_SHA256};
use secrecy::SecretSlice;
use std::error::Error;


const CODE: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";


const OTHER_CODE: &str = "CwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";


const OTHER_USER: &str = "280000000000000009";


/// Computed apart from this crate, with the standard library of another language.
const KNOWN_MAC: &str = "4bda46895eec13e9dc1fc2c9dcc00f3c9ec9dcfc6732183a178644283b351358";


const RANDOM_LOOKING: u8 = 0x5a;


fn key() -> Result<CodeKey, EnrolError> {
    code_key(&store_key(KEY_FILL))
}


fn good_row() -> Result<ClaimedRow, Box<dyn Error>> {
    row_under(KEY_FILL, (TENANT, USER, CODE), FAR_EXPIRES)
}


fn verdict(tenant: &str, code: &str, row: &ClaimedRow) -> Result<Result<(), &'static str>, EnrolError> {
    Ok(check_row(&key()?, tenant, &digest_of(code), row, FAR_EXPIRES - 1))
}


#[test]
fn a_signature_is_the_known_one_for_the_label_and_the_four_fields() -> Result<(), Box<dyn Error>> {
    let mac = sign_code(&key()?, (TENANT, USER), &digest_of(CODE), FAR_EXPIRES);
    assert_eq!(hex_of(mac.as_ref()), KNOWN_MAC);
    assert_eq!(verdict(TENANT, CODE, &good_row()?)?, Ok(()));
    Ok(())
}


#[test]
fn a_changed_tenant_user_digest_or_expiry_is_not_ours() -> Result<(), Box<dyn Error>> {
    assert_eq!(verdict("globex", CODE, &good_row()?)?, Err(REASON_NOT_OURS));
    assert_eq!(verdict(TENANT, OTHER_CODE, &good_row()?)?, Err(REASON_NOT_OURS));
    let other_user = ClaimedRow {
        user_id: OTHER_USER.to_owned(),
        ..good_row()?
    };
    assert_eq!(verdict(TENANT, CODE, &other_user)?, Err(REASON_NOT_OURS));
    let longer = ClaimedRow {
        expires: Some(FAR_EXPIRES + 1),
        ..good_row()?
    };
    assert_eq!(verdict(TENANT, CODE, &longer)?, Err(REASON_NOT_OURS));
    Ok(())
}


#[test]
fn a_byte_moved_from_one_field_to_the_next_is_not_ours() -> Result<(), Box<dyn Error>> {
    let signed = row_under(KEY_FILL, ("ab", "1", CODE), FAR_EXPIRES)?;
    let moved = ClaimedRow {
        user_id: "b1".to_owned(),
        ..signed
    };
    assert_eq!(verdict("a", CODE, &moved)?, Err(REASON_NOT_OURS));
    Ok(())
}


#[test]
fn a_row_without_a_signature_or_with_one_made_elsewhere_is_refused_by_name() -> Result<(), Box<dyn Error>> {
    let unsigned = ClaimedRow { mac: None, ..good_row()? };
    assert_eq!(verdict(TENANT, CODE, &unsigned)?, Err(REASON_UNSIGNED));
    let old = ClaimedRow {
        mac: None,
        expires: None,
        ..good_row()?
    };
    assert_eq!(verdict(TENANT, CODE, &old)?, Err(REASON_UNSIGNED));
    let half = ClaimedRow {
        expires: None,
        ..good_row()?
    };
    assert_eq!(verdict(TENANT, CODE, &half)?, Err(REASON_NOT_OURS));
    let cut = good_row()?.mac.ok_or("no signature")?.into_iter().skip(1).collect::<Vec<u8>>();
    let long = good_row()?.mac.ok_or("no signature")?.into_iter().chain([0]).collect::<Vec<u8>>();
    for mac in [vec![RANDOM_LOOKING; KEY_BYTES], digest_of(CODE).to_vec(), Vec::new(), cut, long] {
        let forged = ClaimedRow {
            mac: Some(mac),
            ..good_row()?
        };
        assert_eq!(verdict(TENANT, CODE, &forged)?, Err(REASON_NOT_OURS));
    }
    let other_key = row_under(OTHER_KEY_FILL, (TENANT, USER, CODE), FAR_EXPIRES)?;
    assert_eq!(verdict(TENANT, CODE, &other_key)?, Err(REASON_NOT_OURS));
    Ok(())
}


#[test]
fn the_bytes_of_the_key_file_do_not_sign_a_code_themselves() -> Result<(), Box<dyn Error>> {
    let raw = Key::new(HMAC_SHA256, &[KEY_FILL; KEY_BYTES]);
    let mac = sign_code(&raw, (TENANT, USER), &digest_of(CODE), FAR_EXPIRES);
    let row = ClaimedRow {
        mac: Some(mac.as_ref().to_vec()),
        ..good_row()?
    };
    assert_eq!(verdict(TENANT, CODE, &row)?, Err(REASON_NOT_OURS));
    assert_ne!(sign(&raw, b"x").as_ref(), sign(&key()?, b"x").as_ref());
    Ok(())
}


#[test]
fn the_signed_expiry_must_be_in_the_future() -> Result<(), Box<dyn Error>> {
    let row = good_row()?;
    let at = |now: i64| Ok::<_, EnrolError>(check_row(&key()?, TENANT, &digest_of(CODE), &row, now));
    assert_eq!(at(FAR_EXPIRES - 1)?, Ok(()));
    assert_eq!(at(FAR_EXPIRES)?, Err(REASON_EXPIRED));
    assert_eq!(at(FAR_EXPIRES + 1)?, Err(REASON_EXPIRED));
    let forged = ClaimedRow {
        mac: Some(Vec::new()),
        ..row
    };
    assert_eq!(
        check_row(&key()?, TENANT, &digest_of(CODE), &forged, FAR_EXPIRES + 1),
        Err(REASON_NOT_OURS)
    );
    Ok(())
}


#[test]
fn an_empty_key_or_the_public_placeholder_signs_nothing() -> Result<(), Box<dyn Error>> {
    assert!(matches!(code_key(&store_key(0)), Err(EnrolError::NoKey)));
    assert!(matches!(code_key(&SecretSlice::from(Vec::new())), Err(EnrolError::NoKey)));
    let one_bit: Vec<u8> = std::iter::repeat_n(0, KEY_BYTES - 1).chain([1]).collect();
    assert!(code_key(&SecretSlice::from(one_bit)).is_ok());
    Ok(())
}


#[test]
fn the_reasons_are_the_three_words_the_audit_is_searched_for() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        [REASON_UNSIGNED, REASON_NOT_OURS, REASON_EXPIRED],
        ["code_unsigned", "code_not_ours", "code_expired"]
    );
    Ok(())
}


#[test]
fn the_key_shows_nothing_of_itself() -> Result<(), Box<dyn Error>> {
    let derived = sign(&Key::new(HMAC_SHA256, &[KEY_FILL; KEY_BYTES]), passkey_enrol::seal::KEY_LABEL);
    let text = format!("{:?}", key()?);
    assert!(text.contains("SHA256"), "{text}");
    assert!(
        !text.contains(&hex_of(derived.as_ref())) && !text.contains(&format!("{:?}", derived.as_ref())),
        "{text}"
    );
    assert!(!text.contains("5, 5, 5"), "{text}");
    Ok(())
}
