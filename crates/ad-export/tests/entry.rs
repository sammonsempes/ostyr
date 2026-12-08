#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::entry::{entry_json, write_entry, Counts, MAX_DECIMAL_DIGITS};
use ad_export::types::Attribute;
use ad_posture::limits::Limits;
use ad_posture::model::Snapshot;
use ad_posture::snapshot::read_snapshot;
use proptest::prelude::*;
use serde_json::Value;
use std::io::{Error, Write};
use types::TestResult;


const INVALID: &[u8] = &[0xFF, 0xFE];


const OTHER_INVALID: &[u8] = &[0xFE, 0xFF];


const SID_BUILTIN_ADMINS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];


const HOSTILE_LENGTH: usize = 2_000;


const MANY: usize = 1_001;


const CASES: u32 = 64;


const UAC_USER: u32 = 512;


const DIGEST_HEX: usize = 16;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const PARITY: usize = 2;


const MAX_BYTES: usize = 24;


const MAX_ATTRIBUTES: usize = 6;


const MAX_VALUES: usize = 3;


const DN: &[u8] = b"CN=a,DC=lab,DC=test";


fn attr<'a>(name: &'a str, values: &[&'a [u8]]) -> Attribute<'a> {
    (name.as_bytes(), values.to_vec())
}


fn rendered(dn: &[u8], attributes: &[Attribute<'_>]) -> Result<(String, Counts), Box<dyn std::error::Error>> {
    let mapped = entry_json(dn, attributes);
    let mut out = Vec::new();
    write_entry(&mut out, &mapped.entry)?;
    Ok((String::from_utf8(out)?, mapped.counts))
}


fn read(json: &str) -> Result<Snapshot, Box<dyn std::error::Error>> {
    Ok(read_snapshot(format!("[{json}]").as_bytes(), &Limits::default())?)
}


struct Failing;


impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(Error::other("refused"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_full_entry_is_written_in_the_shape_ad_posture_reads() -> TestResult {
    let attributes = vec![
        attr("objectClass", &[b"top", b"user"]),
        attr("sAMAccountName", &[b"svc-roast"]),
        attr("userAccountControl", &[b"512"]),
        attr("servicePrincipalName", &[b"http/web.lab.test"]),
        attr("memberOf", &[b"CN=G,DC=lab,DC=test"]),
        attr("pwdLastSet", &[b"133444736000000000"]),
        attr("lastLogonTimestamp", &[b"0"]),
        attr("objectSid", &[&SID_BUILTIN_ADMINS]),
    ];
    let (json, counts) = rendered(DN, &attributes)?;
    assert_eq!(counts, Counts::default());
    let value: Value = serde_json::from_str(&json)?;
    assert_eq!(value.get("distinguishedName"), Some(&Value::from("CN=a,DC=lab,DC=test")));
    assert_eq!(value.get("objectSid"), Some(&Value::from("S-1-5-32-544")));
    assert_eq!(value.get("userAccountControl"), Some(&Value::from(UAC_USER)));
    assert_eq!(value.get("objectClass"), Some(&serde_json::json!(["top", "user"])));
    let snapshot = read(&json)?;
    assert_eq!(snapshot.entries.len(), 1);
    assert!(snapshot.unreadable.is_empty());
    Ok(())
}


#[test]
fn a_non_utf8_dn_is_null_and_ad_posture_names_the_entry_unreadable_by_digest() -> TestResult {
    let (json, counts) = rendered(INVALID, &[])?;
    assert_eq!(json, "{\"distinguishedName\":null}");
    assert_eq!(counts.null_values, 1);
    let snapshot = read(&json)?;
    assert!(snapshot.entries.is_empty());
    let item = snapshot.unreadable.first().ok_or("no unreadable entry")?;
    assert_eq!(item.field, "distinguishedName");
    assert_eq!(item.dn_digest.len(), DIGEST_HEX);
    Ok(())
}


#[test]
fn two_different_non_utf8_dns_stay_two_unreadable_entries() -> TestResult {
    let (first, _) = rendered(INVALID, &[])?;
    let (second, _) = rendered(OTHER_INVALID, &[])?;
    let snapshot = read(&format!("{first},{second}"))?;
    assert_eq!(snapshot.unreadable.iter().map(|item| item.index).collect::<Vec<_>>(), vec![0, 1]);
    assert!(snapshot.unreadable.iter().all(|item| item.reason != "duplicate DN"));
    assert!(snapshot.entries.is_empty());
    Ok(())
}


#[test]
fn a_replacement_character_never_appears_for_invalid_bytes() -> TestResult {
    let attributes = vec![attr("sAMAccountName", &[INVALID]), attr("memberOf", &[b"CN=x", INVALID])];
    let (json, _) = rendered(INVALID, &attributes)?;
    assert!(!json.contains('\u{FFFD}'));
    assert!(!json.contains("\\ufffd"));
    Ok(())
}


#[test]
fn a_member_of_list_with_one_non_utf8_element_keeps_the_others() -> TestResult {
    let attributes = vec![attr("memberOf", &[b"CN=a", INVALID, b"CN=b"])];
    let (json, counts) = rendered(DN, &attributes)?;
    assert!(json.contains("\"memberOf\":[\"CN=a\",null,\"CN=b\"]"));
    assert_eq!(counts.null_values, 1);
    let snapshot = read(&json)?;
    let entry = snapshot.entries.first().ok_or("entry dropped")?;
    assert_eq!(entry.member_of, vec!["CN=a".to_string(), "CN=b".to_string()]);
    assert_eq!(entry.gaps.len(), 1);
    Ok(())
}


#[test]
fn a_single_valued_non_utf8_account_is_null_and_the_entry_unreadable() -> TestResult {
    let (json, counts) = rendered(DN, &[attr("sAMAccountName", &[INVALID])])?;
    assert!(json.contains("\"sAMAccountName\":null"));
    assert_eq!(counts.null_values, 1);
    assert_eq!(read(&json)?.unreadable.len(), 1);
    Ok(())
}


#[test]
fn every_number_refusal_is_null_and_never_zero() -> TestResult {
    let long = "1".repeat(MAX_DECIMAL_DIGITS + 1);
    let overflow = "99999999999999999999";
    let refused: Vec<&[u8]> = vec![
        b"-1",
        b"+1",
        b" 1",
        b"1 ",
        b"0x10",
        b"",
        b"12a",
        long.as_bytes(),
        overflow.as_bytes(),
        "١".as_bytes(),
    ];
    refused.iter().try_for_each(|value| -> TestResult {
        let attributes = vec![
            attr("pwdLastSet", &[value]),
            attr("lastLogonTimestamp", &[value]),
            attr("userAccountControl", &[value]),
        ];
        let (json, counts) = rendered(DN, &attributes)?;
        let parsed: Value = serde_json::from_str(&json)?;
        assert_eq!(parsed.get("pwdLastSet"), Some(&Value::Null), "{value:?}");
        assert_eq!(parsed.get("lastLogonTimestamp"), Some(&Value::Null));
        assert_eq!(parsed.get("userAccountControl"), Some(&Value::Null));
        assert_eq!(counts.null_values, THREE);
        assert_eq!(read(&json)?.unreadable.len(), 1);
        Ok(())
    })
}


#[test]
fn numbers_at_their_limits_are_kept() -> TestResult {
    let twenty = "18446744073709551615";
    let uac_max = "4294967295";
    let uac_over = "4294967296";
    let leading = "000000000000000000512";
    let attributes = vec![
        attr("pwdLastSet", &[twenty.as_bytes()]),
        attr("userAccountControl", &[uac_max.as_bytes()]),
    ];
    let (json, counts) = rendered(DN, &attributes)?;
    assert!(json.contains("\"pwdLastSet\":18446744073709551615"));
    assert!(json.contains("\"userAccountControl\":4294967295"));
    assert_eq!(counts, Counts::default());
    let (over, _) = rendered(DN, &[attr("userAccountControl", &[uac_over.as_bytes()])])?;
    assert!(over.contains("\"userAccountControl\":null"));
    let (padded, _) = rendered(DN, &[attr("userAccountControl", &[leading.as_bytes()])])?;
    assert!(padded.contains("\"userAccountControl\":null"));
    let (short, _) = rendered(DN, &[attr("userAccountControl", &[b"0512"])])?;
    assert!(short.contains("\"userAccountControl\":512"));
    Ok(())
}


#[test]
fn a_bad_sid_is_null_and_a_text_sid_is_refused() -> TestResult {
    let (json, counts) = rendered(DN, &[attr("objectSid", &[b"S-1-5-32-544"])])?;
    assert!(json.contains("\"objectSid\":null"));
    assert_eq!(counts.null_values, 1);
    let cut = SID_BUILTIN_ADMINS.get(..SID_BUILTIN_ADMINS.len() - 1).ok_or("cut")?;
    let (short, _) = rendered(DN, &[attr("objectSid", &[cut])])?;
    assert!(short.contains("\"objectSid\":null"));
    Ok(())
}


#[test]
fn names_match_without_case_and_are_written_with_the_listed_spelling() -> TestResult {
    let attributes = vec![
        attr("SAMACCOUNTNAME", &[b"a"]),
        attr("OBJECTCLASS", &[b"user"]),
        attr("MemberOF", &[b"CN=g"]),
    ];
    let (json, counts) = rendered(DN, &attributes)?;
    assert!(json.contains("\"sAMAccountName\":\"a\""));
    assert!(json.contains("\"objectClass\":[\"user\"]"));
    assert!(json.contains("\"memberOf\":[\"CN=g\"]"));
    assert_eq!(counts, Counts::default());
    Ok(())
}


#[test]
fn an_attribute_option_makes_the_attribute_null_and_is_counted() -> TestResult {
    let attributes = vec![
        attr("memberOf;range=0-1499", &[b"CN=Domain Admins"]),
        attr("sAMAccountName;binary", &[b"x"]),
    ];
    let (json, counts) = rendered(DN, &attributes)?;
    assert!(json.contains("\"memberOf\":null"));
    assert!(json.contains("\"sAMAccountName\":null"));
    assert_eq!(counts.option_attributes, TWO);
    assert_eq!(counts.dropped_attributes, 0);
    let snapshot = read(&json)?;
    assert_eq!(snapshot.unreadable.len(), 1);
    Ok(())
}


#[test]
fn a_name_that_appears_twice_after_folding_is_null() -> TestResult {
    let attributes = vec![
        attr("memberOf", &[b"CN=a"]),
        attr("MEMBEROF", &[b"CN=b"]),
        attr("sAMAccountName", &[b"a"]),
        attr("samaccountname", &[b"a"]),
    ];
    let (json, counts) = rendered(DN, &attributes)?;
    assert!(json.contains("\"memberOf\":null"));
    assert!(json.contains("\"sAMAccountName\":null"));
    assert_eq!(counts.duplicate_attributes, TWO);
    Ok(())
}


#[test]
fn an_option_after_the_plain_name_counts_both() -> TestResult {
    let attributes = vec![attr("memberOf", &[b"CN=a"]), attr("memberOf;range=1-2", &[b"CN=b"])];
    let (json, counts) = rendered(DN, &attributes)?;
    assert!(json.contains("\"memberOf\":null"));
    assert_eq!((counts.duplicate_attributes, counts.option_attributes), (1, 1));
    Ok(())
}


#[test]
fn unlisted_names_and_a_distinguished_name_attribute_are_dropped_and_counted() -> TestResult {
    let attributes = vec![
        attr("distinguishedName", &[b"CN=evil"]),
        attr("description", &[b"x"]),
        attr("unicodePwd", &[b"x"]),
        attr("distinguishedName;x", &[b"y"]),
    ];
    let (json, counts) = rendered(DN, &attributes)?;
    assert_eq!(json, "{\"distinguishedName\":\"CN=a,DC=lab,DC=test\"}");
    assert_eq!(counts.dropped_attributes, FOUR);
    Ok(())
}


#[test]
fn an_attribute_with_no_value_is_absent() -> TestResult {
    let attributes = vec![attr("memberOf", &[]), attr("sAMAccountName", &[])];
    let (json, counts) = rendered(DN, &attributes)?;
    assert_eq!(json, "{\"distinguishedName\":\"CN=a,DC=lab,DC=test\"}");
    assert_eq!(counts, Counts::default());
    Ok(())
}


#[test]
fn a_single_valued_attribute_with_two_values_is_null_never_the_first_or_the_last() -> TestResult {
    let attributes = vec![attr("sAMAccountName", &[b"first", b"last"]), attr("userAccountControl", &[b"512", b"2"])];
    let (json, counts) = rendered(DN, &attributes)?;
    assert!(json.contains("\"sAMAccountName\":null"));
    assert!(json.contains("\"userAccountControl\":null"));
    assert!(!json.contains("first") && !json.contains("last"));
    assert_eq!(counts.extra_values, TWO);
    Ok(())
}


#[test]
fn a_multi_valued_attribute_is_an_array_even_with_one_value() -> TestResult {
    let (json, _) = rendered(DN, &[attr("servicePrincipalName", &[b"http/a"])])?;
    assert!(json.contains("\"servicePrincipalName\":[\"http/a\"]"));
    Ok(())
}


#[test]
fn a_hostile_dn_is_passed_through_unmodified_and_ad_posture_refuses_it_per_entry() -> TestResult {
    let bidi = "CN=a\u{202E}b,DC=lab,DC=test";
    let long = format!("CN={},DC=lab,DC=test", "a".repeat(HOSTILE_LENGTH));
    let kelvin = "CN=\u{212A}ing,DC=lab,DC=test";
    let quoted = "CN=a\"b\\c\nd,DC=lab";
    let entries = [bidi.to_string(), long.clone(), kelvin.to_string(), quoted.to_string()];
    let written = entries
        .iter()
        .map(|dn| rendered(dn.as_bytes(), &[]).map(|(json, _)| json))
        .collect::<Result<Vec<_>, _>>()?;
    entries.iter().zip(&written).try_for_each(|(dn, json)| -> TestResult {
        let parsed: Value = serde_json::from_str(json)?;
        assert_eq!(parsed.get("distinguishedName"), Some(&Value::from(dn.as_str())));
        Ok(())
    })?;
    let first = written.first().ok_or("none")?;
    let second = written.get(1).ok_or("none")?;
    assert_eq!(read(first)?.unreadable.len(), 1);
    assert_eq!(read(second)?.unreadable.len(), 1);
    Ok(())
}


#[test]
fn a_thousand_and_one_values_and_a_long_name_go_through_whole() -> TestResult {
    let groups: Vec<String> = (0..MANY).map(|index| format!("CN=g{index},DC=lab")).collect();
    let values: Vec<&[u8]> = groups.iter().map(|group| group.as_bytes()).collect();
    let attributes = vec![attr("memberOf", &values)];
    let (json, counts) = rendered(DN, &attributes)?;
    let parsed: Value = serde_json::from_str(&json)?;
    assert_eq!(parsed.get("memberOf").and_then(Value::as_array).map(Vec::len), Some(MANY));
    assert_eq!(counts, Counts::default());
    let snapshot = read(&json)?;
    let entry = snapshot.entries.first().ok_or("entry")?;
    assert!(entry.member_of.is_empty());
    assert!(entry.gaps.iter().any(|gap| gap.over_limit && gap.field == "memberOf"));
    Ok(())
}


#[test]
fn a_failing_writer_is_an_error() -> TestResult {
    let mapped = entry_json(DN, &[]);
    assert!(write_entry(Failing, &mapped.entry).is_err());
    Ok(())
}


fn bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..MAX_BYTES)
}


proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    #[test]
    fn every_output_parses_as_json(
        dn in bytes(),
        names in proptest::collection::vec(bytes(), 0..MAX_ATTRIBUTES),
        values in proptest::collection::vec(proptest::collection::vec(bytes(), 0..MAX_VALUES), 0..MAX_ATTRIBUTES),
    ) {
        let known = ["memberOf", "sAMAccountName", "objectSid", "pwdLastSet", "objectClass", "userAccountControl"];
        let attributes: Vec<Attribute<'_>> = names
            .iter()
            .enumerate()
            .zip(&values)
            .map(|((index, name), list)| {
                let chosen: &[u8] = if index % PARITY == 0 { known.get(index % known.len()).map_or(name.as_slice(), |text| text.as_bytes()) } else { name };
                (chosen, list.iter().map(Vec::as_slice).collect())
            })
            .collect();
        let mapped = entry_json(&dn, &attributes);
        let mut out = Vec::new();
        prop_assert!(write_entry(&mut out, &mapped.entry).is_ok());
        prop_assert!(serde_json::from_slice::<Value>(&out).is_ok());
    }
}
