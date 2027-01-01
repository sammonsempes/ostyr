use mdm_android::error::ReportError;
use mdm_android::fields::{
    EncryptionStatus, FieldRefusal, ENCRYPTION_ACTIVATING, ENCRYPTION_ACTIVE, ENCRYPTION_ACTIVE_DEFAULT_KEY, ENCRYPTION_ACTIVE_PER_USER,
};
use mdm_android::inventory::{parse_inventory, Inventory, MAX_INVENTORY_BYTES, MAX_PACKAGES};
use std::error::Error;


const NESTING_DEPTH: usize = 10_000;


const FLOOD_ITEMS: usize = 100_000;


const LONG_NAME: usize = 256;


const MAX_LONG_NAME: usize = 255;


const LONG_TEXT: usize = 129;


const RAW_LONG_TEXT: usize = 800;


const STACKED_MARKS: usize = 7;


const FIRST_SEQ: u64 = 7;


const SDK: u32 = 37;


const TWICE: usize = 2;


const CODE: i64 = 5;


const DIGEST_HEX: usize = 8;


const WELL_KNOWN_ENCRYPTION: u8 = 6;


const BYTE_MAX: u8 = 255;


fn report(model: &str, patch: &str, packages: &str) -> String {
    format!(
        r#"{{"v":1,"seq":7,"model":{model},"manufacturer":"Acme","android_release":"17","sdk_int":37,"security_patch":{patch},"encryption_status":3,"device_owner":true,"packages":{packages}}}"#
    )
}


fn good(packages: &str) -> String {
    report(r#""Pixel 9""#, r#""2026-11-05""#, packages)
}


fn package(name: &str) -> String {
    format!(r#"{{"name":"{name}","version_code":5,"version_name":"1.0","system":false}}"#)
}


fn list(items: &[String]) -> String {
    format!("[{}]", items.join(","))
}


fn inventory_of(text: &str) -> Result<Inventory, ReportError> {
    parse_inventory(text.as_bytes())
}


#[test]
fn a_valid_report_parses_in_full() -> Result<(), Box<dyn Error>> {
    let inventory = inventory_of(&good(&list(&[package("com.example.app")])))?;
    assert_eq!(inventory.seq, FIRST_SEQ);
    assert_eq!(inventory.model.as_deref(), Some("Pixel 9"));
    assert_eq!(inventory.manufacturer.as_deref(), Some("Acme"));
    assert_eq!(inventory.android_release, "17");
    assert_eq!(inventory.sdk_int, SDK);
    assert_eq!(inventory.security_patch.map(|date| date.to_string()).as_deref(), Some("2026-11-05"));
    assert_eq!(inventory.encryption_status, EncryptionStatus::Active);
    assert!(inventory.device_owner);
    assert_eq!(inventory.packages.len(), 1);
    let first = inventory.packages.first().ok_or("no package")?;
    assert_eq!((first.name.as_str(), first.version_code, first.system), ("com.example.app", CODE, false));
    assert_eq!(first.version_name.as_deref(), Some("1.0"));
    assert!(inventory.skipped_packages.is_empty() && inventory.field_refusals.is_empty());
    assert_eq!(inventory.packages_over_limit, None);
    Ok(())
}


#[test]
fn a_body_over_the_cap_is_named_too_large() -> Result<(), Box<dyn Error>> {
    let body = vec![b' '; MAX_INVENTORY_BYTES + 1];
    assert_eq!(
        parse_inventory(&body),
        Err(ReportError::TooLarge {
            bytes: MAX_INVENTORY_BYTES + 1
        })
    );
    Ok(())
}


#[test]
fn a_count_over_the_limit_keeps_the_fields_and_names_the_count() -> Result<(), Box<dyn Error>> {
    let flood = vec!["0"; FLOOD_ITEMS].join(",");
    let inventory = inventory_of(&good(&format!("[{flood}]")))?;
    assert_eq!(inventory.packages_over_limit, Some(FLOOD_ITEMS));
    assert!(inventory.packages.is_empty());
    assert_eq!(inventory.model.as_deref(), Some("Pixel 9"));
    Ok(())
}


#[test]
fn the_package_limit_is_inclusive() -> Result<(), Box<dyn Error>> {
    let items: Vec<String> = (0..MAX_PACKAGES).map(|index| package(&format!("app.p{index}"))).collect();
    let inventory = inventory_of(&good(&list(&items)))?;
    assert_eq!(inventory.packages.len(), MAX_PACKAGES);
    assert_eq!(inventory.packages_over_limit, None);
    let over: Vec<String> = (0..=MAX_PACKAGES).map(|index| package(&format!("app.p{index}"))).collect();
    let refused = inventory_of(&good(&list(&over)))?;
    assert_eq!(refused.packages_over_limit, Some(MAX_PACKAGES + 1));
    assert!(refused.packages.is_empty());
    Ok(())
}


#[test]
fn deep_nesting_is_bounded_and_named() -> Result<(), Box<dyn Error>> {
    let deep = format!("{}{}", "[".repeat(NESTING_DEPTH), "]".repeat(NESTING_DEPTH));
    let as_item = inventory_of(&good(&format!("[{deep}]")))?;
    assert_eq!(as_item.skipped_packages.len(), 1);
    assert_eq!(as_item.skipped_packages.first().ok_or("none")?.reason, "wrong shape");
    let in_field = good("[]").replace(r#""device_owner":true"#, &format!("\"device_owner\":{deep}"));
    assert!(matches!(inventory_of(&in_field), Err(ReportError::Malformed { .. })));
    let in_key = good("[]").replace(r#""v":1"#, &format!("\"v\":1,\"extra\":{deep}"));
    assert!(matches!(inventory_of(&in_key), Err(ReportError::Malformed { .. })));
    Ok(())
}


#[test]
fn a_broken_shape_refuses_the_whole_report() -> Result<(), Box<dyn Error>> {
    let cases = [
        String::new(),
        "{".to_string(),
        good("[]").replace(r#""v":1,"#, ""),
        good("{}"),
        good("[]") + " x",
        good("[]").replace(r#""seq":7"#, r#""seq":"7""#),
        good("[]").replace(r#""sdk_int":37"#, r#""sdk_int":-1"#),
        good("[]").replace(r#""device_owner":true"#, r#""device_owner":"yes""#),
        good("[]").replace(r#""encryption_status":3"#, r#""encryption_status":256"#),
        good("[]").replace(r#""android_release":"17""#, r#""android_release":17"#),
        good("[]").replace(r#""v":1"#, r#""v":"1""#),
    ];
    assert!(cases.iter().all(|case| matches!(inventory_of(case), Err(ReportError::Malformed { .. }))));
    Ok(())
}


#[test]
fn an_unknown_or_duplicated_key_is_refused() -> Result<(), Box<dyn Error>> {
    let unknown = good("[]").replace(r#""v":1"#, r#""v":1,"extra":1"#);
    assert!(matches!(inventory_of(&unknown), Err(ReportError::Malformed { category: "data", .. })));
    let duplicate = good("[]").replace(r#""v":1"#, r#""v":1,"seq":1"#);
    assert!(matches!(inventory_of(&duplicate), Err(ReportError::Malformed { category: "data", .. })));
    Ok(())
}


#[test]
fn another_version_is_refused() -> Result<(), Box<dyn Error>> {
    assert_eq!(inventory_of(&good("[]").replace(r#""v":1"#, r#""v":2"#)), Err(ReportError::BadVersion));
    Ok(())
}


#[test]
fn only_a_malformed_name_skips_a_package() -> Result<(), Box<dyn Error>> {
    let long = "a".repeat(LONG_NAME);
    let max = "a".repeat(MAX_LONG_NAME);
    let bad = [
        ("", "empty"),
        (".a", "bad segment"),
        ("a.", "bad segment"),
        ("a..b", "bad segment"),
        ("-a", "bad segment"),
        ("1a", "bad segment"),
        ("a.1b", "bad segment"),
        ("com.ex-ample", "bad segment"),
        ("a b", "bad segment"),
        ("\u{212A}.a", "bad segment"),
        ("\u{e9}.a", "bad segment"),
        (long.as_str(), "too long"),
    ];
    let good_names = ["android", "com.example.app", "a_b.c1", max.as_str()];
    let items: Vec<String> = bad
        .iter()
        .map(|(name, _)| package(name))
        .chain(good_names.iter().map(|name| package(name)))
        .collect();
    let inventory = inventory_of(&good(&list(&items)))?;
    assert_eq!(inventory.packages.len(), good_names.len());
    assert_eq!(inventory.skipped_packages.len(), bad.len());
    assert!(inventory
        .skipped_packages
        .iter()
        .zip(bad.iter())
        .all(|(skipped, (_, reason))| skipped.reason == *reason));
    assert!(inventory
        .skipped_packages
        .iter()
        .all(|skipped| skipped.digest.len() == DIGEST_HEX && skipped.digest.chars().all(|character| character.is_ascii_hexdigit())));
    Ok(())
}


#[test]
fn a_package_of_the_wrong_shape_is_skipped_alone() -> Result<(), Box<dyn Error>> {
    let items = [
        r#"{"name":"a.b"}"#.to_string(),
        "5".to_string(),
        r#"{"name":"a.b","version_code":1,"system":false,"extra":1}"#.to_string(),
        package("c.d"),
    ];
    let inventory = inventory_of(&good(&list(&items)))?;
    assert_eq!(inventory.packages.len(), 1);
    assert_eq!(inventory.skipped_packages.len(), items.len() - 1);
    assert!(inventory.skipped_packages.iter().all(|skipped| skipped.reason == "wrong shape"));
    Ok(())
}


#[test]
fn a_repeated_name_keeps_the_first_and_counts_the_rest() -> Result<(), Box<dyn Error>> {
    let second = package("a.b").replace("5", "9");
    let inventory = inventory_of(&good(&list(&[package("a.b"), second, package("a.b")])))?;
    assert_eq!(inventory.packages.len(), 1);
    assert_eq!(inventory.duplicate_packages, TWICE);
    assert_eq!(inventory.packages.first().ok_or("none")?.version_code, CODE);
    Ok(())
}


#[test]
fn a_bad_version_name_keeps_the_package() -> Result<(), Box<dyn Error>> {
    let long = "v".repeat(LONG_TEXT);
    let variants = ["\"\\u3164\"", "\"a\\u0000\"", "\"\"", "5", "\"a\\u202eb\"", &format!("\"{long}\"")];
    let items: Vec<String> = variants.iter().map(|variant| package("a.b").replace(r#""1.0""#, variant)).collect();
    let inventory = inventory_of(&good(&list(&items)))?;
    assert_eq!(inventory.packages.len(), 1);
    assert_eq!(inventory.duplicate_packages, variants.len() - 1);
    assert_eq!(inventory.version_names_refused, 1);
    assert_eq!(inventory.packages.first().ok_or("none")?.version_name, None);
    let distinct: Vec<String> = variants
        .iter()
        .enumerate()
        .map(|(index, variant)| package(&format!("a.p{index}")).replace(r#""1.0""#, variant))
        .collect();
    let all = inventory_of(&good(&list(&distinct)))?;
    assert_eq!(all.packages.len(), variants.len());
    assert_eq!(all.version_names_refused, variants.len());
    assert!(all.packages.iter().all(|kept| kept.version_name.is_none()));
    assert!(all.skipped_packages.is_empty());
    Ok(())
}


#[test]
fn an_absent_or_null_version_name_is_not_counted() -> Result<(), Box<dyn Error>> {
    let absent = r#"{"name":"a.b","version_code":1,"system":true}"#.to_string();
    let null = r#"{"name":"c.d","version_code":1,"version_name":null,"system":true}"#.to_string();
    let inventory = inventory_of(&good(&list(&[absent, null])))?;
    assert_eq!(inventory.packages.len(), TWICE);
    assert_eq!(inventory.version_names_refused, 0);
    assert!(inventory.packages.iter().all(|kept| kept.version_name.is_none() && kept.system));
    Ok(())
}


#[test]
fn a_bad_display_field_is_none_with_a_named_reason_and_the_report_is_kept() -> Result<(), Box<dyn Error>> {
    let long = format!("\"{}\"", "m".repeat(LONG_TEXT));
    let raw_long = format!("\"{}\"", "m".repeat(RAW_LONG_TEXT));
    let stacked = format!("\"a{}\"", "\\u0301".repeat(STACKED_MARKS));
    let cases = [
        ("\"\\u3164\"".to_string(), "invisible character"),
        ("\"a\\u202eb\"".to_string(), "invisible character"),
        ("\"a\\u0007\"".to_string(), "invisible character"),
        ("\"a\\u2003b\"".to_string(), "wide space"),
        (stacked, "stacked marks"),
        ("\"---\"".to_string(), "unreadable"),
        ("\"\"".to_string(), "empty"),
        ("5".to_string(), "wrong type"),
        (long, "too long"),
        (raw_long, "too long"),
        ("null".to_string(), "missing"),
    ];
    cases.iter().try_for_each(|(model, reason)| -> Result<(), Box<dyn Error>> {
        let inventory = inventory_of(&report(model, r#""2026-11-05""#, "[]"))?;
        assert_eq!(inventory.model, None);
        assert_eq!(inventory.manufacturer.as_deref(), Some("Acme"));
        assert_eq!(inventory.field_refusals, vec![FieldRefusal { field: "model", reason }]);
        Ok(())
    })
}


#[test]
fn a_manufacturer_is_checked_like_a_model() -> Result<(), Box<dyn Error>> {
    let inventory = inventory_of(&good("[]").replace(r#""manufacturer":"Acme""#, r#""manufacturer":"\u3164""#))?;
    assert_eq!(inventory.manufacturer, None);
    assert_eq!(
        inventory.field_refusals,
        vec![FieldRefusal {
            field: "manufacturer",
            reason: "invisible character"
        }]
    );
    let absent = inventory_of(&good("[]").replace(r#""manufacturer":"Acme","#, ""))?;
    assert_eq!(
        absent.field_refusals,
        vec![FieldRefusal {
            field: "manufacturer",
            reason: "missing"
        }]
    );
    Ok(())
}


#[test]
fn a_security_patch_is_a_real_date_or_none() -> Result<(), Box<dyn Error>> {
    let cases = [
        ("\"2026-02-30\"", "bad date"),
        ("\"99999-01-01\"", "bad date"),
        ("\"1999-12-31\"", "out of range"),
        ("\"\"", "empty"),
        ("\"2026-1-011\"", "bad date"),
        ("\"abcdefghij\"", "bad date"),
        ("5", "wrong type"),
        ("null", "missing"),
    ];
    cases.iter().try_for_each(|(patch, reason)| -> Result<(), Box<dyn Error>> {
        let inventory = inventory_of(&report(r#""Pixel""#, patch, "[]"))?;
        assert_eq!(inventory.security_patch, None);
        assert_eq!(
            inventory.field_refusals,
            vec![FieldRefusal {
                field: "security_patch",
                reason
            }]
        );
        Ok(())
    })?;
    let edges = ["2000-01-01", "2024-02-29", "9999-12-31"];
    edges.iter().try_for_each(|patch| -> Result<(), Box<dyn Error>> {
        let inventory = inventory_of(&report(r#""Pixel""#, &format!("\"{patch}\""), "[]"))?;
        assert_eq!(inventory.security_patch.map(|date| date.to_string()).as_deref(), Some(*patch));
        Ok(())
    })
}


#[test]
fn a_bad_release_refuses_the_whole_report() -> Result<(), Box<dyn Error>> {
    let long = "1".repeat(MAX_LONG_NAME);
    let cases = [
        ("", "empty"),
        ("1\\n", "bad character"),
        ("17\\u3164", "bad character"),
        (long.as_str(), "too long"),
    ];
    assert!(cases.iter().all(|(release, reason)| {
        let body = good("[]").replace(r#""android_release":"17""#, &format!("\"android_release\":\"{release}\""));
        inventory_of(&body)
            == Err(ReportError::BadField {
                field: "android_release",
                reason,
            })
    }));
    let allowed = inventory_of(&good("[]").replace(r#""17""#, r#""14.0_beta-2 x""#));
    assert!(allowed.is_ok_and(|inventory| inventory.android_release == "14.0_beta-2 x"));
    Ok(())
}


#[test]
fn every_encryption_status_maps_and_unknown_is_kept() -> Result<(), Box<dyn Error>> {
    let expected = [
        (0, EncryptionStatus::Unsupported),
        (1, EncryptionStatus::Inactive),
        (ENCRYPTION_ACTIVATING, EncryptionStatus::Activating),
        (ENCRYPTION_ACTIVE, EncryptionStatus::Active),
        (ENCRYPTION_ACTIVE_DEFAULT_KEY, EncryptionStatus::ActiveDefaultKey),
        (ENCRYPTION_ACTIVE_PER_USER, EncryptionStatus::ActivePerUser),
        (WELL_KNOWN_ENCRYPTION, EncryptionStatus::Unknown(WELL_KNOWN_ENCRYPTION)),
        (BYTE_MAX, EncryptionStatus::Unknown(BYTE_MAX)),
    ];
    expected.iter().try_for_each(|(value, status)| -> Result<(), Box<dyn Error>> {
        let inventory = inventory_of(&good("[]").replace(r#""encryption_status":3"#, &format!("\"encryption_status\":{value}")))?;
        assert_eq!(inventory.encryption_status, *status);
        Ok(())
    })
}
