use crate::common::types::TestResult;
use crate::common::VALID_MANIFEST;
use connector_manifest::bounded::TOO_MANY_ELEMENTS;
use connector_manifest::egress::{
    egress_entries, label_character, parse_connect_target, parse_entry, parse_port, valid_egress, valid_host, valid_label, EgressEntry,
    MAX_EGRESS_ENTRIES, MAX_HOST_BYTES, MAX_LABEL_BYTES,
};
use connector_manifest::error::ConnectorError;
use connector_manifest::manifest::parse_manifest;


const HTTPS: u16 = 443;


const ALTERNATE: u16 = 8443;


const LABEL_OVER: usize = 64;


const HOST_OVER: usize = 254;


const HOST_LAST_OVER: usize = 62;


fn manifest_text(egress: &str) -> String {
    format!("{VALID_MANIFEST}egress: {egress}\n")
}


fn entry(host: &str, port: u16) -> EgressEntry {
    EgressEntry { host: host.to_owned(), port }
}


#[test]
fn a_plain_name_and_a_name_with_a_port_parse_and_the_default_port_is_443() -> TestResult {
    assert_eq!(parse_entry("api.example.com"), Some(entry("api.example.com", HTTPS)));
    assert_eq!(parse_entry("api.example.com:8443"), Some(entry("api.example.com", ALTERNATE)));
    assert_eq!(parse_entry("a-b.c1.example"), Some(entry("a-b.c1.example", HTTPS)));
    Ok(())
}


#[test]
fn every_refusal_of_the_host_grammar_is_pinned() -> TestResult {
    let label_64 = format!("{}.com", "a".repeat(LABEL_OVER));
    let label_63 = format!("{}.com", "a".repeat(MAX_LABEL_BYTES));
    let long_host = |last: usize| {
        let labels = [
            "a".repeat(MAX_LABEL_BYTES),
            "b".repeat(MAX_LABEL_BYTES),
            "c".repeat(MAX_LABEL_BYTES),
            "d".repeat(last),
        ];
        labels.join(".")
    };
    let host_254 = long_host(HOST_LAST_OVER);
    assert_eq!(host_254.len(), HOST_OVER);
    assert_eq!(long_host(HOST_LAST_OVER - 1).len(), MAX_HOST_BYTES);
    assert!(parse_entry(&long_host(HOST_LAST_OVER - 1)).is_some(), "253 bytes is the longest name");
    let refused = [
        "Example.com",
        "example.com.",
        "*.example.com",
        "127.0.0.1",
        "0x7f.1",
        "2130706433",
        "[::1]",
        "1.2.3.4",
        "127.0x1",
        "1.0x7f",
        "127.1",
        "localhost",
        "-a.example.com",
        "a-.example.com",
        "a..example.com",
        ".example.com",
        "a@b.example.com",
        "a b.example.com",
        "exаmple.com",
        "ex_ample.com",
        "",
        "a.1",
        label_64.as_str(),
        host_254.as_str(),
    ];
    refused.iter().for_each(|text| assert_eq!(parse_entry(text), None, "{text:?}"));
    assert!(parse_entry(&label_63).is_some());
    assert!(!valid_host(&format!("{}.com", "a".repeat(HOST_OVER))));
    assert!(valid_label("a1-b") && !valid_label("") && !label_character('A') && !label_character('_') && label_character('-'));
    Ok(())
}


#[test]
fn ports_are_one_to_five_digits_without_a_leading_zero() -> TestResult {
    assert_eq!(parse_port("1"), Some(1));
    assert_eq!(parse_port("65535"), Some(u16::MAX));
    ["", "0", "00", "01", "65536", "123456", "-1", "+1", "1 ", "٣", "1e3"]
        .iter()
        .for_each(|text| assert_eq!(parse_port(text), None, "{text:?}"));
    assert_eq!(parse_entry("a.example.com:0"), None);
    assert_eq!(parse_entry("a.example.com:65536"), None);
    assert_eq!(parse_entry("a.example.com:"), None);
    assert_eq!(parse_entry("a.example.com:80:80"), None);
    Ok(())
}


#[test]
fn a_connect_target_is_lower_cased_loses_one_trailing_dot_and_needs_a_port() -> TestResult {
    assert_eq!(parse_connect_target("API.Example.COM:443"), Some(entry("api.example.com", HTTPS)));
    assert_eq!(parse_connect_target("api.example.com.:443"), Some(entry("api.example.com", HTTPS)));
    [
        "api.example.com",
        "api.example.com..:443",
        "127.0.0.1:443",
        "127.1:443",
        "[::ffff:7f00:1]:443",
        "a.example.com@evil:443",
        "a.example.com:0",
    ]
    .iter()
    .for_each(|text| assert_eq!(parse_connect_target(text), None, "{text:?}"));
    assert_eq!(parse_connect_target("exаmple.com:443"), None);
    assert_eq!(parse_connect_target("\u{212a}.example.com:443"), None, "the Kelvin sign never folds to k");
    Ok(())
}


#[test]
fn a_list_is_valid_when_every_entry_parses_and_none_repeats_after_the_default_port() -> TestResult {
    let good = vec!["a.example.com".to_owned(), "a.example.com:8443".to_owned()];
    assert!(valid_egress(&good));
    assert!(valid_egress(&[]));
    assert!(!valid_egress(&["a.example.com".to_owned(), "a.example.com:443".to_owned()]));
    assert!(!valid_egress(&["a.example.com".to_owned(), "a.example.com".to_owned()]));
    assert!(!valid_egress(&["a.example.com".to_owned(), "Bad.example.com".to_owned()]));
    assert_eq!(
        egress_entries(&good),
        vec![entry("a.example.com", HTTPS), entry("a.example.com", ALTERNATE)]
    );
    Ok(())
}


#[test]
fn a_manifest_without_the_field_parses_with_no_network() -> TestResult {
    assert!(parse_manifest(VALID_MANIFEST.as_bytes())?.egress.is_empty());
    assert!(parse_manifest(manifest_text("[]").as_bytes())?.egress.is_empty());
    Ok(())
}


#[test]
fn a_manifest_with_a_good_list_keeps_it_in_order() -> TestResult {
    let manifest = parse_manifest(manifest_text("['b.example.com', 'a.example.com:8443']").as_bytes())?;
    assert_eq!(manifest.egress, ["b.example.com", "a.example.com:8443"]);
    Ok(())
}


fn invalid_egress(text: &str) -> Result<(), Box<dyn std::error::Error>> {
    match parse_manifest(text.as_bytes()) {
        Err(ConnectorError::Invalid { field: "egress" }) => Ok(()),
        other => Err(format!("not refused as egress: {other:?}").into()),
    }
}


#[test]
fn a_bad_entry_in_a_manifest_is_invalid_egress() -> TestResult {
    invalid_egress(&manifest_text("['Example.com']"))?;
    invalid_egress(&manifest_text("['127.0.0.1']"))?;
    invalid_egress(&manifest_text("['*.example.com']"))?;
    invalid_egress(&manifest_text("['a.example.com', 'a.example.com:443']"))?;
    invalid_egress(&manifest_text("['exаmple.com']"))?;
    invalid_egress(&manifest_text("['a@b.example.com']"))?;
    invalid_egress(&manifest_text("['a b.example.com']"))
}


#[test]
fn more_than_sixteen_entries_stop_at_the_seventeenth_element() -> TestResult {
    let sixteen: Vec<String> = (0..MAX_EGRESS_ENTRIES).map(|index| format!("'h{index}.example.com'")).collect();
    assert_eq!(
        parse_manifest(manifest_text(&format!("[{}]", sixteen.join(", "))).as_bytes())?
            .egress
            .len(),
        MAX_EGRESS_ENTRIES
    );
    let seventeen: Vec<String> = (0..=MAX_EGRESS_ENTRIES).map(|index| format!("'h{index}.example.com'")).collect();
    match parse_manifest(manifest_text(&format!("[{}]", seventeen.join(", "))).as_bytes()) {
        Err(ConnectorError::Document { message, .. }) => assert!(message.contains(TOO_MANY_ELEMENTS), "{message}"),
        other => Err::<(), String>(format!("not refused by count: {other:?}"))?,
    }
    let invalid_after = format!("[{}, 17]", sixteen.join(", "));
    assert!(
        parse_manifest(manifest_text(&invalid_after).as_bytes()).is_err(),
        "the element after the cap is never built"
    );
    Ok(())
}
