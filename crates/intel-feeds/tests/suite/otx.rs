use crate::clock::NOW;
use crate::fixtures::fixture;
use crate::parsing::parse_text;
use crate::support::feed;
use crate::types::TestResult;
use intel_feeds::config::{FeedConfig, FeedFormat};
use intel_feeds::error::{reason_key, EntryError, FeedError};
use intel_feeds::formats::EMPTY_DOCUMENT;
use intel_feeds::limits::{MAX_OBJECT_BYTES, MAX_OTX_INDICATORS, MAX_OTX_PAGES, MAX_OTX_PULSES, MAX_SAMPLE_CHARS};
use intel_feeds::model::{Collector, IocType, Tlp};
use intel_feeds::otx::{is_active, otx_time, text_of, type_name_of, zoneless_time};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use time::macros::datetime;
use time::OffsetDateTime;


const FIXTURE_PARSED: u64 = 1_222;


const FIXTURE_CVES: u64 = 44;


const FIXTURE_YARA: u64 = 6;


const FIXTURE_HASHES: usize = 688;


const FIXTURE_IPS: usize = 98;


const AT_CREATED: OffsetDateTime = datetime!(2026-12-18 20:49:06 UTC);


const AT_MODIFIED: OffsetDateTime = datetime!(2026-12-21 07:51:39.568 UTC);


const AT_PULSE_MODIFIED: OffsetDateTime = datetime!(2026-11-01 10:00:00 UTC);


const AT_ZONELESS_FRACTION: OffsetDateTime = datetime!(2026-12-21 07:51:39.5 UTC);


const AT_ZONELESS_TENTH: OffsetDateTime = datetime!(2026-12-21 07:51:39.000001 UTC);


const AT_ZONELESS_MICRO: OffsetDateTime = datetime!(2026-12-21 07:51:39 UTC);


const AT_ZONED: OffsetDateTime = datetime!(0000-01-01 00:00:00 UTC);


const AT_OFFSET: OffsetDateTime = datetime!(9999-12-31 23:59:59.999999 UTC);


const MARKER: &str = "ZZMARKER";


const DIGEST_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";


const DIGEST_SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";


const TWO_PAGES: usize = 2;


const TWO: u64 = 2;


const FOUR: u64 = 4;


const NUMBER: u64 = 5;


const SIX: u64 = 6;


const QUOTES: usize = 2;


const SHA256_LENGTH: usize = 64;


const FRACTION: f64 = 1.5;


const DEPTH: usize = 300;


fn otx_feed() -> FeedConfig {
    feed("otx", FeedFormat::OtxPulses)
}


fn run(document: &Value) -> Result<Collector, FeedError> {
    parse_text(&otx_feed(), &document.to_string())
}


fn page_of(pulses: Vec<Value>) -> Value {
    json!({"results": pulses, "count": 1, "next": null, "previous": null})
}


fn pulse_with(tlp: Value, indicators: Vec<Value>) -> Value {
    json!({"tlp": tlp, "modified": "2026-11-01T10:00:00.123456", "more_indicators": false, "indicators": indicators})
}


fn indicator(kind: &str, value: &str) -> Value {
    json!({"indicator": value, "type": kind, "created": "2026-10-30T08:00:00", "expiration": null, "is_active": 1})
}


fn one(entry: Value) -> Result<Collector, FeedError> {
    run(&page_of(vec![pulse_with(json!("white"), vec![entry])]))
}


fn skipped(collector: &Collector, reason: &str) -> u64 {
    collector.summary.skipped.get(reason).copied().unwrap_or(0)
}


fn refused(result: Result<Collector, FeedError>) -> Result<FeedError, Box<dyn Error>> {
    Ok(result.err().ok_or("the document was accepted")?)
}


fn with_field(mut entry: Value, name: &str, value: Value) -> Result<Value, Box<dyn Error>> {
    entry.as_object_mut().ok_or("not an object")?.insert(name.to_owned(), value);
    Ok(entry)
}


fn without_field(mut entry: Value, name: &str) -> Result<Value, Box<dyn Error>> {
    entry.as_object_mut().ok_or("not an object")?.remove(name);
    Ok(entry)
}


fn raw_text(text: &str) -> Result<Box<RawValue>, serde_json::Error> {
    serde_json::from_str(text)
}


fn pulse_text(tlp_members: &str, indicators: &str) -> String {
    format!(r#"{{{tlp_members}"modified":"2026-11-01T10:00:00","indicators":[{indicators}]}}"#)
}


fn page_text(pulses: &str) -> String {
    format!(r#"{{"results":[{pulses}]}}"#)
}


fn repeated(item: &str, count: usize) -> String {
    vec![item; count].join(",")
}


#[test]
fn the_real_page_fixture_is_read_whole() -> TestResult {
    let collector = parse_text(&otx_feed(), &fs::read_to_string(fixture("otx-pulses.json"))?)?;
    assert_eq!(collector.summary.parsed, FIXTURE_PARSED);
    assert_eq!(skipped(&collector, "unsupported_cve"), FIXTURE_CVES);
    assert_eq!(skipped(&collector, "unsupported_yara"), FIXTURE_YARA);
    assert_eq!(collector.summary.skipped.len(), TWO as usize);
    assert!(collector.summary.warning.is_none());
    let hashes = collector
        .iocs
        .iter()
        .filter(|ioc| matches!(ioc.ioc_type, IocType::Md5 | IocType::Sha1 | IocType::Sha256))
        .count();
    assert_eq!(hashes, FIXTURE_HASHES);
    assert_eq!(collector.iocs.iter().filter(|ioc| ioc.ioc_type == IocType::Ipv4).count(), FIXTURE_IPS);
    let first = collector.iocs.first().ok_or("no ioc")?;
    assert_eq!(first.value, "d1.example.test");
    assert_eq!(first.first_seen, AT_CREATED);
    assert_eq!(first.last_seen, AT_MODIFIED);
    assert_eq!(first.tlp, Tlp::Amber);
    Ok(())
}


#[test]
fn a_file_of_pages_is_read_page_by_page_up_to_the_page_cap() -> TestResult {
    let page = page_of(vec![pulse_with(json!("white"), vec![indicator("domain", "a.example.test")])]);
    let two = Value::Array(vec![page.clone(), page.clone()]);
    assert_eq!(run(&two)?.summary.parsed, TWO_PAGES as u64);
    let full = Value::Array(vec![page.clone(); MAX_OTX_PAGES]);
    assert_eq!(run(&full)?.summary.parsed, MAX_OTX_PAGES as u64);
    let over = Value::Array(vec![page; MAX_OTX_PAGES + 1]);
    assert!(matches!(refused(run(&over))?, FeedError::TooManyObjects));
    Ok(())
}


#[test]
fn a_page_that_is_not_a_page_is_counted_and_the_others_are_read() -> TestResult {
    let good = page_of(vec![pulse_with(json!("white"), vec![indicator("domain", "a.example.test")])]);
    let document = Value::Array(vec![
        json!(NUMBER),
        json!({"detail": "error"}),
        json!({"results": NUMBER}),
        json!({"results": {"a": 1}}),
        good,
    ]);
    let collector = run(&document)?;
    assert_eq!(skipped(&collector, "bad_page"), FOUR);
    assert_eq!(collector.summary.parsed, 1);
    assert_eq!(skipped(&run(&json!(NUMBER))?, "bad_page"), 1);
    Ok(())
}


#[test]
fn an_empty_results_list_is_a_named_empty_document() -> TestResult {
    assert_eq!(run(&page_of(Vec::new()))?.summary.warning, Some(EMPTY_DOCUMENT));
    assert_eq!(run(&page_of(vec![json!({"tlp": "white"})]))?.summary.warning, Some(EMPTY_DOCUMENT));
    Ok(())
}


#[test]
fn pulses_over_the_cap_fail_the_feed_before_any_pulse_is_read() -> TestResult {
    let flood = format!(r#"{{"results":[{}]}}"#, repeated("0", MAX_OTX_PULSES + 1));
    let error = refused(parse_text(&otx_feed(), &flood))?;
    assert!(matches!(error, FeedError::TooManyObjects));
    assert!(error.to_string().starts_with("too_many_objects"));
    let empties = format!(r#"{{"results":[{}]}}"#, repeated("{}", MAX_OTX_PULSES + 1));
    assert!(matches!(refused(parse_text(&otx_feed(), &empties))?, FeedError::TooManyObjects));
    let exact = format!(r#"{{"results":[{}]}}"#, repeated("{}", MAX_OTX_PULSES));
    assert_eq!(skipped(&parse_text(&otx_feed(), &exact)?, "pulse_tlp_missing"), MAX_OTX_PULSES as u64);
    Ok(())
}


#[test]
fn pulses_are_counted_across_pages() -> TestResult {
    let half = MAX_OTX_PULSES / TWO as usize;
    let pages = format!("[{},{}]", page_text(&repeated("{}", half)), page_text(&repeated("{}", half + 1)));
    assert!(matches!(refused(parse_text(&otx_feed(), &pages))?, FeedError::TooManyObjects));
    let fitting = format!("[{},{}]", page_text(&repeated("{}", half)), page_text(&repeated("{}", half)));
    assert!(parse_text(&otx_feed(), &fitting).is_ok());
    Ok(())
}


#[test]
fn indicators_over_the_cap_fail_the_feed_and_keep_nothing() -> TestResult {
    let flood = page_text(&pulse_text(r#""tlp":"white","#, &repeated("0", MAX_OTX_INDICATORS + 1)));
    assert!(matches!(refused(parse_text(&otx_feed(), &flood))?, FeedError::TooManyObjects));
    let exact = page_text(&pulse_text(r#""tlp":"white","#, &repeated("0", MAX_OTX_INDICATORS)));
    assert_eq!(skipped(&parse_text(&otx_feed(), &exact)?, "not_an_object"), MAX_OTX_INDICATORS as u64);
    let half = MAX_OTX_INDICATORS / TWO as usize;
    let split = page_text(&format!(
        "{},{}",
        pulse_text(r#""tlp":"white","#, &repeated("0", half)),
        pulse_text(r#""tlp":"white","#, &repeated("0", half + 1))
    ));
    assert!(matches!(refused(parse_text(&otx_feed(), &split))?, FeedError::TooManyObjects));
    Ok(())
}


#[test]
fn the_indicators_of_a_pulse_left_out_are_not_counted() -> TestResult {
    let hidden = pulse_text(r#""tlp":"red","#, &repeated("0", MAX_OTX_INDICATORS + 1));
    let collector = parse_text(&otx_feed(), &page_text(&hidden))?;
    assert_eq!(skipped(&collector, "pulse_tlp_red"), 1);
    Ok(())
}


#[test]
fn only_white_clear_and_green_pulses_are_imported() -> TestResult {
    let entry = indicator("domain", "a.example.test");
    [json!("white"), json!("clear"), json!("green"), json!("WHITE"), json!("Green")]
        .into_iter()
        .try_for_each(|level| -> TestResult {
            assert_eq!(run(&page_of(vec![pulse_with(level, vec![entry.clone()])]))?.summary.parsed, 1);
            Ok(())
        })?;
    let cases = [
        (json!("amber"), "pulse_tlp_amber"),
        (json!("AMBER"), "pulse_tlp_amber"),
        (json!("red"), "pulse_tlp_red"),
        (json!("amber+strict"), "pulse_tlp_unknown"),
        (json!("purple"), "pulse_tlp_unknown"),
        (json!(NUMBER), "pulse_tlp_unknown"),
        (json!("w".repeat(MAX_OBJECT_BYTES)), "pulse_tlp_unknown"),
        (json!(""), "pulse_tlp_unknown"),
    ];
    cases.into_iter().try_for_each(|(level, reason)| -> TestResult {
        let collector = run(&page_of(vec![pulse_with(level, vec![entry.clone()])]))?;
        assert_eq!((collector.summary.parsed, skipped(&collector, reason)), (0, 1), "{reason}");
        Ok(())
    })?;
    let absent = json!({"modified": "2026-11-01T10:00:00", "indicators": [entry.clone()]});
    assert_eq!(skipped(&run(&page_of(vec![absent]))?, "pulse_tlp_missing"), 1);
    let null = json!({"tlp": null, "indicators": [entry]});
    assert_eq!(skipped(&run(&page_of(vec![null]))?, "pulse_tlp_missing"), 1);
    Ok(())
}


#[test]
fn the_upper_case_key_is_an_alias_and_both_keys_refuse_the_pulse() -> TestResult {
    let entry = indicator("domain", "a.example.test");
    let alias = json!({"TLP": "green", "indicators": [entry.clone()]});
    let collector = run(&page_of(vec![alias]))?;
    assert_eq!(collector.summary.parsed, 1);
    assert_eq!(collector.iocs.first().map(|ioc| ioc.tlp), Some(Tlp::Amber));
    let both = json!({"TLP": "white", "tlp": "white", "indicators": [entry]});
    let conflict = run(&page_of(vec![both]))?;
    assert_eq!((conflict.summary.parsed, skipped(&conflict, "pulse_tlp_conflict")), (0, 1));
    Ok(())
}


#[test]
fn the_ioc_level_is_the_stricter_of_the_feed_and_the_pulse() -> TestResult {
    let pulses = |level: &str| page_of(vec![pulse_with(json!(level), vec![indicator("domain", "a.example.test")])]);
    let level_of = |tlp: Tlp, level: &str| -> Result<Option<Tlp>, Box<dyn Error>> {
        let mut config = otx_feed();
        config.tlp = tlp;
        Ok(parse_text(&config, &pulses(level).to_string())?.iocs.first().map(|ioc| ioc.tlp))
    };
    assert_eq!(level_of(Tlp::Clear, "green")?, Some(Tlp::Green));
    assert_eq!(level_of(Tlp::Clear, "white")?, Some(Tlp::Clear));
    assert_eq!(level_of(Tlp::Red, "white")?, Some(Tlp::Red));
    Ok(())
}


#[test]
fn a_pulse_that_cannot_be_read_is_counted_alone() -> TestResult {
    let good = pulse_with(json!("white"), vec![indicator("domain", "a.example.test")]);
    let text = format!(
        r#"{{"results":[7,{{"tlp":"white","tlp":"white","indicators":[]}},{{"tlp":"white","indicators":5}},{{"tlp":"white","indicators":{{"a":1}}}},{}]}}"#,
        good
    );
    let collector = parse_text(&otx_feed(), &text)?;
    assert_eq!(skipped(&collector, "bad_pulse"), FOUR);
    assert_eq!(collector.summary.parsed, 1);
    Ok(())
}


#[test]
fn the_pulse_modified_time_is_the_last_seen_and_a_bad_one_leaves_the_pulse_out() -> TestResult {
    let entry = indicator("domain", "a.example.test");
    let seen = |modified: Value| -> Result<Collector, FeedError> {
        run(&page_of(vec![
            json!({"tlp": "white", "modified": modified, "indicators": [entry.clone()]}),
        ]))
    };
    assert_eq!(
        seen(json!("2026-11-01T10:00:00Z"))?.iocs.first().map(|ioc| ioc.last_seen),
        Some(AT_PULSE_MODIFIED)
    );
    assert_eq!(skipped(&seen(json!("yesterday"))?, "pulse_bad_modified"), 1);
    assert_eq!(skipped(&seen(json!(NUMBER))?, "pulse_bad_modified"), 1);
    assert_eq!(skipped(&seen(json!("a".repeat(MAX_OBJECT_BYTES)))?, "pulse_bad_modified"), 1);
    let absent = run(&page_of(vec![json!({"tlp": "white", "indicators": [entry]})]))?;
    assert_eq!(absent.iocs.first().map(|ioc| ioc.last_seen), Some(NOW));
    Ok(())
}


#[test]
fn a_truncated_pulse_is_counted_loud_and_still_read() -> TestResult {
    let entry = indicator("domain", "a.example.test");
    let truncated = |flag: Value| -> Result<Collector, FeedError> {
        run(&page_of(vec![
            json!({"tlp": "white", "more_indicators": flag, "indicators": [entry.clone()]}),
        ]))
    };
    let cut = truncated(json!(true))?;
    assert_eq!((cut.summary.parsed, skipped(&cut, "pulse_truncated")), (1, 1));
    assert_eq!(skipped(&truncated(json!("yes"))?, "pulse_truncated"), 1);
    assert_eq!(skipped(&truncated(json!(false))?, "pulse_truncated"), 0);
    assert_eq!(skipped(&truncated(json!(null))?, "pulse_truncated"), 0);
    Ok(())
}


#[test]
fn every_supported_type_maps_and_the_others_are_counted_by_kind() -> TestResult {
    let supported = [
        ("IPv4", "192.0.2.1", IocType::Ipv4),
        ("IPv6", "2001:db8::1", IocType::Ipv6),
        ("CIDR", "198.51.100.0/24", IocType::Cidr),
        ("domain", "a.example.test", IocType::Domain),
        ("hostname", "www.a.example.test", IocType::Domain),
        ("URL", "https://a.example.test/x", IocType::Url),
        ("FileHash-MD5", DIGEST_MD5, IocType::Md5),
        ("FileHash-SHA1", DIGEST_SHA1, IocType::Sha1),
    ];
    supported.into_iter().try_for_each(|(kind, value, expected)| -> TestResult {
        let collector = one(indicator(kind, value))?;
        assert_eq!(collector.iocs.first().map(|ioc| ioc.ioc_type), Some(expected), "{kind}");
        Ok(())
    })?;
    let sha256 = "a".repeat(SHA256_LENGTH);
    assert_eq!(one(indicator("FileHash-SHA256", &sha256))?.summary.parsed, 1);
    let unsupported = [
        ("CVE", "unsupported_cve"),
        ("YARA", "unsupported_yara"),
        ("FilePath", "unsupported_filepath"),
        ("email", "unsupported_email"),
        ("Mutex", "unsupported_other"),
        ("ipv4", "unsupported_other"),
        (&format!("{MARKER}\u{1b}[31m"), "unsupported_other"),
    ];
    unsupported.into_iter().try_for_each(|(kind, reason)| -> TestResult {
        let collector = one(indicator(kind, "x"))?;
        assert_eq!((collector.summary.parsed, skipped(&collector, reason)), (0, 1), "{kind}");
        assert!(collector.summary.samples.is_empty());
        assert!(collector.summary.skipped.keys().all(|key| !key.contains(MARKER)));
        Ok(())
    })?;
    assert_eq!(type_name_of("hostname"), Ok("domain"));
    assert_eq!(type_name_of("CVE"), Err("unsupported_cve"));
    Ok(())
}


#[test]
fn a_value_is_refused_alone_when_it_does_not_fit_its_declared_type() -> TestResult {
    let document = page_of(vec![pulse_with(
        json!("white"),
        vec![
            indicator("FileHash-MD5", DIGEST_SHA1),
            indicator("FileHash-SHA1", DIGEST_MD5),
            indicator("FileHash-SHA256", DIGEST_MD5),
            indicator("IPv4", "a.example.test"),
            indicator("domain", "\u{202e}evil.example.test"),
            indicator("URL", "not a url"),
            indicator("CIDR", "0.0.0.0/0"),
            indicator("domain", "com"),
            indicator("domain", "ok.example.test"),
        ],
    )]);
    let collector = run(&document)?;
    assert_eq!(collector.summary.parsed, 1);
    assert_eq!(skipped(&collector, "invalid_value"), SIX);
    assert_eq!(skipped(&collector, "too_broad"), TWO);
    assert_eq!(collector.iocs.first().map(|ioc| ioc.value.clone()), Some("ok.example.test".to_owned()));
    Ok(())
}


#[test]
fn a_missing_or_mistyped_field_refuses_that_indicator_alone() -> TestResult {
    let base = indicator("domain", "a.example.test");
    let cases = [
        (without_field(base.clone(), "type")?, "missing_field"),
        (without_field(base.clone(), "indicator")?, "missing_field"),
        (with_field(base.clone(), "indicator", json!(NUMBER))?, "bad_value"),
        (with_field(base.clone(), "type", json!(NUMBER))?, "bad_value"),
        (with_field(base.clone(), "indicator", json!("a.example.test\u{7}"))?, "invalid_value"),
        (json!(NUMBER), "not_an_object"),
        (json!([1]), "not_an_object"),
    ];
    cases.into_iter().try_for_each(|(entry, reason)| -> TestResult {
        let collector = run(&page_of(vec![pulse_with(json!("white"), vec![entry, base.clone()])]))?;
        assert_eq!((collector.summary.parsed, skipped(&collector, reason)), (1, 1), "{reason}");
        Ok(())
    })
}


#[test]
fn the_active_flag_takes_zero_and_one_or_a_bool_and_fails_closed() -> TestResult {
    let base = indicator("domain", "a.example.test");
    [json!(1), json!(true)].into_iter().try_for_each(|flag| -> TestResult {
        assert_eq!(one(with_field(base.clone(), "is_active", flag)?)?.summary.parsed, 1);
        Ok(())
    })?;
    [json!(0), json!(false)].into_iter().try_for_each(|flag| -> TestResult {
        let collector = one(with_field(base.clone(), "is_active", flag)?)?;
        assert_eq!((collector.summary.parsed, skipped(&collector, "inactive")), (0, 1));
        Ok(())
    })?;
    [json!(NUMBER), json!("1"), json!("true"), json!(FRACTION), json!(null), json!([1])]
        .into_iter()
        .try_for_each(|flag| -> TestResult {
            let collector = one(with_field(base.clone(), "is_active", flag.clone())?)?;
            assert_eq!((collector.summary.parsed, skipped(&collector, "bad_value")), (0, 1), "{flag}");
            Ok(())
        })?;
    assert_eq!(skipped(&one(without_field(base, "is_active")?)?, "bad_value"), 1);
    assert!(is_active(None).is_err());
    assert!(is_active(Some(&raw_text("1")?))?);
    Ok(())
}


#[test]
fn a_past_expiration_skips_the_indicator_and_a_null_or_future_one_keeps_it() -> TestResult {
    let base = indicator("domain", "a.example.test");
    let expiring = |value: Value| -> Result<Collector, Box<dyn Error>> { Ok(one(with_field(base.clone(), "expiration", value)?)?) };
    assert_eq!(skipped(&expiring(json!("2026-11-03T11:59:59"))?, "expired"), 1);
    assert_eq!(skipped(&expiring(json!("2026-11-03T12:00:00"))?, "expired"), 1);
    assert_eq!(skipped(&expiring(json!("2026-11-03T13:00:00+02:00"))?, "expired"), 1);
    assert_eq!(expiring(json!("2026-11-03T12:00:01"))?.summary.parsed, 1);
    assert_eq!(expiring(json!(null))?.summary.parsed, 1);
    assert_eq!(one(without_field(base.clone(), "expiration")?)?.summary.parsed, 1);
    assert_eq!(skipped(&expiring(json!("soon"))?, "invalid_timestamp"), 1);
    assert_eq!(skipped(&expiring(json!(NUMBER))?, "bad_value"), 1);
    Ok(())
}


#[test]
fn timestamps_without_a_zone_are_utc_and_other_forms_are_refused_alone() -> TestResult {
    let at = |text: &str| otx_time(text).map(|(moment, _text)| moment);
    assert_eq!(at("2026-12-18T20:49:06")?, AT_CREATED);
    assert_eq!(at("2026-12-21T07:51:39.568000")?, AT_MODIFIED);
    assert_eq!(at("2026-12-21T07:51:39.5")?, AT_ZONELESS_FRACTION);
    assert_eq!(at("2026-12-21T07:51:39.000001")?, AT_ZONELESS_TENTH);
    assert_eq!(at("2026-12-21T07:51:39Z")?, AT_ZONELESS_MICRO);
    assert_eq!(at("2026-12-21T09:51:39+02:00")?, AT_ZONELESS_MICRO);
    assert_eq!(at("0000-01-01T00:00:00")?, AT_ZONED);
    assert_eq!(at("9999-12-31T23:59:59.999999")?, AT_OFFSET);
    [
        "",
        "2026-12-21",
        "2026-12-21 07:51:39",
        "2026-12-21T07:51:39 UTC",
        " 2026-12-21T07:51:39",
        "2026-12-21T07:51:39 ",
        "2026-12-21T07:51:39.",
        "2026-12-21T07:51:39.1234567",
        "2026-12-21T07:51:39.12a",
        "2026-12-21T07:51:39.\u{665}",
        "2026-12-21T07:51:39.1.2",
        "2026-13-21T07:51:39",
        "2026-12-21T25:51:39",
        "0000-01-01T00:00:00+01:00",
        "9999-12-31T23:00:00-02:00",
        "2026-12-21T07:51:39+99:00",
        "1766303499",
    ]
    .into_iter()
    .try_for_each(|text| -> TestResult {
        let error = otx_time(text).err().ok_or(format!("accepted {text:?}"))?;
        assert!(matches!(error, EntryError::OtxTimestamp));
        assert_eq!(reason_key(&error), "invalid_timestamp");
        assert!(!error.to_string().contains("2026"));
        Ok(())
    })?;
    assert!(zoneless_time("2026-12-21T07:51:39Z").is_err());
    let entry = with_field(indicator("domain", "a.example.test"), "created", json!("last week"))?;
    assert_eq!(skipped(&one(entry)?, "invalid_timestamp"), 1);
    let numeric = with_field(indicator("domain", "a.example.test"), "created", json!(NUMBER))?;
    assert_eq!(skipped(&one(numeric)?, "bad_value"), 1);
    let absent = one(without_field(indicator("domain", "a.example.test"), "created")?)?;
    assert_eq!(absent.iocs.first().map(|ioc| ioc.first_seen), Some(NOW));
    Ok(())
}


#[test]
fn a_duplicate_key_refuses_the_indicator_alone() -> TestResult {
    let text = page_text(&pulse_text(
        r#""tlp":"white","#,
        &format!(
            r#"{{"indicator":"a.example.test","type":"domain","type":"IPv4","is_active":1}},{}"#,
            indicator("domain", "b.example.test")
        ),
    ));
    let collector = parse_text(&otx_feed(), &text)?;
    assert_eq!((collector.summary.parsed, skipped(&collector, "not_an_object")), (1, 1));
    Ok(())
}


#[test]
fn an_oversized_indicator_is_refused_alone_with_a_bounded_sample() -> TestResult {
    let big = with_field(indicator("domain", "a.example.test"), "description", json!("d".repeat(MAX_OBJECT_BYTES)))?;
    let collector = run(&page_of(vec![pulse_with(
        json!("white"),
        vec![big, indicator("domain", "b.example.test")],
    )]))?;
    assert_eq!((collector.summary.parsed, skipped(&collector, "object_too_large")), (1, 1));
    assert!(collector
        .summary
        .samples
        .iter()
        .all(|sample| sample.reason.chars().count() <= MAX_SAMPLE_CHARS + MAX_SAMPLE_CHARS));
    let huge = with_field(indicator("domain", "a.example.test"), "indicator", json!("d".repeat(MAX_OBJECT_BYTES)))?;
    assert_eq!(skipped(&one(huge)?, "object_too_large"), 1);
    Ok(())
}


#[test]
fn a_depth_bomb_costs_no_stack_and_a_read_field_that_is_one_is_refused() -> TestResult {
    let depth = DEPTH;
    let nest = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
    let ignored = format!(r#"{{"indicator":"a.example.test","type":"domain","is_active":1,"extra":{nest}}}"#);
    let read = format!(r#"{{"indicator":"c.example.test","type":{nest},"is_active":1}}"#);
    let good = serde_json::to_string(&indicator("domain", "b.example.test"))?;
    let collector = parse_text(
        &otx_feed(),
        &page_text(&pulse_text(r#""tlp":"white","#, &format!("{ignored},{read},{good}"))),
    )?;
    assert_eq!((collector.summary.parsed, skipped(&collector, "bad_value")), (TWO, 1));
    let root = parse_text(&otx_feed(), &format!("{}{}", "[".repeat(depth), "]".repeat(depth)))?;
    assert_eq!(skipped(&root, "bad_page"), 1);
    Ok(())
}


#[test]
fn a_positional_array_is_never_read_as_a_page_a_pulse_or_an_indicator() -> TestResult {
    let page_array = r#"[["white"]]"#;
    assert_eq!(skipped(&parse_text(&otx_feed(), page_array)?, "bad_page"), 1);
    let nested_page = r#"[[[{"tlp":"white","indicators":[{"indicator":"192.0.2.77","type":"IPv4","is_active":1}]}]]]"#;
    let nested = parse_text(&otx_feed(), nested_page)?;
    assert_eq!((nested.summary.parsed, skipped(&nested, "bad_page")), (0, 1));
    let pulse_array = page_text(r#"["white",null,null,null,[]]"#);
    assert_eq!(skipped(&parse_text(&otx_feed(), &pulse_array)?, "bad_pulse"), 1);
    let indicator_array = page_text(&pulse_text(r#""tlp":"white","#, r#"["a.example.test","domain",null,null,1]"#));
    let collector = parse_text(&otx_feed(), &indicator_array)?;
    assert_eq!((collector.summary.parsed, skipped(&collector, "not_an_object")), (0, 1));
    Ok(())
}


#[test]
fn a_document_that_is_not_json_fails_the_feed_with_fixed_text() -> TestResult {
    let error = refused(parse_text(&otx_feed(), &format!("{{\"results\": {MARKER}")))?;
    assert!(!format!("{error} {error:?}").contains(MARKER));
    Ok(())
}


#[test]
fn indicators_are_numbered_and_the_samples_name_the_refused_ones() -> TestResult {
    let document = page_of(vec![pulse_with(
        json!("white"),
        vec![
            indicator("domain", "a.example.test"),
            indicator("IPv4", "nope"),
            indicator("domain", "b.example.test"),
        ],
    )]);
    let collector = run(&document)?;
    assert_eq!(collector.summary.samples.iter().map(|sample| sample.line).collect::<Vec<_>>(), vec![TWO]);
    assert_eq!(collector.summary.parsed, TWO);
    Ok(())
}


#[test]
fn the_format_is_named_in_the_settings() -> TestResult {
    let config: FeedConfig = serde_json::from_value(json!({"name": "otx", "format": "otx_pulses", "path": "otx.json"}))?;
    assert_eq!(config.format, FeedFormat::OtxPulses);
    Ok(())
}


#[test]
fn a_read_string_is_bounded_at_the_object_cap_to_the_byte() -> TestResult {
    let quoted = |letters: usize| raw_text(&format!("\"{}\"", "a".repeat(letters)));
    assert_eq!(text_of(&quoted(MAX_OBJECT_BYTES - QUOTES)?)?.len(), MAX_OBJECT_BYTES - QUOTES);
    assert!(matches!(
        text_of(&quoted(MAX_OBJECT_BYTES - QUOTES + 1)?),
        Err(EntryError::ObjectTooLarge)
    ));
    assert!(matches!(text_of(&raw_text("1")?), Err(EntryError::BadValue)));
    Ok(())
}


#[test]
fn an_indicator_is_bounded_at_the_object_cap_to_the_byte() -> TestResult {
    let sized = |pad: usize| {
        format!(
            r#"{{"indicator":"a.example.test","type":"domain","is_active":1,"x":"{}"}}"#,
            "p".repeat(pad)
        )
    };
    let pad = MAX_OBJECT_BYTES - sized(0).len();
    assert_eq!(sized(pad).len(), MAX_OBJECT_BYTES);
    let text = |entry: &str| page_text(&pulse_text(r#""tlp":"white","#, entry));
    assert_eq!(parse_text(&otx_feed(), &text(&sized(pad)))?.summary.parsed, 1);
    let over = parse_text(&otx_feed(), &text(&sized(pad + 1)))?;
    assert_eq!((over.summary.parsed, skipped(&over, "object_too_large")), (0, 1));
    Ok(())
}
