#[path = "common/engine.rs"]
mod engine;
#[path = "common/fixtures.rs"]
mod fixtures;
#[path = "common/support.rs"]
mod support;
#[path = "common/types.rs"]
mod types;


use core_config::load::load_file;
use core_config::reload::{current_config, reload, ReloadOutcome};
use engine::{engine_for, feeds_text, replace_file};
use fixtures::fixture;
use intel_feeds::config::{feeds_state, validate_feeds, ClickhouseError, FeedFormat, FeedsError, FeedsFile, OpenError, CLICKHOUSE_KEY};
use intel_feeds::limits::{
    DEFAULT_CONFIDENCE, DEFAULT_DICTIONARY_PORT, DEFAULT_DICTIONARY_USER, DEFAULT_TIMEOUT_MS, MAX_CONFIDENCE, MAX_FEEDS, MAX_FEED_NAME_BYTES,
};
use intel_feeds::model::Tlp;
use support::feed;
use tempfile::tempdir;
use types::TestResult;


const ONE_DAY: u32 = 86_400;


const SETTING_KEYS: usize = 3;


const TWO_FEEDS: usize = 2;


const ESCAPE_REPEAT: usize = 4;


const SHOWN_FACTOR: usize = 16;


const FIXTURE_FEEDS: usize = 7;


const SECOND_FEED: &str = "  - name: extra\n    format: crowdsec\n    path: extra.txt\n";


#[test]
fn the_fixture_file_loads_and_validates() -> TestResult {
    let config: FeedsFile = load_file(&fixture("feeds.yaml"))?;
    assert_eq!(config.feeds.len(), FIXTURE_FEEDS);
    validate_feeds(&config)?;
    let threatfox = config
        .feeds
        .iter()
        .find(|candidate| candidate.name == "threatfox")
        .ok_or("no threatfox")?;
    assert_eq!((threatfox.tlp, threatfox.ttl_seconds), (Tlp::Green, Some(ONE_DAY)));
    assert_eq!(feeds_state(&config).len(), FIXTURE_FEEDS + SETTING_KEYS);
    Ok(())
}


#[test]
fn defaults_apply_to_a_minimal_feed() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &feeds_text(""))?;
    let engine = engine_for(&path)?;
    let config = current_config(&engine);
    let only = config.feeds.first().ok_or("no feed")?;
    assert_eq!(
        (only.tlp, only.default_confidence, only.ttl_seconds),
        (Tlp::Amber, DEFAULT_CONFIDENCE, None)
    );
    assert!(only.version.is_none() && only.mapping.value.is_none());
    Ok(())
}


#[test]
fn an_invalid_first_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &feeds_text("    surprise: true\n"))?;
    assert!(matches!(engine_for(&path), Err(OpenError::Config(_))));
    replace_file(&path, &feeds_text("    default_confidence: 101\n"))?;
    assert!(matches!(engine_for(&path), Err(OpenError::Invalid(FeedsError::Confidence(_)))));
    Ok(())
}


#[test]
fn validation_names_the_offending_feed() -> TestResult {
    let named = |name: &str, format: FeedFormat| feed(name, format);
    let with = |feeds| FeedsFile {
        feeds,
        ..FeedsFile::default()
    };
    assert!(matches!(
        validate_feeds(&with(vec![named("a", FeedFormat::Crowdsec), named("a", FeedFormat::Crowdsec)])),
        Err(FeedsError::Name(name)) if name == "a"
    ));
    assert!(matches!(
        validate_feeds(&with(vec![named("", FeedFormat::Crowdsec)])),
        Err(FeedsError::Name(_))
    ));
    assert!(matches!(
        validate_feeds(&with(vec![named("legacy:pub", FeedFormat::Crowdsec)])),
        Err(FeedsError::Name(name)) if name == "legacy:pub"
    ));
    assert!(validate_feeds(&with(vec![named("legacy", FeedFormat::Crowdsec)])).is_ok());
    let mut confident = named("c", FeedFormat::Crowdsec);
    confident.default_confidence = MAX_CONFIDENCE + 1;
    assert!(matches!(validate_feeds(&with(vec![confident])), Err(FeedsError::Confidence(_))));
    assert!(matches!(
        validate_feeds(&with(vec![named("m", FeedFormat::Csv)])),
        Err(FeedsError::MappingValue(_))
    ));
    assert!(matches!(
        validate_feeds(&with(vec![named("m", FeedFormat::Json)])),
        Err(FeedsError::MappingValue(_))
    ));
    assert!(validate_feeds(&with(vec![named("m", FeedFormat::Stix)])).is_ok());
    assert!(validate_feeds(&with(Vec::new())).is_ok());
    Ok(())
}


#[test]
fn a_new_feed_is_applied_without_restart_and_a_bad_file_keeps_the_old_one() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &feeds_text(""))?;
    let engine = engine_for(&path)?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    replace_file(&path, &feeds_text(SECOND_FEED))?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec!["feeds.extra".to_owned()]
        }
    );
    assert_eq!(current_config(&engine).feeds.len(), TWO_FEEDS);
    replace_file(&path, &feeds_text("  - name: broken\n    format: csv\n    path: b.csv\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("broken")));
    replace_file(&path, "feeds: [\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).feeds.len(), TWO_FEEDS);
    Ok(())
}


const CLICKHOUSE_SECTION: &str = "clickhouse:\n  url: https://ch.example:8443\n  user: ostyr\n  password_file: /etc/ostyr/ch.pw\n  ca_file: /etc/ostyr/ca.pem\n  database: ostyr\n  table: iocs\n  dictionary: trie\n  tenant: tenant-a\n";


#[test]
fn the_clickhouse_section_loads_validates_reloads_and_is_audited_state() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &feeds_text(CLICKHOUSE_SECTION))?;
    let feeding = engine_for(&path)?;
    let config = current_config(&feeding);
    let clickhouse = config.clickhouse.as_ref().ok_or("no clickhouse")?;
    assert_eq!(clickhouse.timeout_ms, DEFAULT_TIMEOUT_MS);
    assert_eq!(clickhouse.dictionary_user, DEFAULT_DICTIONARY_USER);
    assert_eq!(clickhouse.dictionary_port, DEFAULT_DICTIONARY_PORT);
    assert_eq!(clickhouse.tenant, "tenant-a");
    assert!(feeds_state(&config).get(CLICKHOUSE_KEY).is_some_and(|text| text.contains("tenant-a")));
    replace_file(&path, &feeds_text(&CLICKHOUSE_SECTION.replace("tenant-a", "-x")))?;
    assert!(matches!(reload(&feeding), ReloadOutcome::Refused { .. }));
    assert_eq!(
        current_config(&feeding).clickhouse.as_ref().map(|section| section.tenant.as_str()),
        Some("tenant-a")
    );
    replace_file(&path, &feeds_text(&CLICKHOUSE_SECTION.replace("https", "http")))?;
    assert!(matches!(
        engine_for(&path),
        Err(OpenError::Invalid(FeedsError::Clickhouse(ClickhouseError::Url(_))))
    ));
    replace_file(&path, &feeds_text(&format!("{CLICKHOUSE_SECTION}  password: inline\n")))?;
    assert!(engine_for(&path).is_err());
    Ok(())
}


#[test]
fn the_feed_count_and_the_name_grammar_are_bounded() -> TestResult {
    let with = |feeds| FeedsFile {
        feeds,
        ..FeedsFile::default()
    };
    let many = |count: usize| {
        (0..count)
            .map(|index| feed(&format!("f{index}"), FeedFormat::Crowdsec))
            .collect::<Vec<_>>()
    };
    assert!(validate_feeds(&with(many(MAX_FEEDS))).is_ok());
    assert!(matches!(validate_feeds(&with(many(MAX_FEEDS + 1))), Err(FeedsError::TooManyFeeds)));
    let long = "a".repeat(MAX_FEED_NAME_BYTES);
    assert!(validate_feeds(&with(vec![feed(&long, FeedFormat::Crowdsec)])).is_ok());
    let too_long = "a".repeat(MAX_FEED_NAME_BYTES + 1);
    assert!(matches!(
        validate_feeds(&with(vec![feed(&too_long, FeedFormat::Crowdsec)])),
        Err(FeedsError::NameGrammar(_))
    ));
    ["a b", "a'b", "a\u{e9}", "a\nb", "a/b", "a`b"]
        .iter()
        .try_for_each(|name| -> TestResult {
            let refused = validate_feeds(&with(vec![feed(name, FeedFormat::Crowdsec)]));
            assert!(matches!(refused, Err(FeedsError::NameGrammar(_))), "{name}");
            Ok(())
        })?;
    let hostile = validate_feeds(&with(vec![feed("a\u{1b}[31m\nb", FeedFormat::Crowdsec)]));
    let escaped = hostile.err().map(|error| error.to_string()).ok_or("accepted")?;
    assert!(
        !escaped.contains('\u{1b}') && !escaped.contains('\n') && escaped.contains("\\u{1b}"),
        "{escaped}"
    );
    assert!(validate_feeds(&with(vec![feed("a-b_c.d:e", FeedFormat::Crowdsec)])).is_ok());
    let shown = validate_feeds(&with(vec![feed(
        &"\u{1b}".repeat(MAX_FEED_NAME_BYTES * ESCAPE_REPEAT),
        FeedFormat::Crowdsec,
    )]))
    .err()
    .ok_or("accepted")?;
    assert!(shown.to_string().len() < MAX_FEED_NAME_BYTES * SHOWN_FACTOR);
    Ok(())
}
