use crate::engine::{engine_for, feeds_text, replace_file};
use crate::fixtures::fixture;
use crate::support::feed;
use crate::types::TestResult;
use core_config::load::load_file;
use core_config::reload::{current_config, reload, ReloadOutcome};
use intel_feeds::config::{
    feeds_state, share_sum, validate_feeds, validate_shares, ClickhouseError, FeedFormat, FeedsError, FeedsFile, OpenError, CLICKHOUSE_KEY,
};
use intel_feeds::limits::{
    DEFAULT_CONFIDENCE, DEFAULT_DICTIONARY_PORT, DEFAULT_DICTIONARY_USER, DEFAULT_TIMEOUT_MS, MAX_CONFIDENCE, MAX_FEEDS, MAX_FEED_NAME_BYTES,
    MAX_ROUND_IOCS,
};
use intel_feeds::model::Tlp;
use tempfile::tempdir;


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


const THIRD: usize = 3;


const BASE_SHARE: usize = 5;


fn sharing(shares: &[Option<usize>]) -> FeedsFile {
    let feeds = shares.iter().enumerate().map(|(number, share)| {
        let mut entry = feed(&format!("f{number}"), FeedFormat::Crowdsec);
        entry.max_live_rows = *share;
        entry
    });
    FeedsFile {
        feeds: feeds.collect(),
        ..FeedsFile::default()
    }
}


#[test]
fn a_share_outside_its_range_is_refused_by_the_name_of_its_feed() -> TestResult {
    [0, MAX_ROUND_IOCS + 1, usize::MAX].iter().for_each(|bad| {
        assert!(matches!(
            validate_feeds(&sharing(&[Some(1), Some(*bad)])),
            Err(FeedsError::Share(name)) if name == "f1"
        ));
    });
    let shown = FeedsError::Share("f1".to_owned()).to_string();
    assert_eq!(shown, "feed `f1`: max_live_rows must be within 1..=250000");
    assert!(validate_feeds(&sharing(&[Some(MAX_ROUND_IOCS)])).is_ok());
    assert!(validate_feeds(&sharing(&[Some(1)])).is_ok());
    Ok(())
}


#[test]
fn every_feed_has_a_share_or_none_has() -> TestResult {
    [vec![Some(1), None], vec![None, Some(1)], vec![Some(1), Some(1), None]]
        .iter()
        .for_each(|shares| {
            let missing = shares.iter().position(Option::is_none).map(|number| format!("f{number}"));
            assert!(matches!(validate_feeds(&sharing(shares)), Err(FeedsError::ShareMissing(name)) if Some(&name) == missing.as_ref()));
        });
    assert!(validate_feeds(&sharing(&[None, None])).is_ok());
    assert!(validate_feeds(&sharing(&[Some(1), Some(1)])).is_ok());
    Ok(())
}


#[test]
fn the_shares_add_up_to_the_table_at_most() -> TestResult {
    let half = MAX_ROUND_IOCS / TWO_FEEDS;
    let third = MAX_ROUND_IOCS / THIRD;
    let last = MAX_ROUND_IOCS - third - third;
    assert!(validate_feeds(&sharing(&[Some(half), Some(half)])).is_ok());
    assert!(validate_feeds(&sharing(&[Some(third), Some(third), Some(last)])).is_ok());
    [vec![Some(half), Some(half + 1)], vec![Some(third), Some(third), Some(last + 1)]]
        .iter()
        .for_each(|shares| assert!(matches!(validate_feeds(&sharing(shares)), Err(FeedsError::ShareSum))));
    assert!(matches!(
        validate_shares(&sharing(&[Some(usize::MAX), Some(usize::MAX)]).feeds),
        Err(FeedsError::Share(_))
    ));
    assert_eq!(share_sum(&[usize::MAX, usize::MAX]), usize::MAX);
    assert_eq!(
        FeedsError::ShareSum.to_string(),
        "the max_live_rows of all feeds add up to more than 250000, the rows of the whole table"
    );
    Ok(())
}


#[test]
fn a_reload_with_a_bad_share_keeps_the_old_file_and_an_unknown_key_beside_a_share_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &feeds_text("    max_live_rows: 5\n"))?;
    let engine = engine_for(&path)?;
    let share = || current_config(&engine).feeds.first().and_then(|only| only.max_live_rows);
    [
        "    max_live_rows: 250001\n",
        "    max_live_rows: 0\n",
        "    max_live_rows: -1\n",
        "    max_live_rows: 5\n    max_live_row: 5\n",
        "    max_live_rows: 5\n  - name: extra\n    format: crowdsec\n    path: extra.txt\n",
        "    max_live_rows: 5\n  - name: extra\n    format: crowdsec\n    path: extra.txt\n    max_live_rows: 249996\n",
    ]
    .iter()
    .try_for_each(|bad| -> TestResult {
        replace_file(&path, &feeds_text(bad))?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{bad}");
        assert_eq!(share(), Some(BASE_SHARE));
        Ok(())
    })?;
    replace_file(&path, &feeds_text("    max_live_rows: 250000\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(share(), Some(MAX_ROUND_IOCS));
    Ok(())
}
