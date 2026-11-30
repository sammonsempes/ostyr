#[path = "common/types.rs"]
mod types;


use intel_feeds::canon::canonicalise;
use intel_feeds::config::{FeedConfig, FeedFormat, Mapping};
use intel_feeds::limits::{DEFAULT_TTL_SECONDS, MAX_BATCH_BYTES, MAX_IDENTIFIER_BYTES, MAX_ROWS_PER_BATCH};
use intel_feeds::model::{Ioc, IocType, Source, Tags, Tlp};
use intel_feeds::store::{
    checked_column_ddl, dictionary_ddl, drop_statement, epoch_u32, exists_statement, expiry_epoch, feed_table_ddl, insert_plan, insert_statement,
    ioc_table, leftover_statement, leftover_tokens, legacy_count_statement, migrate_statement, push_line, quote_identifier, read_statement,
    rename_statement, round_tlps, row_of, settings_for, staging_count_statement, staging_table, staging_table_ddl, table_ddl, tlp_column_ddl,
    valid_token, InsertPlan, RowOutcome, StoreError, StoreSettings, LEFTOVER_REPLY_BYTES, MAX_LEFTOVERS, STAGING_ROOM, STAGING_SUFFIX, TABLE_SUFFIX,
    TOKEN_BYTES,
};
use serde_json::{json, Value};
use siem_ingest::reader_profile::{OVERFLOW_MODES, RESET_SETTINGS};
use std::collections::BTreeMap;
use time::macros::datetime;
use time::OffsetDateTime;
use types::TestResult;


const PORT: u16 = 9440;


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const SEEN: OffsetDateTime = datetime!(2026-11-03 00:00:00 UTC);


const LATER: OffsetDateTime = datetime!(2026-11-10 00:00:00 UTC);


const END_OF_TIME: OffsetDateTime = datetime!(9999-12-31 23:59:59 UTC);


const EXPIRED_COUNT: u64 = 2;


const HALF: usize = 2;


const COLUMN_USES: usize = 2;


const CUTOFF: u32 = 1_793_707_200;


const TOKEN: &str = "0123456789abcdef";


const OWN_CONFIDENCE: u8 = 5;


const REFUSED_COUNT: u64 = 5;


const ROWS_KEPT: usize = 3;


const NEGATIVE: i64 = 5;


const FEED_TTL: u32 = 3_600;


const CONFIDENCE: u8 = 70;


const MAX_NAME_BYTES: usize = 64;


fn ioc(value: &str, expires_at: Option<OffsetDateTime>, sources: Vec<Source>) -> Ioc {
    Ioc {
        ioc_type: IocType::Domain,
        value: value.to_owned(),
        sources,
        first_seen: SEEN,
        last_seen: SEEN,
        confidence: CONFIDENCE,
        tlp: Tlp::Amber,
        expires_at,
        tags: Tags::default(),
    }
}


fn source(feed: &str) -> Vec<Source> {
    vec![Source {
        feed: feed.to_owned(),
        version: "v1".to_owned(),
    }]
}


fn settings() -> StoreSettings {
    StoreSettings {
        tenant: "acme".to_owned(),
        feed_ttl_seconds: BTreeMap::from([("short".to_owned(), FEED_TTL)]),
        fallback_ttl_seconds: DEFAULT_TTL_SECONDS,
    }
}


fn first_body(plan: &InsertPlan) -> &str {
    plan.batches.first().map_or("", |batch| batch.body.as_str())
}


#[test]
fn table_ddl_golden() -> TestResult {
    let expected = "CREATE TABLE IF NOT EXISTS `intel`.`ioc` (\n    `tenant` String,\n    `ioc_type` LowCardinality(String),\n    `value` String,\n    \
        `feed` String,\n    `feed_version` String,\n    `confidence` UInt8,\n    `tlp` LowCardinality(String),\n    `first_seen` DateTime('UTC'),\n    `last_seen` DateTime('UTC'),\n    \
        `expires_at` DateTime('UTC'),\n    `version` UInt32,\n    `checked` UInt8 DEFAULT 0\n)\nENGINE = ReplacingMergeTree(`version`)\n\
        ORDER BY (`tenant`, `ioc_type`, `value`)\nTTL `expires_at` DELETE";
    assert_eq!(table_ddl("intel", "ioc")?, expected);
    Ok(())
}


const WINNER: &str = "tuple(4 - multiIf(s.tlp = 'clear', 0, s.tlp = 'green', 1, s.tlp = 'amber', 2, s.tlp = 'amber_strict', 3, 4), s.feed)";


fn merged_expected(escape: bool) -> String {
    let text = format!(
        "argMin(s.feed, {WINNER}) AS `feed`, argMin(s.feed_version, {WINNER}) AS `feed_version`, max(s.confidence) AS `confidence`, \
         argMin(s.tlp, {WINNER}) AS `tlp`, min(s.first_seen) AS `first_seen`, max(s.last_seen) AS `last_seen`, max(s.expires_at) AS `expires_at`"
    );
    if escape {
        text.replace('\'', "\\'")
    } else {
        text
    }
}


#[test]
fn dictionary_ddl_golden() -> TestResult {
    let expected = format!(
        "CREATE DICTIONARY `intel`.`ioc_ip` (\n    `prefix` String,\n    `tenant` String,\n    `indicator` String,\n    `tlp` String,\n    `feed` String,\n    \
        `feed_version` String,\n    `confidence` UInt8,\n    `first_seen` DateTime('UTC'),\n    `last_seen` DateTime('UTC'),\n    `expires_at` DateTime('UTC')\n)\n\
        PRIMARY KEY `prefix`\n\
        SOURCE(CLICKHOUSE(USER 'ostyr_dict' HOST '127.0.0.1' PORT 9440 SECURE 1 QUERY 'SELECT s.`value` AS `prefix`, s.`tenant` AS `tenant`, s.`value` AS `indicator`, {} \
        FROM `intel`.`ioc_v2` AS s FINAL WHERE s.`ioc_type` IN (\\'ipv4\\', \\'ipv6\\', \\'cidr\\') AND s.`expires_at` > now() \
        GROUP BY s.`tenant`, s.`value` HAVING max(s.checked) = 1 SETTINGS {}'))\n\
        LAYOUT(IP_TRIE)\nLIFETIME(MIN 30 MAX 300)",
        merged_expected(true),
        OVERFLOW_MODES
            .iter()
            .map(|name| format!("{name} = \\'throw\\'"))
            .chain([
                "limit = 0".to_owned(),
                "offset = 0".to_owned(),
                "additional_result_filter = \\'\\'".to_owned(),
                "filter = \\'\\'".to_owned(),
                "additional_table_filters = {}".to_owned(),
                "date_time_output_format = \\'simple\\'".to_owned(),
            ])
            .collect::<Vec<_>>()
            .join(", ")
    );
    assert_eq!(dictionary_ddl("intel", "ioc", "ioc_ip", "ostyr_dict", PORT)?, expected);
    assert!(!expected.contains("PASSWORD"));
    Ok(())
}


#[test]
fn the_feed_table_is_keyed_by_feed_and_named_with_the_suffix() -> TestResult {
    let expected = "CREATE TABLE IF NOT EXISTS `intel`.`ioc_v2` (\n    `tenant` String,\n    `ioc_type` LowCardinality(String),\n    `value` String,\n    \
        `feed` String,\n    `feed_version` String,\n    `confidence` UInt8,\n    `tlp` LowCardinality(String),\n    `first_seen` DateTime('UTC'),\n    `last_seen` DateTime('UTC'),\n    \
        `expires_at` DateTime('UTC'),\n    `version` UInt32,\n    `checked` UInt8 DEFAULT 0\n)\nENGINE = ReplacingMergeTree(`version`)\n\
        ORDER BY (`tenant`, `ioc_type`, `value`, `feed`)\nTTL `expires_at` DELETE";
    assert_eq!(feed_table_ddl("intel", "ioc")?, expected);
    assert_eq!(TABLE_SUFFIX, "_v2");
    assert_eq!(ioc_table("intel", "ioc")?, "`intel`.`ioc_v2`");
    assert!(ioc_table("bad name", "ioc").is_err() && ioc_table("intel", "bad name").is_err() && feed_table_ddl("intel", "a b").is_err());
    Ok(())
}


#[test]
fn the_staging_table_has_the_feed_table_schema_and_the_longer_suffix_bounds_both_names() -> TestResult {
    assert_eq!(STAGING_SUFFIX, "_v2_staging");
    assert_eq!(staging_table("intel", "ioc", TOKEN)?, "`intel`.`ioc_v2_staging_0123456789abcdef`");
    let feed = feed_table_ddl("intel", "ioc")?;
    assert_eq!(
        staging_table_ddl("intel", "ioc", TOKEN)?,
        feed.replace("`ioc_v2`", "`ioc_v2_staging_0123456789abcdef`")
    );
    assert_eq!(STAGING_ROOM, STAGING_SUFFIX.len() + 1 + TOKEN_BYTES);
    assert_eq!(TOKEN.len(), TOKEN_BYTES);
    let longest = "a".repeat(MAX_IDENTIFIER_BYTES - STAGING_ROOM);
    assert!(ioc_table("intel", &longest).is_ok() && staging_table("intel", &longest, TOKEN).is_ok());
    assert_eq!(
        staging_table("intel", &longest, TOKEN)?.len(),
        MAX_IDENTIFIER_BYTES + "``.``".len() + "intel".len()
    );
    let over = "a".repeat(MAX_IDENTIFIER_BYTES - STAGING_ROOM + 1);
    assert!(matches!(ioc_table("intel", &over), Err(StoreError::Identifier(_))));
    assert!(matches!(staging_table("intel", &over, TOKEN), Err(StoreError::Identifier(_))));
    assert!(staging_table("bad name", "ioc", TOKEN).is_err() && staging_table_ddl("intel", "a b", TOKEN).is_err());
    Ok(())
}


#[test]
fn a_token_is_sixteen_lowercase_hex_characters_and_nothing_else_names_a_table() -> TestResult {
    assert!(valid_token(TOKEN) && valid_token("0000000000000000") && valid_token("ffffffffffffffff"));
    let refused = [
        "",
        "0123456789abcde",
        "0123456789abcdef0",
        "0123456789ABCDEF",
        "0123456789abcdeg",
        "0123456789abcde`",
        "0123456789abcd-f",
    ];
    assert!(refused.iter().all(|token| !valid_token(token)));
    assert!(refused.iter().all(|token| staging_table("intel", "ioc", token).is_err()));
    assert!(matches!(staging_table("intel", "ioc", "x"), Err(StoreError::Identifier(text)) if text == "x"));
    assert!(rename_statement("intel", "ioc", "x").is_err() && drop_statement("intel", "ioc", "x").is_err());
    assert!(migrate_statement("intel", "ioc", "x", CUTOFF).is_err() && staging_count_statement("intel", "ioc", "x", CUTOFF).is_err());
    Ok(())
}


#[test]
fn the_leftover_list_is_bounded_and_only_names_of_this_table_with_a_token_are_dropped() -> TestResult {
    assert_eq!(
        leftover_statement("intel", "ioc")?,
        "SELECT name FROM system.tables WHERE database = 'intel' AND startsWith(name, 'ioc_v2_staging_') ORDER BY name LIMIT 32 FORMAT TabSeparated"
    );
    assert!(leftover_statement("a b", "ioc").is_err() && leftover_statement("intel", "a b").is_err());
    assert_eq!(LEFTOVER_REPLY_BYTES, (MAX_LEFTOVERS * (MAX_IDENTIFIER_BYTES + 1)) as u64);
    let answer =
        "ioc_v2_staging_0123456789abcdef\nioc_v2_staging\nioc_v2_staging_x\nioc_v2_staging_FFFFFFFFFFFFFFFF\nother_v2_staging_0123456789abcdef\n\
                  ioc_v2_staging_fedcba9876543210\nioc_v2_staging_fedcba98765432100\n";
    assert_eq!(leftover_tokens("ioc", answer), ["0123456789abcdef", "fedcba9876543210"]);
    assert!(leftover_tokens("ioc", "").is_empty());
    Ok(())
}


#[test]
fn the_migration_copies_the_live_legacy_rows_into_staging_and_leaves_the_legacy_table() -> TestResult {
    let statement = migrate_statement("intel", "ioc", TOKEN, CUTOFF)?;
    assert!(statement.starts_with("INSERT INTO `intel`.`ioc_v2_staging_0123456789abcdef` ("));
    assert!(statement.ends_with("FROM `intel`.`ioc` FINAL WHERE `expires_at` > toDateTime(1793707200)"));
    assert!(["`tlp`", "`checked`", "`feed`", "`feed_version`", "`version`"]
        .iter()
        .all(|column| statement.matches(column).count() == COLUMN_USES));
    assert!(!statement.contains("DROP") && !statement.contains("TRUNCATE") && !statement.contains("DELETE"));
    assert!(migrate_statement("intel", "a b", TOKEN, CUTOFF).is_err());
    assert!(statement.contains("concat('legacy:', `feed`)"));
    assert_eq!(exists_statement("intel", "ioc")?, "EXISTS TABLE `intel`.`ioc_v2` FORMAT TabSeparated");
    assert_eq!(
        drop_statement("intel", "ioc", TOKEN)?,
        "DROP TABLE IF EXISTS `intel`.`ioc_v2_staging_0123456789abcdef`"
    );
    assert_eq!(
        rename_statement("intel", "ioc", TOKEN)?,
        "RENAME TABLE `intel`.`ioc_v2_staging_0123456789abcdef` TO `intel`.`ioc_v2`"
    );
    assert_eq!(
        legacy_count_statement("intel", "ioc", CUTOFF)?,
        "SELECT toUInt64(count()) FROM `intel`.`ioc` FINAL WHERE `expires_at` > toDateTime(1793707200) FORMAT TabSeparated"
    );
    assert_eq!(
        staging_count_statement("intel", "ioc", TOKEN, CUTOFF)?,
        "SELECT toUInt64(count()) FROM `intel`.`ioc_v2_staging_0123456789abcdef` FINAL WHERE `expires_at` > toDateTime(1793707200) FORMAT TabSeparated"
    );
    assert!(
        exists_statement("intel", "a b").is_err() && drop_statement("a b", "ioc", TOKEN).is_err() && rename_statement("intel", "a b", TOKEN).is_err()
    );
    assert!(legacy_count_statement("intel", "a b", CUTOFF).is_err() && staging_count_statement("a b", "ioc", TOKEN, CUTOFF).is_err());
    Ok(())
}


#[test]
fn insert_statement_golden() -> TestResult {
    assert_eq!(insert_statement("intel", "ioc")?, "INSERT INTO `intel`.`ioc_v2` FORMAT JSONEachRow");
    Ok(())
}


#[test]
fn identifiers_are_validated() -> TestResult {
    let too_long = "a".repeat(MAX_NAME_BYTES + 1);
    let bad = ["", "1abc", "a`b", "a b", "a;drop", "caf\u{e9}", too_long.as_str()];
    assert!(bad.iter().all(|name| matches!(quote_identifier(name), Err(StoreError::Identifier(_)))));
    assert_eq!(quote_identifier("_ok9")?, "`_ok9`");
    assert!(quote_identifier(&"a".repeat(MAX_NAME_BYTES)).is_ok());
    assert!(table_ddl("db", "bad name").is_err());
    assert!(table_ddl("bad name", "t").is_err());
    assert!(dictionary_ddl("db", "bad name", "d", "u", PORT).is_err());
    assert!(dictionary_ddl("db", "t", "bad name", "u", PORT).is_err());
    assert!(["", "a' b", "x`y", "-x", "a;b", "u\\"]
        .iter()
        .all(|user| dictionary_ddl("db", "t", "d", user, PORT).is_err()));
    assert!(dictionary_ddl("bad name", "t", "d", "u", PORT).is_err());
    assert!(insert_statement("db", "x`").is_err());
    assert_eq!(StoreError::Identifier("x".to_owned()).to_string(), "invalid identifier `x`");
    Ok(())
}


#[test]
fn row_carries_source_dates_and_expiry() -> TestResult {
    let plan = insert_plan(&[ioc("evil.example", Some(LATER), source("feed"))], &settings(), NOW);
    assert_eq!((plan.batches.len(), plan.rows), (1, 1));
    let row: Value = serde_json::from_str(first_body(&plan).trim_end())?;
    let expected = json!({
        "tenant": "acme",
        "ioc_type": "domain",
        "value": "evil.example",
        "feed": "feed",
        "feed_version": "v1",
        "confidence": CONFIDENCE,
        "tlp": "amber",
        "first_seen": SEEN.unix_timestamp(),
        "last_seen": SEEN.unix_timestamp(),
        "expires_at": LATER.unix_timestamp(),
        "version": NOW.unix_timestamp(),
        "checked": 1,
    });
    assert_eq!(row, expected);
    Ok(())
}


#[test]
fn ttl_falls_back_to_feed_then_default() -> TestResult {
    let config = settings();
    assert_eq!(
        expiry_epoch(&ioc("a", None, source("short")), "short", &config),
        SEEN.unix_timestamp() + i64::from(FEED_TTL)
    );
    assert_eq!(
        expiry_epoch(&ioc("a", None, source("other")), "other", &config),
        SEEN.unix_timestamp() + i64::from(DEFAULT_TTL_SECONDS)
    );
    assert_eq!(
        expiry_epoch(&ioc("a", None, vec![]), "", &config),
        SEEN.unix_timestamp() + i64::from(DEFAULT_TTL_SECONDS)
    );
    let late = Ioc {
        last_seen: END_OF_TIME,
        ..ioc("a", None, source("other"))
    };
    assert_eq!(expiry_epoch(&late, "other", &config), i64::MAX);
    Ok(())
}


#[test]
fn past_expiry_and_unsourced_are_dropped() -> TestResult {
    let kept = ioc("kept.example", None, source("feed"));
    let iocs = [
        ioc("old.example", Some(NOW), source("feed")),
        ioc("short.example", None, source("short")),
        ioc("nosource.example", Some(LATER), vec![]),
        kept.clone(),
    ];
    let plan = insert_plan(&iocs, &settings(), NOW);
    assert_eq!((plan.expired, plan.unsourced, plan.oversized, plan.rows), (EXPIRED_COUNT, 1, 0, 1));
    let clean = insert_plan(&[kept], &settings(), NOW);
    assert_eq!((clean.expired, clean.rows), (0, 1));
    Ok(())
}


#[test]
fn batches_split_at_the_row_bound() -> TestResult {
    let mut plan = InsertPlan::default();
    (0..=MAX_ROWS_PER_BATCH).for_each(|_| push_line(&mut plan, "{}"));
    let sizes: Vec<usize> = plan.batches.iter().map(|batch| batch.rows).collect();
    assert_eq!(sizes, vec![MAX_ROWS_PER_BATCH, 1]);
    assert_eq!(plan.rows, MAX_ROWS_PER_BATCH + 1);
    Ok(())
}


#[test]
fn batches_split_at_the_byte_bound_and_oversized_is_dropped() -> TestResult {
    let mut plan = InsertPlan::default();
    let half = "x".repeat(MAX_BATCH_BYTES / HALF - 1);
    push_line(&mut plan, &half);
    push_line(&mut plan, &half);
    assert_eq!(plan.batches.len(), 1);
    push_line(&mut plan, "y");
    assert_eq!(plan.batches.len(), HALF);
    assert!(plan.batches.iter().all(|batch| batch.body.len() <= MAX_BATCH_BYTES));
    push_line(&mut plan, &"z".repeat(MAX_BATCH_BYTES));
    assert_eq!((plan.oversized, plan.rows), (1, ROWS_KEPT));
    Ok(())
}


#[test]
fn quotes_and_backticks_round_trip_as_json() -> TestResult {
    let nasty = "a'b\"c`d\\e\nf";
    assert_eq!(insert_plan(&[ioc(nasty, None, source("feed"))], &settings(), NOW).not_canonical, 1);
    let plan = insert_plan(&[ioc("good.example", None, source("fe`ed'"))], &settings(), NOW);
    let body = first_body(&plan);
    assert_eq!(body.matches('\n').count(), 1);
    let row: Value = serde_json::from_str(body.trim_end())?;
    assert_eq!(row.get("value"), Some(&json!("good.example")));
    assert_eq!(row.get("feed"), Some(&json!("fe`ed'")));
    Ok(())
}


#[test]
fn a_canonical_value_that_json_escapes_round_trips() -> TestResult {
    let canonical = canonicalise(IocType::Url, "foo://h/a\\b\"c'd`e")?;
    let row_ioc = Ioc {
        ioc_type: IocType::Url,
        value: canonical.value.clone(),
        ..ioc("x", None, source("feed"))
    };
    let plan = insert_plan(&[row_ioc], &settings(), NOW);
    assert_eq!(plan.not_canonical, 0);
    let body = first_body(&plan);
    assert_eq!(body.matches('\n').count(), 1);
    let row: Value = serde_json::from_str(body.trim_end())?;
    assert_eq!(row.get("value"), Some(&json!(canonical.value)));
    Ok(())
}


#[test]
fn epochs_are_clamped() -> TestResult {
    assert_eq!((epoch_u32(-NEGATIVE), epoch_u32(1), epoch_u32(i64::MAX)), (0, 1, u32::MAX));
    Ok(())
}


#[test]
fn settings_collect_feed_ttls() -> TestResult {
    let feed = |name: &str, ttl: Option<u32>| FeedConfig {
        name: name.to_owned(),
        format: FeedFormat::Crowdsec,
        path: name.into(),
        version: None,
        mapping: Mapping::default(),
        default_confidence: CONFIDENCE,
        tlp: Tlp::Amber,
        ttl_seconds: ttl,
        taxii: None,
    };
    let built = settings_for("acme", &[feed("a", Some(1)), feed("b", None)]);
    assert_eq!(built.feed_ttl_seconds, BTreeMap::from([("a".to_owned(), 1)]));
    assert_eq!((built.tenant.as_str(), built.fallback_ttl_seconds), ("acme", DEFAULT_TTL_SECONDS));
    Ok(())
}


#[test]
fn the_tlp_is_written_for_each_value() -> TestResult {
    let names = [
        (Tlp::Clear, "clear"),
        (Tlp::Green, "green"),
        (Tlp::Amber, "amber"),
        (Tlp::AmberStrict, "amber_strict"),
        (Tlp::Red, "red"),
    ];
    names.iter().try_for_each(|(tlp, name)| -> TestResult {
        let marked = Ioc {
            tlp: *tlp,
            ..ioc("x.example", Some(LATER), source("feed"))
        };
        let plan = insert_plan(&[marked], &settings(), NOW);
        let row: Value = serde_json::from_str(first_body(&plan).trim_end())?;
        assert_eq!(row.get("tlp").and_then(Value::as_str), Some(*name));
        Ok(())
    })
}


#[test]
fn checked_column_golden() -> TestResult {
    assert_eq!(
        checked_column_ddl("intel", "ioc")?,
        "ALTER TABLE `intel`.`ioc` ADD COLUMN IF NOT EXISTS `checked` UInt8 DEFAULT 0"
    );
    assert!(checked_column_ddl("a b", "ioc").is_err());
    Ok(())
}


#[test]
fn tlp_column_and_read_statement_golden() -> TestResult {
    assert_eq!(
        tlp_column_ddl("intel", "ioc")?,
        "ALTER TABLE `intel`.`ioc` ADD COLUMN IF NOT EXISTS `tlp` LowCardinality(String) DEFAULT 'red'"
    );
    let expected = format!(
        "SELECT s.`ioc_type` AS `ioc_type`, s.`value` AS `value`, {} \
        FROM `intel`.`ioc_v2` AS s FINAL WHERE s.`tenant` = {{tenant:String}} AND s.`ioc_type` IN ('domain', 'ipv4', 'ipv6', 'cidr') \
        AND s.`expires_at` > toDateTime({{now:UInt32}}) GROUP BY s.`ioc_type`, s.`value` HAVING max(s.checked) = 1 \
        ORDER BY `ioc_type`, `value` LIMIT {{limit:UInt64}} \
        SETTINGS max_rows_to_read = 4000000, max_rows_to_group_by = 250001, max_result_rows = 250001, timeout_overflow_mode = 'throw', timeout_overflow_mode_leaf = 'throw', read_overflow_mode = 'throw', \
        read_overflow_mode_leaf = 'throw', group_by_overflow_mode = 'throw', result_overflow_mode = 'throw', sort_overflow_mode = 'throw', \
        set_overflow_mode = 'throw', distinct_overflow_mode = 'throw', join_overflow_mode = 'throw', transfer_overflow_mode = 'throw', limit = 0, \
        offset = 0, additional_result_filter = '', filter = '', additional_table_filters = {{}}, date_time_output_format = 'simple' \
        FORMAT JSONEachRow",
        merged_expected(false)
    );
    assert_eq!(read_statement("intel", "ioc")?, expected);
    assert!(read_statement("intel", "a;b").is_err());
    assert!(tlp_column_ddl("a b", "ioc").is_err());
    Ok(())
}


#[test]
fn row_of_refuses_a_non_canonical_ioc() -> TestResult {
    let with = |ioc_type: IocType, value: &str| Ioc {
        ioc_type,
        ..ioc(value, None, source("feed"))
    };
    let refused = [
        with(IocType::Ipv6, "::ffff:0:0/97"),
        with(IocType::Domain, "Example.COM"),
        with(IocType::Cidr, "0.0.0.0/0"),
        with(IocType::Ipv4, "not an address"),
        with(IocType::Ipv6, "::ffff:192.0.2.1"),
    ];
    refused
        .iter()
        .for_each(|candidate| assert_eq!(row_of(candidate, Tlp::Amber, &settings(), NOW), vec![RowOutcome::NotCanonical]));
    assert!(matches!(
        row_of(&ioc("good.example", None, source("feed")), Tlp::Amber, &settings(), NOW).as_slice(),
        [RowOutcome::Kept(_)]
    ));
    let mut all = refused.to_vec();
    all.push(ioc("good.example", None, source("feed")));
    let plan = insert_plan(&all, &settings(), NOW);
    assert_eq!((plan.not_canonical, plan.rows), (REFUSED_COUNT, 1));
    Ok(())
}


fn record(value: &str, feed: &str, tlp: Tlp) -> Ioc {
    Ioc {
        tlp,
        ..ioc(value, Some(LATER), source(feed))
    }
}


fn rows_of(plan: &InsertPlan) -> Result<Vec<Value>, serde_json::Error> {
    plan.batches
        .iter()
        .flat_map(|batch| batch.body.lines())
        .map(serde_json::from_str::<Value>)
        .collect()
}


fn field<'a>(row: &'a Value, name: &str) -> Option<&'a str> {
    row.get(name).and_then(Value::as_str)
}


#[test]
fn one_row_per_feed_each_carrying_the_most_restrictive_tlp_of_the_round() -> TestResult {
    let red_first = [record("x.example", "tx", Tlp::Red), record("x.example", "pub", Tlp::Amber)];
    let red_last = [record("x.example", "pub", Tlp::Amber), record("x.example", "tx", Tlp::Red)];
    [red_first, red_last].iter().try_for_each(|records| -> TestResult {
        let plan = insert_plan(records, &settings(), NOW);
        let rows = rows_of(&plan)?;
        assert_eq!(rows.len(), HALF);
        let mut feeds: Vec<_> = rows.iter().filter_map(|row| field(row, "feed")).collect();
        feeds.sort_unstable();
        assert_eq!(feeds, vec!["pub", "tx"]);
        assert!(rows.iter().all(|row| field(row, "tlp") == Some("red")));
        Ok(())
    })
}


#[test]
fn each_row_keeps_its_own_feed_record() -> TestResult {
    let own = Ioc {
        confidence: OWN_CONFIDENCE,
        last_seen: LATER,
        expires_at: None,
        ..ioc("x.example", None, source("short"))
    };
    let other = Ioc {
        confidence: CONFIDENCE,
        ..ioc("x.example", None, source("other"))
    };
    let rows = rows_of(&insert_plan(&[own, other], &settings(), NOW))?;
    let expiry_of = |feed: &str| {
        rows.iter()
            .find(|row| field(row, "feed") == Some(feed))
            .and_then(|row| row.get("expires_at"))
            .and_then(Value::as_i64)
    };
    assert_eq!(expiry_of("short"), Some(LATER.unix_timestamp() + i64::from(FEED_TTL)));
    assert_eq!(expiry_of("other"), Some(SEEN.unix_timestamp() + i64::from(DEFAULT_TTL_SECONDS)));
    let confidence_of = |feed: &str| {
        rows.iter()
            .find(|row| field(row, "feed") == Some(feed))
            .and_then(|row| row.get("confidence"))
            .and_then(Value::as_u64)
    };
    assert_eq!(
        (confidence_of("short"), confidence_of("other")),
        (Some(u64::from(OWN_CONFIDENCE)), Some(u64::from(CONFIDENCE)))
    );
    Ok(())
}


#[test]
fn a_record_with_two_sources_writes_a_row_for_each_and_judges_each_expiry() -> TestResult {
    let both = Ioc {
        sources: vec![
            Source {
                feed: "short".to_owned(),
                version: "a".to_owned(),
            },
            Source {
                feed: "other".to_owned(),
                version: "b".to_owned(),
            },
        ],
        last_seen: SEEN - time::Duration::seconds(i64::from(FEED_TTL) + 1),
        ..ioc("x.example", None, vec![])
    };
    let plan = insert_plan(&[both], &settings(), NOW);
    assert_eq!((plan.rows, plan.expired), (1, 1));
    assert_eq!(
        rows_of(&plan)?.iter().filter_map(|row| field(row, "feed")).collect::<Vec<_>>(),
        vec!["other"]
    );
    Ok(())
}


#[test]
fn the_round_tlp_is_the_maximum_per_value() -> TestResult {
    let tlps = round_tlps(&[
        record("a.example", "f", Tlp::Green),
        record("a.example", "g", Tlp::AmberStrict),
        record("a.example", "h", Tlp::Amber),
        record("b.example", "f", Tlp::Clear),
    ]);
    assert_eq!(tlps.get(&(IocType::Domain, "a.example".to_owned())), Some(&Tlp::AmberStrict));
    assert_eq!(tlps.get(&(IocType::Domain, "b.example".to_owned())), Some(&Tlp::Clear));
    Ok(())
}


#[test]
fn a_partly_stored_load_never_holds_a_row_less_restrictive_than_the_round() -> TestResult {
    let records: Vec<Ioc> = (0..=MAX_ROWS_PER_BATCH)
        .map(|i| {
            record(
                "x.example",
                &format!("feed{i}"),
                if i == MAX_ROWS_PER_BATCH { Tlp::Red } else { Tlp::Clear },
            )
        })
        .collect();
    let plan = insert_plan(&records, &settings(), NOW);
    assert!(plan.batches.len() > 1);
    let first = plan.batches.first().ok_or("no batch")?;
    assert!(first.body.lines().all(|line| line.contains("\"tlp\":\"red\"")));
    Ok(())
}


#[test]
fn the_writer_names_the_reader_and_the_dictionary_through_one_table_derivation() -> TestResult {
    let source = ioc_table("d", "t")?;
    [
        read_statement("d", "t")?,
        dictionary_ddl("d", "t", "dict", "u", PORT)?,
        insert_statement("d", "t")?,
    ]
    .iter()
    .for_each(|text| assert!(text.contains(&source) && !text.contains("`d`.`t`"), "{text}"));
    Ok(())
}


#[test]
fn every_ioc_read_pins_the_scan_and_group_bounds() -> TestResult {
    [
        read_statement("d", "t")?,
        intel_feeds::store::count_statement("d", "t")?,
        intel_feeds::store::top_statement("d", "t")?,
        intel_feeds::store::bytes_statement("d", "t")?,
    ]
    .iter()
    .try_for_each(|text| -> TestResult {
        assert!(
            text.contains("SETTINGS max_rows_to_read = 4000000, max_rows_to_group_by = 250001, max_result_rows = "),
            "{text}"
        );
        assert!(
            text.contains("read_overflow_mode = 'throw'") && text.contains("group_by_overflow_mode = 'throw'"),
            "{text}"
        );
        Ok(())
    })
}


#[test]
fn the_keys_statement_pins_the_scan_but_never_the_streaming_group_cap() -> TestResult {
    let text = intel_feeds::store::keys_statement("d", "t")?;
    assert!(text.contains("SETTINGS max_rows_to_read = 4000000, max_result_rows = 250001, "), "{text}");
    assert!(!text.contains("max_rows_to_group_by"), "{text}");
    assert!(text.contains("group_by_overflow_mode = 'throw'"), "{text}");
    Ok(())
}


#[test]
fn every_reset_and_mode_of_the_http_reads_is_in_the_dictionary_source() -> TestResult {
    let ddl = dictionary_ddl("intel", "ioc", "ioc_ip", "ostyr_dict", PORT)?;
    OVERFLOW_MODES
        .iter()
        .for_each(|name| assert!(ddl.contains(&format!("{name} = \\'throw\\'")), "{name}"));
    RESET_SETTINGS
        .iter()
        .for_each(|(name, value)| assert!(ddl.contains(&format!("{name} = {}", value.replace('\'', "\\'"))), "{name}"));
    Ok(())
}
