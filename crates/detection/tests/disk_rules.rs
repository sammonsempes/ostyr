//! The rules on failing and worn disks and on arrays that miss one, as compose ships them, on lines that a real agent wrote.
#![cfg(unix)]

#[path = "first_rules/types.rs"]
mod types;


use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeMap;
use stream_correlation::engine::step_received;
use stream_correlation::level::Level;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{Seen, TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


/// The program that decides whether a repeat opens an alert or is counted in the one before.
const STORE_FOLD: &str = include_str!("../../alerts/migrations/011_alert_agent_share.sql");


const DISK_SOURCE: &str = include_str!("../../agent-linux/src/disk_health.rs");


const ARRAY_SOURCE: &str = include_str!("../../agent-linux/src/raid.rs");


/// Lines of the spool of a real agent, from the labs of R01AY2 and R01AY2B, one of each kind that was seen.
const AGENT_LINES: &str = include_str!("fixtures/disks.jsonl");


const RULES_OLD_LINE: &str = include_str!("fixtures/agent-health.jsonl");


const START_MS: i64 = 1_798_365_600_000;


const NANOS_PER_MS: i128 = 1_000_000;


const SECOND_MS: i64 = 1_000;


const TEN_MINUTES_MS: i64 = 600_000;


const DAY_MS: i64 = 86_400_000;


/// A first line stored 14 s after it was written and the next one 4 s after, a day later: the commits are less than a day apart.
const SECOND_DAY_COMMIT_MS: i64 = 86_390_000;


const DAYS: usize = 3;


const PAIR: usize = 2;


const FAILING: &str = "disk-failing-seen";


const WORN: &str = "disk-worn-seen";


/// The level of each rule: only the first one is sent.
const LEVELS: [(&str, Level); PAIR] = [(FAILING, Level::High), (WORN, Level::Medium)];


const RULES_OLD: &str = "suricata-rules-old-seen";


/// Each word of the agent, a sentence that goes with it, and the only rule that tells it.
const WORDS: [(&str, &str, Option<&str>); 11] = [
    ("disk_failing", "disk /dev/sda is failing", Some(FAILING)),
    ("raid_degraded", "array md0 runs with 1 disk missing", Some(FAILING)),
    ("raid_degraded", "array md0 runs with 2 disks missing", Some(FAILING)),
    ("raid_degraded", "array md0 has lost a disk it cannot work without", Some(FAILING)),
    ("raid_degraded", "array md0 is not running", Some(FAILING)),
    ("disk_worn", "disk /dev/sda shows wear or past errors", Some(WORN)),
    ("disk_unread", "disk /dev/sda cannot be read", None),
    ("disk_healthy", "disk /dev/sda is healthy", None),
    (
        "disks_not_read",
        "the disks of this machine are not read: smartctl is not installed or not trusted",
        None,
    ),
    ("raid_healthy", "array md0 has all its disks again", None),
    ("raid_unread", "array md0 cannot be read", None),
];


/// Datasets of texts that a user or a container writes, and those of the agent on something else.
const OTHER_DATASETS: [&str; 6] = [
    "docker.log",
    "journald.journal",
    "journald.syslog",
    "network.syslog",
    "ostyr.agent.disks",
    "ostyr.sensor",
];


fn parsed(rules: &str) -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), rules.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


fn with(mut event: Value, pointer: &str, value: &str) -> Result<Value, TestError> {
    *event.pointer_mut(pointer).ok_or_else(|| format!("the line has no {pointer}"))? = json!(value);
    Ok(event)
}


/// The first line that a real agent wrote with this word.
fn line_with(lines: &str, action: &str) -> Result<Value, TestError> {
    lines
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .find(|event| event.pointer("/event/action") == Some(&json!(action)))
        .ok_or_else(|| format!("no line of the agent says {action}").into())
}


/// A line about a disk or an array of a machine: one shape for every word, so those never captured are given to a captured line.
fn line(action: &str, message: &str, host: &str) -> Result<Value, TestError> {
    let real = line_with(AGENT_LINES, "disk_failing")?;
    with(with(with(real, "/event/action", action)?, "/message", message)?, "/host/name", host)
}


fn missing(count: &str) -> Result<Value, TestError> {
    line("raid_degraded", &format!("array md0 runs with {count} missing"), "nas01")
}


/// Every alert of the shipped file, or of a changed copy, each with the moment its event was committed.
fn raised(rules: &RuleSet, events: &[Seen]) -> Result<Vec<(i64, Alert)>, TestError> {
    let mut state = State::default();
    events.iter().enumerate().try_fold(Vec::new(), |mut alerts, (i, (after_ms, event))| {
        let at_ms = START_MS + after_ms;
        let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * NANOS_PER_MS)?.format(&Rfc3339)?;
        let dated = with(event.clone(), "/@timestamp", &time)?;
        let found = step_received(&mut state, rules, &format!("e{i}"), Some(at_ms), &dated);
        alerts.extend(found.into_iter().map(|alert| (at_ms, alert)));
        Ok(alerts)
    })
}


/// The alerts as the store opens them, by its own clock: the rule and the number of lines counted in each.
fn stored(rules: &RuleSet, events: &[Seen]) -> Result<Vec<(String, usize)>, TestError> {
    let mut open: BTreeMap<(String, String), (usize, i64)> = BTreeMap::new();
    raised(rules, events)?
        .into_iter()
        .try_fold(Vec::new(), |mut kept: Vec<(String, usize)>, (committed_ms, alert)| {
            let fold = alert.dedupe.ok_or("a rule on the disks does not fold")?;
            let key = (alert.rule_id.clone(), fold.key);
            let position = open.get(&key).filter(|(_, until)| *until > committed_ms).map(|(found, _)| *found);
            if let Some((_, hits)) = position.and_then(|found| kept.get_mut(found)) {
                *hits += 1;
            } else {
                open.insert(key, (kept.len(), committed_ms + fold.window_ms));
                kept.push((alert.rule_id, 1));
            }
            Ok(kept)
        })
}


fn opened(rule: &str, hits: &[usize]) -> Vec<(String, usize)> {
    hits.iter().map(|count| (rule.to_owned(), *count)).collect()
}


#[test]
fn each_word_of_the_agent_is_told_by_one_rule_or_by_none() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    WORDS.into_iter().try_for_each(|(word, message, expected)| -> TestResult {
        let found = raised(&rules, &[(0, line(word, message, "nas01")?)])?;
        let told: Vec<(&str, Level)> = found.iter().map(|(_, alert)| (alert.rule_id.as_str(), alert.level)).collect();
        let wanted: Vec<(&str, Level)> = LEVELS.into_iter().filter(|(rule, _)| expected == Some(*rule)).collect();
        assert_eq!(told, wanted, "{message}");
        found.iter().for_each(|(_, alert)| {
            let shown: BTreeMap<&str, &str> = alert.group.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
            assert_eq!((shown.get("host.name"), shown.get("message")), (Some(&"nas01"), Some(&message)));
        });
        Ok(())
    })
}


/// A sentence of the agent as its source writes it, with the names and numbers put back as places.
fn as_written(message: &str) -> String {
    message
        .replace("/dev/sda", "{name}")
        .replace("md0", "{name}")
        .replace("2 disks", "{count} disks")
}


#[test]
fn the_words_and_the_sentences_are_those_of_the_agent() -> TestResult {
    let source = [DISK_SOURCE, ARRAY_SOURCE].concat();
    WORDS.into_iter().for_each(|(word, message, _)| {
        assert!(source.contains(&format!("\"{word}\"")), "the agent no longer says {word}");
        assert!(
            source.contains(&format!("\"{}\"", as_written(message))),
            "the agent no longer writes {message}"
        );
    });
    let captured: Vec<Value> = AGENT_LINES.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    captured.iter().for_each(|event| {
        let part = |pointer: &str| event.pointer(pointer).and_then(Value::as_str);
        let known = |(word, message, _): &(&str, &str, _)| part("/event/action") == Some(word) && part("/message") == Some(message);
        assert!(WORDS.iter().any(known), "{event}");
        assert_eq!(part("/event/dataset"), Some("ostyr.disks"));
    });
    assert!(ARRAY_SOURCE.contains("RAID_DATASET: &str = \"ostyr.disks\""));
    Ok(())
}


#[test]
fn the_same_words_from_anything_but_the_disks_of_the_agent_say_nothing() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let words = WORDS.into_iter().flat_map(|word| OTHER_DATASETS.map(|dataset| (word, dataset)));
    words.into_iter().try_for_each(|((word, message, _), dataset)| -> TestResult {
        let event = with(line(word, message, "nas01")?, "/event/dataset", dataset)?;
        assert!(raised(&rules, &[(0, event)])?.is_empty(), "{word} in {dataset}");
        Ok(())
    })
}


#[test]
fn a_disk_that_fails_for_three_days_is_told_each_day() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let days = (0..).map(|day: i64| day * DAY_MS).take(DAYS);
    let events: Vec<Seen> = days.map(|after| Ok((after, missing("1 disk")?))).collect::<Result<_, TestError>>()?;
    assert_eq!(stored(&rules, &events)?, opened(FAILING, &[1, 1, 1]));
    Ok(())
}


#[test]
fn a_line_said_again_after_a_restart_of_the_agent_is_a_count() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let events = [(0, missing("1 disk")?), (TEN_MINUTES_MS, missing("1 disk")?)];
    assert_eq!(stored(&rules, &events)?, opened(FAILING, &[PAIR]));
    Ok(())
}


#[test]
fn two_disks_two_machines_and_an_array_that_loses_one_more_are_told_apart() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let others = [
        line("raid_degraded", "array md1 runs with 1 disk missing", "nas01")?,
        line("raid_degraded", "array md0 runs with 1 disk missing", "nas02")?,
        missing("2 disks")?,
    ];
    others.into_iter().try_for_each(|other| -> TestResult {
        let events = [(0, missing("1 disk")?), (SECOND_MS, other)];
        assert_eq!(stored(&rules, &events)?, opened(FAILING, &[1, 1]), "{events:?}");
        Ok(())
    })
}


/// The store counts by the time between two commits, and a line takes from 3 to 14 s to be one.
#[test]
fn a_line_of_the_next_day_committed_a_little_early_opens_an_alert() -> TestResult {
    assert!(STORE_FOLD.contains("existing.opened_micros + existing.window_micros > now_micros"));
    assert!(STORE_FOLD.contains("clock_timestamp()"));
    let rules = parsed(SHIPPED_RULES)?;
    let whole_day = parsed(&SHIPPED_RULES.replace("window_seconds: 82800", "window_seconds: 86400"))?;
    let daily = [
        (FAILING, line("disk_failing", "disk /dev/sda is failing", "nas01")?),
        (FAILING, missing("1 disk")?),
        (RULES_OLD, line_with(RULES_OLD_LINE, "rules_old")?),
    ];
    daily.into_iter().try_for_each(|(rule, event)| -> TestResult {
        let events = [(0, event.clone()), (SECOND_DAY_COMMIT_MS, event)];
        assert_eq!(stored(&rules, &events)?, opened(rule, &[1, 1]));
        assert_eq!(
            stored(&whole_day, &events)?,
            opened(rule, &[PAIR]),
            "a fold of a whole day loses this day"
        );
        Ok(())
    })
}
