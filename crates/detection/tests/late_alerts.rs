#[path = "entity_text/types.rs"]
mod types;


use alerts::store::{check_dedupe, MAX_ALERTS_PER_INSERT, MAX_SUMMARY_BYTES};
use alerts::types::RowFuture;
use core_pg::scope::TenantScope;
use detection::model::{AlertRecord, HOST_FIELD, MAX_FIELD_CHARS, MAX_GROUP_FIELDS};
use detection::pg::{agent_key, alert_of, commit_with, dedupe_input, dedupe_input_at, late_key};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::error::Error;
use std::sync::{Arc, Mutex};
use stream_correlation::dedupe::{dedupe_spec, DedupeRule};
use stream_correlation::level::Level;
use tokio::runtime::Builder;
use types::TestResult;


/// In 2096, so a read of the real clock in place of the commit's gives another answer.
const COMMIT_MS: i64 = 4_000_000_000_000;


const MICROS: u64 = 1000;


const COMMIT_MICROS: u64 = COMMIT_MS as u64 * MICROS;


const LAST_MICRO: u64 = 999;


const EDGE_MS: i64 = 60_000;


const EDGE_SECONDS: i64 = 60;


const TWO_MINUTES_MS: i64 = 120_000;


const NINETY_MINUTES_MS: i64 = 5_400_000;


const NINETY_MINUTES_SECONDS: i64 = 5400;


const HOUR_MS: i64 = 3_600_000;


const VICTIM: &str = "victim";


const CONTAINER: &str = "c0ffee";


const FAR_FUTURE_MS: i64 = i64::MAX;


/// SHA-256 over the length-prefixed `victim` and `c0ffee`, computed apart, as the next two.
const ENGINE_KEY: &str = "b332196b0dc6bb1b01f1abdaaa89c65783227d57fde225163e7e407e4e7dfc58";


/// SHA-256 over eight bytes 0xff, then the length-prefixed engine key.
const LATE_KEY: &str = "744e638253dc8e3b632fd83351d20d7faa05a7fb657cc508916efe3f7ce22a26";


/// SHA-256 over seven bytes 0xff and one 0xfe, then the length-prefixed `pc01` and engine key.
const AGENT_KEY: &str = "fc5182f447095a1f682975d85b41fb34117f6b1b6c12f96539bf4763c4beb3fe";


fn rule() -> DedupeRule {
    DedupeRule {
        key: vec![HOST_FIELD.to_owned(), "container.id".to_owned()],
        window_ms: HOUR_MS,
    }
}


/// One alert as the engine gives it: the dedupe comes from `dedupe_spec` over the event's own fields.
fn shell(id: &str, host: &str, container: &str, last_ms: i64) -> AlertRecord {
    let event = json!({"host": {"name": host}, "container": {"id": container}});
    AlertRecord {
        id: id.to_owned(),
        tenant: "a".to_owned(),
        rule_id: "container-shell-seen".to_owned(),
        rule_title: "Shell".to_owned(),
        level: Level::Low,
        group: [(HOST_FIELD.to_owned(), host.to_owned())].into_iter().collect(),
        first_ms: last_ms,
        last_ms,
        event_ids: vec![id.to_owned()],
        dedupe: Some(dedupe_spec(&rule(), &event)),
        agent_id: None,
        subject: Default::default(),
    }
}


fn aged(id: &str, delay_ms: i64) -> AlertRecord {
    shell(id, VICTIM, CONTAINER, COMMIT_MS - delay_ms)
}


/// The items `commit_with` sends to the store, one list per statement.
fn sent(records: &[AlertRecord], created_micros: u64) -> Result<Vec<Vec<Value>>, Box<dyn Error>> {
    let calls: Arc<Mutex<Vec<String>>> = Arc::default();
    let shared = Arc::clone(&calls);
    let exec = move |_scope: TenantScope, _sql: &'static str, params: Vec<String>| -> RowFuture<'static> {
        if let Ok(mut held) = shared.lock() {
            held.extend(params.first().cloned());
        }
        Box::pin(async { Ok(vec![vec!["0".to_owned(), "0".to_owned(), "0".to_owned()]]) })
    };
    let runtime = Builder::new_current_thread().enable_all().build()?;
    commit_with(&runtime, &exec, "a", records, created_micros)?;
    let texts = calls.lock().map_err(|_| "poisoned")?.clone();
    Ok(texts.iter().map(|text| serde_json::from_str(text)).collect::<Result<_, _>>()?)
}


fn sent_keys(records: &[AlertRecord], created_micros: u64) -> Result<Vec<Option<String>>, Box<dyn Error>> {
    Ok(sent(records, created_micros)?
        .iter()
        .flatten()
        .map(|item| item.get("dedupe_key").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn one_key(record: AlertRecord) -> Result<String, Box<dyn Error>> {
    Ok(sent_keys(&[record], COMMIT_MICROS)?
        .into_iter()
        .flatten()
        .next()
        .ok_or("the record was sent without a key")?)
}


fn engine_key(record: &AlertRecord) -> Result<String, Box<dyn Error>> {
    Ok(record.dedupe.as_ref().ok_or("no dedupe")?.key.clone())
}


fn delay_of(last_ms: i64) -> Result<Value, Box<dyn Error>> {
    delay_in(shell("e", VICTIM, CONTAINER, last_ms))
}


fn delay_in(record: AlertRecord) -> Result<Value, Box<dyn Error>> {
    let items = sent(&[record], COMMIT_MICROS)?;
    let text = items
        .iter()
        .flatten()
        .find_map(|item| item.pointer("/alert/summary"))
        .and_then(Value::as_str)
        .ok_or("no summary was sent")?;
    let summary: Value = serde_json::from_str(text)?;
    Ok(summary.get("delay_seconds").ok_or("the summary names no delay")?.clone())
}


#[test]
fn a_late_record_never_shares_the_key_of_one_on_time_and_late_ones_share_theirs() -> TestResult {
    let keys = sent_keys(&[aged("e1", 0), aged("e2", NINETY_MINUTES_MS), aged("e3", HOUR_MS)], COMMIT_MICROS)?;
    let (live, late, later) = (keys.first(), keys.get(1), keys.last());
    assert_ne!(live, late);
    assert_eq!(late, later);
    assert!(keys.iter().all(Option::is_some));
    Ok(())
}


#[test]
fn two_hosts_never_share_a_late_key() -> TestResult {
    let late_ms = COMMIT_MS - HOUR_MS;
    assert_ne!(
        one_key(shell("e1", VICTIM, CONTAINER, late_ms))?,
        one_key(shell("e2", "other", CONTAINER, late_ms))?
    );
    Ok(())
}


#[test]
fn a_record_on_time_keeps_the_engine_key_and_window() -> TestResult {
    let record = aged("e1", 0);
    let input = dedupe_input_at(&record, COMMIT_MICROS).ok_or("no input")?;
    assert_eq!(input.key, engine_key(&record)?);
    assert_eq!(one_key(record.clone())?, engine_key(&record)?);
    assert_eq!(Some(input), dedupe_input(&record));
    Ok(())
}


#[test]
fn a_late_key_passes_the_store_check_with_the_same_window() -> TestResult {
    let input = dedupe_input_at(&aged("e1", HOUR_MS), COMMIT_MICROS).ok_or("no input")?;
    assert!(check_dedupe(&input).is_ok());
    assert_eq!(input.window_ms, HOUR_MS);
    Ok(())
}


#[test]
fn sixty_seconds_is_on_time_and_one_millisecond_more_is_late() -> TestResult {
    let (edge, over) = (aged("e1", EDGE_MS), aged("e2", EDGE_MS + 1));
    assert_eq!(one_key(edge.clone())?, engine_key(&edge)?);
    assert_ne!(one_key(over.clone())?, engine_key(&over)?);
    assert_eq!(
        sent_keys(std::slice::from_ref(&edge), COMMIT_MICROS + LAST_MICRO)?,
        [Some(engine_key(&edge)?)]
    );
    assert_eq!(delay_of(COMMIT_MS - EDGE_MS)?, Value::Null);
    assert_eq!(delay_of(COMMIT_MS - EDGE_MS - 1)?, json!(EDGE_SECONDS));
    Ok(())
}


#[test]
fn the_newest_hit_decides_the_delay_of_an_alert_over_several_events() -> TestResult {
    let record = AlertRecord {
        first_ms: COMMIT_MS - TWO_MINUTES_MS,
        ..aged("e1", 0)
    };
    assert_eq!(delay_in(record.clone())?, Value::Null);
    assert_eq!(one_key(record.clone())?, engine_key(&record)?);
    Ok(())
}


#[test]
fn a_future_event_and_the_extreme_times_neither_overflow_nor_hide() -> TestResult {
    let (future, last, first) = (
        aged("e1", -NINETY_MINUTES_MS),
        shell("e2", VICTIM, CONTAINER, FAR_FUTURE_MS),
        shell("e3", VICTIM, CONTAINER, i64::MIN),
    );
    assert_eq!(one_key(future.clone())?, engine_key(&future)?);
    assert_eq!(one_key(last.clone())?, engine_key(&last)?);
    assert_eq!(one_key(first)?, one_key(aged("e4", HOUR_MS))?);
    assert!(delay_of(FAR_FUTURE_MS)?.as_i64().is_some_and(i64::is_negative));
    assert!(delay_of(i64::MIN)?.as_i64().is_some_and(i64::is_positive));
    Ok(())
}


#[test]
fn the_summary_gives_a_signed_delay_only_past_a_minute() -> TestResult {
    assert_eq!(delay_of(COMMIT_MS)?, Value::Null);
    assert_eq!(delay_of(COMMIT_MS - NINETY_MINUTES_MS)?, json!(NINETY_MINUTES_SECONDS));
    assert_eq!(delay_of(COMMIT_MS + NINETY_MINUTES_MS)?, json!(-NINETY_MINUTES_SECONDS));
    assert_eq!(delay_of(COMMIT_MS + EDGE_MS)?, Value::Null);
    assert_eq!(delay_of(COMMIT_MS + EDGE_MS + 1)?, json!(-EDGE_SECONDS));
    Ok(())
}


#[test]
fn the_delay_survives_a_group_that_fills_the_summary() -> TestResult {
    let full = AlertRecord {
        group: (0..MAX_GROUP_FIELDS)
            .map(|number| (format!("field{number}"), "x".repeat(MAX_FIELD_CHARS)))
            .collect(),
        ..aged("e1", HOUR_MS)
    };
    let summary = alert_of(&full, COMMIT_MICROS)?.summary;
    assert!(summary.truncated && summary.text.len() <= MAX_SUMMARY_BYTES);
    assert!(summary.text.contains("\"delay_seconds\":3600,"), "{}", summary.text);
    Ok(())
}


#[test]
fn a_late_record_without_a_dedupe_still_has_none() -> TestResult {
    let bare = AlertRecord {
        dedupe: None,
        ..aged("e1", HOUR_MS)
    };
    assert_eq!(sent_keys(&[bare], COMMIT_MICROS)?, [None]);
    Ok(())
}


#[test]
fn an_event_naming_the_late_text_and_a_victims_key_never_takes_the_victims_late_key() -> TestResult {
    let victim = aged("e1", HOUR_MS);
    let forged = shell("e2", "late", &engine_key(&victim)?, COMMIT_MS);
    let keys = sent_keys(&[forged, victim], COMMIT_MICROS)?;
    assert!(keys.iter().all(Option::is_some));
    assert_ne!(keys.first(), keys.last());
    Ok(())
}


#[test]
fn a_retry_that_crossed_the_minute_moves_the_record_to_the_late_key() -> TestResult {
    let record = aged("e1", EDGE_MS);
    let retried = dedupe_input_at(&record, COMMIT_MICROS + MICROS).ok_or("no input")?;
    assert_eq!(one_key(record.clone())?, engine_key(&record)?);
    assert_eq!(retried.key, one_key(aged("e2", HOUR_MS))?);
    assert_eq!(
        alert_of(&record, COMMIT_MICROS)?.id,
        alert_of(&record, COMMIT_MICROS + MICROS)?.id,
        "a stored alert keeps its id, so the store skips it"
    );
    Ok(())
}


#[test]
fn every_statement_of_a_commit_uses_the_same_clock() -> TestResult {
    let batch: Vec<AlertRecord> = (0..=MAX_ALERTS_PER_INSERT)
        .map(|number| aged(&format!("e{number}"), EDGE_MS + 1))
        .collect();
    let statements = sent(&batch, COMMIT_MICROS)?;
    let items: Vec<&Value> = statements.iter().flatten().collect();
    let first = items.first().ok_or("nothing was sent")?;
    assert_eq!((statements.len(), items.len()), (1 + 1, batch.len()));
    let late = dedupe_input_at(&aged("e", HOUR_MS), COMMIT_MICROS).ok_or("no input")?;
    assert_ne!(late.key, engine_key(&aged("e", HOUR_MS))?);
    assert_eq!(first.get("dedupe_key"), Some(&json!(late.key)));
    assert!(items.iter().all(|item| item.get("dedupe_key") == first.get("dedupe_key")));
    assert!(items.iter().all(|item| item.pointer("/alert/created") == Some(&json!(COMMIT_MICROS))));
    Ok(())
}


fn of_agent(agent_id: &str, record: AlertRecord) -> AlertRecord {
    AlertRecord {
        agent_id: Some(agent_id.to_owned()),
        ..record
    }
}


#[test]
fn the_key_of_an_agent_is_its_own_on_time_and_late() -> TestResult {
    let (live, late) = (aged("e1", 0), aged("e2", HOUR_MS));
    let engine = engine_key(&live)?;
    let keys = sent_keys(
        &[
            of_agent("evil", live.clone()),
            of_agent(VICTIM, live.clone()),
            of_agent("evil", late.clone()),
            of_agent(VICTIM, late.clone()),
            live,
            late,
        ],
        COMMIT_MICROS,
    )?;
    let own = agent_key(VICTIM, &engine);
    assert_eq!(keys.get(1), Some(&Some(own.clone())));
    assert_eq!(keys.get(1 + 1 + 1), Some(&Some(late_key(&own))));
    assert_eq!(keys.iter().flatten().collect::<BTreeSet<_>>().len(), keys.len());
    Ok(())
}


/// The digests of the two markers over the same texts never meet, whatever an event or an agent is called.
#[test]
fn the_keys_are_pinned_and_without_an_agent_they_are_those_of_before() -> TestResult {
    let key = engine_key(&aged("e1", 0))?;
    assert_eq!(key, ENGINE_KEY);
    assert_eq!(one_key(aged("e1", 0))?, ENGINE_KEY);
    assert_eq!(one_key(aged("e1", HOUR_MS))?, LATE_KEY);
    assert_eq!(one_key(of_agent("pc01", aged("e1", 0)))?, AGENT_KEY);
    assert_ne!(agent_key("ab", "c"), agent_key("a", "bc"));
    Ok(())
}
