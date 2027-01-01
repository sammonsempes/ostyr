//! The rules on the health of the agent, as compose ships them, on lines that real agents wrote (`fixtures/agent-health.jsonl`).
#![cfg(unix)]

#[path = "first_rules/types.rs"]
mod types;


use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use stream_correlation::engine::step_received;
use stream_correlation::level::Level;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{Seen, TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SOURCE_MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


/// Lines that the agent of R01AU18 wrote in the lab of R01CB7B, as they were in its spool.
const AGENT_LINES: &str = include_str!("fixtures/agent-health.jsonl");


const START_MS: i64 = 1_797_760_800_000;


const NANOS_PER_MS: i128 = 1_000_000;


const SECOND_MS: i64 = 1_000;


const MINUTE_MS: i64 = 60_000;


const HOUR_MS: i64 = 3_600_000;


const DAY_MS: i64 = 86_400_000;


const LINES_OF_AN_HOUR: usize = 60;


const PAIR: usize = 2;


const FIVE: usize = 5;


const TEN: usize = 10;


const TWENTY: usize = 20;


/// A minute and a half: ten lines so far apart take more than ten minutes and less than fifteen.
const SPARSE_MS: i64 = 90_000;


const THOUSAND: u64 = 1_000;


const TEN_THOUSAND: u64 = 10_000;


const LARGE: u64 = 1_234_567;


const RULES_OLD: &str = "suricata-rules-old-seen";


const BLIND: &str = "probe-blind-seen";


const UNSURE: &str = "probe-unsure-seen";


const LOSES: &str = "probe-loses-seen";


const LOSES_WATCHED: &str = "probe-loses-watched-seen";


const SOURCE: &str = "source-refused-seen";


const GAP: &str = "source-gap-seen";


const REMOTE_CUT: &str = "remote-addresses-cut-seen";


const REMOTE_IN_CUT: &str = "remote-addresses-in-cut-seen";


/// The words of the agent for a list of contacted addresses that is not complete.
const REMOTE_WORDS: [&str; 3] = ["remote_out_capped", "remote_unconfirmed_capped", "remote_lines_unread"];


/// Every rule that folds for more than an hour: nothing in their keys is chosen by an outsider.
const LONG_FOLDS: [&str; 10] = [
    "ids-alert-high-seen",
    "site-collector-failed-seen",
    RULES_OLD,
    BLIND,
    UNSURE,
    REMOTE_CUT,
    REMOTE_IN_CUT,
    "disks-unread-seen",
    "disk-failing-seen",
    "disk-worn-seen",
];


const PROGRAMS: &str = "ostyr.exec_probe.status";


const FILES: &str = "ostyr.file_probe.status";


const PROBES: [(&str, &str); PAIR] = [(PROGRAMS, "/ostyr/exec_probe"), (FILES, "/ostyr/file_probe")];


const BAD_STATES: [&str; 4] = ["stalled", "unavailable", "not_built", "disabled"];


/// Each count of the programs and the first number that is told.
const PROGRAM_COUNTS: [(&str, u64); 6] = [
    ("limited", THOUSAND),
    ("spool_full", THOUSAND),
    ("kernel_dropped", 1),
    ("refused", 1),
    ("bad_time", 1),
    ("recursion_missed", 1),
];


const FILE_COUNTS: [(&str, u64); 10] = [
    ("limited", TEN_THOUSAND),
    ("kernel_dropped", TEN_THOUSAND),
    ("spool_full", TEN_THOUSAND),
    ("refused", 1),
    ("bad_time", 1),
    ("recursion_missed", 1),
    ("oversized", 1),
    ("decoy_lost", 1),
    ("decoy_ring_dropped", 1),
    ("groups_full", 1),
];


/// `limited` and `spool_full` of the programs in one minute of a flood by a user without rights (R01AU5S).
const FLOODS: [(u64, u64); 4] = [(11_506, 0), (80_032, 41_096), (69_214, 54_236), (70_509, 55_368)];


/// The shipped rules, parsed once: many tests judge thousands of lines with them.
static RULES: LazyLock<Result<RuleSet, String>> = LazyLock::new(|| parsed().map_err(|error| error.to_string()));


fn parsed() -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), SHIPPED_RULES.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


fn rules() -> Result<&'static RuleSet, TestError> {
    RULES.as_ref().map_err(|error| error.as_str().into())
}


/// The alerts the store opens, as the first event of each fold gives them.
fn opened(events: &[Seen]) -> Result<Vec<Alert>, TestError> {
    let shipped = rules()?;
    let mut state = State::default();
    let mut until: BTreeMap<(String, String), i64> = BTreeMap::new();
    events.iter().enumerate().try_fold(Vec::new(), |mut kept, (i, (after_ms, event))| {
        let at_ms = START_MS + after_ms;
        let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * NANOS_PER_MS)?.format(&Rfc3339)?;
        let dated = with(event.clone(), "/@timestamp", json!(time))?;
        step_received(&mut state, shipped, &format!("e{i}"), Some(at_ms), &dated)
            .into_iter()
            .try_for_each(|alert| -> TestResult {
                let fold = alert.dedupe.as_ref().ok_or("a rule on the health of the agent does not fold")?;
                let key = (alert.rule_id.clone(), fold.key.clone());
                if until.get(&key).is_none_or(|end| alert.last_ms >= *end) {
                    until.insert(key, alert.last_ms + fold.window_ms);
                    kept.push(alert);
                }
                Ok(())
            })?;
        Ok(kept)
    })
}


fn told(events: &[Seen]) -> Result<Vec<String>, TestError> {
    Ok(opened(events)?.into_iter().map(|alert| alert.rule_id).collect())
}


fn told_once(event: Value) -> Result<Vec<String>, TestError> {
    told(&[(0, event)])
}


fn every(step_ms: i64, events: impl IntoIterator<Item = Value>) -> Vec<Seen> {
    (0..).map(|i: i64| i * step_ms).zip(events).collect()
}


fn shown<'a>(alert: &'a Alert, field: &str) -> Option<&'a str> {
    alert.group.iter().find(|(name, _)| *name == field).map(|(_, value)| value.as_str())
}


fn text<'a>(event: &'a Value, pointer: &str) -> Option<&'a str> {
    event.pointer(pointer).and_then(Value::as_str)
}


/// The line with another value in a field it already has.
fn with(mut event: Value, pointer: &str, value: Value) -> Result<Value, TestError> {
    *event.pointer_mut(pointer).ok_or_else(|| format!("the line has no {pointer}"))? = value;
    Ok(event)
}


fn agent_lines() -> Result<Vec<Value>, TestError> {
    AGENT_LINES.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


/// The first real line whose field has this value, said by the machine `h1`.
fn line_of(dataset: &str, pointer: &str, value: &str) -> Result<Value, TestError> {
    let found = agent_lines()?
        .into_iter()
        .find(|event| text(event, "/event/dataset") == Some(dataset) && text(event, pointer) == Some(value));
    with(
        found.ok_or_else(|| format!("no line of {dataset} with {value}"))?,
        "/host/name",
        json!("h1"),
    )
}


fn object_of(dataset: &str) -> Result<&'static str, TestError> {
    let found = PROBES.into_iter().find(|(name, _)| *name == dataset).ok_or("not a probe")?;
    Ok(found.1)
}


/// The status line of a probe that works, with every loss at 0.
fn sound(dataset: &str) -> Result<Value, TestError> {
    let object = object_of(dataset)?;
    let line = line_of(dataset, &format!("{object}/state"), "attached")?;
    counts_of(dataset)
        .iter()
        .try_fold(line, |event, (count, _)| with(event, &format!("{object}/{count}"), json!(0)))
}


fn counts_of(dataset: &str) -> &'static [(&'static str, u64)] {
    if dataset == PROGRAMS {
        &PROGRAM_COUNTS
    } else {
        &FILE_COUNTS
    }
}


fn in_state(dataset: &str, state: &str) -> Result<Value, TestError> {
    with(sound(dataset)?, &format!("{}/state", object_of(dataset)?), json!(state))
}


fn losing(dataset: &str, count: &str, number: u64) -> Result<Value, TestError> {
    with(sound(dataset)?, &format!("{}/{count}", object_of(dataset)?), json!(number))
}


fn source(name: &str) -> Result<Value, TestError> {
    let line = line_of("ostyr.agent.source", "/event/action", "source_refused")?;
    with(line, "/ostyr/agent/source/name", json!(name))
}


fn suricata(action: &str) -> Result<Value, TestError> {
    with(
        line_of("ostyr.suricata_rules", "/event/action", "rules_old")?,
        "/event/action",
        json!(action),
    )
}


fn nothing() -> Vec<String> {
    Vec::new()
}


#[test]
fn each_bad_state_of_each_probe_is_told_by_one_rule_only() -> TestResult {
    PROBES.into_iter().try_for_each(|(dataset, _)| -> TestResult {
        BAD_STATES.into_iter().try_for_each(|state| -> TestResult {
            let alerts = opened(&[(0, in_state(dataset, state)?)])?;
            let seen: Vec<(&str, Option<&str>)> = alerts
                .iter()
                .map(|alert| (alert.rule_id.as_str(), shown(alert, "event.dataset")))
                .collect();
            assert_eq!(seen, [(BLIND, Some(dataset))], "{state}");
            Ok(())
        })
    })
}


#[test]
fn the_lines_a_blind_agent_wrote_are_told() -> TestResult {
    [(PROGRAMS, "stalled"), (FILES, "stalled"), (PROGRAMS, "disabled"), (FILES, "disabled")]
        .into_iter()
        .try_for_each(|(dataset, state)| -> TestResult {
            let line = line_of(dataset, &format!("{}/state", object_of(dataset)?), state)?;
            assert_eq!(told_once(line)?, [BLIND], "{dataset} {state}");
            Ok(())
        })
}


#[test]
fn a_probe_that_works_is_not_told_in_an_hour() -> TestResult {
    PROBES.into_iter().try_for_each(|(dataset, _)| -> TestResult {
        let line = sound(dataset)?;
        assert_eq!(told(&every(MINUTE_MS, vec![line; LINES_OF_AN_HOUR]))?, nothing());
        Ok(())
    })
}


/// The start of a healthy agent: `unconfirmed`, then `attached`.
#[test]
fn a_start_is_not_told() -> TestResult {
    PROBES.into_iter().try_for_each(|(dataset, object)| -> TestResult {
        let first = line_of(dataset, &format!("{object}/state"), "unconfirmed")?;
        assert_eq!(told(&every(TEN as i64 * SECOND_MS, [first, sound(dataset)?]))?, nothing());
        Ok(())
    })
}


/// A program or a file may have any name, and another dataset may carry the same fields.
#[test]
fn the_same_words_from_another_source_are_not_told() -> TestResult {
    PROBES.into_iter().try_for_each(|(dataset, _)| -> TestResult {
        let lines = [
            in_state(dataset, "stalled")?,
            losing(dataset, "limited", LARGE)?,
            losing(dataset, "refused", LARGE)?,
        ];
        lines.into_iter().try_for_each(|line| -> TestResult {
            ["ostyr.exec", "ostyr.file", "journald.journal"]
                .into_iter()
                .try_for_each(|other| -> TestResult {
                    let forged = with(line.clone(), "/event/dataset", json!(other))?;
                    assert_eq!(told_once(forged)?, nothing(), "{other}");
                    Ok(())
                })
        })?;
        let unsure = with(in_state(dataset, "unconfirmed")?, "/event/dataset", json!("ostyr.exec"))?;
        assert_eq!(told(&every(MINUTE_MS, vec![unsure; TEN]))?, nothing());
        Ok(())
    })?;
    let watched = with(losing(FILES, "watched_spool_full", LARGE)?, "/event/dataset", json!("ostyr.file"))?;
    assert_eq!(told_once(watched)?, nothing());
    let program = with(line_of("ostyr.exec", "/event/kind", "event")?, "/process/name", json!("stalled"))?;
    assert_eq!(told_once(program)?, nothing());
    let file = with(line_of("ostyr.file", "/event/kind", "event")?, "/file/path", json!("/srv/stalled"))?;
    assert_eq!(told_once(file)?, nothing());
    let elsewhere = with(source("journal")?, "/event/dataset", json!("ostyr.sensor"))?;
    assert_eq!(told_once(elsewhere)?, nothing());
    Ok(())
}


#[test]
fn the_state_of_the_container_names_is_not_the_state_of_the_probe() -> TestResult {
    let line = with(sound(PROGRAMS)?, "/ostyr/exec_probe/cgroup_state", json!("unavailable"))?;
    assert_eq!(told_once(line)?, nothing());
    Ok(())
}


#[test]
fn each_probe_is_told_apart() -> TestResult {
    let both = [in_state(PROGRAMS, "disabled")?, in_state(FILES, "disabled")?];
    assert_eq!(told(&every(0, both))?, [BLIND; PAIR]);
    let later = [in_state(PROGRAMS, "stalled")?, in_state(FILES, "stalled")?];
    assert_eq!(told(&every(MINUTE_MS, later))?, [BLIND; PAIR]);
    let losses = [losing(PROGRAMS, "refused", 1)?, losing(FILES, "refused", 1)?];
    assert_eq!(told(&every(MINUTE_MS, losses))?, [LOSES; PAIR]);
    let elsewhere = with(in_state(FILES, "stalled")?, "/host/name", json!("h2"))?;
    assert_eq!(told(&every(MINUTE_MS, [in_state(FILES, "stalled")?, elsewhere]))?, [BLIND; PAIR]);
    Ok(())
}


#[test]
fn a_lasting_failure_is_told_again_after_a_day_and_a_loss_after_an_hour() -> TestResult {
    [
        (in_state(PROGRAMS, "stalled")?, BLIND, DAY_MS),
        (suricata("rules_old")?, RULES_OLD, DAY_MS - HOUR_MS),
        (losing(PROGRAMS, "refused", 1)?, LOSES, HOUR_MS),
        (losing(FILES, "watched_spool_full", 1)?, LOSES_WATCHED, HOUR_MS),
        (source("journal")?, SOURCE, HOUR_MS),
        (gap("journal")?, GAP, HOUR_MS),
        (remote("remote_out_capped")?, REMOTE_CUT, DAY_MS),
        (remote("remote_in_capped")?, REMOTE_IN_CUT, DAY_MS),
    ]
    .into_iter()
    .try_for_each(|(event, rule, fold_ms)| -> TestResult {
        let twice = |after_ms| told(&[(0, event.clone()), (after_ms, event.clone())]);
        assert_eq!(twice(fold_ms - SECOND_MS)?, [rule]);
        assert_eq!(twice(fold_ms + SECOND_MS)?, [rule; PAIR]);
        Ok(())
    })
}


#[test]
fn ten_doubtful_minutes_of_one_probe_are_told_once_and_nine_are_not() -> TestResult {
    PROBES.into_iter().try_for_each(|(dataset, _)| -> TestResult {
        let line = in_state(dataset, "unconfirmed")?;
        let minutes = |count: usize| told(&every(MINUTE_MS, vec![line.clone(); count]));
        assert_eq!(minutes(TEN - 1)?, nothing());
        assert_eq!(minutes(TEN)?, [UNSURE]);
        assert_eq!(minutes(TWENTY)?, [UNSURE]);
        Ok(())
    })?;
    let mixed = vec![[in_state(PROGRAMS, "unconfirmed")?, in_state(FILES, "unconfirmed")?]; FIVE];
    assert_eq!(told(&every(MINUTE_MS, mixed.into_iter().flatten()))?, nothing());
    let [here, there] = ["h1", "h2"].map(|host| with(in_state(FILES, "unconfirmed")?, "/host/name", json!(host)));
    let machines = vec![[here?, there?]; FIVE];
    assert_eq!(told(&every(MINUTE_MS, machines.into_iter().flatten()))?, nothing());
    Ok(())
}


#[test]
fn doubt_that_lasts_is_told_again_after_a_day() -> TestResult {
    let line = in_state(FILES, "unconfirmed")?;
    let tenth_ms = (TEN as i64 - 1) * MINUTE_MS;
    let again = |after_ms: i64| {
        let first = every(MINUTE_MS, vec![line.clone(); TEN]);
        let second = every(MINUTE_MS, vec![line.clone(); TEN]);
        told(
            &first
                .into_iter()
                .chain(second.into_iter().map(|(ms, event)| (ms + after_ms, event)))
                .collect::<Vec<Seen>>(),
        )
    };
    assert_eq!(tenth_ms / MINUTE_MS + 1, TEN as i64);
    assert_eq!(again(DAY_MS - SECOND_MS)?, [UNSURE]);
    assert_eq!(again(DAY_MS + SECOND_MS)?, [UNSURE; PAIR]);
    Ok(())
}


#[test]
fn each_count_is_told_from_its_own_number_with_the_others_at_zero() -> TestResult {
    PROBES.into_iter().try_for_each(|(dataset, _)| -> TestResult {
        counts_of(dataset).iter().try_for_each(|(count, first)| -> TestResult {
            assert_eq!(told_once(losing(dataset, count, first - 1)?)?, nothing(), "{dataset} {count}");
            [*first, first + 1, first * TEN as u64, LARGE]
                .into_iter()
                .try_for_each(|number| -> TestResult {
                    assert_eq!(told_once(losing(dataset, count, number)?)?, [LOSES], "{dataset} {count} {number}");
                    Ok(())
                })
        })
    })
}


#[test]
fn one_write_of_a_watched_file_that_was_lost_is_told_by_its_own_rule() -> TestResult {
    assert_eq!(told_once(losing(FILES, "watched_spool_full", 0)?)?, nothing());
    [1, PAIR as u64, TEN as u64, LARGE].into_iter().try_for_each(|number| -> TestResult {
        assert_eq!(told_once(losing(FILES, "watched_spool_full", number)?)?, [LOSES_WATCHED], "{number}");
        Ok(())
    })
}


#[test]
fn a_flood_of_programs_is_told_although_the_probe_works() -> TestResult {
    let lines = FLOODS
        .into_iter()
        .map(|(limited, spool_full)| with(losing(PROGRAMS, "limited", limited)?, "/ostyr/exec_probe/spool_full", json!(spool_full)))
        .collect::<Result<Vec<Value>, TestError>>()?;
    assert_eq!(told(&every(MINUTE_MS, lines))?, [LOSES]);
    Ok(())
}


#[test]
fn a_probe_that_goes_blind_in_a_flood_is_told_beside_the_losses() -> TestResult {
    let flood = losing(PROGRAMS, "limited", LARGE)?;
    let blind = with(flood.clone(), "/ostyr/exec_probe/state", json!("stalled"))?;
    assert_eq!(told(&every(MINUTE_MS, [flood, blind]))?, [LOSES, BLIND]);
    Ok(())
}


/// An agent that starts again leaves minutes without a line: ten doubtful ones in a quarter of an hour are enough.
#[test]
fn ten_doubtful_lines_need_not_follow_each_other() -> TestResult {
    let line = in_state(PROGRAMS, "unconfirmed")?;
    assert_eq!(told(&every(SPARSE_MS, vec![line.clone(); TEN]))?, [UNSURE]);
    assert_eq!(told(&every(PAIR as i64 * MINUTE_MS, vec![line; TWENTY]))?, nothing());
    Ok(())
}


fn gap(name: &str) -> Result<Value, TestError> {
    with(source(name)?, "/event/action", json!("source_gap"))
}


fn remote(action: &str) -> Result<Value, TestError> {
    let event = with(source("suricata")?, "/event/dataset", json!("suricata.remote_capped"))?;
    let network = with(event, "/event/category", json!(["network"]))?;
    with(network, "/event/action", json!(action))
}


#[test]
fn each_log_that_lost_lines_is_told_by_its_name_for_each_machine() -> TestResult {
    let elsewhere = with(gap("journal")?, "/host/name", json!("h2"))?;
    let alerts = opened(&every(SECOND_MS, [gap("journal")?, gap("docker")?, gap("journal")?, elsewhere]))?;
    let seen: Vec<[Option<&str>; PAIR]> = alerts
        .iter()
        .map(|alert| ["host.name", "ostyr.agent.source.name"].map(|field| shown(alert, field)))
        .collect();
    assert_eq!(
        seen,
        [[Some("h1"), Some("journal")], [Some("h1"), Some("docker")], [Some("h2"), Some("journal")]]
    );
    assert!(alerts.iter().all(|alert| alert.rule_id == GAP && alert.level == Level::Medium));
    let other = with(gap("journal")?, "/event/dataset", json!("ostyr.agent.disks"))?;
    assert_eq!(told_once(other)?, nothing());
    Ok(())
}


#[test]
fn a_cut_list_of_addresses_is_told_once_a_day_for_each_word() -> TestResult {
    let words = REMOTE_WORDS.into_iter().map(remote).collect::<Result<Vec<Value>, _>>()?;
    let alerts = opened(&every(MINUTE_MS, words.into_iter().chain([remote("remote_out_capped")?])))?;
    let seen: Vec<(&str, Level, Option<&str>)> = alerts
        .iter()
        .map(|alert| (alert.rule_id.as_str(), alert.level, shown(alert, "event.action")))
        .collect();
    assert_eq!(seen, REMOTE_WORDS.map(|word| (REMOTE_CUT, Level::Medium, Some(word))));
    let inbound = opened(&[(0, remote("remote_in_capped")?)])?;
    let found: Vec<(&str, Level)> = inbound.iter().map(|alert| (alert.rule_id.as_str(), alert.level)).collect();
    assert_eq!(found, [(REMOTE_IN_CUT, Level::Low)]);
    REMOTE_WORDS.into_iter().chain(["remote_in_capped"]).try_for_each(|word| -> TestResult {
        let other = with(remote(word)?, "/event/dataset", json!("suricata.remote"))?;
        assert_eq!(told_once(other)?, nothing(), "{word}");
        Ok(())
    })?;
    assert_eq!(told_once(remote("remote_out_cappeds")?)?, nothing());
    Ok(())
}


#[test]
fn each_log_that_waits_is_told_by_its_name_for_each_machine() -> TestResult {
    let elsewhere = with(source("journal")?, "/host/name", json!("h2"))?;
    let alerts = opened(&every(SECOND_MS, [source("journal")?, source("docker")?, source("journal")?, elsewhere]))?;
    let seen: Vec<[Option<&str>; PAIR]> = alerts
        .iter()
        .map(|alert| ["host.name", "ostyr.agent.source.name"].map(|field| shown(alert, field)))
        .collect();
    assert_eq!(
        seen,
        [[Some("h1"), Some("journal")], [Some("h1"), Some("docker")], [Some("h2"), Some("journal")]]
    );
    assert!(alerts.iter().all(|alert| alert.rule_id == SOURCE));
    let unknown = with(source("journal")?, "/event/action", json!("source_ok"))?;
    assert_eq!(told_once(unknown)?, nothing());
    Ok(())
}


#[test]
fn old_rules_or_rules_of_unknown_age_are_told_and_fresh_ones_are_not() -> TestResult {
    ["rules_old", "rules_unknown"].into_iter().try_for_each(|action| -> TestResult {
        assert_eq!(told_once(suricata(action)?)?, [RULES_OLD], "{action}");
        let elsewhere = with(suricata(action)?, "/event/dataset", json!("ostyr.sensor"))?;
        assert_eq!(told_once(elsewhere)?, nothing(), "{action}");
        Ok(())
    })?;
    assert_eq!(told_once(suricata("rules_fresh")?)?, nothing());
    assert_eq!(told_once(suricata("sensor_stopped")?)?, nothing());
    let both = [suricata("rules_old")?, suricata("rules_unknown")?];
    assert_eq!(told(&every(MINUTE_MS, both))?, [RULES_OLD]);
    let elsewhere = with(suricata("rules_old")?, "/host/name", json!("h2"))?;
    assert_eq!(told(&every(MINUTE_MS, [suricata("rules_old")?, elsewhere]))?, [RULES_OLD; PAIR]);
    Ok(())
}


#[test]
fn only_the_rules_named_here_fold_for_more_than_an_hour() -> TestResult {
    let shipped = rules()?;
    let long: Vec<&str> = shipped
        .correlations
        .iter()
        .filter(|rule| rule.dedupe.as_ref().is_some_and(|fold| fold.window_ms > HOUR_MS))
        .map(|rule| rule.id.as_str())
        .collect();
    assert_eq!(long, LONG_FOLDS);
    Ok(())
}


#[test]
fn compose_ships_the_mapping_of_the_code() -> TestResult {
    assert_eq!(SHIPPED_MAPPING, SOURCE_MAPPING);
    Ok(())
}
