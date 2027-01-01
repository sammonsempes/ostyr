//! The rules of the file watch, as compose ships them, on lines that real agents wrote (`fixtures/file-watch.jsonl`).
#![cfg(unix)]

#[path = "first_rules/types.rs"]
mod types;


use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeMap;
use stream_correlation::engine::step_received;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{Seen, TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


/// One line of each kind, from the spools of the labs of R01FM5, R01FM5B, R01FM5C, R01FM5CV and R01CB7.
const AGENT_LINES: &str = include_str!("fixtures/file-watch.jsonl");


/// The program and the path of each record of one `snap refresh` of lxd (R01FM2); process 1 had no name.
const LXD_REFRESH: &str = include_str!("fixtures/lxd-refresh.tsv");


const LXD_NAMES: usize = 28;


const START_MS: i64 = 1_797_760_800_000;


const NANOS_PER_MS: i128 = 1_000_000;


const SECOND_MS: i64 = 1_000;


const CHANGE_FOLD_MS: i64 = 300_000;


const HOUR_MS: i64 = 3_600_000;


const VIM_RECORDS: usize = 6;


const PAIR: usize = 2;


const FILE: &str = "file-changed-seen";


const SERVICE: &str = "service-file-changed-seen";


const CONTAINER: &str = "file-changed-from-container-seen";


const USER: &str = "file-changed-by-user-seen";


const BLIND: &str = "file-watch-blind-seen";


const CUT: &str = "file-records-cut-seen";


const UNCERTAIN: &str = "file-change-uncertain-seen";


const VIM: &str = "/usr/bin/vim";


const SUDOERS: &str = "/etc/sudoers";


/// The words the agent gives an event of the file watch, and the rule of each.
const FILE_WORDS: [(&str, &str); 11] = [
    ("fim_change", FILE),
    ("fim_honeytoken", FILE),
    ("fim_container_host", CONTAINER),
    ("fim_non_root", USER),
    ("fim_uncertain", UNCERTAIN),
    ("fim_blind", BLIND),
    ("fim_line_too_long", BLIND),
    ("fim_line_unreadable", BLIND),
    ("fim_spool_full", BLIND),
    ("fim_file_missed", BLIND),
    ("fim_records_cut", CUT),
];


const SENSOR_WORDS: [&str; 4] = ["sensor_stopped", "sensor_stalled", "sensor_unknown", "sensor_restarted"];


fn rules() -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), SHIPPED_RULES.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


/// Every alert the shipped rules raise on the events, in order.
fn raised(events: &[Seen]) -> Result<Vec<Alert>, TestError> {
    let shipped = rules()?;
    let mut state = State::default();
    events.iter().enumerate().try_fold(Vec::new(), |mut alerts, (i, (after_ms, event))| {
        let at_ms = START_MS + after_ms;
        let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * NANOS_PER_MS)?.format(&Rfc3339)?;
        let dated = with(event.clone(), "/@timestamp", &time)?;
        alerts.extend(step_received(&mut state, &shipped, &format!("e{i}"), Some(at_ms), &dated));
        Ok(alerts)
    })
}


/// The alerts the store opens, as the first event of each fold gives them.
fn opened(events: &[Seen]) -> Result<Vec<Alert>, TestError> {
    let mut until: BTreeMap<(String, String), i64> = BTreeMap::new();
    raised(events)?.into_iter().try_fold(Vec::new(), |mut kept, alert| {
        let fold = alert.dedupe.as_ref().ok_or("a rule of the file watch does not fold")?;
        let key = (alert.rule_id.clone(), fold.key.clone());
        if until.get(&key).is_none_or(|end| alert.last_ms >= *end) {
            until.insert(key, alert.last_ms + fold.window_ms);
            kept.push(alert);
        }
        Ok(kept)
    })
}


fn told(events: &[Seen]) -> Result<Vec<String>, TestError> {
    Ok(opened(events)?.into_iter().map(|alert| alert.rule_id).collect())
}


fn told_once(event: Value) -> Result<Vec<String>, TestError> {
    told(&[(0, event)])
}


/// The events one second apart.
fn each_second(events: impl IntoIterator<Item = Value>) -> Vec<Seen> {
    (0..).map(|i: i64| i * SECOND_MS).zip(events).collect()
}


/// The value of one field in the group of an alert, as the page shows it.
fn shown<'a>(alert: &'a Alert, field: &str) -> Option<&'a str> {
    alert.group.iter().find(|(name, _)| *name == field).map(|(_, value)| value.as_str())
}


fn text<'a>(event: &'a Value, pointer: &str) -> Option<&'a str> {
    event.pointer(pointer).and_then(Value::as_str)
}


fn with(mut event: Value, pointer: &str, value: &str) -> Result<Value, TestError> {
    *event.pointer_mut(pointer).ok_or_else(|| format!("the line has no {pointer}"))? = json!(value);
    Ok(event)
}


fn agent_lines() -> Result<Vec<Value>, TestError> {
    AGENT_LINES.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


/// The first real line of this action, and of this type when one is asked.
fn line_of(action: &str, kind: Option<&str>) -> Result<Value, TestError> {
    let found = agent_lines()?
        .into_iter()
        .find(|event| text(event, "/event/action") == Some(action) && kind.is_none_or(|wanted| text(event, "/agent/fim/type") == Some(wanted)));
    let line = found.ok_or_else(|| format!("no line of {action}"))?;
    if text(&line, "/host/name").is_some() {
        with(line, "/host/name", "h1")
    } else {
        Err("a line without a machine".into())
    }
}


/// The line of a word: its own, or that of a neighbour whose shape it has in `agent-linux` (`loss_line`, `event_line`, the sensor's lines).
fn word(action: &str) -> Result<Value, TestError> {
    let like = match action {
        "fim_line_unreadable" | "fim_spool_full" => "fim_line_too_long",
        "sensor_stalled" | "sensor_unknown" => "sensor_stopped",
        "fim_honeytoken" => "fim_change",
        own => own,
    };
    with(line_of(like, None)?, "/event/action", action)
}


/// A change that the agent proved, of this type.
fn typed(kind: &str, path: &str, program: &str) -> Result<Value, TestError> {
    let named = with(line_of("fim_change", Some(kind))?, "/file/path", path)?;
    with(named, "/process/executable", program)
}


fn change(path: &str, program: &str) -> Result<Value, TestError> {
    typed("write", path, program)
}


fn nothing() -> Vec<String> {
    Vec::new()
}


#[test]
fn each_word_of_the_file_watch_is_told_by_its_own_rule_only() -> TestResult {
    FILE_WORDS.into_iter().try_for_each(|(action, rule)| -> TestResult {
        assert_eq!(told_once(word(action)?)?, [rule], "{action}");
        Ok(())
    })?;
    SENSOR_WORDS.into_iter().try_for_each(|action| -> TestResult {
        assert_eq!(told_once(word(action)?)?, [BLIND], "{action}");
        Ok(())
    })
}


#[test]
fn a_loss_that_names_no_file_is_told_with_its_word() -> TestResult {
    let losses = FILE_WORDS.into_iter().filter(|(_, rule)| *rule == BLIND).map(|(action, _)| action);
    losses.chain(SENSOR_WORDS).try_for_each(|action| -> TestResult {
        let line = word(action)?;
        assert_eq!(text(&line, "/file/path"), None, "{action}");
        let alerts = opened(&[(0, line)])?;
        let words: Vec<Option<&str>> = alerts.iter().map(|alert| shown(alert, "event.action")).collect();
        assert_eq!(words, [Some(action)]);
        Ok(())
    })
}


#[test]
fn a_change_in_a_container_a_sensor_that_runs_and_a_line_without_a_plan_are_not_told() -> TestResult {
    ["write", "rename", "link"].into_iter().try_for_each(|kind| -> TestResult {
        assert_eq!(told_once(line_of("fim_container", Some(kind))?)?, nothing(), "{kind}");
        Ok(())
    })?;
    assert_eq!(told_once(line_of("sensor_running", None)?)?, nothing());
    let unplanned: Vec<Value> = agent_lines()?
        .into_iter()
        .filter(|event| event.pointer("/event/action").is_none())
        .collect();
    let states: Vec<Option<&str>> = unplanned.iter().map(|event| text(event, "/agent/sensor/state")).collect();
    assert_eq!(states, [Some("credentials_off"), Some("running"), Some("stopped")]);
    assert_eq!(told(&each_second(unplanned))?, nothing());
    Ok(())
}


#[test]
fn the_same_words_from_another_source_are_not_told() -> TestResult {
    let words = FILE_WORDS.into_iter().map(|(action, _)| action).chain(SENSOR_WORDS);
    words.into_iter().try_for_each(|action| -> TestResult {
        ["ostyr.file", "ostyr.fims", "journald.journal", "docker.log"]
            .into_iter()
            .try_for_each(|dataset| -> TestResult {
                let line = with(word(action)?, "/event/dataset", dataset)?;
                assert_eq!(told_once(line)?, nothing(), "{action} {dataset}");
                Ok(())
            })
    })?;
    ["fim_change", "fim_honeytoken"].into_iter().try_for_each(|action| -> TestResult {
        ["/etc/sudoers", "/etc/systemd/system/x.service"]
            .into_iter()
            .try_for_each(|path| -> TestResult {
                let line = with(with(word(action)?, "/file/path", path)?, "/event/dataset", "ostyr.file")?;
                assert_eq!(told_once(line)?, nothing(), "{action} {path}");
                Ok(())
            })
    })
}


#[test]
fn a_file_that_dpkg_unpacks_is_told_only_once_it_is_in_place_or_linked() -> TestResult {
    let new = "/etc/sudoers.d/x.dpkg-new";
    let dpkg = "/usr/bin/dpkg";
    ["/etc/sudoers.d/x.dpkg-new", "/etc/sudoers.d/x.dpkg-tmp"]
        .into_iter()
        .try_for_each(|path| -> TestResult {
            assert_eq!(told_once(typed("write", path, dpkg)?)?, nothing(), "{path}");
            Ok(())
        })?;
    let unpacked = agent_lines()?.pop().ok_or("no line")?;
    assert_eq!(text(&unpacked, "/file/path"), Some("/etc/sudoers.d/README.dpkg-new"));
    assert_eq!(told_once(unpacked)?, nothing());
    let loud = [
        typed("rename", new, dpkg)?,
        typed("link", new, dpkg)?,
        typed("rename", "/etc/sudoers.d/x", dpkg)?,
        typed("write", "/etc/sudoers.d/x", dpkg)?,
        typed("write", "/etc/sudoers.d/x.dpkg-new.conf", dpkg)?,
        typed("write", "/etc/sudoers.d/x.dpkg-tmp.conf", dpkg)?,
    ];
    loud.into_iter().try_for_each(|event| -> TestResult {
        assert_eq!(told_once(event.clone())?, [FILE], "{event}");
        Ok(())
    })
}


#[test]
fn a_file_that_starts_services_has_its_own_rule_and_no_other_file_has_it() -> TestResult {
    [
        "/etc/systemd/system",
        "/etc/systemd/system/x.service",
        "/etc/systemd/system/multi-user.target.wants/x.service",
        "/etc/systemd/system/x.service.dpkg-new",
    ]
    .into_iter()
    .try_for_each(|path| -> TestResult {
        ["write", "link", "rename"].into_iter().try_for_each(|kind| -> TestResult {
            assert_eq!(told_once(typed(kind, path, VIM)?)?, [SERVICE], "{kind} {path}");
            Ok(())
        })
    })?;
    let planted = with(word("fim_honeytoken")?, "/file/path", "/etc/systemd/system/x.service")?;
    assert_eq!(told_once(planted)?, [SERVICE]);
    [SUDOERS, "/etc/sudoers.d", "/etc/passwd", "/etc/crontab", "/etc/systemd"]
        .into_iter()
        .try_for_each(|path| -> TestResult {
            assert_eq!(told_once(change(path, VIM)?)?, [FILE], "{path}");
            Ok(())
        })
}


#[test]
fn a_refresh_of_lxd_is_two_alerts_and_does_not_hide_a_copied_unit() -> TestResult {
    let refresh = LXD_REFRESH
        .lines()
        .map(|line| {
            let (program, path) = line.split_once('\t').ok_or("no path")?;
            change(path, program)
        })
        .collect::<Result<Vec<Value>, TestError>>()?;
    assert_eq!(refresh.len(), LXD_NAMES);
    let copied = change("/etc/systemd/system/x.service", "/usr/bin/cp")?;
    assert_eq!(told(&each_second(refresh.clone()))?, [SERVICE; PAIR]);
    let programs: Vec<Option<String>> = opened(&each_second(refresh.into_iter().chain([copied])))?
        .iter()
        .map(|alert| shown(alert, "process.executable").map(str::to_owned))
        .collect();
    let named = ["/usr/lib/snapd/snapd", "unknown", "/usr/bin/cp"].map(|program| Some(program.to_owned()));
    assert_eq!(programs, named);
    Ok(())
}


#[test]
fn one_edit_is_one_alert_and_another_file_program_or_machine_is_another() -> TestResult {
    let edit = change(SUDOERS, VIM)?;
    let records = [typed("rename", SUDOERS, VIM)?].into_iter().chain((1..VIM_RECORDS).map(|_| edit.clone()));
    assert_eq!(raised(&each_second(records.clone()))?.len(), VIM_RECORDS);
    assert_eq!(told(&each_second(records))?, [FILE]);
    let others = [
        change("/etc/shadow", VIM)?,
        change(SUDOERS, "/usr/bin/sed")?,
        with(edit.clone(), "/host/name", "h2")?,
    ];
    others.into_iter().try_for_each(|other| -> TestResult {
        assert_eq!(told(&each_second([edit.clone(), other]))?, [FILE; PAIR]);
        Ok(())
    })
}


/// The machine, the key field, the file and the program that an alert shows.
fn shown_fields(alert: &Alert, key: &str) -> Vec<Option<String>> {
    ["host.name", key, "file.path", "process.executable"]
        .into_iter()
        .map(|field| shown(alert, field).map(str::to_owned))
        .collect()
}


/// Two users of one container are one alert, and a user without a number is told too.
#[test]
fn a_change_from_a_container_is_told_whoever_made_it() -> TestResult {
    let named = with(with(word("fim_container_host")?, "/container/id", "one")?, "/user/id", "0")?;
    let mut nameless = named.clone();
    nameless.as_object_mut().ok_or("the line is no object")?.remove("user");
    let ids: Vec<String> = raised(&[(0, nameless)])?.into_iter().map(|alert| alert.rule_id).collect();
    assert_eq!(ids, [CONTAINER]);
    let other = with(named.clone(), "/user/id", "33")?;
    assert_eq!(opened(&each_second([named, other]))?.len(), 1);
    Ok(())
}


#[test]
fn each_container_user_or_doubtful_program_is_told_with_the_file_and_the_program() -> TestResult {
    [
        ("fim_container_host", CONTAINER, "container.id", "/container/id"),
        ("fim_non_root", USER, "user.id", "/user/id"),
        ("fim_uncertain", UNCERTAIN, "process.executable", "/process/executable"),
        ("fim_change", SERVICE, "process.executable", "/process/executable"),
    ]
    .into_iter()
    .try_for_each(|(action, rule, key, pointer)| -> TestResult {
        let first = with(with(word(action)?, "/file/path", "/etc/systemd/system/a")?, pointer, "one")?;
        let second = with(first.clone(), pointer, "two")?;
        let same = with(first.clone(), "/file/path", "/etc/systemd/system/b")?;
        let elsewhere = with(first.clone(), "/host/name", "h2")?;
        let alerts = opened(&each_second([first.clone(), same, second.clone(), elsewhere.clone()]))?;
        assert!(alerts.iter().all(|alert| alert.rule_id == rule));
        let seen: Vec<Vec<Option<String>>> = alerts.iter().map(|alert| shown_fields(alert, key)).collect();
        let wanted: Vec<Vec<Option<String>>> = [first, second, elsewhere]
            .iter()
            .map(|event| {
                ["/host/name", pointer, "/file/path", "/process/executable"]
                    .into_iter()
                    .map(|part| text(event, part).map(str::to_owned))
                    .collect()
            })
            .collect();
        assert_eq!(seen, wanted, "{action}");
        Ok(())
    })
}


#[test]
fn a_change_is_told_again_after_five_minutes_and_the_others_after_an_hour() -> TestResult {
    let records_cut = word("fim_records_cut")?;
    [
        (change(SUDOERS, VIM)?, CHANGE_FOLD_MS),
        (change("/etc/systemd/system/x.service", VIM)?, CHANGE_FOLD_MS),
        (word("fim_container_host")?, HOUR_MS),
        (word("fim_non_root")?, HOUR_MS),
        (word("fim_blind")?, HOUR_MS),
        (word("sensor_stopped")?, HOUR_MS),
        (records_cut, HOUR_MS),
        (word("fim_uncertain")?, HOUR_MS),
    ]
    .into_iter()
    .try_for_each(|(event, fold_ms)| -> TestResult {
        let twice = |after_ms| told(&[(0, event.clone()), (after_ms, event.clone())]);
        assert_eq!(twice(fold_ms - SECOND_MS)?.len(), 1, "{event}");
        assert_eq!(twice(fold_ms + SECOND_MS)?.len(), PAIR, "{event}");
        Ok(())
    })
}


#[test]
fn a_weak_word_never_hides_a_sensor_that_stopped() -> TestResult {
    let blind = opened(&each_second([word("fim_blind")?, word("sensor_stopped")?, word("fim_blind")?]))?;
    let words: Vec<Option<&str>> = blind.iter().map(|alert| shown(alert, "event.action")).collect();
    assert_eq!(words, [Some("fim_blind"), Some("sensor_stopped")]);
    assert_eq!(told(&each_second([word("fim_records_cut")?, word("fim_spool_full")?]))?, [CUT, BLIND]);
    let elsewhere = with(word("sensor_stopped")?, "/host/name", "h2")?;
    assert_eq!(told(&each_second([word("sensor_stopped")?, elsewhere]))?, [BLIND; PAIR]);
    let cut_elsewhere = with(word("fim_records_cut")?, "/host/name", "h2")?;
    assert_eq!(told(&each_second([word("fim_records_cut")?, cut_elsewhere]))?, [CUT; PAIR]);
    Ok(())
}
