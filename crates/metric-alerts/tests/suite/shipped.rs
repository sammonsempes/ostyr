use crate::common::types::TestResult;
use crate::returned::{closed_by_us, field, live_with, passes_from, poisoned, Bench, START};
use crate::sets::{sample, Row};
use crate::types::Shown;
#[cfg(unix)]
use alerts::model::Severity as AlertSeverity;
#[cfg(unix)]
use metric_alerts::alerting::severity_of;
use metric_alerts::error::RuleError;
use metric_alerts::model::{Condition, Direction, Rule, RuleFile, Severity};
use metric_alerts::round::MAX_ROUND_STATES;
use metric_alerts::rules::{load_rules, parse_rules, states_of, validate_rule_file};
use metric_alerts::types::TenantStates;
#[cfg(unix)]
use oncall::alert_source::map_severity;
#[cfg(unix)]
use oncall::serve::load_service;
use std::collections::BTreeMap;
use std::error::Error;
use std::path::PathBuf;


const CONFIG: &str = "../../deploy/compose/config";


const README: &str = "../../deploy/compose/README.md";


const RULES_FILE: &str = "metric-alerts-rules.yaml";


const RUNBOOK: &str = "deploy/compose/README.md";


const FENCE: &str = "```";


const UPTIME: &str = "system.uptime";


const FREE: &str = "system.filesystem.free";


const TOTAL: &str = "system.filesystem.limit";


const MEMORY: &str = "system.memory.available";


const PROCESSOR: &str = "system.cpu.utilization";


const REFUSED: &str = "ostyr.agent.metrics_refused";


const MINUTE: u64 = 60;


const FIVE_MINUTES: u64 = 300;


const EIGHT_MINUTES: u64 = 480;


const NINE_MINUTES: u64 = 540;


const TEN_MINUTES: u64 = 600;


const ELEVEN_MINUTES: u64 = 660;


const QUARTER: u64 = 900;


const STOP: u64 = 1_200;


const HOUR: u64 = 3_600;


const LOW_BYTES: f64 = 268_435_456.0;


const ENOUGH_BYTES: f64 = 402_653_184.0;


const TWO_HUNDRED_MIB: f64 = 209_715_200.0;


const DISK_BYTES: f64 = 1_000_000.0;


const FOUR_PERCENT: f64 = 40_000.0;


const SIX_PERCENT: f64 = 60_000.0;


const NINETY_PERCENT: f64 = 900_000.0;


const LOW_SHARE: f64 = 0.05;


const CLEAR_SHARE: f64 = 0.08;


const BUSY: f64 = 0.9;


const CALM: f64 = 0.8;


const VERY_BUSY: f64 = 0.95;


const HALF_BUSY: f64 = 0.5;


const ANY_REFUSED: f64 = 0.5;


const FIVE_NAMES: f64 = 5.0;


const NOTHING_REFUSED: f64 = 0.0;


const ONE_POINT: f64 = 1.0;


const TWO: usize = 2;


/// How often the processor goes past the level and back in the test of a flapping one.
const FLAPS: u64 = 20;


fn path_of(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}


fn shipped() -> Result<Vec<Rule>, RuleError> {
    Ok(load_rules(&path_of(CONFIG).join(RULES_FILE))?.rules)
}


fn readme() -> Result<String, std::io::Error> {
    std::fs::read_to_string(path_of(README))
}


/// The rules of the block of the README that starts with the rule `id`.
fn readme_rules(id: &str) -> Result<Vec<Rule>, Box<dyn Error>> {
    let text = readme()?;
    let start = format!("{FENCE}yaml\n  - id: {id}\n");
    let body = text.split_once(&start).ok_or("no such block in the README")?.1;
    let block = body.split_once(FENCE).ok_or("the block is not closed")?.0;
    let file = format!("rules:\n  - id: {id}\n{block}");
    Ok(parse_rules(&mut file.as_bytes(), "README block")?.rules)
}


fn find(rules: &[Rule], id: &str) -> Result<Rule, String> {
    rules
        .iter()
        .find(|rule| rule.id == id)
        .cloned()
        .ok_or_else(|| format!("rule {id} missing"))
}


/// The points of one metric of a machine, one a minute from `first`, `last` left out.
fn send(bench: &Bench, metric: &str, (host, mount): (&str, &str), (first, last): (u64, u64), value: f64) {
    let points = (first..last).step_by(MINUTE as usize).map(|at| Row {
        metric: metric.to_owned(),
        ..sample(host, mount, START + at, value)
    });
    bench.rows.borrow_mut().extend(points);
}


fn send_disk(bench: &Bench, place: (&str, &str), times: (u64, u64), free: f64) {
    send(bench, FREE, place, times, free);
    send(bench, TOTAL, place, times, DISK_BYTES);
}


/// Every alert the store holds, by rule and machine.
fn shown(bench: &Bench) -> Result<Vec<Shown>, Box<dyn Error>> {
    let (alerts, triage) = (bench.db.alerts.lock().map_err(poisoned)?, bench.db.triage.lock().map_err(poisoned)?);
    let mut found: Vec<Shown> = alerts
        .iter()
        .map(|(key, doc)| {
            let closed = triage.get(key).map_or_else(String::new, |written| format!("{} {}", written.1, written.0));
            (field(doc, "rule_id"), field(doc, "host_name"), field(doc, "severity"), closed)
        })
        .collect();
    found.sort();
    Ok(found)
}


fn line(rule: &str, host: &str, level: &str) -> Shown {
    (rule.to_owned(), host.to_owned(), level.to_owned(), String::new())
}


/// Rounds of 30 seconds with these rules until `last`.
async fn watch(bench: &Bench, rules: Vec<Rule>, last: u64) {
    passes_from(bench, &live_with(&["a"], rules), &mut TenantStates::new(), (0, last)).await;
}


fn threshold(direction: Direction, level: f64, clear: f64) -> Condition {
    Condition::Threshold {
        direction,
        threshold: level,
        clear: Some(clear),
    }
}


fn wanted(id: &str, metric: &str, condition: Condition, severity: Severity) -> Rule {
    Rule {
        id: id.to_owned(),
        metric: metric.to_owned(),
        selector: BTreeMap::new(),
        for_each: Some(vec!["host.id".to_owned()]),
        except: BTreeMap::new(),
        share_of: None,
        condition,
        hold_for: 0,
        close_after: FIVE_MINUTES,
        severity,
        labels: BTreeMap::new(),
        runbook: RUNBOOK.to_owned(),
    }
}


#[test]
fn the_shipped_file_holds_exactly_these_five_rules() -> TestResult {
    let below = Direction::Below;
    let down = wanted("machine.down", UPTIME, Condition::Absence { interval: MINUTE }, Severity::High);
    let disk = wanted("host.disk.low", FREE, threshold(below, LOW_SHARE, CLEAR_SHARE), Severity::High);
    let memory = wanted("host.memory.low", MEMORY, threshold(below, LOW_BYTES, ENOUGH_BYTES), Severity::Medium);
    let processor = wanted("host.cpu.high", PROCESSOR, threshold(Direction::Above, BUSY, CALM), Severity::Medium);
    let refused = wanted(
        "host.metrics.refused",
        REFUSED,
        threshold(Direction::Above, ANY_REFUSED, ANY_REFUSED),
        Severity::Medium,
    );
    let expected = [
        Rule {
            except: BTreeMap::from([("host.id".to_owned(), Vec::new())]),
            ..down
        },
        Rule {
            for_each: Some(vec!["host.id".to_owned(), "mountpoint".to_owned()]),
            share_of: Some(TOTAL.to_owned()),
            hold_for: FIVE_MINUTES,
            ..disk
        },
        Rule {
            hold_for: FIVE_MINUTES,
            ..memory
        },
        Rule {
            hold_for: TEN_MINUTES,
            ..processor
        },
        Rule {
            close_after: QUARTER,
            ..refused
        },
    ];
    assert_eq!(shipped()?, expected);
    Ok(())
}


#[test]
fn the_shipped_file_has_no_comment() -> TestResult {
    let text = std::fs::read_to_string(path_of(CONFIG).join(RULES_FILE))?;
    assert!(!text.contains('#'));
    Ok(())
}


#[test]
fn the_shipped_file_has_no_room_for_a_sixth_rule_of_any_kind() -> TestResult {
    let five = shipped()?;
    assert_eq!(states_of(&RuleFile { rules: five.clone() }), MAX_ROUND_STATES);
    let each = wanted("sixth", MEMORY, threshold(Direction::Below, LOW_BYTES, ENOUGH_BYTES), Severity::Medium);
    let plain = Rule {
        for_each: None,
        ..each.clone()
    };
    for (sixth, room) in [(each, MAX_ROUND_STATES / five.len()), (plain, 1)] {
        let rules = five.iter().cloned().chain([sixth]).collect();
        let refused = validate_rule_file(&RuleFile { rules }, "rules.yaml");
        let over = MAX_ROUND_STATES + room;
        assert!(
            matches!(&refused, Err(RuleError::TooManyStates { states, .. }) if *states == over),
            "{refused:?}"
        );
        let words = format!("{over} alert states");
        assert!(refused.is_err_and(|error| error.to_string().contains(&words)));
        assert!(readme()?.contains(&over.to_string()), "the README does not name {over}");
    }
    Ok(())
}


/// `machine.down` and `host.disk.low` leave for the phone, the three others stay on the page.
#[cfg(unix)]
#[test]
fn only_a_stopped_machine_and_a_full_disk_are_sent() -> TestResult {
    let oncall = load_service(&path_of(CONFIG).join("oncall.yaml"))?;
    let names = oncall.notify.ok_or("no notify section")?.send_names;
    let mut sent = Vec::new();
    for rule in shipped()? {
        let name = map_severity(&oncall.source, severity_of(rule.severity))?;
        if names.iter().any(|known| known == name) {
            sent.push(rule.id);
        }
    }
    assert_eq!(sent, ["machine.down", "host.disk.low"]);
    assert_eq!(severity_of(Severity::High), AlertSeverity::High);
    Ok(())
}


#[tokio::test]
async fn each_fault_of_a_machine_is_one_alert_with_its_name() -> TestResult {
    let bench = Bench::default();
    send(&bench, UPTIME, ("pc01", ""), (0, HOUR), ONE_POINT);
    send(&bench, UPTIME, ("stopped", ""), (0, STOP), ONE_POINT);
    send_disk(&bench, ("nas", "/data"), (0, HOUR), FOUR_PERCENT);
    send_disk(&bench, ("nas", "/"), (0, HOUR), SIX_PERCENT);
    send(&bench, MEMORY, ("old", ""), (0, HOUR), TWO_HUNDRED_MIB);
    send(&bench, PROCESSOR, ("busy", ""), (0, ELEVEN_MINUTES), VERY_BUSY);
    send(&bench, REFUSED, ("loud", ""), (0, HOUR), FIVE_NAMES);
    watch(&bench, shipped()?, STOP + TEN_MINUTES).await;
    let found = shown(&bench)?;
    assert_eq!(
        found,
        [
            line("metric.host.cpu.high", "busy", "medium"),
            line("metric.host.disk.low", "nas", "high"),
            line("metric.host.memory.low", "old", "medium"),
            line("metric.host.metrics.refused", "loud", "medium"),
            line("metric.machine.down", "stopped", "high"),
        ]
    );
    let titles: Vec<String> = bench
        .db
        .alerts
        .lock()
        .map_err(poisoned)?
        .values()
        .map(|doc| field(doc, "rule_title"))
        .collect();
    assert!(titles.iter().any(|title| title.contains("mountpoint=/data")), "{titles:?}");
    Ok(())
}


#[tokio::test]
async fn a_disk_emptied_past_the_clear_level_closes_its_alert_and_one_in_between_does_not() -> TestResult {
    for (free, closed) in [(NINETY_PERCENT, closed_by_us()), (SIX_PERCENT, String::new())] {
        let bench = Bench::default();
        send_disk(&bench, ("nas", "/data"), (0, STOP), FOUR_PERCENT);
        send_disk(&bench, ("nas", "/data"), (STOP, HOUR), free);
        watch(&bench, shipped()?, HOUR).await;
        let found: Vec<String> = shown(&bench)?.into_iter().map(|(_, _, _, by)| by).collect();
        assert_eq!(found, [closed]);
    }
    Ok(())
}


/// The one long busy spell is one alert; what flaps around the level, never ten minutes in a row, is none.
#[tokio::test]
async fn a_processor_is_told_after_ten_minutes_and_never_when_it_flaps() -> TestResult {
    let short = Bench::default();
    send(&short, PROCESSOR, ("busy", ""), (0, NINE_MINUTES), VERY_BUSY);
    send(&short, PROCESSOR, ("busy", ""), (NINE_MINUTES, HOUR), HALF_BUSY);
    watch(&short, shipped()?, HOUR).await;
    assert_eq!(shown(&short)?, []);
    let flapping = Bench::default();
    for i in 0..FLAPS {
        let from = i * TWO as u64 * MINUTE;
        send(&flapping, PROCESSOR, ("busy", ""), (from, from + MINUTE), VERY_BUSY);
        send(&flapping, PROCESSOR, ("busy", ""), (from + MINUTE, from + TWO as u64 * MINUTE), HALF_BUSY);
    }
    watch(&flapping, shipped()?, FLAPS * TWO as u64 * MINUTE).await;
    assert_eq!(shown(&flapping)?, []);
    let long = Bench::default();
    send(&long, PROCESSOR, ("busy", ""), (0, HOUR), VERY_BUSY);
    watch(&long, shipped()?, HOUR).await;
    assert_eq!(shown(&long)?, [line("metric.host.cpu.high", "busy", "medium")]);
    Ok(())
}


/// Spells of twelve minutes with three quiet ones between them: the limit of an hour keeps one alert.
#[tokio::test]
async fn busy_spells_that_come_back_within_the_hour_are_one_alert() -> TestResult {
    let bench = Bench::default();
    let spell = ELEVEN_MINUTES + MINUTE;
    let cycle = spell + EIGHT_MINUTES - FIVE_MINUTES;
    for first in (0..HOUR).step_by(cycle as usize) {
        send(&bench, PROCESSOR, ("busy", ""), (first, first + spell), VERY_BUSY);
        send(&bench, PROCESSOR, ("busy", ""), (first + spell, first + cycle), HALF_BUSY);
    }
    watch(&bench, shipped()?, HOUR).await;
    assert_eq!(shown(&bench)?, [line("metric.host.cpu.high", "busy", "medium")]);
    Ok(())
}


#[tokio::test]
async fn refused_names_are_told_and_closed_and_zero_is_nothing() -> TestResult {
    let bench = Bench::default();
    send(&bench, REFUSED, ("loud", ""), (0, FIVE_MINUTES), FIVE_NAMES);
    send(&bench, REFUSED, ("loud", ""), (FIVE_MINUTES, HOUR), NOTHING_REFUSED);
    send(&bench, REFUSED, ("quiet", ""), (0, HOUR), NOTHING_REFUSED);
    watch(&bench, shipped()?, FIVE_MINUTES + TEN_MINUTES).await;
    assert_eq!(shown(&bench)?, [line("metric.host.metrics.refused", "loud", "medium")]);
    let later = Bench::default();
    later.rows.replace(bench.rows.take());
    watch(&later, shipped()?, HOUR).await;
    let closed: Vec<(String, String)> = shown(&later)?.into_iter().map(|(_, host, _, by)| (host, by)).collect();
    assert_eq!(closed, [("loud".to_owned(), closed_by_us())]);
    Ok(())
}


#[tokio::test]
async fn two_machines_short_of_memory_are_two_alerts() -> TestResult {
    let bench = Bench::default();
    for host in ["one", "two"] {
        send(&bench, MEMORY, (host, ""), (0, QUARTER), TWO_HUNDRED_MIB);
    }
    watch(&bench, shipped()?, QUARTER).await;
    let hosts = ["one", "two"].map(|host| line("metric.host.memory.low", host, "medium"));
    assert_eq!(shown(&bench)?, hosts);
    Ok(())
}


/// What the README tells the owner to write leaves out the machine and the disk it names, and nothing else.
#[tokio::test]
async fn the_except_lines_of_the_readme_hide_what_they_name_only() -> TestResult {
    let shipped_rules = shipped()?;
    let mut rules = shipped_rules.clone();
    for id in ["machine.down", "host.disk.low"] {
        let block = readme_rules(id)?;
        assert_eq!(block.len(), 1);
        let written = find(&block, id)?;
        let plain = find(&shipped_rules, id)?;
        assert_ne!(written, plain);
        assert_eq!(
            Rule {
                except: plain.except.clone(),
                ..written.clone()
            },
            plain
        );
        rules.retain(|rule| rule.id != id);
        rules.push(written);
    }
    validate_rule_file(&RuleFile { rules: rules.clone() }, "rules.yaml")?;
    let bench = Bench::default();
    send(&bench, UPTIME, ("pc01", ""), (0, HOUR), ONE_POINT);
    for host in ["laptop1", "srv"] {
        send(&bench, UPTIME, (host, ""), (0, STOP), ONE_POINT);
    }
    for mount in ["/mnt/backup", "/data"] {
        send_disk(&bench, ("nas", mount), (0, HOUR), FOUR_PERCENT);
    }
    watch(&bench, rules, HOUR).await;
    let hidden = [line("metric.host.disk.low", "nas", "high"), line("metric.machine.down", "srv", "high")];
    assert_eq!(shown(&bench)?, hidden);
    let all = Bench::default();
    all.rows.replace(bench.rows.take());
    watch(&all, shipped_rules, HOUR).await;
    assert_eq!(shown(&all)?.len(), hidden.len() * TWO);
    Ok(())
}
