//! The rules on who comes in and on what is switched off, as compose ships them, on lines that a real agent wrote.
#![cfg(unix)]

#[path = "first_rules/types.rs"]
mod types;


use detection::detect::record_of;
use detection::model::AlertRecord;
use detection::pg::{alert_of, dedupe_input_at};
use detection::types::Subject;
use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeMap;
use stream_correlation::engine::step_received;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::State;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{Seen, TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


/// Lines of the spool of the agent of `client`, from the lab of R01CB10, one of each kind.
const AGENT_LINES: &str = include_str!("fixtures/who-comes-in.jsonl");


const START_MS: i64 = 1_798_365_600_000;


const NANOS_PER_MS: i128 = 1_000_000;


const SECOND_MS: i64 = 1_000;


const HOUR_MS: i64 = 3_600_000;


const DAY_MS: i64 = 86_400_000;


const LATE_MS: i64 = 7_200_000;


const PAIR: usize = 2;


/// The pairs of `hits` that are not twice the same line.
const OTHER_PAIRS: usize = 15;


const WEB: &str = "web-user-ran-tool-seen";


const KEY: &str = "ssh-key-login-from-internet-seen";


const STOPPED: &str = "watched-unit-stopped-seen";


const UNKNOWN: &str = "watched-unit-unknown-seen";


const DISKS: &str = "disks-unread-seen";


const TAMPER: &str = "agent-tamper-seen";


const JUDGED: [&str; 6] = [WEB, KEY, STOPPED, UNKNOWN, DISKS, TAMPER];


const TOOLS: [&str; 15] = [
    "id", "whoami", "hostname", "ncat", "socat", "ssh", "scp", "sudo", "su", "crontab", "ps", "ss", "netstat", "nmap", "gcc",
];


/// The scheduled jobs of the Nextcloud image start `bash` in their container, its health checks `nc`.
const HOST_ONLY: [&str; 5] = ["bash", "curl", "wget", "nc", "uname"];


/// What a sound WordPress or Nextcloud starts, and the names that are left out on purpose.
const ORDINARY: [&str; 14] = [
    "sh", "dash", "ip", "php", "nice", "stty", "jpegtran", "gs", "sendmail", "find", "cat", "perl", "python3", "idn",
];


const WEB_USERS: [&str; 2] = ["33", "82"];


const OTHER_USERS: [&str; 5] = ["0", "1000", "330", "133", "8"];


const OUTSIDE: [&str; 14] = [
    "203.0.113.10",
    "2001:db8::1",
    "9.255.255.255",
    "11.0.0.0",
    "172.15.255.255",
    "172.32.0.1",
    "192.167.255.255",
    "192.169.0.0",
    "126.255.255.255",
    "169.253.255.255",
    "100.63.255.255",
    "100.128.0.1",
    "::2",
    "fec0::1",
];


const INSIDE: [&str; 17] = [
    "10.0.0.0",
    "10.255.255.255",
    "172.16.0.0",
    "172.31.255.255",
    "192.168.0.0",
    "192.168.255.255",
    "127.0.0.0",
    "127.255.255.255",
    "169.254.0.0",
    "169.254.255.255",
    "100.64.0.0",
    "100.127.255.255",
    "::1",
    "fc00::",
    "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "fe80::",
    "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
];


const LOGINS_LEFT_OUT: [(&str, &str); 5] = [
    ("/event/outcome", "failure"),
    ("/event/action", "ssh_login_password"),
    ("/event/action", "ssh_login_other"),
    ("/event/dataset", "syslog"),
    ("/event/dataset", "network.syslog"),
];


const WORDS: [(&str, Option<&str>); 8] = [
    ("suricata_stopped", Some(STOPPED)),
    ("watched_unit_stopped", Some(STOPPED)),
    ("suricata_unknown", Some(UNKNOWN)),
    ("watched_unit_unknown", Some(UNKNOWN)),
    ("suricata_running", None),
    ("watched_unit_running", None),
    ("rules_old", None),
    ("sensor_stopped", None),
];


const DISK_WORDS: [(&str, Option<&str>); 4] = [
    ("disks_unread", Some(DISKS)),
    ("disk_covered", Some(DISKS)),
    ("disks_read", None),
    ("disk_sampled", None),
];


const TAMPER_WORDS: [(&str, Option<&str>); 6] = [
    ("stop_refused", Some(TAMPER)),
    ("marker_invalid", Some(TAMPER)),
    ("stop_authorised", None),
    ("resumed", None),
    ("resumed_early", None),
    ("agent_running", None),
];


/// One event, the only rule that tells it, and its name in a failure.
struct Judged {
    event: Value,
    rule: Option<&'static str>,
    name: String,
}


fn parsed(rules: &str) -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), rules.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


/// The line of the agent that holds `value` at `pointer`.
fn line_of(pointer: &str, value: &str) -> Result<Value, TestError> {
    let lines: Vec<Value> = AGENT_LINES.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    lines
        .into_iter()
        .find(|event| event.pointer(pointer) == Some(&json!(value)))
        .ok_or_else(|| format!("no line of the agent holds {value}").into())
}


fn with(mut event: Value, pointer: &str, value: Value) -> Result<Value, TestError> {
    *event.pointer_mut(pointer).ok_or_else(|| format!("the line has no {pointer}"))? = value;
    Ok(event)
}


/// The start of a program by a user, in a container or not: the line that the agent wrote for each of the two.
fn run(user: &str, name: &str, boxed: bool) -> Result<Value, TestError> {
    let lines: Vec<Value> = AGENT_LINES.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let line = lines
        .into_iter()
        .find(|event| event.pointer("/process/name") == Some(&json!("id")) && event.pointer("/container/id").is_some() == boxed)
        .ok_or("no such start in the lines of the agent")?;
    with(with(line, "/process/real_user/id", json!(user))?, "/process/name", json!(name))
}


fn login(address: &str) -> Result<Value, TestError> {
    with(line_of("/event/action", "ssh_login_key")?, "/source/ip", json!(address))
}


fn unit(word: &str, service: &str) -> Result<Value, TestError> {
    let line = with(line_of("/event/action", "suricata_stopped")?, "/event/action", json!(word))?;
    with(line, "/service/name", json!(service))
}


fn disks(word: &str) -> Result<Value, TestError> {
    with(line_of("/event/action", "disk_covered")?, "/event/action", json!(word))
}


fn tamper(word: &str) -> Result<Value, TestError> {
    with(line_of("/event/dataset", "ostyr.tamper")?, "/event/action", json!(word))
}


/// The alerts of the judged rules as the store folds them: the rule and the number of hits, in the order they were opened.
fn told(rules: &RuleSet, events: &[Seen]) -> Result<Vec<(String, usize)>, TestError> {
    let mut state = State::default();
    let mut open: BTreeMap<(String, String), (usize, i64)> = BTreeMap::new();
    let mut stored: Vec<(String, usize)> = Vec::new();
    events.iter().enumerate().try_for_each(|(i, (after_ms, event))| -> TestResult {
        let at_ms = START_MS + after_ms;
        let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * NANOS_PER_MS)?.format(&Rfc3339)?;
        let dated = with(event.clone(), "/@timestamp", json!(time))?;
        let alerts = step_received(&mut state, rules, &format!("e{i}"), Some(at_ms), &dated);
        alerts
            .into_iter()
            .filter(|alert| JUDGED.contains(&alert.rule_id.as_str()))
            .try_for_each(|alert| {
                let fold = alert.dedupe.ok_or("a judged rule does not fold")?;
                let key = (alert.rule_id.clone(), fold.key);
                let position = open.get(&key).filter(|(_, until)| alert.last_ms < *until).map(|(found, _)| *found);
                if let Some((_, hits)) = position.and_then(|found| stored.get_mut(found)) {
                    *hits += 1;
                } else {
                    open.insert(key, (stored.len(), alert.last_ms + fold.window_ms));
                    stored.push((alert.rule_id, 1));
                }
                Ok(())
            })
    })?;
    Ok(stored)
}


fn judged(event: Value, rule: Option<&'static str>, name: String) -> Judged {
    Judged { event, rule, name }
}


fn starts() -> Result<Vec<Judged>, TestError> {
    let names = TOOLS.iter().chain(&HOST_ONLY).chain(&ORDINARY);
    let users = WEB_USERS.iter().chain(&OTHER_USERS);
    names
        .flat_map(|name| users.clone().map(move |user| (name, user)))
        .flat_map(|(name, user)| [(name, user, false), (name, user, true)])
        .map(|(name, user, boxed)| {
            let listed = TOOLS.contains(name) || (HOST_ONLY.contains(name) && !boxed);
            let rule = (listed && WEB_USERS.contains(user)).then_some(WEB);
            Ok(judged(
                run(user, name, boxed)?,
                rule,
                format!("{name} by {user}, in a container: {boxed}"),
            ))
        })
        .collect()
}


fn logins() -> Result<Vec<Judged>, TestError> {
    let outside = OUTSIDE.iter().map(|address| (address, Some(KEY)));
    let addresses = outside.chain(INSIDE.iter().map(|address| (address, None)));
    let by_address = addresses.map(|(address, rule)| Ok(judged(login(address)?, rule, (*address).to_owned())));
    let left_out = LOGINS_LEFT_OUT
        .iter()
        .map(|(pointer, value)| Ok(judged(with(login("203.0.113.10")?, pointer, json!(value))?, None, (*value).to_owned())));
    by_address.chain(left_out).collect()
}


/// Each word in its own line, then in the line of another dataset, where it says nothing.
fn words() -> Result<Vec<Judged>, TestError> {
    let units = WORDS.iter().map(|(word, rule)| Ok((unit(word, "suricata.service")?, *rule, *word)));
    let measured = DISK_WORDS.iter().map(|(word, rule)| Ok((disks(word)?, *rule, *word)));
    let orders = TAMPER_WORDS.iter().map(|(word, rule)| Ok((tamper(word)?, *rule, *word)));
    let own: Vec<(Value, Option<&'static str>, &str)> = units.chain(measured).chain(orders).collect::<Result<_, TestError>>()?;
    own.into_iter()
        .flat_map(|(event, rule, word)| {
            let elsewhere =
                with(event.clone(), "/event/dataset", json!("ostyr.sensor")).map(|other| judged(other, None, format!("{word} elsewhere")));
            [Ok(judged(event, rule, word.to_owned())), elsewhere]
        })
        .collect()
}


fn judged_events() -> Result<Vec<Judged>, TestError> {
    Ok(starts()?.into_iter().chain(logins()?).chain(words()?).collect())
}


/// Each event that raises something else than its rule, with what it raises.
fn verdicts<'a>(rules: &'a RuleSet, events: &'a [Judged]) -> impl Iterator<Item = Result<String, TestError>> + 'a {
    events.iter().filter_map(|one| {
        told(rules, &[(0, one.event.clone())])
            .map(|found| {
                let differs = found.iter().map(|(rule, _)| rule.as_str()).ne(one.rule);
                differs.then(|| format!("{} gives {found:?}, not {:?}", one.name, one.rule))
            })
            .transpose()
    })
}


/// The text of one rule in the shipped file, from its id to its end.
fn block(id: &str) -> Result<&'static str, TestError> {
    let from = SHIPPED_RULES
        .split_once(&format!("\nid: {id}\n"))
        .ok_or_else(|| format!("no rule {id}"))?
        .1;
    Ok(from.split_once("\n---\n").map_or(from, |(own, _)| own))
}


/// The judged rules alone, with `old` made `new` in one of them.
fn mutated(id: &str, old: &str, new: &str) -> Result<String, TestError> {
    let own = block(id)?;
    let changed = own.replace(old, new);
    let documents: Vec<String> = SHIPPED_RULES
        .split("\n---\n")
        .filter(|text| {
            JUDGED
                .iter()
                .any(|rule| text.contains(&format!("\nid: {}", rule.trim_end_matches("-seen"))))
        })
        .map(|text| text.replacen(own.trim_end(), changed.trim_end(), 1))
        .collect();
    (changed != own)
        .then(|| documents.join("\n---\n"))
        .ok_or_else(|| format!("{id} does not hold {old}").into())
}


/// Whether the lists above see this change: a file that is refused counts as seen.
fn is_seen(events: &[Judged], id: &str, old: &str, new: &str) -> Result<bool, TestError> {
    parsed(&mutated(id, old, new)?).map_or(Ok(true), |rules| Ok(verdicts(&rules, events).next().transpose()?.is_some()))
}


#[test]
fn each_line_is_told_by_its_own_rule_only() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let wrong: Vec<String> = verdicts(&rules, &judged_events()?).collect::<Result<_, _>>()?;
    assert_eq!(wrong, Vec::<String>::new());
    Ok(())
}


#[test]
fn no_entry_of_a_list_can_be_dropped_unseen() -> TestResult {
    let events = judged_events()?;
    JUDGED.into_iter().map(|rule| rule.trim_end_matches("-seen")).try_for_each(|id| {
        let items: Vec<&str> = block(id)?.lines().filter(|line| line.starts_with("      - ")).collect();
        assert!(!items.is_empty());
        items.into_iter().try_for_each(|item| -> TestResult {
            assert!(is_seen(&events, id, &format!("{item}\n"), "")?, "{id}: {item} is dropped unseen");
            Ok(())
        })
    })
}


#[test]
fn no_part_of_a_condition_can_be_changed_unseen() -> TestResult {
    let events = judged_events()?;
    let changes = [
        ("web-user-ran-tool", "user and (", "("),
        ("web-user-ran-tool", " and not in_container", ""),
        (
            "web-user-ran-tool",
            "(tools or (host_only and not in_container))",
            "((tools or host_only) and not in_container)",
        ),
        ("web-user-ran-tool", "      - gcc\n", "      - gcc\n      - nc\n"),
        ("web-user-ran-tool", "      - gcc\n", "      - gcc\n      - sh\n"),
        ("web-user-ran-tool", "      - gcc\n", "      - gcc\n      - ip\n"),
        ("web-user-ran-tool", "ProcessName:", "ProcessName|startswith:"),
        ("ssh-key-login-from-internet", " and not own_network", ""),
        ("ssh-key-login-from-internet", "172.16.0.0/12", "172.0.0.0/8"),
        ("ssh-key-login-from-internet", "100.64.0.0/10", "100.0.0.0/9"),
        ("ssh-key-login-from-internet", "    Outcome: success\n", ""),
        ("ssh-key-login-from-internet", "    Action: ssh_login_key\n", ""),
        ("ssh-key-login-from-internet", "    Dataset|startswith: journald.\n", ""),
        ("watched-unit-stopped", "    Dataset: ostyr.watched_unit\n", ""),
        ("watched-unit-unknown", "    Dataset: ostyr.watched_unit\n", ""),
        ("watched-unit-stopped", "_stopped", "_unknown"),
        ("watched-unit-unknown", "_unknown", "_stopped"),
        ("disks-unread", "    Dataset: ostyr.agent.disks\n", ""),
        ("disks-unread", "      - disk_covered\n", "      - disk_covered\n      - disks_read\n"),
        ("agent-tamper", "    Dataset: ostyr.tamper\n", ""),
        (
            "agent-tamper",
            "      - marker_invalid\n",
            "      - marker_invalid\n      - resumed_early\n",
        ),
    ];
    changes.into_iter().try_for_each(|(id, old, new)| -> TestResult {
        assert!(is_seen(&events, id, old, new)?, "{id}: {old} made {new} is unseen");
        Ok(())
    })
}


/// The hits of each alert of two events a given time apart.
fn twice(rules: &RuleSet, first: Value, second: Value, after_ms: i64) -> Result<Vec<usize>, TestError> {
    Ok(told(rules, &[(0, first), (after_ms, second)])?
        .into_iter()
        .map(|(_, count)| count)
        .collect())
}


/// How the repeats are counted: for each rule its own object just before and just after the end of the fold, then another object at once.
fn hits(rules: &RuleSet) -> Result<Vec<Vec<usize>>, TestError> {
    let elsewhere = |event: Value| with(event, "/host/name", json!("h2"));
    let tool = || run("33", "id", false);
    let key = || login("203.0.113.10");
    let stopped = || unit("suricata_stopped", "suricata.service");
    let unknown = || unit("suricata_unknown", "suricata.service");
    let folds = [
        (tool()?, HOUR_MS),
        (key()?, HOUR_MS),
        (stopped()?, HOUR_MS),
        (unknown()?, HOUR_MS),
        (disks("disks_unread")?, DAY_MS),
        (tamper("stop_refused")?, HOUR_MS),
    ];
    let same = folds.into_iter().flat_map(|(event, window_ms)| {
        [
            twice(rules, event.clone(), event.clone(), window_ms - SECOND_MS),
            twice(rules, event.clone(), event, window_ms + SECOND_MS),
        ]
    });
    let other = [
        (tool()?, run("33", "whoami", false)?),
        (tool()?, run("82", "id", true)?),
        (tool()?, elsewhere(tool()?)?),
        (key()?, login("203.0.113.11")?),
        (key()?, elsewhere(key()?)?),
        (stopped()?, unit("suricata_stopped", "home-backup.timer")?),
        (stopped()?, unit("watched_unit_stopped", "suricata.service")?),
        (stopped()?, elsewhere(stopped()?)?),
        (stopped()?, unknown()?),
        (unknown()?, unit("suricata_unknown", "home-backup.timer")?),
        (unknown()?, unit("watched_unit_unknown", "suricata.service")?),
        (unknown()?, elsewhere(unknown()?)?),
        (disks("disks_unread")?, disks("disk_covered")?),
        (disks("disks_unread")?, elsewhere(disks("disks_unread")?)?),
        (tamper("stop_refused")?, tamper("marker_invalid")?),
    ];
    let apart = other.into_iter().map(|(first, second)| twice(rules, first, second, SECOND_MS));
    same.chain(apart).collect()
}


fn expected_hits() -> Vec<Vec<usize>> {
    let same = JUDGED.iter().flat_map(|_| [vec![PAIR], vec![1, 1]]);
    let two_alerts = || vec![1, 1];
    let mut other = vec![two_alerts(); OTHER_PAIRS];
    if let Some(count) = other.get_mut(1) {
        *count = vec![PAIR];
    }
    same.chain(other).collect()
}


#[test]
fn the_repeats_are_counted_by_the_object_of_each_rule() -> TestResult {
    assert_eq!(hits(&parsed(SHIPPED_RULES)?)?, expected_hits());
    Ok(())
}


#[test]
fn no_fold_of_these_rules_can_be_changed_unseen() -> TestResult {
    let of_an_hour = [WEB, KEY, STOPPED, UNKNOWN, TAMPER].map(|rule| (rule, "window_seconds: 3600", "window_seconds: 86400"));
    let of_a_day = [(DISKS, "window_seconds: 86400", "window_seconds: 3600")];
    let keys = [
        (WEB, "process.name", "event.kind"),
        (WEB, "host.name", "event.kind"),
        (KEY, "source.ip", "event.kind"),
        (KEY, "host.name", "event.kind"),
        (STOPPED, "service.name", "event.kind"),
        (STOPPED, "event.action", "event.kind"),
        (STOPPED, "host.name", "event.kind"),
        (UNKNOWN, "service.name", "event.kind"),
        (UNKNOWN, "event.action", "event.kind"),
        (UNKNOWN, "host.name", "event.kind"),
        (DISKS, "event.action", "event.kind"),
        (DISKS, "host.name", "event.kind"),
        (TAMPER, "event.action", "event.kind"),
        (TAMPER, "- event.action", "- agent.id"),
    ];
    of_an_hour
        .into_iter()
        .chain(of_a_day)
        .chain(keys)
        .try_for_each(|(rule, old, new)| -> TestResult {
            let seen = parsed(&mutated(rule, old, new)?).map_or(Ok(true), |rules| hits(&rules).map(|found| found != expected_hits()))?;
            assert!(seen, "{rule}: {old} made {new} is unseen");
            Ok(())
        })
}


/// The bus gives an event hours after its own time: it is judged all the same.
#[test]
fn a_late_event_is_judged() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let events = [
        run("33", "id", false)?,
        login("203.0.113.10")?,
        unit("suricata_stopped", "suricata.service")?,
        unit("watched_unit_unknown", "suricata.service")?,
        disks("disk_covered")?,
        tamper("stop_refused")?,
    ];
    events.into_iter().zip(JUDGED).try_for_each(|(event, rule)| -> TestResult {
        let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(START_MS) * NANOS_PER_MS)?.format(&Rfc3339)?;
        let dated = with(event, "/@timestamp", json!(time))?;
        let alerts = step_received(&mut State::default(), &rules, "e1", Some(START_MS + LATE_MS), &dated);
        assert_eq!(alerts.iter().map(|alert| alert.rule_id.as_str()).collect::<Vec<_>>(), [rule]);
        Ok(())
    })
}


/// The record of a tamper line of one agent, as the service builds it from the shipped rule.
fn tampered(rules: &RuleSet, agent: &str, host: &str) -> Result<AlertRecord, TestError> {
    let mut line = tamper("marker_invalid")?;
    line.as_object_mut()
        .ok_or("the line is not an object")?
        .insert("host".to_owned(), json!({ "name": host }));
    let alert = step_received(&mut State::default(), rules, "e1", Some(START_MS), &line)
        .into_iter()
        .find(|alert| alert.rule_id == TAMPER)
        .ok_or("no tamper alert")?;
    Ok(record_of("default", (alert, Some(agent.to_owned()), Subject::default())))
}


#[test]
fn a_tamper_line_names_its_machine_and_two_machines_give_two_alerts() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    let records = [
        tampered(&rules, "nas", "nas-1.lan")?,
        tampered(&rules, "web", "web-1")?,
        tampered(&rules, "web", "web-1")?,
    ];
    let names = records
        .iter()
        .map(|record| Ok(alert_of(record, 0)?.host_name))
        .collect::<Result<Vec<_>, TestError>>()?;
    assert_eq!(names, [Some("nas-1.lan".to_owned()), Some("web-1".to_owned()), Some("web-1".to_owned())]);
    let keys: Vec<Option<String>> = records.iter().map(|record| dedupe_input_at(record, 0).map(|input| input.key)).collect();
    assert_eq!(keys.iter().flatten().count(), records.len());
    assert_ne!(keys.first(), keys.get(1));
    assert_eq!(keys.get(1), keys.last());
    Ok(())
}
