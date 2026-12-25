#![cfg(unix)]

#[path = "rule_pack_support/types.rs"]
mod types;


use alerts::id::alert_id;
use serde_json::{json, Value};
use sigma_sql::mapping::parse_mapping;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use stream_correlation::correlation::CorrelationRule;
use stream_correlation::engine::step_received;
use stream_correlation::field::event_time_ms;
use stream_correlation::pack_reload::load_pack;
use stream_correlation::ruleset::{parse_ruleset, RuleSet};
use stream_correlation::trim::{trim_state, WindowBudget};
use stream_correlation::types::RuleTexts;
use stream_correlation::window::{Alert, State};
use tempfile::{tempdir_in, TempDir};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use types::{TestError, TestResult};


const SHIPPED_MAPPING: &str = include_str!("../../../deploy/compose/config/detection-mapping.yaml");


const SHIPPED_RULES: &str = include_str!("../../../deploy/compose/config/detection-rules.yaml");


const CORRELATION_COUNT: usize = 9;


const EVENT_MS: i64 = 1_797_760_800_000;


const SECOND_MS: i64 = 1000;


const NANOS_PER_MS: i128 = 1_000_000;


const THREE_HOURS_MS: i64 = 10_800_000;


const PAIR: usize = 2;


const REFUSALS: usize = 10;


const REFUSALS_BEFORE_GUESS: usize = 5;


const SEVERAL_EVENTS_MAPPING: &str = "  authentication:
    event_category: authentication
    fields:
      Dataset: event.dataset
      Action: event.action
      Outcome: event.outcome
      SourceIp: source.ip
";


const SEVERAL_EVENTS_RULES: &str = "---
title: SSH password refused
id: ssh-password-refused
logsource:
  category: authentication
detection:
  selection:
    Dataset|startswith: journald.
    Action: ssh_login_password
    Outcome: failure
  condition: selection
---
title: SSH password accepted
id: ssh-password-accepted
logsource:
  category: authentication
detection:
  selection:
    Dataset|startswith: journald.
    Action: ssh_login_password
    Outcome: success
  condition: selection
---
title: SSH password refused seen
id: ssh-password-refused-seen
correlation:
  type: event_count
  rules:
    - ssh-password-refused
  group-by:
    - host.name
    - source.ip
  timespan: 10m
  condition:
    gte: 10
---
title: SSH password guessed
id: ssh-password-guessed
correlation:
  type: temporal_ordered
  rules:
    - ssh-password-refused
    - ssh-password-refused
    - ssh-password-refused
    - ssh-password-refused
    - ssh-password-refused
    - ssh-password-accepted
  group-by:
    - host.name
    - source.ip
  timespan: 10m
";


const OTHER_HOSTS: usize = 12;


const THOUSAND: usize = 1_000;


const FLOOD_BUDGET_BYTES: usize = 16_384;


const CONTAINER: &str = r#","container":{"id":"c0ffee","runtime":"docker"}"#;


/// One event of a case and when the bus stored it.
struct Received {
    line: String,
    received_ms: i64,
}


struct Case {
    rule: &'static str,
    events: Vec<Received>,
    negative: String,
}


fn scratch() -> Result<TempDir, std::io::Error> {
    tempdir_in(env!("CARGO_TARGET_TMPDIR"))
}


fn process(id: &str, name: &str, executable: &str, container: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["process"],"type":["start"]}},"process":{{"executable":"{executable}","name":"{name}"}},"host":{{"name":"h1"}}{container}}}"#
    )
}


fn network(id: &str, rule: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["network"],"type":["info"],"dataset":"suricata.alert"}},"source":{{"ip":"10.0.0.2"}},"host":{{"name":"h1"}}{rule}}}"#
    )
}


fn canary(id: &str, dataset: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["network"],"dataset":"{dataset}"}},"source":{{"ip":"10.0.0.2"}},"destination":{{"port":23}}}}"#
    )
}


fn file(id: &str, decoy: u8) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"id":"{id}","kind":"event","category":["file"],"type":["access"]}},"file":{{"path":"/root/x"}},"ostyr":{{"file":{{"decoy":{decoy}}}}},"host":{{"name":"h1"}}}}"#
    )
}


fn at_second(line: &str, second: usize) -> Received {
    Received {
        line: line.replace("T10:00:00Z", &format!("T10:00:{second:02}Z")),
        received_ms: EVENT_MS + second as i64 * SECOND_MS,
    }
}


fn once(line: String) -> Vec<Received> {
    vec![at_second(&line, 0)]
}


fn lines_of(events: &[Received]) -> String {
    events.iter().map(|event| format!("{}\n", event.line)).collect()
}


fn cases() -> Vec<Case> {
    let alert = r#","rule":{"name":"ET SCAN probe","id":"2001"}"#;
    let bin = "/usr/bin/x";
    vec![
        Case {
            rule: "whoami-run-seen",
            events: once(process("w1", "whoami", "/usr/bin/whoami", "")),
            negative: process("w2", "whoamix", bin, ""),
        },
        Case {
            rule: "decoy-file-opened-seen",
            events: once(file("d1", 1)),
            negative: file("d2", 0),
        },
        Case {
            rule: "tmp-process-seen",
            events: once(process("a1", "x", "/dev/shm/x", "")),
            negative: process("a2", "x", "/tmpfile/x", ""),
        },
        Case {
            rule: "tmp-process-seen",
            events: once(process("a3", "x", "/var/tmp/x", "")),
            negative: process("a4", "x", "/var/tmpx/x", ""),
        },
        Case {
            rule: "tmp-process-seen",
            events: once(process("a5", "x", "/tmp/x", "")),
            negative: process("a6", "x", "/usr/tmp/x", ""),
        },
        Case {
            rule: "ids-alert-seen",
            events: once(network("n1", alert)),
            negative: network("n2", ""),
        },
        Case {
            rule: "container-escape-tool-seen",
            events: once(process("c1", "nsenter", "/usr/bin/nsenter", CONTAINER)),
            negative: process("c2", "nsenter", "/usr/bin/nsenter", ""),
        },
        Case {
            rule: "container-escape-tool-seen",
            events: once(process("c3", "apt-get", "/usr/bin/apt-get", CONTAINER)),
            negative: process("c4", "apt-getx", bin, CONTAINER),
        },
        Case {
            rule: "container-shell-seen",
            events: once(process("s1", "bash", "/bin/bash", CONTAINER)),
            negative: process("s2", "bash", "/bin/bash", ""),
        },
        Case {
            rule: "account-change-seen",
            events: once(process("u1", "useradd", "/usr/sbin/useradd", "")),
            negative: process("u2", "useraddx", bin, ""),
        },
        Case {
            rule: "account-change-seen",
            events: once(process("u3", "crontab", "/usr/bin/crontab", CONTAINER)),
            negative: process("u4", "cron", "/usr/sbin/cron", ""),
        },
        Case {
            rule: "container-escape-tool-seen",
            events: once(process("v1", "chroot", "/usr/bin/chroot", CONTAINER)),
            negative: process("m1", "chrootx", bin, CONTAINER),
        },
        Case {
            rule: "container-escape-tool-seen",
            events: once(process("v2", "apt", "/usr/bin/apt", CONTAINER)),
            negative: process("m2", "aptx", bin, CONTAINER),
        },
        Case {
            rule: "container-escape-tool-seen",
            events: once(process("v3", "dpkg", "/usr/bin/dpkg", CONTAINER)),
            negative: process("m3", "dpkgx", bin, CONTAINER),
        },
        Case {
            rule: "container-escape-tool-seen",
            events: once(process("v4", "pip", "/usr/bin/pip", CONTAINER)),
            negative: process("m4", "pipx", bin, CONTAINER),
        },
        Case {
            rule: "container-shell-seen",
            events: once(process("v5", "sh", "/usr/bin/sh", CONTAINER)),
            negative: process("m5", "shx", bin, CONTAINER),
        },
        Case {
            rule: "account-change-seen",
            events: once(process("v6", "usermod", "/usr/bin/usermod", "")),
            negative: process("m6", "usermodx", bin, ""),
        },
        Case {
            rule: "account-change-seen",
            events: once(process("v7", "adduser", "/usr/bin/adduser", "")),
            negative: process("m7", "adduserx", bin, ""),
        },
        Case {
            rule: "account-change-seen",
            events: once(process("v8", "at", "/usr/bin/at", "")),
            negative: process("m8", "atx", bin, ""),
        },
        Case {
            rule: "canary-hit-seen",
            events: once(canary("k1", "collector.canary_hit")),
            negative: canary("k2", "collector.canary_hits"),
        },
        Case {
            rule: "canary-summary-seen",
            events: once(canary("k3", "collector.canary_summary")),
            negative: canary("k4", "collector.netflow"),
        },
    ]
}


fn write_pack(pack: &Path, rules: &str, mapping: &str, with_positive: bool) -> TestResult {
    let all = cases();
    let manifest_cases: String = all
        .iter()
        .enumerate()
        .map(|(i, case)| {
            let count = u32::from(with_positive);
            format!(
                "  - name: p{i}\n    events: p{i}.jsonl\n    expect:\n      - rule: {rule}\n        count: {count}\n  - name: n{i}\n    events: n{i}.jsonl\n    expect:\n      - rule: {rule}\n        count: 0\n",
                rule = case.rule
            )
        })
        .collect();
    fs::create_dir_all(pack)?;
    fs::write(
        pack.join("pack.yaml"),
        format!("mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus:\n{manifest_cases}"),
    )?;
    fs::write(pack.join("ecs.yaml"), mapping)?;
    fs::write(pack.join("rules.yml"), rules)?;
    all.iter().enumerate().try_for_each(|(i, case)| -> TestResult {
        fs::write(pack.join(format!("p{i}.jsonl")), lines_of(&case.events))?;
        fs::write(pack.join(format!("n{i}.jsonl")), format!("{}\n", case.negative))?;
        Ok(())
    })
}


fn loads(rules: &str, mapping: &str) -> Result<bool, std::io::Error> {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, rules, mapping, true).map_err(std::io::Error::other)?;
    Ok(load_pack(&pack).is_ok())
}


#[test]
fn every_shipped_rule_matches_its_event_and_rejects_its_near_miss() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, true)?;
    assert_eq!(load_pack(&pack)?.correlations.len(), CORRELATION_COUNT);
    Ok(())
}


#[test]
fn the_corpus_alerts_when_the_positives_are_expected_to_miss() -> TestResult {
    let dir = scratch()?;
    let pack = dir.path().join("pack");
    write_pack(&pack, SHIPPED_RULES, SHIPPED_MAPPING, false)?;
    assert!(load_pack(&pack).is_err());
    Ok(())
}


#[test]
fn a_wrong_field_name_in_a_rule_is_caught() -> TestResult {
    let mutant = SHIPPED_RULES.replace("ContainerId|exists: true", "ContainerIdent|exists: true");
    assert_ne!(mutant, SHIPPED_RULES);
    assert!(!loads(&mutant, SHIPPED_MAPPING)?);
    let wrong_map = SHIPPED_MAPPING.replace("RuleName: rule.name", "RuleName: rule.label");
    assert_ne!(wrong_map, SHIPPED_MAPPING);
    assert!(!loads(SHIPPED_RULES, &wrong_map)?);
    Ok(())
}


#[test]
fn a_rule_that_ignores_the_container_is_caught() -> TestResult {
    let mutant = SHIPPED_RULES.replace("    ContainerId|exists: true\n", "");
    assert_ne!(mutant, SHIPPED_RULES);
    assert!(!loads(&mutant, SHIPPED_MAPPING)?);
    Ok(())
}


#[test]
fn a_dropped_rule_is_caught() -> TestResult {
    let start = SHIPPED_RULES.find("---\ntitle: Account or scheduled").ok_or("account rule missing")?;
    let mutant = SHIPPED_RULES.get(..start).ok_or("cut")?;
    assert!(!loads(mutant, SHIPPED_MAPPING)?);
    Ok(())
}


#[test]
fn the_ids_correlation_groups_by_host_and_rule() -> TestResult {
    let start = SHIPPED_RULES.find("id: ids-alert-seen").ok_or("ids rule missing")?;
    let block = SHIPPED_RULES.get(start..).ok_or("cut")?;
    let end = block.find("\n---").unwrap_or(block.len());
    let group = block.get(..end).ok_or("cut")?;
    assert!(group.contains("  group-by:\n    - host.name\n    - rule.name\n"));
    Ok(())
}


fn parsed(rules: &str) -> Result<RuleSet, TestError> {
    let texts = RuleTexts::from([("detection-rules.yaml".to_owned(), rules.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(SHIPPED_MAPPING)?)?)
}


/// One event as the engine receives it.
struct Delivery {
    id: String,
    event: Value,
    received_ms: i64,
}


fn restamped(event: &Value, at_ms: i64) -> Result<Value, TestError> {
    let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * NANOS_PER_MS)?.format(&Rfc3339)?;
    let mut changed = event.clone();
    changed
        .as_object_mut()
        .ok_or("not an object")?
        .insert("@timestamp".to_owned(), json!(time));
    Ok(changed)
}


/// The case's first event dated 9999-12-31 by another host, stored just before the window of the case.
fn far_event(first: &Received, timespan_ms: i64) -> Result<Delivery, TestError> {
    let mut event: Value = serde_json::from_str(&first.line)?;
    let fields = event.as_object_mut().ok_or("not an object")?;
    fields.insert("@timestamp".to_owned(), json!("9999-12-31T23:59:59Z"));
    fields.insert("host".to_owned(), json!({"name": "other"}));
    Ok(Delivery {
        id: "far".to_owned(),
        event,
        received_ms: first.received_ms - timespan_ms - 1,
    })
}


fn on_time(events: &[Received]) -> Result<Vec<Delivery>, TestError> {
    events
        .iter()
        .enumerate()
        .map(|(i, received)| {
            Ok(Delivery {
                id: format!("case-{i}"),
                event: serde_json::from_str(&received.line)?,
                received_ms: received.received_ms,
            })
        })
        .collect()
}


/// The same events three hours past the rule's window, each behind a newer line of its own key.
fn behind_newer_lines(events: &[Received], timespan_ms: i64) -> Result<Vec<Delivery>, TestError> {
    let pairs = on_time(events)?
        .into_iter()
        .map(|delivery| {
            let received_ms = delivery.received_ms + timespan_ms + THREE_HOURS_MS;
            let newer = Delivery {
                id: format!("newer-{}", delivery.id),
                event: restamped(&delivery.event, received_ms)?,
                received_ms,
            };
            Ok([newer, Delivery { received_ms, ..delivery }])
        })
        .collect::<Result<Vec<[Delivery; PAIR]>, TestError>>()?;
    Ok(pairs.into_iter().flatten().collect())
}


/// True when the rule alerts on exactly the case's events, at their own times, whatever the date in 9999 sent before them.
fn judged(rules: &RuleSet, rule: &CorrelationRule, events: &[Received], deliveries: Vec<Delivery>) -> Result<bool, TestError> {
    let far = far_event(events.first().ok_or("a case without an event")?, rule.timespan_ms)?;
    let mut state = State::default();
    let alerts: Vec<Alert> = std::iter::once(far)
        .chain(deliveries)
        .flat_map(|delivery| step_received(&mut state, rules, &delivery.id, Some(delivery.received_ms), &delivery.event))
        .collect();
    let ids: Vec<String> = (0..events.len()).map(|i| format!("case-{i}")).collect();
    let times = events
        .iter()
        .map(|received| Ok(event_time_ms(&serde_json::from_str(&received.line)?)?))
        .collect::<Result<Vec<i64>, TestError>>()?;
    let whole = alerts.iter().any(|alert| {
        alert.rule_id == rule.id && alert.event_ids == ids && Some(&alert.first_ms) == times.first() && Some(&alert.last_ms) == times.last()
    });
    Ok(whole && state.counters.late == 0 && state.counters.ahead == 1)
}


fn passes(events: &[Received], timespan_ms: i64) -> Result<[Vec<Delivery>; PAIR], TestError> {
    Ok([on_time(events)?, behind_newer_lines(events, timespan_ms)?])
}


fn judged_on_time_and_late(rules: &RuleSet, rule: &CorrelationRule, events: &[Received]) -> Result<bool, TestError> {
    passes(events, rule.timespan_ms)?
        .into_iter()
        .try_fold(true, |all, deliveries| Ok(judged(rules, rule, events, deliveries)? && all))
}


/// The rules without a case, or with a case whose events, on time or late, do not raise them.
fn rules_blind_to_a_case(rules: &RuleSet, all: &[Case]) -> Result<Vec<String>, TestError> {
    rules.correlations.iter().try_fold(Vec::new(), |mut blind, rule| {
        let verdicts = all
            .iter()
            .filter(|case| case.rule == rule.id)
            .map(|case| judged_on_time_and_late(rules, rule, &case.events))
            .collect::<Result<Vec<bool>, _>>()?;
        if verdicts.is_empty() || verdicts.contains(&false) {
            blind.push(rule.id.clone());
        }
        Ok(blind)
    })
}


#[test]
fn every_shipped_rule_judges_a_late_event() -> TestResult {
    let rules = parsed(SHIPPED_RULES)?;
    assert_eq!(rules.correlations.len(), CORRELATION_COUNT);
    assert_eq!(rules_blind_to_a_case(&rules, &cases())?, Vec::<String>::new());
    Ok(())
}


#[test]
fn a_shipped_rule_over_several_events_or_without_a_case_is_named() -> TestResult {
    let start = SHIPPED_RULES.find("id: account-change-seen").ok_or("account rule missing")?;
    let (before, block) = SHIPPED_RULES.split_at(start);
    let several = format!("{before}{}", block.replacen("gte: 1", "gte: 2", 1));
    assert_ne!(several, SHIPPED_RULES);
    assert_eq!(rules_blind_to_a_case(&parsed(&several)?, &cases())?, ["account-change-seen"]);
    let renamed = SHIPPED_RULES.replace("id: whoami-run-seen", "id: whoami-new-seen");
    assert_eq!(rules_blind_to_a_case(&parsed(&renamed)?, &cases())?, ["whoami-new-seen"]);
    Ok(())
}


fn login(outcome: &str) -> String {
    format!(
        r#"{{"@timestamp":"2026-12-20T10:00:00Z","ecs":{{"version":"8.11"}},"event":{{"kind":"event","category":["authentication"],"type":["info"],"dataset":"journald.log","action":"ssh_login_password","outcome":"{outcome}"}},"source":{{"ip":"192.0.2.7"}},"host":{{"name":"h1"}}}}"#
    )
}


fn refusals(count: usize) -> Vec<Received> {
    (0..count).map(|i| at_second(&login("failure"), i)).collect()
}


fn guessed_after(count: usize) -> Vec<Received> {
    refusals(count).into_iter().chain([at_second(&login("success"), count)]).collect()
}


fn several_events_cases(refused: usize, before_guess: usize) -> Vec<Case> {
    [
        ("ssh-password-refused-seen", refusals(refused)),
        ("ssh-password-guessed", guessed_after(before_guess)),
    ]
    .into_iter()
    .map(|(rule, events)| Case {
        rule,
        events,
        negative: String::new(),
    })
    .collect()
}


fn several_events_rules() -> Result<RuleSet, TestError> {
    let mapping = SHIPPED_MAPPING.replace("services:\n", &format!("{SEVERAL_EVENTS_MAPPING}services:\n"));
    let texts = RuleTexts::from([("several.yaml".to_owned(), SEVERAL_EVENTS_RULES.to_owned())]);
    Ok(parse_ruleset(&texts, &parse_mapping(&mapping)?)?)
}


#[test]
fn a_rule_over_several_events_passes_with_its_whole_case_and_is_named_one_event_short() -> TestResult {
    let rules = several_events_rules()?;
    let whole = several_events_cases(REFUSALS, REFUSALS_BEFORE_GUESS);
    assert_eq!(rules_blind_to_a_case(&rules, &whole)?, Vec::<String>::new());
    let short = several_events_cases(REFUSALS - 1, REFUSALS_BEFORE_GUESS - 1);
    assert_eq!(
        rules_blind_to_a_case(&rules, &short)?,
        ["ssh-password-refused-seen", "ssh-password-guessed"]
    );
    Ok(())
}


#[test]
fn a_case_is_judged_on_time_then_three_hours_past_the_window_behind_newer_lines() -> TestResult {
    let events = refusals(PAIR);
    let [prompt, late] = passes(&events, SECOND_MS)?;
    let seen = |deliveries: &[Delivery]| -> Result<Vec<(String, i64, i64)>, TestError> {
        deliveries
            .iter()
            .map(|delivery| {
                let age = delivery.received_ms - event_time_ms(&delivery.event)?;
                Ok((delivery.id.clone(), delivery.received_ms - EVENT_MS, age))
            })
            .collect()
    };
    let behind = SECOND_MS + THREE_HOURS_MS;
    let row = |id: &str, received: i64, age: i64| (id.to_owned(), received, age);
    assert_eq!(seen(&prompt)?, [row("case-0", 0, 0), row("case-1", SECOND_MS, 0)]);
    assert_eq!(
        seen(&late)?,
        [
            row("newer-case-0", behind, 0),
            row("case-0", behind, behind),
            row("newer-case-1", behind + SECOND_MS, 0),
            row("case-1", behind + SECOND_MS, behind),
        ]
    );
    Ok(())
}


/// The ids of the alerts of one rule when the case is delivered twice.
fn alert_ids_of_a_case_given_twice(rules: &RuleSet, rule: &str, events: &[Received]) -> Result<Vec<String>, TestError> {
    let mut state = State::default();
    let twice = on_time(events)?.into_iter().chain(on_time(events)?);
    Ok(twice
        .flat_map(|delivery| step_received(&mut state, rules, &delivery.id, Some(delivery.received_ms), &delivery.event))
        .filter(|alert| alert.rule_id == rule)
        .map(|alert| alert_id("a", &alert.rule_id, &alert.event_ids))
        .collect())
}


#[test]
fn a_guess_delivered_twice_needs_its_five_refusals_and_gives_one_alert_id() -> TestResult {
    let rules = several_events_rules()?;
    let guessed = |refused: usize| alert_ids_of_a_case_given_twice(&rules, "ssh-password-guessed", &guessed_after(refused));
    assert_eq!(guessed(REFUSALS_BEFORE_GUESS - PAIR)?, Vec::<String>::new());
    assert_eq!(guessed(REFUSALS_BEFORE_GUESS - 1)?, Vec::<String>::new());
    let whole = guessed(REFUSALS_BEFORE_GUESS)?;
    assert_eq!((whole.len(), whole.iter().collect::<BTreeSet<_>>().len()), (PAIR, 1));
    let sprayed = alert_ids_of_a_case_given_twice(&rules, "ssh-password-refused-seen", &refusals(REFUSALS / PAIR))?;
    assert_eq!(sprayed, Vec::<String>::new());
    Ok(())
}


/// Five or more refusals of `victim` in a flood that weighs far over the budget, then the right password, as detection trims after each batch.
fn guess_in_a_flood(refused: usize, other_hosts: usize) -> Result<(Vec<String>, State), TestError> {
    let rules = several_events_rules()?;
    let budget = WindowBudget {
        live: FLOOD_BUDGET_BYTES,
        late: FLOOD_BUDGET_BYTES,
    };
    let mut state = State::default();
    let refusal: Value = serde_json::from_str(&login("failure"))?;
    (0..refused).for_each(|i| {
        step_received(&mut state, &rules, &format!("victim-{i}"), Some(EVENT_MS), &refusal);
    });
    (0..other_hosts).try_for_each(|host| -> TestResult {
        let sent: Value = serde_json::from_str(&login("failure").replace("\"h1\"", &format!("\"other{host}\"")))?;
        (0..REFUSALS - 1).for_each(|i| {
            step_received(&mut state, &rules, &format!("other-{host}-{i}"), Some(EVENT_MS), &sent);
        });
        Ok(())
    })?;
    trim_state(&mut state, budget);
    let accepted: Value = serde_json::from_str(&login("success"))?;
    let fired = step_received(&mut state, &rules, "victim-in", Some(EVENT_MS + SECOND_MS), &accepted);
    let guessed = fired.into_iter().filter(|alert| alert.rule_id == "ssh-password-guessed");
    Ok((guessed.map(|alert| alert.event_ids.join(" ")).collect(), state))
}


#[test]
fn a_guess_fires_over_the_budget_whether_the_victim_is_light_or_the_heaviest() -> TestResult {
    let (light, flooded) = guess_in_a_flood(REFUSALS_BEFORE_GUESS, OTHER_HOSTS)?;
    assert_eq!(light, ["victim-0 victim-1 victim-2 victim-3 victim-4 victim-in"]);
    assert!(flooded.counters.trimmed_hits > 0);
    let (heavy, cut) = guess_in_a_flood(THOUSAND, 0)?;
    assert_eq!(heavy.len(), 1);
    assert!(heavy.iter().all(|ids| ids.contains("victim-999 victim-in") && !ids.contains("victim-0 ")));
    assert!(cut.counters.trimmed_hits > 0);
    Ok(())
}
