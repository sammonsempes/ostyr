use crate::types::TestResult;
use oncall::stack_judge::{judge, mark_sent, serving};
use oncall::stack_model::{Cause, Judged, Problem, ServiceRecord, StackSettings, StackView};
use oncall::stack_read::{parse_containers, parse_line};
use oncall::types::StackRecords;


const BOOT: u64 = 1_000;


const TICK: u64 = 60;


const UNHEALTHY_AFTER: u64 = 600;


const NOT_SERVING_AFTER: u64 = 2_100;


const SETTLED_AFTER: u64 = 1_800;


const REPEAT_AFTER: u64 = 86_400;


const START_PERIOD: u64 = 1_890;


const WORST_UPGRADE: u64 = 806;


const EVEN: u64 = 2;


const COUNT_BEFORE: u64 = 14;


const UNHEALTHY_TICKS: u64 = 12;


const CRASH_TICKS: u64 = 32;


const LAST_TICK: u64 = 60;


/// One bad reading in this many, so a flapping service is never steady for half an hour.
const FLAP_TICKS: u64 = 5;


fn id(number: u64) -> String {
    format!("{number:064x}")
}


fn container(number: u64, status: &str, restarts: u64, service: &str) -> String {
    format!("{} {status} 0 {restarts} unless-stopped {service}", id(number))
}


fn view(lines: &[String]) -> StackView {
    let asked: Vec<String> = lines.iter().filter_map(|line| line.split(' ').next()).map(str::to_string).collect();
    StackView {
        docker: Some(parse_containers(&lines.join("\n"), &asked)),
        settings_refused: false,
        disks: Vec::new(),
        events: None,
        files: Vec::new(),
        ends: None,
    }
}


fn unread() -> StackView {
    StackView {
        docker: None,
        settings_refused: false,
        disks: Vec::new(),
        events: None,
        files: Vec::new(),
        ends: None,
    }
}


fn expecting(name: &str) -> StackSettings {
    StackSettings {
        expected: vec![name.to_string()],
        ..StackSettings::default()
    }
}


fn tick_with(records: &mut StackRecords, seen: &StackView, settings: &StackSettings, now: u64) -> Judged {
    let judged = judge(records, seen, settings, now);
    *records = judged.records.clone();
    judged
}


fn tick(records: &mut StackRecords, line: String, now: u64) -> Judged {
    tick_with(records, &view(&[line]), &StackSettings::default(), now)
}


fn is_quiet(judged: &Judged) -> bool {
    judged.problems.is_empty() && judged.recovered.is_empty()
}


fn problem(name: &str, cause: Cause, seconds: u64, restarts: u64) -> Problem {
    Problem {
        name: name.to_string(),
        cause,
        seconds,
        restarts,
    }
}


fn record_of(records: &StackRecords, name: &str) -> Result<ServiceRecord, Box<dyn std::error::Error>> {
    Ok(records.get(name).cloned().ok_or("no record")?)
}


/// A service reported at `BOOT + UNHEALTHY_AFTER`, and its records after the send.
fn reported(number: u64) -> Result<StackRecords, Box<dyn std::error::Error>> {
    let mut records = StackRecords::new();
    tick(&mut records, container(number, "running unhealthy", 0, "web"), BOOT);
    let judged = tick(&mut records, container(number, "running unhealthy", 0, "web"), BOOT + UNHEALTHY_AFTER);
    assert_eq!(judged.problems, vec![problem("web", Cause::Unhealthy, UNHEALTHY_AFTER, 0)]);
    Ok(mark_sent(&records, &judged, BOOT + UNHEALTHY_AFTER))
}


#[test]
fn an_upgrade_of_806_seconds_is_never_reported() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running healthy", 0, "hunt"), BOOT);
    (0..=LAST_TICK).try_for_each(|i| -> TestResult {
        let elapsed = i * TICK;
        let status = match elapsed {
            0..=WORST_UPGRADE if i > 0 && i <= UNHEALTHY_TICKS => "restarting unhealthy",
            0..=WORST_UPGRADE => "running starting",
            _ => "running healthy",
        };
        let restarts = i.min(WORST_UPGRADE / TICK);
        let judged = tick(&mut records, container(EVEN, status, restarts, "hunt"), BOOT + TICK + elapsed);
        assert!(is_quiet(&judged), "{elapsed}: {judged:?}");
        Ok(())
    })?;
    assert_eq!(record_of(&records, "hunt")?.not_serving_since, None);
    Ok(())
}


#[test]
fn a_start_that_never_ends_is_reported_at_2100_seconds() -> TestResult {
    let mut records = StackRecords::new();
    assert!(is_quiet(&tick(&mut records, container(1, "running starting", 0, "sla"), BOOT)));
    assert!(is_quiet(&tick(
        &mut records,
        container(1, "running unhealthy", 0, "sla"),
        BOOT + START_PERIOD
    )));
    let before = tick(&mut records, container(1, "running unhealthy", 0, "sla"), BOOT + NOT_SERVING_AFTER - 1);
    assert!(is_quiet(&before), "{before:?}");
    let judged = tick(&mut records, container(1, "running unhealthy", 0, "sla"), BOOT + NOT_SERVING_AFTER);
    assert_eq!(judged.problems, vec![problem("sla", Cause::NotSteady, NOT_SERVING_AFTER, 0)]);
    Ok(())
}


#[test]
fn unhealthy_is_reported_at_600_seconds() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running unhealthy", 1, "web"), BOOT);
    assert!(is_quiet(&tick(
        &mut records,
        container(1, "running unhealthy", 1, "web"),
        BOOT + UNHEALTHY_AFTER - 1
    )));
    let mut healed = records.clone();
    let judged = tick(&mut records, container(1, "running unhealthy", 1, "web"), BOOT + UNHEALTHY_AFTER);
    assert_eq!(judged.problems, vec![problem("web", Cause::Unhealthy, UNHEALTHY_AFTER, 1)]);
    assert!(is_quiet(&tick(
        &mut healed,
        container(1, "running healthy", 1, "web"),
        BOOT + UNHEALTHY_AFTER
    )));
    assert_eq!(record_of(&healed, "web")?.unhealthy_since, None);
    let again = BOOT + UNHEALTHY_AFTER + TICK;
    assert!(is_quiet(&tick(&mut healed, container(1, "running unhealthy", 1, "web"), again)));
    assert_eq!(record_of(&healed, "web")?.unhealthy_since, Some(again));
    Ok(())
}


#[test]
fn a_container_that_does_not_run_is_told_by_the_long_rule() -> TestResult {
    [
        "paused unhealthy",
        "restarting unhealthy",
        "created none",
        "exited unhealthy",
        "dead unhealthy",
    ]
    .iter()
    .try_for_each(|status| -> TestResult {
        let mut records = StackRecords::new();
        tick(&mut records, container(1, status, 0, "web"), BOOT);
        assert!(
            is_quiet(&tick(&mut records, container(1, status, 0, "web"), BOOT + UNHEALTHY_AFTER)),
            "{status}"
        );
        assert!(is_quiet(&tick(
            &mut records,
            container(1, status, 0, "web"),
            BOOT + NOT_SERVING_AFTER - 1
        )));
        let judged = tick(&mut records, container(1, status, 0, "web"), BOOT + NOT_SERVING_AFTER);
        let ended = ["created", "exited", "dead"].iter().any(|state| status.starts_with(state));
        let cause = if ended { Cause::Stopped } else { Cause::NotSteady };
        assert_eq!(judged.problems, vec![problem("web", cause, NOT_SERVING_AFTER, 0)], "{status}");
        Ok(())
    })
}


#[test]
fn a_loop_between_restarting_unhealthy_and_starting_is_reported_at_2100_seconds() -> TestResult {
    let mut records = StackRecords::new();
    let ticks = NOT_SERVING_AFTER / TICK;
    (0..ticks).try_for_each(|i| -> TestResult {
        let status = if i.is_multiple_of(EVEN) {
            "restarting unhealthy"
        } else {
            "running starting"
        };
        let judged = tick(&mut records, container(1, status, i, "hunt"), BOOT + i * TICK);
        assert!(is_quiet(&judged), "{i}: {judged:?}");
        Ok(())
    })?;
    let judged = tick(&mut records, container(1, "running starting", ticks, "hunt"), BOOT + NOT_SERVING_AFTER);
    assert_eq!(judged.problems, vec![problem("hunt", Cause::NotSteady, NOT_SERVING_AFTER, ticks)]);
    Ok(())
}


#[test]
fn a_restart_loop_that_reads_healthy_each_time_is_reported() -> TestResult {
    let mut records = StackRecords::new();
    let ticks = NOT_SERVING_AFTER / TICK;
    tick(&mut records, container(1, "running healthy", 0, "oncall"), BOOT - TICK);
    (0..ticks).try_for_each(|i| -> TestResult {
        let judged = tick(&mut records, container(1, "running healthy", i + 1, "oncall"), BOOT + i * TICK);
        assert!(is_quiet(&judged), "{i}: {judged:?}");
        Ok(())
    })?;
    let judged = tick(
        &mut records,
        container(1, "running healthy", ticks + 1, "oncall"),
        BOOT + NOT_SERVING_AFTER,
    );
    assert_eq!(judged.problems, vec![problem("oncall", Cause::NotSteady, NOT_SERVING_AFTER, ticks + 1)]);
    Ok(())
}


#[test]
fn a_loop_slower_than_the_tick_is_reported_at_a_restart() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running healthy", 0, "oncall"), BOOT - TICK);
    tick(&mut records, container(1, "running healthy", 1, "oncall"), BOOT);
    let steady = tick(&mut records, container(1, "running healthy", 1, "oncall"), BOOT + SETTLED_AFTER);
    assert!(is_quiet(&steady));
    assert_eq!(record_of(&records, "oncall")?.serving_since, Some(BOOT + SETTLED_AFTER));
    let judged = tick(&mut records, container(1, "running healthy", EVEN, "oncall"), BOOT + NOT_SERVING_AFTER);
    assert_eq!(judged.problems, vec![problem("oncall", Cause::NotSteady, NOT_SERVING_AFTER, EVEN)]);
    Ok(())
}


#[test]
fn one_crash_is_never_reported() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running healthy", 0, "web"), BOOT);
    (1..=LAST_TICK).try_for_each(|i| -> TestResult {
        assert!(is_quiet(&tick(&mut records, container(1, "running healthy", 1, "web"), BOOT + i * TICK)));
        Ok(())
    })?;
    assert_eq!(record_of(&records, "web")?.not_serving_since, None);
    Ok(())
}


#[test]
fn a_crash_every_32_minutes_is_the_named_residual() -> TestResult {
    let reports = |period: u64| {
        let mut records = StackRecords::new();
        (0..=LAST_TICK * TICK)
            .map(|i| tick(&mut records, container(1, "running healthy", i / period, "web"), BOOT + i * TICK))
            .filter(|judged| !is_quiet(judged))
            .count()
    };
    assert_eq!(reports(CRASH_TICKS), 0);
    assert!(reports(CRASH_TICKS - 1) > 0);
    Ok(())
}


#[test]
fn a_first_reading_is_a_baseline() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running healthy", COUNT_BEFORE, "web"), BOOT);
    let record = record_of(&records, "web")?;
    let expected = ServiceRecord {
        container: Some(id(1)),
        restarts: COUNT_BEFORE,
        serving_since: Some(BOOT),
        ..ServiceRecord::default()
    };
    assert_eq!(record, expected);
    Ok(())
}


#[test]
fn a_count_that_goes_down_is_the_new_baseline() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running healthy", COUNT_BEFORE, "web"), BOOT);
    tick(&mut records, container(1, "running healthy", 0, "web"), BOOT + TICK);
    let lower = record_of(&records, "web")?;
    assert_eq!((lower.restarts, lower.not_serving_since), (0, None));
    let third = BOOT + TICK + TICK;
    tick(&mut records, container(1, "running healthy", 1, "web"), third);
    let risen = record_of(&records, "web")?;
    assert_eq!((risen.restarts, risen.not_serving_since, risen.serving_since), (1, Some(third), None));
    Ok(())
}


#[test]
fn a_steady_half_hour_forgets_the_past() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running starting", 0, "web"), BOOT);
    let steady = BOOT + TICK;
    tick(&mut records, container(1, "running healthy", 0, "web"), steady);
    tick(&mut records, container(1, "running healthy", 0, "web"), steady + SETTLED_AFTER - 1);
    assert_eq!(record_of(&records, "web")?.not_serving_since, Some(BOOT));
    tick(&mut records, container(1, "running healthy", 0, "web"), steady + SETTLED_AFTER);
    let settled = record_of(&records, "web")?;
    assert_eq!((settled.not_serving_since, settled.serving_since), (None, Some(steady)));
    Ok(())
}


#[test]
fn a_new_container_starts_a_new_clock_and_keeps_the_report() -> TestResult {
    let mut records = reported(1)?;
    let recreated = BOOT + NOT_SERVING_AFTER;
    assert!(is_quiet(&tick(&mut records, container(EVEN, "running starting", 0, "web"), recreated)));
    let expected = ServiceRecord {
        container: Some(id(EVEN)),
        not_serving_since: Some(recreated),
        reported_at: Some(BOOT + UNHEALTHY_AFTER),
        ..ServiceRecord::default()
    };
    assert_eq!(record_of(&records, "web")?, expected);
    let steady = recreated + TICK;
    assert!(is_quiet(&tick(&mut records, container(EVEN, "running healthy", 0, "web"), steady)));
    assert!(is_quiet(&tick(
        &mut records,
        container(EVEN, "running healthy", 0, "web"),
        steady + SETTLED_AFTER - 1
    )));
    let judged = tick(&mut records, container(EVEN, "running healthy", 0, "web"), steady + SETTLED_AFTER);
    assert_eq!((judged.recovered.clone(), judged.problems.len()), (vec!["web".to_string()], 0));
    let mut told = mark_sent(&records, &judged, steady + SETTLED_AFTER);
    assert_eq!(record_of(&told, "web")?.reported_at, None);
    assert!(is_quiet(&tick(
        &mut told,
        container(EVEN, "running healthy", 0, "web"),
        steady + SETTLED_AFTER + TICK
    )));
    Ok(())
}


#[test]
fn a_new_container_that_serves_does_not_inherit_a_steady_time() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running healthy", 0, "web"), BOOT);
    tick(&mut records, container(EVEN, "running healthy", COUNT_BEFORE, "web"), BOOT + TICK);
    let record = record_of(&records, "web")?;
    assert_eq!((record.serving_since, record.not_serving_since), (Some(BOOT + TICK), None));
    assert_eq!(record.restarts, COUNT_BEFORE);
    Ok(())
}


#[test]
fn a_leftover_container_does_not_hide_a_loop() -> TestResult {
    let mut records = StackRecords::new();
    let settings = StackSettings::default();
    let ticks = NOT_SERVING_AFTER / TICK;
    let seen = |i: u64| {
        let status = if i.is_multiple_of(EVEN) { "running healthy" } else { "running starting" };
        view(&[container(1, "exited healthy", 0, "oncall"), container(EVEN, status, i + 1, "oncall")])
    };
    tick_with(&mut records, &view(&[container(1, "exited healthy", 0, "oncall")]), &settings, BOOT);
    (1..ticks).try_for_each(|i| -> TestResult {
        let judged = tick_with(&mut records, &seen(i), &settings, BOOT + i * TICK);
        assert!(is_quiet(&judged), "{i}: {judged:?}");
        Ok(())
    })?;
    let judged = tick_with(&mut records, &seen(ticks), &settings, BOOT + NOT_SERVING_AFTER);
    assert_eq!(judged.problems, vec![problem("oncall", Cause::NotSteady, NOT_SERVING_AFTER, ticks + 1)]);
    Ok(())
}


#[test]
fn the_container_of_a_service_is_the_serving_then_the_recorded_then_the_first() -> TestResult {
    let settings = StackSettings::default();
    let starting = |number| container(number, "running starting", 0, "web");
    let mut records = StackRecords::new();
    tick_with(&mut records, &view(&[starting(1), starting(EVEN)]), &settings, BOOT);
    assert_eq!(record_of(&records, "web")?.container, Some(id(1)));
    tick_with(&mut records, &view(&[starting(EVEN), starting(1)]), &settings, BOOT + TICK);
    assert_eq!(record_of(&records, "web")?.container, Some(id(1)));
    let healthy = container(EVEN, "running healthy", 0, "web");
    tick_with(&mut records, &view(&[starting(1), healthy]), &settings, BOOT + TICK);
    let record = record_of(&records, "web")?;
    assert_eq!((record.container, record.not_serving_since), (Some(id(EVEN)), Some(BOOT)));
    Ok(())
}


#[test]
fn a_missing_expected_service_is_reported() -> TestResult {
    let mut records = StackRecords::new();
    let settings = expecting("sla");
    let present = view(&[container(1, "running healthy", 1, "sla"), container(EVEN, "running starting", 0, "gone")]);
    tick_with(&mut records, &present, &settings, BOOT);
    assert!(records.contains_key("gone"));
    let missing = BOOT + TICK;
    assert!(is_quiet(&tick_with(&mut records, &view(&[]), &settings, missing)));
    assert!(!records.contains_key("gone"));
    assert_eq!(record_of(&records, "sla")?.container, Some(id(1)));
    assert!(is_quiet(&tick_with(&mut records, &view(&[]), &settings, missing + NOT_SERVING_AFTER - 1)));
    let judged = tick_with(&mut records, &view(&[]), &settings, missing + NOT_SERVING_AFTER);
    assert_eq!(judged.problems, vec![problem("sla", Cause::NoContainer, NOT_SERVING_AFTER, 1)]);
    let back = missing + NOT_SERVING_AFTER + TICK;
    assert!(is_quiet(&tick_with(
        &mut records,
        &view(&[container(EVEN, "running starting", 0, "sla")]),
        &settings,
        back
    )));
    assert_eq!(record_of(&records, "sla")?.not_serving_since, Some(back));
    Ok(())
}


#[test]
fn an_ignored_service_has_no_record() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running unhealthy", 0, "vuln"), BOOT);
    let settings = StackSettings {
        ignored: vec!["vuln".to_string()],
        ..expecting("vuln")
    };
    let seen = view(&[container(1, "running unhealthy", 0, "vuln")]);
    assert!(is_quiet(&tick_with(&mut records, &seen, &settings, BOOT + NOT_SERVING_AFTER)));
    assert!(!records.contains_key("vuln"));
    assert_eq!(records.keys().collect::<Vec<_>>(), vec!["(docker)", "(lines)", "(settings)"]);
    Ok(())
}


#[test]
fn a_one_shot_that_ended_well_is_quiet() -> TestResult {
    let cases = [
        ("exited none 0 0 no", true),
        ("exited none 1 0 no", false),
        ("exited none 0 0 on-failure", true),
        ("exited none 1 0 on-failure", false),
        ("running starting 0 0 no", true),
        ("created none 0 0 no", false),
        ("exited none 0 0 always", false),
        ("exited healthy 0 0 unless-stopped", false),
        ("running none 0 0 always", true),
        ("running healthy 0 0 unless-stopped", true),
        ("running starting 0 0 always", false),
        ("running unhealthy 0 0 always", false),
        ("paused healthy 0 0 always", false),
        ("restarting none 0 0 always", false),
        ("dead none 0 0 always", false),
    ];
    cases.iter().try_for_each(|(fields, expected)| -> TestResult {
        let text = format!("{} {fields} shot", id(1));
        assert_eq!(serving(&parse_line(&text).ok_or("refused")?), *expected, "{fields}");
        let mut records = StackRecords::new();
        tick(&mut records, text.clone(), BOOT);
        let judged = tick(&mut records, text, BOOT + NOT_SERVING_AFTER);
        assert_eq!(judged.problems.is_empty(), *expected, "{fields}");
        Ok(())
    })
}


#[test]
fn docker_unreadable_freezes_the_services() -> TestResult {
    let settings = expecting("sla");
    let mut records = StackRecords::new();
    let mut seen = view(&[
        container(1, "running unhealthy", 0, "web"),
        container(EVEN, "running healthy", 0, "sla"),
        "x".to_string(),
    ]);
    tick_with(&mut records, &seen, &settings, BOOT);
    let before = records.clone();
    assert!(is_quiet(&tick_with(&mut records, &unread(), &settings, BOOT + TICK)));
    assert!(is_quiet(&tick_with(
        &mut records,
        &unread(),
        &settings,
        BOOT + TICK + UNHEALTHY_AFTER - 1
    )));
    let judged = tick_with(&mut records, &unread(), &settings, BOOT + TICK + UNHEALTHY_AFTER);
    assert_eq!(judged.problems, vec![problem("(docker)", Cause::DockerUnread, UNHEALTHY_AFTER, 0)]);
    let frozen = ["web", "sla", "(lines)"].iter().all(|name| records.get(*name) == before.get(*name));
    assert!(frozen, "{records:?}");
    let late = tick_with(&mut records, &unread(), &settings, BOOT + REPEAT_AFTER);
    assert_eq!(late.problems.len(), 1);
    assert_eq!(late.recovered.len(), 0);
    seen.settings_refused = true;
    let back = tick_with(&mut records, &seen, &settings, BOOT + REPEAT_AFTER);
    let names: Vec<&str> = back.problems.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["(lines)", "web"]);
    Ok(())
}


#[test]
fn a_reported_line_is_not_healthy_again_while_docker_is_unreadable() -> TestResult {
    let settings = StackSettings::default();
    let mut records = StackRecords::new();
    let garbled = view(&["x".to_string()]);
    tick_with(&mut records, &garbled, &settings, BOOT);
    let told = tick_with(&mut records, &garbled, &settings, BOOT + UNHEALTHY_AFTER);
    assert_eq!(told.problems, vec![problem("(lines)", Cause::LinesRefused, UNHEALTHY_AFTER, 0)]);
    records = mark_sent(&records, &told, BOOT + UNHEALTHY_AFTER);
    tick_with(&mut records, &unread(), &settings, BOOT + UNHEALTHY_AFTER + TICK);
    let later = tick_with(&mut records, &unread(), &settings, BOOT + UNHEALTHY_AFTER + TICK + SETTLED_AFTER);
    assert_eq!(later.recovered, Vec::<String>::new());
    Ok(())
}


#[test]
fn refused_settings_are_told_at_2100_seconds_and_recover() -> TestResult {
    let settings = StackSettings::default();
    let mut records = StackRecords::new();
    let refused = StackView {
        settings_refused: true,
        ..view(&[])
    };
    tick_with(&mut records, &refused, &settings, BOOT);
    assert!(is_quiet(&tick_with(&mut records, &refused, &settings, BOOT + UNHEALTHY_AFTER)));
    assert!(is_quiet(&tick_with(&mut records, &refused, &settings, BOOT + NOT_SERVING_AFTER - 1)));
    let told = tick_with(&mut records, &refused, &settings, BOOT + NOT_SERVING_AFTER);
    assert_eq!(told.problems, vec![problem("(settings)", Cause::SettingsRefused, NOT_SERVING_AFTER, 0)]);
    records = mark_sent(&records, &told, BOOT + NOT_SERVING_AFTER);
    let steady = BOOT + NOT_SERVING_AFTER + TICK;
    assert!(is_quiet(&tick_with(&mut records, &view(&[]), &settings, steady)));
    let judged = tick_with(&mut records, &view(&[]), &settings, steady + SETTLED_AFTER);
    assert_eq!(judged.recovered, vec!["(settings)".to_string()]);
    Ok(())
}


#[test]
fn a_message_that_was_not_sent_is_due_again() -> TestResult {
    let mut records = StackRecords::new();
    let line = |status| container(1, status, 0, "web");
    tick(&mut records, line("running unhealthy"), BOOT);
    let first = tick(&mut records, line("running unhealthy"), BOOT + UNHEALTHY_AFTER);
    let second = tick(&mut records, line("running unhealthy"), BOOT + UNHEALTHY_AFTER + TICK);
    assert_eq!((first.problems.len(), second.problems.len()), (1, 1));
    let sent = BOOT + UNHEALTHY_AFTER + TICK;
    records = mark_sent(&records, &second, sent);
    assert_eq!(record_of(&records, "web")?.reported_at, Some(sent));
    assert_eq!(record_of(&records, "(docker)")?.reported_at, None);
    assert!(is_quiet(&tick(&mut records, line("running unhealthy"), sent + TICK)));
    let steady = sent + TICK + TICK;
    tick(&mut records, line("running healthy"), steady);
    let healed = tick(&mut records, line("running healthy"), steady + SETTLED_AFTER);
    let healed_again = tick(&mut records, line("running healthy"), steady + SETTLED_AFTER + TICK);
    assert_eq!(healed.recovered, vec!["web".to_string()]);
    assert_eq!(healed_again.recovered, vec!["web".to_string()]);
    Ok(())
}


/// The records of a reported service that was steady for half an hour, the run that says so, and its time.
fn healed() -> Result<(StackRecords, Judged, u64), Box<dyn std::error::Error>> {
    let mut records = reported(1)?;
    let steady = BOOT + UNHEALTHY_AFTER + TICK;
    assert!(is_quiet(&tick(&mut records, container(1, "running healthy", 0, "web"), steady)));
    let now = steady + SETTLED_AFTER;
    let judged = tick(&mut records, container(1, "running healthy", 0, "web"), now);
    assert_eq!((judged.recovered.clone(), judged.problems.len()), (vec!["web".to_string()], 0));
    Ok((records, judged, now))
}


/// A service that fails again after `healed` is told once at its threshold, then stays quiet for a day, recreated or not.
fn fails_again(mut records: StackRecords, failing: u64) -> TestResult {
    let line = || container(1, "running unhealthy", 0, "web");
    let told = failing + UNHEALTHY_AFTER;
    assert!(is_quiet(&tick(&mut records, line(), failing)));
    assert!(is_quiet(&tick(&mut records, line(), told - 1)));
    let refused = tick(&mut records, line(), told);
    assert_eq!(refused.problems, vec![problem("web", Cause::Unhealthy, UNHEALTHY_AFTER, 0)]);
    let judged = tick(&mut records, line(), told + TICK);
    assert_eq!(judged.problems, vec![problem("web", Cause::Unhealthy, UNHEALTHY_AFTER + TICK, 0)]);
    records = mark_sent(&records, &judged, told + TICK);
    let mut recreated = records.clone();
    assert!(is_quiet(&tick(&mut records, line(), told + TICK + TICK)));
    assert!(is_quiet(&tick(&mut records, line(), told + TICK + REPEAT_AFTER - 1)));
    let new = |now, seen: &mut StackRecords| tick(seen, container(EVEN, "running starting", 0, "web"), now);
    assert!(is_quiet(&new(told + TICK + TICK, &mut recreated)));
    assert!(is_quiet(&new(told + TICK + TICK + NOT_SERVING_AFTER, &mut recreated)));
    Ok(())
}


#[test]
fn a_failure_after_a_refused_recovery_is_told_once() -> TestResult {
    let (records, _, now) = healed()?;
    fails_again(records, now + TICK)
}


#[test]
fn a_failure_after_a_sent_recovery_is_told_once() -> TestResult {
    let (records, judged, now) = healed()?;
    fails_again(mark_sent(&records, &judged, now), now + TICK)
}


#[test]
fn a_send_about_another_service_keeps_the_new_failure_due() -> TestResult {
    let (mut records, _, now) = healed()?;
    let line = || container(1, "running unhealthy", 0, "web");
    assert!(is_quiet(&tick(&mut records, line(), now + TICK)));
    let other = Judged {
        records: records.clone(),
        problems: vec![problem("sla", Cause::NotSteady, NOT_SERVING_AFTER, 0)],
        recovered: Vec::new(),
    };
    records = mark_sent(&records, &other, now + TICK);
    let judged = tick(&mut records, line(), now + TICK + UNHEALTHY_AFTER);
    assert_eq!(judged.problems, vec![problem("web", Cause::Unhealthy, UNHEALTHY_AFTER, 0)]);
    Ok(())
}


#[test]
fn a_container_made_after_a_refused_recovery_is_told_when_it_fails() -> TestResult {
    let (mut records, _, now) = healed()?;
    let line = || container(EVEN, "running starting", 0, "web");
    assert!(is_quiet(&tick(&mut records, line(), now + TICK)));
    assert!(is_quiet(&tick(&mut records, line(), now + TICK + NOT_SERVING_AFTER - 1)));
    let judged = tick(&mut records, line(), now + TICK + NOT_SERVING_AFTER);
    assert_eq!(judged.problems, vec![problem("web", Cause::NotSteady, NOT_SERVING_AFTER, 0)]);
    Ok(())
}


#[test]
fn a_flapping_service_is_quiet_under_its_threshold_and_told_once_past_it() -> TestResult {
    let (refused, judged, now) = healed()?;
    let sent = mark_sent(&refused, &judged, now);
    let flap = |i: u64| {
        if i.is_multiple_of(FLAP_TICKS) {
            "running unhealthy"
        } else {
            "running healthy"
        }
    };
    let first = now + TICK;
    [refused, sent].into_iter().try_for_each(|mut records| -> TestResult {
        (0..NOT_SERVING_AFTER / TICK).try_for_each(|i| -> TestResult {
            let seen = tick(&mut records, container(1, flap(i), 0, "web"), first + i * TICK);
            assert!(is_quiet(&seen), "{i}: {seen:?}");
            Ok(())
        })?;
        let told = (NOT_SERVING_AFTER / TICK..NOT_SERVING_AFTER)
            .filter(|i| {
                let at = first + i * TICK;
                let seen = tick(&mut records, container(1, flap(*i), 0, "web"), at);
                records = mark_sent(&records, &seen, at);
                !is_quiet(&seen)
            })
            .count() as u64;
        assert_eq!(told, 1 + NOT_SERVING_AFTER * TICK / REPEAT_AFTER);
        Ok(())
    })
}


#[test]
fn a_service_reported_and_never_steady_is_quiet_for_a_day() -> TestResult {
    let mut records = reported(1)?;
    let back = BOOT + UNHEALTHY_AFTER + TICK;
    tick(&mut records, container(1, "running healthy", 0, "web"), back);
    tick(&mut records, container(1, "running healthy", 0, "web"), back + SETTLED_AFTER - 1);
    let failing = back + SETTLED_AFTER;
    tick(&mut records, container(1, "running unhealthy", 0, "web"), failing);
    assert!(is_quiet(&tick(
        &mut records,
        container(1, "running unhealthy", 0, "web"),
        failing + NOT_SERVING_AFTER
    )));
    Ok(())
}


#[test]
fn a_report_is_repeated_after_a_day() -> TestResult {
    let mut records = reported(1)?;
    let sent = BOOT + UNHEALTHY_AFTER;
    let line = || container(1, "running unhealthy", 0, "web");
    assert!(is_quiet(&tick(&mut records, line(), sent + REPEAT_AFTER - 1)));
    let judged = tick(&mut records, line(), sent + REPEAT_AFTER);
    assert_eq!(judged.problems, vec![problem("web", Cause::Unhealthy, UNHEALTHY_AFTER + REPEAT_AFTER, 0)]);
    Ok(())
}


#[test]
fn a_service_that_serves_now_is_never_a_problem() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running starting", 0, "web"), BOOT);
    let judged = tick(&mut records, container(1, "running healthy", 0, "web"), BOOT + NOT_SERVING_AFTER);
    assert!(is_quiet(&judged), "{judged:?}");
    Ok(())
}


#[test]
fn a_time_that_goes_back_or_is_the_largest_is_harmless() -> TestResult {
    let mut records = StackRecords::new();
    tick(&mut records, container(1, "running unhealthy", 0, "web"), BOOT);
    assert!(is_quiet(&tick(&mut records, container(1, "running unhealthy", 0, "web"), 0)));
    let judged = tick(&mut records, container(1, "running unhealthy", 0, "web"), u64::MAX);
    assert_eq!(judged.problems, vec![problem("web", Cause::Unhealthy, u64::MAX - BOOT, 0)]);
    Ok(())
}


#[test]
fn records_and_settings_survive_the_state_file() -> TestResult {
    let records = reported(1)?;
    let text = serde_json::to_string(&records)?;
    assert_eq!(serde_json::from_str::<StackRecords>(&text)?, records);
    let older = text.replace(",\"settled\":false", "");
    assert_ne!(older, text);
    assert_eq!(serde_json::from_str::<StackRecords>(&older)?, records);
    let settings = expecting("sla");
    assert_eq!(serde_json::from_str::<StackSettings>(&serde_json::to_string(&settings)?)?, settings);
    assert!(serde_json::from_str::<StackSettings>("{\"expect\":[]}").is_err());
    Ok(())
}
