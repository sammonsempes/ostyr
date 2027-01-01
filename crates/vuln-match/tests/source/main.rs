#[path = "../common/types.rs"]
mod common;
mod types;


use common::TestResult;
use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Mutex;
use tokio::sync::watch::channel;
use types::{Fields, Reply, RunFn, Seen};
use vuln_match::error::SourceError;
use vuln_match::inventory::{MAX_INVENTORY_BYTES, MAX_INVENTORY_FILES, MAX_INVENTORY_PACKAGES};
use vuln_match::model::{HostSystem, Package};
use vuln_match::source::{
    ecosystem_of, flag, incomplete_reason, millis, number, outcome_name, parse_lines, read_inventory, refuse_run, run_pins, run_statement,
    send_capped, summary_pins, summary_statement, window_ms, Call, DeviceScan, Gap, ReadLimits, Refusal, RunRow, Scan, CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_AGE_SECONDS, MAX_MAX_AGE_SECONDS, MIN_MAX_AGE_SECONDS, SUMMARY_BODY_BYTES,
};
use vuln_match::types::StopProbe;


const NOW: i64 = 1_800_000_000;


const MILLIS: i64 = 1_000;


const TINY_CAP: usize = 8;


const TWO: usize = 2;


const TWO_SETTINGS: usize = 2;


const MAX_ASCII_BYTES: usize = 129;


const INVALID_UTF8: u8 = 0xff;


const ANONYMOUS_SUMMARIES: u64 = 4;


const FIVE: usize = 5;


const SEVEN: usize = 7;


const MALFORMED_ROWS: usize = 12;


const STAMP_MS: &str = "1799999000123";


const SMALL_DEVICES: usize = 2;


const SMALL_PACKAGES: usize = 3;


const FIVE_DEVICES: usize = 5;


const TOTAL_DEVICES: &str = "6";


const TENANT: &str = "acme";


const MARKER: &str = "SECRET-MARKER-9f3";


fn summary_fields(agent: &str) -> Fields {
    [
        ("out_agent", agent),
        ("out_devices", "1"),
        ("out_summaries", "3"),
        ("out_newest_moved", "0"),
        ("out_newest_outcome", "ok"),
        ("out_newest_truncated", "0"),
        ("out_newest_skipped", "0"),
        ("out_newest_count", "2"),
        ("out_newest_complete", "1"),
        ("out_complete_rows", "3"),
        ("out_stamp_ms", STAMP_MS),
        ("out_run_id", "7"),
        ("out_run_count", "2"),
        ("out_platform", "debian"),
        ("out_version", "12"),
    ]
    .into_iter()
    .map(|(name, value)| (name, value.to_owned()))
    .collect()
}


fn summary_line(agent: &str, overrides: &[(&'static str, &str)]) -> Result<String, Box<dyn Error>> {
    let mut fields = summary_fields(agent);
    overrides.iter().for_each(|(name, value)| {
        fields.insert(name, (*value).to_owned());
    });
    Ok(format!("{}\n", serde_json::to_string(&fields)?))
}


fn run_line(name: &str, architecture: &str, version: &str, source: &str, source_version: &str) -> Result<String, Box<dyn Error>> {
    let fields: BTreeMap<&str, &str> = [
        ("out_name", name),
        ("out_architecture", architecture),
        ("out_version", version),
        ("out_source_name", source),
        ("out_source_version", source_version),
    ]
    .into_iter()
    .collect();
    Ok(format!("{}\n", serde_json::to_string(&fields)?))
}


fn two_packages() -> Reply {
    let lines = [
        run_line("libssl3", "amd64", "3.0.11-1", "openssl", "3.0.11-1"),
        run_line("openssl", "amd64", "3.0.11-1", "openssl", "3.0.11-1"),
    ];
    let joined = lines.into_iter().collect::<Result<String, _>>().map_err(|_error| SourceError::Setup)?;
    Ok(joined.into_bytes())
}


fn is_run(call: &Call) -> bool {
    call.statement.starts_with("SELECT DISTINCT")
}


fn read_with(summary: Reply, run: &RunFn<'_>, limits: &ReadLimits) -> Result<Seen, Box<dyn Error>> {
    let calls: Mutex<Vec<Call>> = Mutex::new(Vec::new());
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |call: &Call| {
        calls.lock().map_err(|_poisoned| SourceError::Setup)?.push(call.clone());
        if is_run(call) {
            run(call)
        } else {
            summary.clone()
        }
    };
    let outcome = read_inventory(&profile, &send, TENANT, NOW, DEFAULT_MAX_AGE_SECONDS, limits, &idle());
    let seen = calls.lock().map_err(|_poisoned| SourceError::Setup)?.clone();
    Ok((outcome, seen))
}


fn one_device(overrides: &[(&'static str, &str)], run: Reply) -> Result<DeviceScan, Box<dyn Error>> {
    let summary = summary_line("dev1", overrides)?.into_bytes();
    let (outcome, _calls) = read_with(Ok(summary), &|_call| run.clone(), &ReadLimits::default())?;
    let scan = outcome?;
    Ok(scan.devices.into_iter().next().ok_or("no device")?)
}


#[test]
fn a_complete_device_gives_its_source_packages_once() -> TestResult {
    let (outcome, calls) = read_with(
        Ok(summary_line("dev1", &[])?.into_bytes()),
        &|_call| two_packages(),
        &ReadLimits::default(),
    )?;
    let scan = outcome?;
    assert_eq!(scan.left_out, 0);
    assert_eq!(scan.first_left_out, None);
    assert_eq!(scan.anonymous, 0);
    let device = scan.devices.first().ok_or("no device")?;
    assert_eq!(device.agent, "dev1");
    assert_eq!(device.newest_gap, None);
    assert_eq!(
        device.inventory,
        Ok(vec![Package {
            ecosystem: "Debian:12".to_owned(),
            name: "openssl".to_owned(),
            version: "3.0.11-1".to_owned()
        }])
    );
    assert_eq!(calls.len(), TWO);
    let summary_call = calls.first().ok_or("no call")?;
    let from_ms = (NOW - DEFAULT_MAX_AGE_SECONDS) * MILLIS;
    let to_ms = (NOW + CLOCK_SKEW_SECONDS) * MILLIS;
    assert_eq!(
        summary_call.params,
        vec![
            ("tenant", TENANT.to_owned()),
            ("from_ms", from_ms.to_string()),
            ("to_ms", to_ms.to_string())
        ]
    );
    assert_eq!(summary_call.max_body_bytes, SUMMARY_BODY_BYTES);
    let run_call = calls.get(1).ok_or("no second call")?;
    assert_eq!(
        run_call.params,
        vec![
            ("tenant", TENANT.to_owned()),
            ("stamp_ms", STAMP_MS.to_owned()),
            ("agent", "dev1".to_owned()),
            ("run_id", "7".to_owned())
        ]
    );
    assert_eq!(run_call.max_body_bytes, MAX_INVENTORY_BYTES);
    Ok(())
}


#[test]
fn the_statements_carry_the_tenant_parameter_and_every_completeness_predicate() -> TestResult {
    let summary = summary_statement(&ReadLimits::default());
    let run = run_statement(&ReadLimits::default());
    for statement in [&summary, &run] {
        assert!(statement.contains("tenant = {tenant:String}"));
        assert!(statement.contains("FORMAT JSONEachRow"));
        assert!(statement.contains("max_rows_to_read = "));
        assert!(statement.contains("max_result_bytes = "));
        assert!(!statement.contains(TENANT));
    }
    for predicate in [
        "a_outcome = 'ok'",
        "a_truncated = 0",
        "a_skipped = 0",
        "a_count >= 1",
        "`ostyr.package.skipped.event_too_long`",
        "`ostyr.package.skipped.bad_source`",
        "a_kept = 1",
        "`ostyr.sent_at` = toDateTime64(0, 3, 'UTC') AS a_kept",
        "toString(argMax(a_kept, (a_kept, a_ts)) = 0) AS out_newest_moved",
        "argMax(a_outcome, (a_kept, a_ts))",
        "argMax(a_truncated, (a_kept, a_ts))",
        "argMax(a_skipped, (a_kept, a_ts))",
        "argMax(a_count, (a_kept, a_ts))",
        "argMax(a_complete, (a_kept, a_ts))",
        "maxIf(a_ts, a_complete = 1)",
        "argMaxIf(a_run, a_ts, a_complete = 1)",
        "GROUP BY a_agent",
        "ORDER BY a_agent",
    ] {
        assert!(summary.contains(predicate), "{predicate}");
    }
    assert!(!summary.contains("`ostyr.package.skipped.not_installed`"));
    assert!(!summary.contains("`ostyr.package.skipped.config_files`"));
    assert!(!summary.contains("max(a_run"));
    assert_eq!(summary.matches("argMax(").count(), summary.matches(", (a_kept, a_ts))").count());
    assert!(run.contains("AND `ostyr.sent_at` = toDateTime64(0, 3, 'UTC')\n"));
    assert!(summary.contains(&format!("LIMIT {}", MAX_INVENTORY_FILES + TWO)));
    assert!(run.contains("`@timestamp` = fromUnixTimestamp64Milli({stamp_ms:Int64}, 'UTC')"));
    assert!(run.contains("`agent.id` = {agent:String}"));
    assert!(run.contains("`ostyr.package.run_id` = {run_id:UInt64}"));
    assert!(run.contains("event.dataset` = 'ostyr.packages'"));
    assert!(run.contains(&format!("LIMIT {}", MAX_INVENTORY_PACKAGES + 1)));
    Ok(())
}


#[test]
fn the_pins_name_the_four_limits() -> TestResult {
    let names = |pins: Vec<(&'static str, String)>| pins.into_iter().map(|(name, _value)| name).collect::<Vec<_>>();
    let expected = vec!["max_execution_time", "max_rows_to_read", "max_bytes_to_read", "max_result_bytes"];
    assert_eq!(names(summary_pins(&ReadLimits::default())), expected);
    assert_eq!(names(run_pins(&ReadLimits::default())), expected);
    Ok(())
}


#[test]
fn a_tenant_the_scope_refuses_reads_nothing() -> TestResult {
    let (outcome, calls) = read_with(Ok(Vec::new()), &|_call| Ok(Vec::new()), &ReadLimits::default())?;
    assert!(outcome.is_ok());
    assert_eq!(calls.len(), 1);
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |_call: &Call| Err(SourceError::Setup);
    let refused = read_inventory(&profile, &send, "-x", NOW, DEFAULT_MAX_AGE_SECONDS, &ReadLimits::default(), &idle());
    assert_eq!(refused, Err(SourceError::Tenant));
    Ok(())
}


#[test]
fn the_window_is_bounded_and_checked() -> TestResult {
    assert_eq!(
        window_ms(NOW, DEFAULT_MAX_AGE_SECONDS),
        Ok(((NOW - DEFAULT_MAX_AGE_SECONDS) * MILLIS, (NOW + CLOCK_SKEW_SECONDS) * MILLIS))
    );
    let refusal = Err(SourceError::Window {
        min: MIN_MAX_AGE_SECONDS,
        max: MAX_MAX_AGE_SECONDS,
    });
    assert_eq!(window_ms(NOW, MIN_MAX_AGE_SECONDS - 1), refusal);
    assert_eq!(window_ms(NOW, MAX_MAX_AGE_SECONDS + 1), refusal);
    assert!(window_ms(NOW, MIN_MAX_AGE_SECONDS).is_ok());
    assert!(window_ms(NOW, MAX_MAX_AGE_SECONDS).is_ok());
    assert_eq!(window_ms(MIN_MAX_AGE_SECONDS - 1, MIN_MAX_AGE_SECONDS), refusal);
    assert_eq!(window_ms(i64::MIN, MIN_MAX_AGE_SECONDS), refusal);
    assert_eq!(window_ms(i64::MAX, MIN_MAX_AGE_SECONDS), refusal);
    assert_eq!(window_ms(i64::MAX - MIN_MAX_AGE_SECONDS, MIN_MAX_AGE_SECONDS), refusal);
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |_call: &Call| Err(SourceError::Setup);
    assert_eq!(
        read_inventory(&profile, &send, TENANT, NOW, 1, &ReadLimits::default(), &idle()),
        refusal.map(|_pair| empty_scan())
    );
    Ok(())
}


#[test]
fn a_window_starting_at_the_epoch_is_accepted() -> TestResult {
    assert_eq!(
        window_ms(MIN_MAX_AGE_SECONDS, MIN_MAX_AGE_SECONDS),
        Ok((0, (MIN_MAX_AGE_SECONDS + CLOCK_SKEW_SECONDS) * MILLIS))
    );
    Ok(())
}


#[test]
fn a_reply_exactly_at_the_cap_is_kept_and_one_byte_more_is_refused() -> TestResult {
    let cap = u64::try_from(TINY_CAP)?;
    let call = Call {
        statement: String::new(),
        params: Vec::new(),
        max_body_bytes: cap,
    };
    let exact = send_capped(&|_call: &Call| Ok(vec![0; TINY_CAP]), &call);
    assert_eq!(exact, Ok(vec![0; TINY_CAP]));
    let over = send_capped(&|_call: &Call| Ok(vec![0; TINY_CAP + 1]), &call);
    assert_eq!(over, Err(SourceError::BodyTooLarge));
    Ok(())
}


fn empty_scan() -> Scan {
    Scan {
        devices: Vec::new(),
        left_out: 0,
        first_left_out: None,
        anonymous: 0,
    }
}


#[test]
fn a_changed_profile_stops_the_round_before_any_send() -> TestResult {
    let profile = |_limits: &[(&'static str, String)]| Err(SourceError::ProfileChanged(TWO_SETTINGS));
    let send = |_call: &Call| Err(SourceError::Setup);
    let outcome = read_inventory(&profile, &send, TENANT, NOW, DEFAULT_MAX_AGE_SECONDS, &ReadLimits::default(), &idle());
    assert_eq!(outcome, Err(SourceError::ProfileChanged(TWO_SETTINGS)));
    Ok(())
}


#[test]
fn the_scan_limit_is_named_and_other_errors_pass() -> TestResult {
    let limit = read_with(Err(SourceError::ReadLimit), &|_call| Ok(Vec::new()), &ReadLimits::default())?.0;
    assert_eq!(limit, Err(SourceError::SummaryScanLimit));
    assert!(SourceError::SummaryScanLimit.to_string().starts_with("summary_scan_limit"));
    let down = read_with(Err(SourceError::Unavailable), &|_call| Ok(Vec::new()), &ReadLimits::default())?.0;
    assert_eq!(down, Err(SourceError::Unavailable));
    let oversize = read_with(
        Ok(vec![0; usize::try_from(SUMMARY_BODY_BYTES)? + 1]),
        &|_call| Ok(Vec::new()),
        &ReadLimits::default(),
    )?
    .0;
    assert_eq!(oversize, Err(SourceError::BodyTooLarge));
    Ok(())
}


#[test]
fn a_malformed_summary_reply_fails_the_round() -> TestResult {
    let good = summary_line("dev1", &[])?;
    let bad_overrides: [&[(&'static str, &str)]; MALFORMED_ROWS] = [
        &[("out_newest_moved", "1")],
        &[("out_newest_moved", "2")],
        &[("out_newest_moved", "")],
        &[("out_newest_moved", "0"), ("out_newest_complete", "0")],
        &[("out_newest_complete", "2")],
        &[("out_newest_complete", "0")],
        &[("out_newest_outcome", "timed_out")],
        &[("out_newest_count", "x")],
        &[("out_stamp_ms", "99999999999999999999")],
        &[("out_run_id", "")],
        &[("out_devices", "-1")],
        &[("out_summaries", "123456789012345678901")],
    ];
    for overrides in bad_overrides {
        let reply = Ok(summary_line("dev1", overrides)?.into_bytes());
        let outcome = read_with(reply, &|_call| two_packages(), &ReadLimits::default())?.0;
        assert_eq!(outcome, Err(SourceError::Malformed), "{overrides:?}");
    }
    let bodies: Vec<Vec<u8>> = vec![
        good.trim_end().as_bytes().to_vec(),
        vec![INVALID_UTF8, b'\n'],
        b"{}\n".to_vec(),
        b"not json\n".to_vec(),
        format!("{good}{good}{good}{good}").into_bytes(),
    ];
    let limits = ReadLimits {
        max_devices: 1,
        ..ReadLimits::default()
    };
    for body in bodies {
        let outcome = read_with(Ok(body), &|_call| two_packages(), &limits)?.0;
        assert_eq!(outcome, Err(SourceError::Malformed));
    }
    Ok(())
}


#[test]
fn a_device_whose_newest_run_is_not_complete_falls_back_and_names_the_reason() -> TestResult {
    let cases: [(&[(&'static str, &str)], Gap); SEVEN] = [
        (&[("out_newest_complete", "0"), ("out_newest_outcome", "exit")], Gap::NotOk("exit")),
        (&[("out_newest_complete", "0"), ("out_newest_outcome", "weird")], Gap::NotOk("other")),
        (&[("out_newest_complete", "0"), ("out_newest_outcome", "")], Gap::NotOk("other")),
        (&[("out_newest_complete", "0"), ("out_newest_truncated", "5")], Gap::Truncated),
        (&[("out_newest_complete", "0"), ("out_newest_skipped", "1")], Gap::Skipped),
        (&[("out_newest_complete", "0"), ("out_newest_count", "0")], Gap::Empty),
        (
            &[("out_newest_complete", "0"), ("out_newest_outcome", "spool_full")],
            Gap::NotOk("spool_full"),
        ),
    ];
    for (overrides, gap) in cases {
        let device = one_device(overrides, two_packages())?;
        assert_eq!(device.newest_gap, Some(gap), "{overrides:?}");
        assert!(device.inventory.is_ok(), "{overrides:?}");
    }
    Ok(())
}


#[test]
fn a_device_with_only_moved_summaries_is_named_and_the_next_one_is_read() -> TestResult {
    let moved = [("out_newest_moved", "1"), ("out_newest_complete", "0"), ("out_complete_rows", "0")];
    let body = format!("{}{}", summary_line("dev1", &moved)?, summary_line("dev2", &[])?);
    let (outcome, calls) = read_with(Ok(body.into_bytes()), &|_call| two_packages(), &ReadLimits::default())?;
    let scan = outcome?;
    let first = scan.devices.first().ok_or("no first")?;
    assert_eq!((first.newest_gap, &first.inventory), (Some(Gap::Moved), &Err(Gap::Stale)));
    let second = scan.devices.get(1).ok_or("no second")?;
    assert_eq!((second.newest_gap, second.inventory.is_ok()), (None, true));
    assert_eq!(calls.len(), TWO);
    Ok(())
}


#[test]
fn a_moved_summary_is_named_moved_whatever_else_is_wrong_with_it() -> TestResult {
    let device = one_device(
        &[
            ("out_newest_moved", "1"),
            ("out_newest_complete", "0"),
            ("out_newest_truncated", "5"),
            ("out_newest_outcome", "exit"),
        ],
        two_packages(),
    )?;
    assert_eq!(device.newest_gap, Some(Gap::Moved));
    Ok(())
}


#[test]
fn a_summary_without_the_moved_flag_is_malformed() -> TestResult {
    let mut fields = summary_fields("dev1");
    assert!(fields.remove("out_newest_moved").is_some());
    let body = format!("{}\n", serde_json::to_string(&fields)?).into_bytes();
    let outcome = read_with(Ok(body), &|_call| two_packages(), &ReadLimits::default())?.0;
    assert_eq!(outcome, Err(SourceError::Malformed));
    Ok(())
}


fn idle() -> StopProbe {
    channel(false).1
}


#[test]
fn a_stop_before_pass_a_makes_no_call() -> TestResult {
    let (sender, probe) = channel(false);
    sender.send_replace(true);
    let calls = Mutex::new(Vec::<()>::new());
    let profile = |_limits: &[(&'static str, String)]| {
        calls.lock().map_err(|_poisoned| SourceError::Setup)?.push(());
        Ok(())
    };
    let send = |_call: &Call| {
        calls.lock().map_err(|_poisoned| SourceError::Setup)?.push(());
        Ok(summary_line("dev1", &[]).map_err(|_error| SourceError::Setup)?.into_bytes())
    };
    let outcome = read_inventory(&profile, &send, TENANT, NOW, DEFAULT_MAX_AGE_SECONDS, &ReadLimits::default(), &probe);
    assert_eq!(outcome, Err(SourceError::Stopped));
    assert_eq!(calls.lock().map_err(|_poisoned| "poisoned")?.len(), 0);
    Ok(())
}


#[test]
fn a_stop_after_the_first_device_makes_no_further_pass_b_call_and_returns_no_partial_scan() -> TestResult {
    let body = format!(
        "{}{}{}",
        summary_line("dev1", &[])?,
        summary_line("dev2", &[])?,
        summary_line("dev3", &[])?
    );
    let (sender, probe) = channel(false);
    let runs = Mutex::new(Vec::<()>::new());
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |call: &Call| {
        if is_run(call) {
            runs.lock().map_err(|_poisoned| SourceError::Setup)?.push(());
            sender.send_replace(true);
            two_packages()
        } else {
            Ok(body.clone().into_bytes())
        }
    };
    let outcome = read_inventory(&profile, &send, TENANT, NOW, DEFAULT_MAX_AGE_SECONDS, &ReadLimits::default(), &probe);
    assert_eq!(outcome, Err(SourceError::Stopped));
    assert_eq!(runs.lock().map_err(|_poisoned| "poisoned")?.len(), 1);
    Ok(())
}


#[test]
fn a_stop_that_arrives_during_the_last_device_still_returns_the_whole_scan() -> TestResult {
    let (sender, probe) = channel(false);
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |call: &Call| {
        if is_run(call) {
            sender.send_replace(true);
            two_packages()
        } else {
            Ok(summary_line("dev1", &[]).map_err(|_error| SourceError::Setup)?.into_bytes())
        }
    };
    let scan = read_inventory(&profile, &send, TENANT, NOW, DEFAULT_MAX_AGE_SECONDS, &ReadLimits::default(), &probe)?;
    assert_eq!(scan.devices.len(), 1);
    Ok(())
}


#[test]
fn a_stop_with_no_named_device_after_pass_a_is_an_empty_scan() -> TestResult {
    let (sender, probe) = channel(false);
    let profile = |_limits: &[(&'static str, String)]| Ok(());
    let send = |_call: &Call| {
        sender.send_replace(true);
        Ok(Vec::new())
    };
    let scan = read_inventory(&profile, &send, TENANT, NOW, DEFAULT_MAX_AGE_SECONDS, &ReadLimits::default(), &probe)?;
    assert!(scan.devices.is_empty());
    Ok(())
}


#[test]
fn a_device_with_no_complete_run_is_stale_and_never_scanned() -> TestResult {
    let summary = summary_line(
        "dev1",
        &[("out_newest_complete", "0"), ("out_newest_truncated", "3"), ("out_complete_rows", "0")],
    )?;
    let (outcome, calls) = read_with(Ok(summary.into_bytes()), &|_call| two_packages(), &ReadLimits::default())?;
    let device = outcome?.devices.into_iter().next().ok_or("no device")?;
    assert_eq!(device.inventory, Err(Gap::Stale));
    assert_eq!(device.newest_gap, Some(Gap::Truncated));
    assert_eq!(calls.len(), 1);
    Ok(())
}


#[test]
fn an_agent_id_the_grammar_refuses_is_refused_alone_and_named() -> TestResult {
    let body = format!("{}{}", summary_line("-x", &[])?, summary_line("dev2", &[])?);
    let (outcome, calls) = read_with(Ok(body.into_bytes()), &|_call| two_packages(), &ReadLimits::default())?;
    let scan = outcome?;
    let first = scan.devices.first().ok_or("no first")?;
    assert_eq!(first.inventory, Err(Gap::BadAgentId));
    assert_eq!(first.agent, "-x");
    assert!(scan.devices.get(1).ok_or("no second")?.inventory.is_ok());
    assert_eq!(calls.len(), TWO);
    let escaped = one_device_named("a\u{1b}[31m b", Ok(Vec::new()))?;
    assert_eq!(escaped.inventory, Err(Gap::BadAgentId));
    assert!(!escaped.agent.contains('\u{1b}'));
    Ok(())
}


fn one_device_named(agent: &str, run: Reply) -> Result<DeviceScan, Box<dyn Error>> {
    let summary = summary_line(agent, &[])?.into_bytes();
    let (outcome, _calls) = read_with(Ok(summary), &|_call| run.clone(), &ReadLimits::default())?;
    Ok(outcome?.devices.into_iter().next().ok_or("no device")?)
}


#[test]
fn only_numeric_debian_is_a_supported_platform() -> TestResult {
    for (platform, version) in [
        ("ubuntu", "24"),
        ("debian", "12.5"),
        ("debian", ""),
        ("debian", "1234"),
        ("debian", "bookworm"),
        ("", ""),
    ] {
        let device = one_device(&[("out_platform", platform), ("out_version", version)], two_packages())?;
        assert_eq!(device.inventory, Err(Gap::UnsupportedPlatform), "{platform} {version}");
    }
    assert_eq!(ecosystem_of("debian", "13"), Some("Debian:13".to_owned()));
    assert_eq!(ecosystem_of("debian", "9"), Some("Debian:9".to_owned()));
    assert_eq!(ecosystem_of("debian", "123"), Some("Debian:123".to_owned()));
    Ok(())
}


#[test]
fn ubuntu_maps_to_its_osv_ecosystem() -> TestResult {
    for (version, expected) in [
        ("22.04", "Ubuntu:22.04:LTS"),
        ("24.04", "Ubuntu:24.04:LTS"),
        ("26.04", "Ubuntu:26.04:LTS"),
        ("26.10", "Ubuntu:26.10"),
        ("25.04", "Ubuntu:25.04"),
        ("24.10", "Ubuntu:24.10"),
    ] {
        assert_eq!(ecosystem_of("ubuntu", version), Some(expected.to_owned()), "{version}");
    }
    Ok(())
}


#[test]
fn other_ubuntu_shapes_are_unsupported() -> TestResult {
    for (platform, version) in [
        ("Ubuntu", "24.04"),
        ("UBUNTU", "24.04"),
        ("ubuntu", "24.04.1"),
        ("ubuntu", "24.4"),
        ("ubuntu", "2404"),
        ("ubuntu", " 24.04"),
        ("ubuntu", "24.04 "),
        ("ubuntu", "\u{662}\u{664}.\u{660}\u{664}"),
        ("ubuntu", "24x04"),
        ("ubuntu", "a4.04"),
        ("ubuntu", "24.0a"),
        ("ubuntu", ""),
        ("ubuntu", "12"),
    ] {
        assert_eq!(ecosystem_of(platform, version), None, "{platform} {version}");
    }
    Ok(())
}


#[test]
fn package_bounds_refuse_the_device_alone() -> TestResult {
    let limits = ReadLimits {
        max_packages: SMALL_PACKAGES,
        ..ReadLimits::default()
    };
    let summary = |count: &str| -> Result<Reply, Box<dyn Error>> { Ok(Ok(summary_line("dev1", &[("out_run_count", count)])?.into_bytes())) };
    let (over_count, calls) = read_with(summary("4")?, &|_call| two_packages(), &limits)?;
    assert_eq!(over_count?.devices.first().ok_or("none")?.inventory, Err(Gap::TooManyPackages));
    assert_eq!(calls.len(), 1);
    let many = format!(
        "{}{}{}{}",
        run_line("a", "amd64", "1", "a", "1")?,
        run_line("b", "amd64", "1", "b", "1")?,
        run_line("c", "amd64", "1", "c", "1")?,
        run_line("d", "amd64", "1", "d", "1")?
    );
    let (over_rows, _rows_calls) = read_with(summary("2")?, &|_call| Ok(many.clone().into_bytes()), &limits)?;
    assert_eq!(over_rows?.devices.first().ok_or("none")?.inventory, Err(Gap::TooManyPackages));
    let (at_cap, _cap_calls) = read_with(
        summary("3")?,
        &|_call| {
            Ok(many
                .lines()
                .take(SMALL_PACKAGES)
                .map(|line| format!("{line}\n"))
                .collect::<String>()
                .into_bytes())
        },
        &limits,
    )?;
    assert_eq!(
        at_cap?.devices.first().ok_or("none")?.inventory.as_ref().map(Vec::len),
        Ok(SMALL_PACKAGES)
    );
    Ok(())
}


#[test]
fn a_value_outside_the_grammar_refuses_the_device() -> TestResult {
    let rows: [(&str, &str, &str, &str, &str); FIVE] = [
        ("libssl3", "amd64", "3.0", "-openssl", "3.0"),
        ("libssl3", "amd64", "3.0", "open ssl", "3.0"),
        ("libssl3", "amd64", "3.0", "openssl", ""),
        ("libssl3", "", "3.0", "openssl", "3.0"),
        ("lib\u{e9}", "amd64", "3.0", "openssl", "3.0"),
    ];
    for (name, architecture, version, source, source_version) in rows {
        let body = format!(
            "{}{}",
            run_line(name, architecture, version, source, source_version)?,
            run_line("openssl", "amd64", "3.0", "openssl", "3.0")?
        );
        let device = one_device(&[], Ok(body.into_bytes()))?;
        assert_eq!(device.inventory, Err(Gap::BadValue), "{name} {source}");
    }
    let long = "x".repeat(MAX_ASCII_BYTES);
    let device = one_device(&[], Ok(run_line(&long, "amd64", "3.0", "openssl", "3.0")?.into_bytes()))?;
    assert_eq!(device.inventory, Err(Gap::BadValue));
    Ok(())
}


#[test]
fn the_count_must_match_distinct_pairs_and_distinct_tuples() -> TestResult {
    let same_pair = format!(
        "{}{}",
        run_line("libssl3", "amd64", "3.0", "openssl", "3.0")?,
        run_line("libssl3", "amd64", "3.1", "openssl", "3.1")?
    );
    assert_eq!(one_device(&[], Ok(same_pair.into_bytes()))?.inventory, Err(Gap::CountMismatch));
    let same_tuple = format!(
        "{}{}",
        run_line("a", "amd64", "3.0", "s", "3.0")?,
        run_line("a", "amd64", "3.0", "s", "3.0")?
    );
    assert_eq!(one_device(&[], Ok(same_tuple.into_bytes()))?.inventory, Err(Gap::CountMismatch));
    let short = run_line("a", "amd64", "3.0", "s", "3.0")?;
    assert_eq!(one_device(&[], Ok(short.into_bytes()))?.inventory, Err(Gap::CountMismatch));
    assert_eq!(one_device(&[], Ok(Vec::new()))?.inventory, Err(Gap::CountMismatch));
    let redelivered = format!(
        "{}{}{}",
        run_line("a", "amd64", "3.0", "s", "3.0")?,
        run_line("b", "amd64", "3.0", "s", "3.0")?,
        run_line("a", "amd64", "3.0", "s", "3.0")?
    );
    assert_eq!(
        one_device(&[], Ok(redelivered.into_bytes()))?.inventory.map(|packages| packages.len()),
        Ok(1)
    );
    let other_arch = format!(
        "{}{}",
        run_line("a", "amd64", "3.0", "s", "3.0")?,
        run_line("a", "i386", "3.0", "s", "3.0")?
    );
    assert_eq!(
        one_device(&[], Ok(other_arch.into_bytes()))?.inventory.map(|packages| packages.len()),
        Ok(1)
    );
    Ok(())
}


#[test]
fn a_failed_pass_b_refuses_one_device_or_the_round_by_class() -> TestResult {
    assert_eq!(one_device(&[], Err(SourceError::ReadLimit))?.inventory, Err(Gap::ReadLimit));
    assert_eq!(one_device(&[], Err(SourceError::BodyTooLarge))?.inventory, Err(Gap::Oversize));
    assert_eq!(one_device(&[], Err(SourceError::Malformed))?.inventory, Err(Gap::Malformed));
    assert_eq!(one_device(&[], Ok(b"not json\n".to_vec()))?.inventory, Err(Gap::Malformed));
    let oversize = vec![0; usize::try_from(MAX_INVENTORY_BYTES)? + 1];
    assert_eq!(one_device(&[], Ok(oversize))?.inventory, Err(Gap::Oversize));
    let summary = summary_line("dev1", &[])?.into_bytes();
    for error in [
        SourceError::Unavailable,
        SourceError::Refused,
        SourceError::ProfileChanged(1),
        SourceError::Setup,
    ] {
        let (outcome, _calls) = read_with(Ok(summary.clone()), &|_call| Err(error.clone()), &ReadLimits::default())?;
        assert_eq!(outcome, Err(error));
    }
    assert_eq!(refuse_run(SourceError::Refused), Refusal::Round(SourceError::Refused));
    Ok(())
}


#[test]
fn the_device_cap_names_what_it_leaves_out() -> TestResult {
    let mut body = summary_line("", &[("out_devices", TOTAL_DEVICES), ("out_summaries", "4")])?;
    for agent in ["a1", "a2", "a3"] {
        body.push_str(&summary_line(agent, &[("out_devices", TOTAL_DEVICES)])?);
    }
    let limits = ReadLimits {
        max_devices: SMALL_DEVICES,
        ..ReadLimits::default()
    };
    let (outcome, calls) = read_with(Ok(body.into_bytes()), &|_call| two_packages(), &limits)?;
    let scan = outcome?;
    assert_eq!(scan.devices.len(), SMALL_DEVICES);
    assert_eq!(scan.left_out, u64::try_from(FIVE_DEVICES - SMALL_DEVICES)?);
    assert_eq!(scan.first_left_out, Some("a3".to_owned()));
    assert_eq!(scan.anonymous, ANONYMOUS_SUMMARIES);
    assert_eq!(calls.len(), 1 + SMALL_DEVICES);
    let (_empty, only_summary) = read_with(Ok(Vec::new()), &|_call| two_packages(), &limits)?;
    assert_eq!(only_summary.len(), 1);
    Ok(())
}


#[test]
fn a_marker_in_a_reply_never_reaches_an_error() -> TestResult {
    let reply = format!("{{\"out_agent\":\"{MARKER}\"}}\n").into_bytes();
    let outcome = read_with(Ok(reply), &|_call| two_packages(), &ReadLimits::default())?.0;
    let error = outcome.err().ok_or("no error")?;
    assert!(!format!("{error}{error:?}").contains(MARKER));
    assert!(error.source().is_none());
    let run = one_device(&[], Ok(format!("{MARKER}\n").into_bytes()))?;
    assert_eq!(run.inventory, Err(Gap::Malformed));
    assert!(!format!("{run:?}").contains(MARKER));
    for each in [
        SourceError::Tenant,
        SourceError::Window { min: 1, max: MILLIS },
        SourceError::ProfileChanged(1),
        SourceError::ReadLimit,
        SourceError::SummaryScanLimit,
        SourceError::BodyTooLarge,
        SourceError::Malformed,
        SourceError::Unavailable,
        SourceError::Refused,
        SourceError::Setup,
    ] {
        assert!(!each.to_string().is_empty());
    }
    Ok(())
}


#[test]
fn the_gap_names_are_fixed() -> TestResult {
    let names: Vec<String> = [
        Gap::Moved,
        Gap::NotOk("exit"),
        Gap::Truncated,
        Gap::Skipped,
        Gap::Empty,
        Gap::CountMismatch,
        Gap::Stale,
        Gap::UnsupportedPlatform,
        Gap::BadAgentId,
        Gap::TooManyPackages,
        Gap::ReadLimit,
        Gap::Oversize,
        Gap::Malformed,
        Gap::BadValue,
    ]
    .iter()
    .map(Gap::to_string)
    .collect();
    assert_eq!(
        names,
        [
            "moved",
            "not_ok:exit",
            "truncated",
            "skipped",
            "empty",
            "count_mismatch",
            "stale",
            "unsupported_platform",
            "bad_agent_id",
            "too_many_packages",
            "read_limit",
            "oversize",
            "malformed",
            "bad_value"
        ]
    );
    Ok(())
}


#[test]
fn the_helpers_hold_their_edges() -> TestResult {
    assert_eq!(number("0"), Ok(0));
    assert_eq!(number(""), Err(SourceError::Malformed));
    assert_eq!(number("-1"), Err(SourceError::Malformed));
    assert_eq!(number("18446744073709551615"), Ok(u64::MAX));
    assert_eq!(number("18446744073709551616"), Err(SourceError::Malformed));
    assert_eq!(millis("9223372036854775807"), Ok(i64::MAX));
    assert_eq!(millis("9223372036854775808"), Err(SourceError::Malformed));
    assert_eq!(flag("1"), Ok(true));
    assert_eq!(flag("0"), Ok(false));
    assert_eq!(flag("true"), Err(SourceError::Malformed));
    assert_eq!(outcome_name("timed_out"), "timed_out");
    assert_eq!(outcome_name("ok"), "other");
    assert_eq!(incomplete_reason(false, "ok", 0, 0, 1), None);
    assert_eq!(incomplete_reason(false, "exit", 1, 1, 0), Some(Gap::NotOk("exit")));
    assert_eq!(incomplete_reason(false, "ok", 1, 1, 0), Some(Gap::Truncated));
    assert_eq!(incomplete_reason(false, "ok", 0, 1, 0), Some(Gap::Skipped));
    assert_eq!(incomplete_reason(false, "ok", 0, 0, 0), Some(Gap::Empty));
    assert_eq!(incomplete_reason(true, "ok", 0, 0, 1), Some(Gap::Moved));
    assert_eq!(incomplete_reason(true, "exit", 1, 1, 0), Some(Gap::Moved));
    let rows: Vec<RunRow> = parse_lines(b"", 1)?;
    assert!(rows.is_empty());
    Ok(())
}


#[test]
fn a_device_carries_the_system_of_its_complete_run_whether_supported_or_not() -> TestResult {
    let fedora = one_device(&[("out_platform", "fedora"), ("out_version", "43")], two_packages())?;
    assert_eq!(fedora.inventory, Err(Gap::UnsupportedPlatform));
    assert_eq!(
        fedora.system,
        Some(HostSystem {
            platform: "fedora".to_owned(),
            version: "43".to_owned(),
            stamp_ms: STAMP_MS.parse()?,
        })
    );
    let debian = one_device(&[], Err(SourceError::ReadLimit))?;
    assert_eq!(
        debian.system.map(|system| (system.platform, system.version)),
        Some(("debian".to_owned(), "12".to_owned()))
    );
    let stale = one_device(&[("out_complete_rows", "0")], two_packages())?;
    assert_eq!((stale.inventory, stale.system), (Err(Gap::Stale), None));
    let bad_id = one_device_named("-lead", two_packages())?;
    assert_eq!((bad_id.inventory, bad_id.system), (Err(Gap::BadAgentId), None));
    Ok(())
}
