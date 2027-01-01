use crate::support::{fill_lane, fill_the_others, lines};
use crate::types::TestResult;
use agent_channel::types::PauseFuture;
use agent_linux::capabilities::read_bounded;
use agent_linux::cursor::open_state_dir;
use agent_linux::error::{SensorError, SourceError};
use agent_linux::lanes::PACKAGES_LANE;
use agent_linux::model::{CommandSpec, HostIdentity, Package, PackageEnv, PackageList, PackageSkip, PackagesSettings, SourceSettings, SummaryFacts};
use agent_linux::packages::{
    check_status, collect_packages, event_line, is_package_version, package_skip_name, packages_spool_cap, parse_line, parse_packages, publish,
    round_pause, run_packages, summary_line, DATASET_PACKAGES, MAX_PACKAGES_STREAM_BYTES, MAX_PACKAGE_LINE_BYTES, PACKAGES_DISABLED_RECHECK_SECONDS,
    PACKAGES_DPKG_QUERY_PATH, PACKAGES_SHOWFORMAT, PACKAGES_SPOOL_DIVISOR,
};
use agent_linux::types::{PackageFuture, PackageRunFn, SharedPackages, SharedSource, SpoolLock};
use agent_linux::updates::child_environment;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const GOOD: &str = "libssl3t64\tamd64\t3.0.13-0ubuntu3.4\tii \topenssl (3.0.13-0ubuntu3.4)\n";


const SECOND: &str = "bsdutils\tamd64\t1:2.39.3-9ubuntu6.1\tii \tutil-linux (2.39.3-9ubuntu6.1)\n";


const REMOVED_NOT_PURGED: &str = "oldpkg\tamd64\t1.0\trc \toldsrc\n";


const NOW: u64 = 4_000_000_000;


const INTERVAL: u64 = 86_400;


const DEADLINE: u64 = 120;


const ELAPSED: u64 = 100;


const ROUNDS: u64 = 2;


const GOOD_COUNT: usize = 2;


const SIX_STATES: usize = 6;


const SMALL_CAP: usize = 2;


const MANY: usize = 5;


const TINY_LINE_LIMIT: usize = 20;


const BIG_SPOOL: u64 = 1_000_000;


const FAILURE_KINDS: usize = 4;


const HOSTILE_RECORDS: usize = 100;


const TWO_BAD_SOURCES: usize = 2;


const SKIP_REASONS: usize = 9;


const RUN_ID: u64 = 7;


const COUNT: usize = 3;


const OVERLONG: usize = 1_000_000;


const INVALID_BYTE: u8 = 0xff;


const INVALID_BYTES: [u8; 2] = [0xff, 0xfe];


const ONE_MINUTE: u64 = 60;


const STAMP: &str = "2026-12-06T00:00:00Z";


struct Fixture {
    dir: TempDir,
    env: PackageEnv,
}


fn fixed_stamp() -> String {
    STAMP.to_owned()
}


fn describe(spec: CommandSpec, deadline: Duration, max_events: usize) -> PackageFuture {
    let text = format!(
        "{:?}|{:?}|{:?}|{:?}|{}|{:?}|{max_events}",
        spec.program, spec.arguments, spec.environment, spec.accepted_codes, spec.max_output, deadline
    );
    let package = Package {
        name: text,
        architecture: String::new(),
        version: String::new(),
        source_name: String::new(),
        source_version: String::new(),
    };
    Box::pin(async move {
        Ok(PackageList {
            packages: vec![package],
            ..PackageList::default()
        })
    })
}


fn listing(_: CommandSpec, _: Duration, max_events: usize) -> PackageFuture {
    let text = format!("{GOOD}{SECOND}{REMOVED_NOT_PURGED}");
    Box::pin(async move { Ok(parse_packages(text.as_bytes(), max_events)) })
}


fn failing(error: SensorError) -> PackageFuture {
    Box::pin(async move { Err(error) })
}


fn timed_out(_: CommandSpec, _: Duration, _: usize) -> PackageFuture {
    failing(SensorError::Timeout)
}


fn too_large(_: CommandSpec, _: Duration, _: usize) -> PackageFuture {
    failing(SensorError::TooLarge(1))
}


fn exited(_: CommandSpec, _: Duration, _: usize) -> PackageFuture {
    failing(SensorError::Exit(Some(1)))
}


fn not_spawned(_: CommandSpec, _: Duration, _: usize) -> PackageFuture {
    failing(SensorError::Io(io::Error::other("no such program")))
}


fn fixture(run: PackageRunFn) -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("etc"))?;
    fs::write(root.join("etc/os-release"), "ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n")?;
    let cursor = dir.path().join("cursor");
    let env = PackageEnv {
        spawn: agent_channel::blocking::spawn_named,
        root,
        read: read_bounded,
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        counter_file: dir.path().join("cursor.packages-run"),
        state: Arc::new(open_state_dir(&cursor)?),
        lock: SpoolLock::default(),
        line_limit: OVERLONG,
        max_events: OVERLONG,
        run,
        stamp: fixed_stamp,
    };
    Ok(Fixture { dir, env })
}


fn packages_of(enabled: bool) -> SharedPackages {
    Arc::new(ArcSwap::from_pointee(PackagesSettings {
        enabled,
        interval_seconds: INTERVAL,
        deadline_seconds: DEADLINE,
    }))
}


fn source_of(max_spool_bytes: u64) -> SharedSource {
    Arc::new(ArcSwap::from_pointee(SourceSettings {
        max_spool_bytes,
        ..SourceSettings::default()
    }))
}


fn quiet(_: Duration) -> PauseFuture {
    Box::pin(async {})
}


async fn run_rounds(fixture: &Fixture, enabled: bool, max_spool: u64, rounds: u64) -> Result<u64, SourceError> {
    run_packages(&packages_of(enabled), &source_of(max_spool), &fixture.env, rounds, &quiet, &|| 0, &|| NOW).await
}


fn parsed(path: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(lines(path)?
        .iter()
        .map(|line| serde_json::from_str(line))
        .collect::<Result<Vec<Value>, _>>()?)
}


fn at<'a>(line: &'a Value, pointer: &str) -> Option<&'a Value> {
    line.pointer(pointer)
}


fn detail<'a>(line: &'a Value, name: &str) -> Option<&'a Value> {
    line.get("ostyr")?.get("package")?.get(name)
}


fn skipped_of(text: &str) -> Option<PackageSkip> {
    parse_line(text.as_bytes()).err()
}


#[test]
fn a_good_line_gives_the_binary_and_the_source() -> TestResult {
    let package = parse_line(GOOD.trim_end_matches('\n').as_bytes()).map_err(|_| "refused")?;
    assert_eq!(package.name, "libssl3t64");
    assert_eq!(package.architecture, "amd64");
    assert_eq!(package.version, "3.0.13-0ubuntu3.4");
    assert_eq!(package.source_name, "openssl");
    assert_eq!(package.source_version, "3.0.13-0ubuntu3.4");
    let epoch = parse_line(SECOND.trim_end_matches('\n').as_bytes()).map_err(|_| "refused")?;
    assert_eq!(epoch.version, "1:2.39.3-9ubuntu6.1");
    assert_eq!(epoch.source_name, "util-linux");
    Ok(())
}


#[test]
fn every_refused_line_is_counted_under_its_own_reason() -> TestResult {
    let cases: &[(&str, PackageSkip)] = &[
        ("a\tamd64\t1\tii ", PackageSkip::Malformed),
        ("", PackageSkip::Malformed),
        ("a\tamd64\t1\tnn \tsrc", PackageSkip::NotInstalled),
        ("a\tamd64\t1\trc \tsrc", PackageSkip::ConfigFiles),
        ("a\tamd64\t1\tix \tsrc", PackageSkip::UnknownStatus),
        ("a\tamd64\t1\ti\tsrc", PackageSkip::UnknownStatus),
        ("A\tamd64\t1\tii \tsrc", PackageSkip::BadName),
        ("a\tAMD\t1\tii \tsrc", PackageSkip::BadName),
        ("a\tamd64\t-1\tii \tsrc", PackageSkip::UnparsableVersion),
        ("a\tamd64\t\u{1b}[31m\tii \tsrc", PackageSkip::UnparsableVersion),
        ("a\tamd64\t\tii \tsrc", PackageSkip::UnparsableVersion),
    ];
    for (text, reason) in cases {
        assert_eq!(skipped_of(text), Some(*reason), "{text:?}");
    }
    assert_eq!(parse_line(&INVALID_BYTES).err(), Some(PackageSkip::Malformed));
    Ok(())
}


#[test]
fn a_name_with_a_hostile_character_is_refused_and_never_reaches_a_line() -> TestResult {
    let hostile = ["e\u{202e}vil", "x\u{3164}y", "tab\tname", "a\u{1b}b", "ünï"];
    for name in hostile {
        let line = format!("{name}\tamd64\t1\tii \tsrc");
        assert!(parse_line(line.as_bytes()).is_err(), "{name:?}");
    }
    let output = format!("e\u{202e}vil\tamd64\t1\tii \tsrc\n{GOOD}");
    let list = parse_packages(output.as_bytes(), OVERLONG);
    assert_eq!(list.packages.len(), 1);
    assert_eq!(list.skipped.get(&PackageSkip::BadName), Some(&1));
    Ok(())
}


fn line_with_source(source: &str) -> String {
    format!("x\tamd64\t2.0\tii \t{source}")
}


fn package_source(source: &str) -> Result<(String, String), PackageSkip> {
    parse_line(line_with_source(source).as_bytes()).map(|package| (package.source_name, package.source_version))
}


#[test]
fn the_source_grammar_accepts_three_forms_and_refuses_everything_else() -> TestResult {
    assert_eq!(package_source(""), Ok(("x".to_owned(), "2.0".to_owned())));
    assert_eq!(package_source("src"), Ok(("src".to_owned(), "2.0".to_owned())));
    assert_eq!(package_source("src (1:1.0~rc+b-1)"), Ok(("src".to_owned(), "1:1.0~rc+b-1".to_owned())));
    let hostile = [
        "x (1.0\u{1b}[31m)",
        "x (-1.0)",
        "x\u{3164} (1.0)",
        "x (1.0)\tq-ml",
        "x(1.0)",
        "x  (1.0)",
        "x (1.0) extra",
        "x (1.0",
        "(1.0)",
        "X (1.0)",
        "x (1.0 )",
        "x ()",
        "x (1.0)\t",
        "x\t(1.0)",
        "x (1.0))",
        " x (1.0)",
    ];
    for source in hostile {
        assert_eq!(package_source(source), Err(PackageSkip::BadSource), "{source:?}");
    }
    Ok(())
}


#[test]
fn a_source_version_is_the_parsed_one_not_the_binary_version() -> TestResult {
    let (name, version) = package_source("util-linux (2.39.3)").map_err(|_| "refused")?;
    assert_eq!((name.as_str(), version.as_str()), ("util-linux", "2.39.3"));
    Ok(())
}


#[test]
fn a_bad_source_is_refused_alone_and_the_rest_is_kept() -> TestResult {
    let output = format!("{GOOD}x\tamd64\t1\tii \tx (-1.0)\ny\tamd64\t1\tii \ty (1.0\u{1b}[31m)\n{SECOND}");
    let list = parse_packages(output.as_bytes(), OVERLONG);
    assert_eq!(list.packages.len(), GOOD_COUNT);
    assert_eq!(list.skipped.get(&PackageSkip::BadSource), Some(&TWO_BAD_SOURCES));
    assert_eq!(list.skipped.len(), 1);
    Ok(())
}


#[test]
fn a_multi_line_record_is_refused_once_with_all_its_continuation_lines() -> TestResult {
    let forged = "evil\tamd64\t1\tii \tevil";
    let output = format!("{GOOD}q\tamd64\t1\tii \tq\n {forged}\n\t{forged}\n{SECOND}");
    let list = parse_packages(output.as_bytes(), OVERLONG);
    assert_eq!(list.packages.len(), GOOD_COUNT);
    assert_eq!(list.skipped.get(&PackageSkip::MultiLine), Some(&1));
    assert_eq!(list.skipped.len(), 1);
    let source = format!("{GOOD}q\tamd64\t1\tii \t\n zz\n{SECOND}");
    let empty = parse_packages(source.as_bytes(), OVERLONG);
    assert_eq!(empty.packages.len(), GOOD_COUNT);
    assert_eq!(empty.skipped.get(&PackageSkip::MultiLine), Some(&1));
    let architecture = format!("{GOOD}q\tamd64\n x\t1\tii \tq\n{SECOND}");
    let split = parse_packages(architecture.as_bytes(), OVERLONG);
    assert_eq!(split.packages.len(), GOOD_COUNT);
    assert_eq!(split.skipped.get(&PackageSkip::MultiLine), Some(&1));
    Ok(())
}


#[test]
fn a_leading_continuation_is_refused_once_and_one_count_per_record() -> TestResult {
    let output = format!(" first\n second\n{GOOD}");
    let list = parse_packages(output.as_bytes(), OVERLONG);
    assert_eq!(list.packages.len(), 1);
    assert_eq!(list.skipped.get(&PackageSkip::MultiLine), Some(&1));
    let many: String = (0..HOSTILE_RECORDS).map(|_| "q\tamd64\t1\tii \tq\n a\n b\n c\n").collect();
    let counted = parse_packages(many.as_bytes(), OVERLONG);
    assert!(counted.packages.is_empty());
    assert_eq!(counted.skipped.get(&PackageSkip::MultiLine), Some(&HOSTILE_RECORDS));
    Ok(())
}


#[test]
fn the_record_before_a_continuation_at_the_end_of_input_is_refused() -> TestResult {
    let output = format!("{GOOD}q\tamd64\t1\tii \tq\n tail");
    let list = parse_packages(output.as_bytes(), OVERLONG);
    assert_eq!(list.packages.len(), 1);
    assert_eq!(list.skipped.get(&PackageSkip::MultiLine), Some(&1));
    Ok(())
}


#[test]
fn a_bad_version_is_refused_alone_and_the_rest_is_kept() -> TestResult {
    let output = format!("{GOOD}b\tamd64\t1 2\tii \tb\n{SECOND}");
    let list = parse_packages(output.as_bytes(), OVERLONG);
    assert_eq!(list.packages.len(), GOOD_COUNT);
    assert_eq!(list.skipped.get(&PackageSkip::UnparsableVersion), Some(&1));
    Ok(())
}


#[test]
fn the_line_cap_is_checked_before_any_decode() -> TestResult {
    let mut hostile = vec![INVALID_BYTE; MAX_PACKAGE_LINE_BYTES + 1];
    assert_eq!(parse_line(&hostile).err(), Some(PackageSkip::LineTooLong));
    hostile.truncate(MAX_PACKAGE_LINE_BYTES);
    assert_eq!(parse_line(&hostile).err(), Some(PackageSkip::Malformed));
    let mut output = vec![b'a'; OVERLONG];
    output.push(b'\n');
    let list = parse_packages(&output, OVERLONG);
    assert_eq!(list.skipped.get(&PackageSkip::LineTooLong), Some(&1));
    Ok(())
}


#[test]
fn a_listing_keeps_files_on_disk_states_and_counts_the_rest() -> TestResult {
    let kept: String = ["ii ", "iH ", "iU ", "iF ", "iW ", "it ", "ix "]
        .iter()
        .map(|status| format!("p\tall\t1\t{status}\ts\n"))
        .collect();
    let list = parse_packages(kept.as_bytes(), OVERLONG);
    assert_eq!(list.packages.len(), SIX_STATES);
    assert_eq!(list.skipped.get(&PackageSkip::UnknownStatus), Some(&1));
    for status in ["iU ", "iH ", "iF ", "iW ", "it ", "ii "] {
        assert_eq!(check_status(status), Ok(()), "{status}");
    }
    assert_eq!(check_status("in "), Err(PackageSkip::NotInstalled));
    assert_eq!(check_status("ic "), Err(PackageSkip::ConfigFiles));
    let mixed = format!("{GOOD}{REMOVED_NOT_PURGED}{SECOND}no tabs here\n{GOOD}");
    let counted = parse_packages(mixed.as_bytes(), OVERLONG);
    assert_eq!(counted.packages.len(), COUNT);
    assert_eq!(counted.skipped.get(&PackageSkip::ConfigFiles), Some(&1));
    assert_eq!(counted.skipped.get(&PackageSkip::Malformed), Some(&1));
    Ok(())
}


#[test]
fn the_event_cap_applies_while_parsing_and_the_rest_is_truncated() -> TestResult {
    let output = GOOD.repeat(MANY);
    let list = parse_packages(output.as_bytes(), SMALL_CAP);
    assert_eq!(list.packages.len(), SMALL_CAP);
    assert_eq!(list.truncated, MANY - SMALL_CAP);
    assert!(list.skipped.is_empty());
    let unterminated = parse_packages(GOOD.trim_end_matches('\n').as_bytes(), OVERLONG);
    assert_eq!(unterminated.packages.len(), 1);
    assert_eq!(parse_packages(b"", OVERLONG).packages.len(), 0);
    Ok(())
}


#[test]
fn versions_follow_the_dpkg_alphabet() -> TestResult {
    for good in ["1.0", "1:2.3-4~rc1+b2", "0"] {
        assert!(is_package_version(good), "{good}");
    }
    for bad in ["", "-1", "1 2", "1;id", "1\n", "é"] {
        assert!(!is_package_version(bad), "{bad:?}");
    }
    Ok(())
}


#[test]
fn skip_names_are_distinct_words() -> TestResult {
    let all = [
        PackageSkip::LineTooLong,
        PackageSkip::Malformed,
        PackageSkip::BadName,
        PackageSkip::UnparsableVersion,
        PackageSkip::BadSource,
        PackageSkip::MultiLine,
        PackageSkip::NotInstalled,
        PackageSkip::ConfigFiles,
        PackageSkip::UnknownStatus,
    ];
    let names: std::collections::BTreeSet<&str> = all.iter().map(|reason| package_skip_name(*reason)).collect();
    assert_eq!(names.len(), SKIP_REASONS);
    assert_eq!(package_skip_name(PackageSkip::NotInstalled), "not_installed");
    Ok(())
}


#[tokio::test]
async fn the_child_is_dpkg_query_by_absolute_path_with_only_the_fixed_environment() -> TestResult {
    let fixture = fixture(describe)?;
    let described = collect_packages(&fixture.env, Duration::from_secs(DEADLINE))
        .await
        .map_err(|_| "failed")?;
    let text = described.packages.first().ok_or("no description")?.name.clone();
    assert!(text.contains(&format!("{PACKAGES_DPKG_QUERY_PATH:?}")), "{text}");
    assert!(text.contains(&format!(
        "{:?}",
        [std::ffi::OsString::from("-W"), std::ffi::OsString::from(PACKAGES_SHOWFORMAT)]
    )));
    assert!(text.contains(&format!("{:?}", Some(child_environment()))));
    assert!(text.contains("[0]"));
    assert!(text.contains(&MAX_PACKAGES_STREAM_BYTES.to_string()));
    assert!(text.ends_with(&format!("|{OVERLONG}")));
    assert!(text.contains("120s"));
    assert!(PACKAGES_SHOWFORMAT.contains("${Source}"));
    assert!(!PACKAGES_SHOWFORMAT.contains("${source:"));
    assert!(PACKAGES_SHOWFORMAT.contains("${Package}"));
    assert!(!PACKAGES_SHOWFORMAT.contains("binary:Package"));
    Ok(())
}


#[tokio::test]
async fn an_enabled_run_spools_the_events_and_one_summary_with_the_host_identity() -> TestResult {
    let fixture = fixture(listing)?;
    assert_eq!(run_rounds(&fixture, true, BIG_SPOOL, 1).await?, 1);
    let records = parsed(&fixture.env.spool)?;
    assert_eq!(records.len(), GOOD_COUNT + 1);
    let first = records.first().ok_or("no line")?;
    assert_eq!(at(first, "/event/dataset"), Some(&Value::from(DATASET_PACKAGES)));
    assert_eq!(at(first, "/event/kind"), Some(&Value::from("state")));
    assert_eq!(at(first, "/event/category/0"), Some(&Value::from("package")));
    assert_eq!(at(first, "/event/type/0"), Some(&Value::from("info")));
    assert_eq!(at(first, "/@timestamp"), Some(&Value::from(STAMP)));
    assert_eq!(at(first, "/package/name"), Some(&Value::from("libssl3t64")));
    assert_eq!(at(first, "/package/architecture"), Some(&Value::from("amd64")));
    assert_eq!(at(first, "/package/version"), Some(&Value::from("3.0.13-0ubuntu3.4")));
    assert_eq!(detail(first, "source_name"), Some(&Value::from("openssl")));
    assert_eq!(detail(first, "source_version"), Some(&Value::from("3.0.13-0ubuntu3.4")));
    assert_eq!(detail(first, "run_id"), Some(&Value::from(1)));
    let summary = records.last().ok_or("no summary")?;
    assert_eq!(at(summary, "/event/dataset"), Some(&Value::from("ostyr.packages.summary")));
    assert_eq!(detail(summary, "outcome"), Some(&Value::from("ok")));
    assert_eq!(detail(summary, "count"), Some(&Value::from(GOOD_COUNT)));
    assert_eq!(at(summary, "/ostyr/package/skipped/config_files"), Some(&Value::from(1)));
    assert_eq!(at(summary, "/host/os/platform"), Some(&Value::from("ubuntu")));
    assert_eq!(at(summary, "/host/os/version"), Some(&Value::from("24.04")));
    assert!(detail(summary, "truncated").is_none());
    assert!(detail(summary, "counter_reset").is_none());
    assert_eq!(fs::read_to_string(&fixture.env.counter_file)?, "1\n");
    Ok(())
}


#[tokio::test]
async fn an_unreadable_identity_leaves_the_os_fields_absent() -> TestResult {
    let fixture = fixture(listing)?;
    fs::remove_file(fixture.env.root.join("etc/os-release"))?;
    run_rounds(&fixture, true, BIG_SPOOL, 1).await?;
    let records = parsed(&fixture.env.spool)?;
    let summary = records.last().ok_or("no summary")?;
    assert!(at(summary, "/host/os/platform").is_none());
    assert!(at(summary, "/host/os/version").is_none());
    Ok(())
}


#[tokio::test]
async fn every_failed_run_appends_only_a_summary_with_its_outcome() -> TestResult {
    let cases: [(PackageRunFn, &str); FAILURE_KINDS] = [
        (timed_out, "timed_out"),
        (too_large, "too_large"),
        (exited, "exit"),
        (not_spawned, "spawn"),
    ];
    for (run, outcome) in cases {
        let fixture = fixture(run)?;
        assert_eq!(run_rounds(&fixture, true, BIG_SPOOL, 1).await?, 1);
        let records = parsed(&fixture.env.spool)?;
        assert_eq!(records.len(), 1);
        let summary = records.first().ok_or("no summary")?;
        assert_eq!(detail(summary, "outcome"), Some(&Value::from(outcome)));
        assert_eq!(detail(summary, "count"), Some(&Value::from(0)));
        assert_eq!(detail(summary, "exit_code").and_then(Value::as_i64), (outcome == "exit").then_some(1));
    }
    Ok(())
}


#[tokio::test]
async fn a_reset_counter_gives_the_summary_alone_even_with_a_good_listing() -> TestResult {
    let fixture = fixture(listing)?;
    fs::write(&fixture.env.counter_file, "garbage")?;
    run_rounds(&fixture, true, BIG_SPOOL, 1).await?;
    let records = parsed(&fixture.env.spool)?;
    assert_eq!(records.len(), 1);
    let summary = records.first().ok_or("no summary")?;
    assert_eq!(detail(summary, "outcome"), Some(&Value::from("counter_reset")));
    assert_eq!(detail(summary, "counter_reset"), Some(&Value::from(true)));
    assert_eq!(detail(summary, "run_id"), Some(&Value::from(1)));
    assert!(fixture.dir.path().join(format!("cursor.packages-run.corrupt-{NOW}")).exists());
    Ok(())
}


#[tokio::test]
async fn a_fifo_counter_is_set_aside_and_a_symlink_is_not_followed() -> TestResult {
    let fixture = fixture(listing)?;
    let target = fixture.dir.path().join("target");
    fs::write(&target, "5\n")?;
    std::os::unix::fs::symlink(&target, &fixture.env.counter_file)?;
    run_rounds(&fixture, true, BIG_SPOOL, 1).await?;
    assert_eq!(fs::read_to_string(&target)?, "5\n");
    let records = parsed(&fixture.env.spool)?;
    assert_eq!(
        detail(records.first().ok_or("no summary")?, "outcome"),
        Some(&Value::from("counter_reset"))
    );
    Ok(())
}


#[tokio::test]
async fn a_run_id_that_cannot_be_persisted_appends_nothing() -> TestResult {
    let mut fixture = fixture(listing)?;
    fixture.env.counter_file = PathBuf::from("/");
    assert_eq!(run_rounds(&fixture, true, BIG_SPOOL, 1).await?, 0);
    assert!(!fixture.env.spool.exists());
    Ok(())
}


#[tokio::test]
async fn run_ids_increase_across_rounds() -> TestResult {
    let fixture = fixture(listing)?;
    run_rounds(&fixture, true, BIG_SPOOL, ROUNDS).await?;
    let records = parsed(&fixture.env.spool)?;
    let ids: Vec<Option<&Value>> = records.iter().map(|line| detail(line, "run_id")).collect();
    assert!(ids.contains(&Some(&Value::from(1))));
    assert!(ids.contains(&Some(&Value::from(ROUNDS))));
    Ok(())
}


#[tokio::test]
async fn a_list_waits_for_no_other_source_and_a_full_lane_of_its_own_gives_the_summary_alone() -> TestResult {
    let max = SourceSettings::default().max_spool_bytes;
    let beside = fixture(listing)?;
    fill_the_others(&beside.env.spool, &PACKAGES_LANE, max)?;
    run_rounds(&beside, true, max, 1).await?;
    assert_eq!(parsed(&beside.env.spool)?.len(), GOOD_COUNT + 1);
    let full = fixture(listing)?;
    fill_lane(&full.env.spool, &PACKAGES_LANE, packages_spool_cap(max))?;
    run_rounds(&full, true, max, 1).await?;
    assert_eq!(parsed(&full.env.spool)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_batch_over_a_quarter_of_the_spool_bound_gives_the_full_summary_alone() -> TestResult {
    let measured = fixture(listing)?;
    run_rounds(&measured, true, BIG_SPOOL, 1).await?;
    let batch = fs::metadata(&measured.env.spool)?.len();
    let refused = fixture(listing)?;
    run_rounds(&refused, true, batch, 1).await?;
    let records = parsed(&refused.env.spool)?;
    assert_eq!(records.len(), 1);
    let summary = records.first().ok_or("no summary")?;
    assert_eq!(detail(summary, "outcome"), Some(&Value::from("spool_full")));
    assert_eq!(detail(summary, "count"), Some(&Value::from(0)));
    let admitted = fixture(listing)?;
    run_rounds(&admitted, true, batch * PACKAGES_SPOOL_DIVISOR, 1).await?;
    assert_eq!(parsed(&admitted.env.spool)?.len(), GOOD_COUNT + 1);
    assert_eq!(packages_spool_cap(batch), batch / PACKAGES_SPOOL_DIVISOR);
    Ok(())
}


#[tokio::test]
async fn the_event_cap_of_a_run_is_named_in_the_summary() -> TestResult {
    let mut fixture = fixture(listing)?;
    fixture.env.max_events = 1;
    run_rounds(&fixture, true, BIG_SPOOL, 1).await?;
    let records = parsed(&fixture.env.spool)?;
    assert_eq!(records.len(), GOOD_COUNT);
    let summary = records.last().ok_or("no summary")?;
    assert_eq!(detail(summary, "count"), Some(&Value::from(1)));
    assert_eq!(detail(summary, "truncated"), Some(&Value::from(1)));
    Ok(())
}


#[tokio::test]
async fn an_event_over_the_line_limit_is_counted_not_written() -> TestResult {
    let mut fixture = fixture(listing)?;
    fixture.env.line_limit = TINY_LINE_LIMIT;
    run_rounds(&fixture, true, BIG_SPOOL, 1).await?;
    let text = fs::read_to_string(&fixture.env.spool)?;
    assert!(text.lines().all(|line| line.contains("summary")));
    let records = parsed(&fixture.env.spool)?;
    assert_eq!(
        at(records.first().ok_or("none")?, "/ostyr/package/skipped/event_too_long"),
        Some(&Value::from(GOOD_COUNT))
    );
    Ok(())
}


#[tokio::test]
async fn a_disabled_round_writes_nothing_and_rechecks_after_a_minute() -> TestResult {
    let fixture = fixture(listing)?;
    let pauses = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&pauses);
    let pause = move |delay: Duration| -> PauseFuture {
        recorded.lock().push(delay);
        Box::pin(async {})
    };
    let published = run_packages(&packages_of(false), &source_of(BIG_SPOOL), &fixture.env, ROUNDS, &pause, &|| 0, &|| NOW).await?;
    assert_eq!(published, 0);
    assert!(!fixture.env.spool.exists());
    assert!(!fixture.env.counter_file.exists());
    assert_eq!(
        *pauses.lock(),
        vec![Duration::from_secs(PACKAGES_DISABLED_RECHECK_SECONDS); ROUNDS as usize]
    );
    assert_eq!(PACKAGES_DISABLED_RECHECK_SECONDS, ONE_MINUTE);
    Ok(())
}


#[tokio::test]
async fn an_enabled_pause_is_the_interval_minus_the_time_the_run_took() -> TestResult {
    let fixture = fixture(listing)?;
    let pauses = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&pauses);
    let pause = move |delay: Duration| -> PauseFuture {
        recorded.lock().push(delay);
        Box::pin(async {})
    };
    let ticks = std::sync::atomic::AtomicU64::new(0);
    let clock = move || ticks.fetch_add(ELAPSED, std::sync::atomic::Ordering::SeqCst);
    run_packages(&packages_of(true), &source_of(BIG_SPOOL), &fixture.env, 1, &pause, &clock, &|| NOW).await?;
    assert_eq!(*pauses.lock(), vec![Duration::from_secs(INTERVAL - ELAPSED)]);
    let settings = PackagesSettings {
        enabled: true,
        interval_seconds: INTERVAL,
        deadline_seconds: DEADLINE,
    };
    assert_eq!(round_pause(&settings, INTERVAL + 1), 0);
    Ok(())
}


#[tokio::test]
async fn enabling_through_a_live_swap_runs_at_the_next_round() -> TestResult {
    let fixture = fixture(listing)?;
    let shared = packages_of(false);
    let swapper = Arc::clone(&shared);
    let pause = move |_: Duration| -> PauseFuture {
        swapper.store(Arc::new(PackagesSettings {
            enabled: true,
            ..PackagesSettings::default()
        }));
        Box::pin(async {})
    };
    let published = run_packages(&shared, &source_of(BIG_SPOOL), &fixture.env, ROUNDS, &pause, &|| 0, &|| NOW).await?;
    assert_eq!(published, 1);
    assert_eq!(parsed(&fixture.env.spool)?.len(), GOOD_COUNT + 1);
    Ok(())
}


#[tokio::test]
async fn a_spool_that_cannot_be_written_ends_the_loop() -> TestResult {
    let mut fixture = fixture(listing)?;
    fs::write(fixture.dir.path().join("spool-file"), "x")?;
    fixture.env.spool = fixture.dir.path().join("spool-file").join("below");
    assert!(run_rounds(&fixture, true, BIG_SPOOL, 1).await.is_err());
    Ok(())
}


#[test]
fn publish_names_the_failure_when_the_spool_cannot_be_measured() -> TestResult {
    let mut fixture = fixture(listing)?;
    fs::write(fixture.dir.path().join("spool-file"), "x")?;
    fixture.env.spool = fixture.dir.path().join("spool-file").join("below");
    assert!(publish(&fixture.env, &SourceSettings::default(), &Ok(PackageList::default()), NOW).is_err());
    Ok(())
}


#[test]
fn builders_write_the_documented_shape() -> TestResult {
    let package = parse_line(GOOD.trim_end_matches('\n').as_bytes()).map_err(|_| "refused")?;
    let line: Value = serde_json::from_str(&event_line(RUN_ID, &package, STAMP))?;
    assert_eq!(detail(&line, "run_id"), Some(&Value::from(RUN_ID)));
    let facts = SummaryFacts {
        run_id: RUN_ID,
        outcome: "ok",
        count: COUNT,
        oversized: 0,
        truncated: 0,
        exit_code: None,
        lists_age_seconds: None,
        counter_reset: false,
    };
    let identity = HostIdentity::default();
    let summary: Value = serde_json::from_str(&summary_line(&facts, &BTreeMap::new(), &identity, STAMP))?;
    assert_eq!(detail(&summary, "count"), Some(&Value::from(COUNT)));
    assert!(at(&summary, "/host/os/platform").is_none());
    Ok(())
}


#[tokio::test]
async fn a_refused_or_lost_publish_spends_no_run_id_and_appends_nothing() -> TestResult {
    for spawn in [crate::spawn::refuse as agent_channel::types::SpawnFn, crate::spawn::drop_job] {
        let fixture = fixture(timed_out)?;
        let env = PackageEnv {
            spawn,
            ..fixture.env.clone()
        };
        let published = run_packages(&packages_of(true), &source_of(u64::MAX), &env, 1, &quiet, &|| 0, &|| NOW).await?;
        assert_eq!(published, 0);
        assert!(!env.spool.exists());
        assert!(!env.counter_file.exists());
    }
    Ok(())
}
