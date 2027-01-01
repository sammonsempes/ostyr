use crate::run::{no_systemctl, write_files};
use crate::support::{captured_logs, captured_logs_at, lines, scoped_logging, unused_root};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::app::{production_injected, run_linux_with, Injected};
use agent_linux::disk_health::{
    disk_line, health_action, health_message, health_of, look_at_disks, not_read_message, run_disk_health, DISK_BOUNDS, NOT_READ_ACTION,
};
use agent_linux::model::{DiskHealth, DiskHealthEnv, DiskHealthMemory, DisksNotRead, DisksSettings, LinuxFile, SourceSettings};
use agent_linux::settings::{add_disks_subscriber, open_settings_engine, settings_state};
use agent_linux::types::{SharedDisks, SharedSource, SpoolLock};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use hardware_health::limits::default_limits;
use hardware_health::model::{FailureClass, RunOutput};
use hardware_health::parse::parse_smartctl;
use hardware_health::smart_run::{run_smartctl, SCAN_ARGUMENTS};
use hardware_health::types::RunnerFn;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


/// Two real NVMe disks (smartmontools 7.5), their serial numbers taken out.
const NVME: &str = include_str!("../fixtures/disks/real-nvme0.json");


const OTHER_NVME: &str = include_str!("../fixtures/disks/real-nvme1.json");


/// The real `smartctl` 7.4 on a disk of `scsi_debug`, made to say that it fails, and before.
const SCSI_FAILING: &str = include_str!("../fixtures/disks/real-scsi-debug-failing.json");


const SCSI_UNREAD: &str = include_str!("../fixtures/disks/real-scsi-debug-unread.json");


const VIRTIO: &str = include_str!("../fixtures/disks/real-virtio-unread.json");


const SCAN_ONE: &str = include_str!("../fixtures/disks/real-scan-one-disk.json");


const SCAN_NONE: &str = include_str!("../fixtures/disks/real-scan-no-disk.json");


const SATA_HEALTHY: &str = include_str!("../fixtures/disks/by-hand-sata-healthy.json");


const SATA_FAILED: &str = include_str!("../fixtures/disks/by-hand-sata-failed.json");


const SATA_PREFAIL: &str = include_str!("../fixtures/disks/by-hand-sata-prefail.json");


const EXIT: &str = "/smartctl/exit_status";


const NVME_LOG: &str = "/nvme_smart_health_information_log";


const WORN_OUT: u64 = 100;


const LOW_SPARE: u64 = 5;


const ERROR_LOG: u64 = 64;


const DAY: u64 = 86_400;


const FIRST: u64 = 600;


const MINUTE: u64 = 60;


const TEN: u64 = 10;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const PAST_THE_CAP: usize = 65;


const ENVELOPE_LIMIT: usize = 1_000_000;


const SPOOL_BOUND: u64 = 1_000_000;


const LONG_TEXT: usize = 900_000;


const ALL_MAY_WRITE: u32 = 0o777;


/// What the tests of the whole agent run in place of `smartctl`: a program that is not there.
pub fn no_smartctl(_program: &Path, _arguments: &[&str], _cap: u64, _deadline: Duration) -> Result<RunOutput, FailureClass> {
    Err(FailureClass::ProgramRefused)
}


fn unreadable(error: impl std::fmt::Display) -> FailureClass {
    tracing::debug!(%error, "stand-in without its answer");
    FailureClass::OpenFailed
}


/// Answers from the files beside the program, with the exit status their text gives, and notes each call.
fn canned_smartctl(program: &Path, arguments: &[&str], _cap: u64, _deadline: Duration) -> Result<RunOutput, FailureClass> {
    let directory = program.parent().ok_or(FailureClass::Spawn)?;
    let asked = arguments.last().ok_or(FailureClass::CommandLine)?;
    let scan = arguments == SCAN_ARGUMENTS;
    crate::support::append(&directory.join("calls"), &format!("{}\n", if scan { "scan" } else { asked })).map_err(unreadable)?;
    let file = if scan {
        "scan".to_owned()
    } else {
        let kind = arguments.iter().rev().nth(1).ok_or(FailureClass::CommandLine)?;
        format!("{kind}{}", asked.replace('/', "_"))
    };
    let bytes = fs::read(directory.join(file)).map_err(unreadable)?;
    let answer: Value = serde_json::from_slice(&bytes).map_err(unreadable)?;
    let exit_code = answer.pointer(EXIT).and_then(Value::as_i64).and_then(|code| i32::try_from(code).ok());
    Ok(RunOutput { bytes, exit_code })
}


struct Rig {
    dir: TempDir,
    env: DiskHealthEnv,
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    let dir = tempdir()?;
    let env = DiskHealthEnv {
        program: dir.path().join("smartctl"),
        runner: canned_smartctl,
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        spawn: spawn_named,
        host: Some("pc-1".to_owned()),
    };
    Ok(Rig { dir, env })
}


fn changed(text: &str, pointer: &str, value: Value) -> Result<String, Box<dyn Error>> {
    let mut document: Value = serde_json::from_str(text)?;
    *document.pointer_mut(pointer).ok_or("no such place")? = value;
    Ok(document.to_string())
}


/// Lists the disks (type, name, answer) as the real scan does, and writes what each answers.
fn place(directory: &Path, disks: &[(&str, &str, &str)]) -> TestResult {
    let entries: Vec<Value> = disks.iter().map(|(kind, name, _)| json!({"name": name, "type": kind})).collect();
    fs::write(directory.join("scan"), changed(SCAN_ONE, "/devices", Value::Array(entries))?)?;
    for (kind, name, answer) in disks {
        fs::write(directory.join(format!("{kind}{}", name.replace('/', "_"))), answer)?;
    }
    Ok(())
}


fn told(env: &DiskHealthEnv) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    let found = if env.spool.exists() { lines(&env.spool)? } else { Vec::new() };
    found
        .iter()
        .map(|line| {
            let event: Value = serde_json::from_str(line)?;
            let text = |pointer: &str| event.pointer(pointer).and_then(Value::as_str).unwrap_or("").to_owned();
            Ok((text("/event/action"), text("/message")))
        })
        .collect()
}


fn words(env: &DiskHealthEnv) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(told(env)?.into_iter().map(|(word, _)| word).collect())
}


/// One look for each list of disks, one after the other.
fn looks(rig: &Rig, before: DiskHealthMemory, rounds: &[&[(&str, &str, &str)]]) -> Result<DiskHealthMemory, Box<dyn Error>> {
    rounds.iter().try_fold(before, |memory, disks| {
        place(rig.dir.path(), disks)?;
        Ok(look_at_disks(&rig.env, memory, SPOOL_BOUND)?)
    })
}


fn judged(text: &str) -> Result<DiskHealth, Box<dyn Error>> {
    Ok(health_of(&parse_smartctl(text.as_bytes(), &default_limits())?))
}


#[test]
fn each_verdict_gives_its_state() -> TestResult {
    for (name, text, expected) in [
        ("real nvme", NVME.to_owned(), DiskHealth::Healthy),
        ("another real nvme", OTHER_NVME.to_owned(), DiskHealth::Healthy),
        ("real scsi that fails", SCSI_FAILING.to_owned(), DiskHealth::Failing),
        ("real scsi, one command failed", SCSI_UNREAD.to_owned(), DiskHealth::Unread),
        ("real virtio", VIRTIO.to_owned(), DiskHealth::Unread),
        ("sata", SATA_HEALTHY.to_owned(), DiskHealth::Healthy),
        ("sata that fails", SATA_FAILED.to_owned(), DiskHealth::Failing),
        ("sata that will fail", SATA_PREFAIL.to_owned(), DiskHealth::Failing),
        ("sata with old errors", changed(SATA_HEALTHY, EXIT, json!(ERROR_LOG))?, DiskHealth::Worn),
        ("nvme without its answer", changed(NVME, "/smart_status", json!({}))?, DiskHealth::Unread),
    ] {
        assert_eq!(judged(&text)?, expected, "{name}");
    }
    Ok(())
}


/// Past the guarantee of its maker a disk can work for years: told once, not each day as one that fails.
#[test]
fn an_nvme_that_is_only_old_is_worn_and_with_any_other_cause_it_fails() -> TestResult {
    let old = changed(NVME, &format!("{NVME_LOG}/percentage_used"), json!(WORN_OUT))?;
    assert_eq!(judged(&old)?, DiskHealth::Worn);
    for (field, value) in [("critical_warning", 1), ("available_spare", LOW_SPARE)] {
        let pointer = format!("{NVME_LOG}/{field}");
        assert_eq!(judged(&changed(&old, &pointer, json!(value))?)?, DiskHealth::Failing, "{field}");
        assert_eq!(judged(&changed(NVME, &pointer, json!(value))?)?, DiskHealth::Failing, "{field}");
    }
    let rig = rig()?;
    let _log = scoped_logging();
    let disk: &[(&str, &str, &str)] = &[("nvme", "/dev/nvme0", &old)];
    looks(&rig, DiskHealthMemory::default(), &[disk, disk, disk])?;
    assert_eq!(words(&rig.env)?, ["disk_worn"]);
    Ok(())
}


#[test]
fn a_healthy_disk_says_nothing_one_that_fails_is_told_each_round_and_its_end_once() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let healthy: &[(&str, &str, &str)] = &[("scsi", "/dev/sda", SATA_HEALTHY)];
    let failing: &[(&str, &str, &str)] = &[("scsi", "/dev/sda", SCSI_FAILING)];
    let quiet = looks(&rig, DiskHealthMemory::default(), &[healthy, healthy])?;
    assert!(told(&rig.env)?.is_empty());
    let after = looks(&rig, quiet, &[failing, failing, failing])?;
    let failure = ("disk_failing".to_owned(), "disk /dev/sda is failing".to_owned());
    assert_eq!(told(&rig.env)?, vec![failure.clone(); THREE]);
    looks(&rig, after, &[healthy, healthy])?;
    let sentences = told(&rig.env)?;
    assert_eq!(sentences.len(), FOUR);
    assert_eq!(
        sentences.last(),
        Some(&("disk_healthy".to_owned(), "disk /dev/sda is healthy".to_owned()))
    );
    Ok(())
}


#[test]
fn a_full_spool_keeps_each_line_for_the_next_round() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let look = |memory: DiskHealthMemory, answer: &str, bound: u64| -> Result<DiskHealthMemory, Box<dyn Error>> {
        place(rig.dir.path(), &[("scsi", "/dev/sda", answer), ("nvme", "/dev/nvme0", NVME)])?;
        Ok(look_at_disks(&rig.env, memory, bound)?)
    };
    let old = changed(SATA_HEALTHY, EXIT, json!(ERROR_LOG))?;
    let refused = look(DiskHealthMemory::default(), &old, 1)?;
    assert_eq!((refused.disks.get("/dev/sda"), told(&rig.env)?.len()), (None, 0));
    let worn = look(refused, &old, SPOOL_BOUND)?;
    assert_eq!(words(&rig.env)?, ["disk_worn"]);
    let unread_refused = look(worn, VIRTIO, 1)?;
    assert_eq!(unread_refused.disks.get("/dev/sda"), Some(&DiskHealth::Worn));
    look(unread_refused, VIRTIO, SPOOL_BOUND)?;
    assert_eq!(words(&rig.env)?, ["disk_worn", "disk_unread"]);
    fs::write(rig.dir.path().join("scan"), SCAN_NONE)?;
    let untold = look_at_disks(&rig.env, DiskHealthMemory::default(), 1)?;
    assert!(!untold.not_read_told);
    assert!(look_at_disks(&rig.env, untold, SPOOL_BOUND)?.not_read_told);
    assert_eq!(words(&rig.env)?, ["disk_worn", "disk_unread", "disks_not_read"]);
    Ok(())
}


const NOT_READ: &str = "the disks of this machine are not read: ";


#[test]
fn a_machine_whose_disks_are_not_read_says_it_once_with_the_reason() -> TestResult {
    let _log = scoped_logging();
    let crowd: Vec<Value> = (0..PAST_THE_CAP)
        .map(|index| json!({"name": format!("/dev/sd{index}"), "type": "scsi"}))
        .collect();
    let crowded = changed(SCAN_ONE, "/devices", Value::Array(crowd))?;
    let hostile = changed(SCAN_ONE, "/devices/0/name", json!("/dev/../etc/x"))?;
    for (scan, answer, reason) in [
        (None, "", "smartctl did not list them"),
        (Some("not json".to_owned()), "", "smartctl did not list them"),
        (Some(changed(SCAN_NONE, EXIT, json!(1))?), "", "smartctl did not list them"),
        (Some(crowded), "", "there are more than 64"),
        (Some(SCAN_NONE.to_owned()), "", "none gave its health"),
        (Some(SCAN_ONE.to_owned()), VIRTIO, "none gave its health"),
        (Some(SCAN_ONE.to_owned()), SCSI_UNREAD, "none gave its health"),
        (Some(hostile), NVME, "none gave its health"),
    ] {
        let rig = rig()?;
        scan.iter().try_for_each(|text| fs::write(rig.dir.path().join("scan"), text))?;
        fs::write(rig.dir.path().join("scsi_dev_sda"), answer)?;
        let first = look_at_disks(&rig.env, DiskHealthMemory::default(), SPOOL_BOUND)?;
        let second = look_at_disks(&rig.env, first, SPOOL_BOUND)?;
        look_at_disks(&rig.env, second, SPOOL_BOUND)?;
        assert_eq!(told(&rig.env)?, [("disks_not_read".to_owned(), format!("{NOT_READ}{reason}"))]);
    }
    Ok(())
}


/// The real runner on a program that is absent, that all may change, or that is a link: none is run, and the word is the same.
#[test]
fn an_absent_or_untrusted_program_is_never_run_and_told_once() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let (open, link, mark) = (rig.dir.path().join("open"), rig.dir.path().join("link"), rig.dir.path().join("ran"));
    fs::write(&open, format!("#!/bin/sh\necho ran > {}\n", mark.display()))?;
    fs::set_permissions(&open, fs::Permissions::from_mode(ALL_MAY_WRITE))?;
    std::os::unix::fs::symlink(&open, &link)?;
    for program in [rig.dir.path().join("absent"), open, link] {
        let env = DiskHealthEnv {
            program,
            runner: run_smartctl,
            ..rig.env.clone()
        };
        (0..THREE).try_fold(DiskHealthMemory::default(), |memory, _| look_at_disks(&env, memory, SPOOL_BOUND))?;
    }
    let expected = ("disks_not_read".to_owned(), format!("{NOT_READ}smartctl is not installed or not trusted"));
    assert_eq!(told(&rig.env)?, vec![expected; THREE]);
    assert!(!mark.exists());
    Ok(())
}


#[test]
fn a_disk_that_cannot_be_read_is_named_beside_one_that_can() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let disks: &[(&str, &str, &str)] = &[("scsi", "/dev/sda", SCSI_UNREAD), ("nvme", "/dev/nvme0", NVME)];
    looks(&rig, DiskHealthMemory::default(), &[disks, disks, disks])?;
    assert_eq!(told(&rig.env)?, [("disk_unread".to_owned(), "disk /dev/sda cannot be read".to_owned())]);
    Ok(())
}


/// The one disk of a machine that is no longer read is not taken for a virtual machine.
#[test]
fn a_disk_that_was_read_and_no_longer_is_told_by_its_name_too() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let healthy: &[(&str, &str, &str)] = &[("scsi", "/dev/sda", SATA_HEALTHY)];
    let silent: &[(&str, &str, &str)] = &[("scsi", "/dev/sda", VIRTIO)];
    let after = looks(&rig, DiskHealthMemory::default(), &[healthy, silent, silent])?;
    assert_eq!(words(&rig.env)?, ["disk_unread", "disks_not_read"]);
    looks(&rig, after, &[healthy])?;
    assert_eq!(words(&rig.env)?, ["disk_unread", "disks_not_read", "disk_healthy"]);
    Ok(())
}


/// Every disk behind some controllers is `/dev/bus/0`: the worst state wins, wherever it stands in the list.
#[test]
fn two_disks_of_one_name_give_the_worst_state() -> TestResult {
    let _log = scoped_logging();
    let old = changed(SATA_HEALTHY, EXIT, json!(ERROR_LOG))?;
    for (worst, other, word) in [
        (SCSI_FAILING, old.as_str(), "disk_failing"),
        (SCSI_FAILING, VIRTIO, "disk_failing"),
        (SCSI_FAILING, NVME, "disk_failing"),
        (old.as_str(), VIRTIO, "disk_worn"),
        (old.as_str(), NVME, "disk_worn"),
        (VIRTIO, NVME, "disk_unread"),
    ] {
        for (first, second) in [(worst, other), (other, worst)] {
            let rig = rig()?;
            let disks: &[(&str, &str, &str)] = &[("megaraid,0", "/dev/bus/0", first), ("megaraid,1", "/dev/bus/0", second)];
            looks(&rig, DiskHealthMemory::default(), &[disks])?;
            assert_eq!(words(&rig.env)?, [word]);
        }
    }
    Ok(())
}


#[test]
fn a_disk_that_is_gone_is_forgotten_and_a_scan_that_fails_forgets_nothing() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let both: &[(&str, &str, &str)] = &[("scsi", "/dev/sda", SATA_HEALTHY), ("nvme", "/dev/nvme0", NVME)];
    let one: &[(&str, &str, &str)] = &[("nvme", "/dev/nvme0", NVME)];
    let known = looks(&rig, DiskHealthMemory::default(), &[both])?;
    assert_eq!(known.disks.len(), TWO);
    fs::write(rig.dir.path().join("scan"), "not json")?;
    let kept = look_at_disks(&rig.env, known.clone(), SPOOL_BOUND)?;
    assert_eq!((&kept.disks, kept.not_read_told), (&known.disks, true));
    let after = looks(&rig, kept, &[one])?;
    assert_eq!(after.disks.len(), 1);
    assert_eq!(words(&rig.env)?, ["disks_not_read"]);
    Ok(())
}


/// A USB stick chooses its model, its serial number and the names of its attributes.
#[test]
fn nothing_a_disk_wrote_reaches_a_line_or_a_log() -> TestResult {
    let mark = format!("MARK\u{1b}[31m\"\n{}", "MARK".repeat(LONG_TEXT / FOUR));
    let short = "MARK\u{1b}[31m\"'$(id)";
    let mut hostile: Value = serde_json::from_str(SATA_PREFAIL)?;
    for field in ["model_name", "serial_number", "firmware_version"] {
        hostile.as_object_mut().ok_or("no object")?.insert(field.to_owned(), json!(short));
    }
    *hostile.pointer_mut("/ata_smart_attributes/table/0/name").ok_or("no name")? = json!(short);
    *hostile.pointer_mut("/device/name").ok_or("no device")? = json!(short);
    let long = changed(&hostile.to_string(), "/model_name", json!(mark))?;
    let clean = hostile.to_string().replace(&json!(short).to_string(), "\"MARK-1\"");
    for (answer, word) in [
        (hostile.to_string(), "disk_failing"),
        (clean, "disk_failing"),
        (long, "disk_failing"),
        (short.to_owned(), "disks_not_read"),
    ] {
        let rig = rig()?;
        place(rig.dir.path(), &[("sat", "/dev/sdb", &answer)])?;
        let scan = changed(
            SCAN_ONE,
            "/devices",
            json!([{"name": "/dev/sdb", "info_name": short, "type": "sat", "open_error": short}, {"name": format!("/dev/{short}"), "type": "sat"}]),
        )?;
        fs::write(rig.dir.path().join("scan"), scan)?;
        let mut after = Ok(DiskHealthMemory::default());
        let logs = captured_logs_at(tracing::Level::TRACE, || {
            after = look_at_disks(&rig.env, DiskHealthMemory::default(), SPOOL_BOUND);
        })?;
        after?;
        assert_eq!(words(&rig.env)?, [word]);
        let spooled = fs::read_to_string(&rig.env.spool)?;
        assert!(!spooled.contains("MARK") && !spooled.contains("id)"));
        assert!(!logs.contains("MARK") && !logs.contains("id)"), "{logs}");
    }
    Ok(())
}


#[test]
fn a_device_whose_name_is_not_accepted_is_never_asked_and_counted() -> TestResult {
    let rig = rig()?;
    place(
        rig.dir.path(),
        &[("scsi", "/dev/../etc/x", ""), ("scsi", "/dev/sda;id", ""), ("nvme", "/dev/nvme0", NVME)],
    )?;
    let mut after = Ok(DiskHealthMemory::default());
    let logs = captured_logs(|| after = look_at_disks(&rig.env, DiskHealthMemory::default(), SPOOL_BOUND))?;
    assert_eq!(after?.disks.into_keys().collect::<Vec<_>>(), ["/dev/nvme0"]);
    assert_eq!(fs::read_to_string(rig.dir.path().join("calls"))?, "scan\n/dev/nvme0\n");
    assert!(logs.contains("round of the disks ended read=1 refused=2 unread=0"), "{logs}");
    assert!(told(&rig.env)?.is_empty());
    Ok(())
}


#[test]
fn each_line_passes_the_check_of_the_store() -> TestResult {
    let states = [
        (DiskHealth::Failing, "disk_failing", "disk /dev/sda is failing"),
        (DiskHealth::Worn, "disk_worn", "disk /dev/sda shows wear or past errors"),
        (DiskHealth::Unread, "disk_unread", "disk /dev/sda cannot be read"),
        (DiskHealth::Healthy, "disk_healthy", "disk /dev/sda is healthy"),
    ]
    .map(|(health, action, message)| (health_action(health), health_message("/dev/sda", health), action, message.to_owned()));
    let reasons = [
        (DisksNotRead::Program, "smartctl is not installed or not trusted"),
        (DisksNotRead::Scan, "smartctl did not list them"),
        (DisksNotRead::TooMany, "there are more than 64"),
        (DisksNotRead::NoAnswer, "none gave its health"),
    ]
    .map(|(reason, end)| {
        (
            NOT_READ_ACTION,
            not_read_message(reason).to_owned(),
            "disks_not_read",
            format!("{NOT_READ}{end}"),
        )
    });
    for (action, message, expected_action, expected_message) in states.into_iter().chain(reasons) {
        let line = disk_line(action, &message, "2026-12-27T10:00:00Z", Some("pc-1"));
        assert_eq!(
            serde_json::from_str::<Value>(&line)?,
            json!({
                "@timestamp": "2026-12-27T10:00:00Z",
                "ecs": {"version": core_audit::ecs::ECS_VERSION},
                "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": "ostyr.disks", "action": expected_action},
                "message": expected_message,
                "host": {"name": "pc-1", "hostname": "pc-1"},
            })
        );
        assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    }
    assert_eq!((DISK_BOUNDS.deadline_seconds, DISK_BOUNDS.round_deadline_seconds), (MINUTE >> 1, FIRST));
    Ok(())
}


fn switch(enabled: bool) -> SharedDisks {
    Arc::new(ArcSwap::from_pointee(DisksSettings { enabled }))
}


/// The production loop with a clock its pauses alone move; `turn` runs before each pause with the time it is.
async fn run_for(env: &DiskHealthEnv, settings: &SharedDisks, seconds: u64, turn: impl Fn(u64) + Send + Sync + 'static) -> TestResult {
    let source: SharedSource = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let clock = Arc::new(AtomicU64::new(TEN));
    let moved = Arc::clone(&clock);
    let pause = move |delay: Duration| -> PauseFuture {
        turn(moved.fetch_add(delay.as_secs(), Ordering::SeqCst) - TEN);
        Box::pin(async {})
    };
    run_disk_health(settings, &source, &Arc::new(env.clone()), seconds / MINUTE + 1, &pause, &move || {
        clock.load(Ordering::SeqCst)
    })
    .await?;
    Ok(())
}


fn rounds_of(rig: &Rig) -> Result<usize, Box<dyn Error>> {
    let calls = rig.dir.path().join("calls");
    let text = if calls.exists() { fs::read_to_string(&calls)? } else { String::new() };
    Ok(text.lines().filter(|call| *call == "scan").count())
}


#[tokio::test]
async fn the_first_round_comes_after_ten_minutes_and_the_next_a_day_later() -> TestResult {
    let _log = scoped_logging();
    for (seconds, rounds) in [
        (FIRST - MINUTE, 0),
        (FIRST, 1),
        (FIRST + DAY - MINUTE, 1),
        (FIRST + DAY, TWO),
        (FIRST + DAY + DAY, THREE),
    ] {
        let rig = rig()?;
        place(rig.dir.path(), &[("scsi", "/dev/sda", SCSI_FAILING)])?;
        run_for(&rig.env, &switch(true), seconds, |_| ()).await?;
        assert_eq!((rounds_of(&rig)?, words(&rig.env)?.len()), (rounds, rounds), "{seconds}");
    }
    Ok(())
}


#[tokio::test]
async fn a_reload_turns_the_rounds_on_and_never_adds_one_within_the_day() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    place(rig.dir.path(), &[("scsi", "/dev/sda", SCSI_FAILING)])?;
    run_for(&rig.env, &switch(false), DAY + DAY, |_| ()).await?;
    assert_eq!(rounds_of(&rig)?, 0);
    let settings = switch(false);
    let turned = Arc::clone(&settings);
    run_for(&rig.env, &settings, DAY, move |now| {
        let enabled = now >= FIRST + FIRST && !(now / FIRST).is_multiple_of(TEN);
        turned.store(Arc::new(DisksSettings { enabled }));
    })
    .await?;
    assert_eq!(rounds_of(&rig)?, 1);
    Ok(())
}


#[test]
fn the_setting_is_on_live_reloaded_and_a_changed_setting() -> TestResult {
    let dir = tempdir()?;
    let base = fs::read_to_string(write_files(dir.path())?)?;
    let path = dir.path().join("disks.yaml");
    fs::write(&path, &base)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, ..) = open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let settings = add_disks_subscriber(&mut engine);
    assert!(settings.load().enabled);
    fs::write(&path, format!("{base}disks: {{enabled: false}}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(!settings.load().enabled);
    for refused in ["{interval_seconds: 1}", "{program: /bin/true}", "{enabled: true, x: 1}"] {
        fs::write(&path, format!("{base}disks: {refused}\n"))?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{refused}");
        assert!(!settings.load().enabled);
    }
    for (section, expected) in [("", "true"), ("disks: {}\n", "true"), ("disks: {enabled: false}\n", "false")] {
        fs::write(&path, format!("{base}{section}"))?;
        let file = core_config::load::load_file::<LinuxFile>(&path)?;
        assert_eq!(settings_state(&file).get("agent_linux.disks_enabled").map(String::as_str), Some(expected));
    }
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


/// The log is the one of this thread, and so is the runtime.
#[test]
fn a_refused_thread_is_told_once_and_tried_again_the_next_day() -> TestResult {
    let rig = rig()?;
    place(rig.dir.path(), &[("scsi", "/dev/sda", SCSI_FAILING)])?;
    let refused = DiskHealthEnv {
        spawn: refuse_thread,
        ..rig.env.clone()
    };
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let mut ended = Ok(());
    let logs = captured_logs(|| ended = runtime.block_on(run_for(&refused, &switch(true), FIRST + DAY + DAY, |_| ())))?;
    ended?;
    assert_eq!(logs.matches("round of the disks not run, the next one is in a day").count(), 1, "{logs}");
    assert_eq!((rounds_of(&rig)?, told(&rig.env)?.len()), (0, 0));
    Ok(())
}


#[tokio::test]
async fn a_failing_spool_ends_the_agent() -> TestResult {
    let _log = scoped_logging();
    for scan in [SCAN_ONE, SCAN_NONE] {
        let rig = rig()?;
        fs::write(rig.dir.path().join("scsi_dev_sda"), SCSI_FAILING)?;
        fs::write(rig.dir.path().join("scan"), scan)?;
        fs::create_dir(&rig.env.spool)?;
        assert!(run_for(&rig.env, &switch(true), FIRST - MINUTE, |_| ()).await.is_ok());
        assert!(run_for(&rig.env, &switch(true), FIRST, |_| ()).await.is_err());
    }
    Ok(())
}


const LEAP: u64 = 1_000;


const NANOS_PER_SECOND: u64 = 1_000_000_000;


/// Each nanosecond counts as a thousand seconds: a round is due at every poll.
fn leaping_clock() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (now.tv_sec.unsigned_abs() * NANOS_PER_SECOND + now.tv_nsec.unsigned_abs()) * LEAP
}


#[tokio::test]
async fn the_running_agent_reads_the_disks_with_the_real_program() -> TestResult {
    let _log = scoped_logging();
    let production = production_injected(unused_root());
    assert_eq!(production.smartctl, PathBuf::from("/usr/sbin/smartctl"));
    assert!(std::ptr::fn_addr_eq(production.smart_runner, run_smartctl as RunnerFn));
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let text = fs::read_to_string(&config)?;
    place(dir.path(), &[("scsi", "/dev/sda", SCSI_FAILING)])?;
    for (section, told) in [("disks: {enabled: false}\n", false), ("", true)] {
        fs::write(&config, format!("{text}{section}"))?;
        let injected = Injected {
            block_dir: unused_root(),
            monotonic: leaping_clock,
            smartctl: dir.path().join("smartctl"),
            smart_runner: canned_smartctl,
            ..production_injected(unused_root())
        };
        run_linux_with(&config, TEN, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
        let found = lines(&dir.path().join("spool"))?;
        assert_eq!(found.iter().any(|line| line.contains("disk /dev/sda is failing")), told);
    }
    Ok(())
}


/// A program that hangs until the file `gate` is there; at the hang guard it leaves a mark and ends.
fn hanging_smartctl(program: &Path, _arguments: &[&str], _cap: u64, _deadline: Duration) -> Result<RunOutput, FailureClass> {
    let directory = program.parent().ok_or(FailureClass::Spawn)?;
    fs::write(directory.join("started"), "").map_err(unreadable)?;
    let (gate, late) = (directory.join("gate"), directory.join("late"));
    let freed = late.exists()
        || (0..MAX_STEPS).any(|_| {
            std::thread::sleep(STEP);
            gate.exists()
        });
    if !freed {
        fs::write(late, "").map_err(unreadable)?;
    }
    Err(FailureClass::TimedOut)
}


const STEP: Duration = Duration::from_millis(2);


const MAX_STEPS: u64 = 30_000;


const HANG_GUARD: Duration = Duration::from_secs(180);


/// While a disk holds the round the measures of the machine go on, and a stop ends the agent.
#[tokio::test]
async fn a_disk_that_holds_the_round_holds_nothing_else() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let (spool, started) = (dir.path().join("spool"), dir.path().join("started"));
    let measures = move || lines(&spool).map_or(0, |found| found.iter().filter(|line| line.contains("ostyr.host_metrics")).count());
    let seen_after = Arc::new(AtomicU64::new(0));
    let grown = Arc::clone(&seen_after);
    let terminate = async move {
        let mut at_start = None;
        let mut done = false;
        for _ in 0..MAX_STEPS {
            if !done {
                tokio::time::sleep(STEP).await;
                at_start = at_start.or_else(|| started.exists().then(&measures));
                done = at_start.is_some_and(|count| measures() >= count + TWO);
            }
        }
        grown.store(u64::from(done), Ordering::SeqCst);
    };
    let injected = Injected {
        block_dir: unused_root(),
        monotonic: leaping_clock,
        smartctl: dir.path().join("smartctl"),
        smart_runner: hanging_smartctl,
        ..production_injected(unused_root())
    };
    let pause = |_: Duration| -> PauseFuture { Box::pin(tokio::time::sleep(STEP)) };
    let run = run_linux_with(&config, u64::MAX, &pause, no_systemctl, terminate, injected);
    let ended = tokio::time::timeout(HANG_GUARD, run).await;
    fs::write(dir.path().join("gate"), "")?;
    ended??;
    assert!(!dir.path().join("late").exists());
    assert_eq!(seen_after.load(Ordering::SeqCst), 1);
    Ok(())
}
