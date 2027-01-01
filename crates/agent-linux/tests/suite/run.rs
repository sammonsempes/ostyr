use crate::stage_support::{
    fake_hooks, fake_root, good, stage_keys_text, stage_now, stage_order, write_keys, RUNNING_CONTENT, STAGE_CONTENT, STAGE_FAR, STAGE_RUNNING,
    STAGE_SEED,
};
use crate::support::{
    append, captured_logs, lines, scoped_logging, setup, unused_root, Setup, EXEC, LEN_TWO, LINE_LIMIT, RELOADED_MILLIS, THREE, TWO,
};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::types::{PauseFn, PauseFuture};
use agent_linux::app::{end_totals, run_linux_rooted, run_linux_with, source_paths, Injected, UpdateInjection};
use agent_linux::blocking::{CURSOR_THREAD, JOURNAL_THREAD};
use agent_linux::cursor::write_cursor;
use agent_linux::dispatch::{AdminKind, AdminOrder, ADMIN_QUEUE};
use agent_linux::error::{SensorError, SourceError};
use agent_linux::exec_probe::{EXEC_PROBE_JOIN_POLL_MILLIS, THREAD_NAME};
use agent_linux::model::{Cursor, EndReason, LinuxFile, Report, SourceSettings, Totals, DEFAULT_POLL_MILLIS};
use agent_linux::quarantine::QuarantineEnv;
use agent_linux::run::{poll_pause, run_source, tally, MISSING_EXPORT_PAUSE_SECONDS};
use agent_linux::types::{DecoyWanted, RunFuture};
use agent_linux::update_install::{INSTALL_TEMP_NAME, PREVIOUS_TEMP_NAME};
use agent_linux::update_stage::PENDING_FILE;
use arc_swap::ArcSwap;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, ProbeDrain, ProbeDrained, RecursionMisses};
use ebpf_probes::record::{decode_exec, ExecRecord, FilenameStatus, EXEC_RECORD_BYTES};
use std::error::Error;
use std::fs;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tempfile::tempdir;


pub fn no_systemctl(_program: PathBuf, _arguments: Vec<String>) -> RunFuture {
    Box::pin(async { Err(SensorError::Exit(None)) })
}


pub fn unit_reads_active(_spec: agent_linux::model::CommandSpec, _deadline: Duration) -> agent_linux::types::UpdateFuture {
    Box::pin(async { Ok(b"LoadState=loaded\nActiveState=active\nSubState=running\nExecMainPID=4242\n".to_vec()) })
}


const WORLD_READABLE_MODE: u32 = 0o644;


const LEN_THREE: usize = 3;


const LEN_FIVE: usize = 5;


const FIVE: u64 = 5;


const THIRTY: u64 = 30;


const DESKTOP_ORDER_SECONDS: u32 = 600;


pub fn unit_reads_inactive(_spec: agent_linux::model::CommandSpec, _deadline: Duration) -> agent_linux::types::UpdateFuture {
    Box::pin(async { Ok(b"LoadState=loaded\nActiveState=inactive\nSubState=dead\nExecMainPID=0\n".to_vec()) })
}


#[tokio::test]
async fn an_open_desktop_order_reaches_the_desktop_worker_through_the_entry_point() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let switch = dir.path().join("desktop.yaml");
    fs::write(&switch, "enabled: true\n")?;
    fs::set_permissions(&switch, fs::Permissions::from_mode(WORLD_READABLE_MODE))?;
    let refusals: Arc<Mutex<Vec<Result<(), agent_channel::model::ExecuteRefusal>>>> = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&refusals);
    let answer: agent_linux::types::HealthHookFn = Box::new(move |executors| {
        let command = agent_command::model::Command {
            key_id: "k".to_owned(),
            key_class: agent_command::model::KeyClass::Routine,
            agent_id: "a1".to_owned(),
            tenant: "t1".to_owned(),
            issued_at: 0,
            expires_at: 1,
            sequence: 1,
            nonce: [0; agent_command::model::NONCE_LENGTH],
            action: agent_command::model::Action::OpenDesktop {
                session_id: "0123456789abcdef0123456789abcdef".to_owned(),
                requester: "alice".to_owned(),
                max_seconds: DESKTOP_ORDER_SECONDS,
            },
        };
        let outcome = executors
            .desktop
            .map_or(Err(agent_channel::model::ExecuteRefusal::NoDesktopExecutor), |execute| execute(command));
        kept.lock().unwrap_or_else(PoisonError::into_inner).push(outcome);
    });
    run_linux_with(
        &config,
        TWO,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            probe: agent_linux::exec_probe::PRODUCTION_PROBE,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: UpdateInjection {
                unit_run: unit_reads_inactive,
                answer,
                ..agent_linux::app::production_update()
            },
        },
    )
    .await?;
    assert_eq!(*refusals.lock().map_err(|error| error.to_string())?, vec![Ok(())]);
    let audit = fs::read_to_string(dir.path().join("linux-audit"))?;
    let rows: Vec<&str> = audit.lines().filter(|line| line.contains("\"desktop.open\"")).collect();
    assert_eq!(rows.len(), 1);
    assert!(rows.iter().all(|row| row.contains("endpoint_inactive")));
    Ok(())
}


#[tokio::test]
async fn a_program_path_in_the_settings_file_is_refused_at_start() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    for setting in ["systemctl_path: /usr/sbin/reboot\n", "nft_path: /usr/sbin/reboot\n"] {
        let text = fs::read_to_string(&config)?;
        fs::write(&config, format!("{text}{setting}"))?;
        assert!(matches!(
            run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root()).await,
            Err(SourceError::Config(_))
        ));
        fs::write(&config, text)?;
    }
    assert!(!dir.path().join("linux-audit").exists());
    Ok(())
}


#[tokio::test]
async fn the_source_polls_and_reads_the_settings_afresh_each_time() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    append(&setup.paths.export, &format!("{EXEC}\n{EXEC}\n"))?;
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let pauses: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&pauses);
    let swapped = Arc::clone(&shared);
    let pause = move |delay: Duration| -> PauseFuture {
        seen.lock().unwrap_or_else(PoisonError::into_inner).push(delay);
        swapped.store(Arc::new(SourceSettings {
            poll_millis: RELOADED_MILLIS,
            ..SourceSettings::default()
        }));
        Box::pin(async {})
    };
    let totals = run_source(&shared, &setup.paths, LINE_LIMIT, THREE, &pause).await?;
    assert_eq!((totals.polls, totals.spooled, totals.failures), (THREE, TWO, 0));
    let kept = pauses.lock().map_err(|error| error.to_string())?.clone();
    assert_eq!(
        kept,
        vec![
            Duration::from_millis(DEFAULT_POLL_MILLIS),
            Duration::from_millis(RELOADED_MILLIS),
            Duration::from_millis(RELOADED_MILLIS)
        ]
    );
    assert_eq!(lines(&setup.paths.spool)?.len(), LEN_TWO);
    Ok(())
}


/// The pauses of a source whose export path is changed by `step` after each poll, told the number of polls done.
async fn pauses_with(
    setup: &Setup,
    poll_millis: u64,
    polls: u64,
    step: fn(&Path, usize) -> std::io::Result<()>,
) -> Result<Vec<Duration>, Box<dyn Error>> {
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings {
        poll_millis,
        ..SourceSettings::default()
    }));
    let pauses: Arc<Mutex<Vec<Duration>>> = Arc::default();
    let (seen, export) = (Arc::clone(&pauses), setup.paths.export.clone());
    let pause = move |delay: Duration| -> PauseFuture {
        let mut kept = seen.lock().unwrap_or_else(PoisonError::into_inner);
        kept.push(delay);
        if let Err(error) = step(&export, kept.len()) {
            tracing::error!(%error, "the export path was not changed");
        }
        Box::pin(async {})
    };
    run_source(&shared, &setup.paths, LINE_LIMIT, polls, &pause).await?;
    let found = pauses.lock().map_err(|error| error.to_string())?.clone();
    Ok(found)
}


const LONG_PAUSE: Duration = Duration::from_secs(MISSING_EXPORT_PAUSE_SECONDS);


const USUAL_PAUSE: Duration = Duration::from_millis(DEFAULT_POLL_MILLIS);


const MINUTE_MILLIS: u64 = 60_000;


#[tokio::test]
async fn a_missing_export_file_is_looked_for_every_thirty_seconds_and_read_from_its_beginning() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let appears = |export: &Path, polls: usize| {
        if polls == LEN_THREE {
            append(export, &format!("{EXEC}\n"))
        } else {
            Ok(())
        }
    };
    let pauses = pauses_with(&setup, DEFAULT_POLL_MILLIS, FIVE, appears).await?;
    assert_eq!(MISSING_EXPORT_PAUSE_SECONDS, THIRTY);
    assert_eq!(pauses, [LONG_PAUSE, LONG_PAUSE, LONG_PAUSE, USUAL_PAUSE, USUAL_PAUSE]);
    assert_eq!(lines(&setup.paths.spool)?.len(), 1);
    Ok(())
}


/// A file that was opened stays open when its name goes: the source keeps its pace, finds the next file, and loses no line of either.
#[tokio::test]
async fn an_export_file_taken_away_and_put_back_never_slows_the_source() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    append(&setup.paths.export, &format!("{EXEC}\n"))?;
    let rotated = |export: &Path, polls: usize| match polls {
        1 => {
            append(export, &format!("{EXEC}\n"))?;
            fs::rename(export, export.with_extension("old"))
        }
        LEN_THREE => append(export, &format!("{EXEC}\n")),
        _ => Ok(()),
    };
    let pauses = pauses_with(&setup, DEFAULT_POLL_MILLIS, FIVE, rotated).await?;
    assert_eq!(pauses, [USUAL_PAUSE; LEN_FIVE]);
    assert_eq!(lines(&setup.paths.spool)?.len(), LEN_THREE);
    Ok(())
}


/// The first poll finds nothing, the second one a link it refuses: that is a failure, not an absence.
#[tokio::test]
async fn a_poll_that_fails_after_an_absence_keeps_the_usual_pause() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let refused = |export: &Path, polls: usize| if polls == 1 { symlink("elsewhere", export) } else { Ok(()) };
    let pauses = pauses_with(&setup, DEFAULT_POLL_MILLIS, THREE, refused).await?;
    assert_eq!(pauses, [LONG_PAUSE, USUAL_PAUSE, USUAL_PAUSE]);
    Ok(())
}


#[tokio::test]
async fn a_longer_poll_setting_wins_over_the_pause_of_an_absence() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let pauses = pauses_with(&setup, MINUTE_MILLIS, 1, |_, _| Ok(())).await?;
    assert_eq!(pauses, [Duration::from_millis(MINUTE_MILLIS)]);
    let missing = Ok(Report {
        missing: true,
        ..Report::default()
    });
    assert_eq!(poll_pause(&missing, 1), LONG_PAUSE);
    assert_eq!(poll_pause(&Ok(Report::default()), 1), Duration::from_millis(1));
    Ok(())
}


#[tokio::test]
async fn a_failing_poll_is_counted_and_the_next_one_runs() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let target = setup.dir.path().join("target");
    append(&target, "x\n")?;
    symlink(&target, &setup.paths.export)?;
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let totals = run_source(&shared, &setup.paths, LINE_LIMIT, TWO, &|_| Box::pin(async {})).await?;
    assert_eq!((totals.polls, totals.failures, totals.spooled), (TWO, TWO, 0));
    Ok(())
}


#[tokio::test]
async fn a_corrupt_cursor_stops_the_source_at_start() -> TestResult {
    let setup = setup()?;
    fs::write(&setup.paths.cursor_file, "garbage")?;
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let outcome = run_source(&shared, &setup.paths, LINE_LIMIT, 1, &|_| Box::pin(async {})).await;
    assert!(matches!(outcome, Err(SourceError::Cursor(_))));
    write_cursor(&setup.state, &setup.paths.cursor_file, Cursor::default())?;
    Ok(())
}


#[test]
fn the_totals_add_up_and_a_missing_file_is_logged_once() -> TestResult {
    let _log = scoped_logging();
    let missing = Report {
        missing: true,
        ..Report::default()
    };
    let first = tally(Totals::default(), Ok(missing));
    assert!(first.waiting);
    let second = tally(first, Ok(missing));
    let found = tally(
        second,
        Ok(Report {
            spooled: TWO,
            malformed: 1,
            unknown: 1,
            oversized: 1,
            rotated: true,
            ..Report::default()
        }),
    );
    assert_eq!(
        (
            found.polls,
            found.spooled,
            found.malformed,
            found.unknown,
            found.oversized,
            found.rotations
        ),
        (THREE, TWO, 1, 1, 1, 1)
    );
    assert!(!found.waiting);
    Ok(())
}


pub fn write_files(dir: &std::path::Path) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let agent = dir.join("agent.yaml");
    fs::write(
        &agent,
        format!(
            "server: 127.0.0.1:1\nserver_name: server\ncertificate: {root}/absent.pem\nkey: {root}/absent.key\nplatform_ca: {root}/absent-ca.pem\ntenant: t1\nagent_id: a1\nkeys_file: {root}/keys\nstate_file: {root}/state\naudit_file: {root}/agent-audit\nspool_file: {root}/spool\nsequence_file: {root}/sequence\nexecuted_file: {root}/executed\n",
            root = dir.display()
        ),
    )?;
    fs::write(dir.join("process-cred"), "true")?;
    let config = dir.join("linux.yaml");
    fs::write(
        &config,
        format!(
            "agent_file: {root}/agent.yaml\nexport_path: {root}/export.json\ncursor_file: {root}/cursor\naudit_file: {root}/linux-audit\n\
             credentials_path: {root}/process-cred\n",
            root = dir.display()
        ),
    )?;
    Ok(config)
}


#[tokio::test]
async fn the_linux_agent_runs_the_source_and_the_agent_side_by_side() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    append(&dir.path().join("export.json"), &format!("{EXEC}\n{EXEC}\n"))?;
    let totals = run_linux_with(
        &config,
        TWO,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            probe: agent_linux::exec_probe::PRODUCTION_PROBE,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: UpdateInjection {
                unit_run: unit_reads_active,
                ..agent_linux::app::production_update()
            },
        },
    )
    .await?;
    assert_eq!((totals.polls, totals.spooled, totals.agent_runs), (TWO, TWO, 0));
    wait_for_text(dir.path().join("spool"), "ostyr.exec_probe.status").await?;
    let spooled = lines(&dir.path().join("spool"))?;
    assert_eq!(spooled.len(), LEN_TWO + 1 + LEN_TWO + 1 + LEN_TWO);
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("ostyr.exec_probe.status") && line.contains("disabled"))
            .count(),
        1
    );
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("agent.capability\"") && line.contains("\"state\":\"active\""))
            .count(),
        1
    );
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("ostyr.file_probe.status") && line.contains("disabled"))
            .count(),
        1
    );
    assert_eq!(spooled.iter().filter(|line| line.contains("ostyr.host_metrics")).count(), LEN_TWO);
    assert!(spooled.iter().any(|line| line.contains("agent.capabilities")));
    let hosted = host_marker()?;
    assert!(spooled
        .iter()
        .filter(|line| line.contains("agent.capabilities"))
        .all(|line| line.contains(&hosted)));
    assert!(spooled
        .iter()
        .filter(|line| line.contains("ostyr.file_probe.status"))
        .all(|line| line.contains(&hosted)));
    Ok(())
}


fn host_marker() -> Result<String, Box<dyn std::error::Error>> {
    let name = agent_linux::hostmetrics::parse_hostname(&fs::read_to_string("/proc/sys/kernel/hostname")?).ok_or("host name refused")?;
    Ok(format!("\"host\":{{\"hostname\":\"{name}\",\"name\":\"{name}\"}}"))
}


#[tokio::test]
async fn the_credentials_event_of_the_running_agent_names_its_host() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    fs::write(dir.path().join("process-cred"), "false")?;
    run_linux_with(
        &config,
        TWO,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            probe: agent_linux::exec_probe::PRODUCTION_PROBE,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: UpdateInjection {
                unit_run: unit_reads_active,
                ..agent_linux::app::production_update()
            },
        },
    )
    .await?;
    let hosted = host_marker()?;
    let spooled = lines(&dir.path().join("spool"))?;
    let credentials: Vec<&String> = spooled.iter().filter(|line| line.contains("credentials_off")).collect();
    assert_eq!(credentials.len(), 1);
    assert!(credentials.iter().all(|line| line.contains(&hosted)));
    Ok(())
}


const FIM_TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../linux-fim/roles/linux.yaml");


const FIM_WRITE_PASSWD: &str = include_str!("../fixtures/fim/write-passwd.json");


fn injected_with(update: UpdateInjection) -> Injected {
    Injected {
        desktop_root: unused_root(),
        desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
        read_cgroup: agent_linux::kill::read_proc_file,
        monotonic: agent_linux::sensor::monotonic_seconds,
        rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
        block_dir: unused_root(),
        smartctl: unused_root(),
        smart_runner: crate::disk_health::no_smartctl,
        probe: agent_linux::exec_probe::PRODUCTION_PROBE,
        spawn: spawn_named,
        site: agent_linux::site_drain::production_site_config(),
        journal: agent_linux::journal::run_journalctl,
        install_root: PathBuf::from(NO_INSTALL_ROOT),
        update,
    }
}


#[tokio::test]
async fn the_fim_line_of_the_running_agent_names_its_host() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    fs::write(dir.path().join("planted.tsv"), "/root/passwords.txt\t64769\t4708\n")?;
    fs::copy(FIM_TABLE, dir.path().join("roles.yaml"))?;
    let mut settings = fs::read_to_string(&config)?;
    settings.push_str(&format!(
        "fim:\n  table: {root}/roles.yaml\n  role: server\n  planted: {root}/planted.tsv\n",
        root = dir.path().display()
    ));
    fs::write(&config, settings)?;
    append(&dir.path().join("export.json"), FIM_WRITE_PASSWD)?;
    run_linux_with(
        &config,
        TWO,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        injected_with(UpdateInjection {
            unit_run: unit_reads_active,
            ..agent_linux::app::production_update()
        }),
    )
    .await?;
    let hosted = host_marker()?;
    let spooled = lines(&dir.path().join("spool"))?;
    let fim: Vec<&String> = spooled.iter().filter(|line| line.contains("agent.fim")).collect();
    assert_eq!(fim.len(), 1);
    assert!(fim.iter().all(|line| line.contains(&hosted)));
    let record: serde_json::Value = serde_json::from_str(fim.first().ok_or("no line")?)?;
    let text = |pointer: &str| record.pointer(pointer).and_then(serde_json::Value::as_str);
    assert_eq!((text("/event/action"), text("/file/path")), (Some("fim_change"), Some("/etc/passwd")));
    Ok(())
}


const CONTAINER_WRITE_LINE: usize = 6;


/// The agent as it is started looks at the file of the machine itself.
#[tokio::test]
async fn the_running_agent_tells_a_container_that_changed_a_file_of_the_host() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let root = dir.path().display();
    let watched = dir.path().join("watched");
    fs::write(&watched, "x")?;
    fs::write(dir.path().join("planted.tsv"), "")?;
    fs::write(
        dir.path().join("roles.yaml"),
        format!("version: 1\nroles:\n  - name: lab\n    watched:\n      - {{ path: {root}/watched, kind: file }}\n    honeytokens: []\n"),
    )?;
    let settings = fs::read_to_string(&config)?;
    fs::write(
        &config,
        format!("{settings}fim:\n  table: {root}/roles.yaml\n  role: lab\n  planted: {root}/planted.tsv\n"),
    )?;
    let line = include_str!("../fixtures/fim/homelab.jsonl")
        .lines()
        .nth(CONTAINER_WRITE_LINE)
        .ok_or("no line")?
        .replace("\"path\":\"/etc/passwd\"", &format!("\"path\":\"{root}/watched\""))
        .replace("ostyr-fim-homelab", "ostyr-fim-lab");
    let changed = time::OffsetDateTime::from(fs::metadata(&watched)?.modified()?).format(&time::format_description::well_known::Rfc3339)?;
    let dated = line.replace("\"time\":\"2026-12-24T16:49:22.816991607Z\"", &format!("\"time\":\"{changed}\""));
    assert!(dated.contains(&changed) && dated.contains("ostyr-fim-lab"));
    append(&dir.path().join("export.json"), &format!("{dated}\n"))?;
    run_linux_with(
        &config,
        TWO,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        injected_with(UpdateInjection {
            unit_run: unit_reads_active,
            ..agent_linux::app::production_update()
        }),
    )
    .await?;
    assert_eq!(spool_lines_of(dir.path(), "fim_container_host").len(), 1);
    Ok(())
}


const NANOS_PER_SECOND: u64 = 1_000_000_000;


const LONG_LINE_BYTES: usize = 1_048_577;


const EARLIER_LINES: &str = "{\"event\":{\"kind\":\"earlier\"},\"n\":1}\n{\"event\":{\"kind\":\"earlier\"},\"n\":2}\n";


/// Nanoseconds given as seconds: between two polls more than an interval has always passed.
fn racing_clock() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    now.tv_sec.unsigned_abs() * NANOS_PER_SECOND + now.tv_nsec.unsigned_abs()
}


/// Each poll meets a real line over 1 MiB; on the injected clock an interval passes between them, so both are told.
#[tokio::test]
async fn the_running_agent_tells_a_line_it_could_not_read_on_the_injected_clock() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    fs::write(dir.path().join("planted.tsv"), "")?;
    fs::copy(FIM_TABLE, dir.path().join("roles.yaml"))?;
    let root = dir.path().display();
    let settings = fs::read_to_string(&config)?;
    fs::write(
        &config,
        format!("{settings}fim:\n  table: {root}/roles.yaml\n  role: server\n  planted: {root}/planted.tsv\n"),
    )?;
    fs::write(dir.path().join("spool"), EARLIER_LINES)?;
    let export = dir.path().join("export.json");
    let long = format!(
        "{{\"process_exec\":\"{}\"}}\n",
        "a".repeat(LONG_LINE_BYTES - "{\"process_exec\":\"\"}".len())
    );
    append(&export, &long)?;
    let pause = move |_| -> PauseFuture {
        append(&export, &long)
            .inspect_err(|error| tracing::warn!(%error, "test step failed"))
            .ok();
        Box::pin(async {})
    };
    run_linux_with(
        &config,
        TWO,
        &pause,
        no_systemctl,
        std::future::pending(),
        Injected {
            monotonic: racing_clock,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            ..injected_with(UpdateInjection {
                unit_run: unit_reads_active,
                ..agent_linux::app::production_update()
            })
        },
    )
    .await?;
    let told = spool_lines_of(dir.path(), "fim_line_too_long");
    assert_eq!(told.len(), LEN_TWO, "{told:?}");
    let hosted = host_marker()?;
    assert!(told
        .iter()
        .all(|line| line.contains(&hosted) && line.contains("\"policy\":\"line_too_long\"")));
    let spooled = fs::read_to_string(dir.path().join("spool"))?;
    assert!(spooled.starts_with(EARLIER_LINES));
    Ok(())
}


/// The file of the one test that uses the double below: one line for each look.
static LOOKS: OnceLock<PathBuf> = OnceLock::new();


/// A daemon that is another process at each look.
fn unit_restarted_before_each_look(_program: PathBuf, arguments: Vec<String>) -> RunFuture {
    Box::pin(async move {
        if arguments.first().is_some_and(|word| word == "show") {
            let looks = LOOKS.get().ok_or(SensorError::Parse)?;
            append(looks, "x\n")?;
            let pid = fs::read_to_string(looks)?.lines().count();
            Ok(format!("ActiveState=active\nSubState=running\nExecMainPID={pid}\n"))
        } else {
            Err(SensorError::Exit(None))
        }
    })
}


#[tokio::test]
async fn the_running_agent_tells_each_restart_of_the_sensor_after_the_lines_already_spooled() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    LOOKS.get_or_init(|| dir.path().join("looks"));
    let config = write_files(dir.path())?;
    fs::write(dir.path().join("planted.tsv"), "")?;
    fs::copy(FIM_TABLE, dir.path().join("roles.yaml"))?;
    let root = dir.path().display();
    let settings = fs::read_to_string(&config)?;
    fs::write(
        &config,
        format!("{settings}fim:\n  table: {root}/roles.yaml\n  role: server\n  planted: {root}/planted.tsv\n"),
    )?;
    fs::write(dir.path().join("spool"), EARLIER_LINES)?;
    run_linux_with(
        &config,
        THREE,
        &|_| Box::pin(async {}),
        unit_restarted_before_each_look,
        std::future::pending(),
        injected_with(UpdateInjection {
            unit_run: unit_reads_active,
            ..agent_linux::app::production_update()
        }),
    )
    .await?;
    let restarted = spool_lines_of(dir.path(), "\"action\":\"sensor_restarted\"");
    assert_eq!(restarted.len(), LEN_TWO, "{restarted:?}");
    let hosted = host_marker()?;
    assert!(restarted.iter().all(|line| line.contains(&hosted)));
    assert!(fs::read_to_string(dir.path().join("spool"))?.starts_with(EARLIER_LINES));
    Ok(())
}


/// The settings file of the one test that uses the double below.
static PLANNED_LATER: OnceLock<PathBuf> = OnceLock::new();


const SECOND_CHANGE: &str = "metrics:\n  interval_seconds: 61\n";


/// Another daemon at each look; the first look adds the `fim` plan and returns once a second reload proves that it reached the agent.
fn unit_restarted_and_planned_at_the_first_look(_program: PathBuf, arguments: Vec<String>) -> RunFuture {
    Box::pin(async move {
        if arguments.first().is_some_and(|word| word == "show") {
            let config = PLANNED_LATER.get().ok_or(SensorError::Parse)?;
            let looks = config.with_file_name("looks");
            append(&looks, "x\n")?;
            let pid = fs::read_to_string(&looks)?.lines().count();
            if pid == 1 {
                let root = config.parent().unwrap_or(config).display();
                let plan = format!("fim:\n  table: {root}/roles.yaml\n  role: server\n  planted: {root}/planted.tsv\n");
                rewrite_settings(config, |text| format!("{text}{plan}"), 1)?;
                rewrite_settings(config, |text| format!("{text}{SECOND_CHANGE}"), BOTH_RELOADS)?;
            }
            Ok(format!("ActiveState=active\nSubState=running\nExecMainPID={pid}\n"))
        } else {
            Err(SensorError::Exit(None))
        }
    })
}


#[tokio::test]
async fn a_plan_reloaded_between_two_looks_reaches_the_sensor_of_the_running_agent() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    PLANNED_LATER.get_or_init(|| config.clone());
    fs::write(dir.path().join("planted.tsv"), "")?;
    fs::copy(FIM_TABLE, dir.path().join("roles.yaml"))?;
    run_linux_with(
        &config,
        THREE,
        &|_| Box::pin(async {}),
        unit_restarted_and_planned_at_the_first_look,
        std::future::pending(),
        injected_with(UpdateInjection {
            unit_run: unit_reads_active,
            ..agent_linux::app::production_update()
        }),
    )
    .await?;
    assert_eq!(applied_reloads(dir.path()), BOTH_RELOADS);
    let restarted = spool_lines_of(dir.path(), "\"action\":\"sensor_restarted\"");
    assert_eq!(restarted.len(), LEN_TWO, "{restarted:?}");
    Ok(())
}


const FIXTURE_PACKAGE: &str = "tzdata";


const APT_LISTING: &[u8] = include_bytes!("../../../patch-inventory/tests/fixtures/apt-security.txt");


fn apt_runner(spec: agent_linux::model::CommandSpec, deadline: Duration) -> agent_linux::types::UpdateFuture {
    if spec.program == std::path::Path::new(agent_linux::updates::APT_PATH) {
        Box::pin(async { Ok(APT_LISTING.to_vec()) })
    } else {
        unit_reads_active(spec, deadline)
    }
}


#[tokio::test]
async fn the_update_event_of_the_running_agent_names_its_host_through_the_injected_runner() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let mut settings = fs::read_to_string(&config)?;
    settings.push_str("updates:\n  manager: apt\n");
    fs::write(&config, settings)?;
    run_linux_with(
        &config,
        TWO,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        injected_with(UpdateInjection {
            unit_run: unit_reads_active,
            run: apt_runner,
            ..agent_linux::app::production_update()
        }),
    )
    .await?;
    let hosted = host_marker()?;
    let spooled = lines(&dir.path().join("spool"))?;
    let updates: Vec<&String> = spooled.iter().filter(|line| line.contains("\"dataset\":\"ostyr.updates\"")).collect();
    assert!(!updates.is_empty());
    assert!(updates.iter().all(|line| line.contains(&hosted)));
    assert!(updates.iter().any(|line| line.contains(FIXTURE_PACKAGE)));
    Ok(())
}


#[tokio::test]
async fn the_linux_agent_refuses_missing_files() -> TestResult {
    let dir = tempdir()?;
    assert!(
        run_linux_rooted(&dir.path().join("absent.yaml"), 1, &|_| Box::pin(async {}), no_systemctl, &unused_root())
            .await
            .is_err()
    );
    let config = write_files(dir.path())?;
    fs::remove_file(dir.path().join("agent.yaml"))?;
    assert!(run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root())
        .await
        .is_err());
    Ok(())
}


#[test]
fn the_source_paths_come_from_the_agent_spool() -> TestResult {
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let file = core_config::load::load_file::<LinuxFile>(&config)?;
    let agent = agent_channel::agent_app::load_agent_file(&file.agent_file)?;
    let clock: agent_linux::types::MonotonicFn = agent_linux::sensor::monotonic_seconds;
    let paths = source_paths(&file, &agent, spawn_named, Some("lab-host".to_owned()), clock);
    assert!(std::ptr::fn_addr_eq(paths.monotonic, clock));
    assert_eq!(paths.spool, agent.spool_file);
    assert_eq!(paths.host.as_deref(), Some("lab-host"));
    assert!(paths.sending.to_string_lossy().ends_with("spool.sending"));
    Ok(())
}


#[tokio::test]
async fn a_source_that_fails_at_start_ends_the_agent_at_once() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let yielding: &PauseFn = &|_| Box::pin(tokio::task::yield_now());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(matches!(
        run_linux_rooted(&config, u64::MAX, yielding, no_systemctl, &unused_root()).await,
        Err(SourceError::App(agent_channel::error::AppError::SpoolDir { .. }))
    ));
    let mut left = fs::read_dir(dir.path())?
        .map(|entry| entry.map(|found| found.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    left.sort();
    assert_eq!(left, ["agent.yaml", "linux.yaml", "process-cred"]);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(PRIVATE))?;
    fs::write(dir.path().join("cursor"), "garbage")?;
    assert!(matches!(
        run_linux_rooted(&config, u64::MAX, yielding, no_systemctl, &unused_root()).await,
        Err(SourceError::Cursor(_))
    ));
    fs::remove_file(dir.path().join("cursor"))?;
    assert!(Command::new("mkfifo").arg(dir.path().join("cursor")).status()?.success());
    assert!(matches!(
        run_linux_rooted(&config, u64::MAX, yielding, no_systemctl, &unused_root()).await,
        Err(SourceError::NotRegular(_))
    ));
    Ok(())
}


const WORLD_WRITABLE: u32 = 0o777;


const PRIVATE: u32 = 0o700;


const MARKER_SHA_LEN: usize = 64;


pub const NO_INSTALL_ROOT: &str = "/nonexistent-install-root";


#[tokio::test]
async fn a_group_writable_audit_directory_ends_the_start_and_creates_nothing() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let audit_dir = dir.path().join("audit");
    fs::create_dir(&audit_dir)?;
    fs::set_permissions(&audit_dir, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    let text = fs::read_to_string(&config)?.replace(
        &format!("{}/linux-audit", dir.path().display()),
        &format!("{}/audit/linux-audit", dir.path().display()),
    );
    fs::write(&config, text)?;
    assert!(matches!(
        run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root()).await,
        Err(SourceError::App(agent_channel::error::AppError::SpoolDir { .. }))
    ));
    assert_eq!(fs::read_dir(&audit_dir)?.count(), 0);
    assert!(!dir.path().join("spool").exists());
    Ok(())
}


#[tokio::test]
async fn a_group_writable_spool_directory_ends_the_start_before_any_spool_file_exists() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let spool_dir = dir.path().join("spool-dir");
    fs::create_dir(&spool_dir)?;
    fs::set_permissions(&spool_dir, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    let agent = dir.path().join("agent.yaml");
    let text = fs::read_to_string(&agent)?.replace(
        &format!("{}/spool\n", dir.path().display()),
        &format!("{}/spool-dir/spool\n", dir.path().display()),
    );
    fs::write(&agent, text)?;
    assert!(matches!(
        run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root()).await,
        Err(SourceError::App(agent_channel::error::AppError::SpoolDir { .. }))
    ));
    assert_eq!(fs::read_dir(&spool_dir)?.count(), 0);
    assert!(!dir.path().join("linux-audit").exists());
    Ok(())
}


const HANG_GUARD_STEPS: u32 = 60_000;


const STEP: Duration = Duration::from_millis(1);


pub fn probe_until_stopped(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[ebpf_probes::error::FileProbeUnavailable], bool),
    _deliver: &mut dyn FnMut(Vec<ebpf_probes::drain::ProbeDrain>),
) -> agent_linux::types::ProbeResult {
    attached(&[], false);
    (0..HANG_GUARD_STEPS)
        .take_while(|_| !stop.load(Ordering::Relaxed))
        .for_each(|_| std::thread::sleep(STEP));
    Ok(0)
}


fn probe_thread_alive() -> bool {
    fs::read_dir("/proc/self/task").is_ok_and(|tasks| {
        tasks
            .flatten()
            .any(|task| fs::read_to_string(task.path().join("comm")).is_ok_and(|name| name.trim_end() == THREAD_NAME))
    })
}


pub fn joining_pause(delay: Duration) -> PauseFuture {
    if delay == Duration::from_millis(EXEC_PROBE_JOIN_POLL_MILLIS) {
        (0..HANG_GUARD_STEPS)
            .take_while(|_| probe_thread_alive())
            .for_each(|_| std::thread::sleep(STEP));
        Box::pin(tokio::task::yield_now())
    } else {
        Box::pin(tokio::task::yield_now())
    }
}


fn enable_exec_probe(config: &std::path::Path) -> TestResult {
    let text = fs::read_to_string(config)?;
    fs::write(config, format!("{text}exec_probe:\n  enabled: true\n"))?;
    Ok(())
}


const TEXT_LOOKS: u32 = 6_000;


const TEXT_LOOK_PAUSE: Duration = Duration::from_millis(10);


async fn wait_for_text(path: PathBuf, needle: &str) -> TestResult {
    let mut found = false;
    let mut attempts = 0;
    while !found && attempts < TEXT_LOOKS {
        found = fs::read_to_string(&path).is_ok_and(|text| text.contains(needle));
        tokio::time::sleep(TEXT_LOOK_PAUSE).await;
        attempts += 1;
    }
    found
        .then_some(())
        .ok_or_else(|| format!("hang guard: {needle} never appeared in {}", path.display()).into())
}


thread_local! {
    static AUDIT_HELD: OnceLock<PathBuf> = const { OnceLock::new() };
}


fn hold_cursor_load(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    let audit = AUDIT_HELD.with(|held| held.get().cloned()).filter(|_| name == CURSOR_THREAD);
    match audit {
        Some(path) => spawn_named(
            name,
            Box::new(move || {
                (0..HANG_GUARD_STEPS)
                    .take_while(|_| !fs::read_to_string(&path).is_ok_and(|text| text.contains("exec_probe.load")))
                    .for_each(|_| std::thread::sleep(STEP));
                job();
            }),
        ),
        None => spawn_named(name, job),
    }
}


#[test]
fn a_producer_failing_after_the_probe_started_still_unloads_it_before_the_agent_ends() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    enable_exec_probe(&config)?;
    fs::write(dir.path().join("cursor"), "garbage")?;
    let audit_path = dir.path().join("linux-audit");
    AUDIT_HELD
        .with(|held| held.set(audit_path.clone()))
        .map_err(|path| format!("audit path already set: {}", path.display()))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let ended = runtime.block_on(run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: hold_cursor_load,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    ));
    assert!(matches!(ended, Err(SourceError::Cursor(_))));
    let audit = fs::read_to_string(&audit_path)?;
    assert_eq!(audit.matches("exec_probe.unload").count(), 1, "{audit}");
    assert!(audit.contains("unloaded") && !audit.contains("unload_unknown"), "{audit}");
    Ok(())
}


#[tokio::test]
async fn a_terminate_request_joins_the_probe_and_ends_the_agent_cleanly() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    enable_exec_probe(&config)?;
    let audit_path = dir.path().join("linux-audit");
    let waited: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let record = Arc::clone(&waited);
    let watched = audit_path.clone();
    let terminate = async move {
        if let Err(refusal) = wait_for_text(watched, "exec_probe.load").await {
            *record.lock().unwrap_or_else(PoisonError::into_inner) = Some(refusal.to_string());
        }
    };
    let ended = run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        terminate,
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    assert_eq!(*waited.lock().unwrap_or_else(PoisonError::into_inner), None);
    assert_eq!(ended.agent_runs, 0);
    let audit = fs::read_to_string(&audit_path)?;
    assert_eq!(audit.matches("exec_probe.load").count(), 1, "{audit}");
    assert_eq!(audit.matches("exec_probe.unload").count(), 1, "{audit}");
    assert!(audit.contains("unloaded"), "{audit}");
    Ok(())
}


#[test]
fn an_authorised_stop_ends_with_its_marker_even_when_the_wind_down_failed() -> TestResult {
    let _logging = scoped_logging();
    let failed = || Err(SourceError::Settings("wind-down failed".to_owned()));
    let ended = end_totals(EndReason::Stop, failed())?;
    assert_eq!(ended.end, EndReason::Stop);
    assert_eq!(
        Totals {
            end: EndReason::None,
            ..ended
        },
        Totals::default()
    );
    let clean = end_totals(
        EndReason::Update,
        Ok(Totals {
            polls: THREE,
            ..Totals::default()
        }),
    )?;
    assert_eq!(clean.end, EndReason::Update);
    assert_eq!(clean.polls, 0);
    assert!(end_totals(EndReason::None, failed()).is_err());
    let plain = end_totals(
        EndReason::None,
        Ok(Totals {
            polls: THREE,
            ..Totals::default()
        }),
    )?;
    assert_eq!(plain.end, EndReason::None);
    assert_eq!(plain.polls, THREE);
    Ok(())
}


const MARKER_MODE: u32 = 0o600;


fn plant_marker(dir: &std::path::Path, text: &str) -> TestResult {
    let marker = dir.join("stop-authorised");
    fs::write(&marker, text)?;
    fs::set_permissions(&marker, fs::Permissions::from_mode(MARKER_MODE))?;
    Ok(())
}


#[tokio::test]
async fn a_refused_overlay_at_start_is_spooled_policy_refused_and_the_agent_runs() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    fs::write(dir.path().join("policy.yaml"), "isolation: {}\n")?;
    run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root()).await?;
    let spooled = fs::read_to_string(dir.path().join("spool"))?;
    assert!(
        spooled.contains("agent.policy") && spooled.contains("policy_refused") && spooled.contains("section_not_allowed"),
        "{spooled}"
    );
    assert!(dir.path().join("policy.yaml.refused").exists() && !dir.path().join("policy.yaml").exists());
    let audit = fs::read_to_string(dir.path().join("linux-audit"))?;
    assert!(audit.contains("refused at start: section_not_allowed"), "{audit}");
    Ok(())
}


#[tokio::test]
async fn a_valid_stop_marker_is_consumed_at_start_and_spooled_resumed() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    plant_marker(dir.path(), "7 0\n")?;
    run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root()).await?;
    let spooled = fs::read_to_string(dir.path().join("spool"))?;
    assert!(spooled.contains("agent.tamper") && spooled.contains("\"resumed\""), "{spooled}");
    assert!(!spooled.contains("marker_invalid"), "{spooled}");
    assert!(!dir.path().join("stop-authorised").exists());
    Ok(())
}


#[tokio::test]
async fn an_invalid_stop_marker_is_set_aside_at_start_and_spooled_marker_invalid() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    plant_marker(dir.path(), "not a marker\n")?;
    run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root()).await?;
    let spooled = fs::read_to_string(dir.path().join("spool"))?;
    assert!(spooled.contains("marker_invalid"), "{spooled}");
    assert!(
        spooled
            .contains(r#""event":{"action":"marker_invalid","category":["host"],"dataset":"ostyr.tamper","kind":"agent.tamper","type":["change"]}"#),
        "{spooled}"
    );
    let hosted = host_marker()?;
    assert_eq!(
        spooled
            .lines()
            .filter(|line| line.contains("marker_invalid") && line.contains(&hosted))
            .count(),
        1,
        "{spooled}"
    );
    assert!(!dir.path().join("stop-authorised").exists());
    let aside = fs::read_dir(dir.path())?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("stop-authorised.corrupt-"))
        .count();
    assert_eq!(aside, 1);
    Ok(())
}


#[tokio::test]
async fn a_state_directory_thread_that_cannot_start_ends_the_agent_with_a_named_error() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let ended = run_linux_with(
        &config,
        1,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: crate::spawn::refuse_the_state_open,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await;
    assert!(matches!(
        ended,
        Err(SourceError::Blocking {
            site: agent_linux::blocking::STATE_SITE,
            ..
        })
    ));
    Ok(())
}


#[tokio::test]
async fn the_entry_point_drains_a_site_outbox_into_the_agent_spool() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let site = crate::site_drain::rig()?;
    crate::site_drain::put(&site, "syslog", &crate::site_drain::good("through the entry point"))?;
    let site_config = site.env.config.clone();
    run_linux_with(
        &config,
        1,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: site_config,
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    let spooled = lines(&dir.path().join("spool"))?;
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("through the entry point") && line.contains("site-collector/syslog"))
            .count(),
        1
    );
    assert_eq!(crate::site_drain::events_len(&site, "syslog")?, 0);
    Ok(())
}


const WIRED_CURSOR: &str = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=9;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1";


fn own_name() -> Option<String> {
    agent_linux::hostmetrics::read_identity(std::path::Path::new("/"), agent_linux::capabilities::read_bounded).name
}


fn canned_journal(
    _spec: &agent_linux::model::JournalSpec,
    sink: &mut agent_linux::types::JournalSink<'_>,
) -> Result<agent_linux::model::JournalEnd, SourceError> {
    let line = format!(
        r#"{{"__CURSOR":"{WIRED_CURSOR}","__REALTIME_TIMESTAMP":"1797096084055697","_TRANSPORT":"journal","MESSAGE":"through the entry point"}}"#
    );
    sink(crate::support::line_entry(line.as_bytes())?)?;
    sink(crate::support::line_entry(format!("-- cursor: {WIRED_CURSOR}").as_bytes())?)?;
    Ok(agent_linux::model::JournalEnd::Exited(Some(0)))
}


#[tokio::test]
async fn the_entry_point_spools_journal_events_and_keeps_the_cursor_of_what_was_spooled() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let mut text = fs::read_to_string(&config)?;
    text.push_str(
        "journal:
  enabled: true
",
    );
    fs::write(&config, text)?;
    fs::write(dir.path().join("cursor.journal-cursor"), WIRED_CURSOR.replace("i=9", "i=7"))?;
    run_linux_with(
        &config,
        1,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: canned_journal,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    let spooled = lines(&dir.path().join("spool"))?;
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("through the entry point") && line.contains("journald.journal"))
            .count(),
        1
    );
    let name = own_name().ok_or("this host has no name")?;
    let told: Vec<&String> = spooled.iter().filter(|line| line.contains("source_gap")).collect();
    assert_eq!(told.len(), 1);
    assert!(told
        .iter()
        .all(|line| line.contains(r#""missing":1"#) && line.contains(&format!(r#""name":"{name}""#))));
    assert_eq!(
        fs::read_to_string(dir.path().join("cursor.journal-cursor"))?,
        format!(
            "{WIRED_CURSOR}
"
        )
    );
    Ok(())
}


fn canned_unusable_journal(
    _spec: &agent_linux::model::JournalSpec,
    sink: &mut agent_linux::types::JournalSink<'_>,
) -> Result<agent_linux::model::JournalEnd, SourceError> {
    [
        r#""PRIORITY":"high","MESSAGE":"wired bad priority""#,
        r#""MESSAGE":null"#,
        r#""PRIORITY":"6","MESSAGE":"wired good entry""#,
    ]
    .iter()
    .try_for_each(|members| {
        let line = format!(r#"{{"__CURSOR":"{WIRED_CURSOR}","__REALTIME_TIMESTAMP":"1797096084055697","_TRANSPORT":"journal",{members}}}"#);
        sink(crate::support::line_entry(line.as_bytes())?).map(|_| ())
    })?;
    Ok(agent_linux::model::JournalEnd::Exited(Some(0)))
}


/// The journal round on the caller's thread, where its log lines are captured; every other job on its own thread.
fn journal_inline(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == JOURNAL_THREAD {
        job();
        Ok(())
    } else {
        spawn_named(name, job)
    }
}


#[test]
fn the_entry_point_warns_once_for_a_round_with_unusable_fields() -> TestResult {
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let text = fs::read_to_string(&config)?;
    fs::write(&config, format!("{text}journal: {{enabled: true}}\n"))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let mut ended = Err(SourceError::Settings("not run".to_owned()));
    let logs = captured_logs(|| {
        ended = runtime.block_on(run_linux_with(
            &config,
            1,
            &|_| Box::pin(async {}),
            no_systemctl,
            std::future::pending(),
            Injected {
                desktop_root: unused_root(),
                desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
                probe: probe_until_stopped,
                spawn: journal_inline,
                site: agent_linux::site_drain::production_site_config(),
                journal: canned_unusable_journal,
                install_root: PathBuf::from(NO_INSTALL_ROOT),
                update: agent_linux::app::production_update(),
                read_cgroup: agent_linux::kill::read_proc_file,
                monotonic: agent_linux::sensor::monotonic_seconds,
                rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
                block_dir: unused_root(),
                smartctl: unused_root(),
                smart_runner: crate::disk_health::no_smartctl,
            },
        ));
    })?;
    ended?;
    let warned: Vec<&str> = logs.lines().filter(|line| line.contains("journal round")).collect();
    assert_eq!(warned.len(), 1);
    assert!(warned
        .iter()
        .all(|line| line.contains("WARN") && line.contains("unusable=2") && line.contains("journal round kept entries with unusable fields")));
    assert!(!logs.contains("a journal field is unusable"));
    let spooled = lines(&dir.path().join("spool"))?;
    assert_eq!(spooled.iter().filter(|line| line.contains("journald.journal")).count(), THREE as usize);
    assert_eq!(spooled.iter().filter(|line| line.contains("journal_bad_")).count(), LEN_TWO);
    Ok(())
}


#[tokio::test]
async fn the_entry_point_holds_the_journal_round_to_its_literal_bounds() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let text = fs::read_to_string(&config)?;
    for (bounds, accepted) in [
        ("interval_seconds: 9", false),
        ("max_entries_per_round: 10001", false),
        ("interval_seconds: 10, max_entries_per_round: 10000", true),
    ] {
        fs::write(&config, format!("{text}journal: {{{bounds}}}\n"))?;
        let ended = run_linux_rooted(&config, 1, &|_| Box::pin(async {}), no_systemctl, &unused_root()).await;
        assert_eq!(ended.is_ok(), accepted, "{bounds}");
        assert_eq!(
            matches!(&ended, Err(SourceError::Settings(names)) if names.contains("journal.")),
            !accepted,
            "{bounds}: {ended:?}"
        );
    }
    Ok(())
}


const DOCKER_ID_CHARS: usize = 64;


const WIRED_EVE_ALERT: &str = r#"{"timestamp":"2026-12-18T10:00:00.123456+0000","flow_id":1,"event_type":"alert","src_ip":"10.0.0.1","src_port":1,"dest_ip":"10.0.0.2","dest_port":2,"proto":"TCP","alert":{"action":"allowed","signature_id":2100498,"signature":"through the eve entry point","category":"Misc","severity":2}}"#;


#[tokio::test]
async fn the_entry_point_spools_suricata_alerts_and_keeps_the_cursor() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let eve = dir.path().join("eve.json");
    fs::write(&eve, format!("{WIRED_EVE_ALERT}\n"))?;
    let mut text = fs::read_to_string(&config)?;
    text.push_str(&format!("suricata:\n  enabled: true\n  eve_path: {}\n", eve.display()));
    fs::write(&config, text)?;
    run_linux_with(
        &config,
        1,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: canned_journal,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    let spooled = lines(&dir.path().join("spool"))?;
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("through the eve entry point") && line.contains("suricata.alert"))
            .count(),
        1
    );
    assert!(dir.path().join("cursor.suricata-cursor").exists());
    Ok(())
}


#[tokio::test]
async fn the_entry_point_stamps_the_agent_host_on_suricata_alerts_and_ignores_the_eve_host() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let eve = dir.path().join("eve.json");
    fs::write(
        &eve,
        format!(
            "{}\n",
            WIRED_EVE_ALERT.replace("\"flow_id\":1,", "\"flow_id\":1,\"host\":\"eve-forged-host\",")
        ),
    )?;
    let mut text = fs::read_to_string(&config)?;
    text.push_str(&format!("suricata:\n  enabled: true\n  eve_path: {}\n", eve.display()));
    fs::write(&config, text)?;
    run_linux_with(
        &config,
        1,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: canned_journal,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    let spooled = lines(&dir.path().join("spool"))?;
    let name = agent_linux::hostmetrics::parse_hostname(&fs::read_to_string("/proc/sys/kernel/hostname")?).ok_or("host name refused")?;
    let hosted = format!("\"host\":{{\"name\":\"{name}\",\"hostname\":\"{name}\"}}");
    let alerts: Vec<&String> = spooled.iter().filter(|line| line.contains("through the eve entry point")).collect();
    assert_eq!(alerts.len(), 1);
    assert!(alerts.iter().all(|line| line.contains(&hosted)));
    assert!(alerts.iter().all(|line| !line.contains("eve-forged-host")));
    Ok(())
}


async fn wait_for_absence(path: PathBuf) -> TestResult {
    let mut gone = !path.exists();
    for _attempt in 0..HANG_GUARD_STEPS {
        if !gone {
            tokio::time::sleep(STEP).await;
            gone = !path.exists();
        }
    }
    gone.then_some(())
        .ok_or_else(|| format!("hang guard: {} never disappeared", path.display()).into())
}


#[tokio::test]
async fn the_agent_start_reaps_the_install_temporary_files_whatever_the_marker_says() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let update = dir.path().join("update");
    fs::create_dir_all(&update)?;
    fs::set_permissions(&update, fs::Permissions::from_mode(PRIVATE))?;
    fs::write(update.join("pending"), "left by a crash")?;
    let root = dir.path().join("root");
    let bin = root.join("usr/local/bin");
    let previous = root.join("usr/local/lib/ostyr");
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&previous)?;
    let stale_new = bin.join(INSTALL_TEMP_NAME);
    let stale_previous = previous.join(PREVIOUS_TEMP_NAME);
    fs::write(&stale_new, "half a binary")?;
    fs::write(&stale_previous, "half a copy")?;
    fs::write(bin.join(".ostyr-agent-linux.new"), "install.sh's own")?;
    let refusal: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let record = Arc::clone(&refusal);
    let terminate = async move {
        if let Err(error) = wait_for_absence(stale_new).await {
            *record.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.to_string());
        }
    };
    run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        terminate,
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: root,
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    assert_eq!(*refusal.lock().unwrap_or_else(PoisonError::into_inner), None);
    assert!(!stale_previous.exists());
    assert!(bin.join(".ostyr-agent-linux.new").exists());
    assert!(update.join("pending").exists());
    Ok(())
}


#[tokio::test]
async fn the_agent_start_abandons_an_install_that_never_happened_and_spools_it() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let update = dir.path().join("update");
    fs::create_dir_all(&update)?;
    fs::set_permissions(&update, fs::Permissions::from_mode(PRIVATE))?;
    let marker = agent_linux::update_install::PendingMarker {
        version: "0.2.0".to_owned(),
        previous_sha256: "a".repeat(MARKER_SHA_LEN),
        new_sha256: "b".repeat(MARKER_SHA_LEN),
        starts: 0,
        created: 1,
        prior_highest: Some("0.1.5".to_owned()),
    };
    fs::write(update.join(PENDING_FILE), agent_linux::update_install::render_pending(&marker))?;
    fs::write(update.join("highest"), "0.2.0\n")?;
    run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        std::future::ready(()),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: dir.path().join("root"),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    assert!(!update.join(PENDING_FILE).exists());
    assert_eq!(fs::read_to_string(update.join("highest"))?, "0.1.5\n");
    let spooled = lines(&dir.path().join("spool"))?;
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("update_aborted") && line.contains("0.2.0"))
            .count(),
        1
    );
    Ok(())
}


#[tokio::test]
async fn a_held_update_lock_at_start_leaves_the_temporary_files_and_never_stops_the_agent() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let update = dir.path().join("update");
    fs::create_dir_all(&update)?;
    fs::set_permissions(&update, fs::Permissions::from_mode(PRIVATE))?;
    let state = agent_linux::cursor::open_state_dir(&dir.path().join("cursor"))?;
    let update_dir = agent_linux::update_stage::open_sub(&state, "update")?;
    let held = agent_linux::update_install::take_update_lock(&update_dir)?;
    let root = dir.path().join("root");
    let bin = root.join("usr/local/bin");
    fs::create_dir_all(&bin)?;
    fs::write(bin.join(INSTALL_TEMP_NAME), "half a binary")?;
    run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        std::future::ready(()),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: root,
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    assert!(bin.join(INSTALL_TEMP_NAME).exists());
    drop(held);
    Ok(())
}


#[tokio::test]
async fn the_agent_start_empties_a_stale_update_stage_before_serving() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let stage = dir.path().join("update").join("stage");
    fs::create_dir_all(&stage)?;
    fs::set_permissions(dir.path().join("update"), fs::Permissions::from_mode(PRIVATE))?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(PRIVATE))?;
    let stale = stage.join("stale-package");
    fs::write(&stale, "left by a crash")?;
    let refusal: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let record = Arc::clone(&refusal);
    let watched = stale.clone();
    let terminate = async move {
        if let Err(error) = wait_for_absence(watched).await {
            *record.lock().unwrap_or_else(PoisonError::into_inner) = Some(error.to_string());
        }
    };
    run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        terminate,
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    assert_eq!(*refusal.lock().unwrap_or_else(PoisonError::into_inner), None);
    assert!(!stale.exists());
    assert!(stage.exists());
    Ok(())
}


#[tokio::test]
async fn a_stage_that_cannot_be_emptied_at_start_is_logged_and_never_stops_the_agent() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let stage = dir.path().join("update").join("stage");
    fs::create_dir_all(stage.join("nested"))?;
    fs::set_permissions(dir.path().join("update"), fs::Permissions::from_mode(PRIVATE))?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(PRIVATE))?;
    run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        std::future::ready(()),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    assert!(stage.join("nested").exists());
    Ok(())
}


const UPDATE_GUARD_SECONDS: u64 = 120;


const UPDATED_VERSION: &str = "9.9.9";


pub fn update_hook(keys_path: PathBuf) -> agent_linux::types::StageHookFn {
    Box::new(move |env| agent_linux::update_stage::StageEnv {
        keys_path,
        fetch: Box::new(|_runtime, sha256, size, directory| good(sha256, size, directory)),
        now: stage_now,
        version: STAGE_RUNNING,
        hooks: fake_hooks(),
        ..env
    })
}


pub fn update_command(sequence: u64) -> Result<AdminOrder, Box<dyn std::error::Error>> {
    let order = stage_order(UPDATED_VERSION, STAGE_SEED, sequence)?;
    Ok(AdminOrder {
        kind: AdminKind::Update {
            version: order.version,
            sha256: order.sha256,
            size: order.size,
            signature: order.signature,
        },
        sequence,
        key_class: order.key_class,
        issued_at: order.issued_at,
    })
}


#[tokio::test]
async fn an_update_order_through_the_production_entry_installs_into_the_injected_root_and_ends_with_the_update_reason() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let keys_path = dir.path().join("release-keys.yaml");
    write_keys(&keys_path, &stage_keys_text(false, STAGE_FAR))?;
    let root = fake_root(dir.path())?;
    let ended = tokio::time::timeout(
        Duration::from_secs(UPDATE_GUARD_SECONDS),
        run_linux_with(
            &config,
            u64::MAX,
            &joining_pause,
            no_systemctl,
            std::future::pending(),
            Injected {
                desktop_root: unused_root(),
                desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
                read_cgroup: agent_linux::kill::read_proc_file,
                monotonic: agent_linux::sensor::monotonic_seconds,
                rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
                block_dir: unused_root(),
                smartctl: unused_root(),
                smart_runner: crate::disk_health::no_smartctl,
                probe: probe_until_stopped,
                spawn: spawn_named,
                site: agent_linux::site_drain::production_site_config(),
                journal: agent_linux::journal::run_journalctl,
                install_root: root.clone(),
                update: UpdateInjection {
                    orders: vec![update_command(1)?],
                    stage: update_hook(keys_path),
                    ..agent_linux::app::production_update()
                },
            },
        ),
    )
    .await
    .map_err(|error| format!("hang guard: the update never ended the agent: {error}"))??;
    assert_eq!(ended.end, EndReason::Update);
    assert_eq!(fs::read(root.join("usr/local/bin/ostyr-agent-linux"))?, STAGE_CONTENT);
    assert_eq!(fs::read(root.join("usr/local/lib/ostyr/ostyr-agent-linux.previous"))?, RUNNING_CONTENT);
    assert!(dir.path().join("update").join(PENDING_FILE).exists());
    Ok(())
}


#[tokio::test]
async fn orders_beyond_the_queue_are_logged_and_never_stop_the_agent() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let orders = (0..=ADMIN_QUEUE as u64).map(|sequence| AdminOrder {
        kind: AdminKind::Ping,
        sequence,
        key_class: agent_command::model::KeyClass::Routine,
        issued_at: 0,
    });
    let ended = run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        std::future::ready(()),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: UpdateInjection {
                orders: orders.collect(),
                stage: Box::new(|env| env),
                ..agent_linux::app::production_update()
            },
        },
    )
    .await?;
    assert_eq!(ended.end, EndReason::None);
    Ok(())
}


const PREVIOUS_CONTENT: &[u8] = b"the-previous-executable";


const MARKER_NOW: u64 = 1_700_000_000;


const AGE_WINDOW: u64 = agent_linux::model::HEALTH_DEADLINE_SECONDS + agent_linux::model::RESTART_MARGIN_SECONDS;


const ONE_HOUR: u64 = 3_600;


pub const OTHER_VERSION: &str = "99.0.0";


pub struct PendingRig {
    pub dir: tempfile::TempDir,
    pub config: PathBuf,
    pub root: PathBuf,
}


pub fn marker_now() -> u64 {
    MARKER_NOW
}


fn marker_far_later() -> u64 {
    MARKER_NOW + AGE_WINDOW + 1
}


pub fn answer_heartbeat() -> agent_linux::types::HealthHookFn {
    Box::new(|executors| executors.healthy.iter().for_each(|healthy| healthy.notify_one()))
}


fn stay_silent() -> agent_linux::types::HealthHookFn {
    Box::new(|_executors| ())
}


fn sha_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}


pub fn pending_rig(version: &str, starts: u32) -> Result<PendingRig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let root = fake_root(dir.path())?;
    fs::write(root.join("usr/local/lib/ostyr/ostyr-agent-linux.previous"), PREVIOUS_CONTENT)?;
    let update = dir.path().join("update");
    fs::create_dir_all(&update)?;
    fs::set_permissions(&update, fs::Permissions::from_mode(PRIVATE))?;
    let marker = agent_linux::update_install::PendingMarker {
        version: version.to_owned(),
        previous_sha256: sha_of(PREVIOUS_CONTENT),
        new_sha256: sha_of(RUNNING_CONTENT),
        starts,
        created: MARKER_NOW,
        prior_highest: None,
    };
    fs::write(update.join(PENDING_FILE), agent_linux::update_install::render_pending(&marker))?;
    fs::write(update.join("highest"), format!("{version}\n"))?;
    Ok(PendingRig { dir, config, root })
}


async fn run_pending(
    rig: &PendingRig,
    update: UpdateInjection,
    terminate: impl std::future::Future<Output = ()>,
) -> Result<Totals, Box<dyn std::error::Error>> {
    let ended = tokio::time::timeout(
        Duration::from_secs(UPDATE_GUARD_SECONDS),
        run_linux_with(
            &rig.config,
            u64::MAX,
            &joining_pause,
            no_systemctl,
            terminate,
            Injected {
                desktop_root: unused_root(),
                desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
                read_cgroup: agent_linux::kill::read_proc_file,
                monotonic: agent_linux::sensor::monotonic_seconds,
                rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
                block_dir: unused_root(),
                smartctl: unused_root(),
                smart_runner: crate::disk_health::no_smartctl,
                probe: probe_until_stopped,
                spawn: spawn_named,
                site: agent_linux::site_drain::production_site_config(),
                journal: agent_linux::journal::run_journalctl,
                install_root: rig.root.clone(),
                update,
            },
        ),
    )
    .await
    .map_err(|error| format!("hang guard: the pending update never settled: {error}"))??;
    Ok(ended)
}


fn pending_update(deadline: Duration, now: fn() -> u64, answer: agent_linux::types::HealthHookFn) -> UpdateInjection {
    UpdateInjection {
        hooks: fake_hooks(),
        now,
        deadline,
        answer,
        ..agent_linux::app::production_update()
    }
}


fn marker_gone_and_spooled(rig: &PendingRig, needle: &'static str) -> Result<(), Box<dyn std::error::Error>> {
    assert!(!rig.dir.path().join("update").join(PENDING_FILE).exists());
    assert!(lines(&rig.dir.path().join("spool"))?.iter().any(|line| line.contains(needle)));
    Ok(())
}


#[tokio::test]
async fn a_pending_install_is_confirmed_by_the_heartbeat_the_channel_answered_through_the_entry_point() -> TestResult {
    let _log = scoped_logging();
    let rig = pending_rig(agent_linux::dispatch::AGENT_LINUX_VERSION, 0)?;
    let spool = rig.dir.path().join("spool");
    let terminate = async move {
        wait_for_text(spool, "update_confirmed")
            .await
            .inspect_err(|error| tracing::error!(%error, "confirmation never spooled"))
            .ok();
    };
    let ended = run_pending(
        &rig,
        pending_update(Duration::from_secs(ONE_HOUR), marker_now, answer_heartbeat()),
        terminate,
    )
    .await?;
    assert_eq!(ended.end, EndReason::None);
    marker_gone_and_spooled(&rig, "update_confirmed")?;
    assert_eq!(fs::read(rig.root.join("usr/local/bin/ostyr-agent-linux"))?, RUNNING_CONTENT);
    assert_eq!(
        fs::read_to_string(rig.dir.path().join("update/highest"))?,
        format!("{}\n", agent_linux::dispatch::AGENT_LINUX_VERSION)
    );
    assert!(!rig.dir.path().join("update/rolled_back").exists());
    Ok(())
}


#[tokio::test]
async fn the_entry_point_hands_the_channel_the_compiled_version_the_heartbeat_sends() -> TestResult {
    let _log = scoped_logging();
    let rig = pending_rig(agent_linux::dispatch::AGENT_LINUX_VERSION, 0)?;
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let recorder = Arc::clone(&seen);
    let answer: agent_linux::types::HealthHookFn = Box::new(move |executors| {
        recorder
            .lock()
            .inspect_err(|error| tracing::error!(%error, "version log poisoned"))
            .iter_mut()
            .for_each(|versions| versions.push(executors.version.to_owned()));
        executors.healthy.iter().for_each(|healthy| healthy.notify_one());
    });
    let spool = rig.dir.path().join("spool");
    let terminate = async move {
        wait_for_text(spool, "update_confirmed")
            .await
            .inspect_err(|error| tracing::error!(%error, "confirmation never spooled"))
            .ok();
    };
    run_pending(&rig, pending_update(Duration::from_secs(ONE_HOUR), marker_now, answer), terminate).await?;
    let versions = seen.lock().map_err(|error| error.to_string())?.clone();
    assert_eq!(versions, vec![agent_linux::dispatch::AGENT_LINUX_VERSION.to_owned()]);
    Ok(())
}


#[tokio::test]
async fn a_silent_channel_rolls_back_at_the_deadline_and_ends_the_agent_with_the_update_reason() -> TestResult {
    let _log = scoped_logging();
    let rig = pending_rig(agent_linux::dispatch::AGENT_LINUX_VERSION, 0)?;
    let ended = run_pending(&rig, pending_update(Duration::ZERO, marker_now, stay_silent()), std::future::pending()).await?;
    assert_eq!(ended.end, EndReason::Update);
    marker_gone_and_spooled(&rig, "update_rolled_back")?;
    assert_eq!(fs::read(rig.root.join("usr/local/bin/ostyr-agent-linux"))?, PREVIOUS_CONTENT);
    assert!(!rig.dir.path().join("update/rolled_back").exists());
    Ok(())
}


#[tokio::test]
async fn the_third_start_rolls_back_even_when_the_heartbeat_would_have_been_answered() -> TestResult {
    let _log = scoped_logging();
    let rig = pending_rig(agent_linux::dispatch::AGENT_LINUX_VERSION, agent_linux::model::MAX_PENDING_STARTS - 1)?;
    let ended = run_pending(
        &rig,
        pending_update(Duration::from_secs(ONE_HOUR), marker_now, answer_heartbeat()),
        std::future::pending(),
    )
    .await?;
    assert_eq!(ended.end, EndReason::Update);
    marker_gone_and_spooled(&rig, "starts")?;
    assert_eq!(fs::read(rig.root.join("usr/local/bin/ostyr-agent-linux"))?, PREVIOUS_CONTENT);
    assert_eq!(
        fs::read_to_string(rig.dir.path().join("update/rolled_back"))?,
        format!("{}\n", agent_linux::dispatch::AGENT_LINUX_VERSION)
    );
    Ok(())
}


#[tokio::test]
async fn a_version_other_than_the_markers_and_a_marker_too_old_at_start_roll_back() -> TestResult {
    let _log = scoped_logging();
    let other = pending_rig(OTHER_VERSION, 0)?;
    let ended = run_pending(
        &other,
        pending_update(Duration::from_secs(ONE_HOUR), marker_now, answer_heartbeat()),
        std::future::pending(),
    )
    .await?;
    assert_eq!(ended.end, EndReason::Update);
    marker_gone_and_spooled(&other, "version_mismatch")?;
    let old = pending_rig(agent_linux::dispatch::AGENT_LINUX_VERSION, 0)?;
    let ended_late = run_pending(
        &old,
        pending_update(Duration::from_secs(ONE_HOUR), marker_far_later, answer_heartbeat()),
        std::future::pending(),
    )
    .await?;
    assert_eq!(ended_late.end, EndReason::Update);
    marker_gone_and_spooled(&old, "age")?;
    Ok(())
}


#[tokio::test]
async fn an_install_that_never_happened_also_empties_the_stage_so_no_update_stays_busy() -> TestResult {
    let _log = scoped_logging();
    let rig = pending_rig(agent_linux::dispatch::AGENT_LINUX_VERSION, 0)?;
    let marker = agent_linux::update_install::PendingMarker {
        version: "0.2.0".to_owned(),
        previous_sha256: sha_of(PREVIOUS_CONTENT),
        new_sha256: sha_of(b"an-executable-that-was-never-installed"),
        starts: 0,
        created: MARKER_NOW,
        prior_highest: None,
    };
    let update = rig.dir.path().join("update");
    fs::write(update.join(PENDING_FILE), agent_linux::update_install::render_pending(&marker))?;
    let stage = update.join("stage");
    fs::create_dir_all(&stage)?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(PRIVATE))?;
    let staged = stage.join("staged-by-a-crashed-install");
    fs::write(&staged, "half an update")?;
    let watched = staged.clone();
    let terminate = async move {
        wait_for_absence(watched)
            .await
            .inspect_err(|error| tracing::error!(%error, "stage never emptied"))
            .ok();
    };
    run_pending(&rig, pending_update(Duration::from_secs(ONE_HOUR), marker_now, stay_silent()), terminate).await?;
    assert!(!staged.exists());
    marker_gone_and_spooled(&rig, "update_aborted")?;
    Ok(())
}


const LOCK_FILE_MODE: u32 = 0o600;


fn pretend_to_lock(_file: &std::os::fd::OwnedFd) -> Result<(), rustix::io::Errno> {
    Ok(())
}


#[tokio::test]
async fn the_start_takes_the_update_lock_once_so_a_child_holding_it_cannot_block_the_rollback_through_the_entry_point() -> TestResult {
    let _log = scoped_logging();
    let rig = pending_rig(OTHER_VERSION, 0)?;
    let stale = rig.root.join("usr/local/bin").join(INSTALL_TEMP_NAME);
    fs::write(&stale, "half a binary")?;
    let lock_path = rig.dir.path().join("update").join("lock");
    let child_stand_in = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(LOCK_FILE_MODE)
        .open(&lock_path)?;
    rustix::fs::flock(&child_stand_in, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    let update = UpdateInjection {
        hooks: agent_linux::update_swap::InstallHooks {
            lock: pretend_to_lock,
            ..fake_hooks()
        },
        now: marker_now,
        deadline: Duration::from_secs(ONE_HOUR),
        answer: answer_heartbeat(),
        ..agent_linux::app::production_update()
    };
    let ended = run_pending(&rig, update, std::future::pending()).await?;
    assert_eq!(ended.end, EndReason::Update);
    assert!(!stale.exists());
    marker_gone_and_spooled(&rig, "version_mismatch")?;
    Ok(())
}


const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


const PRIVATE_FILE_MODE: u32 = 0o600;


const ROOT_MARKER: &str = ".ostyr-test-root";


const PLANTED_SESSION: &str = "0123456789abcdef0123456789abcdef\n";


fn sweep_marked_root(root: &std::path::Path) -> agent_linux::desktop::SweepReport {
    if root.join(ROOT_MARKER).exists() {
        agent_linux::desktop::sweep_handoffs_with(root, |_uid| true, &agent_linux::desktop_handoff::PRODUCTION_HOOKS)
    } else {
        agent_linux::desktop::SweepReport::default()
    }
}


const SWEEP_WAIT_ATTEMPTS: u32 = 2_000;


const SWEEP_WAIT_MILLIS: u64 = 10;


async fn wait_until_gone(path: PathBuf) {
    let mut attempts = 0;
    while path.exists() && attempts < SWEEP_WAIT_ATTEMPTS {
        tokio::time::sleep(Duration::from_millis(SWEEP_WAIT_MILLIS)).await;
        attempts += 1;
    }
}


#[tokio::test]
async fn the_start_sweep_runs_on_the_injected_root_and_never_on_the_host_runtime_root() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let root = dir.path().join("run-user");
    let uid_directory = root.join(rustix::process::getuid().as_raw().to_string());
    fs::create_dir_all(&uid_directory)?;
    fs::set_permissions(&uid_directory, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
    fs::write(root.join(ROOT_MARKER), "")?;
    let planted = uid_directory.join(agent_linux::desktop_handoff::HANDOFF_NAME);
    fs::write(&planted, PLANTED_SESSION)?;
    fs::set_permissions(&planted, fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
    let yielding: &PauseFn = &|_| Box::pin(tokio::task::yield_now());
    run_linux_with(
        &config,
        u64::MAX,
        yielding,
        no_systemctl,
        wait_until_gone(planted.clone()),
        Injected {
            desktop_root: root,
            desktop_handoff: agent_linux::desktop::HandoffFns {
                sweep: sweep_marked_root,
                ..agent_linux::desktop::PRODUCTION_HANDOFF
            },
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            probe: agent_linux::exec_probe::PRODUCTION_PROBE,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: UpdateInjection {
                unit_run: unit_reads_inactive,
                ..agent_linux::app::production_update()
            },
        },
    )
    .await?;
    assert!(!planted.exists());
    Ok(())
}


const SPOOLED_PID: u32 = 4242;


const CONTAINER_ID_CHARS: usize = 12;


const CGROUP_ID_FULL: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


fn spooled_exec_record() -> Result<ExecRecord, ebpf_probes::record::DecodeError> {
    Ok(ExecRecord {
        pid: SPOOLED_PID,
        filename_status: FilenameStatus::Complete,
        filename: "/bin/sleep".to_owned(),
        ..decode_exec(&[0; EXEC_RECORD_BYTES])?
    })
}


fn probe_delivering_one_exec(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[ebpf_probes::error::FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> agent_linux::types::ProbeResult {
    attached(&[], false);
    deliver_one(spooled_exec_record(), deliver)?;
    until_stopped(stop);
    Ok(1)
}


/// One start of this very process, typed as `./typed`, at the present time.
fn probe_delivering_its_own_start(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[ebpf_probes::error::FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> agent_linux::types::ProbeResult {
    attached(&[], false);
    let own = spooled_exec_record().map(|record| ExecRecord {
        pid: std::process::id(),
        monotonic_ns: agent_linux::app::monotonic_nanos(Path::new("/")),
        filename: "./typed".to_owned(),
        ..record
    });
    deliver_one(own, deliver)?;
    until_stopped(stop);
    Ok(1)
}


fn until_stopped(stop: &AtomicBool) {
    (0..HANG_GUARD_STEPS)
        .take_while(|_| !stop.load(Ordering::Relaxed))
        .for_each(|_| std::thread::sleep(STEP));
}


fn deliver_one(
    decoded: Result<ExecRecord, ebpf_probes::record::DecodeError>,
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> Result<(), ebpf_probes::error::LoadError> {
    let record = decoded.map_err(|_| ebpf_probes::error::LoadError::NotBuilt)?;
    deliver(vec![ProbeDrain {
        name: "exec",
        drained: ProbeDrained::Exec(Drained {
            records: vec![record],
            report: DrainReport {
                delivered: 1,
                refused: 0,
                first_refused_len: None,
                limited: 0,
                kernel_dropped: KernelDropped::Counted(0),
                recursion_misses: RecursionMisses::Counted(0),
                more_pending: false,
            },
        }),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    }]);
    Ok(())
}


/// Attached, then one drain more than a whole canary round, none of them holding a record.
fn probe_that_sees_nothing(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[ebpf_probes::error::FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> agent_linux::types::ProbeResult {
    attached(&[], false);
    (0..=agent_linux::file_canary::FILE_CANARY_DRAINS).for_each(|_| {
        deliver(vec![ProbeDrain {
            name: "exec",
            drained: ProbeDrained::Exec(Drained {
                records: Vec::new(),
                report: DrainReport {
                    delivered: 0,
                    refused: 0,
                    first_refused_len: None,
                    limited: 0,
                    kernel_dropped: KernelDropped::Counted(0),
                    recursion_misses: RecursionMisses::Counted(0),
                    more_pending: false,
                },
            }),
            own_skipped: None,
            decoy_hits: None,
            decoy_drained: None,
        }]);
    });
    (0..HANG_GUARD_STEPS)
        .take_while(|_| !stop.load(Ordering::Relaxed))
        .for_each(|_| std::thread::sleep(STEP));
    Ok(1)
}


#[tokio::test]
async fn the_running_agent_judges_the_exec_probe_even_without_its_canary_file() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    enable_exec_probe(&config)?;
    fs::create_dir(dir.path().join(agent_linux::file_canary::CANARY_FILE_NAME))?;
    let spool = dir.path().join("spool");
    let watched = spool.clone();
    let terminate = async move {
        if let Err(refusal) = wait_for_text(watched, "canary_unseen").await {
            tracing::error!(%refusal, "no exec verdict spooled");
        }
    };
    run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        terminate,
        Injected {
            probe: probe_that_sees_nothing,
            ..injected_with(agent_linux::app::production_update())
        },
    )
    .await?;
    let rows: Vec<serde_json::Value> = lines(&spool)?.iter().map(|line| serde_json::from_str(line)).collect::<Result<_, _>>()?;
    let word = |dataset: &str, pointer: &str| {
        rows.iter()
            .rfind(|event| event.pointer("/event/dataset") == Some(&dataset.into()))
            .and_then(|event| event.pointer(pointer))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    assert_eq!(word("ostyr.exec_probe.status", "/ostyr/exec_probe/state").as_deref(), Some("stalled"));
    assert_eq!(
        word("ostyr.file_probe.status", "/ostyr/file_probe/reason").as_deref(),
        Some("canary_unavailable")
    );
    Ok(())
}


fn cgroup_of_a_docker_container(pid: rustix::process::Pid, name: &str, _cap: usize) -> std::io::Result<Vec<u8>> {
    let expected = i32::try_from(SPOOLED_PID).map_err(std::io::Error::other)?;
    if pid.as_raw_nonzero().get() == expected && name == "cgroup" {
        Ok(format!("0::/system.slice/docker-{CGROUP_ID_FULL}.scope\n").into_bytes())
    } else {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }
}


fn cgroup_never_readable(_pid: rustix::process::Pid, _name: &str, _cap: usize) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
}


async fn spooled_exec_line(read_cgroup: agent_linux::types::ReadProcFn) -> Result<String, Box<dyn std::error::Error>> {
    spooled_exec_line_of(probe_delivering_one_exec, read_cgroup).await
}


async fn spooled_exec_line_of(
    probe: agent_linux::types::ProbeFn,
    read_cgroup: agent_linux::types::ReadProcFn,
) -> Result<String, Box<dyn std::error::Error>> {
    spooled_line_with(probe, read_cgroup, "\"start\"").await
}


/// The first line of the spool that holds `marker`, from an agent that ran until it was there.
async fn spooled_line_with(
    probe: agent_linux::types::ProbeFn,
    read_cgroup: agent_linux::types::ReadProcFn,
    marker: &'static str,
) -> Result<String, Box<dyn std::error::Error>> {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    enable_exec_probe(&config)?;
    let spool = dir.path().join("spool");
    let watched = spool.clone();
    let terminate = async move {
        if let Err(refusal) = wait_for_text(watched, marker).await {
            tracing::error!(%refusal, "no such line spooled");
        }
    };
    run_linux_with(
        &config,
        u64::MAX,
        &joining_pause,
        no_systemctl,
        terminate,
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    let text = fs::read_to_string(&spool)?;
    text.lines()
        .find(|line| line.contains(marker))
        .map(str::to_owned)
        .ok_or_else(|| "no such line in the spool".into())
}


#[tokio::test]
async fn an_exec_event_spooled_by_the_running_agent_carries_the_container_read_from_the_cgroup() -> TestResult {
    let line = spooled_exec_line(cgroup_of_a_docker_container).await?;
    let event: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(
        event.pointer("/container/id").and_then(|id| id.as_str()),
        CGROUP_ID_FULL.get(..CONTAINER_ID_CHARS),
        "{line}"
    );
    assert_eq!(event.pointer("/container/runtime").and_then(|id| id.as_str()), Some("docker"), "{line}");
    assert_eq!(
        event.pointer("/process/executable").and_then(|id| id.as_str()),
        Some("/bin/sleep"),
        "{line}"
    );
    Ok(())
}


#[tokio::test]
async fn an_exec_event_spooled_by_the_running_agent_carries_the_paths_the_kernel_knows() -> TestResult {
    let line = spooled_exec_line_of(probe_delivering_its_own_start, cgroup_never_readable).await?;
    let event: serde_json::Value = serde_json::from_str(&line)?;
    let expected = [std::env::current_exe()?, std::env::current_dir()?.join("typed")];
    let texts: Vec<String> = expected
        .iter()
        .map(|path| agent_linux::exec_path::cut_text(&ebpf_probes::record::escape_comm(path.as_os_str().as_encoded_bytes())).0)
        .collect();
    assert_eq!(event.pointer("/ostyr/exec/paths"), Some(&serde_json::json!(texts)), "{line}");
    Ok(())
}


#[tokio::test]
async fn an_unreadable_cgroup_leaves_the_spooled_exec_event_without_a_container() -> TestResult {
    let line = spooled_exec_line(cgroup_never_readable).await?;
    let event: serde_json::Value = serde_json::from_str(&line)?;
    assert!(
        event.pointer("/container").is_none() && event.pointer("/process/executable").is_some(),
        "{line}"
    );
    Ok(())
}


#[test]
fn the_production_injections_read_the_cgroup_with_the_production_reader() -> TestResult {
    let injected = agent_linux::app::production_injected(unused_root());
    assert!(std::ptr::fn_addr_eq(
        injected.monotonic,
        agent_linux::sensor::monotonic_seconds as agent_linux::types::MonotonicFn
    ));
    assert!(std::ptr::fn_addr_eq(
        injected.read_cgroup,
        agent_linux::kill::read_proc_file as agent_linux::types::ReadProcFn
    ));
    assert!(std::ptr::fn_addr_eq(
        agent_linux::app::PRODUCTION_READ_CGROUP,
        agent_linux::kill::read_proc_file as agent_linux::types::ReadProcFn
    ));
    Ok(())
}


pub const APP_SOURCE: &str = include_str!("../../src/app.rs");


const ROOTED_FN: &str = "run_linux_rooted";


const PRODUCTION_CALL: &str = "production_injected (";


const INJECTED_LITERAL: &str = "Injected {";


pub fn function_body_tokens(source: &str, name: &str) -> Result<Option<String>, syn::Error> {
    let file = syn::parse_file(source)?;
    Ok(file.items.iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == name => Some(quote::ToTokens::to_token_stream(&*function.block).to_string()),
        _ => None,
    }))
}


pub fn builds_injections_through_production(body: &str) -> bool {
    body.contains(PRODUCTION_CALL) && !body.contains(INJECTED_LITERAL)
}


#[test]
fn run_linux_rooted_takes_its_injections_from_production_injected() -> TestResult {
    let body = function_body_tokens(APP_SOURCE, ROOTED_FN)?.ok_or("run_linux_rooted not found")?;
    assert!(builds_injections_through_production(&body), "{body}");
    Ok(())
}


#[test]
fn the_wiring_pin_refuses_an_inline_literal_and_a_missing_call() -> TestResult {
    let inline = "pub async fn run_linux_rooted() { run_linux_with(Injected { read_cgroup: never }).await }";
    let body = function_body_tokens(inline, ROOTED_FN)?.ok_or("inline")?;
    assert!(!builds_injections_through_production(&body), "{body}");
    let bare = function_body_tokens("pub fn run_linux_rooted() { other(1) }", ROOTED_FN)?.ok_or("bare")?;
    assert!(!builds_injections_through_production(&bare));
    let good = function_body_tokens("pub fn run_linux_rooted() { run(production_injected(root)) }", ROOTED_FN)?.ok_or("good")?;
    assert!(builds_injections_through_production(&good));
    assert!(function_body_tokens("pub fn other() {}", ROOTED_FN)?.is_none());
    Ok(())
}


#[tokio::test]
async fn the_entry_point_spools_docker_logs_and_keeps_the_cursor() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let containers = dir.path().join("containers");
    let id = "e".repeat(DOCKER_ID_CHARS);
    fs::create_dir_all(containers.join(&id))?;
    fs::write(
        containers.join(&id).join(format!("{id}-json.log")),
        "{\"log\":\"through the docker entry point\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-20T21:32:06Z\"}\n",
    )?;
    let mut text = fs::read_to_string(&config)?;
    text.push_str(&format!("docker_logs:\n  enabled: true\n  containers_dir: {}\n", containers.display()));
    fs::write(&config, text)?;
    run_linux_with(
        &config,
        1,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            probe: probe_until_stopped,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: canned_journal,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: agent_linux::app::production_update(),
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
        },
    )
    .await?;
    let spooled = lines(&dir.path().join("spool"))?;
    assert_eq!(
        spooled
            .iter()
            .filter(|line| line.contains("through the docker entry point") && line.contains(&id))
            .count(),
        1
    );
    assert!(dir.path().join(format!("cursor.docker-cursor.{id}")).exists());
    Ok(())
}


const NET_CHILD_ENV: &str = "AGENT_LINUX_R01NW3D_NET_CHILD";


const NET_CHILD_TEST: &str = "run::the_running_agent_probes_and_lists_the_interfaces_of_the_system_root";


const NET_HANG_GUARD_SECONDS: &str = "600";


/// Hides the host's `/sys/class/net` under a directory of three entries; only valid in a private mount namespace.
fn mount_three_interfaces(dir: &std::path::Path) -> TestResult {
    for (name, state, device) in [("wired0", "up", true), ("wired1", "down", true), ("virtual0", "up", false)] {
        let nic = dir.join(name);
        fs::create_dir_all(&nic)?;
        fs::write(nic.join("operstate"), format!("{state}\n"))?;
        if device {
            symlink(dir, nic.join("device"))?;
        }
    }
    rustix::mount::mount_bind(dir, "/sys/class/net")?;
    Ok(())
}


async fn interfaces_child_arm() -> TestResult {
    let _log = scoped_logging();
    let interfaces = tempdir()?;
    mount_three_interfaces(interfaces.path())?;
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    run_linux_with(
        &config,
        1,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            probe: agent_linux::exec_probe::PRODUCTION_PROBE,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: UpdateInjection {
                unit_run: unit_reads_active,
                ..agent_linux::app::production_update()
            },
        },
    )
    .await?;
    let spooled = lines(&dir.path().join("spool"))?;
    let sample = spooled.iter().find(|line| line.contains("ostyr.host_metrics")).ok_or("no metrics line")?;
    assert!(sample.contains("\"system.network.interfaces_up\":1"), "{sample}");
    assert!(sample.contains("\"system.network.interfaces_down\":1"), "{sample}");
    Ok(())
}


#[tokio::test]
async fn the_running_agent_probes_and_lists_the_interfaces_of_the_system_root() -> TestResult {
    if std::env::var_os(NET_CHILD_ENV).is_some() {
        interfaces_child_arm().await
    } else {
        let output = Command::new("/usr/bin/timeout")
            .args(["--signal=KILL", NET_HANG_GUARD_SECONDS, "/usr/bin/unshare", "--mount"])
            .arg(std::env::current_exe()?)
            .args([NET_CHILD_TEST, "--exact", "--test-threads=1"])
            .env(NET_CHILD_ENV, "1")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout} {stderr}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        Ok(())
    }
}


const PRIVATE_STATE_MODE: u32 = 0o600;


const DEPLOY_ISSUED_AT: u64 = 5;


const DEPLOY_LINE_POLLS: u64 = 12_000;


const DEPLOY_LINE_POLL: Duration = Duration::from_millis(10);


fn deploy_lines(dir: &std::path::Path) -> Vec<String> {
    ["spool", "spool.sending"]
        .iter()
        .filter_map(|name| fs::read_to_string(dir.join(name)).ok())
        .flat_map(|text| text.lines().map(str::to_owned).collect::<Vec<_>>())
        .filter(|line| line.contains("\"deploy_package\""))
        .collect()
}


/// Starts the agent as `main` does in `dir`, hands it one deploy order and returns the outcome lines once there are `count`.
async fn deploy_through_the_entry(dir: &std::path::Path, count: usize) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let config = write_files(dir)?;
    fs::write(dir.join(crate::deploy_machine::NAMES), "tree-puzzle\ntree\n")?;
    fs::write(dir.join(crate::deploy_machine::SERVICE), "active\n")?;
    let answer: agent_linux::types::HealthHookFn = Box::new(|executors| {
        let command = agent_command::model::Command {
            key_id: "k".to_owned(),
            key_class: agent_command::model::KeyClass::Sensitive,
            agent_id: "a1".to_owned(),
            tenant: "t1".to_owned(),
            issued_at: DEPLOY_ISSUED_AT,
            expires_at: DEPLOY_ISSUED_AT + 1,
            sequence: 1,
            nonce: [0; agent_command::model::NONCE_LENGTH],
            action: agent_command::model::Action::DeployPackage {
                manager: agent_command::model::PackageManager::Apt,
                package: "tree".to_owned(),
                version: "2.1.1-2".to_owned(),
                service: Some("tree.service".to_owned()),
                settle_seconds: 1,
            },
        };
        let admitted = executors.deploy.is_some_and(|execute| execute(command).is_ok());
        tracing::info!(admitted, "deploy order handed over");
    });
    run_linux_with(
        &config,
        TWO,
        &|_| Box::pin(async {}),
        no_systemctl,
        std::future::pending(),
        Injected {
            desktop_root: unused_root(),
            desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
            read_cgroup: agent_linux::kill::read_proc_file,
            monotonic: agent_linux::sensor::monotonic_seconds,
            rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
            block_dir: unused_root(),
            smartctl: unused_root(),
            smart_runner: crate::disk_health::no_smartctl,
            probe: agent_linux::exec_probe::PRODUCTION_PROBE,
            spawn: spawn_named,
            site: agent_linux::site_drain::production_site_config(),
            journal: agent_linux::journal::run_journalctl,
            install_root: PathBuf::from(NO_INSTALL_ROOT),
            update: UpdateInjection {
                unit_run: unit_reads_inactive,
                answer,
                deploy_run: crate::deploy_machine::machine_run,
                ..agent_linux::app::production_update()
            },
        },
    )
    .await?;
    let written = (0..DEPLOY_LINE_POLLS).any(|_| {
        let present = deploy_lines(dir).len() >= count;
        if !present {
            std::thread::sleep(DEPLOY_LINE_POLL);
        }
        present
    });
    assert!(written);
    Ok(deploy_lines(dir))
}


#[tokio::test]
async fn a_deployment_the_last_run_left_is_settled_before_the_first_order_is_taken() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let state = dir.path().join(crate::deploy_machine::STATE);
    fs::write(&state, "9 sensitive 4 tree 2.0.0-1 1.8.0-1\n")?;
    fs::set_permissions(&state, fs::Permissions::from_mode(PRIVATE_STATE_MODE))?;
    let lines = deploy_through_the_entry(dir.path(), crate::support::LEN_TWO).await?;
    let reasons: Vec<bool> = lines
        .iter()
        .map(|line| line.contains("\"reason\":\"interrupted\"") && line.contains("\"sequence\":9"))
        .collect();
    assert_eq!(reasons, [true, false]);
    assert!(lines.iter().skip(1).all(|line| line.contains("\"reason\":\"ok\"")));
    Ok(())
}


#[tokio::test]
async fn a_deploy_order_through_the_production_entry_installs_checks_and_settles_once() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let lines = deploy_through_the_entry(dir.path(), 1).await?;
    assert_eq!(lines.len(), 1);
    assert!(lines
        .iter()
        .all(|line| line.contains("\"reason\":\"ok\"") && line.contains("\"key_class\":\"sensitive\"")));
    let wanted = [
        crate::deploy_machine::names_call("tree"),
        crate::deploy_machine::record_call("tree"),
        crate::deploy_machine::list_call(),
        crate::deploy_machine::install_call("tree=2.1.1-2"),
        crate::deploy_machine::restarts_call("tree.service"),
        crate::deploy_machine::record_call("tree"),
        crate::deploy_machine::service_call("tree.service"),
        crate::deploy_machine::restarts_call("tree.service"),
        crate::deploy_machine::list_call(),
    ];
    assert_eq!(crate::deploy_machine::calls(dir.path()), wanted);
    let state = fs::read_to_string(dir.path().join(crate::deploy_machine::SEEN_STATE))?;
    assert_eq!(state, "1 sensitive 5 tree 2.1.1-2 -\n");
    let audit = fs::read_to_string(dir.path().join("linux-audit"))?;
    let rows: Vec<&str> = audit.lines().filter(|line| line.contains("\"command.deploy_package\"")).collect();
    assert_eq!(rows.len(), 1);
    assert!(rows.iter().all(|row| row.contains("\"result\":\"ok\"") && row.contains("sequence 1")));
    assert!(rows.iter().all(|row| row.contains("\"tenant\":\"t1\"")));
    Ok(())
}


const SCANNED_BYTES: &[u8] = b"scanned through the entry";


const SCAN_DIRECTORY_MODE: u32 = 0o755;


/// Hands one signed-looking scan of `path` to the executors, as the channel does.
fn scan_answer(path: String) -> agent_linux::types::HealthHookFn {
    Box::new(move |executors| {
        let command = agent_command::model::Command {
            key_id: "k".to_owned(),
            key_class: agent_command::model::KeyClass::Sensitive,
            agent_id: "a1".to_owned(),
            tenant: "t1".to_owned(),
            issued_at: DEPLOY_ISSUED_AT,
            expires_at: DEPLOY_ISSUED_AT + 1,
            sequence: 1,
            nonce: [0; agent_command::model::NONCE_LENGTH],
            action: agent_command::model::Action::AvScan { path: path.clone() },
        };
        let admitted = executors.av_scan.is_some_and(|execute| execute(command).is_ok());
        tracing::info!(admitted, "scan order handed over");
    })
}


/// The settings file, the socket directory and the injections of an agent whose clamd listens below `dir`; the listener comes last.
fn scan_setup(
    dir: &std::path::Path,
    scanned: &std::path::Path,
) -> Result<(PathBuf, Injected, std::os::unix::net::UnixListener), Box<dyn std::error::Error>> {
    let config = write_files(dir)?;
    let run = dir.join("clamav");
    crate::av_scan::make_directory(&run, SCAN_DIRECTORY_MODE)?;
    let text = fs::read_to_string(&config)?;
    fs::write(
        &config,
        format!("{text}clamav:\n  enabled: true\n  socket: {}/clamd.ctl\n", run.display()),
    )?;
    let sample = scanned.join("sample");
    fs::write(&sample, SCANNED_BYTES)?;
    let passwd = crate::av_scan::write_accounts(dir)?;
    let files = crate::av_scan::files_env(dir.join("no-proc"), Vec::new());
    let injected = Injected {
        desktop_root: unused_root(),
        probe: probe_until_stopped,
        journal: canned_journal,
        install_root: PathBuf::from(NO_INSTALL_ROOT),
        update: UpdateInjection {
            unit_run: unit_reads_inactive,
            answer: scan_answer(sample.display().to_string()),
            scan: Box::new(move |env| agent_linux::av_scan::AvScanEnv { passwd, files, ..env }),
            ..agent_linux::app::production_update()
        },
        ..agent_linux::app::production_injected(unused_root())
    };
    Ok((config, injected, crate::av_scan::listen(&run.join("clamd.ctl"))?))
}


fn spool_lines_of(dir: &std::path::Path, marker: &str) -> Vec<String> {
    ["spool", "spool.sending"]
        .iter()
        .filter_map(|name| fs::read_to_string(dir.join(name)).ok())
        .flat_map(|text| text.lines().map(str::to_owned).collect::<Vec<_>>())
        .filter(|line| line.contains(marker))
        .collect()
}


#[tokio::test]
async fn a_scan_order_through_the_production_entry_spools_a_detection_that_names_the_host() -> TestResult {
    let _log = scoped_logging();
    let dir = tempfile::Builder::new().prefix("scan-").tempdir()?;
    let scanned = tempfile::Builder::new().prefix("scanned-").tempdir()?;
    let (config, injected, listener) = scan_setup(dir.path(), scanned.path())?;
    let received = crate::av_scan::replying(listener, crate::av_scan::FOUND_REPLY);
    run_linux_with(&config, TWO, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
    assert_eq!(received.recv_timeout(crate::av_scan::HANG_GUARD)?, SCANNED_BYTES);
    let written = (0..DEPLOY_LINE_POLLS).any(|_| {
        let present = !spool_lines_of(dir.path(), "\"av_scan\"").is_empty();
        if !present {
            std::thread::sleep(DEPLOY_LINE_POLL);
        }
        present
    });
    assert!(written);
    let outcome = spool_lines_of(dir.path(), "\"av_scan\"");
    assert!(outcome.iter().all(|line| line.contains("\"reason\":\"threat_found\"")), "{outcome:?}");
    let detection = spool_lines_of(dir.path(), "\"ostyr.clamav\"").pop().ok_or("no detection")?;
    let event: serde_json::Value = serde_json::from_str(&detection)?;
    let host = agent_linux::hostmetrics::read_identity(std::path::Path::new("/"), agent_linux::capabilities::read_bounded).name;
    assert!(host.is_some());
    assert_eq!(event.pointer("/host/name").and_then(serde_json::Value::as_str), host.as_deref());
    siem_ingest::parse::check_message(detection.as_bytes(), LINE_LIMIT)?;
    let audit = fs::read_to_string(dir.path().join("linux-audit"))?;
    let rows: Vec<&str> = audit.lines().filter(|line| line.contains("\"command.av_scan\"")).collect();
    assert_eq!(rows.len(), 1);
    assert!(rows.iter().all(|row| row.contains("\"tenant\":\"t1\"") && row.contains("Lab.Test-1")));
    Ok(())
}


fn freshclam_is_failed(_spec: agent_linux::model::CommandSpec, _deadline: Duration) -> agent_linux::types::UpdateFuture {
    Box::pin(async { Ok(b"failed\n".to_vec()) })
}


#[tokio::test]
async fn the_running_agent_tells_the_state_of_the_antivirus_with_the_name_of_the_host() -> TestResult {
    let _log = scoped_logging();
    let dir = tempfile::Builder::new().prefix("scan-").tempdir()?;
    let scanned = tempfile::Builder::new().prefix("scanned-").tempdir()?;
    let (config, built, listener) = scan_setup(dir.path(), scanned.path())?;
    crate::av_scan::serve(listener, |mut stream| {
        let ping = crate::clamav_state::command_of(&mut stream)? == "zPING";
        std::io::Write::write_all(&mut stream, if ping { b"PONG\0" } else { b"COMMAND UNAVAILABLE\0" })
    });
    let injected = Injected {
        update: UpdateInjection {
            unit_run: freshclam_is_failed,
            answer: Box::new(|_executors| ()),
            ..built.update
        },
        ..built
    };
    run_linux_with(&config, 1, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
    let lines = spool_lines_of(dir.path(), "\"ostyr.linux.clamav\"");
    assert_eq!(lines.len(), 1);
    let line = lines.first().ok_or("no state line")?;
    siem_ingest::parse::check_message(line.as_bytes(), LINE_LIMIT)?;
    let event: serde_json::Value = serde_json::from_str(line)?;
    let host = agent_linux::hostmetrics::read_identity(std::path::Path::new("/"), agent_linux::capabilities::read_bounded).name;
    assert!(host.is_some());
    assert_eq!(event.pointer("/host/name").and_then(serde_json::Value::as_str), host.as_deref());
    assert_eq!(event.pointer("/ostyr/clamav/findings/0"), Some(&serde_json::json!("version_unreadable")));
    assert_eq!(event.pointer("/ostyr/clamav/freshclam_state"), Some(&serde_json::json!("failed")));
    Ok(())
}


#[tokio::test]
async fn a_terminated_agent_cuts_the_scan_in_flight_and_writes_its_outcome() -> TestResult {
    let _log = scoped_logging();
    let dir = tempfile::Builder::new().prefix("scan-").tempdir()?;
    let scanned = tempfile::Builder::new().prefix("scanned-").tempdir()?;
    let (config, injected, listener) = scan_setup(dir.path(), scanned.path())?;
    let (entered, _release) = crate::av_scan::holding(listener);
    let (terminate, terminated) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let held = entered.recv_timeout(crate::av_scan::HANG_GUARD).is_ok();
        tracing::info!(held, "scan held by clamd");
        terminate.send(()).inspect_err(|()| tracing::warn!("the agent is gone")).ok();
    });
    run_linux_with(
        &config,
        u64::MAX,
        &|_| Box::pin(tokio::time::sleep(DEPLOY_LINE_POLL)),
        no_systemctl,
        async move {
            terminated.await.inspect_err(|error| tracing::warn!(%error, "no signal")).ok();
        },
        injected,
    )
    .await?;
    let outcome = spool_lines_of(dir.path(), "\"av_scan\"");
    assert_eq!(outcome.len(), 1);
    assert!(outcome.iter().all(|line| line.contains("\"reason\":\"interrupted\"")), "{outcome:?}");
    Ok(())
}


#[tokio::test]
async fn a_scan_of_the_agent_key_through_the_production_entry_is_protected() -> TestResult {
    let _log = scoped_logging();
    let dir = tempfile::Builder::new().prefix("scan-").tempdir()?;
    let scanned = tempfile::Builder::new().prefix("scanned-").tempdir()?;
    let (config, mut injected, listener) = scan_setup(dir.path(), scanned.path())?;
    let key = scanned.path().join("agent.key");
    fs::write(&key, SCANNED_BYTES)?;
    let agent = dir.path().join("agent.yaml");
    let text = fs::read_to_string(&agent)?;
    let absent = format!("key: {}/absent.key", dir.path().display());
    assert!(text.contains(&absent));
    fs::write(&agent, text.replace(&absent, &format!("key: {}", key.display())))?;
    let passwd = crate::av_scan::write_accounts(dir.path())?;
    let proc_root = dir.path().join("no-proc");
    injected.update.answer = scan_answer(key.display().to_string());
    injected.update.scan = Box::new(move |env| {
        let files = QuarantineEnv {
            pids: Vec::new(),
            proc_root,
            cgroup_procs: None,
            ..env.files.clone()
        };
        agent_linux::av_scan::AvScanEnv { passwd, files, ..env }
    });
    let received = crate::av_scan::replying(listener, crate::av_scan::OK_REPLY);
    run_linux_with(&config, TWO, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
    let outcome = scan_outcomes(dir.path());
    assert_eq!(outcome.len(), 1);
    assert!(outcome.iter().all(|line| line.contains("\"reason\":\"protected_path\"")), "{outcome:?}");
    assert!(received.try_recv().is_err());
    Ok(())
}


const RELOADED_SCAN_DEADLINE: &str = "  deadline_seconds: 700\n";


const BOTH_RELOADS: usize = 2;


fn applied_reloads(dir: &std::path::Path) -> usize {
    fs::read_to_string(dir.join("linux-audit"))
        .unwrap_or_else(|error| {
            tracing::info!(%error, "no audit yet");
            String::new()
        })
        .lines()
        .filter(|line| line.contains("\"result\":\"applied\""))
        .count()
}


/// Replaces the settings file at once, then waits until the audit holds `count` applied reloads.
fn rewrite_settings(config: &std::path::Path, change: impl FnOnce(String) -> String, count: usize) -> std::io::Result<bool> {
    let dir = config.parent().unwrap_or(config);
    let next = dir.join("linux.yaml.next");
    fs::write(&next, change(fs::read_to_string(config)?))?;
    fs::rename(&next, config)?;
    Ok((0..DEPLOY_LINE_POLLS).any(|_| {
        let applied = applied_reloads(dir) >= count;
        if !applied {
            std::thread::sleep(DEPLOY_LINE_POLL);
        }
        applied
    }))
}


/// Turns the scan off, then makes a second reload: its record proves that the first one reached every subscriber.
fn disabled_then(config: PathBuf, order: agent_linux::types::HealthHookFn) -> agent_linux::types::HealthHookFn {
    Box::new(move |executors| {
        rewrite_settings(&config, |text| text.replace("enabled: true", "enabled: false"), 1)
            .and_then(|_first| rewrite_settings(&config, |text| format!("{text}{RELOADED_SCAN_DEADLINE}"), BOTH_RELOADS))
            .inspect_err(|error| tracing::warn!(%error, "settings not rewritten"))
            .ok();
        order(executors);
    })
}


#[tokio::test]
async fn a_reload_that_disables_the_scan_reaches_the_next_order_through_the_production_entry() -> TestResult {
    let _log = scoped_logging();
    let dir = tempfile::Builder::new().prefix("scan-").tempdir()?;
    let scanned = tempfile::Builder::new().prefix("scanned-").tempdir()?;
    let (config, mut injected, listener) = scan_setup(dir.path(), scanned.path())?;
    injected.update.answer = disabled_then(config.clone(), injected.update.answer);
    let received = crate::av_scan::replying(listener, crate::av_scan::OK_REPLY);
    run_linux_with(&config, TWO, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected).await?;
    assert_eq!(applied_reloads(dir.path()), BOTH_RELOADS);
    let outcome = scan_outcomes(dir.path());
    assert_eq!(outcome.len(), 1);
    assert!(outcome.iter().all(|line| line.contains("\"reason\":\"av_disabled\"")), "{outcome:?}");
    assert!(received.try_recv().is_err());
    Ok(())
}


/// The outcome lines of the scan, waited for: the thread of an admitted scan can outlive the run.
fn scan_outcomes(dir: &std::path::Path) -> Vec<String> {
    let written = (0..DEPLOY_LINE_POLLS).any(|_| {
        let present = !spool_lines_of(dir, "\"av_scan\"").is_empty();
        if !present {
            std::thread::sleep(DEPLOY_LINE_POLL);
        }
        present
    });
    tracing::info!(written, "scan outcome");
    spool_lines_of(dir, "\"av_scan\"")
}


#[test]
fn the_production_scan_keeps_the_accounts_and_the_protected_files_of_the_host() -> TestResult {
    let dir = tempfile::tempdir()?;
    let env = (agent_linux::app::production_update().scan)(crate::av_scan::production_env(dir.path())?);
    assert_eq!(env.passwd, PathBuf::from("/etc/passwd"));
    assert_eq!(env.files.pids, [std::process::id(), 1]);
    assert_eq!(env.files.proc_root, PathBuf::from("/proc"));
    Ok(())
}


/// A new file made by another process, in a namespace no process has.
fn file_record_of_a_stranger() -> ebpf_probes::record::FileRecord {
    ebpf_probes::record::FileRecord {
        pid: 1,
        uid: 0,
        flags: 0,
        mode: agent_linux::file_events::FMODE_CREATED,
        too_long: false,
        path_error: false,
        unlinked: false,
        decoy: false,
        monotonic_ns: agent_linux::app::monotonic_nanos(Path::new("/")),
        device: 1,
        inode: 1,
        mount_namespace: 1,
        path: "/new".to_owned(),
    }
}


const NEW_FILE_DRAINS: u32 = 1200;


const NEW_FILE_PAUSE: Duration = Duration::from_millis(100);


/// The same new file again and again, until the agent stops the probe.
fn probe_of_one_new_file(
    stop: &AtomicBool,
    _max_polls: u32,
    _own_tgid: u32,
    _decoys: DecoyWanted<'_>,
    attached: &mut dyn FnMut(&[ebpf_probes::error::FileProbeUnavailable], bool),
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
) -> agent_linux::types::ProbeResult {
    attached(&[], false);
    (0..NEW_FILE_DRAINS).take_while(|_| !stop.load(Ordering::Relaxed)).for_each(|_| {
        deliver(vec![ProbeDrain {
            name: "file",
            drained: ProbeDrained::File(Drained {
                records: vec![file_record_of_a_stranger()],
                ..agent_linux::file_events::empty_file_drain()
            }),
            own_skipped: None,
            decoy_hits: None,
            decoy_drained: None,
        }]);
        std::thread::sleep(NEW_FILE_PAUSE);
    });
    Ok(1)
}


#[tokio::test]
async fn the_running_agent_reads_the_release_and_scans_the_namespaces_of_this_machine() -> TestResult {
    let first = rustix::process::Pid::INIT;
    let scanned = agent_linux::mount_scan::mount_number(first).is_ok() && agent_linux::mount_scan::root_of(first).is_ok();
    let marker = if scanned { "\"other_mount\":1" } else { "\"ostyr.file\"" };
    let line = spooled_line_with(probe_of_one_new_file, cgroup_never_readable, marker).await?;
    let event: serde_json::Value = serde_json::from_str(&line)?;
    let word = if agent_linux::mount_scan::release_unseen()? {
        "open"
    } else {
        "file_created"
    };
    assert_eq!(event.pointer("/event/action").and_then(serde_json::Value::as_str), Some(word), "{line}");
    Ok(())
}
