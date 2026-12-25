#![cfg(unix)]
#[path = "binary_support/types.rs"]
mod binary_types;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use binary_types::{TestError, TestResult};
use detection::serve::{directives_of, exit_of, exit_status, install_logging, service_with, warn_unreadable_directives, Exit, ServeError};
use detection::settings::{check_fixed, fixed_paths, load_detection_file};
use detection::types::StopFlag;
use nats_stub::{kill_connections, lock, start_stub, wait_until, Queued};
use serde_json::Value;
use std::env::VarError;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-detect");


const USAGE: &str = "usage: ostyr-detect <detection.yaml>";


const RELOAD_MARKER: &str = "configuration reloaded";


const HANG_GUARD: Duration = Duration::from_secs(60);


const RELOAD_ENGINES: usize = 2;


const UUID_TEXT_LENGTH: usize = 36;


const EXIT_CYCLE_CAP: u8 = 75;


const INVALID_SIGNAL: i32 = 0;


const MAPPING: &str = include_str!("../../sigma-sql/mappings/ecs.yaml");


const RULES: &str = "title: Whoami
id: whoami
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
---
title: Whoami seen
id: whoami-seen
correlation:
  type: event_count
  rules:
    - whoami
  timespan: 5m
  condition:
    gte: 1
";


const EVENT: &str = r#"{"@timestamp":"2026-11-10T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"e1","kind":"event","category":["process"]},"process":{"executable":"/usr/bin/whoami"},"host":{"name":"h1"},"tenant":"evil"}"#;


pub struct Running {
    pub child: Child,
    pub lines: Receiver<String>,
}


impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "the child had already ended");
        }
    }
}


fn settings_text(dir: &Path, port: u16, audit: &str) -> String {
    let base = dir.display();
    format!(
        "{audit}checkpoint_dir: {base}/checkpoints\nalerts_file: {base}/alerts.jsonl\nmapping_file: {base}/mapping.yaml\nrule_files:\n  - {base}/rules.yaml\ningest:\n  nats_url: \"nats://127.0.0.1:{port}\"\n  nats_fetch_deadline_ms: 100\n  nats_request_timeout_ms: 2000\n  max_batch_messages: 1\n  retry_attempts: 1\n  nats_consumer: detection\n"
    )
}


fn write_files(dir: &Path, port: u16, audit_line: bool) -> Result<PathBuf, TestError> {
    let audit = if audit_line {
        format!("audit_file: {}/audit.log\n", dir.display())
    } else {
        String::new()
    };
    fs::write(dir.join("mapping.yaml"), MAPPING)?;
    fs::write(dir.join("rules.yaml"), RULES)?;
    let path = dir.join("detection.yaml");
    fs::write(&path, settings_text(dir, port, &audit))?;
    Ok(path)
}


fn run_to_end(arguments: &[&Path]) -> Result<Output, TestError> {
    Ok(Command::new(PROGRAM).args(arguments).stdin(Stdio::null()).output()?)
}


fn refused_with(output: &Output, marker: &str) -> TestResult {
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains(marker), "{text}");
    Ok(())
}


fn spawn_child(settings: &Path) -> Result<Running, TestError> {
    let mut child = Command::new(PROGRAM)
        .arg(settings)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let (sender, lines) = channel();
    std::thread::spawn(move || {
        BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
            .try_for_each(|line| sender.send(line))
    });
    Ok(Running { child, lines })
}


fn wait_for_lines(running: &Running, marker: &str, count: usize) -> TestResult {
    let found = std::iter::repeat_with(|| running.lines.recv_timeout(HANG_GUARD))
        .map_while(Result::ok)
        .filter(|line| line.contains(marker))
        .take(count)
        .count();
    if found == count {
        Ok(())
    } else {
        Err(format!("hang guard: {found} of {count} lines containing {marker:?} within {HANG_GUARD:?} each").into())
    }
}


fn signal(running: &Running, name: &str) -> TestResult {
    let status = Command::new("kill").arg(name).arg(running.child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


fn finish(running: Running) -> TestResult {
    finish_collecting(running).map(|_lines| ())
}


fn finish_collecting(mut running: Running) -> Result<Vec<String>, TestError> {
    let mut rest: Vec<String> = Vec::new();
    let ended = std::iter::repeat_with(|| running.lines.recv_timeout(HANG_GUARD)).find_map(|received| match received {
        Ok(line) => {
            rest.push(line);
            None
        }
        Err(error) => Some(error),
    });
    if ended == Some(RecvTimeoutError::Disconnected) {
        let exit = running.child.wait()?;
        assert!(exit.success(), "{exit:?} {rest:?}");
        Ok(rest)
    } else {
        Err(format!("hang guard: the child still runs after {HANG_GUARD:?}: {rest:?}").into())
    }
}


const SECOND: usize = 2;


const THIRD: usize = 3;


fn replace_in(dir: &Path, name: &str, text: &str) -> TestResult {
    let staged = dir.join(format!("{name}.staged"));
    fs::write(&staged, text)?;
    fs::rename(&staged, dir.join(name))?;
    Ok(())
}


fn queued_event() -> Queued {
    named_event("e1")
}


fn named_event(id: &str) -> Queued {
    Queued {
        subject: "events.a".to_owned(),
        payload: EVENT.replace(r#""id":"e1""#, &format!(r#""id":"{id}""#)).into_bytes(),
        extra_headers: 0,
        repeated_values: 0,
        message_ids: Vec::new(),
    }
}


fn json_lines(path: &Path) -> Result<Vec<Value>, TestError> {
    fs::read_to_string(path)?.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


fn field<'a>(record: &'a Value, name: &str) -> &'a str {
    record.get(name).and_then(Value::as_str).unwrap_or("")
}


#[test]
fn a_missing_or_surplus_argument_prints_the_usage_and_fails() -> TestResult {
    refused_with(&run_to_end(&[])?, USAGE)?;
    refused_with(&run_to_end(&[Path::new("a"), Path::new("b")])?, USAGE)
}


#[test]
fn an_unreadable_or_invalid_settings_file_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    refused_with(&run_to_end(&[&dir.path().join("absent.yaml")])?, "absent.yaml")?;
    let invalid = dir.path().join("invalid.yaml");
    fs::write(&invalid, "audit_file: [\n")?;
    refused_with(&run_to_end(&[&invalid])?, "invalid.yaml")
}


#[test]
fn a_settings_file_without_an_audit_file_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let path = write_files(dir.path(), 1, false)?;
    refused_with(&run_to_end(&[&path])?, "audit_file")
}


#[test]
fn an_audit_file_that_cannot_be_opened_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let path = write_files(dir.path(), 1, true)?;
    fs::write(&path, fs::read_to_string(&path)?.replace("audit.log", "absent-directory/audit.log"))?;
    refused_with(&run_to_end(&[&path])?, "audit")
}


#[test]
fn an_invalid_log_directive_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = write_files(dir.path(), 1, true)?;
    let output = Command::new(PROGRAM)
        .arg(&path)
        .env("RUST_LOG", "target=notalevel")
        .stdin(Stdio::null())
        .output()?;
    refused_with(&output, "RUST_LOG")
}


#[test]
fn the_binary_stores_one_alert_under_the_subject_tenant_reloads_on_sighup_and_exits_zero_on_sigint() -> TestResult {
    let dir = tempdir()?;
    let stub = start_stub(None, |state| state.queue.push_back(queued_event()))?;
    let path = write_files(dir.path(), stub.port, true)?;
    let running = spawn_child(&path)?;
    wait_until(&stub, |state| !state.acks.is_empty())?;
    let alerts = json_lines(&dir.path().join("alerts.jsonl"))?;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts.first().map(|alert| field(alert, "tenant")), Some("a"));
    let letters: Vec<(usize, usize, usize)> = lock(&stub.hub)
        .published
        .iter()
        .map(|letter| (letter.subject.len(), letter.headers.len(), letter.payload.len()))
        .collect();
    assert!(letters.is_empty(), "{letters:?}");
    fs::write(dir.path().join("rules.yaml"), RULES.replace("Whoami seen", "Whoami seen again"))?;
    fs::write(
        &path,
        fs::read_to_string(&path)?.replace("nats_fetch_deadline_ms: 100", "nats_fetch_deadline_ms: 150"),
    )?;
    signal(&running, "-HUP")?;
    wait_for_lines(&running, RELOAD_MARKER, RELOAD_ENGINES)?;
    signal(&running, "-INT")?;
    finish(running)?;
    kill_connections(&stub);
    let audit = json_lines(&dir.path().join("audit.log"))?;
    let reloads: Vec<&Value> = audit.iter().filter(|record| field(record, "action") == "config.reload").collect();
    let mut reloaded: Vec<&str> = reloads
        .iter()
        .map(|record| {
            record
                .pointer("/parameters/changed_settings")
                .and_then(Value::as_str)
                .unwrap_or("missing")
        })
        .collect();
    reloaded.sort_unstable();
    assert_eq!(reloaded, ["[\"correlation.whoami-seen\"]", "[\"nats_fetch_deadline_ms\"]"], "{audit:?}");
    let ids: Vec<&str> = reloads.iter().map(|record| field(record, "request_id")).collect();
    assert!(ids.iter().all(|id| id.len() == UUID_TEXT_LENGTH), "{audit:?}");
    assert!(audit.iter().all(|record| field(record, "tenant") == "all"), "{audit:?}");
    Ok(())
}


#[test]
fn the_binary_tells_at_its_stop_the_events_it_held_back_in_the_minute() -> TestResult {
    let dir = tempdir()?;
    let far = |id: &str| {
        let event = named_event(id);
        Queued {
            payload: String::from_utf8_lossy(&event.payload).replace("2026-11-10T", "9999-12-31T").into_bytes(),
            ..event
        }
    };
    let ids = ["f1", "f2", "f3"];
    let stub = start_stub(None, |state| state.queue.extend(ids.map(far)))?;
    let path = write_files(dir.path(), stub.port, true)?;
    let running = spawn_child(&path)?;
    wait_until(&stub, |state| state.acks.len() == ids.len())?;
    signal(&running, "-TERM")?;
    let lines = finish_collecting(running)?;
    kill_connections(&stub);
    let told = lines
        .iter()
        .filter(|line| line.contains("events dated after their receipt"))
        .filter_map(|line| line.split_once("ahead="))
        .try_fold(0, |sum: usize, (_, count)| count.parse::<usize>().map(|more| sum + more))?;
    assert_eq!(told, ids.len(), "{lines:?}");
    Ok(())
}


fn reload_records(dir: &Path) -> Result<Vec<Value>, TestError> {
    Ok(json_lines(&dir.join("audit.log"))?
        .into_iter()
        .filter(|record| field(record, "action") == "config.reload")
        .collect())
}


fn parameter(record: &Value, name: &str) -> String {
    let found = record
        .get("parameters")
        .and_then(|parameters| parameters.get(name))
        .and_then(Value::as_str);
    found.unwrap_or("missing").to_owned()
}


/// `Image`, which the rule selects on, reads `column` instead of the executable.
fn image_reads(column: &str) -> String {
    MAPPING.replace("Image: process.executable", &format!("Image: {column}"))
}


#[test]
fn a_mapping_edited_alone_is_applied_by_the_watch_and_by_sighup_and_judges_the_next_event() -> TestResult {
    let dir = tempdir()?;
    let stub = start_stub(None, |state| state.queue.push_back(queued_event()))?;
    let path = write_files(dir.path(), stub.port, true)?;
    let unwatched = tempdir()?;
    let moved = unwatched.path().join("moved.yaml");
    fs::write(&moved, image_reads("process.name"))?;
    let running = spawn_child(&path)?;
    wait_until(&stub, |state| state.acks.len() == 1)?;
    replace_in(dir.path(), "mapping.yaml", &image_reads("process.title"))?;
    wait_for_lines(&running, RELOAD_MARKER, 1)?;
    lock(&stub.hub).queue.push_back(named_event("e2"));
    wait_until(&stub, |state| state.acks.len() == SECOND)?;
    assert_eq!(json_lines(&dir.path().join("alerts.jsonl"))?.len(), 1);
    let service = fs::read_to_string(&path)?;
    let old_line = format!("mapping_file: {}/mapping.yaml", dir.path().display());
    let new_line = format!("mapping_file: {}", moved.display());
    replace_in(dir.path(), "detection.yaml", &service.replace(&old_line, &new_line))?;
    wait_for_lines(&running, RELOAD_MARKER, 1)?;
    fs::write(&moved, MAPPING)?;
    signal(&running, "-HUP")?;
    wait_for_lines(&running, RELOAD_MARKER, 1)?;
    lock(&stub.hub).queue.push_back(named_event("e3"));
    wait_until(&stub, |state| state.acks.len() == THIRD)?;
    assert_eq!(json_lines(&dir.path().join("alerts.jsonl"))?.len(), SECOND);
    signal(&running, "-INT")?;
    finish(running)?;
    kill_connections(&stub);
    let records = reload_records(dir.path())?;
    let shown: Vec<(String, String)> = records
        .iter()
        .map(|record| (parameter(record, "changed_settings"), parameter(record, "origin")))
        .collect();
    let origins: Vec<&str> = shown.iter().filter_map(|(_, origin)| origin.rsplit('/').next()).collect();
    let keys: Vec<&str> = shown.iter().map(|(keys, _)| keys.as_str()).collect();
    assert_eq!(
        keys,
        [
            r#"["mapping.mapping.yaml"]"#,
            r#"["mapping.moved.yaml","mapping.mapping.yaml"]"#,
            r#"["mapping.moved.yaml"]"#
        ]
    );
    assert_eq!(origins, ["watch", "watch", "sighup"]);
    assert!(records.iter().all(|record| !record.to_string().contains("process.")), "{records:?}");
    Ok(())
}


#[test]
fn sigterm_ends_the_loop_with_exit_zero_and_nothing_half_stored() -> TestResult {
    let dir = tempdir()?;
    let stub = start_stub(None, |state| state.queue.push_back(queued_event()))?;
    let path = write_files(dir.path(), stub.port, true)?;
    let running = spawn_child(&path)?;
    wait_until(&stub, |state| !state.pulls.is_empty())?;
    signal(&running, "-TERM")?;
    finish(running)?;
    kill_connections(&stub);
    let stored = json_lines(&dir.path().join("alerts.jsonl"))?.len();
    let acknowledged = lock(&stub.hub).acks.len();
    assert!(acknowledged <= stored, "{acknowledged} acked, {stored} stored");
    Ok(())
}


#[test]
fn the_in_process_helpers_install_one_subscriber_then_name_every_refusal() -> TestResult {
    let refused = service_with(&[String::from("settings.yaml")], &[INVALID_SIGNAL]);
    assert!(matches!(refused, Err(ServeError::Signals(_))), "{refused:?}");
    let again = install_logging(None);
    assert!(matches!(again, Err(ServeError::Subscriber(_))), "{again:?}");
    let raised: StopFlag = Arc::new(AtomicBool::new(true));
    let idle: StopFlag = Arc::new(AtomicBool::new(false));
    assert_eq!(exit_of(&raised), Exit::Stopped);
    assert_eq!(exit_of(&idle), Exit::CycleCap);
    assert_eq!(exit_status(Exit::Stopped), 0);
    assert_eq!(exit_status(Exit::CycleCap), EXIT_CYCLE_CAP);
    let readable: Result<String, VarError> = Ok("warn".to_owned());
    let unreadable: Result<String, VarError> = Err(VarError::NotUnicode(OsString::from("x")));
    let absent: Result<String, VarError> = Err(VarError::NotPresent);
    assert_eq!(directives_of(&readable), Some("warn"));
    assert_eq!(directives_of(&unreadable), None);
    warn_unreadable_directives(&readable);
    warn_unreadable_directives(&unreadable);
    warn_unreadable_directives(&absent);
    Ok(())
}


const POLL_ATTEMPTS: u32 = 1200;


const POLL_PAUSE: Duration = Duration::from_millis(50);


const FAILING_MARKER: &str = "heartbeat touch failing";


const OVERLONG_PATH: usize = 4100;


const PLANTED: &str = "keep";


fn with_heartbeat(dir: &Path, port: u16, heartbeat: &str) -> Result<PathBuf, TestError> {
    let path = write_files(dir, port, true)?;
    fs::write(&path, format!("{}heartbeat_file: {heartbeat}\n", fs::read_to_string(&path)?))?;
    Ok(path)
}


fn poll(mut condition: impl FnMut() -> bool) -> TestResult {
    let reached = (0..POLL_ATTEMPTS).find_map(|_| {
        if condition() {
            Some(())
        } else {
            std::thread::sleep(POLL_PAUSE);
            None
        }
    });
    reached.ok_or_else(|| "hang guard: the condition was never reached".into())
}


fn refused_start(path: &Path) -> TestResult {
    let mut running = spawn_child(path)?;
    let mut status = None;
    poll(|| {
        status = running.child.try_wait().ok().flatten();
        status.is_some()
    })?;
    let lines: Vec<String> = std::iter::repeat_with(|| running.lines.recv_timeout(HANG_GUARD))
        .map_while(Result::ok)
        .collect();
    assert!(status.is_some_and(|exit| !exit.success()), "{status:?} {lines:?}");
    assert!(lines.iter().any(|line| line.contains("heartbeat")), "{lines:?}");
    Ok(())
}


#[test]
fn the_binary_replaces_a_planted_link_and_touches_the_heartbeat_after_a_cycle() -> TestResult {
    let dir = tempdir()?;
    let stub = start_stub(None, |_| ())?;
    let beat = dir.path().join("beat");
    let victim = dir.path().join("victim");
    fs::write(&victim, PLANTED)?;
    std::os::unix::fs::symlink(&victim, &beat)?;
    let path = with_heartbeat(dir.path(), stub.port, &beat.display().to_string())?;
    let running = spawn_child(&path)?;
    poll(|| fs::symlink_metadata(&beat).is_ok_and(|metadata| metadata.file_type().is_file()))?;
    assert_eq!(fs::read_to_string(&victim)?, PLANTED);
    assert_eq!(fs::metadata(&beat)?.len(), 0);
    signal(&running, "-INT")?;
    finish(running)?;
    kill_connections(&stub);
    Ok(())
}


#[test]
fn a_heartbeat_file_that_is_refused_stops_the_start_and_names_the_setting() -> TestResult {
    let dir = tempdir()?;
    let base = dir.path().display().to_string();
    let long = format!("/{}", "a".repeat(OVERLONG_PATH));
    let nonempty = dir.path().join("nonempty");
    fs::write(&nonempty, PLANTED)?;
    let linked = dir.path().join("linked");
    fs::write(&linked, "")?;
    fs::hard_link(&linked, dir.path().join("second"))?;
    let refused = [
        "beat".to_owned(),
        long,
        format!("{base}/../beat"),
        format!("{base}/audit.log"),
        format!("{base}/detection.yaml"),
        format!("{base}/alerts.jsonl"),
        format!("{base}/mapping.yaml"),
        format!("{base}/rules.yaml"),
        nonempty.display().to_string(),
        linked.display().to_string(),
    ];
    refused.iter().try_for_each(|heartbeat| {
        let path = with_heartbeat(dir.path(), 1, heartbeat)?;
        refused_start(&path)
    })?;
    assert_eq!(fs::read_to_string(&nonempty)?, PLANTED);
    Ok(())
}


#[test]
fn a_heartbeat_that_cannot_be_touched_is_logged_once_and_the_service_keeps_running() -> TestResult {
    let dir = tempdir()?;
    let stub = start_stub(None, |_| ())?;
    let beat = dir.path().join("absent").join("beat");
    let path = with_heartbeat(dir.path(), stub.port, &beat.display().to_string())?;
    let running = spawn_child(&path)?;
    wait_for_lines(&running, FAILING_MARKER, 1)?;
    signal(&running, "-INT")?;
    let lines = finish_collecting(running)?;
    kill_connections(&stub);
    assert_eq!(lines.iter().filter(|line| line.contains(FAILING_MARKER)).count(), 0, "{lines:?}");
    assert!(!beat.exists());
    Ok(())
}


#[test]
fn a_reload_that_changes_the_heartbeat_file_is_refused_against_the_start_baseline() -> TestResult {
    let dir = tempdir()?;
    let first = with_heartbeat(dir.path(), 1, "/run/ostyr-heartbeat/beat")?;
    let baseline = fixed_paths(&load_detection_file(&first)?);
    assert!(check_fixed(&baseline, load_detection_file(&first)?).is_ok());
    let changed = with_heartbeat(dir.path(), 1, "/run/ostyr-heartbeat/other")?;
    assert!(check_fixed(&baseline, load_detection_file(&changed)?).is_err());
    let dropped = write_files(dir.path(), 1, true)?;
    let error = check_fixed(&baseline, load_detection_file(&dropped)?)
        .err()
        .map(|failure| failure.to_string());
    assert!(error.is_some_and(|text| text.contains("heartbeat_file")));
    Ok(())
}


fn aliased_start(dir: &Path, name: &str, audit_aliased: bool) -> TestResult {
    let real = dir.join("real");
    fs::create_dir(&real)?;
    std::os::unix::fs::symlink(&real, dir.join("alias"))?;
    let victim = real.join(name);
    fs::write(&victim, "")?;
    fs::set_permissions(&victim, std::os::unix::fs::PermissionsExt::from_mode(MODE_OWNER_ONLY))?;
    let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&victim)?);
    let path = write_files(dir, 1, true)?;
    let base = dir.display();
    let aliased = format!("{base}/alias/{name}");
    let plain = if audit_aliased {
        format!("{base}/audit.log")
    } else {
        format!("{base}/alerts.jsonl")
    };
    let text = fs::read_to_string(&path)?.replace(&plain, &aliased);
    fs::write(&path, format!("{text}heartbeat_file: {}\n", victim.display()))?;
    let mut running = spawn_child(&path)?;
    poll(|| running.child.try_wait().ok().flatten().is_some())?;
    let lines: Vec<String> = std::iter::repeat_with(|| running.lines.recv_timeout(HANG_GUARD))
        .map_while(Result::ok)
        .collect();
    let status = running.child.try_wait()?;
    assert!(status.is_some_and(|exit| !exit.success()), "{status:?} {lines:?}");
    assert!(lines.iter().any(|line| line.contains(SHARED_TEXT)), "{lines:?}");
    assert_eq!(std::os::unix::fs::MetadataExt::ino(&fs::metadata(&victim)?), inode);
    Ok(())
}


const MODE_OWNER_ONLY: u32 = 0o600;


const SHARED_TEXT: &str = "heartbeat file is the same file as another file of the service";


#[test]
fn a_heartbeat_file_aliasing_the_audit_log_through_a_symlink_is_refused_and_not_unlinked() -> TestResult {
    let dir = tempdir()?;
    aliased_start(dir.path(), "audit.log", true)
}


#[test]
fn a_heartbeat_file_aliasing_the_alerts_file_through_a_symlink_is_refused_and_not_unlinked() -> TestResult {
    let dir = tempdir()?;
    aliased_start(dir.path(), "alerts.jsonl", false)
}
