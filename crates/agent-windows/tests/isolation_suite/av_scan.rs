#![cfg(unix)]


use crate::isolation_common as isolation;
use crate::kill::{only_record, site, spool_line, text_at, Site};
use crate::types::TestResult;
use agent_channel::model::ExecuteRefusal;
use agent_command::model::{Command, KeyClass};
use agent_windows::av_scan::{
    admit_scan, av_scan_execute_fn, run_scan, run_scan_worker, scan_args, scan_outcome, scan_path, scan_permit, scan_queue, AV_SCAN_DEADLINE_SECONDS,
    AV_SCAN_MAX_OUTPUT_BYTES, MPCMDRUN_PATH, SCAN_QUEUE, WORD_FAILED, WORD_OUTPUT_CAPPED, WORD_PATH_NOT_FOUND, WORD_SCAN_COMPLETED, WORD_TIMEOUT,
};
use agent_windows::dispatch::{run_order, AdminKind, AdminOrder, MAX_ORDER_POLLS};
use agent_windows::error::RunError;
use agent_windows::isolation::REASON_WORKER_UNAVAILABLE;
use agent_windows::model::{RunEnd, RunRequest};
use isolation::{dropping_spawn, refusing_spawn};
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;


const HANG_GUARD_SECONDS: u64 = 20;


const SECOND: u64 = 2;


const THIRD: u64 = 3;


const FOURTH: u64 = 4;


const SEVENTH: u64 = 7;


const DEADLINE_SECONDS: u64 = 3_600;


const ISSUED_AT: u64 = 99;


const NONCE_BYTES: usize = 16;


const ZERO_BYTE: u8 = 0;


const TOKEN_EXIT_PATH: i32 = 2;


const TOKEN_EXIT_OTHER: i32 = 7;


const CHUNK_BYTES: usize = 100_000;


const RELEASE_TRIES: u32 = 2_000;


const POLL: Duration = Duration::from_millis(5);


const POLLS: u32 = 2_000;


fn tag(path: &str) -> String {
    path.chars().filter(char::is_ascii_alphanumeric).collect()
}


fn marker(path: &str, suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("r02m5-{}-{}{suffix}", std::process::id(), tag(path)))
}


fn command(sequence: u64, path: &str) -> Result<Command, serde_json::Error> {
    serde_json::from_value(json!({
        "key_id": "k", "key_class": "routine", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": ISSUED_AT + 1, "sequence": sequence, "nonce": vec![ZERO_BYTE; NONCE_BYTES],
        "action": { "AvScan": { "path": path } },
    }))
}


fn ping(sequence: u64) -> Result<Command, serde_json::Error> {
    serde_json::from_value(json!({
        "key_id": "k", "key_class": "routine", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": ISSUED_AT + 1, "sequence": sequence, "nonce": vec![ZERO_BYTE; NONCE_BYTES], "action": "Ping",
    }))
}


fn recorded(request: &RunRequest<'_>) -> String {
    let path = request.args.last().cloned().unwrap_or_else(|| {
        tracing::error!("a scan request without arguments");
        String::new()
    });
    let line = format!(
        "{}|{}|{}|{}|{}|{}",
        request.program,
        request.args.join("\u{1f}"),
        request.max_bytes,
        request.deadline_seconds,
        request.environment.is_none(),
        request.stop.is_some()
    );
    let written = OpenOptions::new()
        .create(true)
        .append(true)
        .open(marker(&path, ".call"))
        .and_then(|mut file| writeln!(file, "{line}"));
    if let Err(failure) = written {
        tracing::error!(%failure, "the call note was not written");
    }
    path
}


pub fn steered(request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    let path = recorded(request);
    sink(&vec![b'x'; CHUNK_BYTES]);
    if path.ends_with("exit2") {
        Ok(RunEnd::Failed(Some(TOKEN_EXIT_PATH)))
    } else if path.ends_with("exit7") {
        Ok(RunEnd::Failed(Some(TOKEN_EXIT_OTHER)))
    } else if path.ends_with("nocode") {
        Ok(RunEnd::Failed(None))
    } else if path.ends_with("capped") {
        Ok(RunEnd::Capped)
    } else if path.ends_with("deadline") {
        Ok(RunEnd::Deadline)
    } else if path.ends_with("error") {
        Err(RunError::Reader)
    } else if path.contains("stopwait") {
        File::create(marker(&path, ".entered"))
            .inspect_err(|failure| tracing::error!(%failure, "the stop wait could not signal"))
            .ok();
        let ended = (0..RELEASE_TRIES).any(|_| {
            std::thread::sleep(POLL);
            request.stop.is_some_and(|flag| flag.load(Ordering::SeqCst))
        });
        Ok(if ended { RunEnd::Failed(None) } else { RunEnd::Done })
    } else if path.contains("held") {
        let go = marker(&path, ".go");
        File::create(marker(&path, ".entered"))
            .inspect_err(|failure| tracing::error!(%failure, "the held scan could not signal"))
            .ok()
            .and_then(|_entered| {
                (0..RELEASE_TRIES).find(|_| {
                    std::thread::sleep(POLL);
                    go.exists()
                })
            })
            .map_or(Ok(RunEnd::Failed(None)), |_released| Ok(RunEnd::Done))
    } else {
        Ok(RunEnd::Done)
    }
}


fn calls_of(path: &str) -> Vec<String> {
    fs::read_to_string(marker(path, ".call")).map_or_else(|_absent| Vec::new(), |text| text.lines().map(str::to_owned).collect())
}


async fn entered(path: &str) -> bool {
    let mut polls = 0;
    while !marker(path, ".entered").exists() && polls < POLLS {
        tokio::time::sleep(POLL).await;
        polls += 1;
    }
    marker(path, ".entered").exists()
}


#[test]
fn the_argument_vector_is_the_fixed_words_then_the_path_as_one_argument() -> TestResult {
    isolation::force_logging()?;
    for path in [r"C:\a b\c", r"C:\a;b", r"C:\a&b", r"C:\it's", r"C:\a^b"] {
        assert_eq!(scan_args(path), vec!["-Scan", "-ScanType", "3", "-File", path]);
    }
    Ok(())
}


#[test]
fn the_run_request_names_the_const_program_the_caps_the_stop_flag_and_discards_the_output() -> TestResult {
    isolation::force_logging()?;
    let path = r"C:\run request";
    let stop = AtomicBool::new(false);
    let settled = run_scan(steered, path, &stop);
    assert_eq!(settled, (Ok(WORD_SCAN_COMPLETED.to_owned()), None));
    let expected =
        format!("{MPCMDRUN_PATH}|-Scan\u{1f}-ScanType\u{1f}3\u{1f}-File\u{1f}{path}|{AV_SCAN_MAX_OUTPUT_BYTES}|{AV_SCAN_DEADLINE_SECONDS}|true|true");
    assert_eq!(calls_of(path), vec![expected]);
    assert_eq!(MPCMDRUN_PATH, r"C:\Program Files\Windows Defender\MpCmdRun.exe");
    assert_eq!(AV_SCAN_DEADLINE_SECONDS, DEADLINE_SECONDS);
    Ok(())
}


#[test]
fn every_run_end_maps_to_its_fixed_word_and_a_completed_scan_never_claims_clean() -> TestResult {
    isolation::force_logging()?;
    let stop = AtomicBool::new(false);
    let table = [
        (r"C:\exit0", Ok(WORD_SCAN_COMPLETED.to_owned())),
        (r"C:\exit2", Err(WORD_PATH_NOT_FOUND)),
        (r"C:\exit7", Err(WORD_FAILED)),
        (r"C:\nocode", Err(WORD_FAILED)),
        (r"C:\capped", Err(WORD_OUTPUT_CAPPED)),
        (r"C:\deadline", Err(WORD_TIMEOUT)),
        (r"C:\error", Err(WORD_FAILED)),
    ];
    for (path, word) in table {
        assert_eq!(run_scan(steered, path, &stop), (word, None), "{path}");
    }
    assert_eq!(WORD_SCAN_COMPLETED, "scan_completed");
    assert_eq!(WORD_PATH_NOT_FOUND, "path_not_found");
    assert_eq!(WORD_OUTPUT_CAPPED, "output_capped");
    assert_eq!(scan_outcome(&Ok(RunEnd::Failed(Some(0)))), (Err(WORD_FAILED), None));
    for word in [WORD_SCAN_COMPLETED, WORD_PATH_NOT_FOUND, WORD_FAILED, WORD_TIMEOUT, WORD_OUTPUT_CAPPED] {
        assert!(agent_channel::outcome::valid_reason(word), "{word}");
    }
    Ok(())
}


#[test]
fn a_path_outside_the_windows_drive_form_is_invalid_with_no_permit_taken_and_nothing_queued() -> TestResult {
    isolation::force_logging()?;
    let permit = scan_permit();
    let (sender, mut jobs) = scan_queue();
    let bad = [
        "/etc/passwd",
        "C:\\a\"b",
        r"C:\%x%",
        "C:\\caf\u{e9}",
        r"\\?\C:\x",
        r"\\.\PhysicalDrive0",
        r"-x",
        "C:\\a ",
        "",
    ];
    for path in bad {
        assert_eq!(admit_scan(&permit, &sender, &command(1, path)?), Err(ExecuteRefusal::Invalid), "{path:?}");
    }
    assert_eq!(admit_scan(&permit, &sender, &ping(1)?), Err(ExecuteRefusal::Invalid));
    assert_eq!(scan_path(&ping(1)?), Err(ExecuteRefusal::Invalid));
    assert_eq!(scan_path(&command(1, r"C:\a b;c&d'e^f")?), Ok(r"C:\a b;c&d'e^f"));
    assert_eq!(permit.available_permits(), 1);
    assert!(jobs.try_recv().is_err());
    Ok(())
}


#[test]
fn a_held_permit_is_busy_and_a_freed_one_admits_again() -> TestResult {
    isolation::force_logging()?;
    let permit = scan_permit();
    let (sender, mut jobs) = scan_queue();
    let execute = av_scan_execute_fn(Arc::clone(&permit), sender);
    assert_eq!(execute(command(1, r"C:\first")?), Ok(()));
    assert_eq!(execute(command(SECOND, r"C:\second")?), Err(ExecuteRefusal::Busy));
    let job = jobs.try_recv()?;
    assert_eq!(
        (job.order.sequence, job.order.kind, job.order.key_class, job.path.as_str()),
        (1, AdminKind::AvScan, KeyClass::Routine, r"C:\first")
    );
    assert_eq!(execute(command(THIRD, r"C:\third")?), Err(ExecuteRefusal::Busy));
    drop(job);
    assert_eq!(execute(command(FOURTH, r"C:\fourth")?), Ok(()));
    assert_eq!(SCAN_QUEUE, 1);
    Ok(())
}


#[test]
fn a_closed_queue_is_busy_and_gives_the_permit_back() -> TestResult {
    isolation::force_logging()?;
    let permit = scan_permit();
    let (sender, jobs) = scan_queue();
    drop(jobs);
    assert_eq!(admit_scan(&permit, &sender, &command(1, r"C:\closed")?), Err(ExecuteRefusal::Busy));
    assert_eq!(permit.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn the_permit_is_held_until_the_child_is_reaped_and_the_audit_and_outcome_are_written() -> TestResult {
    isolation::force_logging()?;
    let made = site()?;
    let held = r"C:\held-permit";
    let permit = scan_permit();
    let (sender, jobs) = scan_queue();
    let execute = av_scan_execute_fn(Arc::clone(&permit), sender);
    execute(command(1, held)?).map_err(|refused| refused.to_string())?;
    let stopping = Arc::new(AtomicBool::new(false));
    let worker = run_scan_worker(jobs, &made.env, steered, &stopping, MAX_ORDER_POLLS);
    let driver = async move {
        let reached = entered(held).await;
        let while_held = (execute(command(SECOND, r"C:\second-scan")?), permit.available_permits());
        File::create(marker(held, ".go"))?;
        let mut polls = 0;
        while permit.available_permits() == 0 && polls < POLLS {
            tokio::time::sleep(POLL).await;
            polls += 1;
        }
        let after = execute(command(THIRD, r"C:\third-scan")?);
        Ok::<_, Box<dyn std::error::Error>>((reached, while_held, after))
    };
    let (settled, driven) = tokio::join!(worker, driver);
    let (reached, while_held, after) = driven?;
    assert!(reached, "the scan never started");
    assert_eq!(while_held, (Err(ExecuteRefusal::Busy), 0));
    assert_eq!(after, Ok(()));
    assert_eq!(settled, SECOND);
    let first = fs::read_to_string(&made.log_path)?;
    assert_eq!(first.lines().count() as u64, SECOND, "{first}");
    assert!(calls_of(held).len() == 1);
    Ok(())
}


#[tokio::test]
async fn a_scan_is_audited_with_its_fixed_word_and_the_outcome_line_and_never_the_path() -> TestResult {
    isolation::force_logging()?;
    let made = site()?;
    let path = r"C:\secret-dir\exit2";
    let permit = scan_permit();
    let (sender, jobs) = scan_queue();
    admit_scan(&permit, &sender, &command(SEVENTH, path)?).map_err(|refused| refused.to_string())?;
    drop(sender);
    let stopping = Arc::new(AtomicBool::new(false));
    assert_eq!(run_scan_worker(jobs, &made.env, steered, &stopping, MAX_ORDER_POLLS).await, 1);
    let record = only_record(&made)?;
    assert_eq!(text_at(&record, "/parameters/result")?, "failed", "{record}");
    assert_eq!(text_at(&record, "/parameters/reason")?, WORD_PATH_NOT_FOUND, "{record}");
    assert_eq!(text_at(&record, "/action")?, "command.av_scan", "{record}");
    assert_eq!(text_at(&record, "/target")?, "sequence 7", "{record}");
    assert!(!record.to_string().contains("secret-dir"));
    let line = spool_line(&made)?;
    assert!(!line.to_string().contains("secret-dir"), "{line}");
    assert_eq!(line.pointer("/agent/command/kind"), Some(&json!("av_scan")), "{line}");
    assert_eq!(line.pointer("/agent/command/reason"), Some(&json!(WORD_PATH_NOT_FOUND)), "{line}");
    assert_eq!(permit.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn a_completed_scan_is_ok_in_the_audit() -> TestResult {
    isolation::force_logging()?;
    let made = site()?;
    let permit = scan_permit();
    let (sender, jobs) = scan_queue();
    admit_scan(&permit, &sender, &command(1, r"C:\fine")?).map_err(|refused| refused.to_string())?;
    drop(sender);
    let stopping = Arc::new(AtomicBool::new(false));
    run_scan_worker(jobs, &made.env, steered, &stopping, MAX_ORDER_POLLS).await;
    let record = only_record(&made)?;
    assert_eq!(text_at(&record, "/parameters/result")?, "ok", "{record}");
    assert_eq!(text_at(&record, "/justification")?, WORD_SCAN_COMPLETED, "{record}");
    Ok(())
}


#[tokio::test]
async fn a_job_queued_when_the_stop_is_up_is_not_run_and_frees_its_permit() -> TestResult {
    isolation::force_logging()?;
    let made = site()?;
    let path = r"C:\never-run";
    let permit = scan_permit();
    let (sender, jobs) = scan_queue();
    admit_scan(&permit, &sender, &command(1, path)?).map_err(|refused| refused.to_string())?;
    drop(sender);
    let stopping = Arc::new(AtomicBool::new(true));
    assert_eq!(run_scan_worker(jobs, &made.env, steered, &stopping, MAX_ORDER_POLLS).await, 0);
    assert!(calls_of(path).is_empty());
    assert_eq!(permit.available_permits(), 1);
    assert!(fs::read_to_string(&made.log_path)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_worker_stops_at_its_poll_cap() -> TestResult {
    isolation::force_logging()?;
    let made = site()?;
    let permit = scan_permit();
    let (sender, jobs) = scan_queue();
    admit_scan(&permit, &sender, &command(1, r"C:\capped-poll")?).map_err(|refused| refused.to_string())?;
    let stopping = Arc::new(AtomicBool::new(false));
    let guarded = tokio::time::timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_scan_worker(jobs, &made.env, steered, &stopping, 1),
    );
    assert_eq!(guarded.await.map_err(|_| "hang guard: the worker did not stop at its poll cap")?, 1);
    drop(sender);
    Ok(())
}


#[tokio::test]
async fn a_thread_that_cannot_start_or_is_lost_is_a_fixed_word_never_a_completed_scan() -> TestResult {
    isolation::force_logging()?;
    for spawn in [refusing_spawn as agent_channel::types::SpawnFn, dropping_spawn] {
        let mut made: Site = site()?;
        made.env.isolation.spawn = spawn;
        let permit = scan_permit();
        let (sender, jobs) = scan_queue();
        admit_scan(&permit, &sender, &command(1, r"C:\no-thread")?).map_err(|refused| refused.to_string())?;
        drop(sender);
        let stopping = Arc::new(AtomicBool::new(false));
        run_scan_worker(jobs, &made.env, steered, &stopping, MAX_ORDER_POLLS).await;
        let record = only_record(&made)?;
        assert_eq!(text_at(&record, "/parameters/reason")?, REASON_WORKER_UNAVAILABLE, "{record}");
        assert!(calls_of(r"C:\no-thread").is_empty());
    }
    Ok(())
}


#[tokio::test]
async fn a_scan_order_is_never_run_by_the_admin_worker() -> TestResult {
    isolation::force_logging()?;
    let made = site()?;
    let order = AdminOrder {
        kind: AdminKind::AvScan,
        key_class: KeyClass::Routine,
        sequence: 1,
        issued_at: ISSUED_AT,
    };
    assert!(run_order(&made.env, order).await.is_err());
    Ok(())
}


#[tokio::test]
async fn the_service_stop_flag_reaches_the_running_scan() -> TestResult {
    isolation::force_logging()?;
    let made = site()?;
    let path = r"C:\stopwait-scan";
    let permit = scan_permit();
    let (sender, jobs) = scan_queue();
    admit_scan(&permit, &sender, &command(1, path)?).map_err(|refused| refused.to_string())?;
    drop(sender);
    let stopping = Arc::new(AtomicBool::new(false));
    let worker = run_scan_worker(jobs, &made.env, steered, &stopping, MAX_ORDER_POLLS);
    let driver = async {
        let reached = entered(path).await;
        stopping.store(true, Ordering::SeqCst);
        reached
    };
    let (settled, reached) = tokio::join!(worker, driver);
    assert!(reached);
    assert_eq!(settled, 1);
    let record = only_record(&made)?;
    assert_eq!(text_at(&record, "/parameters/reason")?, WORD_FAILED, "{record}");
    Ok(())
}
