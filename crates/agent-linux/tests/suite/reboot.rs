use crate::types::{LoggedSchedule, TestResult};
use agent_linux::error::SensorError;
use agent_linux::kill::read_capped;
use agent_linux::model::CommandSpec;
use agent_linux::reboot::{
    check_deadline, is_systemd, production_reboot_env, reboot_entry, reboot_minutes, run_shutdown, schedule, scheduled_matches, shutdown_spec,
    single_value, wall_seconds, RebootEnv, RebootTarget, MAX_PATCH_WINDOW_SECONDS, MAX_REBOOT_HORIZON_SECONDS, MAX_SCHEDULED_BYTES, NO_WALL_FLAG,
    SCHEDULED_PATH, SHUTDOWN_PATH, SYSTEMD_DIR, WALL_TEXT, WORD_BEFORE_ISSUE, WORD_CLOCK_INVALID, WORD_NOT_SCHEDULED, WORD_NOT_SYSTEMD,
    WORD_SHUTDOWN_FAILED, WORD_TOO_FAR,
};
use agent_linux::types::UpdateFuture;
use core_audit::model::Outcome;
use parking_lot::Mutex;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};


const NOW: u64 = 1_000_000;


const ISSUED: u64 = 999_990;


const HORIZON: u64 = 605_430;


const MINUTE: u64 = 60;


const THREE_MINUTES: u64 = 3;


const MICROS: u64 = 1_000_000;


const ALMOST_MINUTE: u64 = 59;


const BIG_SKEW: u64 = 500;


const FIVE: u64 = 5;


const SEVEN: u64 = 7;


const EXPECTED: u64 = 1_060_000;


const NON_UTF8: [u8; 2] = [0xff, 0xfe];


const LATE: u64 = 2;


const TWO_CALLS: usize = 2;


const TEN: u64 = 10;


const SEQUENCE_FOUR: u64 = 4;


const SEQUENCE_FIVE: u64 = 5;


const PRINTF_LIMIT: u64 = 16;


struct Rig {
    dir: TempDir,
    calls: Arc<Mutex<Vec<CommandSpec>>>,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir(dir.path().join("system"))?;
    Ok(Rig {
        dir,
        calls: Arc::new(Mutex::new(Vec::new())),
    })
}


fn scheduled_text(seconds: u64, mode: &str) -> String {
    format!("USEC={}\nWARN_WALL=1\nMODE={mode}\n", seconds * MICROS)
}


fn env_with(rig: &Rig, now: Option<u64>, written: Option<String>, fail: bool) -> RebootEnv {
    let calls = Arc::clone(&rig.calls);
    let scheduled = rig.dir.path().join("scheduled");
    let target = scheduled.clone();
    RebootEnv {
        now: Box::new(move || now),
        run: Box::new(move |spec: CommandSpec| -> UpdateFuture {
            calls.lock().push(spec);
            written.iter().for_each(|text| {
                fs::write(&target, text).inspect_err(|error| tracing::error!(%error, "test write")).ok();
            });
            Box::pin(async move {
                if fail {
                    Err(SensorError::Exit(Some(1)))
                } else {
                    Ok(Vec::new())
                }
            })
        }),
        read: read_capped,
        shutdown: SHUTDOWN_PATH.into(),
        systemd_dir: rig.dir.path().join("system"),
        scheduled,
    }
}


fn target(deadline: u64, prompt_user: bool) -> RebootTarget {
    RebootTarget {
        prompt_user,
        deadline,
        issued_at: ISSUED,
    }
}


fn arguments(spec: &CommandSpec) -> Vec<String> {
    spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect()
}


#[test]
fn the_horizon_is_pinned_to_the_command_and_patch_limits() -> TestResult {
    assert_eq!(MAX_PATCH_WINDOW_SECONDS, patch_rollout::limits::MAX_WINDOW_SECONDS);
    assert_eq!(
        MAX_REBOOT_HORIZON_SECONDS,
        agent_command::model::MAX_LIFETIME_SECONDS + patch_rollout::limits::MAX_WINDOW_SECONDS + agent_command::model::CLOCK_SKEW_SECONDS
    );
    assert_eq!(MAX_REBOOT_HORIZON_SECONDS, HORIZON);
    Ok(())
}


#[test]
fn the_deadline_is_judged_against_the_issue_time_and_the_horizon() -> TestResult {
    assert_eq!(check_deadline(ISSUED, ISSUED, NOW), Ok(()));
    assert_eq!(check_deadline(ISSUED, ISSUED - 1, NOW), Err(WORD_BEFORE_ISSUE));
    assert_eq!(check_deadline(ISSUED, NOW + HORIZON, NOW), Ok(()));
    assert_eq!(check_deadline(ISSUED, NOW + HORIZON + 1, NOW), Err(WORD_TOO_FAR));
    assert_eq!(check_deadline(0, u64::MAX, u64::MAX), Ok(()));
    Ok(())
}


#[test]
fn minutes_are_whole_and_at_least_one() -> TestResult {
    assert_eq!(reboot_minutes(NOW, NOW + THREE_MINUTES * MINUTE + ALMOST_MINUTE), THREE_MINUTES);
    assert_eq!(reboot_minutes(NOW, NOW + ALMOST_MINUTE), 1);
    assert_eq!(reboot_minutes(NOW, NOW), 1);
    assert_eq!(reboot_minutes(NOW, NOW - BIG_SKEW), 1);
    Ok(())
}


#[test]
fn the_command_holds_only_constants_and_numbers() -> TestResult {
    let quiet = shutdown_spec(Path::new(SHUTDOWN_PATH), FIVE, false);
    assert_eq!(arguments(&quiet), vec!["-r", "+5", NO_WALL_FLAG]);
    let loud = shutdown_spec(Path::new(SHUTDOWN_PATH), SEVEN, true);
    assert_eq!(arguments(&loud), vec!["-r".to_owned(), "+7".to_owned(), WALL_TEXT.to_owned()]);
    assert!(!WALL_TEXT.starts_with('-') && WALL_TEXT.is_ascii());
    assert_eq!(quiet.program, Path::new("/usr/sbin/shutdown"));
    assert_eq!(
        quiet.environment,
        Some(vec![
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("PATH".to_owned(), "/usr/sbin:/usr/bin:/sbin:/bin".to_owned())
        ])
    );
    assert_eq!(quiet.accepted_codes, vec![0]);
    Ok(())
}


#[test]
fn the_scheduled_file_must_say_reboot_once_and_a_near_time() -> TestResult {
    assert_eq!(single_value("A=1\nB=2\n", "B="), Some("2"));
    assert_eq!(single_value("B=1\nB=2\n", "B="), None);
    assert_eq!(single_value("A=1\n", "B="), None);
    let expected = EXPECTED;
    assert!(scheduled_matches(scheduled_text(expected, "reboot").as_bytes(), expected));
    assert!(scheduled_matches(scheduled_text(expected + MINUTE, "reboot").as_bytes(), expected));
    assert!(!scheduled_matches(scheduled_text(expected + MINUTE + 1, "reboot").as_bytes(), expected));
    assert!(!scheduled_matches(scheduled_text(expected - MINUTE - 1, "reboot").as_bytes(), expected));
    assert!(!scheduled_matches(scheduled_text(expected, "poweroff").as_bytes(), expected));
    assert!(!scheduled_matches(b"MODE=reboot\nUSEC=x\n", expected));
    assert!(!scheduled_matches(b"MODE=reboot\n", expected));
    assert!(!scheduled_matches(b"USEC=1\n", expected));
    assert!(!scheduled_matches(b"MODE=reboot\nMODE=reboot\nUSEC=1060000000000\n", expected));
    assert!(!scheduled_matches(&NON_UTF8, expected));
    Ok(())
}


#[tokio::test]
async fn a_good_reboot_runs_shutdown_once_and_reads_the_schedule_back() -> TestResult {
    let rig = rig()?;
    let deadline = NOW + THREE_MINUTES * MINUTE + FIVE;
    let written = scheduled_text(NOW + THREE_MINUTES * MINUTE, "reboot");
    let env = env_with(&rig, Some(NOW), Some(written), false);
    assert_eq!(schedule(&env, &target(deadline, true)).await, Ok(THREE_MINUTES));
    let calls = rig.calls.lock();
    assert_eq!(calls.len(), 1);
    let spec = calls.first().ok_or("call")?;
    assert_eq!(arguments(spec), vec!["-r".to_owned(), "+3".to_owned(), WALL_TEXT.to_owned()]);
    Ok(())
}


#[tokio::test]
async fn a_deadline_equal_to_the_issue_time_delivered_late_schedules_in_one_minute() -> TestResult {
    let rig = rig()?;
    let env = env_with(&rig, Some(ISSUED + LATE), Some(scheduled_text(ISSUED + LATE + MINUTE, "reboot")), false);
    assert_eq!(schedule(&env, &target(ISSUED, false)).await, Ok(1));
    let calls = rig.calls.lock();
    assert_eq!(
        calls.first().map(arguments),
        Some(vec!["-r".to_owned(), "+1".to_owned(), NO_WALL_FLAG.to_owned()])
    );
    Ok(())
}


#[tokio::test]
async fn two_reboots_in_a_row_each_run_one_shutdown_and_never_cancel() -> TestResult {
    let rig = rig()?;
    let env = env_with(&rig, Some(NOW), Some(scheduled_text(NOW + MINUTE, "reboot")), false);
    assert_eq!(schedule(&env, &target(NOW, false)).await, Ok(1));
    assert_eq!(schedule(&env, &target(NOW, false)).await, Ok(1));
    let calls = rig.calls.lock();
    assert_eq!(calls.len(), TWO_CALLS);
    assert!(calls.iter().all(|spec| !arguments(spec).iter().any(|argument| argument == "-c")));
    Ok(())
}


#[tokio::test]
async fn refusals_run_nothing() -> TestResult {
    let rig = rig()?;
    let dead_clock = env_with(&rig, None, None, false);
    assert_eq!(schedule(&dead_clock, &target(NOW, false)).await, Err(WORD_CLOCK_INVALID));
    let env = env_with(&rig, Some(NOW), None, false);
    assert_eq!(schedule(&env, &target(ISSUED - 1, false)).await, Err(WORD_BEFORE_ISSUE));
    assert_eq!(schedule(&env, &target(NOW + HORIZON + 1, false)).await, Err(WORD_TOO_FAR));
    assert!(rig.calls.lock().is_empty());
    Ok(())
}


#[tokio::test]
async fn a_host_without_a_real_systemd_directory_is_refused() -> TestResult {
    let rig = rig()?;
    let base = env_with(&rig, Some(NOW), None, false);
    let missing = RebootEnv {
        systemd_dir: rig.dir.path().join("absent"),
        ..env_with(&rig, Some(NOW), None, false)
    };
    assert_eq!(schedule(&missing, &target(NOW, false)).await, Err(WORD_NOT_SYSTEMD));
    let real = rig.dir.path().join("real");
    fs::create_dir(&real)?;
    let link = rig.dir.path().join("link");
    symlink(&real, &link)?;
    let linked = RebootEnv {
        systemd_dir: link.clone(),
        ..base
    };
    assert_eq!(schedule(&linked, &target(NOW, false)).await, Err(WORD_NOT_SYSTEMD));
    assert!(!is_systemd(&link) && is_systemd(&real) && !is_systemd(&rig.dir.path().join("nothing")));
    assert!(rig.calls.lock().is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_shutdown_is_named_and_not_read_back() -> TestResult {
    let rig = rig()?;
    let env = env_with(&rig, Some(NOW), Some(scheduled_text(NOW + MINUTE, "reboot")), true);
    assert_eq!(schedule(&env, &target(NOW, false)).await, Err(WORD_SHUTDOWN_FAILED));
    Ok(())
}


#[tokio::test]
async fn a_schedule_that_is_missing_wrong_or_oversized_is_not_scheduled() -> TestResult {
    let rig = rig()?;
    let none = env_with(&rig, Some(NOW), None, false);
    assert_eq!(schedule(&none, &target(NOW, false)).await, Err(WORD_NOT_SCHEDULED));
    let wrong_mode = env_with(&rig, Some(NOW), Some(scheduled_text(NOW + MINUTE, "poweroff")), false);
    assert_eq!(schedule(&wrong_mode, &target(NOW, false)).await, Err(WORD_NOT_SCHEDULED));
    let far = env_with(&rig, Some(NOW), Some(scheduled_text(NOW + TEN * MINUTE, "reboot")), false);
    assert_eq!(schedule(&far, &target(NOW, false)).await, Err(WORD_NOT_SCHEDULED));
    let big = format!("{}{}", scheduled_text(NOW + MINUTE, "reboot"), "X".repeat(MAX_SCHEDULED_BYTES));
    let oversized = env_with(&rig, Some(NOW), Some(big), false);
    assert_eq!(schedule(&oversized, &target(NOW, false)).await, Err(WORD_NOT_SCHEDULED));
    Ok(())
}


#[test]
fn the_audit_record_holds_fixed_words_and_the_minutes() -> TestResult {
    let done = reboot_entry("t1", SEQUENCE_FOUR, &Ok(THREE_MINUTES));
    assert_eq!(done.outcome, Outcome::Success);
    assert_eq!(done.action, "command.reboot");
    assert_eq!(done.justification.as_deref(), Some("3"));
    assert_eq!(done.parameters.get("result").map(String::as_str), Some("scheduled"));
    assert_eq!(done.parameters.get("reason"), None);
    let refused = reboot_entry("t1", SEQUENCE_FIVE, &Err(WORD_NOT_SCHEDULED));
    assert_eq!(refused.outcome, Outcome::Failure);
    assert_eq!(refused.justification, None);
    assert_eq!(refused.parameters.get("reason").map(String::as_str), Some("not_scheduled"));
    assert_eq!(refused.request_id, "command-reboot-5");
    Ok(())
}


#[tokio::test]
async fn the_production_pieces_are_the_constants_and_the_runner_is_bounded() -> TestResult {
    let env = production_reboot_env();
    assert_eq!(env.shutdown, Path::new(SHUTDOWN_PATH));
    assert_eq!(env.systemd_dir, Path::new(SYSTEMD_DIR));
    assert_eq!(env.scheduled, Path::new(SCHEDULED_PATH));
    assert!((env.now)().is_some() && wall_seconds().is_some());
    let spec = CommandSpec {
        program: "/usr/bin/printf".into(),
        arguments: vec![OsString::from("ok")],
        environment: None,
        accepted_codes: vec![0],
        max_output: PRINTF_LIMIT,
    };
    assert_eq!(run_shutdown(spec).await?, b"ok".to_vec());
    Ok(())
}


fn logged_schedule(env: &RebootEnv) -> LoggedSchedule {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let mut outcome = None;
    let logs = crate::support::captured_logs(|| outcome = Some(runtime.block_on(schedule(env, &target(NOW, false)))))?;
    Ok((outcome.ok_or("schedule did not run")?, logs))
}


#[test]
fn a_fifo_at_the_schedule_path_is_not_scheduled_and_logs_a_fixed_category() -> TestResult {
    let rig = rig()?;
    let env = env_with(&rig, Some(NOW), None, false);
    assert!(std::process::Command::new("mkfifo").arg(&env.scheduled).status()?.success());
    let (result, logs) = logged_schedule(&env)?;
    assert_eq!(result, Err(WORD_NOT_SCHEDULED));
    assert!(logs.contains("schedule read failed"));
    assert!(logs.contains("category=invalid input parameter"));
    assert!(!logs.contains(rig.dir.path().to_string_lossy().as_ref()));
    Ok(())
}


#[test]
fn an_oversized_schedule_logs_the_cap_and_no_content() -> TestResult {
    let rig = rig()?;
    let big = format!("{}{}", scheduled_text(NOW + MINUTE, "reboot"), "SECRETMARKER".repeat(MAX_SCHEDULED_BYTES));
    let env = env_with(&rig, Some(NOW), Some(big), false);
    let (result, logs) = logged_schedule(&env)?;
    assert_eq!(result, Err(WORD_NOT_SCHEDULED));
    assert!(logs.contains("schedule over the cap"));
    assert!(!logs.contains("SECRETMARKER"));
    Ok(())
}
