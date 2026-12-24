use crate::deploy::{json_lines, machine, order, outcomes, records, state_text, text_at, Machine, PACKAGE, VERSION};
use crate::deploy_machine::{calls, make_fifo, AUDIT, EVENTS, STATE};
use crate::support::{captured_logs_at, scoped_logging, slot_freed, LEN_TWO};
use crate::types::TestResult;
use agent_channel::model::CommandKind;
use agent_channel::outcome::kind_word;
use agent_command::model::KeyClass;
use agent_linux::deploy_interrupted::settle_interrupted;
use agent_linux::deploy_slot::{claim_slot, settle_deploy, DeployEnv};
use agent_linux::deploy_state::{create_deploy_state, DeployState, DEPLOY_BAD_FILE, MAX_DEPLOY_STATE_BYTES};
use agent_linux::model::OutcomeTicket;
use core_audit::error::AuditError;
use serde_json::json;
use std::error::Error;
use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;


const LINE: &str = "7 sensitive 1700000000 tree 2.1.1-2 1.8.0-1\n";


const CUT_SEQUENCE: u64 = 7;


const CUT_ISSUED_AT: u64 = 1_700_000_000;


const NEXT_SEQUENCE: u64 = 8;


const PRIVATE_MODE: u32 = 0o600;


const GROUP_WRITABLE: u32 = 0o620;


const HANG_GUARD: Duration = Duration::from_secs(60);


fn plant_state(machine: &Machine, text: &[u8]) -> std::io::Result<()> {
    let path = machine.dir.path().join(STATE);
    fs::write(&path, text)?;
    fs::set_permissions(&path, Permissions::from_mode(PRIVATE_MODE))
}


/// Every settled outcome as the platform reads it.
fn commands(machine: &Machine) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    Ok(json_lines(&machine.dir.path().join(EVENTS))?
        .iter()
        .filter_map(|line| line.pointer("/agent/command").cloned())
        .collect())
}


fn cut_line() -> serde_json::Value {
    json!({
        "kind": "deploy_package", "key_class": "sensitive", "sequence": CUT_SEQUENCE, "issued_at": CUT_ISSUED_AT, "reason": "interrupted"
    })
}


/// The environment with a note, at each record, of whether the file and the line are there.
fn noting(env: DeployEnv, root: &Path) -> DeployEnv {
    let inner = Arc::clone(&env.audit);
    let seen_root = root.to_path_buf();
    DeployEnv {
        audit: Arc::new(move |entry| {
            let seen = format!("file={} line={}\n", seen_root.join(STATE).exists(), seen_root.join(EVENTS).exists());
            fs::write(seen_root.join("seen"), seen).map_err(|_| AuditError::LogPoisoned)?;
            inner(entry)
        }),
        ..env
    }
}


#[tokio::test]
async fn a_run_the_end_of_the_agent_cut_is_reported_once_and_nothing_is_run() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env: plain } = machine()?;
    let env = noting(plain, dir.path());
    let machine = Machine { dir, env };
    let state = DeployState {
        sequence: CUT_SEQUENCE,
        issued_at: CUT_ISSUED_AT,
        package: PACKAGE.to_owned(),
        version: VERSION.to_owned(),
        previous: Some("1.8.0-1".to_owned()),
    };
    assert_eq!(create_deploy_state(&machine.env.state, &state, &AtomicBool::new(false)), Ok(()));
    settle_interrupted(&machine.env).await;
    settle_interrupted(&machine.env).await;
    assert_eq!(commands(&machine)?, [cut_line()]);
    assert_eq!(outcomes(&machine)?, ["failure interrupted"]);
    let rows = json_lines(&machine.dir.path().join(AUDIT))?;
    assert_eq!(rows.len(), 1);
    let row = rows.first().ok_or("no record")?;
    assert_eq!(text_at(row, "/action"), "command.deploy.interrupted");
    assert_eq!(text_at(row, "/target"), "sequence 7");
    assert_eq!(text_at(row, "/outcome"), "failure");
    assert_eq!(text_at(row, "/request_id"), "command-deploy_package-7");
    assert_eq!(text_at(row, "/justification"), "package=tree previous=1.8.0-1");
    assert_eq!(text_at(row, "/parameters/version"), VERSION);
    assert_eq!(text_at(row, "/parameters/reason"), "interrupted");
    assert_eq!(fs::read_to_string(machine.dir.path().join("seen"))?, "file=true line=false\n");
    assert_eq!(state_text(&machine), None);
    assert!(!machine.dir.path().join(DEPLOY_BAD_FILE).exists());
    assert!(calls(machine.dir.path()).is_empty());
    assert!(!machine.env.slot.0.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test]
async fn a_start_without_a_state_file_says_nothing() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    settle_interrupted(&machine.env).await;
    assert!(commands(&machine)?.is_empty() && records(&machine)?.is_empty());
    assert!(!machine.dir.path().join(DEPLOY_BAD_FILE).exists());
    Ok(())
}


/// What a malformed but private file leaves: its record, its lines, and its text under the other name.
async fn settles_malformed(text: &[u8]) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let machine = machine()?;
    let root = machine.dir.path();
    fs::write(root.join(DEPLOY_BAD_FILE), "an earlier one")?;
    plant_state(&machine, text)?;
    settle_interrupted(&machine.env).await;
    assert_eq!(records(&machine)?, ["command.deploy.interrupted failed state_corrupt"]);
    assert_eq!(state_text(&machine), None);
    assert_eq!(fs::read(root.join(DEPLOY_BAD_FILE))?, text);
    let rows = json_lines(&root.join(AUDIT))?;
    let lines = commands(&machine)?;
    let (target, request) = if lines.is_empty() {
        ("deploy-state", "command-deploy-state")
    } else {
        ("sequence 7", "command-deploy_package-7")
    };
    assert!(rows
        .iter()
        .all(|row| text_at(row, "/target") == target && text_at(row, "/request_id") == request && text_at(row, "/outcome") == "failure"));
    Ok(lines)
}


#[tokio::test]
async fn a_malformed_line_is_answered_only_when_its_order_can_still_be_named() -> TestResult {
    let _logging = scoped_logging();
    for named in [
        "7 sensitive 1700000000 Tree 2.1.1-2 1.8.0-1\n",
        "7 sensitive 1700000000 tree latest 1.8.0-1\n",
        "7 sensitive 1700000000 tree 2.1.1-2 $(id)\n",
        "7 sensitive 1700000000 tree 2.1.1-2\n",
        "7 sensitive 1700000000 ",
    ] {
        assert_eq!(settles_malformed(named.as_bytes()).await?, [cut_line()], "{named}");
    }
    assert_eq!(settles_malformed(b"7 sensitive 1700000000 \xff\xfe\n").await?, [cut_line()]);
    for unnamed in [
        "",
        "7",
        "7 sensitive 1700000000",
        "7 sensitive 17000",
        "x sensitive 1700000000 tree 2.1.1-2 1.8.0-1\n",
        "07 sensitive 1700000000 tree 2.1.1-2 1.8.0-1\n",
        "+7 sensitive 1700000000 tree 2.1.1-2 1.8.0-1\n",
        "18446744073709551616 sensitive 1700000000 tree 2.1.1-2 1.8.0-1\n",
        "7 routine 1700000000 tree 2.1.1-2 1.8.0-1\n",
        "7 sensitive 01700000000 tree 2.1.1-2 1.8.0-1\n",
        "7 sensitive soon tree 2.1.1-2 1.8.0-1\n",
        "7  sensitive 1700000000 tree 2.1.1-2 1.8.0-1\n",
    ] {
        assert!(settles_malformed(unnamed.as_bytes()).await?.is_empty(), "{unnamed}");
    }
    Ok(())
}


/// Puts something that is not the agent's own file under the state name.
fn plant_foreign(root: &Path, shape: &str) -> Result<(), Box<dyn Error>> {
    let state = root.join(STATE);
    let other = root.join("other-file");
    fs::write(&other, LINE)?;
    fs::set_permissions(&other, Permissions::from_mode(PRIVATE_MODE))?;
    match shape {
        "symlink" => symlink(&other, &state)?,
        "dangling" => symlink(root.join("nowhere"), &state)?,
        "hard link" => fs::hard_link(&other, &state)?,
        "fifo" => make_fifo(&state)?,
        "directory" => fs::create_dir(&state)?,
        "group writable" => {
            fs::write(&state, LINE)?;
            fs::set_permissions(&state, Permissions::from_mode(GROUP_WRITABLE))?;
        }
        _ => {
            fs::write(&state, format!("{LINE}{}", " ".repeat(MAX_DEPLOY_STATE_BYTES)))?;
            fs::set_permissions(&state, Permissions::from_mode(PRIVATE_MODE))?;
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_file_the_agent_did_not_write_names_no_order_and_is_set_aside() -> TestResult {
    let _logging = scoped_logging();
    for shape in ["symlink", "dangling", "hard link", "fifo", "directory", "group writable", "oversized"] {
        let machine = machine()?;
        let root = machine.dir.path();
        plant_foreign(root, shape)?;
        let before = fs::symlink_metadata(root.join(STATE))?.file_type();
        settle_interrupted(&machine.env).await;
        assert!(commands(&machine)?.is_empty(), "{shape}");
        assert_eq!(records(&machine)?, ["command.deploy.interrupted failed state_corrupt"], "{shape}");
        assert!(fs::symlink_metadata(root.join(STATE)).is_err(), "{shape}");
        assert_eq!(fs::symlink_metadata(root.join(DEPLOY_BAD_FILE))?.file_type(), before, "{shape}");
        assert_eq!(fs::read_to_string(root.join("other-file"))?, LINE);
        settle_interrupted(&machine.env).await;
        assert_eq!(records(&machine)?.len(), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_record_or_a_name_that_fails_is_logged_and_the_rest_goes_on() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env } = machine()?;
    let machine = Machine {
        dir,
        env: DeployEnv {
            audit: Arc::new(|_entry| Err(AuditError::LogPoisoned)),
            ..env
        },
    };
    plant_state(&machine, LINE.as_bytes())?;
    settle_interrupted(&machine.env).await;
    assert_eq!(commands(&machine)?, [cut_line()]);
    assert_eq!(state_text(&machine), None);
    Ok(())
}


#[test]
fn a_name_that_cannot_be_freed_is_logged() -> TestResult {
    let machine = machine()?;
    fs::create_dir(machine.dir.path().join(DEPLOY_BAD_FILE))?;
    plant_state(&machine, b"garbage")?;
    let logs = captured_logs_at(tracing::Level::INFO, || {
        agent_linux::deploy_state::set_aside_deploy_state(&machine.env.state);
    })?;
    assert!(logs.contains("deploy state not set aside"));
    assert_eq!(state_text(&machine).as_deref(), Some("garbage"));
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
}


/// What the start logs when neither the line nor the end of the state file works: the order of the two is then seen.
fn logs_of_a_failing_start(text: &str) -> Result<String, Box<dyn Error>> {
    let Machine { dir, env: mut inner } = machine()?;
    Arc::get_mut(&mut inner.sink).ok_or("the sink is shared")?.spawn = refuse_thread;
    let state = dir.path().join(STATE);
    fs::create_dir(dir.path().join(DEPLOY_BAD_FILE))?;
    let audited = state.clone();
    let env = DeployEnv {
        audit: Arc::new(move |_entry| {
            if fs::read_to_string(&audited).is_ok_and(|known| known == LINE) {
                fs::remove_file(&audited)
                    .and_then(|()| fs::create_dir(&audited))
                    .map_err(|_| AuditError::LogPoisoned)?;
            }
            Err(AuditError::LogPoisoned)
        }),
        ..inner
    };
    fs::write(&state, text)?;
    fs::set_permissions(&state, Permissions::from_mode(PRIVATE_MODE))?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    captured_logs_at(tracing::Level::INFO, || runtime.block_on(settle_interrupted(&env)))
}


#[test]
fn the_state_file_ends_only_after_the_line_was_tried() -> TestResult {
    for (text, ended) in [
        (LINE, "deploy state not deleted"),
        ("7 sensitive 1700000000 Tree\n", "deploy state not set aside"),
    ] {
        let logs = logs_of_a_failing_start(text)?;
        let line = logs.find("command outcome line not written").ok_or("no line was tried")?;
        let end = logs.find(ended).ok_or("the file was not ended")?;
        assert!(line < end, "{logs}");
    }
    Ok(())
}


#[tokio::test]
async fn a_slot_already_held_leaves_the_file_for_its_holder() -> TestResult {
    let _logging = scoped_logging();
    let machine = machine()?;
    plant_state(&machine, LINE.as_bytes())?;
    let guard = claim_slot(&machine.env.slot).ok_or("the slot was taken")?;
    settle_interrupted(&machine.env).await;
    assert_eq!(state_text(&machine).as_deref(), Some(LINE));
    assert!(records(&machine)?.is_empty());
    assert!(machine.env.slot.0.load(Ordering::SeqCst));
    drop(guard);
    Ok(())
}


/// The environment whose interrupted record says it is there, then waits: the scan is then held inside its work.
fn held_scan(env: DeployEnv, entered: Sender<()>, release: Receiver<()>) -> DeployEnv {
    let inner = Arc::clone(&env.audit);
    let gate = Mutex::new(release);
    DeployEnv {
        audit: Arc::new(move |entry| {
            if entry.action == "command.deploy.interrupted" {
                entered.send(()).map_err(|_| AuditError::LogPoisoned)?;
                let held = gate.lock().map_err(|_| AuditError::LogPoisoned)?;
                held.recv_timeout(HANG_GUARD).map_err(|_| AuditError::LogPoisoned)?;
            }
            inner(entry)
        }),
        ..env
    }
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deploy_order_during_the_scan_is_busy() -> TestResult {
    let _logging = scoped_logging();
    let Machine { dir, env } = machine()?;
    let (enter, entered) = channel();
    let (leave, release) = channel();
    let held = Arc::new(held_scan(env, enter, release));
    let state = dir.path().join(STATE);
    fs::write(&state, LINE)?;
    fs::set_permissions(&state, Permissions::from_mode(PRIVATE_MODE))?;
    let scanned = Arc::clone(&held);
    let scan = tokio::spawn(async move { settle_interrupted(&scanned).await });
    entered.recv_timeout(HANG_GUARD)?;
    let ticket = OutcomeTicket {
        sink: &held.sink,
        command: CommandKind::DeployPackage,
        kind: kind_word(CommandKind::DeployPackage),
        key_class: KeyClass::Sensitive,
        sequence: NEXT_SEQUENCE,
        issued_at: CUT_ISSUED_AT,
    };
    let next = agent_linux::deploy_slot::DeployOrder {
        sequence: NEXT_SEQUENCE,
        ..order()
    };
    settle_deploy(&held, next, &ticket).await;
    leave.send(())?;
    scan.await?;
    assert!(slot_freed(&held.slot.0));
    let ended = Machine { dir, env: unshared(held)? };
    assert_eq!(outcomes(&ended)?, ["failure busy", "failure interrupted"]);
    assert_eq!(records(&ended)?.len(), LEN_TWO);
    assert!(calls(ended.dir.path()).is_empty());
    assert_eq!(state_text(&ended), None);
    Ok(())
}


fn unshared(env: Arc<DeployEnv>) -> Result<DeployEnv, Box<dyn Error>> {
    Arc::into_inner(env).ok_or_else(|| "the environment is still shared".into())
}
