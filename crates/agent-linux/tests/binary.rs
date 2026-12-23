#![cfg(unix)]
use agent_linux::error::{ServeError, SourceError};
use agent_linux::model::{EndReason, Totals, AUTHORISED_STOP_EXIT, UPDATE_RESTART_EXIT};
use agent_linux::serve::{exit_code, main_exit, parse_args, sleep_pause};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::LazyLock;
use std::time::Duration;
use tempfile::tempdir;


const WAIT_ATTEMPTS: u32 = 6_000;


const WAIT_STEP: Duration = Duration::from_millis(10);


const ESCAPE: u8 = 0x1b;


static TRACE_ANCHOR: LazyLock<bool> = LazyLock::new(|| {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(io::sink)
        .finish();
    tracing::subscriber::set_global_default(subscriber).is_ok()
});


struct Failing;


impl Write for Failing {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn write_files(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let root = dir.display();
    fs::write(
        dir.join("agent.yaml"),
        format!(
            "server: 127.0.0.1:1\nserver_name: server\ncertificate: {root}/absent.pem\nkey: {root}/absent.key\nplatform_ca: {root}/absent-ca.pem\ntenant: t1\nagent_id: a1\nkeys_file: {root}/keys\nstate_file: {root}/state\naudit_file: {root}/agent-audit\nspool_file: {root}/spool\nsequence_file: {root}/sequence\nexecuted_file: {root}/executed\n"
        ),
    )?;
    fs::write(dir.join("process-cred"), "true")?;
    let config = dir.join("linux.yaml");
    fs::write(
        &config,
        format!(
            "agent_file: {root}/agent.yaml\nexport_path: {root}/export.json\ncursor_file: {root}/cursor\naudit_file: {root}/linux-audit\ncredentials_path: {root}/process-cred\n"
        ),
    )?;
    Ok(config)
}


#[test]
fn one_argument_is_the_settings_path() -> Result<(), Box<dyn std::error::Error>> {
    let args = ["linux.yaml".to_string()];
    assert_eq!(parse_args(&args)?, PathBuf::from("linux.yaml"));
    assert!(matches!(parse_args(&[]), Err(ServeError::Usage)));
    assert!(matches!(parse_args(&["a".to_string(), "b".to_string()]), Err(ServeError::Usage)));
    Ok(())
}


#[test]
fn the_exit_code_follows_the_result_and_the_writes() -> Result<(), Box<dyn std::error::Error>> {
    assert!(*TRACE_ANCHOR);
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(exit_code(Ok(Totals::default()), &mut out, &mut err), ExitCode::SUCCESS);
    assert!(String::from_utf8(out)?.contains("Totals"));
    let mut quiet = Vec::new();
    let failed = exit_code(Err(ServeError::Run(SourceError::Settings("bad".to_string()))), &mut quiet, &mut err);
    assert_eq!(failed, ExitCode::FAILURE);
    assert!(String::from_utf8(err)?.starts_with("ostyr-agent-linux: "));
    assert!(quiet.is_empty());
    assert_eq!(exit_code(Ok(Totals::default()), &mut Failing, &mut Failing), ExitCode::FAILURE);
    assert_eq!(exit_code(Err(ServeError::Usage), &mut Failing, &mut Failing), ExitCode::FAILURE);
    Ok(())
}


#[test]
fn an_update_restart_exits_with_its_own_status_whatever_the_writes() -> Result<(), Box<dyn std::error::Error>> {
    assert!(*TRACE_ANCHOR);
    let restarting = Totals {
        end: EndReason::Update,
        ..Totals::default()
    };
    assert_eq!(
        exit_code(Ok(restarting), &mut Vec::new(), &mut Vec::new()),
        ExitCode::from(UPDATE_RESTART_EXIT)
    );
    assert_eq!(exit_code(Ok(restarting), &mut Failing, &mut Failing), ExitCode::from(UPDATE_RESTART_EXIT));
    [AUTHORISED_STOP_EXIT, 0, 1]
        .iter()
        .for_each(|other| assert_ne!(UPDATE_RESTART_EXIT, *other));
    Ok(())
}


#[test]
fn an_authorised_end_always_exits_with_the_authorised_status_whatever_the_writes() -> Result<(), Box<dyn std::error::Error>> {
    assert!(*TRACE_ANCHOR);
    let authorised = Totals {
        end: EndReason::Stop,
        ..Totals::default()
    };
    let mut out = Vec::new();
    assert_eq!(exit_code(Ok(authorised), &mut out, &mut Vec::new()), ExitCode::from(AUTHORISED_STOP_EXIT));
    assert!(String::from_utf8(out)?.contains("end: Stop"));
    assert_eq!(
        exit_code(Ok(authorised), &mut Failing, &mut Failing),
        ExitCode::from(AUTHORISED_STOP_EXIT)
    );
    assert_ne!(ExitCode::from(AUTHORISED_STOP_EXIT), ExitCode::FAILURE);
    Ok(())
}


#[test]
fn the_binary_refuses_a_missing_or_invalid_settings_file() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let none = Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux")).output()?;
    assert_eq!(none.status.code(), Some(1));
    assert!(String::from_utf8(none.stderr)?.contains("usage: ostyr-agent-linux <config.yaml>"));
    let absent = Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux"))
        .arg(dir.path().join("absent.yaml"))
        .output()?;
    assert_eq!(absent.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(absent.stderr)?
            .lines()
            .filter(|line| line.starts_with("ostyr-agent-linux: "))
            .count(),
        1
    );
    let invalid = dir.path().join("invalid.yaml");
    fs::write(&invalid, "not: [valid")?;
    let output = Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux")).arg(&invalid).output()?;
    assert_eq!(output.status.code(), Some(1));
    Ok(())
}


#[test]
fn the_binary_runs_the_rollback_check_mode_and_exits_zero_whatever_it_finds() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = dir.path().join("state");
    fs::create_dir_all(state.join("update"))?;
    let quiet = Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux"))
        .args(["rollback-check"])
        .arg(&state)
        .arg("timer")
        .output()?;
    assert_eq!(quiet.status.code(), Some(0));
    assert!(quiet.stderr.is_empty());
    fs::write(state.join("update").join("pending"), "garbage\n")?;
    let refused = Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux"))
        .args(["rollback-check"])
        .arg(&state)
        .arg("start")
        .output()?;
    assert_eq!(refused.status.code(), Some(0));
    let lines: Vec<String> = String::from_utf8(refused.stderr)?
        .lines()
        .filter(|line| line.starts_with("ostyr-agent-linux: "))
        .map(str::to_owned)
        .collect();
    assert_eq!(lines, vec!["ostyr-agent-linux: rollback-check: refused (state_unreadable)".to_owned()]);
    let usage = Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux"))
        .args(["rollback-check"])
        .arg(&state)
        .arg("later")
        .output()?;
    assert_eq!(usage.status.code(), Some(1));
    assert!(String::from_utf8(usage.stderr)?.contains("usage: ostyr-agent-linux"));
    Ok(())
}


#[test]
fn the_binary_serves_until_sigterm_and_ends_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let child = Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux"))
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let spool = dir.path().join("spool");
    let announced = (0..WAIT_ATTEMPTS).any(|_| {
        std::thread::sleep(WAIT_STEP);
        fs::read_to_string(&spool).is_ok_and(|text| text.contains("agent.capabilities"))
    });
    assert!(announced);
    assert!(Command::new("kill").args(["-TERM", &child.id().to_string()]).status()?.success());
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)?.contains("Totals"));
    Ok(())
}


struct KillOnDrop(Child);


impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let ended = self.0.kill().and_then(|()| self.0.wait());
        tracing::debug!(?ended, "agent under test ended");
    }
}


#[test]
fn the_binary_never_writes_a_colour_code() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let shown = dir.path().join("stderr");
    let mut agent = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_ostyr-agent-linux"))
            .arg(&config)
            .env_remove("NO_COLOR")
            .stdout(Stdio::null())
            .stderr(fs::File::create(&shown)?)
            .spawn()?,
    );
    let started = (0..WAIT_ATTEMPTS).any(|_| {
        std::thread::sleep(WAIT_STEP);
        fs::read_to_string(&shown).is_ok_and(|text| text.contains("agent started"))
    });
    assert!(started);
    assert!(Command::new("kill").args(["-TERM", &agent.0.id().to_string()]).status()?.success());
    assert!(agent.0.wait()?.success());
    let bytes = fs::read(&shown)?;
    assert!(String::from_utf8_lossy(&bytes).contains(" INFO agent_linux::app: agent started"));
    assert!(!bytes.contains(&ESCAPE));
    Ok(())
}


#[tokio::test]
async fn the_production_pause_sleeps_and_main_exit_logs_with_an_interested_subscriber() -> Result<(), Box<dyn std::error::Error>> {
    assert!(*TRACE_ANCHOR);
    sleep_pause(Duration::ZERO).await;
    assert_eq!(main_exit(Vec::new()).await, ExitCode::FAILURE);
    Ok(())
}
