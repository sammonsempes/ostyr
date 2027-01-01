use crate::probes::process_is_running;
use crate::types::TestResult;
use std::process::{Child, Command, Stdio};
use sys_windows::process_judge::{MAX_PROCESSES, NIL_BOOT_ID};
use sys_windows::process_native::{process_identity, process_list, terminate_judged};
use sys_windows::types::{ExpectedProcess, KillOutcome};


const PING: &str = "C:\\Windows\\System32\\PING.EXE";


const SYSTEM_PID: u32 = 4;


const POLL_ATTEMPTS: u32 = 300;


const POLL_MILLIS: u64 = 100;


struct Victim(Child);


impl Drop for Victim {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!(%error, "victim already gone");
        }
        if let Err(error) = self.0.wait() {
            tracing::warn!(%error, "victim not reaped");
        }
    }
}


fn start_victim() -> Result<Victim, Box<dyn std::error::Error>> {
    let child = Command::new(PING)
        .args(["-t", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(Victim(child))
}


fn expected_of(pid: u32) -> Result<ExpectedProcess, Box<dyn std::error::Error>> {
    let identity = process_identity(pid).map_err(|outcome| format!("{outcome:?}"))?;
    Ok(ExpectedProcess {
        start_millis: identity.creation_millis,
        boot_id: NIL_BOOT_ID.to_string(),
    })
}


#[test]
fn a_matching_process_is_killed_and_the_wait_saw_it_end() -> TestResult {
    let victim = start_victim()?;
    let pid = victim.0.id();
    let expected = expected_of(pid)?;
    assert_eq!(terminate_judged(pid, &expected), KillOutcome::Killed);
    assert!(!process_is_running(pid));
    assert_eq!(terminate_judged(pid, &expected), KillOutcome::GoneBefore);
    Ok(())
}


#[test]
fn a_stale_creation_time_leaves_the_process_alive() -> TestResult {
    let victim = start_victim()?;
    let pid = victim.0.id();
    let mut expected = expected_of(pid)?;
    expected.start_millis += 1;
    assert_eq!(terminate_judged(pid, &expected), KillOutcome::ProcessChanged);
    assert!(process_is_running(pid));
    Ok(())
}


#[test]
fn a_linux_boot_id_is_refused_before_any_open() -> TestResult {
    let victim = start_victim()?;
    let pid = victim.0.id();
    let mut expected = expected_of(pid)?;
    expected.boot_id = "3f1c2a7e-9d4b-4c55-8a10-5b6e7f8091a2".to_string();
    assert_eq!(terminate_judged(pid, &expected), KillOutcome::WrongPlatformIdentity);
    assert!(process_is_running(pid));
    Ok(())
}


#[test]
fn a_pid_with_low_bits_set_does_not_reach_its_neighbour() -> TestResult {
    let victim = start_victim()?;
    let pid = victim.0.id();
    let expected = expected_of(pid)?;
    assert_eq!(terminate_judged(pid + 1, &expected), KillOutcome::InvalidPid);
    assert_eq!(terminate_judged(0, &expected), KillOutcome::ProtectedPid);
    assert_eq!(terminate_judged(SYSTEM_PID, &expected), KillOutcome::ProtectedPid);
    assert!(process_is_running(pid));
    Ok(())
}


#[test]
fn the_agent_process_is_refused() -> TestResult {
    let pid = std::process::id();
    let expected = expected_of(pid)?;
    assert_eq!(terminate_judged(pid, &expected), KillOutcome::AgentProcess);
    assert!(process_is_running(pid));
    Ok(())
}


#[test]
fn a_critical_system_process_is_never_killed() -> TestResult {
    let list = process_list()?;
    let csrss = list
        .entries
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case("csrss.exe"))
        .ok_or("no csrss in the list")?;
    let expected = ExpectedProcess {
        start_millis: csrss.creation_millis.unwrap_or(0),
        boot_id: NIL_BOOT_ID.to_string(),
    };
    let outcome = terminate_judged(csrss.pid, &expected);
    assert!(
        matches!(
            outcome,
            KillOutcome::AccessDenied | KillOutcome::CriticalProcess | KillOutcome::CriticalImage | KillOutcome::ProcessChanged
        ),
        "{outcome:?}"
    );
    assert!(process_is_running(csrss.pid));
    Ok(())
}


#[test]
fn the_list_holds_the_victim_with_its_identity_and_is_bounded() -> TestResult {
    let victim = start_victim()?;
    let pid = victim.0.id();
    let identity = process_identity(pid).map_err(|outcome| format!("{outcome:?}"))?;
    let list = process_list()?;
    let row = list.entries.iter().find(|entry| entry.pid == pid).ok_or("victim missing")?;
    assert_eq!(row.creation_millis, Some(identity.creation_millis));
    assert!(row.name.eq_ignore_ascii_case("ping.exe"));
    assert!(row.image.as_deref().is_some_and(|image| image.to_ascii_lowercase().ends_with("ping.exe")));
    assert!(list.entries.len() <= MAX_PROCESSES);
    assert!(list.unreadable <= list.entries.len());
    Ok(())
}


#[test]
fn an_exited_process_is_gone_before_or_unknown() -> TestResult {
    let mut victim = start_victim()?;
    let pid = victim.0.id();
    let expected = expected_of(pid)?;
    victim.0.kill()?;
    victim.0.wait()?;
    let polled = (0..POLL_ATTEMPTS).find(|_| {
        std::thread::sleep(std::time::Duration::from_millis(POLL_MILLIS));
        !process_is_running(pid)
    });
    assert!(polled.is_some());
    let outcome = terminate_judged(pid, &expected);
    assert!(matches!(outcome, KillOutcome::NoSuchProcess | KillOutcome::GoneBefore), "{outcome:?}");
    Ok(())
}
