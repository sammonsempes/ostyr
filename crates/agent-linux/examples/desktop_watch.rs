//! Usage: `desktop_watch <uid> <requester> <max seconds> <audit file>`. Runs the production session watch of `desktop_indicator` against the real `/proc`, with the real boot clock and notifications, as a claim reply would start it. Linux only.
#[cfg(target_os = "linux")]
use agent_channel::agent_app::now_seconds;
#[cfg(target_os = "linux")]
use agent_channel::app::shared_log_audit;
#[cfg(target_os = "linux")]
use agent_channel::blocking::spawn_named;
#[cfg(target_os = "linux")]
use agent_channel::desktop_client::sign_message;
#[cfg(target_os = "linux")]
use agent_channel::types::PauseFn;
#[cfg(target_os = "linux")]
use agent_command::sign::os_random;
#[cfg(target_os = "linux")]
use agent_linux::desktop::{claim_over_channel, DesktopEnv, OpenOrder, PRODUCTION_HANDOFF};
#[cfg(target_os = "linux")]
use agent_linux::desktop_consent::{run_prompt_command, system_random};
#[cfg(target_os = "linux")]
use agent_linux::desktop_indicator::{baseline_of, boottime_seconds, observe, watch_session, Handoff, IndicatorEnv, CGROUP_PROCS, PROC_ROOT};
#[cfg(target_os = "linux")]
use agent_linux::sensor::run_update_command;
#[cfg(target_os = "linux")]
use core_audit::log::open_file_log;
#[cfg(target_os = "linux")]
use parking_lot::Mutex;
#[cfg(target_os = "linux")]
use std::error::Error;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::Arc;


#[cfg(target_os = "linux")]
const USAGE: &str = "usage: desktop_watch <uid> <requester> <max seconds> <audit file>";


#[cfg(target_os = "linux")]
const REQUESTER_POSITION: usize = 2;


#[cfg(target_os = "linux")]
const SECONDS_POSITION: usize = 3;


#[cfg(target_os = "linux")]
const AUDIT_POSITION: usize = 4;


#[cfg(target_os = "linux")]
const SESSION: &str = "0123456789abcdef0123456789abcdef";


#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let arguments: Vec<String> = std::env::args().collect();
    let word = |position: usize| arguments.get(position).map(String::as_str).ok_or(USAGE);
    let uid: u32 = word(1)?.parse()?;
    let max_seconds: u32 = word(SECONDS_POSITION)?.parse()?;
    let log = Arc::new(open_file_log(&PathBuf::from(word(AUDIT_POSITION)?))?);
    let pause: Box<PauseFn> = Box::new(|wait| Box::pin(tokio::time::sleep(wait)));
    let env = DesktopEnv {
        tenant: "lab".to_owned(),
        audit: shared_log_audit(&log),
        switch: Arc::new(|| true),
        run: run_update_command,
        recheck: run_update_command,
        prompt: run_prompt_command,
        draw: system_random,
        channel: None,
        keys_file: PathBuf::from("/nonexistent"),
        root: PathBuf::from("/nonexistent"),
        spawn: spawn_named,
        clock: &now_seconds,
        pause: &*pause,
        fill: os_random,
        sign: sign_message,
        claim: claim_over_channel,
        handoff: PRODUCTION_HANDOFF,
        indicator: IndicatorEnv {
            proc_root: PathBuf::from(PROC_ROOT),
            cgroup_procs: PathBuf::from(CGROUP_PROCS),
            clock: &boottime_seconds,
            pause: &*pause,
        },
        seen: Mutex::default(),
    };
    let order = OpenOrder {
        sequence: 1,
        key_id: "lab".to_owned(),
        session_id: SESSION.to_owned(),
        requester: word(REQUESTER_POSITION)?.to_owned(),
        max_seconds,
        expires_at: 0,
    };
    let handoff = Handoff {
        claimed_at: boottime_seconds(),
        baseline: baseline_of(observe(&PathBuf::from(PROC_ROOT), &PathBuf::from(CGROUP_PROCS), uid)),
    };
    watch_session(&env, &order, uid, &handoff, max_seconds, None).await;
    Ok(())
}


#[cfg(not(target_os = "linux"))]
fn main() {}
