use crate::release::{applied_fake, empty_output, never_pause, parked, site, HANG_GUARD_SECONDS, MANY_CYCLES, MANY_ROUNDS};
use crate::session_support::Boxed;
use crate::types::TestResult;
use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::model::Executors;
use agent_channel::spool_dirs::{accept_any_entries, SpoolDirs};
use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
use agent_windows::serve::{keep_stage, start_with_isolation, ServeError, NO_HOOKS};
use agent_windows::session::SessionConfig;
use std::fs;
use std::time::Duration;
use tempfile::tempdir;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const POLL_ATTEMPTS: u32 = 2_000;


const POLL_MILLIS: u64 = 10;


const ORDERS: usize = 2;


const ORDER_SECONDS: u32 = 600;


const SECOND: u64 = 2;


fn command_for(sequence: u64) -> Command {
    Command {
        key_id: "desktop-1".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "pc01".to_owned(),
        tenant: "lab".to_owned(),
        issued_at: 0,
        expires_at: u64::MAX,
        sequence,
        nonce: [0; NONCE_LENGTH],
        action: Action::OpenDesktop {
            session_id: SESSION.to_owned(),
            requester: "alice@example.test".to_owned(),
            max_seconds: ORDER_SECONDS,
        },
    }
}


fn desktop_results(agent: &AgentFile) -> Vec<String> {
    agent
        .state_file
        .parent()
        .map(|directory| directory.join("audit-log"))
        .and_then(|path| fs::read_to_string(path).ok())
        .map_or_else(Vec::new, |text| {
            text.lines()
                .filter(|line| line.contains("\"action\":\"desktop.open\""))
                .map(|line| {
                    line.split("\"result\":\"")
                        .nth(1)
                        .and_then(|rest| rest.split('"').next())
                        .map_or_else(String::new, str::to_owned)
                })
                .collect()
        })
}


fn ordering_session<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        let first = executors.desktop.map(|executor| executor(command_for(1)));
        let mut attempts = 0;
        while desktop_results(agent).is_empty() && attempts < POLL_ATTEMPTS {
            attempts += 1;
            tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
        }
        let second = executors.desktop.map(|executor| executor(command_for(SECOND)));
        while desktop_results(agent).len() < ORDERS && attempts < POLL_ATTEMPTS {
            attempts += 1;
            tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
        }
        let verdict = first == Some(Ok(())) && second == Some(Ok(())) && desktop_results(agent) == ["disabled", "replayed"];
        agent
            .state_file
            .parent()
            .map(|directory| fs::write(directory.join("verdict"), if verdict { "yes" } else { "no" }))
            .map_or(0, |written| u64::from(written.is_ok()))
    })
}


#[test]
fn an_open_desktop_order_reaches_the_production_worker_through_the_entry_point() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    fs::write(made.state.join("desktop.yaml"), "enabled: false\n")?;
    let config = SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles: ordering_session,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (Box::pin(std::future::pending()), &NO_HOOKS, None, config, None),
                (
                    applied_fake,
                    crate::isolation_common::listed_isolated,
                    crate::isolation_common::ranged,
                    spawn_named,
                    keep_stage,
                    agent_windows::metrics_system::no_metrics,
                    agent_windows::deploy_slot::unsupported_body,
                ),
            ),
        )
        .await
    };
    let result = runtime.block_on(guarded).map_err(|_| "hang guard: the start did not end")?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    assert_eq!(fs::read_to_string(made.state.join("verdict"))?, "yes");
    Ok(())
}
