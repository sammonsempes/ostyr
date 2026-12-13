#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_channel::agent_app::AgentFile;
use agent_channel::model::Executors;
use agent_channel::relay::HoldDown;
use agent_channel::spool_dirs::{accept_any_entries, open_spool_dirs_judged};
use agent_channel::types::PauseFuture;
use agent_windows::dispatch::AGENT_WINDOWS_VERSION;
use agent_windows::session::run_once;
use std::fs::File;
use std::path::Path;
use std::time::Duration;
use sys_windows::types::DirAclError;
use tempfile::tempdir;
use types::TestResult;


fn accept_acl(_directory: &File, _shown: &Path) -> Result<(), DirAclError> {
    Ok(())
}


fn instant_pause(_delay: Duration) -> PauseFuture {
    Box::pin(async {})
}


#[tokio::test]
async fn a_run_reads_the_keys_file_through_the_judge_and_refuses_one_in_a_user_directory() -> TestResult {
    let dir = tempdir()?;
    let at = |name: &str| dir.path().join(name);
    ["agent.pem", "agent.key", "platform-ca.pem", "keys.yaml"]
        .iter()
        .try_for_each(|name| std::fs::write(at(name), ""))?;
    let agent = AgentFile {
        server: "127.0.0.1:8443".to_owned(),
        server_name: "ostyr.example".to_owned(),
        relays: Vec::new(),
        certificate: at("agent.pem"),
        key: at("agent.key"),
        platform_ca: at("platform-ca.pem"),
        tenant: "lab".to_owned(),
        agent_id: "pc01".to_owned(),
        keys_file: at("keys.yaml"),
        state_file: at("command.state"),
        audit_file: at("channel-audit.log"),
        spool_file: at("spool"),
        sequence_file: at("spool.sequence"),
        executed_file: at("executed.log"),
    };
    let dirs = open_spool_dirs_judged(&agent, accept_acl, accept_any_entries)?;
    let failure = run_once(
        &agent,
        &dirs,
        &Executors {
            version: AGENT_WINDOWS_VERSION,
            ..Executors::default()
        },
        &instant_pause,
        &HoldDown::default(),
        &std::sync::Arc::default(),
    )
    .await
    .err()
    .ok_or("the run was accepted")?;
    assert!(failure.contains("keys.yaml") && failure.contains("not a trusted principal"), "{failure}");
    Ok(())
}
