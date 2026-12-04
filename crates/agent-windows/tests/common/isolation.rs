use agent_channel::agent_app::AgentFile;
use agent_channel::relay::endpoint_addresses;
use agent_channel::spool_dirs::accept_any_entries;
use agent_windows::isolation::IsolationEnv;
use core_config::parse::parse_document;
use std::path::Path;
use sys_windows::isolation_types::{IsolationError, IsolationPlan, IsolationStatus, Verdict};


pub const LISTED_SERVER: &str = "192.0.2.1:8443";


pub fn applied(_plan: &IsolationPlan) -> Result<(), IsolationError> {
    Ok(())
}


pub fn isolated(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Ok(IsolationStatus {
        verdict: Verdict::Isolated,
        findings: Vec::new(),
    })
}


/// The agent file of a state directory with the given server text in place of the default loopback one.
pub fn agent_with(state: &Path, server: &str) -> Result<AgentFile, Box<dyn std::error::Error>> {
    let quoted = |name: &str| format!("{:?}", state.join(name).display().to_string());
    let text = format!(
        "server: {server}\nserver_name: ostyr.example\ncertificate: {0}\nkey: {0}\nplatform_ca: {0}\ntenant: lab\nagent_id: pc01\n\
         keys_file: {0}\nstate_file: {1}\naudit_file: {2}\nspool_file: {3}\nsequence_file: {4}\nexecuted_file: {5}\n",
        quoted("pki"),
        quoted("command.state"),
        quoted("channel-audit.log"),
        quoted("spool"),
        quoted("spool.sequence"),
        quoted("executed.log"),
    );
    Ok(parse_document::<AgentFile>(&text, "agent.yaml")?)
}


/// An isolation environment on a listed server, both WFP calls succeeding and every entry judged good.
pub fn isolation_env(state: &Path) -> Result<IsolationEnv, Box<dyn std::error::Error>> {
    let agent = agent_with(state, LISTED_SERVER)?;
    let channel = endpoint_addresses(&agent)?;
    Ok(IsolationEnv {
        agent,
        channel,
        judge: accept_any_entries,
        isolate: applied,
        status: isolated,
    })
}
