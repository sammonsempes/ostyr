use std::fs;
use std::path::Path;


pub const PKI_FILES: [&str; 4] = ["agent.pem", "agent.key", "platform-ca.pem", "keys.yaml"];


/// A good agent file for a state directory and a spool path: every fixed file at its const name, the four trusted files under `<root>/pki`.
pub fn agent_text(state: &Path, spool: &Path) -> String {
    let pki = state.parent().unwrap_or(state).join("pki");
    let quoted = |path: &Path| format!("{:?}", path.display().to_string());
    format!(
        "server: 127.0.0.1:8443\nserver_name: ostyr.example\ncertificate: {}\nkey: {}\nplatform_ca: {}\ntenant: lab\nagent_id: pc01\n\
         keys_file: {}\nstate_file: {}\naudit_file: {}\nspool_file: {}\nsequence_file: {}\nexecuted_file: {}\n",
        quoted(&pki.join("agent.pem")),
        quoted(&pki.join("agent.key")),
        quoted(&pki.join("platform-ca.pem")),
        quoted(&pki.join("keys.yaml")),
        quoted(&state.join("command.state")),
        quoted(&state.join("channel-audit.log")),
        quoted(spool),
        quoted(&state.join("spool.sequence")),
        quoted(&state.join("executed.log")),
    )
}


/// Writes `agent.yaml` into the state directory and the four trusted files beside it.
pub fn install_agent_file(state: &Path, spool: &Path) -> std::io::Result<()> {
    let pki = state.parent().unwrap_or(state).join("pki");
    fs::create_dir_all(&pki)?;
    PKI_FILES.iter().try_for_each(|name| fs::write(pki.join(name), ""))?;
    fs::write(state.join("agent.yaml"), agent_text(state, spool))
}
