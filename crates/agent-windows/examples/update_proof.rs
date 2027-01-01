use std::error::Error;


#[cfg(windows)]
mod proof {
    use agent_channel::agent_app::AgentFile;
    use agent_channel::model::{Executors, Staged};
    use agent_channel::spool_dirs::SpoolDirs;
    use agent_command::model::{Action, Command, KeyClass};
    use agent_windows::install::{hex_text, DATA_DIRECTORY, SPOOL_FILE, STATE_DIRECTORY};
    use agent_windows::service::{service_run, stop_budget, ServiceConfig, PRODUCTION, SERVICE_NAME};
    use agent_windows::session::SessionConfig;
    use agent_windows::update_stage::StageEnv;
    use serde_json::json;
    use std::error::Error;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use sys_windows::service_plan::executable_digest;
    use sys_windows::types::{ServiceControl, StopReason};

    const SEED: [u8; 32] = [1; 32];
    const PUBLIC_KEY: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";
    const FAR_FUTURE: u64 = u64::MAX / 2;
    const NONCE_BYTES: usize = 16;

    fn feed_dir() -> PathBuf {
        Path::new(DATA_DIRECTORY).join("feed")
    }

    fn pki_dir() -> PathBuf {
        Path::new(DATA_DIRECTORY).join("pki")
    }

    pub fn keys_text() -> String {
        format!("keys:\n  - id: release-1\n    public_key: {PUBLIC_KEY}\n    not_before: 0\n    not_after: {FAR_FUTURE}\n    revoked: false\n")
    }

    pub fn prepare_lab_site() -> Result<(), Box<dyn Error>> {
        let pki = pki_dir();
        [pki.clone(), feed_dir()]
            .iter()
            .try_for_each(|directory| sys_windows::service_native::create_protected_directory(directory).map(|_held| ()))?;
        let names = ["agent.pem", "agent.key", "platform-ca.pem", "keys.yaml"];
        names.iter().try_for_each(|name| fs::write(pki.join(name), ""))?;
        let state = Path::new(STATE_DIRECTORY);
        let quoted = |path: &Path| format!("{:?}", path.display().to_string());
        let text = format!(
            "server: 192.0.2.1:8443\nserver_name: ostyr.example\ncertificate: {}\nkey: {}\nplatform_ca: {}\ntenant: lab\nagent_id: pc01\nkeys_file: {}\n\
             state_file: {}\naudit_file: {}\nspool_file: {}\nsequence_file: {}\nexecuted_file: {}\n",
            quoted(&pki.join("agent.pem")),
            quoted(&pki.join("agent.key")),
            quoted(&pki.join("platform-ca.pem")),
            quoted(&pki.join("keys.yaml")),
            quoted(&state.join("command.state")),
            quoted(&state.join("channel-audit.log")),
            quoted(Path::new(SPOOL_FILE)),
            quoted(&state.join("spool.sequence")),
            quoted(&state.join("executed.log")),
        );
        fs::write(state.join("agent.yaml"), text)?;
        fs::write(state.join("settings.yaml"), "audit_file: audit-log\n")?;
        fs::write(state.join("command.state"), "")?;
        Ok(())
    }

    fn update_command() -> Result<Command, Box<dyn Error>> {
        let content = fs::read(feed_dir().join("new.exe"))?;
        let version = fs::read_to_string(feed_dir().join("version.txt"))?.trim().to_owned();
        let sha256 = hex_text(&executable_digest(&content));
        let size = u64::try_from(content.len())?;
        let release_signature = agent_command::release::sign_release(&SEED, "windows", &version, &sha256, size)?;
        Ok(Command {
            key_id: "k".to_owned(),
            key_class: KeyClass::Sensitive,
            agent_id: "pc01".to_owned(),
            tenant: "lab".to_owned(),
            issued_at: 1,
            expires_at: FAR_FUTURE,
            sequence: 1,
            nonce: [0; NONCE_BYTES],
            action: Action::Update {
                version,
                sha256,
                size,
                release_signature,
            },
        })
    }

    fn feed_once<'a>(
        agent: &'a AgentFile,
        dirs: &'a SpoolDirs,
        executors: &'a Executors<'a>,
        config: &'a SessionConfig,
    ) -> Pin<Box<dyn std::future::Future<Output = u64> + 'a>> {
        let sent = executors
            .update
            .ok_or_else(|| "no update executor".to_owned())
            .and_then(|update| update(update_command().map_err(|error| error.to_string())?).map_err(|refused| refused.to_string()));
        Box::pin(async move {
            match sent {
                Ok(()) => tracing::info!("the lab update order was handed to the production executor"),
                Err(error) => tracing::error!(%error, "the lab update order was not handed over"),
            }
            agent_windows::session::boxed_cycles(agent, dirs, executors, config).await
        })
    }

    fn copy_from_feed(sha256: &str, size: u64, directory: &Path) -> Result<Staged, agent_channel::error::FetchError> {
        let target = directory.join(format!("{sha256}.exe"));
        fs::copy(feed_dir().join("new.exe"), &target).map_err(|_error| agent_channel::error::FetchError::Connect)?;
        Ok(Staged {
            path: target,
            sha256: sha256.to_owned(),
            size,
        })
    }

    fn feed_stage(stage: &mut StageEnv) {
        stage.fetch = Box::new(|_runtime, sha256, size, directory| copy_from_feed(sha256, size, directory));
    }

    fn service_body_with_feed(mut control: ServiceControl) -> u32 {
        let (_unused, receiver) = std::sync::mpsc::channel::<StopReason>();
        let stops = std::mem::replace(&mut control.stops, receiver);
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let running = || sys_windows::service_native::report_running(&control).map_err(agent_windows::serve::ServeError::Service);
        let stopping = || sys_windows::service_native::report_stopping(&control).map_err(agent_windows::serve::ServeError::Service);
        let config = ServiceConfig {
            stage: feed_stage,
            session: SessionConfig {
                cycles: feed_once,
                ..PRODUCTION.session
            },
            ..PRODUCTION
        };
        service_run(
            &arguments,
            stops,
            &agent_windows::serve::Hooks {
                running: &running,
                stopping: &stopping,
            },
            &config,
        )
    }

    pub fn serve_with_feed() -> Result<(), Box<dyn Error>> {
        sys_windows::service_native::run_service(SERVICE_NAME, service_body_with_feed, stop_budget())?;
        Ok(())
    }

    pub fn print_install_facts() -> Result<(), Box<dyn Error>> {
        let program = Path::new(agent_windows::install::PROGRAM_DIRECTORY);
        let mut out = std::io::stdout();
        let digest = |path: PathBuf| {
            fs::read(path)
                .map(|bytes| hex_text(&executable_digest(&bytes)))
                .unwrap_or_else(|error| format!("{:?}", error.kind()))
        };
        writeln!(out, "current  {}", digest(program.join("ostyr-agent-windows.exe")))?;
        writeln!(out, "previous {}", digest(program.join("ostyr-agent-windows.previous.exe")))?;
        writeln!(out, "temp     {}", program.join(".ostyr-agent-windows.update").exists())?;
        let update = Path::new(STATE_DIRECTORY).join("update");
        writeln!(out, "marker   {}", json!(fs::read_to_string(update.join("pending")).ok()))?;
        writeln!(out, "highest  {}", json!(fs::read_to_string(update.join("highest")).ok()))?;
        Ok(())
    }
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use std::io::Write;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keys"] => write!(std::io::stdout(), "{}", proof::keys_text())?,
        ["prepare"] => proof::prepare_lab_site()?,
        ["read"] => proof::print_install_facts()?,
        ["install"] => agent_windows::install::run_install_mode(None)?,
        ["install", keys] => agent_windows::install::run_install_mode(Some(std::path::Path::new(keys)))?,
        ["service", ..] => proof::serve_with_feed()?,
        _ => Err("usage: update_proof keys | prepare | read | install [keys-file] | service <state> <spool>")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    Err("update_proof runs on Windows only".into())
}
