//! Live proof tool (Windows): `desktop_order prepare|grant|refuse <directory>` runs one `OpenDesktop` order with the production switch, keys, write and expiry.
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
mod live {
    use agent_channel::agent_app::{now_seconds, AgentFile};
    use agent_channel::blocking::spawn_named;
    use agent_channel::desktop_client::sign_message;
    use agent_channel::error::ChannelError;
    use agent_windows::agent_file::platform_openers;
    use agent_windows::desktop::{
        blocking_sleep, command_context_for, desktop_channel, judged_keys, settle_desktop_order, ClaimCall, DesktopChannel, DesktopEnv, DesktopJob,
        OpenOrder, EXPIRE_FN, WRITE_FN,
    };
    use agent_windows::desktop_handoff::HANDOFF_DIRECTORY;
    use agent_windows::session::sleep_pause;
    use core_audit::log::{append_declared, open_file_log};
    use secrecy::SecretString;
    use std::error::Error;
    use std::fs::File;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use sys_windows::types::{
        ActiveSession, ActiveSessionError, ConsentOutcome, ConsoleError, ServiceInfo, ServiceState, StartType, SysmonReadError,
    };

    pub const SESSION: &str = "0123456789abcdef0123456789abcdef";
    pub const TOKEN: &str = "lab-token-0123456789";
    pub const PASSWORD: &str = "00112233445566778899aabbccddeeff";
    pub const KEYS_TEXT: &str = "keys:\n  - id: desktop-1\n    class: routine\n    public_key: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n    not_before: 1\n    not_after: 4102444800\n";
    pub const ORDER_SECONDS: u32 = 600;
    pub const WINDOW_AHEAD: u64 = 60;
    pub const SERVICE_TYPE: u32 = 16;
    pub const CODE_GRANTED: u32 = 10;
    pub const CODE_REFUSED: u32 = 11;

    pub fn session() -> Result<ActiveSession, ActiveSessionError> {
        Ok(ActiveSession {
            session_id: 1,
            sid: "S-1-5-21-1-2-3-1001".to_owned(),
            account: "LAB\\user".to_owned(),
        })
    }

    pub fn service(_name: &str, _deadline: std::time::Duration) -> Result<ServiceInfo, SysmonReadError> {
        Ok(ServiceInfo {
            state: ServiceState::Running,
            start_type: StartType::Auto,
            service_type: SERVICE_TYPE,
            image_path: String::new(),
        })
    }

    pub fn launch_grant(_session: u32, _program: &str, _requester: &str, _minutes: u32, _wait: u32) -> Result<ConsentOutcome, ConsoleError> {
        Ok(ConsentOutcome::Ended(CODE_GRANTED))
    }

    pub fn launch_refuse(_session: u32, _program: &str, _requester: &str, _minutes: u32, _wait: u32) -> Result<ConsentOutcome, ConsoleError> {
        Ok(ConsentOutcome::Ended(CODE_REFUSED))
    }

    pub fn claim_fixed<'call>(_channel: &'call DesktopChannel, _call: &'call ClaimCall<'call>) -> agent_windows::types::ClaimFuture<'call> {
        Box::pin(async {
            Ok(agent_channel::model::DesktopGranted {
                device_token: SecretString::from(TOKEN.to_owned()),
                password: SecretString::from(PASSWORD.to_owned()),
            })
        })
    }

    pub fn claim_refused<'call>(_channel: &'call DesktopChannel, _call: &'call ClaimCall<'call>) -> agent_windows::types::ClaimFuture<'call> {
        Box::pin(async { Err(ChannelError::DesktopReply) })
    }

    pub fn agent_in(directory: &Path) -> AgentFile {
        AgentFile {
            server: "127.0.0.1:1".to_owned(),
            server_name: "localhost".to_owned(),
            relays: Vec::new(),
            certificate: directory.join("agent.crt"),
            key: directory.join("agent.key"),
            platform_ca: directory.join("ca.crt"),
            tenant: "lab".to_owned(),
            agent_id: "pc01".to_owned(),
            keys_file: directory.join("keys.yaml"),
            state_file: directory.join("state"),
            audit_file: directory.join("audit"),
            spool_file: directory.join("spool"),
            sequence_file: directory.join("sequence"),
            executed_file: directory.join("executed"),
        }
    }

    pub fn prepare(directory: &Path) -> Result<(), Box<dyn Error>> {
        let protected = sys_windows::service_native::create_protected_directory(directory).map_err(|error| format!("directory: {error}"))?;
        sys_windows::service_native::create_protected_directory(Path::new(HANDOFF_DIRECTORY))
            .map_err(|error| format!("handoff directory: {error}"))?;
        let authority_key = rcgen::KeyPair::generate()?;
        let mut authority_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        authority_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let authority = authority_params.self_signed(&authority_key)?;
        let issuer = rcgen::Issuer::new(authority_params, authority_key);
        let leaf_key = rcgen::KeyPair::generate()?;
        let mut leaf_params = rcgen::CertificateParams::new(vec!["agent.test".to_owned()])?;
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let leaf = leaf_params.signed_by(&leaf_key, &issuer)?;
        [
            ("agent.crt", leaf.pem()),
            ("agent.key", leaf_key.serialize_pem()),
            ("ca.crt", authority.pem()),
            ("keys.yaml", KEYS_TEXT.to_owned()),
            ("desktop.yaml", "enabled: true\n".to_owned()),
        ]
        .iter()
        .try_for_each(|(name, text)| -> Result<(), Box<dyn Error>> {
            let mut file = sys_windows::secret_file::create_new_secret(&protected, name).map_err(|error| format!("{name}: {error}"))?;
            file.write_all(text.as_bytes())?;
            Ok(())
        })
    }

    pub fn order() -> OpenOrder {
        OpenOrder {
            sequence: 1,
            key_id: "desktop-1".to_owned(),
            session_id: SESSION.to_owned(),
            requester: "alice@example.test".to_owned(),
            max_seconds: ORDER_SECONDS,
            expires_at: now_seconds() + WINDOW_AHEAD,
            replayed: false,
        }
    }

    pub fn run(directory: &Path, granted: bool) -> Result<(), Box<dyn Error>> {
        let agent = agent_in(directory);
        let audit: PathBuf = directory.join("audit.log");
        let log = Arc::new(open_file_log(&audit).map_err(|error| format!("audit: {error}"))?);
        let env = DesktopEnv {
            state_dir: directory.to_path_buf(),
            handoff_dir: PathBuf::from(HANDOFF_DIRECTORY),
            keys_file: agent.keys_file.clone(),
            audit: log,
            append: append_declared::<File>,
            context: command_context_for(&agent.tenant),
            open: platform_openers().trusted,
            service_read: service,
            read: session,
            recheck: session,
            launch: if granted { launch_grant } else { launch_refuse },
            program: String::new(),
            prompt_open: Arc::new(AtomicBool::new(false)),
            spawn: spawn_named,
            pause: sleep_pause,
            sleep: blocking_sleep,
            clock: now_seconds,
            fill: agent_command::sign::os_random,
            sign: sign_message,
            keys: judged_keys,
            channel: desktop_channel(&agent),
            claim: if granted { claim_fixed } else { claim_refused },
            write: WRITE_FN,
            expire: EXPIRE_FN,
        };
        let slot = Arc::new(AtomicBool::new(false));
        let guard = agent_windows::desktop::take_slot(&slot).ok_or("slot")?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
        runtime.block_on(settle_desktop_order(&env, DesktopJob { order: order(), guard }));
        writeln!(std::io::stdout(), "settled")?;
        Ok(())
    }
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    agent_windows::serve::install_logging()?;
    match arguments.as_slice() {
        [mode, directory] if mode == "prepare" => live::prepare(std::path::Path::new(directory)),
        [mode, directory] if mode == "grant" => live::run(std::path::Path::new(directory), true),
        [mode, directory] if mode == "refuse" => live::run(std::path::Path::new(directory), false),
        _ => Ok(writeln!(stdout(), "usage: desktop_order prepare|grant|refuse <directory>")?),
    }
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "desktop_order runs on Windows only")?;
    Ok(())
}
