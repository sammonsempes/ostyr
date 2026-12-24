use std::error::Error;


#[cfg(windows)]
mod proof {
    use agent_channel::agent_app::AgentFile;
    use agent_channel::model::Executors;
    use agent_channel::spool_dirs::SpoolDirs;
    use agent_command::model::{Action, Command, KeyClass, PackageManager, RELEASE_SIGNATURE_BYTES};
    use agent_windows::deploy::deploy_body;
    use agent_windows::deploy_run::{run_deploy_step, CaptureMode, DeployStep, DEPLOY_INSTALL_SECONDS, MUTATING_CAP_BYTES};
    use agent_windows::deploy_slot::{install_end, lock_winget, DeployEnd, DeployEnv, DeployOrder, DeployTrail};
    use agent_windows::deploy_words::{WORD_APPLY_FAILED, WORD_UNSUPPORTED};
    use agent_windows::error::DeployRunError;
    use agent_windows::install::DATA_DIRECTORY;
    use agent_windows::service::{service_run, stop_budget, ServiceConfig, PRODUCTION, SERVICE_NAME};
    use agent_windows::session::SessionConfig;
    use agent_windows::winget_find::locate_winget;
    use secrecy::ExposeSecret;
    use std::error::Error;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use sys_windows::types::{ServiceControl, StopReason};

    const FAR_FUTURE: u64 = u64::MAX / 2;
    const NONCE_BYTES: usize = 16;
    const MAX_HELD_LOOKS: u32 = 6_000;
    const CHUNK: usize = 65_536;
    const DIGEST_CHARS: usize = 64;

    fn feed(name: &str) -> PathBuf {
        PathBuf::from(DATA_DIRECTORY).join("feed").join(name)
    }

    fn feed_text(name: &str) -> String {
        fs::read_to_string(feed(name)).map_or_else(|error| format!("{:?}", error.kind()), |text| text.trim().to_owned())
    }

    fn command(sequence: u64, action: Action) -> Command {
        Command {
            key_id: "k".to_owned(),
            key_class: KeyClass::Sensitive,
            agent_id: "pc01".to_owned(),
            tenant: "lab".to_owned(),
            issued_at: 1,
            expires_at: FAR_FUTURE,
            sequence,
            nonce: [0; NONCE_BYTES],
            action,
        }
    }

    /// `<Id>[=<version>[=<service>[=<settle seconds>]]]`; `apt:` before the Id names the other manager.
    fn deploy_of(target: &str) -> Result<Action, String> {
        let mut parts = target.split('=');
        let named = parts.next().unwrap_or(target);
        let (manager, package) = named
            .strip_prefix("apt:")
            .map_or((PackageManager::Winget, named), |package| (PackageManager::Apt, package));
        let version = parts.next().unwrap_or("1.0").to_owned();
        let service = parts.next().filter(|service| !service.is_empty()).map(str::to_owned);
        let settle_seconds = parts.next().map_or(Ok(0), str::parse::<u32>).map_err(|error| error.to_string())?;
        Ok(Action::DeployPackage {
            manager,
            package: package.to_owned(),
            version,
            service,
            settle_seconds,
        })
    }

    /// No key signed it: an agent that takes it refuses it by its signature, an agent that runs a deployment says `busy` first.
    fn unsigned_update() -> Action {
        Action::Update {
            version: "9.9.9".to_owned(),
            sha256: "a".repeat(DIGEST_CHARS),
            size: 1,
            release_signature: [0; RELEASE_SIGNATURE_BYTES],
        }
    }

    fn hand_over(executors: &Executors<'_>, sequence: u64, word: &str) -> Result<(), String> {
        let (executor, action) = match word {
            "isolate" => (executors.isolate, Action::Isolate),
            "ping" => (executors.ping, Action::Ping),
            "update" => (executors.update, unsigned_update()),
            target => (executors.deploy, deploy_of(target)?),
        };
        let route = executor.ok_or("no executor")?;
        route(command(sequence, action)).map_err(|refused| refused.to_string())
    }

    fn feed_once<'a>(
        agent: &'a AgentFile,
        dirs: &'a SpoolDirs,
        executors: &'a Executors<'a>,
        config: &'a SessionConfig,
    ) -> Pin<Box<dyn std::future::Future<Output = u64> + 'a>> {
        let orders = feed_text("orders.txt");
        let sent: Vec<(String, Result<(), String>)> = orders
            .split_whitespace()
            .zip(1..)
            .map(|(word, sequence)| (word.to_owned(), hand_over(executors, sequence, word)))
            .collect();
        Box::pin(async move {
            sent.iter()
                .for_each(|(word, handed)| tracing::info!(word, ?handed, "lab order handed to the production executor"));
            agent_windows::session::boxed_cycles(agent, dirs, executors, config).await
        })
    }

    fn state_file(env: &DeployEnv) -> PathBuf {
        env.state_dir.join("deploy-state")
    }

    fn held(env: &DeployEnv) -> DeployEnd {
        let release = feed("release");
        let freed = (0..MAX_HELD_LOOKS).any(|_| {
            (env.pause)();
            release.exists() || env.stop.load(Ordering::SeqCst)
        });
        if freed && !env.stop.load(Ordering::SeqCst) {
            DeployEnd::Settled(Err(WORD_UNSUPPORTED))
        } else {
            DeployEnd::Stopped
        }
    }

    fn step_of_feed(env: &DeployEnv) -> Result<(), DeployEnd> {
        let failed = DeployEnd::Settled(Err(WORD_APPLY_FAILED));
        let found = locate_winget().map_err(|_error| failed)?;
        let arguments: Vec<String> = feed_text("arguments.txt").lines().map(str::to_owned).collect();
        let program = feed_text("program.txt");
        let step = DeployStep {
            program: if program == "winget" { &found.winget } else { &program },
            arguments: &arguments,
            vclibs_dir: &found.vclibs_dir,
            deadline_seconds: feed_text("deadline.txt").parse().unwrap_or(DEPLOY_INSTALL_SECONDS),
        };
        let ended = run_deploy_step(&step, CaptureMode::Mutating(MUTATING_CAP_BYTES), &env.stop);
        tracing::info!(end = %facts(&ended), "lab step ended");
        ended.map(|_result| ()).map_err(|error| install_end(&error).unwrap_or(failed))
    }

    fn installing(env: &DeployEnv) -> DeployEnd {
        let end = step_of_feed(env).map_or_else(|end| end, |()| DeployEnd::Settled(Ok(())));
        if end != DeployEnd::Stopped {
            if let Err(error) = fs::remove_file(state_file(env)) {
                tracing::warn!(%error, "lab state file not removed");
            }
        }
        end
    }

    fn lab_body(env: &DeployEnv, deploy: &DeployOrder, trail: &DeployTrail<'_>) -> DeployEnd {
        let mode = feed_text("body.txt");
        if mode == "production" {
            deploy_body(env, deploy, trail)
        } else {
            match (fs::write(state_file(env), "lab"), lock_winget(env)) {
                (Ok(()), Ok(_guard)) if mode == "held" => held(env),
                (Ok(()), Ok(_guard)) => installing(env),
                (Err(_error), _) => DeployEnd::Settled(Err(WORD_APPLY_FAILED)),
                (_, Err(end)) => end,
            }
        }
    }

    fn service_body_with_orders(mut control: ServiceControl) -> u32 {
        let (_unused, receiver) = std::sync::mpsc::channel::<StopReason>();
        let stops = std::mem::replace(&mut control.stops, receiver);
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let running = || sys_windows::service_native::report_running(&control).map_err(agent_windows::serve::ServeError::Service);
        let stopping = || sys_windows::service_native::report_stopping(&control).map_err(agent_windows::serve::ServeError::Service);
        let config = ServiceConfig {
            deploy: lab_body,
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

    pub fn serve_with_orders() -> Result<(), Box<dyn Error>> {
        sys_windows::service_native::run_service(SERVICE_NAME, service_body_with_orders, stop_budget())?;
        Ok(())
    }

    fn facts(ended: &Result<agent_windows::deploy_run::StepResult, DeployRunError>) -> String {
        match ended {
            Ok(result) => format!(
                "exit=0x{:08X} head={} dropped={} pipe_held={} tree_running={}",
                result.exit,
                result.head.expose_secret().len(),
                result.dropped,
                result.pipe_held,
                result.tree_running
            ),
            Err(error) => format!("{error:?}"),
        }
    }

    pub fn run_step(mode: &str, cap: &str, deadline: &str, rest: &[String]) -> Result<(), Box<dyn Error>> {
        let found = locate_winget()?;
        let (program, arguments) = rest.split_first().ok_or("no program")?;
        let capture = if mode == "probe" { CaptureMode::Probe } else { CaptureMode::Mutating };
        let step = DeployStep {
            program: if program == "winget" { &found.winget } else { program },
            arguments,
            vclibs_dir: &found.vclibs_dir,
            deadline_seconds: deadline.parse()?,
        };
        let started = std::time::Instant::now();
        let ended = run_deploy_step(&step, capture(cap.parse()?), &AtomicBool::new(false));
        writeln!(std::io::stdout(), "{} after {} ms", facts(&ended), started.elapsed().as_millis())?;
        Ok(())
    }

    pub fn emit_big(bytes: &str) -> Result<(), Box<dyn Error>> {
        let block = vec![b'x'; CHUNK];
        let rounds = bytes.parse::<usize>()? / CHUNK;
        let mut out = std::io::stdout().lock();
        (0..rounds).try_for_each(|_| out.write_all(&block))?;
        out.flush()?;
        Ok(())
    }

    pub fn emit_single_bytes(count: &str) -> Result<(), Box<dyn Error>> {
        let mut out = std::fs::File::from(std::os::windows::io::AsHandle::as_handle(&std::io::stdout()).try_clone_to_owned()?);
        (0..count.parse::<u64>()?).try_for_each(|_| out.write_all(b"."))?;
        Ok(())
    }

    pub fn hang(leaf: bool) -> Result<(), Box<dyn Error>> {
        if !leaf {
            std::process::Command::new(std::env::current_exe()?).arg("hang-leaf").spawn()?;
        }
        std::thread::sleep(std::time::Duration::from_secs(u64::from(MAX_HELD_LOOKS)));
        Ok(())
    }

    pub fn print_environment() -> Result<(), Box<dyn Error>> {
        let mut out = std::io::stdout();
        std::env::vars().try_for_each(|(name, value)| writeln!(out, "{name}={value}"))?;
        Ok(())
    }
}


/// The words of `run` before the program and its arguments.
#[cfg(windows)]
const RUN_WORDS: usize = 4;


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["install"] => agent_windows::install::run_install_mode(None)?,
        ["service", ..] => proof::serve_with_orders()?,
        ["run", mode, cap, deadline, ..] => proof::run_step(mode, cap, deadline, arguments.get(RUN_WORDS..).unwrap_or(&[]))?,
        ["emit-big", bytes] => proof::emit_big(bytes)?,
        ["emit-single", count] => proof::emit_single_bytes(count)?,
        ["hang"] => proof::hang(false)?,
        ["hang-leaf"] => proof::hang(true)?,
        ["environment"] => proof::print_environment()?,
        _ => Err("usage: deploy_proof install | service <state> <spool> | run probe|mutating <cap> <seconds> <program> [argument...] | emit-big <bytes> | emit-single <count> | hang | environment")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    Err("deploy_proof runs on Windows only".into())
}
