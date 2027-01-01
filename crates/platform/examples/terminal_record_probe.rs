//! Usage: `terminal_record_probe <module.yaml>`: the production routes, the claim responder and `GET /terminal/probe?<session>`, which joins and records with no ticket, in one process. Stdin lines: `proof <tenant> <user> <request_id>`, `load <first> <sessions>`, `stop`. Lab proofs only.
#[cfg(unix)]
mod body {
    use alerts::backend::lease;
    use alerts::settings::{open_pg_engine_from, DEFAULT_TENANT};
    use axum::extract::ws::WebSocketUpgrade;
    use axum::http::{StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use core_api::config::DEFAULT_LOG_LEVEL;
    use core_api::logging::reloadable_dispatch;
    use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
    use core_api::model::{Requirement, Rule};
    use core_api::server::{new_listener, run_loaded};
    use core_api::types::SharedListener;
    use core_config::load::load_module;
    use core_pg::migrate::migrate_plan;
    use platform::commands::{commands_files_of, open_commands};
    use platform::merge::{migration_plan, module_parts, modules_of, start_only_keys, Runtimes, Selected, ACTOR};
    use platform::model::Module;
    use platform::permits::{module_semaphores, start_permits};
    use platform::serve::{keep_live, start_log_bridge};
    use platform::shell_claim::start_shell_claims_when_open;
    use platform::shell_open::{open_shell_open, shell_open_files_of, ShellPath};
    use platform::terminal_caps::{join, new_table, reserve, session_sides, AgentSide, CapLimits, CapTable, LiveKey, QueuedItem, SessionTerms};
    use platform::terminal_record::{record_session, recorder_parts, RecorderParts};
    use platform::terminal_socket::{pump, terminal_channels, terminal_upgrade, PumpEnd, PumpEnds, Revocation, SessionSide};
    use platform::types::EndCause;
    use remote_shell::frames_model::AgentItem;
    use remote_shell::session::CloseReason;
    use std::error::Error;
    use std::io::{stderr, stdin, stdout, BufRead, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::runtime::Handle;
    use tokio::sync::{oneshot, watch};
    use tokio::time::interval;
    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    use zeroize::Zeroizing;


    const ROUTE: &str = "/terminal/probe";


    const LOAD_PER_TENANT: usize = 8;


    const LOAD_SECONDS: u64 = 600;


    const LOAD_PERIOD: Duration = Duration::from_millis(100);


    const LOAD_BYTES: usize = 1_024;


    const COMMANDS: u64 = 100_000;


    fn now_seconds() -> i64 {
        i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())).unwrap_or(0)
    }


    fn say(text: &str) {
        if let Err(error) = writeln!(stderr(), "{text}") {
            tracing::error!(%error, "stderr is gone");
        }
    }


    async fn recorded(parts: RecorderParts, joined: platform::terminal_caps::Joined, side: SessionSide) {
        let (session, began) = (joined.session.clone(), Instant::now());
        let outcome = record_session(parts, joined, side).await;
        let spent = began.elapsed().as_millis();
        match outcome {
            Ok(closed) => say(&format!(
                "recorded {session} {:?} row {:?} frames {} bytes {} proved {} detached {} refusal {:?} after {spent} ms",
                closed.reason,
                closed.row,
                closed.frames,
                closed.bytes,
                closed.final_hash.is_some(),
                closed.recorder_detached,
                closed.start_refusal
            )),
            Err(error) => say(&format!("not recorded {session}: {error} after {spent} ms")),
        }
    }


    /// Nobody checks the caller of a probe: the sender is kept to the end of the socket.
    fn never_revoked(word: oneshot::Receiver<&'static str>) -> Revocation {
        Revocation {
            word,
            cause: EndCause::default(),
            session: "probe".to_owned(),
        }
    }


    async fn attach(path: Arc<ShellPath>, tenant: String, uri: Uri, upgrade: WebSocketUpgrade) -> Response {
        let session = uri.query().unwrap_or("").to_owned();
        match join(&path.runtime.terminal, &tenant, &session) {
            Ok(joined) => terminal_upgrade(upgrade)
                .on_failed_upgrade(|_error| say("upgrade failed"))
                .on_upgrade(move |socket| async move {
                    let (_kept, word) = oneshot::channel();
                    let (ends, side) = terminal_channels();
                    tokio::spawn(recorded(recorder_parts(&path), joined, side));
                    let began = Instant::now();
                    let end = pump(socket, ends, never_revoked(word)).await;
                    say(&format!("pump {session} {end} after {} ms", began.elapsed().as_millis()));
                }),
            Err(refusal) => (StatusCode::CONFLICT, refusal.to_string()).into_response(),
        }
    }


    /// The bridge's part of a load session: output until the recorder ends it.
    async fn load_agent(agent: AgentSide) {
        let AgentSide {
            items,
            input: _input,
            mut agent_end,
            client_end,
        } = agent;
        let mut ticker = interval(LOAD_PERIOD);
        let mut told = None;
        let mut steps = 0;
        while told.is_none() && steps < COMMANDS {
            told = tokio::select! {
                reason = &mut agent_end => Some(reason.unwrap_or(CloseReason::ChannelDead)),
                _tick = ticker.tick() => {
                    let item = AgentItem::Data(Zeroizing::new(vec![b'x'; LOAD_BYTES]));
                    if items.try_send(QueuedItem { item, room: None }).is_err() {
                        tracing::debug!("a full load queue");
                    }
                    None
                }
            };
            steps += 1;
        }
        if client_end.send(told.unwrap_or(CloseReason::ChannelDead)).is_err() {
            tracing::debug!("the recorder is gone");
        }
    }


    /// The pump's part of a load session: reads the output until `stop`, then the client leaves.
    async fn load_pump(ends: PumpEnds, mut stop: watch::Receiver<bool>) {
        let PumpEnds {
            input,
            mut output,
            end: _end,
            pump_end,
            ..
        } = ends;
        let mut open = true;
        let mut steps = 0;
        while open && steps < COMMANDS {
            open = tokio::select! {
                changed = stop.changed() => { drop(changed); false }
                frame = output.recv() => frame.is_some(),
            };
            steps += 1;
        }
        if pump_end.send(PumpEnd::ClientClosed).is_err() {
            tracing::debug!("the recorder is gone");
        }
        drop(input);
    }


    /// Session `index` of the load: tenant `load<index / 8>`, id `index` in 32 hexadecimal digits; its row is made by the script.
    fn load_one(parts: &RecorderParts, table: &Arc<CapTable>, index: usize, stop: watch::Receiver<bool>) -> Result<(), Box<dyn Error>> {
        let (tenant, session) = (format!("load{}", index / LOAD_PER_TENANT), format!("{index:032x}"));
        let (agent, client) = session_sides();
        let key = LiveKey {
            tenant: tenant.clone(),
            subject: format!("user{index}"),
            session: session.clone(),
        };
        let terms = SessionTerms {
            max_seconds: LOAD_SECONDS,
            clock: Arc::new(|| u64::try_from(now_seconds()).unwrap_or(0)),
        };
        let slot = reserve(table, key, terms, client)?;
        let joined = join(table, &tenant, &session)?;
        let (ends, side) = terminal_channels();
        tokio::spawn(async move {
            load_agent(agent).await;
            drop(slot);
        });
        tokio::spawn(load_pump(ends, stop));
        tokio::spawn(recorded(parts.clone(), joined, side));
        Ok(())
    }


    fn proof(listener: &SharedListener, tenant: &str, user: &str, request_id: &str) -> Result<String, Box<dyn Error>> {
        let state = listener.state.get().cloned().ok_or("not serving yet")?;
        let key = (tenant.to_owned(), user.to_owned(), request_id.to_owned());
        let seeded = StepUpProof {
            request_id: request_id.to_owned(),
            tenant: tenant.to_owned(),
            subject: user.to_owned(),
            verified_at: now_seconds(),
        };
        store_proof(&mut lock_tables(&state), key, seeded, now_seconds())?;
        Ok(format!("seeded {tenant} {user} {request_id}"))
    }


    fn obey(line: &str, listener: &SharedListener, path: &ShellPath, stop: &watch::Sender<bool>) -> Result<String, Box<dyn Error>> {
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            ["proof", tenant, user, request_id] => proof(listener, tenant, user, request_id),
            ["load", first, sessions] => {
                let (parts, table) = (recorder_parts(path), new_table(CapLimits::default()));
                let begin: usize = first.parse()?;
                let mut indexes = begin..begin + sessions.parse::<usize>()?;
                indexes.try_for_each(|index| load_one(&parts, &table, index, stop.subscribe()))?;
                Ok(format!("loaded {sessions}"))
            }
            ["stop"] => {
                stop.send_replace(true);
                Ok("stopping".to_owned())
            }
            _other => Err("unknown line")?,
        }
    }


    /// Reads the orders of the script on its own thread, inside the runtime so that a load can start its tasks.
    fn feed(runtime: &Handle, listener: &SharedListener, path: &ShellPath) {
        let _entered = runtime.enter();
        let stop = watch::Sender::new(false);
        for line in stdin().lock().lines().map_while(Result::ok) {
            say(&obey(&line, listener, path, &stop).unwrap_or_else(|error| error.to_string()));
        }
    }


    pub async fn serve() -> Result<(), Box<dyn Error>> {
        let argument = std::env::args().nth(1).ok_or("usage: terminal_record_probe <module.yaml>")?;
        let file = Path::new(&argument);
        let loaded = load_module(file)?;
        let modules = modules_of(&loaded.settings)?;
        let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
        tracing::dispatcher::set_global_default(dispatch)?;
        start_log_bridge()?;
        let listener = new_listener();
        let tenant = loaded.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_owned());
        let (opened, _pg_file) = open_pg_engine_from(file, &loaded, listener.clone(), ACTOR)?;
        let engine = Arc::new(opened);
        let files = commands_files_of(&loaded.settings, &modules)?.ok_or("the commands module is not selected")?;
        let commands = open_commands(&files, file, &tenant, &loaded.name, &listener)?;
        let shell_files = shell_open_files_of(&loaded.settings, &modules)?.ok_or("no shell pair")?;
        let shell = open_shell_open(&shell_files, &commands, &tenant, &loaded.name, &listener)?;
        let _policy_live = keep_live(&shell.policy, &shell_files.policy)?;
        let held = lease(&engine, &start_permits()).await?;
        migrate_plan(&held.client, &migration_plan(&modules), held.deadline).await?;
        drop(held);
        let semaphores = module_semaphores(&modules);
        let permits = semaphores
            .iter()
            .find_map(|(module, permits)| (*module == Module::RemoteShell).then(|| Arc::clone(permits)))
            .ok_or("no permits")?;
        let _claims = start_shell_claims_when_open(&shell, &engine, &permits, listener.clone());
        let runtimes = Runtimes {
            commands: Some(&commands),
            shell_open: Some(&shell),
            ..Runtimes::default()
        };
        let (routes, mut access, documents) = module_parts(&modules, &engine, &semaphores, runtimes)?;
        let path = Arc::new(ShellPath {
            runtime: shell.clone(),
            engine: Arc::clone(&engine),
            permits,
        });
        let rule = Rule {
            requirement: Requirement::Session,
            sensitive: true,
        };
        access.insert(format!("GET {ROUTE}"), rule);
        let seat = Arc::clone(&path);
        let router = routes.route(ROUTE, get(move |uri, upgrade| attach(Arc::clone(&seat), tenant.clone(), uri, upgrade)));
        let (runtime, feeding) = (Handle::current(), listener.clone());
        std::thread::spawn(move || feed(&runtime, &feeding, &path));
        let pinned = start_only_keys(Selected {
            commands_selected: true,
            ..Selected::default()
        });
        Ok(run_loaded(file, loaded, (router, access, documents), &pinned, listener, Some(log), Vec::new()).await?)
    }


    pub async fn main_exit() -> std::io::Result<ExitCode> {
        match serve().await {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
        }
    }
}


#[cfg(unix)]
#[tokio::main]
async fn main() -> std::io::Result<std::process::ExitCode> {
    body::main_exit().await
}


#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
