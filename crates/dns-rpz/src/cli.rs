use crate::blocklist::{audit_issues, load_blocklists, open_list, CAPS};
use crate::error::RpzError;
use crate::model::{ReloadVerdict, Reloader, RoundOutcome, RunSummary};
use crate::policy::Policy;
use crate::run::generate_loaded;
use crate::select::compile_allow;
use crate::types::{BlocklistMemory, ClockFn, OpenFn};
use crate::unbound::reload_zone;
use core_config::reload::{current_config, reload, ReloadEngine};
use core_config::reload_cli::{write_outcome, QUIT_COMMAND};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::error;


/// Command results go to `report`.
pub struct Session<'a> {
    pub engine: &'a ReloadEngine<Policy>,
    pub clock: &'a ClockFn<'a>,
    pub open: &'a OpenFn<'a>,
    pub rejected: &'a AtomicU64,
    pub counter: &'a Path,
    pub output: &'a Path,
    pub reloader: &'a Reloader<'a>,
    pub blocklists: &'a mut BlocklistMemory,
    pub report: &'a mut dyn Write,
}


/// A failed run is reported and logged, it does not end the session.
pub fn run_generation(session: &mut Session) -> io::Result<()> {
    run_round(session).map(|_outcome| ())
}


/// One generation and zone reload, shared by the `run` command and the service loop; the outcome says which step failed.
pub fn run_round(session: &mut Session) -> io::Result<RoundOutcome> {
    run_round_with(session, &current_config(session.engine))
}


/// The round on one policy snapshot, so the zone check and the generation cannot see two policies.
pub fn run_round_with(session: &mut Session, policy: &Policy) -> io::Result<RoundOutcome> {
    let instant = (session.clock)();
    let result: Result<_, RpzError> = (session.open)(instant)
        .map_err(RpzError::from)
        .and_then(|(mut input, length)| {
            let allow = compile_allow(&policy.allowlist)?;
            let loaded = load_blocklists(policy, &allow, session.blocklists, &open_list, &CAPS);
            audit_issues(&loaded.issues, session.reloader.audit, session.reloader.context);
            generate_loaded(policy, &mut input, length, instant, session.counter, session.output, loaded)
        })
        .map(|summary| RunSummary {
            source_bad_rows: session.rejected.load(Ordering::Relaxed),
            ..summary
        });
    match result {
        Ok(summary) => {
            serde_json::to_writer(&mut *session.report, &summary)?;
            writeln!(session.report)?;
            match reload_zone(policy, session.reloader, summary.serial) {
                ReloadVerdict::Applied => Ok(RoundOutcome::Published),
                verdict => writeln!(session.report, "failed reload {verdict:?}").map(|()| RoundOutcome::ReloadFailed),
            }
        }
        Err(failure) => {
            error!(%failure, "zone generation failed");
            writeln!(session.report, "failed {failure}").map(|()| RoundOutcome::GenerationFailed)
        }
    }
}


/// `run` generates the zone from the current policy, `reload` reloads the policy file.
pub fn run_command(session: &mut Session, command: &str) -> io::Result<()> {
    match command.trim() {
        "run" => run_generation(session),
        "reload" => write_outcome(&reload(session.engine), &mut session.report),
        other => writeln!(session.report, "unknown command `{other}`"),
    }
}


/// Reads commands until `quit` or end of input.
pub fn run_session(session: &mut Session, input: &mut dyn BufRead) -> io::Result<()> {
    input
        .lines()
        .take_while(|line| line.as_ref().map_or(true, |text| text.trim() != QUIT_COMMAND))
        .try_for_each(|line| line.and_then(|command| run_command(session, &command)))
}
