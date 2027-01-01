use agent_windows::model::{PollEnv, RunRequest, LOCK_ATTEMPTS, MAX_EVENTS_PER_POLL, WEVTUTIL_PATH};
use agent_windows::round::{run_winget_step, RoundState};
use agent_windows::run::run_process;
use agent_windows::serve::production_winget;
use agent_windows::settings::{Settings, MIN_SPOOL_BYTES};
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use std::env;
use std::error::Error;
use std::io::Write;
use std::path::Path;
use time::OffsetDateTime;


const USAGE: &str = "usage: software_proof <state dir> <spool>";


const LINE_LIMIT: usize = 524_288;


fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args().skip(1);
    let state = arguments.next().ok_or(USAGE)?;
    let spool = arguments.next().ok_or(USAGE)?;
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| run_process(request, sink);
    let mut seen = SeenIds::new();
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: Path::new(&state),
        spool: Path::new(&spool),
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes: MIN_SPOOL_BYTES.saturating_mul(MAX_EVENTS_PER_POLL.into()),
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: OffsetDateTime::now_utc,
    };
    let mut round = RoundState {
        winget: Some(production_winget()),
        ..RoundState::default()
    };
    let ran = run_winget_step(&mut env, &mut round, &Settings::default())?;
    writeln!(std::io::stdout(), "ran={ran}")?;
    Ok(())
}
