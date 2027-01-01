use agent_windows::metrics_round::run_metrics_step;
use agent_windows::model::{PollEnv, RunRequest, LOCK_ATTEMPTS, MAX_EVENTS_PER_POLL, WEVTUTIL_PATH};
use agent_windows::run::run_process;
use agent_windows::serve::production_round;
use agent_windows::settings::{MetricsSettings, Settings, MIN_SPOOL_BYTES};
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use std::env;
use std::error::Error;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;
use time::OffsetDateTime;


const USAGE: &str = "usage: metrics_proof <state dir> <spool> <rounds> <mounts, e.g. cd>";


const LINE_LIMIT: usize = 524_288;


const ROUND_PAUSE_SECONDS: u64 = 3;


fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args().skip(1);
    let state = arguments.next().ok_or(USAGE)?;
    let spool = arguments.next().ok_or(USAGE)?;
    let rounds: u32 = arguments.next().ok_or(USAGE)?.parse()?;
    let mounts: Vec<String> = arguments.next().ok_or(USAGE)?.chars().map(String::from).collect();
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
        max_spool_bytes: MIN_SPOOL_BYTES,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: OffsetDateTime::now_utc,
    };
    let settings = Settings {
        metrics: MetricsSettings {
            mounts,
            interval_seconds: agent_windows::settings::MIN_METRICS_INTERVAL_SECONDS,
            ..MetricsSettings::default()
        },
        ..Settings::default()
    };
    let mut round = production_round();
    (0..rounds).try_for_each(|_| {
        let ran = run_metrics_step(&mut env, &mut round, &settings)?;
        tracing::info!(ran, "metrics step");
        sleep(Duration::from_secs(ROUND_PAUSE_SECONDS));
        Ok::<(), Box<dyn Error>>(())
    })
}
