use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings;
use sla_report::model::{ErrorBudget, Period, SlaFigure};
use sla_report::report::default_report_limits;
use sla_report::run::run_due;
use sla_report::schedule::load_report_file;
use sla_report::session::{migrate_store, open_session, session_store, StoreLink};
use sla_report::types::FiguresError;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{stdout, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::thread::sleep;
use std::time::Duration;


const USAGE: &str = "usage: sla_store <pg.yaml> <reports.yaml> <out-dir> <now> <tenant> <max_reports> <state.json> [<gate-file>]";


const GATE_CALL: usize = 2;


const GATE_ATTEMPTS: usize = 600;


const FIGURE_SECONDS: i64 = 600_000;


const ALLOWED_SECONDS: i64 = 600;


const FULL_PPM: u32 = 1_000_000;


fn figure() -> SlaFigure {
    SlaFigure {
        up_seconds: FIGURE_SECONDS,
        down_seconds: 0,
        unknown_seconds: 0,
        excluded_seconds: 0,
        availability_ppm: Some(FULL_PPM),
        budget: ErrorBudget {
            allowed_seconds: ALLOWED_SECONDS,
            consumed_seconds: 0,
            remaining_seconds: ALLOWED_SECONDS,
            exhausted: false,
        },
        ignored: 0,
        method: "fixture".to_owned(),
    }
}


/// From the second figure on, waits (at most `GATE_ATTEMPTS` seconds) until the gate file exists, so a proof can stop the database mid-round.
fn gated_figure(calls: &Cell<usize>, gate: Option<&String>) -> Result<SlaFigure, FiguresError> {
    calls.set(calls.get() + 1);
    if let Some(file) = gate.filter(|_| calls.get() == GATE_CALL) {
        writeln!(stdout(), "waiting for {file}")?;
        stdout().flush()?;
        (0..GATE_ATTEMPTS).find(|_| {
            Path::new(file).exists() || {
                sleep(Duration::from_secs(1));
                false
            }
        });
    }
    Ok(figure())
}


fn read_state(path: &str) -> Result<BTreeMap<String, i64>, Box<dyn Error>> {
    Path::new(path)
        .exists()
        .then(|| fs::read(path))
        .transpose()?
        .map_or_else(|| Ok(BTreeMap::new()), |bytes| Ok(serde_json::from_slice(&bytes)?))
}


fn scenario(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    let (pg_file, reports, out_dir, now, tenant, cap, state_path, gate) = match arguments {
        [pg, reports, out, now, tenant, cap, state] => Ok((pg, reports, out, now, tenant, cap, state, None)),
        [pg, reports, out, now, tenant, cap, state, gate] => Ok((pg, reports, out, now, tenant, cap, state, Some(gate))),
        _ => Err(USAGE),
    }?;
    let definitions: Vec<_> = load_report_file(Path::new(reports))?
        .reports
        .into_iter()
        .filter(|definition| &definition.tenant == tenant)
        .collect();
    let scope = tenant_scope(tenant)?;
    let link = StoreLink {
        runtime: tokio::runtime::Builder::new_current_thread().enable_all().build()?,
        settings: load_settings(Path::new(pg_file))?,
    };
    migrate_store(&link)?;
    let session = open_session(&link)?;
    let stop = AtomicBool::new(false);
    let store = session_store(&link, &session, &scope, &stop, cap.parse()?);
    let last_done = read_state(state_path)?;
    let calls = Cell::new(0);
    let figures = |_service: &str, _period: &Period| gated_figure(&calls, gate);
    let summary = run_due(
        &definitions,
        &figures,
        (Path::new(out_dir), Some(&store)),
        &last_done,
        now.parse::<i64>()?,
        &default_report_limits(),
    );
    writeln!(
        stdout(),
        "written={} stored={} already_stored={} evicted={} failed={} last_done={:?}",
        summary.written,
        summary.stored,
        summary.already_stored,
        summary.evicted,
        summary.failed,
        summary.last_done
    )?;
    let mut next = last_done;
    next.extend(summary.last_done);
    fs::write(state_path, serde_json::to_vec(&next)?)?;
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    scenario(&arguments)
}
