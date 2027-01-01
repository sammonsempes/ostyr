//! Usage: events_api <module.yaml> <events-fetch.yaml>. Serves `GET /events/search` through core-api over the ClickHouse reader named by the second file (read afresh at every request).

use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::logging::reloadable_dispatch;
use core_api::server::{new_listener, run_module, stop_listener};
use core_api::types::SharedListener;
use hunt_packs::events::load_events_settings;
use hunt_packs::events_api::{clickhouse_backend, events_access, events_document, events_router};
use metric_alerts::fetch::FetchSettings;
use std::io::{stderr, stdout, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const SHUTDOWN_GRACE_SECONDS: u64 = 5;


const USAGE: &str = "usage: events_api <module.yaml> <events-fetch.yaml>";


async fn stop_on_interrupt(listener: SharedListener) {
    match tokio::signal::ctrl_c().await {
        Ok(()) => stop_listener(&listener, Some(Duration::from_secs(SHUTDOWN_GRACE_SECONDS))),
        Err(error) => tracing::error!(%error, "cannot listen for the interrupt signal"),
    }
}


fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}


fn snapshot(file: &Path) -> FetchSettings {
    load_events_settings(file).unwrap_or_else(|error| {
        tracing::error!(%error, "the events settings file is unusable");
        FetchSettings {
            url: String::new(),
            user: String::new(),
            password_file: PathBuf::new(),
            ca_file: None,
            timeout_ms: 0,
            database: None,
        }
    })
}


#[tokio::main]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
    match (tracing::dispatcher::set_global_default(dispatch), arguments.first(), arguments.get(1)) {
        (Ok(()), Some(_), Some(settings_file)) if load_events_settings(Path::new(settings_file)).is_err() => {
            let refusal = load_events_settings(Path::new(settings_file))
                .map(|_settings| String::new())
                .unwrap_or_else(|error| error.to_string());
            writeln!(stderr(), "settings refused: {refusal}").map(|()| ExitCode::FAILURE)
        }
        (Ok(()), Some(module), Some(settings_file)) => {
            let listener = new_listener();
            tokio::spawn(stop_on_interrupt(listener.clone()));
            let file = PathBuf::from(settings_file);
            let read = clickhouse_backend(Arc::new(move || snapshot(&file)));
            match run_module(
                std::slice::from_ref(module),
                events_router(read, Arc::new(now_ms)),
                events_access(),
                vec![events_document()],
                &[],
                listener,
                Some(log),
            )
            .await
            {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
            }
        }
        (Ok(()), _, _) => writeln!(stderr(), "{USAGE}").map(|()| ExitCode::FAILURE),
        (Err(error), _, _) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
