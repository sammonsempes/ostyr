//! Usage: events_fetch <events-fetch.yaml> <tenant> <raw-query> <now-ms>. The route's parse, first cursor and one read, printed as `time ingested host` lines; a refusal prints its class.

use hunt_packs::events::{fetch_events, first_cursor, load_events_settings, parse_query, EventsRequest, Filter};
use std::io::{stdout, Write};
use std::path::Path;
use std::process::ExitCode;


fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut out = stdout();
    match arguments.as_slice() {
        [file, tenant, raw, now] => {
            let settings = load_events_settings(Path::new(file))?;
            let now_ms: i64 = now.parse()?;
            let outcome = parse_query(Some(raw)).and_then(|query| {
                let cursor = query.cursor.map_or_else(|| first_cursor(query.window_ms, now_ms), Ok)?;
                let filter: Filter = query.filter;
                fetch_events(&settings, tenant, &EventsRequest { cursor, filter })
            });
            match outcome {
                Ok(rows) => {
                    writeln!(out, "rows {}", rows.len())?;
                    rows.iter()
                        .try_for_each(|row| writeln!(out, "{} {} {}", row.time_ms, row.ingested_ms, row.host))?;
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => writeln!(out, "refused: {error}").map(|()| ExitCode::FAILURE).map_err(Into::into),
            }
        }
        _ => writeln!(out, "usage: events_fetch <events-fetch.yaml> <tenant> <raw-query> <now-ms>")
            .map(|()| ExitCode::FAILURE)
            .map_err(Into::into),
    }
}
