//! Usage: answered <events-fetch.yaml> <tenant> <now unix seconds>. Prints the rows and the skipped count, then agent, class and number, tab separated.

use core_pg::scope::tenant_scope;
use hunt_packs::answered::fetch_answered;
use hunt_packs::events::load_events_settings;
use std::error::Error;
use std::io::{stdout, BufWriter, Write};
use std::path::Path;


const USAGE: &str = "usage: answered <events-fetch.yaml> <tenant> <now unix seconds>";


fn read(file: &str, tenant: &str, now_seconds: u64) -> Result<(), Box<dyn Error>> {
    let settings = load_events_settings(Path::new(file))?;
    let answered = fetch_answered(&settings, &tenant_scope(tenant)?, now_seconds)?;
    let mut out = BufWriter::new(stdout());
    writeln!(out, "rows\t{}\tskipped\t{}", answered.rows.len(), answered.skipped)?;
    answered
        .rows
        .iter()
        .try_for_each(|row| writeln!(out, "{}\t{:?}\t{}", row.agent, row.class, row.sequence))?;
    out.flush()?;
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [file, tenant, now] => read(file, tenant, now.parse()?),
        _ => Err(USAGE.into()),
    }
}
