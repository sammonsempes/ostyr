//! Usage: command_outcome <events-fetch.yaml> <tenant> <agent> <kind> <sequence> <issued_at> <expires_at>. Prints each reported pair, tab separated.

use core_pg::scope::tenant_scope;
use hunt_packs::command_outcome::{fetch_command_outcome, OutcomeKey};
use hunt_packs::events::load_events_settings;
use std::error::Error;
use std::io::{stdout, Write};
use std::path::Path;


const USAGE: &str = "usage: command_outcome <events-fetch.yaml> <tenant> <agent> <kind> <sequence> <issued_at> <expires_at>";


fn read(file: &str, tenant: &str, key: &OutcomeKey) -> Result<(), Box<dyn Error>> {
    let settings = load_events_settings(Path::new(file))?;
    let rows = fetch_command_outcome(&settings, &tenant_scope(tenant)?, key)?;
    let mut out = stdout();
    writeln!(out, "rows\t{}", rows.pairs.len())?;
    rows.pairs
        .iter()
        .try_for_each(|pair| writeln!(out, "{}\t{}", pair.outcome, pair.reason))?;
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [file, tenant, agent, kind, sequence, issued_at, expires_at] => {
            let key = OutcomeKey {
                kind: kind.clone(),
                agent: agent.clone(),
                sequence: sequence.parse()?,
                issued_at: issued_at.parse()?,
                expires_at: expires_at.parse()?,
            };
            read(file, tenant, &key)
        }
        _ => Err(USAGE.into()),
    }
}
