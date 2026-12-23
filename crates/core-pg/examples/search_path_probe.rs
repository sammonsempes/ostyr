//! Lab tool. `search_path_probe <pg.yaml>` starts as a service does (one small migration, then the function check), logs on stderr and prints the outcome on stdout.

use core_pg::connect::connect;
use core_pg::migrate::{migrate, Migration};
use core_pg::settings::load_settings;
use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;


const USAGE: &str = "usage: search_path_probe <pg.yaml>";


const DEADLINE: Duration = Duration::from_secs(30);


const PROBE: [Migration; 1] = [Migration {
    version: "0001_probe",
    sql: "SELECT 1",
}];


async fn start(arguments: &[String]) -> Result<Vec<String>, Box<dyn Error>> {
    let settings = load_settings(Path::new(arguments.get(1).ok_or(USAGE)?))?;
    let client = connect(&settings).await?;
    Ok(migrate(&client, "probe", &PROBE, DEADLINE).await?)
}


fn run() -> Result<Vec<String>, Box<dyn Error>> {
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(stderr).finish();
    tracing::subscriber::set_global_default(subscriber)?;
    let arguments: Vec<String> = std::env::args().collect();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(start(&arguments))
}


fn main() -> ExitCode {
    let outcome = run();
    let failed = outcome.is_err();
    let line = outcome.map_or_else(|error| format!("error: {error}"), |applied| format!("started, applied {applied:?}"));
    let written = writeln!(stdout(), "{line}");
    ExitCode::from(u8::from(failed || written.is_err()))
}
