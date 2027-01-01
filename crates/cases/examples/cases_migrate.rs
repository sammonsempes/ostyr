//! Usage: cases_migrate <pg-settings.yaml>. Migrates the `cases` namespace (the cases module does it in production; this is the lab proof of T959B).

use cases::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::settings::parse_settings;
use std::io::{stderr, Write};
use std::process::ExitCode;
use std::time::Duration;


const USAGE: &str = "usage: cases_migrate <pg-settings.yaml>";


const MIGRATION_DEADLINE: Duration = Duration::from_secs(3_600);


async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let [settings_file] = args else { Err(USAGE)? };
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, settings_file)?;
    let client = connect(&settings).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, MIGRATION_DEADLINE).await?;
    Ok(())
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    match runtime.block_on(run(&args)) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
