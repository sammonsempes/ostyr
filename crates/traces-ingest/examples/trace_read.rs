use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use traces_ingest::read_cli::run_read_cli;


fn main() -> Result<ExitCode, Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let now_seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    Ok(match run_read_cli(&args, now_seconds, &mut stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            writeln!(stderr(), "{error}")?;
            ExitCode::FAILURE
        }
    })
}
