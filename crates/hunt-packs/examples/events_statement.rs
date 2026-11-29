//! Usage: events_statement [host] [skip]. Prints the one statement of `GET /events/search` (with a host filter when `host` is `host`).

use hunt_packs::events::statement;
use std::io::{stderr, stdout, Write};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let with_host = arguments.first().is_some_and(|word| word == "host");
    match arguments.get(1).map_or(Ok(0), |text| text.parse::<u32>()) {
        Ok(skip) => writeln!(stdout(), "{}", statement(with_host, skip)).map(|()| ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
