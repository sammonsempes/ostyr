//! Usage: events_statement [host|ip] [skip]. Prints the one statement of `GET /events/search` (with the filter named by the first word).

use hunt_packs::events::{statement, Filter};
use std::io::{stderr, stdout, Write};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let filter = match arguments.first().map(String::as_str) {
        Some("host") => Filter::Host(String::new()),
        Some("ip") => Filter::Ip(String::new()),
        _ => Filter::None,
    };
    match arguments.get(1).map_or(Ok(0), |text| text.parse::<u32>()) {
        Ok(skip) => writeln!(stdout(), "{}", statement(&filter, skip)).map(|()| ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
