//! Usage: events_statement [<part>[+<part>]...] [skip]. Prints the statement with the parts `host`, `ip`, `dataset`, `text`, or `none`.

use hunt_packs::events::{statement, Filter, Machine};
use std::io::{stderr, stdout, Write};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let parts: Vec<&str> = arguments.first().map_or_else(Vec::new, |named| named.split('+').collect());
    let named = |part: &str| parts.contains(&part).then(String::new);
    let filter = Filter {
        machine: named("host").map(Machine::Host).or_else(|| named("ip").map(Machine::Ip)),
        dataset: named("dataset"),
        text: named("text"),
    };
    match arguments.get(1).map_or(Ok(0), |text| text.parse::<u32>()) {
        Ok(skip) => writeln!(stdout(), "{}", statement(&filter, skip)).map(|()| ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
