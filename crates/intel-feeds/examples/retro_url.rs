use core_config::load::load_file;
use core_pg::password::read_password;
use intel_feeds::config::FeedsFile;
use intel_feeds::load::agent_for;
use intel_feeds::retro::{hex_of, send_request, server_settings, values_array, RetroRequest};
use std::error::Error;
use std::io::{stdout, Write};
use std::path::Path;
use std::time::Duration;


const USAGE: &str = "usage: retro_url <feeds-file> <value-count>: sends one request carrying that many worst-case values, bypassing the count bound";


const WORST_VALUE: &str = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120";


const REQUEST_SECONDS: u64 = 60;


fn run(feeds_file: &str, count: &str) -> Result<(), Box<dyn Error>> {
    let feeds: FeedsFile = load_file(Path::new(feeds_file))?;
    let reader = feeds.clickhouse.ok_or("the feeds file has no clickhouse section")?;
    let password = read_password(&reader.password_file)?;
    let key = std::str::from_utf8(&password)?;
    let hex = vec![hex_of(WORST_VALUE); count.parse::<usize>()?];
    let request = RetroRequest {
        statement: "SELECT 1".to_owned(),
        settings: server_settings(),
        params: vec![("tenant", reader.tenant.clone()), ("values_hex", values_array(&hex))],
        remaining: Duration::from_secs(REQUEST_SECONDS),
    };
    let agent = agent_for(&reader)?;
    let outcome = send_request(&agent, &reader, key, &request).map(|reply| reply.status);
    writeln!(stdout(), "count={count} outcome={outcome:?}")?;
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [feeds_file, count] => run(feeds_file, count),
        _ => Err(USAGE.into()),
    }
}
