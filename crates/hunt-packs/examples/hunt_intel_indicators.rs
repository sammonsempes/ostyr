use core_config::load::load_file;
use hunt_packs::intel_trigger::live_indicators;
use intel_feeds::config::ClickhouseConfig;
use intel_feeds::read::total_bad;
use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::time::Instant;
use time::OffsetDateTime;


fn start(reader_file: &str) -> Result<(), Box<dyn Error>> {
    let reader: ClickhouseConfig = load_file(Path::new(reader_file))?;
    let started = Instant::now();
    let set = live_indicators(&reader, OffsetDateTime::now_utc(), &|| started.elapsed())?;
    let mut out = stdout();
    set.values.iter().try_for_each(|(kind, value)| writeln!(out, "{kind}\t{value}"))?;
    writeln!(
        stderr(),
        "values={} refused={} domains={} other={} gap={}",
        set.values.len(),
        set.refused,
        set.domains,
        set.other_types,
        total_bad(&set.gap)
    )?;
    Ok(())
}


fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [reader_file] => start(reader_file),
        _ => Err("usage: hunt_intel_indicators <reader.yaml>".into()),
    }
}
