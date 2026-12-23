use core_export::collector_line::{check_collector_line, CollectorKind};
use site_collector::canary_line::{hit_event_line, parse_canary_line, summary_event_line};
use site_collector::canary_model::{CanaryCounts, CanaryLine};
use site_collector::error::CanaryLineError;
use std::error::Error;
use std::fs::File;
use std::io::{stdout, BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use time::OffsetDateTime;


const USAGE: &str = "usage: canary_lines <opencanary log> <canary address>";


fn event_of(line: &str, address: Ipv4Addr) -> Result<Option<String>, CanaryLineError> {
    match parse_canary_line(line)? {
        CanaryLine::Hit(record) => hit_event_line(&record, address, 0, OffsetDateTime::now_utc()).map(Some),
        CanaryLine::NotAHit => Ok(None),
    }
}


/// Prints one event line, `ignored` or `refused: <reason>` per log line, then the summary event of the refusals.
fn main() -> Result<(), Box<dyn Error>> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let (path, address) = match arguments.as_slice() {
        [path, address] => Ok((path, address.parse::<Ipv4Addr>()?)),
        _ => Err(USAGE),
    }?;
    let counts =
        BufReader::new(File::open(path)?)
            .lines()
            .try_fold(CanaryCounts::default(), |mut counts, line| -> Result<CanaryCounts, Box<dyn Error>> {
                match event_of(&line?, address) {
                    Ok(Some(event)) => {
                        check_collector_line(CollectorKind::Canary, event.as_bytes())?;
                        writeln!(stdout(), "{event}")?;
                    }
                    Ok(None) => writeln!(stdout(), "ignored")?,
                    Err(error) => {
                        match error {
                            CanaryLineError::Oversize => counts.oversize += 1,
                            _ => counts.skipped += 1,
                        }
                        writeln!(stdout(), "refused: {error}")?;
                    }
                }
                Ok(counts)
            })?;
    writeln!(stdout(), "{}", summary_event_line(counts, address, OffsetDateTime::now_utc())?)?;
    Ok(())
}
