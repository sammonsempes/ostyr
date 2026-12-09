//! Usage: `ad_export_write <snapshot_file> <writes> <entries.json>`: writes the sealed snapshot `<writes>` times from a JSON array of entry objects (Linux only).
#[cfg(target_os = "linux")]
mod linux {
    use ad_export::collect::{Collected, SearchCounts};
    use ad_export::target::open_target;
    use ad_export::write::write_snapshot;
    use serde_json::value::RawValue;
    use std::error::Error;
    use std::io::{stdout, Write};
    use std::path::Path;
    use time::OffsetDateTime;


    const FILE_ARGUMENT: usize = 1;


    const WRITES_ARGUMENT: usize = 2;


    const ENTRIES_ARGUMENT: usize = 3;


    pub fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
        let arguments: Vec<String> = std::env::args().collect();
        let path = arguments.get(FILE_ARGUMENT).ok_or("missing snapshot file")?;
        let writes: usize = arguments.get(WRITES_ARGUMENT).ok_or("missing writes")?.parse()?;
        let entries_json = std::fs::read(arguments.get(ENTRIES_ARGUMENT).ok_or("missing entries file")?)?;
        let raws: Vec<Box<RawValue>> = serde_json::from_slice(&entries_json)?;
        let collected = Collected {
            entries: raws.iter().map(|raw| raw.get().as_bytes().to_vec()).collect(),
            counts: SearchCounts::default(),
        };
        let euid = rustix::process::geteuid().as_raw();
        let outcomes: Vec<Result<u64, String>> = (0..writes)
            .map(|_| {
                open_target(Path::new(path), euid)
                    .and_then(|target| write_snapshot(&collected, OffsetDateTime::now_utc(), &target))
                    .map(|written| written.bytes)
                    .map_err(|error| error.to_string())
            })
            .collect();
        let failed = outcomes.iter().filter(|outcome| outcome.is_err()).count();
        let mut out = stdout();
        writeln!(out, "writes {writes} failed {failed}")?;
        outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
            .take(1)
            .try_for_each(|text| writeln!(out, "first failure: {text}"))?;
        Ok(())
    }
}


#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    linux::run()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
