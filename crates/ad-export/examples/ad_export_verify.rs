//! Usage: `ad_export_verify <snapshot_file> <reads>`: reads the file `<reads>` times and checks each read with the consumer's seal verifier (Linux only).
#[cfg(target_os = "linux")]
mod linux {
    use ad_posture::limits::Limits;
    use attack_paths::snapshot::{check_bytes, SnapshotPolicy};
    use std::error::Error;
    use std::io::{stdout, Write};
    use time::OffsetDateTime;


    const FILE_ARGUMENT: usize = 1;


    const READS_ARGUMENT: usize = 2;


    const MAX_AGE_SECONDS: u32 = 172_800;


    pub fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
        let arguments: Vec<String> = std::env::args().collect();
        let path = arguments.get(FILE_ARGUMENT).ok_or("missing snapshot file")?;
        let reads: usize = arguments.get(READS_ARGUMENT).ok_or("missing reads")?.parse()?;
        let results: Vec<Result<(), String>> = (0..reads)
            .map(|_| {
                let policy = SnapshotPolicy {
                    require_seal: true,
                    max_age_seconds: MAX_AGE_SECONDS,
                    now: OffsetDateTime::now_utc(),
                };
                std::fs::read(path).map_err(|error| error.to_string()).and_then(|bytes| {
                    check_bytes(&bytes, &Limits::default(), &policy)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                })
            })
            .collect();
        let invalid = results.iter().filter(|result| result.is_err()).count();
        let mut out = stdout();
        writeln!(out, "reads {reads} invalid {invalid}")?;
        results
            .iter()
            .filter_map(|result| result.as_ref().err())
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
