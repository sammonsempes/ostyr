#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::entry::{entry_json, write_entry};
use std::io::sink;
use types::TestResult;


const HUGE: usize = 1_000_000;


const KIB: u64 = 1_024;


const HEADROOM_KIB: u64 = 4_096;


const SLICE_BYTES: u64 = 16;


fn peak_kib() -> Result<u64, Box<dyn std::error::Error>> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:")).ok_or("no VmHWM")?;
    Ok(line.split_whitespace().nth(1).ok_or("no value")?.parse()?)
}


#[test]
fn a_million_values_cost_no_more_than_one_vector_of_the_input_size() -> TestResult {
    let values: Vec<&[u8]> = vec![b"CN=g"; HUGE];
    let attributes = vec![(b"memberOf".as_slice(), values)];
    let before = peak_kib()?;
    let mapped = entry_json(b"CN=a", &attributes);
    write_entry(sink(), &mapped.entry)?;
    let grown = peak_kib()?.saturating_sub(before);
    let vector_kib = u64::try_from(HUGE)? * SLICE_BYTES / KIB;
    assert!(
        grown <= vector_kib + HEADROOM_KIB,
        "peak grew {grown} KiB, one vector of the input is {vector_kib} KiB"
    );
    Ok(())
}
