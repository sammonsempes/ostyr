//! The `recursion_misses` counter of a program read from its `/proc/<pid>/fdinfo` text: a pure counted parser, only the open lives in the loader.

use crate::types::OpenFdinfo;
use std::io::Read;


pub const MAX_FDINFO_BYTES: usize = 4096;


pub const MAX_FDINFO_READ: u64 = 4097;


pub const MAX_COUNTER_DIGITS: usize = 20;


pub const PROGRAM_ID_KEY: &str = "prog_id";


pub const RECURSION_KEY: &str = "recursion_misses";


const BLANKS: [char; 2] = [' ', '\t'];


pub fn values_of<'text>(text: &'text str, key: &str) -> Vec<&'text str> {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| *name == key)
        .map(|(_, value)| value.trim_start_matches(BLANKS))
        .collect()
}


pub fn single<'text>(values: &[&'text str]) -> Option<&'text str> {
    match values {
        [one] => Some(*one),
        _ => None,
    }
}


pub fn counter(value: &str) -> Option<u64> {
    let shaped = !value.is_empty() && value.len() <= MAX_COUNTER_DIGITS && value.bytes().all(|byte| byte.is_ascii_digit());
    shaped.then(|| value.parse::<u64>().ok()).flatten()
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdinfoRead {
    Counted(u64),
    Unsupported,
    Unknown,
}


/// `Counted` for the one `recursion_misses:` line when exactly one `prog_id:` line equals `expected_id`; `Unsupported` when that id matches and no such line exists; anything else is `Unknown`, never 0.
pub fn parse_fdinfo(bytes: &[u8], expected_id: u32) -> FdinfoRead {
    let text = std::str::from_utf8(bytes).ok().filter(|_| bytes.len() <= MAX_FDINFO_BYTES);
    let own = text.is_some_and(|whole| single(&values_of(whole, PROGRAM_ID_KEY)).and_then(counter) == Some(u64::from(expected_id)));
    let lines = text.map_or_else(Vec::new, |whole| values_of(whole, RECURSION_KEY));
    match (own, lines.as_slice()) {
        (false, _) => FdinfoRead::Unknown,
        (true, []) => FdinfoRead::Unsupported,
        (true, [one]) => counter(one).map_or(FdinfoRead::Unknown, FdinfoRead::Counted),
        (true, _) => FdinfoRead::Unknown,
    }
}


/// Reads at most `MAX_FDINFO_READ` bytes from `reader` (one more than the cap, so an over-long text is seen) and parses them.
pub fn recursion_misses_from_reader<Source: Read>(reader: Source, expected_id: u32) -> std::io::Result<FdinfoRead> {
    let mut bytes = Vec::new();
    reader.take(MAX_FDINFO_READ).read_to_end(&mut bytes)?;
    Ok(parse_fdinfo(&bytes, expected_id))
}


/// Reads the fdinfo of `raw_fd` through the injected `open` and parses it; a failed open or read is the `io::Error`.
pub fn read_fdinfo(raw_fd: i32, expected_id: u32, open: OpenFdinfo) -> std::io::Result<FdinfoRead> {
    open(&format!("/proc/self/fdinfo/{raw_fd}")).and_then(|reader| recursion_misses_from_reader(reader, expected_id))
}
