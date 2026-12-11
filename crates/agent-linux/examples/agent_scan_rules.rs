//! Usage: `agent_scan_rules <yr_program> <rules_dir> <state_dir>`. Prepares the work directory, cleans its leftovers, compiles the rules and prints the word. Linux only.
#[cfg(target_os = "linux")]
use agent_linux::cursor::open_state_dir;
#[cfg(target_os = "linux")]
use agent_linux::scan_rules::{clean_leftovers, compile_scan_rules, fault_word, prepare_work_dir, scan_yr};
#[cfg(target_os = "linux")]
use std::error::Error;
#[cfg(target_os = "linux")]
use std::io::{stdout, Write};
#[cfg(target_os = "linux")]
use std::path::PathBuf;


#[cfg(target_os = "linux")]
const USAGE: &str = "usage: agent_scan_rules <yr_program> <rules_dir> <state_dir>";


#[cfg(target_os = "linux")]
const ARGUMENTS: usize = 3;


#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [program, rules_dir, state_dir] = arguments.get(..ARGUMENTS).ok_or(USAGE)?.to_vec().try_into().map_err(|_| USAGE)?;
    let state = open_state_dir(&PathBuf::from(&state_dir).join("cursor"))?;
    let mut yr = scan_yr(&PathBuf::from(&state_dir));
    yr.program = PathBuf::from(program);
    let work = prepare_work_dir(&state, &yr);
    let cleaned = work.as_ref().map(clean_leftovers);
    writeln!(stdout(), "work: {:?} cleaned: {:?}", work.as_ref().map(|_| ()), cleaned)?;
    let compiled = compile_scan_rules(&yr, &PathBuf::from(&rules_dir));
    let word = compiled.as_ref().map_or_else(fault_word, |_| "compiled");
    let size = compiled
        .as_ref()
        .map_or(0, |rules| std::fs::metadata(&rules.compiled).map_or(0, |found| found.len()));
    writeln!(stdout(), "word: {word} compiled_bytes: {size}")?;
    Ok(())
}


#[cfg(not(target_os = "linux"))]
fn main() {}
