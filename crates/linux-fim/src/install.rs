use crate::cli::role_of;
use crate::error::{CliError, PlantError};
use crate::limits::default_limits;
use crate::model::{Limits, TracingPolicy};
use crate::plant::{plant_command, stage_with_mode, PlantOps};
use crate::policy::render_each_with;
use core_config::trusted_dir::open_trusted_dir;
use rustix::fs::RawMode;
use rustix::process::geteuid;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;


pub const POLICY_FILE_MODE: RawMode = 0o644;


pub const POLICY_FILE_SUFFIX: &str = ".yaml";


/// Writes one `<policy name>.yaml` (0644, owned by the caller) per policy of the role into `out_dir`, a trusted directory, and prints `rendered N`.
pub fn render_to_dir<Output: Write>(
    table_path: &Path,
    role_name: &str,
    out_dir: &Path,
    limits: &Limits,
    ops: &PlantOps,
    out: &mut Output,
) -> Result<usize, CliError> {
    let role = role_of(table_path, role_name, limits)?;
    let documents = render_each_with(&role, limits, serde_saphyr::to_string::<TracingPolicy>)?;
    let directory = open_trusted_dir(out_dir, geteuid().as_raw()).map_err(CliError::OutputDirectory)?;
    documents.iter().try_for_each(|(name, text)| {
        stage_with_mode(ops, &directory, &format!("{name}{POLICY_FILE_SUFFIX}"), text, POLICY_FILE_MODE).map_err(install_failure)
    })?;
    writeln!(out, "rendered {}", documents.len())?;
    Ok(documents.len())
}


/// A staging failure as a write error: the stager only fails on a system call or the random source, both `Io`.
pub fn install_failure(failure: PlantError) -> CliError {
    match failure {
        PlantError::Io(source) => CliError::Install(source),
        other => CliError::Plant(other),
    }
}


/// Plants the decoys (see `plant_command`) and refuses, after writing `planted.tsv`, when any honeytoken was refused.
pub fn plant_all<Output: Write>(table_path: &Path, role_name: &str, planted_path: &Path, ops: &PlantOps, out: &mut Output) -> Result<(), CliError> {
    let refused = plant_command(table_path, role_name, planted_path, &default_limits(), ops, out)?;
    (refused == 0).then_some(()).ok_or(CliError::Refused { count: refused })
}


/// `run` over the process arguments: an argument that is not UTF-8 is refused by name, never lossily converted.
pub fn run_os<Output: Write>(arguments: Vec<OsString>, ops: &PlantOps, out: &mut Output) -> Result<(), CliError> {
    let words: Vec<String> = arguments
        .into_iter()
        .map(|argument| argument.into_string().map_err(|_| CliError::Argument))
        .collect::<Result<Vec<String>, CliError>>()?;
    let borrowed: Vec<&str> = words.iter().map(String::as_str).collect();
    run(&borrowed, ops, out)
}


/// Runs one command of `ostyr-fim` (`render` or `plant`) and writes its report to `out`.
pub fn run<Output: Write>(arguments: &[&str], ops: &PlantOps, out: &mut Output) -> Result<(), CliError> {
    match arguments {
        ["render", table, role, directory] => render_to_dir(Path::new(table), role, Path::new(directory), &default_limits(), ops, out).map(|_| ()),
        ["plant", table, role, planted] => plant_all(Path::new(table), role, Path::new(planted), ops, out),
        _ => Err(CliError::Usage),
    }
}
