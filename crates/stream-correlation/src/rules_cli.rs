use crate::pack::PackError;
use crate::pack_reload::build_pack;
use core_config::parse::shown_key;
use std::io::{self, Write};
use std::path::Path;
use thiserror::Error;


pub const USAGE: &str = "usage: ostyr-rules check <pack-dir>";


#[derive(Debug, Error)]
pub enum RulesError {
    #[error("{USAGE}")]
    Usage,
    #[error("ostyr-rules: pack refused: {0}")]
    Pack(#[from] PackError),
    #[error("ostyr-rules: the report could not be written")]
    Output(#[from] io::Error),
}


/// Runs the gate of a rule pack: one line per case on success; a relative directory is joined to `base`, never canonicalised.
pub fn run_check(args: &[String], base: &Path, out: &mut dyn Write) -> Result<(), RulesError> {
    let dir = match args {
        [command, dir] if command == "check" => Ok(base.join(dir)),
        _ => Err(RulesError::Usage),
    }?;
    build_pack(&dir)?
        .cases
        .iter()
        .try_for_each(|case| writeln!(out, "case {} ok events {} alerts {}", shown_key(&case.name), case.events, case.alerts))?;
    Ok(())
}
