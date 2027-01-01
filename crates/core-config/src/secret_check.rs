//! Logic of the `secret_check` example: resolves one reference and prints `ok` or the fixed error (Linux only).

use crate::error::ConfigError;
use crate::parse::{parse_document, read_file};
use crate::secret::{PlaintextSecret, SecretRef};
use crate::sops::{resolve_secret_with, sops_settings, SopsError};
use crate::sops_run::SopsRun;
use serde::Deserialize;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use thiserror::Error;


pub const USAGE: &str = "usage: secret_check <settings-file> <reference>";


/// The settings file: where the SOPS files and the age key file are.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSettings {
    pub secrets_dir: PathBuf,
    pub age_key_file: PathBuf,
}


#[derive(Debug, Error)]
pub enum CheckError {
    #[error("{USAGE}")]
    Usage,
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Reference(#[from] PlaintextSecret),
    #[error(transparent)]
    Sops(#[from] SopsError),
    #[error("cannot write output: {0}")]
    Output(#[from] io::Error),
}


/// Resolves the reference and writes `ok`; the value is dropped unread.
pub fn run<Output: Write>(args: &[&str], out: &mut Output, tool: &SopsRun) -> Result<(), CheckError> {
    match args {
        [settings_file, reference] => {
            let text = read_file(&PathBuf::from(settings_file))?;
            let settings: CheckSettings = parse_document(&text, settings_file)?;
            let secret_ref = SecretRef::try_from((*reference).to_owned())?;
            resolve_secret_with(
                &secret_ref,
                &sops_settings(settings.secrets_dir, settings.age_key_file, Arc::default()),
                tool,
            )?;
            writeln!(out, "ok").map_err(CheckError::from)
        }
        _ => Err(CheckError::Usage),
    }
}


/// Runs the command, writes the `Display` form of any error to `err` and maps the outcome to an exit code.
pub fn run_reporting<Output: Write, ErrorOutput: Write>(
    args: &[&str],
    out: &mut Output,
    err: &mut ErrorOutput,
    tool: &SopsRun,
) -> io::Result<ExitCode> {
    match run(args, out, tool) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(err, "{error}").map(|()| ExitCode::FAILURE),
    }
}
