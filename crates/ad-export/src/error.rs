use core_config::sops::SopsError;
use thiserror::Error;


/// The text holds the grammar-checked file and key path and a fixed failure kind, never a value.
#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("bind password: {0}")]
    Sops(#[from] SopsError),
}


/// Fixed text and no source: nothing the child wrote reaches a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ChildError {
    #[error("the child failed")]
    Failed,
    #[error("the child passed its deadline")]
    Timeout,
    #[error("the child program is not trusted")]
    Program,
    #[error("the child cannot be waited on")]
    Unwaitable,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CliError {
    #[error("usage: ad_export <echo|overflow|memory|hang|flood|garbage|exit|panic> [parameter] [deadline_millis] [note]")]
    Usage,
}


/// Why the binary could not finish: the isolation program, or a refused write of the outcome line.
#[derive(Debug, Error)]
pub enum EntryError {
    #[error("{0}")]
    Child(#[from] ChildError),
    #[error("the outcome could not be written: {0}")]
    Write(#[from] std::io::Error),
}
