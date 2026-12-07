use core_config::sops::SopsError;
use thiserror::Error;


/// The text holds the grammar-checked file and key path and a fixed failure kind, never a value.
#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("bind password: {0}")]
    Sops(#[from] SopsError),
}
