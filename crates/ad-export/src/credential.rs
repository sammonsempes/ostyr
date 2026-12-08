//! The bind password, resolved once per tenant per round from the round's own settings snapshot.

use crate::error::CredentialError;
use crate::settings::{AdExportSettings, TenantEntry};
use core_config::sops::{resolve_secret_with, sops_settings, SopsSettings};
use core_config::sops_run::SopsRun;
use secrecy::{ExposeSecret, SecretString};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;


/// One counter is created at start and passed to every snapshot, so a reload cannot double the cap.
pub fn settings_sops(settings: &AdExportSettings, running: Arc<AtomicUsize>) -> SopsSettings {
    sops_settings(PathBuf::from(&settings.secrets_dir), PathBuf::from(&settings.age_key_file), running)
}


/// The value is zeroized when the caller drops it at the end of the round.
pub fn bind_secret(entry: &TenantEntry, sops: &SopsSettings, run: &SopsRun) -> Result<SecretString, CredentialError> {
    Ok(resolve_secret_with(&entry.bind_password, sops, run)?)
}


/// Tenant name and byte length of each bind password, nothing else (the example prints it).
pub fn secret_lengths(settings: &AdExportSettings, sops: &SopsSettings, run: &SopsRun) -> Result<Vec<(String, usize)>, CredentialError> {
    settings
        .tenants
        .iter()
        .map(|entry| bind_secret(entry, sops, run).map(|secret| (entry.name.clone(), secret.expose_secret().len())))
        .collect()
}
