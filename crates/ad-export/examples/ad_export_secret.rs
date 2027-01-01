//! Usage: `ad_export_secret <settings.yaml>`: resolves each tenant's bind password and prints only its length (Linux only).
#[cfg(target_os = "linux")]
mod linux {
    use ad_export::credential::{secret_lengths, settings_sops};
    use ad_export::settings::load_ad_export_settings;
    use core_config::sops_run::production_run;
    use std::error::Error;
    use std::io::{stdout, Write};
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;


    const SETTINGS_ARGUMENT: usize = 1;


    pub fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
        let arguments: Vec<String> = std::env::args().collect();
        let settings = load_ad_export_settings(Path::new(arguments.get(SETTINGS_ARGUMENT).ok_or("missing settings.yaml")?))?;
        let sops = settings_sops(&settings, Arc::new(AtomicUsize::new(0)));
        let mut out = stdout();
        secret_lengths(&settings, &sops, &production_run())?
            .iter()
            .try_for_each(|(name, length)| writeln!(out, "tenant {name} length {length}"))?;
        Ok(())
    }
}


#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    linux::run()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
