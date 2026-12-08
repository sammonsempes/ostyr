//! Usage: `ad_export_bind <settings.yaml> <tenant>`: connects and binds as the tenant's account in an isolated child and prints the outcome label only (Linux only).
#[cfg(target_os = "linux")]
mod linux {
    use ad_export::cli::entry;
    use ad_export::credential::{bind_secret, settings_sops};
    use ad_export::directory::{connect_and_bind, Deadlines};
    use ad_export::isolate::{default_isolation, CHILD_ARGUMENT};
    use ad_export::outcome::OK_LABEL;
    use ad_export::settings::load_ad_export_settings;
    use core_config::sops_run::production_run;
    use std::error::Error;
    use std::io::{stdin, stdout, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    const SETTINGS_ARGUMENT: usize = 1;

    const TENANT_ARGUMENT: usize = 2;

    pub fn bind(arguments: &[String]) -> Result<(), Box<dyn Error + Send + Sync>> {
        let settings = load_ad_export_settings(Path::new(arguments.get(SETTINGS_ARGUMENT).ok_or("missing settings.yaml")?))?;
        let tenant = arguments.get(TENANT_ARGUMENT).ok_or("missing tenant")?;
        let tenant_entry = settings
            .tenants
            .iter()
            .find(|candidate| &candidate.name == tenant)
            .ok_or("no such tenant")?;
        let sops = settings_sops(&settings, Arc::new(AtomicUsize::new(0)));
        let password = bind_secret(tenant_entry, &sops, &production_run())?;
        let label = connect_and_bind(&default_isolation()?, tenant_entry, &password, &Deadlines::default())
            .map_or_else(|outcome| outcome.to_string(), |()| OK_LABEL.to_owned());
        writeln!(stdout(), "{label}")?;
        Ok(())
    }

    pub fn run() -> Result<ExitCode, Box<dyn Error + Send + Sync>> {
        let arguments: Vec<String> = std::env::args().collect();
        if arguments.get(1).map(String::as_str) == Some(CHILD_ARGUMENT) {
            let child_arguments: Vec<String> = arguments.iter().skip(1).cloned().collect();
            Ok(ExitCode::from(entry(
                &child_arguments,
                std::env::current_exe(),
                (&mut stdin().lock(), &mut stdout()),
            )?))
        } else {
            bind(&arguments).map(|()| ExitCode::SUCCESS)
        }
    }
}


#[cfg(target_os = "linux")]
fn main() -> Result<std::process::ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    linux::run()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
