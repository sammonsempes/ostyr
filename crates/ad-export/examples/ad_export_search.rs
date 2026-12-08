//! Usage: `ad_export_search <settings.yaml> <tenant> <out.json>`: searches the tenant's domain in an isolated child, writes the entries as one JSON array and prints the counts or the outcome label only (Linux only).
#[cfg(target_os = "linux")]
mod linux {
    use ad_export::cli::entry;
    use ad_export::collect::search_domain;
    use ad_export::credential::{bind_secret, settings_sops};
    use ad_export::directory::Deadlines;
    use ad_export::isolate::{default_isolation, CHILD_ARGUMENT};
    use ad_export::settings::load_ad_export_settings;
    use ad_posture::limits::Limits;
    use core_config::sops_run::production_run;
    use std::error::Error;
    use std::fs;
    use std::io::{stdin, stdout, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    const SETTINGS_ARGUMENT: usize = 1;

    const TENANT_ARGUMENT: usize = 2;

    const OUTPUT_ARGUMENT: usize = 3;

    pub fn search(arguments: &[String]) -> Result<(), Box<dyn Error + Send + Sync>> {
        let settings = load_ad_export_settings(Path::new(arguments.get(SETTINGS_ARGUMENT).ok_or("missing settings.yaml")?))?;
        let tenant = arguments.get(TENANT_ARGUMENT).ok_or("missing tenant")?;
        let output = arguments.get(OUTPUT_ARGUMENT).ok_or("missing out.json")?;
        let tenant_entry = settings
            .tenants
            .iter()
            .find(|candidate| &candidate.name == tenant)
            .ok_or("no such tenant")?;
        let sops = settings_sops(&settings, Arc::new(AtomicUsize::new(0)));
        let password = bind_secret(tenant_entry, &sops, &production_run())?;
        let found = search_domain(&default_isolation()?, tenant_entry, &password, &Deadlines::default(), &Limits::default());
        let line = match found {
            Ok(collected) => {
                let document = format!(
                    "[{}]",
                    collected
                        .entries
                        .iter()
                        .map(|bytes| String::from_utf8_lossy(bytes))
                        .collect::<Vec<_>>()
                        .join(",")
                );
                fs::write(output, document)?;
                let counts = collected.counts;
                format!(
                    "ok entries={} references={} pages={} null_values={} extra_values={} option_attributes={} duplicate_attributes={} dropped_attributes={}",
                    counts.entries,
                    counts.references,
                    counts.pages,
                    counts.null_values,
                    counts.extra_values,
                    counts.option_attributes,
                    counts.duplicate_attributes,
                    counts.dropped_attributes
                )
            }
            Err(outcome) => outcome.to_string(),
        };
        writeln!(stdout(), "{line}")?;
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
            search(&arguments).map(|()| ExitCode::SUCCESS)
        }
    }
}


#[cfg(target_os = "linux")]
fn main() -> Result<std::process::ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    linux::run()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
