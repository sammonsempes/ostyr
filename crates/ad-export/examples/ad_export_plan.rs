//! Usage: `ad_export_plan <audit_file> <rounds> <entries.json> <snapshot_file>...`: per round, `plan_targets` then one write per planned tenant (Linux only).
#[cfg(target_os = "linux")]
mod linux {
    use ad_export::collect::{Collected, SearchCounts};
    use ad_export::settings::{AdExportSettings, TenantEntry};
    use ad_export::target::plan_targets;
    use ad_export::write::write_snapshot;
    use core_config::secret::SecretRef;
    use serde_json::value::RawValue;
    use std::error::Error;
    use std::io::{stdout, Write};
    use std::path::Path;
    use time::OffsetDateTime;


    const AUDIT_ARGUMENT: usize = 1;


    const ROUNDS_ARGUMENT: usize = 2;


    const ENTRIES_ARGUMENT: usize = 3;


    const FIRST_SNAPSHOT_ARGUMENT: usize = 4;


    const INTERVAL: u64 = 3600;


    const DEADLINE: u64 = 60;


    const OTHER_FILE: &str = "/etc/hostname";


    const MISSING_FILE: &str = "/nonexistent-settings.yaml";


    pub fn tenant_of(index: usize, snapshot: &str) -> TenantEntry {
        TenantEntry {
            name: format!("t{index}"),
            snapshot_file: snapshot.to_owned(),
            ldaps_url: "ldaps://dc.example".to_owned(),
            bind_dn: "CN=x".to_owned(),
            base_dn: "DC=x".to_owned(),
            ca_file: OTHER_FILE.to_owned(),
            bind_password: SecretRef("sops:a.yaml#k".to_owned()),
        }
    }


    pub fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
        let arguments: Vec<String> = std::env::args().collect();
        let audit = arguments.get(AUDIT_ARGUMENT).ok_or("missing audit file")?;
        let rounds: usize = arguments.get(ROUNDS_ARGUMENT).ok_or("missing rounds")?.parse()?;
        let entries_json = std::fs::read(arguments.get(ENTRIES_ARGUMENT).ok_or("missing entries file")?)?;
        let raws: Vec<Box<RawValue>> = serde_json::from_slice(&entries_json)?;
        let collected = Collected {
            entries: raws.iter().map(|raw| raw.get().as_bytes().to_vec()).collect(),
            counts: SearchCounts::default(),
        };
        let tenants: Vec<TenantEntry> = arguments
            .iter()
            .skip(FIRST_SNAPSHOT_ARGUMENT)
            .enumerate()
            .map(|(index, path)| tenant_of(index, path))
            .collect();
        let settings = AdExportSettings {
            audit_file: audit.clone(),
            secrets_dir: "/s".to_owned(),
            age_key_file: OTHER_FILE.to_owned(),
            heartbeat_file: None,
            interval_seconds: INTERVAL,
            deadline_seconds: DEADLINE,
            tenants,
        };
        let euid = rustix::process::geteuid().as_raw();
        let mut out = stdout();
        (0..rounds).try_for_each(|round| {
            plan_targets(&settings, Path::new(MISSING_FILE), euid)
                .iter()
                .enumerate()
                .try_for_each(|(index, planned)| {
                    let outcome = planned
                        .as_ref()
                        .map_err(ToString::to_string)
                        .and_then(|target| write_snapshot(&collected, OffsetDateTime::now_utc(), target).map_err(|error| error.to_string()));
                    writeln!(out, "round {round} tenant {index}: {outcome:?}")
                })
        })?;
        Ok(())
    }
}


#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    linux::run()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
