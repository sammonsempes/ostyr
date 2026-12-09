use ad_export::collect::{Collected, SearchCounts};
use ad_export::credential::settings_sops;
use ad_export::isolate::Isolation;
use ad_export::round::Context;
use ad_export::settings::{parse_ad_export_settings, AdExportSettings, TenantEntry};
use core_config::sops_run::SopsRun;
use secrecy::SecretString;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;


pub const SMALL_DEADLINE: u64 = 20;


pub struct Lab {
    pub root: TempDir,
    pub settings: AdExportSettings,
    pub file: String,
}


/// A settings file on disk with `tenants` tenants, each with its own output directory under the root.
pub fn lab(tenants: usize) -> Result<Lab, Box<dyn Error>> {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let entries: String = (0..tenants)
        .map(|index| {
            format!(
                "  - name: 't{index}'\n    snapshot_file: '{}/d{index}/t{index}.json'\n    ldaps_url: 'ldaps://dc{index}.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=t{index}'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n",
                root.path().display()
            )
        })
        .collect();
    (0..tenants).try_for_each(|index| fs::create_dir(root.path().join(format!("d{index}"))))?;
    let file = root.path().join("settings.yaml").display().to_string();
    let text = format!(
        "audit_file: '/var/log/a.log'\nsecrets_dir: '/etc/secrets'\nage_key_file: '/etc/age.key'\ninterval_seconds: 3600\ndeadline_seconds: {SMALL_DEADLINE}\ntenants:\n{entries}"
    );
    fs::write(&file, &text)?;
    let settings = parse_ad_export_settings(&text, &file)?;
    Ok(Lab { root, settings, file })
}


pub fn snapshot_path(lab: &Lab, index: usize) -> PathBuf {
    lab.root.path().join(format!("d{index}")).join(format!("t{index}.json"))
}


pub fn collected_for(entry: &TenantEntry) -> Collected {
    Collected {
        entries: vec![format!("{{\"dn\":\"{}\"}}", entry.name).into_bytes()],
        counts: SearchCounts {
            entries: 1,
            pages: 1,
            ..SearchCounts::default()
        },
    }
}


pub fn password_of(entry: &TenantEntry, round: usize) -> SecretString {
    SecretString::from(format!("pw-{}-{round}", entry.name))
}


pub fn context_of(lab: &Lab) -> Context {
    Context {
        isolation: Isolation {
            prlimit: "/nonexistent/prlimit".into(),
            program: "/nonexistent/program".into(),
        },
        sops: settings_sops(&lab.settings, Arc::new(AtomicUsize::new(0))),
        run: SopsRun {
            program: "/nonexistent/sops".into(),
            home: "/nonexistent".into(),
            deadline: Duration::from_secs(1),
        },
    }
}
