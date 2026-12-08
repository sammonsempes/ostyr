#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::credential::{bind_secret, secret_lengths, settings_sops};
use ad_export::error::CredentialError;
use ad_export::settings::{parse_ad_export_settings, AdExportSettings};
use core_config::sops::{SopsFailure, SopsSettings};
use core_config::sops_run::SopsRun;
use secrecy::ExposeSecret;
use std::error::Error;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tempfile::TempDir;
use types::TestResult;


const PASSWORD_LENGTH: usize = 6;


const FAIL_EXIT: i32 = 3;


const MARKER: &str = "MARKERVALUE";


const MAX_CHAIN: usize = 8;


const EXECUTABLE: u32 = 0o755;


const PRIVATE_DIRECTORY: u32 = 0o700;


const PRIVATE_FILE: u32 = 0o600;


const GROUP_WRITABLE_FILE: u32 = 0o660;


const LONG_DEADLINE: Duration = Duration::from_secs(120);


const RECIPIENT_BODY_BYTES: usize = 58;


const IDENTITY: &str = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ";


const ENC_VALUE: &str = "ENC[AES256_GCM,data:abc,iv:abc,tag:abc,type:str]";


const SCRIPTS: [(&str, &str); 3] = [
    ("ok.sh", "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'pw-one'\n"),
    ("rotated.sh", "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'a-rotated-password'\n"),
    (
        "fail.sh",
        "#!/bin/sh\n/bin/cat >/dev/null\nprintf 'MARKERVALUE' >&2\nprintf 'MARKERVALUE'\nexit 3\n",
    ),
];


static SHARED: LazyLock<Result<TempDir, String>> = LazyLock::new(|| {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).map_err(|error| error.to_string())?;
    let home = directory.path().join("home");
    fs::create_dir(&home).map_err(|error| error.to_string())?;
    fs::set_permissions(&home, fs::Permissions::from_mode(EXECUTABLE)).map_err(|error| error.to_string())?;
    SCRIPTS.iter().try_for_each(|(name, text)| {
        let path = directory.path().join(name);
        fs::write(&path, text).map_err(|error| error.to_string())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(EXECUTABLE)).map_err(|error| error.to_string())
    })?;
    Ok(directory)
});


fn tool(name: &str) -> Result<SopsRun, Box<dyn Error>> {
    let directory = SHARED.as_ref().map_err(|error| error.clone())?;
    Ok(SopsRun {
        program: directory.path().join(name),
        home: directory.path().join("home"),
        deadline: LONG_DEADLINE,
    })
}


fn sops_file() -> String {
    format!(
        "bind:\n    password: {ENC_VALUE}\nsops:\n    kms: []\n    gcp_kms: []\n    azure_kv: []\n    hc_vault: []\n    pgp: []\n    age:\n        - recipient: age1{}\n          enc: |\n            -----BEGIN AGE ENCRYPTED FILE-----\n            abc\n            -----END AGE ENCRYPTED FILE-----\n    lastmodified: \"2024-01-01T00:00:00Z\"\n    mac: {ENC_VALUE}\n    version: 3.9.0\n",
        "q".repeat(RECIPIENT_BODY_BYTES)
    )
}


struct Lab {
    root: TempDir,
    settings: AdExportSettings,
    sops: SopsSettings,
}


fn lab() -> Result<Lab, Box<dyn Error>> {
    SHARED.as_ref().map_err(|error| error.clone())?;
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let secrets = root.path().join("secrets");
    fs::create_dir(&secrets)?;
    fs::set_permissions(&secrets, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    let key = root.path().join("age.key");
    fs::write(&key, format!("{IDENTITY}\n"))?;
    fs::set_permissions(&key, fs::Permissions::from_mode(PRIVATE_FILE))?;
    fs::write(secrets.join("ad.enc.yaml"), sops_file())?;
    let text = format!(
        "audit_file: '/var/log/a.log'\nsecrets_dir: '{}'\nage_key_file: '{}'\ninterval_seconds: 3600\ndeadline_seconds: 30\ntenants:\n  - name: 'acme'\n    snapshot_file: '/var/lib/ostyr/acme.json'\n    ldaps_url: 'ldaps://dc.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=x'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:ad.enc.yaml#bind.password'\n  - name: 'beta'\n    snapshot_file: '/var/lib/ostyr/beta.json'\n    ldaps_url: 'ldaps://dc2.example'\n    bind_dn: 'CN=svc'\n    base_dn: 'DC=y'\n    ca_file: '/etc/ca.pem'\n    bind_password: 'sops:link.enc.yaml#bind.password'\n",
        secrets.display(),
        key.display()
    );
    let settings = parse_ad_export_settings(&text, "settings.yaml")?;
    let sops = settings_sops(&settings, Arc::new(AtomicUsize::new(0)));
    Ok(Lab { root, settings, sops })
}


fn entry(lab: &Lab, index: usize) -> Result<&ad_export::settings::TenantEntry, Box<dyn Error>> {
    Ok(lab.settings.tenants.get(index).ok_or("no such tenant")?)
}


fn failure_of(lab: &Lab, script: &str) -> Result<CredentialError, Box<dyn Error>> {
    match bind_secret(entry(lab, 0)?, &lab.sops, &tool(script)?) {
        Err(error) => Ok(error),
        Ok(_) => Err("the secret was resolved".into()),
    }
}


#[test]
fn a_secret_is_resolved_and_a_rotation_is_seen_on_the_next_call() -> TestResult {
    let lab = lab()?;
    let first = bind_secret(entry(&lab, 0)?, &lab.sops, &tool("ok.sh")?)?;
    assert_eq!(first.expose_secret(), "pw-one");
    let second = bind_secret(entry(&lab, 0)?, &lab.sops, &tool("rotated.sh")?)?;
    assert_eq!(second.expose_secret(), "a-rotated-password");
    assert!(!format!("{first:?}").contains("pw-one"));
    Ok(())
}


#[test]
fn the_counter_is_shared_by_every_snapshot() -> TestResult {
    let lab = lab()?;
    let running = Arc::new(AtomicUsize::new(0));
    let first = settings_sops(&lab.settings, running.clone());
    let second = settings_sops(&lab.settings, running.clone());
    assert!(Arc::ptr_eq(&first.running, &second.running));
    assert_eq!(running.load(Ordering::SeqCst), 0);
    assert_eq!(first.secrets_dir, PathBuf::from(&lab.settings.secrets_dir));
    assert_eq!(first.age_key_file, PathBuf::from(&lab.settings.age_key_file));
    Ok(())
}


#[test]
fn lengths_name_the_tenant_and_nothing_else() -> TestResult {
    let lab = lab()?;
    fs::copy(lab.root.path().join("secrets/ad.enc.yaml"), lab.root.path().join("secrets/link.enc.yaml"))?;
    fs::set_permissions(lab.root.path().join("secrets/link.enc.yaml"), fs::Permissions::from_mode(PRIVATE_FILE))?;
    let lengths = secret_lengths(&lab.settings, &lab.sops, &tool("ok.sh")?)?;
    assert_eq!(lengths, [("acme".to_owned(), PASSWORD_LENGTH), ("beta".to_owned(), PASSWORD_LENGTH)]);
    Ok(())
}


#[test]
fn a_failing_tool_never_leaks_its_output() -> TestResult {
    let lab = lab()?;
    let error = failure_of(&lab, "fail.sh")?;
    let chain = std::iter::successors(Some(&error as &dyn Error), |cause: &&dyn Error| (*cause).source()).take(MAX_CHAIN);
    let text: String = chain.map(|cause| format!("{cause} {cause:?} ")).collect();
    assert!(!text.contains(MARKER), "{text}");
    assert!(text.contains("ad.enc.yaml#bind.password"), "{text}");
    let CredentialError::Sops(inner) = error;
    assert!(matches!(inner.kind, SopsFailure::Decrypt { exit: Some(FAIL_EXIT) }));
    Ok(())
}


#[test]
fn a_symlinked_or_group_writable_file_is_refused_with_a_fixed_class() -> TestResult {
    let lab = lab()?;
    let secrets = lab.root.path().join("secrets");
    symlink(secrets.join("ad.enc.yaml"), secrets.join("link.enc.yaml"))?;
    let linked = bind_secret(entry(&lab, 1)?, &lab.sops, &tool("ok.sh")?);
    let CredentialError::Sops(inner) = linked.err().ok_or("accepted")?;
    assert!(matches!(inner.kind, SopsFailure::File(_) | SopsFailure::Io { .. }), "{inner}");
    fs::set_permissions(secrets.join("ad.enc.yaml"), fs::Permissions::from_mode(GROUP_WRITABLE_FILE))?;
    let CredentialError::Sops(writable) = failure_of(&lab, "ok.sh")?;
    assert!(matches!(writable.kind, SopsFailure::File(_)), "{writable}");
    Ok(())
}


#[test]
fn a_missing_file_is_named_without_a_value() -> TestResult {
    let lab = lab()?;
    fs::remove_file(lab.root.path().join("secrets/ad.enc.yaml"))?;
    let error = failure_of(&lab, "ok.sh")?;
    assert!(error.to_string().starts_with("bind password: sops:ad.enc.yaml#bind.password"));
    Ok(())
}
