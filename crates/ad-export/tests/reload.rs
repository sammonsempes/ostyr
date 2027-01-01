#![cfg(target_os = "linux")]
#[path = "common/capture.rs"]
mod capture;
#[path = "common/types.rs"]
mod types;


use ad_export::error::{ServiceError, StartOnlyError};
use ad_export::reload::{
    check_start_only, first_then_file, fresh_salt, fresh_salt_from, load_served, read_salt, reload_context, salted_digest, served_state,
    start_only_of, subscriber, Served,
};
use ad_export::serve::{attach_engine, install_signals};
use ad_export::settings::parse_ad_export_settings;
use ad_export::types::{Salt, SALT_BYTES};
use capture::captured;
use core_audit::log::{append_declared, genesis_log};
use core_config::reload::{begin_stop, current_config, open_engine, reload, ReloadEngine, ReloadOutcome, RELOAD_DECLARED_KEYS};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use types::TestResult;


const SALT: Salt = [7; SALT_BYTES];


const OTHER_SALT: Salt = [9; SALT_BYTES];


const MARKER: &str = "MARKERDN";


const MANY: usize = 64;


const INTERVAL: u64 = 3_600;


const LONGER: u64 = 7_200;


const FILL: u8 = 5;


const EXTRA: usize = 3;


const OTHER_INDEX: usize = 7;


const PAIR: usize = 2;


const DIGEST_CHARS: usize = 64;


#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);


impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn text_of(store: &Shared) -> String {
    String::from_utf8_lossy(&store.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("no entropy"))
    }
}


#[derive(Clone)]
struct Tenant {
    name: String,
    snapshot: String,
    url: String,
    bind_dn: String,
    base_dn: String,
    ca: String,
    password: String,
}


fn tenant(root: &Path, index: usize) -> Tenant {
    Tenant {
        name: format!("t{index}"),
        snapshot: format!("{}/out/t{index}.json", root.display()),
        url: format!("ldaps://dc{index}.example"),
        bind_dn: format!("CN=svc{index}"),
        base_dn: format!("DC=t{index}"),
        ca: "/etc/ca.pem".to_owned(),
        password: format!("sops:ad{index}.enc.yaml#bind.password"),
    }
}


fn document(root: &Path, tenants: &[Tenant], audit: &str, interval: u64) -> String {
    let entries: String = tenants
        .iter()
        .map(|entry| {
            format!(
                "  - name: '{}'\n    snapshot_file: '{}'\n    ldaps_url: '{}'\n    bind_dn: '{}'\n    base_dn: '{}'\n    ca_file: '{}'\n    bind_password: '{}'\n",
                entry.name, entry.snapshot, entry.url, entry.bind_dn, entry.base_dn, entry.ca, entry.password
            )
        })
        .collect();
    format!(
        "audit_file: '{}/{audit}'\nsecrets_dir: '/etc/secrets'\nage_key_file: '/etc/age.key'\ninterval_seconds: {interval}\ndeadline_seconds: 20\ntenants:\n{entries}",
        root.display()
    )
}


struct Setup {
    root: tempfile::TempDir,
    file: std::path::PathBuf,
    audit: Shared,
    engine: Arc<ReloadEngine<Served>>,
}


fn setup(tenants: &[Tenant], interval: u64) -> Result<Setup, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let file = root.path().join("settings.yaml");
    let local: Vec<Tenant> = tenants
        .iter()
        .map(|entry| Tenant {
            snapshot: entry.snapshot.replace("/srv", &root.path().display().to_string()),
            ..entry.clone()
        })
        .collect();
    fs::write(&file, document(root.path(), &local, "audit.log", interval))?;
    let first = load_served(&file, SALT)?;
    let start = start_only_of(&first.settings);
    let audit = Shared::default();
    let log = Arc::new(genesis_log(audit.clone()));
    let engine = Arc::new(open_engine(
        first_then_file(first, file.clone()),
        served_state,
        vec![subscriber(start)],
        Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)),
        reload_context(),
    )?);
    Ok(Setup { root, file, audit, engine })
}


fn rewrite(setup: &Setup, tenants: &[Tenant], audit: &str, interval: u64) -> io::Result<()> {
    fs::write(&setup.file, document(setup.root.path(), tenants, audit, interval))
}


fn served_of(text: &str) -> Result<Served, Box<dyn std::error::Error>> {
    Ok(Served {
        settings: parse_ad_export_settings(text, "settings.yaml")?,
        salt: SALT,
    })
}


#[test]
fn the_salt_is_32_bytes_from_the_reader_and_every_failure_is_named() -> TestResult {
    let mut bytes: &[u8] = &[FILL; SALT_BYTES + EXTRA];
    assert_eq!(read_salt(&mut bytes)?, [FILL; SALT_BYTES]);
    let mut short: &[u8] = &[FILL; SALT_BYTES - 1];
    assert!(matches!(read_salt(&mut short), Err(ServiceError::Salt(_))));
    assert!(matches!(read_salt(&mut Failing), Err(ServiceError::Salt(_))));
    let missing = fresh_salt_from(Path::new("/nonexistent/urandom")).err().ok_or("read a missing source")?;
    assert!(missing.to_string().starts_with("salt_unreadable"));
    assert_ne!(fresh_salt()?, fresh_salt()?);
    Ok(())
}


#[test]
fn the_state_has_one_key_per_field_and_the_bind_account_only_as_a_salted_digest() -> TestResult {
    let root = Path::new("/srv");
    let mut first = tenant(root, 0);
    first.bind_dn = format!("CN={MARKER}");
    let mut second = tenant(root, 1);
    second.bind_dn = first.bind_dn.clone();
    let served = served_of(&document(root, &[first, second], "audit.log", INTERVAL))?;
    let state = served_state(&served);
    let keys: Vec<&str> = state.keys().map(String::as_str).collect();
    let expected = [
        "age_key_file",
        "audit_file",
        "deadline_seconds",
        "heartbeat_file",
        "interval_seconds",
        "secrets_dir",
        "tenants[0].base_dn",
        "tenants[0].bind_dn",
        "tenants[0].bind_password",
        "tenants[0].ca_file",
        "tenants[0].ldaps_url",
        "tenants[0].name",
        "tenants[0].snapshot_file",
        "tenants[1].base_dn",
        "tenants[1].bind_dn",
        "tenants[1].bind_password",
        "tenants[1].ca_file",
        "tenants[1].ldaps_url",
        "tenants[1].name",
        "tenants[1].snapshot_file",
    ];
    assert_eq!(keys, expected);
    assert!(state.values().all(|value| !value.contains(MARKER)));
    let dn_a = state.get("tenants[0].bind_dn").ok_or("missing")?;
    let dn_b = state.get("tenants[1].bind_dn").ok_or("missing")?;
    assert_eq!(dn_a.len(), DIGEST_CHARS);
    assert_ne!(dn_a, dn_b, "the same account in two tenants must not show equal");
    assert_eq!(state.get("tenants[0].ldaps_url").map(String::as_str), Some("ldaps://dc0.example"));
    let salted = Served {
        salt: OTHER_SALT,
        ..served_of(&document(root, &[tenant(root, 0)], "audit.log", INTERVAL))?
    };
    assert_ne!(salted_digest(&SALT, "k", "v"), salted_digest(&salted.salt, "k", "v"));
    assert_ne!(salted_digest(&SALT, "k", "v"), salted_digest(&SALT, "k", "w"));
    assert_ne!(salted_digest(&SALT, "k", "v"), salted_digest(&SALT, "j", "v"));
    assert!(state.get("tenants[0].bind_password").is_some_and(|value| value.len() == DIGEST_CHARS));
    Ok(())
}


fn start_of(root: &Path) -> Result<ad_export::reload::StartOnly, Box<dyn std::error::Error>> {
    Ok(start_only_of(
        &served_of(&document(root, &[tenant(root, 0), tenant(root, 1)], "audit.log", INTERVAL))?.settings,
    ))
}


#[test]
fn every_start_only_field_is_refused_by_name_and_the_live_fields_pass() -> TestResult {
    let root = Path::new("/srv");
    let start = start_of(root)?;
    let base = [tenant(root, 0), tenant(root, 1)];
    let check = |text: String| -> Result<Result<(), StartOnlyError>, Box<dyn std::error::Error>> { Ok(check_start_only(&start, &served_of(&text)?)) };
    assert_eq!(check(document(root, &base, "audit.log", INTERVAL))?, Ok(()));
    assert_eq!(
        check(document(root, &base, "other.log", INTERVAL))?,
        Err(StartOnlyError::Field("audit_file"))
    );
    let text = document(root, &base, "audit.log", INTERVAL);
    assert_eq!(
        check(text.replace("/etc/secrets", "/etc/other"))?,
        Err(StartOnlyError::Field("secrets_dir"))
    );
    assert_eq!(
        check(text.replace("/etc/age.key", "/etc/other.key"))?,
        Err(StartOnlyError::Field("age_key_file"))
    );
    assert_eq!(
        check(document(root, &base[..1], "audit.log", INTERVAL))?,
        Err(StartOnlyError::TenantCount)
    );
    let renamed = Tenant {
        name: "zz".to_owned(),
        ..base[1].clone()
    };
    assert_eq!(
        check(document(root, &[base[0].clone(), renamed], "audit.log", INTERVAL))?,
        Err(StartOnlyError::TenantField { index: 1, field: "name" })
    );
    let moved = Tenant {
        snapshot: format!("{}/out/other.json", root.display()),
        ..base[0].clone()
    };
    assert_eq!(
        check(document(root, &[moved, base[1].clone()], "audit.log", INTERVAL))?,
        Err(StartOnlyError::TenantField {
            index: 0,
            field: "snapshot_file"
        })
    );
    let live = Tenant {
        url: "ldaps://elsewhere.example".to_owned(),
        bind_dn: "CN=new".to_owned(),
        base_dn: "DC=new".to_owned(),
        password: "sops:new.enc.yaml#bind.password".to_owned(),
        ..base[0].clone()
    };
    assert_eq!(check(document(root, &[live, base[1].clone()], "audit.log", LONGER))?, Ok(()));
    let refusal = StartOnlyError::TenantField {
        index: OTHER_INDEX,
        field: "name",
    }
    .to_string();
    assert!(refusal.contains("settings.tenants[7].name") && !refusal.contains(MARKER));
    Ok(())
}


#[test]
fn a_changed_password_reference_is_applied_and_audited_with_its_field_only() -> TestResult {
    let root = Path::new("/srv");
    let setup = setup(&[tenant(root, 0), tenant(root, 1)], INTERVAL)?;
    let mut changed = [tenant(setup.root.path(), 0), tenant(setup.root.path(), 1)];
    changed[0].password = "sops:wrong.enc.yaml#bind.password".to_owned();
    changed[0].bind_dn = format!("CN={MARKER}");
    rewrite(&setup, &changed, "audit.log", INTERVAL)?;
    let (outcome, log) = captured(|| reload(&setup.engine));
    assert!(matches!(outcome, ReloadOutcome::Applied { .. }), "{outcome:?}");
    let audit = text_of(&setup.audit);
    assert!(audit.contains("applied"), "{audit}");
    assert!(audit.contains("tenants[0].bind_password") && audit.contains("tenants[0].bind_dn"));
    assert!(!audit.contains("tenants[1]"), "{audit}");
    assert!(!audit.contains(MARKER) && !log.contains(MARKER));
    assert!(!audit.contains("wrong.enc") && !log.contains("wrong.enc"));
    assert!(log.contains("apply from the next round"));
    assert_eq!(current_config(&setup.engine).settings.tenants.len(), PAIR);
    Ok(())
}


#[test]
fn a_changed_password_reference_alone_names_only_that_key() -> TestResult {
    let root = Path::new("/srv");
    let setup = setup(&[tenant(root, 0)], INTERVAL)?;
    let mut changed = [tenant(setup.root.path(), 0)];
    changed[0].password = "sops:wrong.enc.yaml#bind.password".to_owned();
    rewrite(&setup, &changed, "audit.log", INTERVAL)?;
    let outcome = reload(&setup.engine);
    assert_eq!(
        outcome,
        ReloadOutcome::Applied {
            keys: vec!["tenants[0].bind_password".to_owned()]
        }
    );
    assert!(text_of(&setup.audit).contains("tenants[0].bind_password"));
    Ok(())
}


#[test]
fn a_swapped_snapshot_file_a_reorder_a_new_audit_file_and_a_broken_file_are_each_denied_with_the_old_settings_kept() -> TestResult {
    let root = Path::new("/srv");
    let setup = setup(&[tenant(root, 0), tenant(root, 1)], INTERVAL)?;
    let base = [tenant(setup.root.path(), 0), tenant(setup.root.path(), 1)];
    let swapped = [
        Tenant {
            snapshot: base[1].snapshot.clone(),
            ..base[0].clone()
        },
        Tenant {
            snapshot: base[0].snapshot.clone(),
            ..base[1].clone()
        },
    ];
    let reordered = [base[1].clone(), base[0].clone()];
    let cases = [
        (document(setup.root.path(), &swapped, "audit.log", INTERVAL), "tenants[0].snapshot_file"),
        (document(setup.root.path(), &reordered, "audit.log", INTERVAL), "tenants[0].name"),
        (document(setup.root.path(), &base, "other.log", INTERVAL), "settings.audit_file"),
        (
            format!("{MARKER}: 1\n{}", document(setup.root.path(), &base, "audit.log", INTERVAL)),
            "settings",
        ),
        (
            document(setup.root.path(), &base, "audit.log", INTERVAL).replace("interval_seconds: 3600", &format!("interval_seconds: {MARKER}")),
            "settings",
        ),
    ];
    cases.iter().try_for_each(|(text, field)| -> TestResult {
        fs::write(&setup.file, text)?;
        let before = text_of(&setup.audit).len();
        let (outcome, log) = captured(|| reload(&setup.engine));
        let reason = match outcome {
            ReloadOutcome::Refused { reason } => Ok(reason),
            other => Err(format!("{field}: {other:?}")),
        }?;
        assert!(reason.contains(field), "{field}: {reason}");
        let added = text_of(&setup.audit).split_off(before);
        assert!(added.contains("refused") && added.contains("denied"), "{added}");
        assert!(!added.contains(MARKER) && !log.contains(MARKER), "{added}\n{log}");
        let current = current_config(&setup.engine);
        assert_eq!(
            current.settings.tenants.first().map(|entry| entry.snapshot_file.clone()),
            Some(base[0].snapshot.clone())
        );
        assert_eq!(current.settings.audit_file, format!("{}/audit.log", setup.root.path().display()));
        Ok(())
    })
}


#[test]
fn a_reload_swapping_the_directory_of_two_tenants_is_accepted_and_each_file_stays_its_own() -> TestResult {
    let root = Path::new("/srv");
    let setup = setup(&[tenant(root, 0), tenant(root, 1)], INTERVAL)?;
    let base = [tenant(setup.root.path(), 0), tenant(setup.root.path(), 1)];
    let swapped = [
        Tenant {
            url: base[1].url.clone(),
            bind_dn: base[1].bind_dn.clone(),
            base_dn: base[1].base_dn.clone(),
            ..base[0].clone()
        },
        Tenant {
            url: base[0].url.clone(),
            bind_dn: base[0].bind_dn.clone(),
            base_dn: base[0].base_dn.clone(),
            ..base[1].clone()
        },
    ];
    rewrite(&setup, &swapped, "audit.log", INTERVAL)?;
    let outcome = reload(&setup.engine);
    assert!(matches!(outcome, ReloadOutcome::Applied { .. }), "{outcome:?}");
    let audit = text_of(&setup.audit);
    assert!(audit.contains("tenants[0].base_dn") && audit.contains("tenants[1].base_dn"));
    assert!(audit.contains("tenants[0].ldaps_url"));
    let now = current_config(&setup.engine);
    let files: Vec<(&str, &str)> = now
        .settings
        .tenants
        .iter()
        .map(|entry| (entry.name.as_str(), entry.snapshot_file.as_str()))
        .collect();
    assert_eq!(files, vec![("t0", base[0].snapshot.as_str()), ("t1", base[1].snapshot.as_str())]);
    assert_eq!(now.settings.tenants.first().map(|entry| entry.base_dn.as_str()), Some("DC=t1"));
    Ok(())
}


#[test]
fn sixty_four_tenants_each_changed_in_five_fields_hit_the_key_cap_with_its_marker() -> TestResult {
    let root = Path::new("/srv");
    let tenants: Vec<Tenant> = (0..MANY).map(|index| tenant(root, index)).collect();
    let setup = setup(&tenants, INTERVAL)?;
    let changed: Vec<Tenant> = (0..MANY)
        .map(|index| Tenant {
            url: format!("ldaps://new{index}.example"),
            bind_dn: format!("CN={MARKER}{index}"),
            base_dn: format!("DC=new{index}"),
            ca: format!("/etc/ca{index}.pem"),
            password: format!("sops:new{index}.enc.yaml#bind.password"),
            ..tenant(setup.root.path(), index)
        })
        .collect();
    rewrite(&setup, &changed, "audit.log", INTERVAL)?;
    let (outcome, log) = captured(|| reload(&setup.engine));
    assert!(matches!(outcome, ReloadOutcome::Applied { .. }), "{outcome:?}");
    let audit = text_of(&setup.audit);
    assert!(audit.contains("more keys omitted"), "no cap marker in {} bytes", audit.len());
    assert!(!audit.contains(MARKER) && !log.contains(MARKER));
    Ok(())
}


#[test]
fn an_unchanged_file_is_unchanged_and_a_stopping_engine_reloads_nothing() -> TestResult {
    let root = Path::new("/srv");
    let setup = setup(&[tenant(root, 0)], INTERVAL)?;
    assert_eq!(reload(&setup.engine), ReloadOutcome::Unchanged);
    begin_stop(&setup.engine);
    let changed = [Tenant {
        url: "ldaps://elsewhere.example".to_owned(),
        ..tenant(setup.root.path(), 0)
    }];
    rewrite(&setup, &changed, "audit.log", INTERVAL)?;
    assert_eq!(reload(&setup.engine), ReloadOutcome::Stopping);
    Ok(())
}


#[test]
fn the_engine_is_attached_to_the_signal_thread_and_a_stop_that_came_first_is_passed_on() -> TestResult {
    let root = Path::new("/srv");
    let setup = setup(&[tenant(root, 0)], INTERVAL)?;
    let early = install_signals()?;
    attach_engine(&early, &setup.engine);
    assert!(!setup.engine.stopping.load(Ordering::SeqCst));
    let (_, log) = captured(|| attach_engine(&early, &setup.engine));
    assert!(log.contains("attached twice"));
    let late = install_signals()?;
    late.stop.store(true, Ordering::SeqCst);
    attach_engine(&late, &setup.engine);
    assert!(setup.engine.stopping.load(Ordering::SeqCst));
    Ok(())
}
