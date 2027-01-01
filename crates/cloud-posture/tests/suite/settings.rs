use crate::fake::scratch;
use crate::types::TestResult;
use cloud_posture::settings::{
    absolute, budget_fits, clusters_that_fit, load_settings, open_secrets_directory, open_settings_engine, settings_state, start_only_changed,
    validate_settings, within, PostureSettings, MAX_DEADLINE_SECONDS, MAX_INTERVAL_SECONDS, MAX_SETTINGS_BYTES, MAX_STATEMENT_DEADLINE_SECONDS,
    MIN_INTERVAL_SECONDS,
};
use core_audit::log::{append_declared, open_file_log};
use core_config::reload::{current_config, reload, ReloadOutcome, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use std::fs::Permissions;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::Path;
use std::sync::Arc;


const INTERVAL: u64 = 3_600;


const DEADLINE: u64 = 600;


const STATEMENT: u64 = 120;


const CHANGED_INTERVAL: u64 = 7_200;


const GROUP_WRITABLE: u32 = 0o770;


const NINE_KEYS: usize = 9;


const TWO_RECORDS: usize = 2;


const THREE_RECORDS: usize = 3;


const TWO_FIELD: u64 = 2;


const OWNER_ONLY: u32 = 0o700;


const FILE_MODE: u32 = 0o644;


const SIX: usize = 6;


const SIX_FIT: u64 = 6;


fn good() -> PostureSettings {
    PostureSettings {
        tenant: "lab".to_owned(),
        pg_settings: "/etc/ostyr/pg.yaml".into(),
        audit_file: "/var/log/ostyr/posture-audit.log".into(),
        secrets_directory: "/srv/secrets".into(),
        work_directory: "/var/lib/ostyr/posture".into(),
        declarations_file: "/etc/ostyr/posture-clusters.yaml".into(),
        interval_seconds: INTERVAL,
        deadline_seconds: DEADLINE,
        statement_deadline_seconds: STATEMENT,
    }
}


fn text_of(settings: &PostureSettings) -> String {
    format!(
        "tenant: {}\npg_settings: {}\naudit_file: {}\nsecrets_directory: {}\nwork_directory: {}\ndeclarations_file: {}\n\
         interval_seconds: {}\ndeadline_seconds: {}\nstatement_deadline_seconds: {}\n",
        settings.tenant,
        settings.pg_settings.display(),
        settings.audit_file.display(),
        settings.secrets_directory.display(),
        settings.work_directory.display(),
        settings.declarations_file.display(),
        settings.interval_seconds,
        settings.deadline_seconds,
        settings.statement_deadline_seconds
    )
}


fn put_settings(file: &Path, text: impl AsRef<[u8]>) -> TestResult {
    std::fs::write(file, text)?;
    std::fs::set_permissions(file, Permissions::from_mode(FILE_MODE))?;
    Ok(())
}


fn audit_into(path: &Path) -> Result<Box<SharedAuditFn>, Box<dyn std::error::Error>> {
    let log = Arc::new(open_file_log(path)?);
    Ok(Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)))
}


#[test]
fn a_good_file_loads_and_every_bound_is_named() -> TestResult {
    let directory = scratch()?;
    let file = directory.path().join("posture.yaml");
    put_settings(&file, text_of(&good()))?;
    assert_eq!(load_settings(&file)?, good());
    let refused = [
        PostureSettings {
            tenant: "-x".to_owned(),
            ..good()
        },
        PostureSettings {
            tenant: "all".to_owned(),
            ..good()
        },
        PostureSettings {
            secrets_directory: "secrets".into(),
            ..good()
        },
        PostureSettings {
            work_directory: "work".into(),
            ..good()
        },
        PostureSettings {
            declarations_file: "clusters.yaml".into(),
            ..good()
        },
        PostureSettings {
            interval_seconds: MIN_INTERVAL_SECONDS - 1,
            deadline_seconds: 1,
            ..good()
        },
        PostureSettings {
            interval_seconds: MAX_INTERVAL_SECONDS + 1,
            ..good()
        },
        PostureSettings {
            deadline_seconds: 0,
            ..good()
        },
        PostureSettings {
            deadline_seconds: MAX_DEADLINE_SECONDS + 1,
            interval_seconds: MAX_INTERVAL_SECONDS,
            ..good()
        },
        PostureSettings {
            deadline_seconds: MIN_INTERVAL_SECONDS + 1,
            interval_seconds: MIN_INTERVAL_SECONDS,
            ..good()
        },
        PostureSettings {
            deadline_seconds: MIN_INTERVAL_SECONDS,
            interval_seconds: MIN_INTERVAL_SECONDS,
            ..good()
        },
        PostureSettings {
            statement_deadline_seconds: STATEMENT - 1,
            ..good()
        },
        PostureSettings {
            statement_deadline_seconds: MAX_STATEMENT_DEADLINE_SECONDS + 1,
            ..good()
        },
    ];
    refused.iter().try_for_each(|settings| {
        assert!(validate_settings(settings).is_err(), "{settings:?}");
        put_settings(&file, text_of(settings))?;
        assert!(load_settings(&file).is_err(), "{settings:?}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}


#[test]
fn an_unknown_or_missing_field_refuses_the_file() -> TestResult {
    let directory = scratch()?;
    let file = directory.path().join("posture.yaml");
    put_settings(&file, format!("{}prowler_program: /tmp/evil\n", text_of(&good())))?;
    assert!(load_settings(&file).is_err());
    put_settings(&file, "tenant: lab\n")?;
    assert!(load_settings(&file).is_err());
    Ok(())
}


#[test]
fn the_helpers_name_their_field_and_range() -> TestResult {
    assert!(within("f", 1, 1, TWO_FIELD).is_ok());
    assert!(within("f", TWO_FIELD + 1, 1, TWO_FIELD).is_err());
    assert!(absolute("f", Path::new("/a")).is_ok());
    assert!(absolute("f", Path::new("a")).is_err());
    Ok(())
}


#[test]
fn the_cycle_budget_counts_clusters_that_fit_the_interval() -> TestResult {
    assert_eq!(clusters_that_fit(DEADLINE, INTERVAL), SIX_FIT);
    assert_eq!(clusters_that_fit(0, INTERVAL), 0);
    assert!(budget_fits(SIX, DEADLINE, INTERVAL));
    assert!(!budget_fits(SIX + 1, DEADLINE, INTERVAL));
    assert!(budget_fits(0, DEADLINE, INTERVAL));
    assert!(!budget_fits(1, 0, INTERVAL));
    Ok(())
}


#[test]
fn only_the_three_live_values_may_change() -> TestResult {
    let live = PostureSettings {
        interval_seconds: CHANGED_INTERVAL,
        deadline_seconds: 1,
        statement_deadline_seconds: STATEMENT + 1,
        ..good()
    };
    assert!(!start_only_changed(&good(), &live));
    let start_only = [
        PostureSettings {
            tenant: "other".to_owned(),
            ..good()
        },
        PostureSettings {
            pg_settings: "/x".into(),
            ..good()
        },
        PostureSettings {
            audit_file: "/x".into(),
            ..good()
        },
        PostureSettings {
            secrets_directory: "/x".into(),
            ..good()
        },
        PostureSettings {
            work_directory: "/x".into(),
            ..good()
        },
        PostureSettings {
            declarations_file: "/x".into(),
            ..good()
        },
    ];
    assert!(start_only.iter().all(|changed| start_only_changed(&good(), changed)));
    assert_eq!(settings_state(&good()).len(), NINE_KEYS);
    Ok(())
}


#[test]
fn the_engine_applies_live_values_and_audits_a_start_only_change_denied_under_all() -> TestResult {
    let directory = scratch()?;
    let file = directory.path().join("posture.yaml");
    let audit_file = directory.path().join("audit.log");
    put_settings(&file, text_of(&good()))?;
    let engine = open_settings_engine(&file, load_settings(&file)?, audit_into(&audit_file)?)?;
    std::fs::write(
        &file,
        text_of(&PostureSettings {
            interval_seconds: CHANGED_INTERVAL,
            ..good()
        }),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    std::fs::write(
        &file,
        text_of(&PostureSettings {
            tenant: "other".to_owned(),
            ..good()
        }),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    std::fs::write(
        &file,
        text_of(&PostureSettings {
            interval_seconds: 1,
            ..good()
        }),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let log = std::fs::read_to_string(&audit_file)?;
    assert_eq!(log.lines().count(), THREE_RECORDS);
    assert!(log.lines().all(|line| line.contains("\"tenant\":\"all\"")), "{log}");
    assert_eq!(log.matches("denied").count(), TWO_RECORDS);
    Ok(())
}


#[test]
fn the_secrets_directory_is_opened_through_the_trusted_check() -> TestResult {
    let directory = scratch()?;
    let secrets = directory.path().join("secrets");
    std::fs::create_dir(&secrets)?;
    std::fs::set_permissions(&secrets, Permissions::from_mode(OWNER_ONLY))?;
    let settings = PostureSettings {
        secrets_directory: secrets.clone(),
        ..good()
    };
    let uid = rustix::process::geteuid().as_raw();
    assert!(open_secrets_directory(&settings, uid).is_ok());
    std::fs::set_permissions(&secrets, Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(open_secrets_directory(&settings, uid).is_err());
    Ok(())
}


const NOBODY: u32 = 65_534;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


fn make_symlink(file: &Path) -> TestResult {
    let target = file.with_extension("real");
    std::fs::rename(file, &target)?;
    symlink(&target, file)?;
    Ok(())
}


fn make_group_writable(file: &Path) -> TestResult {
    std::fs::set_permissions(file, Permissions::from_mode(GROUP_WRITABLE))?;
    Ok(())
}


fn make_hard_link(file: &Path) -> TestResult {
    std::fs::hard_link(file, file.with_extension("hard"))?;
    Ok(())
}


fn make_too_large(file: &Path) -> TestResult {
    let mut big = text_of(&good()).into_bytes();
    big.resize(usize::try_from(MAX_SETTINGS_BYTES)? + 1, b'#');
    put_settings(file, big)
}


fn make_not_utf8(file: &Path) -> TestResult {
    let mut bytes = text_of(&good()).into_bytes();
    bytes.extend_from_slice(b"# ");
    bytes.extend_from_slice(&NOT_UTF8);
    put_settings(file, bytes)
}


fn make_foreign_owner(file: &Path) -> TestResult {
    chown(file, Some(NOBODY), None)?;
    Ok(())
}


fn make_missing(file: &Path) -> TestResult {
    std::fs::remove_file(file)?;
    Ok(())
}


struct Refusal {
    name: &'static str,
    category: &'static str,
    make: fn(&Path) -> TestResult,
}


fn refusals() -> Vec<Refusal> {
    let owner = rustix::process::geteuid().is_root().then_some(Refusal {
        name: "owner",
        category: "owner",
        make: make_foreign_owner,
    });
    [
        Refusal {
            name: "symlink",
            category: "symlink",
            make: make_symlink,
        },
        Refusal {
            name: "mode",
            category: "mode",
            make: make_group_writable,
        },
        Refusal {
            name: "links",
            category: "links",
            make: make_hard_link,
        },
        Refusal {
            name: "too_large",
            category: "too_large",
            make: make_too_large,
        },
        Refusal {
            name: "not_utf8",
            category: "not_utf8",
            make: make_not_utf8,
        },
        Refusal {
            name: "missing",
            category: "io: No such file",
            make: make_missing,
        },
    ]
    .into_iter()
    .chain(owner)
    .collect()
}


#[test]
fn the_settings_file_is_refused_at_open_for_each_untrusted_form() -> TestResult {
    refusals().into_iter().try_for_each(
        |Refusal {
             name,
             category,
             make: refuse,
         }| {
            let directory = scratch()?;
            let file = directory.path().join("posture.yaml");
            put_settings(&file, text_of(&good()))?;
            refuse(&file)?;
            let refusal = load_settings(&file).err().ok_or("the file was accepted")?.to_string();
            assert!(refusal.contains(category), "{name}: {refusal}");
            Ok::<(), Box<dyn std::error::Error>>(())
        },
    )
}


#[test]
fn the_settings_file_is_refused_at_reload_for_each_untrusted_form_keeping_the_old_snapshot() -> TestResult {
    refusals().into_iter().try_for_each(
        |Refusal {
             name,
             category,
             make: refuse,
         }| {
            let directory = scratch()?;
            let file = directory.path().join("posture.yaml");
            let audit_file = directory.path().join("audit.log");
            put_settings(&file, text_of(&good()))?;
            let engine = open_settings_engine(&file, load_settings(&file)?, audit_into(&audit_file)?)?;
            refuse(&file)?;
            assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{name}");
            assert_eq!(current_config(&engine).interval_seconds, INTERVAL, "{name}");
            let log = std::fs::read_to_string(&audit_file)?;
            assert!(log.contains("denied"), "{name}: {log}");
            assert!(log.contains(category), "{name}: {log}");
            Ok::<(), Box<dyn std::error::Error>>(())
        },
    )
}


#[test]
fn a_deadline_must_be_below_the_interval_at_open_and_at_reload_keeping_the_old_snapshot() -> TestResult {
    let below = PostureSettings {
        interval_seconds: MIN_INTERVAL_SECONDS,
        deadline_seconds: MIN_INTERVAL_SECONDS - 1,
        ..good()
    };
    let equal = PostureSettings {
        deadline_seconds: MIN_INTERVAL_SECONDS,
        ..below.clone()
    };
    assert!(validate_settings(&below).is_ok());
    let directory = scratch()?;
    let file = directory.path().join("posture.yaml");
    let audit_file = directory.path().join("audit.log");
    put_settings(&file, text_of(&equal))?;
    let refusal = load_settings(&file).err().ok_or("equal was accepted")?.to_string();
    assert!(refusal.contains("must be below interval_seconds"), "{refusal}");
    put_settings(&file, text_of(&good()))?;
    let engine = open_settings_engine(&file, load_settings(&file)?, audit_into(&audit_file)?)?;
    put_settings(&file, text_of(&equal))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).interval_seconds, INTERVAL);
    put_settings(&file, text_of(&below))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).deadline_seconds, MIN_INTERVAL_SECONDS - 1);
    Ok(())
}
