use crate::fake::scratch;
use crate::types::TestResult;
use cloud_posture::declarations::{MAX_CLUSTERS, MAX_DECLARATION_BYTES};
use cloud_posture::declared::{declarations_reason, declarations_state, open_declarations_engine, read_declarations};
use cloud_posture::error::DeclarationError;
use cloud_posture::settings::PostureSettings;
use core_audit::log::{append_declared, open_file_log};
use core_config::reload::{current_config, reload, ReloadOutcome, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use std::fs::Permissions;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;


const TENANT: &str = "lab";


const FILE_MODE: u32 = 0o644;


const GROUP_WRITABLE_MODE: u32 = 0o664;


const TWO: usize = 2;


const NINE: usize = 9;


const EIGHT: usize = 8;


const INTERVAL: u64 = 3_600;


const DEADLINE: u64 = 600;


const STATEMENT: u64 = 120;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


fn document(tenant: &str, names: &[&str]) -> String {
    let entries = names
        .iter()
        .map(|name| format!("  - name: \"{name}\"\n    kubeconfig_file: \"{name}.yaml\"\n    context: \"ctx-{name}\"\n"))
        .collect::<String>();
    format!("tenant: {tenant}\nclusters:\n{entries}")
}


fn put_file(path: &Path, text: &[u8]) -> TestResult {
    std::fs::write(path, text)?;
    std::fs::set_permissions(path, Permissions::from_mode(FILE_MODE))?;
    Ok(())
}


struct Setup {
    directory: tempfile::TempDir,
    file: PathBuf,
    audit_file: PathBuf,
}


fn setup(text: &str) -> Result<Setup, Box<dyn std::error::Error>> {
    let directory = scratch()?;
    let file = directory.path().join("clusters.yaml");
    put_file(&file, text.as_bytes())?;
    let audit_file = directory.path().join("audit.log");
    Ok(Setup { directory, file, audit_file })
}


fn settings_of(setup: &Setup) -> PostureSettings {
    PostureSettings {
        tenant: TENANT.to_owned(),
        pg_settings: "/etc/ostyr/pg.yaml".into(),
        audit_file: setup.audit_file.clone(),
        secrets_directory: "/srv/secrets".into(),
        work_directory: "/var/lib/ostyr/posture".into(),
        declarations_file: setup.file.clone(),
        interval_seconds: INTERVAL,
        deadline_seconds: DEADLINE,
        statement_deadline_seconds: STATEMENT,
    }
}


fn audit_of(setup: &Setup) -> Result<Box<SharedAuditFn>, Box<dyn std::error::Error>> {
    let log = Arc::new(open_file_log(&setup.audit_file)?);
    Ok(Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)))
}


fn refusal_of(setup: &Setup, bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    put_file(&setup.file, bytes)?;
    Ok(read_declarations(&setup.file, Path::new("/srv/secrets"), TENANT).map_or_else(|error| error.to_string(), |_accepted| String::new()))
}


#[test]
fn a_good_file_is_read_through_the_trusted_open_and_keeps_every_cluster() -> TestResult {
    let setup = setup(&document(TENANT, &["a", "b"]))?;
    let declarations = read_declarations(&setup.file, Path::new("/srv/secrets"), TENANT)?;
    assert_eq!(declarations.clusters.len(), TWO);
    let state = declarations_state(&declarations);
    assert_eq!(state.get("tenant").map(String::as_str), Some(TENANT));
    assert!(state.contains_key("cluster:a") && state.contains_key("refused"));
    Ok(())
}


#[test]
fn another_tenant_in_the_file_is_refused_at_open_and_at_reload_keeping_the_old_snapshot() -> TestResult {
    let setup = setup(&document("other", &["a"]))?;
    assert!(open_declarations_engine(&settings_of(&setup), audit_of(&setup)?).is_err());
    put_file(&setup.file, document(TENANT, &["a"]).as_bytes())?;
    let engine = open_declarations_engine(&settings_of(&setup), audit_of(&setup)?)?;
    put_file(&setup.file, document("other", &["a", "b"]).as_bytes())?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("tenant differs")));
    assert_eq!(current_config(&engine).clusters.len(), 1);
    let log = std::fs::read_to_string(&setup.audit_file)?;
    assert!(log.contains("denied") && log.contains("\"tenant\":\"all\""), "{log}");
    Ok(())
}


#[test]
fn an_edit_is_applied_without_restart_and_audited_under_all() -> TestResult {
    let setup = setup(&document(TENANT, &["a"]))?;
    let engine = open_declarations_engine(&settings_of(&setup), audit_of(&setup)?)?;
    put_file(&setup.file, document(TENANT, &["a", "b"]).as_bytes())?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).clusters.len(), TWO);
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    let log = std::fs::read_to_string(&setup.audit_file)?;
    assert!(log.contains("applied") && log.contains("\"tenant\":\"all\""), "{log}");
    Ok(())
}


#[test]
fn a_path_holding_a_colon_cannot_be_watched() -> TestResult {
    let setup = setup(&document(TENANT, &["a"]))?;
    let settings = PostureSettings {
        declarations_file: setup.directory.path().join("a:b.yaml"),
        ..settings_of(&setup)
    };
    assert!(open_declarations_engine(&settings, audit_of(&setup)?).is_err());
    Ok(())
}


#[test]
fn a_symlink_a_loose_mode_a_hard_link_and_a_missing_file_are_refused() -> TestResult {
    let setup = setup(&document(TENANT, &["a"]))?;
    let secrets = Path::new("/srv/secrets");
    let link = setup.directory.path().join("link.yaml");
    symlink(&setup.file, &link)?;
    assert!(read_declarations(&link, secrets, TENANT).is_err());
    let hard = setup.directory.path().join("hard.yaml");
    std::fs::hard_link(&setup.file, &hard)?;
    assert!(read_declarations(&setup.file, secrets, TENANT).is_err());
    assert!(read_declarations(&hard, secrets, TENANT).is_err());
    std::fs::remove_file(&hard)?;
    assert!(read_declarations(&setup.file, secrets, TENANT).is_ok());
    std::fs::set_permissions(&setup.file, Permissions::from_mode(GROUP_WRITABLE_MODE))?;
    assert!(read_declarations(&setup.file, secrets, TENANT).is_err());
    assert!(read_declarations(&setup.directory.path().join("missing.yaml"), secrets, TENANT).is_err());
    Ok(())
}


#[test]
fn a_file_through_a_symlinked_directory_is_refused() -> TestResult {
    let setup = setup(&document(TENANT, &["a"]))?;
    let alias = setup.directory.path().join("alias");
    symlink(setup.directory.path(), &alias)?;
    assert!(read_declarations(&alias.join("clusters.yaml"), Path::new("/srv/secrets"), TENANT).is_err());
    Ok(())
}


#[test]
fn the_byte_pre_pass_and_the_feature_refusal_run_on_the_bytes_that_are_parsed() -> TestResult {
    let setup = setup("")?;
    let good = document(TENANT, &["a"]);
    let refused = [
        good.replace("name: \"a\"", "name: \"a\"\n\ttab"),
        good.replace("\"ctx-a\"", "\"ctx-\u{e9}\""),
        good.replace("name: \"a\"", "name: !!str \"a\""),
        good.replace("name: \"a\"", "name: &anchor \"a\""),
        format!("{good}extra: *anchor\n"),
        good.replace("\"ctx-a\"", "|\n      ctx-a"),
        good.replace("tenant: lab", "tenant: lab\rx"),
        good.replace("\"ctx-a\"", "\"ctx-\\u0041\""),
    ];
    refused.iter().try_for_each(|text| {
        let reason = refusal_of(&setup, text.as_bytes())?;
        assert!(!reason.is_empty(), "{text:?}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert!(!refusal_of(&setup, &NOT_UTF8)?.is_empty());
    Ok(())
}


#[test]
fn a_file_over_the_cap_too_many_clusters_and_a_bad_tenant_are_refused_with_fixed_text() -> TestResult {
    let setup = setup("")?;
    let oversize = vec![b' '; usize::try_from(MAX_DECLARATION_BYTES)? + 1];
    assert!(refusal_of(&setup, &oversize)?.contains("too_large"));
    let names = (0..=MAX_CLUSTERS).map(|index| format!("c{index}")).collect::<Vec<_>>();
    let many = names.iter().map(String::as_str).collect::<Vec<_>>();
    assert!(refusal_of(&setup, document(TENANT, &many).as_bytes())?.contains("clusters"));
    assert!(refusal_of(&setup, document("-x", &["a"]).as_bytes())?.contains("not a valid tenant name"));
    assert!(refusal_of(&setup, b"tenant: lab\nclusters: 3\n")?.contains("not a valid declarations file"));
    Ok(())
}


#[test]
fn the_reasons_are_fixed_text() -> TestResult {
    assert!(declarations_reason(&DeclarationError::Malformed).contains("not a valid declarations"));
    assert!(declarations_reason(&DeclarationError::TooLarge { max: 1 }).contains("not a valid declarations"));
    assert!(declarations_reason(&DeclarationError::TooManyClusters { count: NINE, max: EIGHT }).contains("9 clusters"));
    Ok(())
}


#[test]
fn a_refused_entry_stays_listed_in_the_state() -> TestResult {
    let setup = setup(&document(TENANT, &["a"]).replace("a.yaml", "../x"))?;
    let declarations = read_declarations(&setup.file, Path::new("/srv/secrets"), TENANT)?;
    assert!(declarations.clusters.is_empty());
    assert_eq!(declarations_state(&declarations).get("refused").map(String::as_str), Some("0"));
    Ok(())
}
