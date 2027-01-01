use crate::support::{append, lines, nothing_there, poll_with, scoped_logging, setup, EXEC, LEN_THREE, LINE_LIMIT, THREE, TWO};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_linux::error::{FimError, SourceError};
use agent_linux::fim::{
    declared_side, fim_line, is_elsewhere, load_plan, load_with_plan, origin_of, plan_from_bytes, record_line, refusal, share_used, verdict_of,
    MAX_REASON_CHARS,
};
use agent_linux::model::{FimFile, FimNamespace, FimNamespaces, FimOrigin, FimPlan, Report, SourceSettings, MAX_PLANTED_BYTES};
use agent_linux::settings::{fim_state, open_settings_engine, settings_loader};
use agent_linux::trusted::read_trusted_capped;
use agent_linux::types::ReadBytesFn;
use core_audit::log::open_file_log;
use core_config::error::ConfigError;
use core_config::parse::read_bytes_capped;
use core_config::reload::{reload, ReloadOutcome};
use linux_fim::model::FimEvent;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::tempdir;


const STAMP: &str = "2026-11-30T00:00:00Z";


const HOST: &str = "lab-host";


const ENVELOPE_LIMIT: usize = 1_048_576;


const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../linux-fim/roles/linux.yaml");


const ROOT_OPEN: &str = include_str!("../fixtures/fim/root-open.json");


const WRITE_PASSWD: &str = include_str!("../fixtures/fim/write-passwd.json");


const PLANTED: &str = "/root/passwords.txt\t64769\t4708\n/root\t64769\t1692\n";


const ROLE: &str = "server";


const ENTRY_TWO: usize = 2;


const ALL_WRITE: u32 = 0o666;


const POLICY_COUNT: usize = 24;


const DIGEST_CHARS: usize = 64;


const KPROBE_ARGS_OVER: usize = 9;


const TABLE_BYTES_CAP: u64 = 65_536;


const SPARSE_BYTES: u64 = 104_857_600;


const SMALL_LINE: u64 = 300;


const TINY_SPOOL_LINE: usize = 20;


const LONG_KEY_CHARS: usize = 1_000;


const LONG_REASON_FIELD: &str = "version: 1\nroles: []\n";


fn table_bytes() -> std::io::Result<Vec<u8>> {
    fs::read(TABLE)
}


fn plan() -> Result<FimPlan, Box<dyn std::error::Error>> {
    Ok(plan_from_bytes(ROLE, &table_bytes()?, PLANTED.as_bytes())?)
}


fn settings_with(plan: FimPlan) -> SourceSettings {
    SourceSettings {
        fim: Some(Arc::new(plan)),
        ..SourceSettings::default()
    }
}


fn counting_read(path: &Path, max: u64) -> Result<Vec<u8>, ConfigError> {
    let mut calls = path.as_os_str().to_owned();
    calls.push(".calls");
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .open(PathBuf::from(calls))
        .map_err(|source| ConfigError::Io {
            file: path.display().to_string(),
            source,
        })?;
    writeln!(file, "{max}").map_err(|source| ConfigError::Io {
        file: path.display().to_string(),
        source,
    })?;
    read_bytes_capped(path, max)
}


fn section(dir: &Path, planted: &str) -> Result<FimFile, Box<dyn std::error::Error>> {
    fs::write(dir.join("planted.tsv"), planted)?;
    fs::copy(TABLE, dir.join("roles.yaml"))?;
    Ok(FimFile {
        table: dir.join("roles.yaml"),
        role: ROLE.to_owned(),
        planted: dir.join("planted.tsv"),
    })
}


#[test]
fn the_plan_holds_the_policies_the_planted_identities_and_the_digests() -> TestResult {
    let built = plan()?;
    assert_eq!(built.role, ROLE);
    assert_eq!(built.policies.len(), POLICY_COUNT);
    assert_eq!(built.sets.planted.len(), TWO as usize);
    assert_eq!(built.table_sha256.len(), DIGEST_CHARS);
    let other = plan_from_bytes(ROLE, &table_bytes()?, b"/root/passwords.txt\t64769\t1\n")?;
    assert_eq!(other.table_sha256, built.table_sha256);
    assert_ne!(other.planted_sha256, built.planted_sha256);
    Ok(())
}


#[test]
fn every_refusal_is_named() -> TestResult {
    let table = table_bytes()?;
    assert!(matches!(plan_from_bytes(ROLE, b"\xff", PLANTED.as_bytes()), Err(FimError::TableNotUtf8)));
    assert!(matches!(plan_from_bytes(ROLE, &table, b"\xff"), Err(FimError::PlantedNotUtf8)));
    assert!(matches!(
        plan_from_bytes(ROLE, b"version: 9\nroles: []\n", PLANTED.as_bytes()),
        Err(FimError::Table(_))
    ));
    assert!(matches!(plan_from_bytes("", &table, PLANTED.as_bytes()), Err(FimError::EmptyRole)));
    assert!(matches!(plan_from_bytes("nosuch", &table, PLANTED.as_bytes()), Err(FimError::NoRole)));
    assert!(matches!(plan_from_bytes(ROLE, &table, b"nonsense\n"), Err(FimError::Planted(_))));
    assert!(matches!(
        plan_from_bytes(ROLE, &table, b"/etc/passwd\t64769\t1\n"),
        Err(FimError::Undeclared { entry: 1 })
    ));
    assert!(matches!(
        plan_from_bytes(ROLE, &table, PLANTED.replace("/root\t", "/etc\t").as_bytes()),
        Err(FimError::Undeclared { entry: ENTRY_TWO })
    ));
    assert!(matches!(
        plan_from_bytes(ROLE, &table, format!("{PLANTED}/root/passwords.txt\t64769\t4708\n").as_bytes()),
        Err(FimError::Duplicate { entry: LEN_THREE })
    ));
    Ok(())
}


#[test]
fn a_refusal_names_the_file_and_its_reason_is_cut() -> TestResult {
    let named = refusal(Path::new("/etc/roles.yaml"), &FimError::NoRole);
    assert!(named.to_string().contains("/etc/roles.yaml") && named.to_string().contains("no role"));
    let long_key = "k".repeat(LONG_KEY_CHARS);
    let text = format!("{LONG_REASON_FIELD}x: 1\n{long_key}: 1\n");
    let error = plan_from_bytes(ROLE, text.as_bytes(), PLANTED.as_bytes()).err().ok_or("accepted")?;
    let cut = refusal(Path::new("/t"), &error);
    assert!(matches!(cut, ConfigError::WatchedFile { reason, .. } if reason.chars().count() <= MAX_REASON_CHARS));
    Ok(())
}


#[test]
fn each_file_is_read_once_under_its_own_cap() -> TestResult {
    let dir = tempdir()?;
    let files = section(dir.path(), PLANTED)?;
    let built = load_plan(&files, counting_read)?;
    assert_eq!(built.sets.planted.len(), TWO as usize);
    assert_eq!(fs::read_to_string(dir.path().join("roles.yaml.calls"))?, format!("{TABLE_BYTES_CAP}\n"));
    assert_eq!(
        fs::read_to_string(dir.path().join("planted.tsv.calls"))?,
        format!("{MAX_PLANTED_BYTES}\n")
    );
    Ok(())
}


#[test]
fn the_plan_is_built_from_the_bytes_that_were_read() -> TestResult {
    fn stale(path: &Path, max: u64) -> Result<Vec<u8>, ConfigError> {
        if path.file_name().and_then(|name| name.to_str()) == Some("planted.tsv") {
            Ok(b"/etc/passwd\t64769\t1\n".to_vec())
        } else {
            read_bytes_capped(path, max)
        }
    }
    let dir = tempdir()?;
    let files = section(dir.path(), PLANTED)?;
    assert!(matches!(load_plan(&files, stale), Err(ConfigError::WatchedFile { .. })));
    Ok(())
}


#[test]
fn a_file_that_is_not_a_plain_capped_regular_file_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let files = section(dir.path(), PLANTED)?;
    let production: ReadBytesFn = read_trusted_capped;
    fs::remove_file(&files.planted)?;
    assert!(matches!(load_plan(&files, production), Err(ConfigError::Io { .. })));
    assert!(Command::new("mkfifo").arg(&files.planted).status()?.success());
    assert!(matches!(load_plan(&files, production), Err(ConfigError::WatchedFile { .. })));
    fs::remove_file(&files.planted)?;
    std::os::unix::fs::symlink("/dev/zero", &files.planted)?;
    assert!(matches!(load_plan(&files, production), Err(ConfigError::WatchedFile { .. })));
    fs::remove_file(&files.planted)?;
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&files.planted)?
        .set_len(SPARSE_BYTES)?;
    assert!(matches!(load_plan(&files, production), Err(ConfigError::TooLarge { .. })));
    Ok(())
}


#[test]
fn a_settings_file_without_the_section_has_no_plan_and_with_it_the_plan() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    let base = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";
    fs::write(&path, base)?;
    assert!(load_with_plan(&path, read_trusted_capped)?.settings.fim.is_none());
    let files = section(dir.path(), PLANTED)?;
    let text = format!(
        "{base}fim:\n  table: {}\n  role: server\n  planted: {}\n",
        files.table.display(),
        files.planted.display()
    );
    fs::write(&path, text)?;
    let loaded = load_with_plan(&path, read_trusted_capped)?;
    assert_eq!(loaded.settings.fim.as_ref().map(|plan| plan.role.as_str()), Some(ROLE));
    assert_eq!(loaded.fim, Some(files.clone()));
    assert_eq!(fim_state(&loaded).len(), THREE as usize);
    fs::write(&files.planted, "bad\n")?;
    assert!(load_with_plan(&path, read_trusted_capped).is_err());
    Ok(())
}


#[test]
fn a_line_of_a_fim_policy_is_one_fim_record_instead_of_its_ecs_event() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    append(&fixture.paths.export, &format!("{ROOT_OPEN}{WRITE_PASSWD}{EXEC}\n"))?;
    let settings = settings_with(plan()?);
    let report = poll_with(&mut fixture, &settings, LINE_LIMIT)?;
    assert_eq!((report.spooled, report.fim), (THREE, TWO));
    let spooled = lines(&fixture.paths.spool)?;
    assert_eq!(spooled.len(), THREE as usize);
    assert!(spooled.iter().filter(|line| line.contains("agent.fim")).count() == TWO as usize);
    assert!(spooled
        .iter()
        .any(|line| line.contains("\"type\":\"honeytoken\"") && line.contains("/root/passwords.txt")));
    assert!(spooled
        .iter()
        .any(|line| line.contains("\"type\":\"write\"") && line.contains("/etc/passwd")));
    assert!(spooled.iter().any(|line| line.contains("/usr/bin/curl") && !line.contains("agent.fim")));
    Ok(())
}


#[test]
fn without_a_plan_the_same_lines_stay_ecs() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    append(&fixture.paths.export, &format!("{ROOT_OPEN}{WRITE_PASSWD}"))?;
    let report = poll_with(&mut fixture, &SourceSettings::default(), LINE_LIMIT)?;
    assert_eq!(report.fim, 0);
    assert!(!fs::read_to_string(&fixture.paths.spool).is_ok_and(|spooled| spooled.contains("agent.fim")));
    Ok(())
}


#[test]
fn no_event_reaches_token_severity_without_planted_identities() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    append(&fixture.paths.export, ROOT_OPEN)?;
    let empty = plan_from_bytes(ROLE, &table_bytes()?, b"")?;
    let report = poll_with(&mut fixture, &settings_with(empty), LINE_LIMIT)?;
    assert_eq!(report.fim, 1);
    let spooled = fs::read_to_string(&fixture.paths.spool)?;
    assert!(spooled.contains("\"type\":\"write\"") && spooled.contains("\"mount_ambiguous\":true"));
    assert!(!spooled.contains("\"type\":\"honeytoken\""));
    Ok(())
}


#[test]
fn a_line_over_the_limit_is_counted_not_classified_and_a_long_record_is_counted() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    append(&fixture.paths.export, WRITE_PASSWD)?;
    let small = SourceSettings {
        max_line_bytes: SMALL_LINE,
        ..settings_with(plan()?)
    };
    let report = poll_with(&mut fixture, &small, LINE_LIMIT)?;
    assert_eq!((report.oversized, report.fim, report.spooled), (1, 0, 0));
    let mut other = setup()?;
    append(&other.paths.export, WRITE_PASSWD)?;
    let other_report = poll_with(&mut other, &settings_with(plan()?), TINY_SPOOL_LINE)?;
    assert_eq!((other_report.oversized, other_report.fim, other_report.spooled), (1, 0, 0));
    Ok(())
}


#[test]
fn a_line_that_is_not_utf8_is_left_to_the_ecs_path() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    OpenOptions::new()
        .append(true)
        .create(true)
        .open(&fixture.paths.export)?
        .write_all(b"\xff\xfe\n")?;
    let report = poll_with(&mut fixture, &settings_with(plan()?), LINE_LIMIT)?;
    assert_eq!((report.malformed, report.fim), (1, 0));
    assert!(fim_line(b"\xff", LINE_LIMIT as u64, &plan()?, None, nothing_there).is_none());
    Ok(())
}


#[test]
fn a_line_with_too_many_arguments_is_an_oversized_record() -> TestResult {
    let mut value: Value = serde_json::from_str(WRITE_PASSWD)?;
    let args = value
        .pointer_mut("/process_kprobe/args")
        .and_then(|args| args.as_array_mut())
        .ok_or("no args")?;
    let first = args.first().cloned().ok_or("no first arg")?;
    args.resize(KPROBE_ARGS_OVER, first);
    let line = fim_line(value.to_string().as_bytes(), LINE_LIMIT as u64, &plan()?, Some(HOST), nothing_there)
        .ok_or("not classified")?
        .line;
    assert!(line.contains("\"type\":\"oversized\"") && line.contains("ostyr-fim-server"));
    Ok(())
}


#[test]
fn every_event_kind_has_its_record() -> TestResult {
    let process = "/usr/bin/x".to_owned();
    let events = [
        (
            FimEvent::Write {
                path: "/p".into(),
                process: process.clone(),
                name_match: true,
                mount_ambiguous: false,
                foreign_mount_ns: false,
                dentry_path: None,
            },
            "write",
        ),
        (
            FimEvent::Honeytoken {
                path: "/p".into(),
                process: process.clone(),
            },
            "honeytoken",
        ),
        (
            FimEvent::Link {
                existing: "/a".into(),
                created: "/b".into(),
                process: process.clone(),
                honeytoken: false,
                name_match: false,
                mount_ambiguous: true,
                foreign_mount_ns: false,
                created_dentry: Some("/d".into()),
            },
            "link",
        ),
        (
            FimEvent::Rename {
                source: "/a".into(),
                target: "/b".into(),
                process: process.clone(),
                honeytoken: true,
                mount_ambiguous: false,
                foreign_mount_ns: true,
                source_dentry: None,
                target_dentry: Some("/t".into()),
            },
            "rename",
        ),
        (
            FimEvent::MissingPath {
                policy: "ostyr-fim-server".into(),
                function: "f".into(),
                process,
            },
            "missing_path",
        ),
        (
            FimEvent::Oversized {
                policy: "ostyr-fim-server".into(),
                bytes: ENTRY_TWO,
            },
            "oversized",
        ),
    ];
    let (nobody, sets) = (FimOrigin::default(), plan()?.sets);
    events.iter().try_for_each(|(event, expected)| -> TestResult {
        let value: Value = serde_json::from_str(&record_line(verdict_of(event, &nobody, &sets), event, &nobody, STAMP, Some(HOST)))?;
        assert_eq!(value.pointer("/event/kind").and_then(|kind| kind.as_str()), Some("agent.fim"));
        assert!(siem_ingest::parse::check_message(
            record_line(verdict_of(event, &nobody, &sets), event, &nobody, STAMP, Some(HOST)).as_bytes(),
            ENVELOPE_LIMIT
        )
        .is_ok());
        assert!(siem_ingest::parse::check_message(
            record_line(verdict_of(event, &nobody, &sets), event, &nobody, "", None).as_bytes(),
            ENVELOPE_LIMIT
        )
        .is_err());
        assert_eq!(value.pointer("/host/name"), Some(&Value::from(HOST)));
        assert_eq!(value.pointer("/host/hostname"), Some(&Value::from(HOST)));
        let bare: Value = serde_json::from_str(&record_line(verdict_of(event, &nobody, &sets), event, &nobody, STAMP, None))?;
        assert!(bare.get("host").is_none());
        assert_eq!(value.pointer("/agent/fim/type").and_then(|kind| kind.as_str()), Some(*expected));
        Ok(())
    })?;
    Ok(())
}


fn write_agent(path: &Path, fim: &str) -> std::io::Result<()> {
    fs::write(path, format!("agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n{fim}"))
}


fn fim_text(files: &FimFile) -> String {
    format!(
        "fim:\n  table: {}\n  role: server\n  planted: {}\n",
        files.table.display(),
        files.planted.display()
    )
}


#[test]
fn the_plan_follows_a_reload_and_a_refused_one_keeps_the_old_plan() -> TestResult {
    let dir = tempdir()?;
    let files = section(dir.path(), PLANTED)?;
    let path = dir.path().join("agent-linux.yaml");
    write_agent(&path, &fim_text(&files))?;
    let audit = dir.path().join("audit.log");
    let log = Arc::new(open_file_log(&audit)?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, shared, _sensor, _updates, _osquery, _metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let first = shared.load().fim.clone().ok_or("no first plan")?;
    assert_eq!(first.sets.planted.len(), TWO as usize);
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    fs::write(&files.planted, "/root/passwords.txt\t64769\t4708\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys == ["agent_linux.fim_planted_sha256"]));
    assert_eq!(shared.load().fim.as_ref().map(|plan| plan.sets.planted.len()), Some(1));
    fs::write(&files.planted, "/etc/passwd\t64769\t4708\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("planted.tsv entry 1")));
    assert_eq!(shared.load().fim.as_ref().map(|plan| plan.sets.planted.len()), Some(1));
    assert!(fs::read_to_string(&audit)?.contains("refused"));
    fs::write(&files.planted, PLANTED)?;
    fs::write(
        &files.table,
        "version: 1\nroles:\n  - name: server\n    honeytokens:\n      - { path: /root/passwords.txt, kind: password_file }\n",
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys.iter().any(|key| key == "agent_linux.fim_table_sha256")));
    write_agent(&path, "")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert!(shared.load().fim.is_none());
    Ok(())
}


#[test]
fn a_bad_plan_stops_the_start_by_name() -> TestResult {
    let dir = tempdir()?;
    let files = section(dir.path(), "/etc/passwd\t64769\t1\n")?;
    let path = dir.path().join("agent-linux.yaml");
    write_agent(&path, &fim_text(&files))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let refused = open_settings_engine(path.clone(), shared_log_audit(&log), context)
        .err()
        .ok_or("started")?;
    assert!(matches!(&refused, SourceError::Config(_)) && refused.to_string().contains("planted.tsv entry 1"));
    assert!(refused.to_string().contains(&files.planted.display().to_string()));
    assert!(!refused.to_string().contains("token"));
    fs::write(&files.planted, PLANTED)?;
    fs::write(&files.table, "version: 9\nroles: []\n")?;
    let table_refused = settings_loader(path)().err().ok_or("loaded")?;
    assert!(table_refused.to_string().contains(&files.table.display().to_string()));
    Ok(())
}


#[test]
fn an_input_another_user_can_write_stops_the_start_and_refuses_a_reload_keeping_the_plan() -> TestResult {
    let dir = tempdir()?;
    let files = section(dir.path(), PLANTED)?;
    let path = dir.path().join("agent-linux.yaml");
    write_agent(&path, &fim_text(&files))?;
    let audit = dir.path().join("audit.log");
    let log = Arc::new(open_file_log(&audit)?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, shared, _sensor, _updates, _osquery, _metrics, _exec_probe, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    fs::write(&files.planted, "/root/passwords.txt\t64769\t4708\n")?;
    fs::set_permissions(&files.planted, std::os::unix::fs::PermissionsExt::from_mode(ALL_WRITE))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("writable by group or others")));
    assert_eq!(shared.load().fim.as_ref().map(|plan| plan.sets.planted.len()), Some(TWO as usize));
    assert!(fs::read_to_string(&audit)?.contains("refused"));
    let started = open_settings_engine(
        path.clone(),
        shared_log_audit(&log),
        reload_context(&path, "agent_linux", "tenant", "reload"),
    );
    assert!(started.err().ok_or("started")?.to_string().contains(&files.planted.display().to_string()));
    Ok(())
}


const REPEATS: usize = 10;


#[test]
fn a_repeated_fim_record_is_never_collapsed() -> TestResult {
    let _log = scoped_logging();
    let mut fixture = setup()?;
    let repeated = WRITE_PASSWD.repeat(REPEATS);
    append(&fixture.paths.export, &repeated)?;
    let settings = SourceSettings {
        dedup: true,
        ..settings_with(plan()?)
    };
    let report = poll_with(&mut fixture, &settings, LINE_LIMIT)?;
    assert_eq!((report.fim, report.spooled, report.collapsed), (REPEATS as u64, REPEATS as u64, 0));
    assert_eq!(lines(&fixture.paths.spool)?.len(), REPEATS);
    Ok(())
}


const HOMELAB_LINES: &str = include_str!("../fixtures/fim/homelab.jsonl");


const CONTAINER: &str = "7a4964dee1f0088f134b57b8c8b8d12";


const SHORT_CONTAINER: &str = "7a4964dee1f0";


const FOREIGN_MOUNT: u32 = 4_026_532_282;


const USER: u32 = 1_000;


const WIDE_LIMIT: u64 = 2_097_152;


const LONG_ID_CHARS: usize = 1_048_576;


const LONG_PATH_CHARS: usize = 4_096;


const LONGEST_FIELD: usize = 1_100;


const SEVEN: usize = 7;


const MANY_BYTES: usize = 4_242;


fn homelab() -> Result<FimPlan, Box<dyn std::error::Error>> {
    Ok(plan_from_bytes("homelab", &table_bytes()?, b"")?)
}


fn mount(inum: Option<u32>, is_host: Option<bool>) -> Option<FimNamespaces> {
    Some(FimNamespaces {
        mnt: Some(FimNamespace { inum, is_host }),
    })
}


fn host_origin(uid: u32) -> FimOrigin {
    FimOrigin {
        uid: Some(uid),
        docker: None,
        ns: mount(Some(FOREIGN_MOUNT), Some(true)),
    }
}


fn container_origin(uid: u32) -> FimOrigin {
    FimOrigin {
        uid: Some(uid),
        docker: Some(CONTAINER.to_owned()),
        ns: mount(Some(FOREIGN_MOUNT), None),
    }
}


fn write_event(path: &str, (name_match, mount_ambiguous, foreign_mount_ns): (bool, bool, bool), dentry: Option<&str>) -> FimEvent {
    FimEvent::Write {
        path: path.to_owned(),
        process: "/usr/bin/w".to_owned(),
        name_match,
        mount_ambiguous,
        foreign_mount_ns,
        dentry_path: dentry.map(str::to_owned),
    }
}


fn link_event(existing: &str, created: &str, (honeytoken, mount_ambiguous, foreign_mount_ns): (bool, bool, bool), dentry: Option<&str>) -> FimEvent {
    FimEvent::Link {
        existing: existing.to_owned(),
        created: created.to_owned(),
        process: "/usr/bin/l".to_owned(),
        honeytoken,
        name_match: true,
        mount_ambiguous,
        foreign_mount_ns,
        created_dentry: dentry.map(str::to_owned),
    }
}


fn rename_event(
    source: &str,
    target: &str,
    (honeytoken, mount_ambiguous, foreign_mount_ns): (bool, bool, bool),
    dentries: (Option<&str>, Option<&str>),
) -> FimEvent {
    FimEvent::Rename {
        source: source.to_owned(),
        target: target.to_owned(),
        process: "/usr/bin/r".to_owned(),
        honeytoken,
        mount_ambiguous,
        foreign_mount_ns,
        source_dentry: dentries.0.map(str::to_owned),
        target_dentry: dentries.1.map(str::to_owned),
    }
}


fn missing_event() -> FimEvent {
    FimEvent::MissingPath {
        policy: "ostyr-fim-homelab".to_owned(),
        function: "security_path_chmod".to_owned(),
        process: "/usr/bin/m".to_owned(),
    }
}


fn oversized_event() -> FimEvent {
    FimEvent::Oversized {
        policy: "ostyr-fim-homelab".to_owned(),
        bytes: MANY_BYTES,
    }
}


fn honeytoken_event() -> FimEvent {
    FimEvent::Honeytoken {
        path: "/root/passwords.txt".to_owned(),
        process: "/usr/bin/h".to_owned(),
    }
}


const PLAIN: (bool, bool, bool) = (false, false, false);


fn with_process(change: impl Fn(&mut serde_json::Map<String, Value>)) -> Result<String, Box<dyn std::error::Error>> {
    let mut line: Value = serde_json::from_str(WRITE_PASSWD)?;
    change(
        line.pointer_mut("/process_kprobe/process")
            .and_then(Value::as_object_mut)
            .ok_or("no process")?,
    );
    Ok(line.to_string())
}


fn record_of(line: &str) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(
        &fim_line(line.as_bytes(), WIDE_LIMIT, &plan()?, None, nothing_there)
            .ok_or("not classified")?
            .line,
    )?)
}


fn text_at<'a>(record: &'a Value, pointer: &str) -> Option<&'a str> {
    record.pointer(pointer).and_then(Value::as_str)
}


#[test]
fn every_event_kind_is_written_whole() -> TestResult {
    let sets = plan()?.sets;
    let event = |action: &str| json!({"kind": "agent.fim", "category": ["file"], "type": ["change"], "dataset": "ostyr.fim", "action": action});
    let cases = [
        (
            write_event("/etc/passwd", PLAIN, None),
            host_origin(0),
            json!({
                "@timestamp": STAMP, "ecs": {"version": "8.11"}, "event": event("fim_change"),
                "file": {"path": "/etc/passwd"}, "process": {"executable": "/usr/bin/w"}, "user": {"id": "0"},
                "host": {"name": HOST, "hostname": HOST},
                "agent": {"fim": {
                    "type": "write", "path": "/etc/passwd", "process": "/usr/bin/w", "name_match": false,
                    "mount_ambiguous": false, "foreign_mount_ns": false, "dentry_path": null,
                }},
            }),
        ),
        (
            honeytoken_event(),
            host_origin(USER),
            json!({
                "@timestamp": STAMP, "ecs": {"version": "8.11"}, "event": event("fim_honeytoken"),
                "file": {"path": "/root/passwords.txt"}, "process": {"executable": "/usr/bin/h"}, "user": {"id": "1000"},
                "host": {"name": HOST, "hostname": HOST},
                "agent": {"fim": {"type": "honeytoken", "path": "/root/passwords.txt", "process": "/usr/bin/h"}},
            }),
        ),
        (
            link_event("/etc/shadow", "/h/passwd", (false, true, true), Some("/etc/passwd")),
            container_origin(0),
            json!({
                "@timestamp": STAMP, "ecs": {"version": "8.11"}, "event": event("fim_container_host"),
                "file": {"path": "/etc/passwd"}, "process": {"executable": "/usr/bin/l"}, "user": {"id": "0"},
                "container": {"id": SHORT_CONTAINER}, "host": {"name": HOST, "hostname": HOST},
                "agent": {"fim": {
                    "type": "link", "existing": "/etc/shadow", "created": "/h/passwd", "process": "/usr/bin/l", "honeytoken": false,
                    "name_match": true, "mount_ambiguous": true, "foreign_mount_ns": true, "created_dentry": "/etc/passwd",
                }},
            }),
        ),
        (
            rename_event("/etc/passwd", "/etc/passwd~", (false, false, true), (None, None)),
            container_origin(0),
            json!({
                "@timestamp": STAMP, "ecs": {"version": "8.11"}, "event": event("fim_container"),
                "file": {"path": "/etc/passwd"}, "process": {"executable": "/usr/bin/r"}, "user": {"id": "0"},
                "container": {"id": SHORT_CONTAINER}, "host": {"name": HOST, "hostname": HOST},
                "agent": {"fim": {
                    "type": "rename", "source": "/etc/passwd", "target": "/etc/passwd~", "process": "/usr/bin/r", "honeytoken": false,
                    "mount_ambiguous": false, "foreign_mount_ns": true, "source_dentry": null, "target_dentry": null,
                }},
            }),
        ),
        (
            missing_event(),
            FimOrigin::default(),
            json!({
                "@timestamp": STAMP, "ecs": {"version": "8.11"}, "event": event("fim_blind"),
                "process": {"executable": "/usr/bin/m"}, "host": {"name": HOST, "hostname": HOST},
                "agent": {"fim": {
                    "type": "missing_path", "policy": "ostyr-fim-homelab", "function": "security_path_chmod", "process": "/usr/bin/m",
                }},
            }),
        ),
        (
            oversized_event(),
            FimOrigin::default(),
            json!({
                "@timestamp": STAMP, "ecs": {"version": "8.11"}, "event": event("fim_blind"),
                "host": {"name": HOST, "hostname": HOST},
                "agent": {"fim": {"type": "oversized", "policy": "ostyr-fim-homelab", "bytes": MANY_BYTES}},
            }),
        ),
    ];
    cases.iter().try_for_each(|(found, origin, expected)| -> TestResult {
        let line = record_line(verdict_of(found, origin, &sets), found, origin, STAMP, Some(HOST));
        assert_eq!(&serde_json::from_str::<Value>(&line)?, expected);
        assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
        Ok(())
    })
}


#[test]
fn the_first_matching_word_wins() -> TestResult {
    let sets = plan()?.sets;
    let (root, user) = (host_origin(0), host_origin(USER));
    let (contained, contained_root) = (container_origin(USER), container_origin(0));
    let contained_unknown = FimOrigin {
        uid: None,
        ..container_origin(0)
    };
    let host_file = Some("/etc/passwd");
    let ambiguous = (false, true, false);
    let token = (true, false, false);
    let cases = [
        (oversized_event(), &contained, "fim_blind", None),
        (missing_event(), &contained, "fim_blind", None),
        (missing_event(), &user, "fim_blind", None),
        (honeytoken_event(), &contained, "fim_honeytoken", Some("/root/passwords.txt")),
        (
            rename_event("/root/passwords.txt", "/h/passwd", token, (None, host_file)),
            &contained,
            "fim_honeytoken",
            Some("/root/passwords.txt"),
        ),
        (
            link_event("/root/passwords.txt", "/h/passwd", token, host_file),
            &contained,
            "fim_honeytoken",
            Some("/root/passwords.txt"),
        ),
        (
            write_event("/h/passwd", ambiguous, host_file),
            &contained_root,
            "fim_container_host",
            host_file,
        ),
        (
            write_event("/h/passwd", ambiguous, host_file),
            &contained_unknown,
            "fim_container_host",
            host_file,
        ),
        (
            write_event("/h/passwd", ambiguous, host_file),
            &contained,
            "fim_container",
            Some("/h/passwd"),
        ),
        (
            write_event("/etc/passwd", (false, true, true), None),
            &contained,
            "fim_container",
            host_file,
        ),
        (write_event("/h/passwd", ambiguous, host_file), &user, "fim_non_root", Some("/h/passwd")),
        (
            write_event("/dev/shm/etc/passwd", ambiguous, None),
            &user,
            "fim_non_root",
            Some("/dev/shm/etc/passwd"),
        ),
        (write_event("/etc/passwd", PLAIN, None), &user, "fim_non_root", host_file),
        (write_event("/h/passwd", ambiguous, host_file), &root, "fim_uncertain", Some("/h/passwd")),
        (write_event("/etc/passwd", PLAIN, None), &root, "fim_change", host_file),
    ];
    cases.iter().for_each(|(event, origin, word, path)| {
        assert_eq!(verdict_of(event, origin, &sets), (*word, *path), "{event:?}");
    });
    Ok(())
}


#[test]
fn only_the_words_a_user_can_cause_have_a_share() -> TestResult {
    let report = Report {
        fim_weak: SEVEN as u64,
        fim_unnamed: TWO,
        ..Report::default()
    };
    let cases = [
        ("fim_non_root", Some(SEVEN as u64)),
        ("fim_container", Some(SEVEN as u64)),
        ("fim_uncertain", Some(SEVEN as u64)),
        ("fim_blind", Some(TWO)),
        ("fim_honeytoken", None),
        ("fim_container_host", None),
        ("fim_change", None),
    ];
    cases
        .iter()
        .for_each(|(action, used)| assert_eq!(share_used(action, &report), *used, "{action}"));
    Ok(())
}


#[test]
fn a_change_seen_through_another_mount_is_uncertain_and_a_name_match_is_not() -> TestResult {
    let sets = plan()?.sets;
    let (ambiguous, foreign) = ((false, true, false), (false, false, true));
    let file = "/etc/passwd";
    let cases = [
        (write_event(file, ambiguous, None), "fim_uncertain"),
        (write_event(file, foreign, None), "fim_uncertain"),
        (write_event(file, (true, false, false), None), "fim_change"),
        (link_event(file, "/root/x", ambiguous, None), "fim_uncertain"),
        (link_event(file, "/root/x", foreign, None), "fim_uncertain"),
        (link_event(file, "/root/x", PLAIN, None), "fim_change"),
        (rename_event("/etc/new", file, ambiguous, (None, None)), "fim_uncertain"),
        (rename_event("/etc/new", file, foreign, (None, None)), "fim_uncertain"),
        (rename_event("/etc/new", file, PLAIN, (None, None)), "fim_change"),
        (rename_event("/etc/new", "/etc/other", PLAIN, (None, None)), "fim_uncertain"),
        (write_event("[unresolved]", PLAIN, None), "fim_uncertain"),
    ];
    cases.iter().for_each(|(event, word)| {
        assert_eq!(verdict_of(event, &host_origin(0), &sets).0, *word, "{event:?}");
    });
    Ok(())
}


#[test]
fn an_event_without_mount_flags_is_never_elsewhere() -> TestResult {
    assert!(!is_elsewhere(&honeytoken_event()));
    assert!(!is_elsewhere(&missing_event()));
    assert!(!is_elsewhere(&oversized_event()));
    assert!(is_elsewhere(&write_event("/etc/passwd", (false, true, false), None)));
    Ok(())
}


#[test]
fn a_rename_or_a_link_names_its_declared_side() -> TestResult {
    let sets = plan()?.sets;
    let (one, two, other) = ("/etc/passwd", "/etc/shadow", "/etc/passwd~");
    assert_eq!(declared_side(one, two, &sets), one);
    assert_eq!(declared_side(one, other, &sets), one);
    assert_eq!(declared_side(other, two, &sets), two);
    assert_eq!(declared_side(other, "/etc/none", &sets), other);
    let origin = host_origin(0);
    let path = |event: &FimEvent| verdict_of(event, &origin, &sets).1.map(str::to_owned);
    assert_eq!(path(&rename_event(two, one, PLAIN, (None, None))).as_deref(), Some(one));
    assert_eq!(path(&rename_event(two, other, PLAIN, (None, None))).as_deref(), Some(two));
    assert_eq!(path(&rename_event("/etc/none", other, PLAIN, (None, None))).as_deref(), Some(other));
    assert_eq!(path(&link_event(two, one, PLAIN, None)).as_deref(), Some(one));
    assert_eq!(path(&link_event(two, other, PLAIN, None)).as_deref(), Some(two));
    assert_eq!(path(&link_event("/etc/none", other, PLAIN, None)).as_deref(), Some(other));
    Ok(())
}


#[test]
fn a_container_that_changes_a_host_file_names_the_host_path_the_new_one_first() -> TestResult {
    let sets = plan()?.sets;
    let origin = container_origin(0);
    let flags = (false, true, true);
    let (old, new) = (Some("/etc/passwd"), Some("/etc/shadow"));
    let cases = [
        (rename_event("/h/passwd", "/h/shadow", flags, (old, new)), "fim_container_host", new),
        (rename_event("/h/passwd", "/h/x", flags, (old, None)), "fim_container_host", old),
        (rename_event("/h/x", "/h/shadow", flags, (None, new)), "fim_container_host", new),
        (rename_event("/h/x", "/h/y", flags, (None, None)), "fim_container", Some("/h/y")),
        (link_event("/etc/passwd", "/h/shadow", flags, new), "fim_container_host", new),
        (write_event("/h/passwd", flags, old), "fim_container_host", old),
    ];
    cases.iter().for_each(|(event, word, path)| {
        assert_eq!(verdict_of(event, &origin, &sets), (*word, *path), "{event:?}");
    });
    Ok(())
}


#[test]
fn a_container_needs_an_id_and_a_known_mount_namespace_that_is_not_the_hosts() -> TestResult {
    let sets = plan()?.sets;
    let event = write_event("/etc/passwd", PLAIN, None);
    let id = Some(CONTAINER.to_owned());
    let cases = [
        (id.clone(), mount(Some(FOREIGN_MOUNT), None), "fim_container"),
        (id.clone(), mount(Some(FOREIGN_MOUNT), Some(false)), "fim_container"),
        (id.clone(), mount(Some(FOREIGN_MOUNT), Some(true)), "fim_change"),
        (id.clone(), mount(None, None), "fim_change"),
        (id.clone(), mount(Some(0), None), "fim_change"),
        (id.clone(), Some(FimNamespaces { mnt: None }), "fim_change"),
        (id, None, "fim_change"),
        (Some(String::new()), mount(Some(FOREIGN_MOUNT), None), "fim_change"),
        (None, mount(Some(FOREIGN_MOUNT), None), "fim_change"),
    ];
    cases.into_iter().for_each(|(docker, ns, word)| {
        let origin = FimOrigin { uid: Some(0), docker, ns };
        assert_eq!(verdict_of(&event, &origin, &sets).0, word, "{origin:?}");
    });
    Ok(())
}


#[test]
fn a_user_id_that_is_absent_or_unreadable_is_loud_and_not_written() -> TestResult {
    let cases = [
        (json!(0), "fim_change", Some("0")),
        (json!(1), "fim_non_root", Some("1")),
        (json!(USER), "fim_non_root", Some("1000")),
        (json!(u32::MAX), "fim_non_root", Some("4294967295")),
        (Value::Null, "fim_change", None),
        (json!("0"), "fim_change", None),
        (json!("1000"), "fim_change", None),
        (json!(-1), "fim_change", None),
    ];
    cases.iter().try_for_each(|(uid, word, written)| -> TestResult {
        let record = record_of(&with_process(|process| {
            process.insert("uid".to_owned(), uid.clone());
        })?)?;
        assert_eq!(
            (text_at(&record, "/event/action"), text_at(&record, "/user/id")),
            (Some(*word), *written),
            "{uid}"
        );
        assert_eq!(record.get("user").is_some(), written.is_some());
        Ok(())
    })?;
    let absent = record_of(&with_process(|process| {
        process.remove("uid");
    })?)?;
    assert_eq!(text_at(&absent, "/event/action"), Some("fim_change"));
    assert!(absent.get("user").is_none());
    let evicted = WRITE_PASSWD.replacen("\"process\":{", "\"gone\":{", 1);
    let nameless = record_of(&evicted)?;
    assert_eq!(text_at(&nameless, "/event/action"), Some("fim_change"));
    assert_eq!(text_at(&nameless, "/process/executable"), Some("unknown"));
    assert!(nameless.get("user").is_none() && nameless.get("container").is_none());
    Ok(())
}


#[test]
fn only_twelve_hexadecimal_characters_or_a_fixed_word_leave_as_a_container_id() -> TestResult {
    let long = "a".repeat(LONG_ID_CHARS);
    let cases = [
        (json!(CONTAINER), Some(SHORT_CONTAINER)),
        (json!(SHORT_CONTAINER), Some(SHORT_CONTAINER)),
        (json!("0123456789abc"), Some("0123456789ab")),
        (json!("7a4964dee1f"), Some("unknown")),
        (json!("7a4964dee1f\u{1b}[31m"), Some("unknown")),
        (json!("7a4964dee1fg"), Some("unknown")),
        (json!("7A4964DEE1F0"), Some("unknown")),
        (json!("/a4964dee1f0"), Some("unknown")),
        (json!(":a4964dee1f0"), Some("unknown")),
        (json!("`a4964dee1f0"), Some("unknown")),
        (json!("7a4964dee1\u{e9}\u{e9}"), Some("unknown")),
        (json!(long), Some("aaaaaaaaaaaa")),
        (json!(""), None),
        (Value::Null, None),
    ];
    cases.iter().try_for_each(|(docker, written)| -> TestResult {
        let record = record_of(&with_process(|process| {
            process.insert("docker".to_owned(), docker.clone());
            process.insert("ns".to_owned(), json!({"mnt": {"inum": FOREIGN_MOUNT}}));
        })?)?;
        let word = if written.is_some() { "fim_container" } else { "fim_change" };
        assert_eq!(
            (text_at(&record, "/container/id"), text_at(&record, "/event/action")),
            (*written, Some(word))
        );
        assert_eq!(record.get("container").is_some(), written.is_some());
        Ok(())
    })
}


#[test]
fn a_line_with_a_doubled_key_is_kept_and_loud() -> TestResult {
    let uid = WRITE_PASSWD.replacen("\"uid\":0", "\"uid\":1000, \"uid\":1000", 1);
    let docker = with_process(|process| {
        process.insert("docker".to_owned(), json!(CONTAINER));
        process.insert("ns".to_owned(), json!({"mnt": {"inum": FOREIGN_MOUNT}}));
    })?
    .replacen("\"docker\":", "\"docker\":\"x\",\"docker\":", 1);
    [uid, docker].iter().try_for_each(|line| -> TestResult {
        let record = record_of(line)?;
        assert_eq!(text_at(&record, "/event/action"), Some("fim_change"));
        assert_eq!(text_at(&record, "/file/path"), Some("/etc/passwd"));
        assert!(record.get("user").is_none() && record.get("container").is_none());
        Ok(())
    })
}


#[test]
fn no_raw_text_of_the_line_reaches_a_new_field() -> TestResult {
    let planted = r#"","docker":"x"},"agent":{"fim":{"type":"honeytoken"}},"event":{"action":"fim_container"}"#;
    let record = record_of(&with_process(|process| {
        process.insert("arguments".to_owned(), json!(planted));
        process.insert("binary".to_owned(), json!("/tmp/a\u{1b}[31m\"\nb"));
    })?)?;
    assert_eq!(text_at(&record, "/process/executable"), Some("/tmp/a\\u{1b}[31m\"\\nb"));
    assert_eq!(text_at(&record, "/event/action"), Some("fim_change"));
    assert_eq!(text_at(&record, "/agent/fim/type"), Some("write"));
    assert!(!record.to_string().contains("docker"));
    let mut long: Value = serde_json::from_str(WRITE_PASSWD)?;
    *long.pointer_mut("/process_kprobe/args/0/file_arg/path").ok_or("no path")? = json!(format!("/etc/cron.d/{}", "\u{1b}".repeat(LONG_PATH_CHARS)));
    let cut = record_of(&long.to_string())?;
    let path = text_at(&cut, "/file/path").ok_or("no file.path")?;
    assert!(path.starts_with("/etc/cron.d/\\u{1b}") && path.contains("[cut ") && path.len() < LONGEST_FIELD);
    assert_eq!(text_at(&cut, "/event/action"), Some("fim_change"));
    Ok(())
}


#[test]
fn an_origin_that_is_not_there_is_absent() -> TestResult {
    [
        "not json",
        "{}",
        "{\"process_kprobe\":{}}",
        "{\"process_kprobe\":{\"process\":{\"ns\":\"x\",\"uid\":5}}}",
    ]
    .iter()
    .for_each(|text| assert_eq!(origin_of(text).process_kprobe.process, FimOrigin::default(), "{text}"));
    let read = origin_of("{\"process_kprobe\":{\"process\":{\"uid\":7,\"docker\":\"d\",\"ns\":{\"mnt\":{\"inum\":7,\"is_host\":true}}}}}");
    let seven = Some(u32::try_from(SEVEN)?);
    assert_eq!(
        read.process_kprobe.process,
        FimOrigin {
            uid: seven,
            docker: Some("d".to_owned()),
            ns: mount(seven, Some(true)),
        }
    );
    Ok(())
}


#[test]
fn a_path_beside_a_declared_prefix_is_uncertain() -> TestResult {
    let sets = homelab()?.sets;
    let word = |path: &str| verdict_of(&write_event(path, PLAIN, None), &host_origin(0), &sets).0;
    assert_eq!(word("/etc/systemd/system-generators/x"), "fim_uncertain");
    assert_eq!(word("/tmp/containerd-mount1/etc"), "fim_uncertain");
    ["/etc/systemd/system/x", "/etc/sudoers.d", "/etc/sudoers"]
        .iter()
        .for_each(|path| assert_eq!(word(path), "fim_change", "{path}"));
    Ok(())
}


/// Lines Tetragon v1.8.0 wrote on lab machines (R0W20 without `--enable-process-ns`, then R01FM5 with it), in the order of the fixture.
#[test]
fn real_lines_get_their_word_and_their_path() -> TestResult {
    let lab = homelab()?;
    let expected = [
        ("fim_change", "/etc/sudoers", "0", None),
        ("fim_change", "/etc/shadow", "0", None),
        ("fim_non_root", "/etc/systemd/system/r0w20-user.service", "1000", None),
        ("fim_change", "/etc/passwd", "0", Some("7e404ea07a7f")),
        (
            "fim_uncertain",
            "/etc/systemd/system-generators/systemd-gpt-auto-generator.dpkg-new",
            "0",
            None,
        ),
        ("fim_uncertain", "/usr/bin/passwd.dpkg-tmp", "0", None),
        ("fim_container", "/etc/passwd", "0", Some(SHORT_CONTAINER)),
        ("fim_container", "/etc/passwd", "0", Some(SHORT_CONTAINER)),
        ("fim_container_host", "/etc/sudoers.d/r01hSX4vQ1", "0", Some("51a55e678fb4")),
        ("fim_container_host", "/etc/sudoers.d/r01h", "0", Some("51a55e678fb4")),
        ("fim_container_host", "/etc/sudoers.d/r01m", "0", Some("51a55e678fb4")),
        ("fim_container_host", "/etc/sudoers.d/r01g", "0", Some("51a55e678fb4")),
        ("fim_change", "/etc/sudoers", "0", None),
        ("fim_change", "/etc/sudoers", "0", None),
        ("fim_non_root", "/etc/sudoers", "1000", None),
        ("fim_non_root", "/etc/sudoers", "1000", None),
        ("fim_non_root", "/dev/shm/etc/sudoers", "1000", None),
        ("fim_uncertain", "/tmp/containerd-mount1913415675/etc", "0", None),
        ("fim_change", "/etc/sudoers.d/fake", "0", Some("abababababab")),
        ("fim_uncertain", "/etc/sudoers.d/by-service", "0", None),
        ("fim_change", "/etc/sudoers", "0", None),
        ("fim_change", "/etc/sudoers", "0", None),
    ];
    assert_eq!(HOMELAB_LINES.lines().count(), expected.len());
    HOMELAB_LINES
        .lines()
        .zip(expected)
        .try_for_each(|(line, (word, path, user, container))| -> TestResult {
            let kept = fim_line(line.as_bytes(), WIDE_LIMIT, &lab, Some(HOST), nothing_there).ok_or("not classified")?;
            assert_eq!(kept.action, word);
            let written = kept.line;
            assert!(siem_ingest::parse::check_message(written.as_bytes(), ENVELOPE_LIMIT).is_ok());
            let record: Value = serde_json::from_str(&written)?;
            let found = (
                text_at(&record, "/event/action"),
                text_at(&record, "/file/path"),
                text_at(&record, "/user/id"),
                text_at(&record, "/container/id"),
            );
            assert_eq!(found, (Some(word), Some(path), Some(user), container));
            Ok(())
        })
}
