use crate::support::{captured_logs, scoped_logging, RELOADED_MILLIS};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_linux::model::{PackagesSettings, SensorSettings, SourceSettings, DEFAULT_POLL_MILLIS, DEFAULT_SENSOR_INTERVAL_SECONDS};
use agent_linux::policy::{
    check_charset, housekeep, load_with_policy, parse_policy, policy_path, policy_refused_event, read_policy, spool_policy_refused,
    start_housekeeping, MAX_POLICY_BYTES, POLICY_FILE, POLICY_NEW_FILE, POLICY_PREV_FILE, POLICY_REFUSED_FILE,
};
use agent_linux::settings::{open_settings_engine, settings_loader, settings_state, PROBE_KEPT_OFF};
use agent_linux::trusted::read_trusted_capped;
use agent_linux::types::SpoolLock;
use core_audit::error::AuditError;
use core_audit::log::open_file_log;
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_config::types::SharedAuditFn;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};


const PATHS: &str = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";


const OTHER_USER: u32 = 65534;


const GROUP_WRITABLE: u32 = 0o664;


const ENVELOPE_LIMIT: usize = 1_048_576;


const STAMP: &str = "2026-12-12T00:00:00Z";


const DIGEST_CHARS: usize = 64;


const BASE_MILLIS: u64 = 700;


const POLICY_INTERVAL: u64 = 30;


const POLICY_WINDOW: u64 = 50;


const ALL_WRITE: u32 = 0o777;


const NOT_ASCII: u8 = 0xff;


const REFUSED: [(&str, &str, &str); 30] = [
    ("path section", "isolation:\n  dns: []\n", "section_not_allowed"),
    ("watched units", "watched_units: [a.timer]\n", "section_not_allowed"),
    ("health of the disks", "disks:\n  enabled: false\n", "section_not_allowed"),
    ("suricata unit", "suricata:\n  unit: none\n", "section_not_allowed"),
    ("fim section", "fim:\n  role: x\n", "section_not_allowed"),
    ("osquery section", "osquery:\n  deadline_seconds: 5\n", "section_not_allowed"),
    ("credentials path", "credentials_path: /etc/x\n", "section_not_allowed"),
    ("agent file", "agent_file: /etc/x\n", "section_not_allowed"),
    ("mounts", "metrics:\n  mounts: [/tmp]\n", "section_not_allowed"),
    ("all disks", "metrics:\n  all_disks: false\n", "section_not_allowed"),
    ("decoys", "exec_probe:\n  decoys: [/root/x]\n", "section_not_allowed"),
    (
        "decoys with enabled",
        "exec_probe:\n  enabled: true\n  decoys: []\n",
        "section_not_allowed",
    ),
    (
        "mounts with interval",
        "metrics:\n  interval_seconds: 30\n  mounts: []\n",
        "section_not_allowed",
    ),
    (
        "duplicate top key",
        "sensor:\n  window_seconds: 5\nsensor:\n  window_seconds: 6\n",
        "invalid",
    ),
    ("duplicate inner key", "sensor:\n  window_seconds: 5\n  window_seconds: 6\n", "invalid"),
    ("start marker", "---\nsensor:\n  window_seconds: 5\n", "charset"),
    ("end marker", "sensor:\n  window_seconds: 5\n...\n", "charset"),
    ("tag", "sensor: !!map\n  window_seconds: 5\n", "charset"),
    ("anchor", "sensor: &a\n  window_seconds: 5\n", "charset"),
    ("alias", "sensor:\n  window_seconds: *a\n", "charset"),
    ("merge key", "sensor:\n  <<: {window_seconds: 5}\n", "charset"),
    ("backslash", "settings:\n  poll_millis: \"5\\n\"\n", "charset"),
    ("block scalar", "settings:\n  dedup: |\n    true\n", "charset"),
    ("folded scalar", "settings:\n  dedup: >\n    true\n", "charset"),
    ("carriage return", "sensor:\r\n  window_seconds: 5\r\n", "charset"),
    ("tab", "sensor:\n\twindow_seconds: 5\n", "charset"),
    ("a list", "- sensor\n", "not_mapping"),
    ("a scalar", "hello\n", "not_mapping"),
    ("invalid value", "settings:\n  poll_millis: 0\n", "invalid"),
    ("unknown key", "sensor:\n  speed: 5\n", "invalid"),
];


fn write_settings(dir: &Path, extra: &str) -> std::io::Result<PathBuf> {
    let path = dir.join("agent-linux.yaml");
    fs::write(&path, format!("{PATHS}{extra}"))?;
    Ok(path)
}


fn write_policy(dir: &Path, text: &str) -> std::io::Result<()> {
    fs::write(dir.join(POLICY_FILE), text)
}


fn scratch(extra: &str) -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let path = write_settings(dir.path(), extra)?;
    Ok((dir, path))
}


#[test]
fn each_allowed_section_replaces_the_same_section_whole() -> TestResult {
    let (dir, path) = scratch(&format!(
        "settings:\n  poll_millis: {BASE_MILLIS}\nsensor:\n  window_seconds: 100\n  interval_seconds: 7\nmetrics:\n  mounts: [/tmp]\n  all_disks: false\n\
         exec_probe:\n  enabled: true\n"
    ))?;
    write_policy(
        dir.path(),
        &format!(
            "settings: {{poll_millis: {RELOADED_MILLIS}}}\nsensor: {{window_seconds: 50}}\nupdates: {{manager: apt}}\npackages: {{enabled: true}}\n\
             metrics: {{interval_seconds: {POLICY_INTERVAL}}}\nexec_probe: {{enabled: true}}\n"
        ),
    )?;
    let file = settings_loader(path)()?;
    assert_eq!(file.settings.poll_millis, RELOADED_MILLIS);
    assert_eq!(file.sensor.window_seconds, POLICY_WINDOW);
    assert_eq!(file.sensor.interval_seconds, DEFAULT_SENSOR_INTERVAL_SECONDS);
    assert_eq!(format!("{:?}", file.updates.manager), "Apt");
    assert!(file.packages.enabled);
    assert_eq!(file.metrics.interval_seconds, POLICY_INTERVAL);
    assert_eq!(file.metrics.mounts, vec![PathBuf::from("/tmp")]);
    assert!(!file.metrics.all_disks);
    assert!(file.exec_probe.enabled);
    assert_eq!(file.policy_sha256.as_ref().map(String::len), Some(DIGEST_CHARS));
    assert!(file.policy_refused.is_none());
    Ok(())
}


#[test]
fn a_section_absent_from_the_overlay_keeps_the_file_value() -> TestResult {
    let (dir, path) = scratch(&format!("settings:\n  poll_millis: {BASE_MILLIS}\n"))?;
    write_policy(dir.path(), "packages: {enabled: true}\n")?;
    let file = settings_loader(path)()?;
    assert_eq!(file.settings.poll_millis, BASE_MILLIS);
    assert_eq!(file.sensor, SensorSettings::default());
    assert_eq!(
        file.packages,
        PackagesSettings {
            enabled: true,
            ..PackagesSettings::default()
        }
    );
    Ok(())
}


#[test]
fn an_empty_mapping_overlay_changes_nothing_but_the_digest() -> TestResult {
    let (dir, path) = scratch("")?;
    write_policy(dir.path(), "{}\n")?;
    let file = settings_loader(path)()?;
    assert_eq!(file.settings, SourceSettings::default());
    assert!(file.policy_sha256.is_some());
    Ok(())
}


#[test]
fn the_fim_plan_survives_a_settings_section_in_the_overlay() -> TestResult {
    let dir = tempdir()?;
    fs::write(dir.path().join("planted.tsv"), "/root/passwords.txt\t64769\t4708\n/root\t64769\t1692\n")?;
    fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../linux-fim/roles/linux.yaml"),
        dir.path().join("roles.yaml"),
    )?;
    let path = write_settings(
        dir.path(),
        &format!(
            "fim:\n  table: {root}/roles.yaml\n  role: server\n  planted: {root}/planted.tsv\n",
            root = dir.path().display()
        ),
    )?;
    write_policy(dir.path(), &format!("settings: {{poll_millis: {RELOADED_MILLIS}}}\n"))?;
    let file = settings_loader(path)()?;
    assert_eq!(file.settings.poll_millis, RELOADED_MILLIS);
    assert!(file.settings.fim.is_some());
    Ok(())
}


#[test]
fn the_state_carries_the_digest_or_none() -> TestResult {
    let (dir, path) = scratch("")?;
    let without = settings_state(&settings_loader(path.clone())()?);
    assert_eq!(without.get("agent_linux.policy_sha256").map(String::as_str), Some("none"));
    write_policy(dir.path(), "sensor: {window_seconds: 50}\n")?;
    let with = settings_state(&load_with_policy(&path, read_trusted_capped, false)?);
    assert_eq!(with.get("agent_linux.policy_sha256").map(String::len), Some(DIGEST_CHARS));
    Ok(())
}


#[test]
fn a_reload_applies_the_overlay_and_removing_it_returns_to_the_base_value() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch(&format!("settings:\n  poll_millis: {BASE_MILLIS}\n"))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, shared, ..) = open_settings_engine(path, shared_log_audit(&log), context)?;
    assert_eq!(shared.load().poll_millis, BASE_MILLIS);
    write_policy(dir.path(), &format!("settings: {{poll_millis: {RELOADED_MILLIS}}}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys.iter().any(|key| key.contains("policy_sha256"))));
    assert_eq!(shared.load().poll_millis, RELOADED_MILLIS);
    assert!(matches!(reload(&engine), ReloadOutcome::Unchanged));
    fs::remove_file(dir.path().join(POLICY_FILE))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(shared.load().poll_millis, BASE_MILLIS);
    Ok(())
}


#[test]
fn every_refusal_on_a_reload_keeps_the_previous_config_and_audits_its_word() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch(&format!("settings:\n  poll_millis: {BASE_MILLIS}\n"))?;
    let audit_path = dir.path().join("audit.log");
    let log = Arc::new(open_file_log(&audit_path)?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, shared, ..) = open_settings_engine(path, shared_log_audit(&log), context)?;
    write_policy(dir.path(), &format!("settings: {{poll_millis: {RELOADED_MILLIS}}}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    REFUSED.iter().try_for_each(|(name, text, word)| -> TestResult {
        write_policy(dir.path(), text)?;
        let outcome = reload(&engine);
        assert!(
            matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains(word)),
            "{name}: {outcome:?}"
        );
        assert_eq!(shared.load().poll_millis, RELOADED_MILLIS, "{name}");
        assert!(dir.path().join(POLICY_FILE).exists(), "{name}");
        Ok(())
    })?;
    let audit = fs::read_to_string(&audit_path)?;
    ["section_not_allowed", "charset", "not_mapping", "invalid"]
        .iter()
        .for_each(|word| assert!(audit.contains(word), "{word}"));
    assert!(!audit.contains("window_seconds") && !audit.contains("poll_millis: 0"));
    Ok(())
}


#[test]
fn a_file_over_the_cap_is_too_large_and_one_at_the_cap_is_read() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("")?;
    let cap = usize::try_from(MAX_POLICY_BYTES)?;
    write_policy(dir.path(), &format!("sensor: {{window_seconds: 50}}\n{}", " ".repeat(cap + 1)))?;
    let refused = load_with_policy(&path, read_trusted_capped, false);
    assert!(matches!(refused, Err(ConfigError::WatchedFile { reason, .. }) if reason == "too_large"));
    let line = "sensor: {window_seconds: 50}\n";
    write_policy(dir.path(), &format!("{line}{}", " ".repeat(cap - line.len())))?;
    assert!(load_with_policy(&path, read_trusted_capped, false)?.policy_sha256.is_some());
    Ok(())
}


#[test]
fn an_untrusted_overlay_file_is_state_unreadable() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("")?;
    let target = dir.path().join(POLICY_FILE);
    let refused =
        |word: &str| matches!(load_with_policy(&path, read_trusted_capped, false), Err(ConfigError::WatchedFile { reason, .. }) if reason == word);
    write_policy(dir.path(), "sensor: {window_seconds: 50}\n")?;
    fs::set_permissions(&target, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(refused("state_unreadable"));
    fs::remove_file(&target)?;
    write_policy(dir.path(), "sensor: {window_seconds: 50}\n")?;
    std::os::unix::fs::chown(&target, Some(OTHER_USER), None)?;
    assert!(refused("state_unreadable"));
    fs::remove_file(&target)?;
    symlink("/etc/hostname", &target)?;
    assert!(refused("state_unreadable"));
    fs::remove_file(&target)?;
    assert!(Command::new("mkfifo").arg(&target).status()?.success());
    assert!(refused("state_unreadable"));
    Ok(())
}


#[test]
fn a_refused_overlay_at_start_is_moved_aside_and_the_file_alone_is_used() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch(&format!("settings:\n  poll_millis: {BASE_MILLIS}\n"))?;
    write_policy(dir.path(), "isolation:\n  dns: []\n")?;
    fs::write(dir.path().join(POLICY_REFUSED_FILE), "older refusal")?;
    let file = settings_loader(path)()?;
    assert_eq!(file.settings.poll_millis, BASE_MILLIS);
    assert_eq!(file.policy_refused, Some("section_not_allowed"));
    assert!(file.policy_sha256.is_none());
    assert!(!dir.path().join(POLICY_FILE).exists());
    assert_eq!(fs::read_to_string(dir.path().join(POLICY_REFUSED_FILE))?, "isolation:\n  dns: []\n");
    Ok(())
}


#[test]
fn the_engine_audits_the_refusal_at_start_and_a_second_start_has_nothing_left_to_refuse() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("")?;
    write_policy(dir.path(), "settings:\n  poll_millis: 0\n")?;
    let audit_path = dir.path().join("audit.log");
    let log = Arc::new(open_file_log(&audit_path)?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (_engine, shared, ..) = open_settings_engine(path.clone(), shared_log_audit(&log), context.clone())?;
    assert_eq!(shared.load().poll_millis, DEFAULT_POLL_MILLIS);
    let audit = fs::read_to_string(&audit_path)?;
    assert!(audit.contains("refused at start: invalid"), "{audit}");
    assert!(!audit.contains("poll_millis"), "{audit}");
    let (_second, _shared, ..) = open_settings_engine(path, shared_log_audit(&log), context)?;
    assert_eq!(fs::read_to_string(&audit_path)?.matches("refused at start").count(), 1);
    Ok(())
}


#[test]
fn a_failing_audit_of_the_refusal_at_start_is_logged_and_the_agent_still_starts() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("")?;
    write_policy(dir.path(), "isolation: {}\n")?;
    let failing: Box<SharedAuditFn> = Box::new(|_| Err(AuditError::LogPoisoned));
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (_engine, shared, ..) = open_settings_engine(path, failing, context)?;
    assert_eq!(shared.load().poll_millis, DEFAULT_POLL_MILLIS);
    Ok(())
}


#[test]
fn a_valid_overlay_at_start_stays_in_place_and_is_used() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("")?;
    write_policy(dir.path(), &format!("settings: {{poll_millis: {RELOADED_MILLIS}}}\n"))?;
    let file = settings_loader(path)()?;
    assert_eq!(file.settings.poll_millis, RELOADED_MILLIS);
    assert!(dir.path().join(POLICY_FILE).exists());
    Ok(())
}


#[test]
fn start_reaps_stale_new_and_prev_and_a_failing_reap_is_logged_and_survived() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("")?;
    fs::write(dir.path().join(POLICY_NEW_FILE), "x")?;
    fs::write(dir.path().join(POLICY_PREV_FILE), "x")?;
    settings_loader(path.clone())()?;
    assert!(!dir.path().join(POLICY_NEW_FILE).exists() && !dir.path().join(POLICY_PREV_FILE).exists());
    fs::create_dir(dir.path().join(POLICY_NEW_FILE))?;
    assert!(start_housekeeping(dir.path(), false).is_err());
    assert!(load_with_policy(&path, read_trusted_capped, true).is_ok());
    Ok(())
}


#[test]
fn a_failing_move_aside_is_logged_and_the_agent_still_starts() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("")?;
    write_policy(dir.path(), "isolation: {}\n")?;
    fs::create_dir(dir.path().join(POLICY_REFUSED_FILE))?;
    fs::write(dir.path().join(POLICY_REFUSED_FILE).join("keep"), "x")?;
    let file = settings_loader(path)()?;
    assert_eq!(file.policy_refused, Some("section_not_allowed"));
    assert!(dir.path().join(POLICY_FILE).exists());
    Ok(())
}


#[test]
fn housekeeping_in_a_writable_directory_is_refused_and_logged() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(ALL_WRITE))?;
    assert!(start_housekeeping(dir.path(), false).is_err());
    housekeep(&dir.path().join("agent-linux.yaml"), true);
    housekeep(Path::new("/"), false);
    Ok(())
}


#[test]
fn the_charset_and_the_sections_are_checked_before_any_typed_parse() -> TestResult {
    assert!(check_charset(b"a: 1\n").is_ok());
    assert_eq!(check_charset(&[NOT_ASCII]), Err("charset"));
    assert_eq!(check_charset(b"a: \x7f\n"), Err("charset"));
    assert_eq!(check_charset(b"a: \xc3\xa9\n"), Err("charset"));
    assert_eq!(parse_policy(b"isolation: !x {}\n").err(), Some("charset"));
    assert_eq!(parse_policy(b"isolation: {}\n").err(), Some("section_not_allowed"));
    assert_eq!(parse_policy(b"sensor: [\n").err(), Some("invalid"));
    assert!(parse_policy(b"sensor: {window_seconds: 5}\n").is_ok());
    Ok(())
}


#[test]
fn read_policy_tells_absent_from_refused() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    assert_eq!(read_policy(&policy_path(&dir.path().join("a.yaml")), read_trusted_capped), Ok(None));
    assert_eq!(read_policy(Path::new("relative.yaml"), read_trusted_capped), Err("state_unreadable"));
    Ok(())
}


fn denied_read(path: &Path, _max: u64) -> Result<Vec<u8>, ConfigError> {
    Err(ConfigError::Io {
        file: path.display().to_string(),
        source: std::io::ErrorKind::PermissionDenied.into(),
    })
}


#[test]
fn an_io_failure_other_than_absence_is_state_unreadable() -> TestResult {
    let _log = scoped_logging();
    assert_eq!(read_policy(Path::new("/x/policy.yaml"), denied_read), Err("state_unreadable"));
    Ok(())
}


#[test]
fn the_refusal_event_is_a_valid_agent_line_with_the_word_only() -> TestResult {
    let line = policy_refused_event("charset", STAMP);
    assert!(line.contains("agent.policy") && line.contains("policy_refused") && line.contains("charset"));
    assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    assert!(siem_ingest::parse::check_message(line.replace("@timestamp", "at").as_bytes(), ENVELOPE_LIMIT).is_err());
    let dir = tempdir()?;
    let spool = dir.path().join("spool");
    let lock = SpoolLock::default();
    assert!(!spool_policy_refused(None, &spool, &lock)?);
    assert!(!spool.exists());
    assert!(spool_policy_refused(Some("invalid"), &spool, &lock)?);
    assert!(fs::read_to_string(&spool)?.contains("policy_refused"));
    Ok(())
}


#[test]
fn an_exec_probe_overlay_replaces_the_switch_and_never_the_decoys_of_the_settings_file() -> TestResult {
    let (dir, path) = scratch("exec_probe:\n  enabled: true\n  decoys: [/root/.aws/credentials]\n")?;
    write_policy(dir.path(), "exec_probe: {enabled: true}\n")?;
    let file = settings_loader(path)()?;
    assert!(file.exec_probe.enabled);
    assert_eq!(file.exec_probe.decoys, vec!["/root/.aws/credentials".to_owned()]);
    Ok(())
}


/// The switch and the word of one file and one overlay (an empty text is no overlay), through the loader of the engine.
fn probe_of(file: &str, overlay: &str) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (dir, path) = scratch(file)?;
    if !overlay.is_empty() {
        write_policy(dir.path(), overlay)?;
    }
    let loaded = settings_loader(path)()?;
    let word = settings_state(&loaded)
        .remove("agent_linux.probe_kept_off_by_file")
        .ok_or("the state has no word")?;
    assert_eq!(loaded.policy_sha256.is_some(), !overlay.is_empty(), "{overlay}");
    assert_eq!(loaded.policy_refused, None, "{overlay}");
    Ok((loaded.exec_probe.enabled, word))
}


#[test]
fn the_probe_is_on_only_when_the_file_and_the_policy_both_say_so() -> TestResult {
    let (on, off) = ("exec_probe:\n  enabled: true\n", "exec_probe:\n  enabled: false\n");
    let cases = [
        (on, on, true, "false"),
        (on, off, false, "false"),
        (off, on, false, "true"),
        ("", on, false, "true"),
        (off, off, false, "false"),
        (on, "", true, "false"),
        (off, "", false, "false"),
        (on, "packages:\n  enabled: true\n", true, "false"),
        (off, "packages:\n  enabled: true\n", false, "false"),
        (on, "exec_probe: {}\n", false, "false"),
        (off, "exec_probe: {}\n", false, "false"),
        (on, "exec_probe: null\n", true, "false"),
        (off, "exec_probe: null\n", false, "false"),
    ];
    for (file, overlay, enabled, word) in cases {
        assert_eq!(probe_of(file, overlay)?, (enabled, word.to_owned()), "file {file} overlay {overlay}");
    }
    Ok(())
}


/// Every other way to write the switch in a policy: refused, or read as on and kept off by the file.
#[test]
fn no_way_to_write_the_switch_turns_the_probe_on_where_the_file_says_off() -> TestResult {
    let _log = scoped_logging();
    let forms = [
        "exec_probe: {enabled: yes}\n",
        "exec_probe: {enabled: \"true\"}\n",
        "exec_probe: {enabled: TRUE}\n",
        "exec_probe: {enabled: on}\n",
        "exec_probe: {enabled: 1}\n",
        "exec_probe: {enabled: [true]}\n",
        "exec_probe: {enabled: false}\nexec_probe: {enabled: true}\n",
        "exec_probe: {enabled: false, enabled: true}\n",
        "exec_probe: {<<: {enabled: true}}\n",
        "\"exec_probe\": {\"enabled\": true}\n",
        "exec_probe: true\n",
        "Exec_probe: {enabled: true}\n",
    ];
    for form in forms {
        let (dir, path) = scratch("exec_probe:\n  enabled: false\n")?;
        write_policy(dir.path(), form)?;
        assert!(!settings_loader(path.clone())()?.exec_probe.enabled, "{form}");
        write_policy(dir.path(), form)?;
        let reloaded = load_with_policy(&path, read_trusted_capped, false);
        assert!(!reloaded.is_ok_and(|file| file.exec_probe.enabled), "{form}");
    }
    Ok(())
}


#[test]
fn nobody_can_write_the_word_in_the_file_or_in_a_policy() -> TestResult {
    let _log = scoped_logging();
    let (_written, wrong) = scratch("probe_kept_off_by_file: true\n")?;
    assert!(settings_loader(wrong)().is_err());
    let (_inside, nested) = scratch("exec_probe:\n  probe_kept_off_by_file: true\n")?;
    assert!(settings_loader(nested)().is_err());
    let (dir, path) = scratch("")?;
    for (text, word) in [
        ("probe_kept_off_by_file: true\n", "section_not_allowed"),
        ("exec_probe: {probe_kept_off_by_file: true}\n", "invalid"),
    ] {
        write_policy(dir.path(), text)?;
        let refused = load_with_policy(&path, read_trusted_capped, false);
        assert!(
            matches!(refused, Err(ConfigError::WatchedFile { reason, .. }) if reason == word),
            "{text}"
        );
    }
    Ok(())
}


/// The engine of a file and its overlay: each step writes one of the two, reloads, and looks at the shared switch, the state and the audit.
#[test]
fn a_reload_tells_the_probe_kept_off_and_forgets_it_when_the_policy_or_the_file_changes() -> TestResult {
    let _log = scoped_logging();
    let (on, off) = ("exec_probe:\n  enabled: true\n", "exec_probe:\n  enabled: false\n");
    let (dir, path) = scratch(off)?;
    let audit_path = dir.path().join("audit.log");
    let log = Arc::new(open_file_log(&audit_path)?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _source, _sensor, _updates, _osquery, metrics, exec_probe, _packages) = open_settings_engine(path, shared_log_audit(&log), context)?;
    let word = || current_config(&engine).probe_kept_off_by_file;
    let told = || -> Result<Vec<bool>, Box<dyn std::error::Error>> {
        Ok(fs::read_to_string(&audit_path)?
            .lines()
            .map(|line| line.contains(PROBE_KEPT_OFF))
            .collect())
    };
    write_policy(dir.path(), &format!("{on}metrics:\n  interval_seconds: {POLICY_INTERVAL}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys.contains(&"agent_linux.probe_kept_off_by_file".to_owned())));
    assert_eq!(
        (exec_probe.load().enabled, word(), metrics.load().interval_seconds),
        (false, true, POLICY_INTERVAL)
    );
    assert_eq!(told()?, [true]);
    assert!(matches!(reload(&engine), ReloadOutcome::Unchanged));
    assert_eq!((word(), told()?), (true, vec![true]));
    fs::remove_file(dir.path().join(POLICY_FILE))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!((exec_probe.load().enabled, word(), told()?), (false, false, vec![true, true]));
    write_policy(dir.path(), on)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    write_settings(dir.path(), on)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!((exec_probe.load().enabled, word()), (true, false));
    write_settings(dir.path(), off)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!((exec_probe.load().enabled, word()), (false, true));
    Ok(())
}


/// The base of each load is the file, never the settings the previous policy left.
#[test]
fn a_policy_that_says_off_never_holds_back_the_next_one_that_says_on() -> TestResult {
    let _log = scoped_logging();
    let (dir, path) = scratch("exec_probe:\n  enabled: true\n")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (engine, _source, _sensor, _updates, _osquery, _metrics, exec_probe, _packages) =
        open_settings_engine(path, shared_log_audit(&log), context)?;
    for enabled in [false, true] {
        write_policy(dir.path(), &format!("exec_probe: {{enabled: {enabled}}}\n"))?;
        assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
        assert_eq!(
            (exec_probe.load().enabled, current_config(&engine).probe_kept_off_by_file),
            (enabled, false)
        );
    }
    Ok(())
}


#[test]
fn a_start_says_once_that_the_probe_stayed_off_and_only_then() -> TestResult {
    for (file, overlay, times) in [("false", "true", 1), ("true", "true", 0), ("false", "false", 0)] {
        let (dir, path) = scratch(&format!("exec_probe:\n  enabled: {file}\n"))?;
        write_policy(dir.path(), &format!("exec_probe: {{enabled: {overlay}}}\n"))?;
        let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
        let context = reload_context(&path, "agent_linux", "tenant", "reload");
        let mut opened = None;
        let logs = captured_logs(|| opened = Some(open_settings_engine(path, shared_log_audit(&log), context).is_ok()))?;
        assert_eq!(opened, Some(true));
        assert_eq!(
            logs.lines().filter(|line| line.contains("INFO") && line.contains(PROBE_KEPT_OFF)).count(),
            times
        );
    }
    Ok(())
}
