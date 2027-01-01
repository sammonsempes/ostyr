use crate::journal::{cursor_of, enabled, entry_of, immediate, plant_cursor, rig, script, spooled, stored, text_or_empty, trailer, Rig};
use crate::journal_catch_up::{endless, paged};
use crate::support::{captured_logs, scoped_logging};
use crate::types::{Shape, TestResult};
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::types::PauseFuture;
use agent_linux::journal::{journal_round, log_counts, run_journal, JOURNAL_CATCH_UP_ROUNDS};
use agent_linux::model::{JournalCounts, JournalScope, JournalSettings, SourceSettings};
use agent_linux::policy::POLICY_FILE;
use agent_linux::settings::{add_journal_subscriber, open_settings_engine, settings_loader, settings_state};
use agent_linux::types::{SharedJournal, SharedSource};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::tempdir;


const NOW: u64 = 4_000_000_000;


const BIG_SPOOL: u64 = 100_000_000;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const SMALL_LIMIT: u64 = 2;


const MANY: u64 = 1_000;


const MANY_ROUNDS: u64 = 2;


const LONG_UNIT: usize = 300;


const TINY_LINE: usize = 1;


const MARKER: &str = "private-marker";


const LEFT_HERE: &str = "journal entries out of the scope stay on this machine";


const PATHS: &str = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";


/// The lines of the acts of the measure (systemd 239, 252 and 255, GNOME on 255): SSH, `sudo`, `su`, the screen and its unlocking, a user's cron job, a service that failed.
const SIGN_INS: [Shape; 21] = [
    ("ssh.service", "4", "sshd", "0", "syslog"),
    ("sshd.service", "10", "sshd-session", "0", "syslog"),
    ("", "10", "", "0", "syslog"),
    ("", "10", "sshd", "1001", "syslog"),
    ("sshd.service", "10", "unix_chkpwd", "0", "syslog"),
    ("session-10.scope", "10", "sudo", "1001", "syslog"),
    ("session-10.scope", "10", "sudo", "0", "syslog"),
    ("session-13.scope", "10", "x", "1001", "syslog"),
    ("user@1003.service", "10", "sudo", "1003", "syslog"),
    ("user@1003.service", "10", "x", "1003", "syslog"),
    ("session-15.scope", "10", "su", "1001", "syslog"),
    ("session-15.scope", "4", "su", "1001", "syslog"),
    ("gdm.service", "10", "gdm-session-wor", "0", "syslog"),
    ("session-14.scope", "10", "gdm-session-wor", "0", "syslog"),
    ("cron.service", "10", "cron", "0", "syslog"),
    ("user@1001.service", "10", "(systemd)", "0", "syslog"),
    ("systemd-logind.service", "4", "systemd-logind", "0", "journal"),
    ("polkit.service", "10", "polkitd", "989", "syslog"),
    ("init.scope", "3", "systemd", "0", "journal"),
    ("systemd-journald.service", "3", "systemd-journal", "0", "driver"),
    ("systemd-journald.service", "5", "systemd-journal", "0", "kernel"),
];


/// What the programs of a person, the other services, the kernel and the audit wrote in the same measure.
const PRIVATE: [Shape; 17] = [
    ("session-18.scope", "1", "logger", "1001", "syslog"),
    ("session-20.scope", "", "echo", "1001", "stdout"),
    ("", "", "", "1001", "stdout"),
    ("user@1001.service", "3", "systemd", "1001", "journal"),
    ("user@1001.service", "3", "echo", "1001", "stdout"),
    ("user@1003.service", "", "gnome-shell", "1003", "journal"),
    ("user@1003.service", "3", "gnome-session-b", "1003", "syslog"),
    ("session-14.scope", "", "xkbcomp", "1003", "stdout"),
    ("session-7.scope", "9", "crontab", "1001", "syslog"),
    ("cron.service", "9", "cron", "0", "syslog"),
    ("snapd.service", "3", "snapd", "0", "stdout"),
    ("rsyslog.service", "5", "rsyslogd", "0", "syslog"),
    ("", "0", "", "", "kernel"),
    ("", "3", "", "", "kernel"),
    ("", "4", "", "0", "audit"),
    ("", "4", "", "1000", "audit"),
    ("", "10", "", "", "kernel"),
];


/// One entry of that shape, its message the marker and its number.
fn shaped(index: u64, shape: &Shape) -> String {
    let (unit, facility, comm, uid, transport) = *shape;
    let members: Vec<String> = [
        ("_SYSTEMD_UNIT", unit),
        ("SYSLOG_FACILITY", facility),
        ("_COMM", comm),
        ("_UID", uid),
        ("_TRANSPORT", transport),
    ]
    .iter()
    .filter(|(_, value)| !value.is_empty())
    .map(|(key, value)| format!("\"{key}\":\"{value}\""))
    .chain([format!("\"MESSAGE\":\"{MARKER} {index}\"")])
    .collect();
    entry_of(index, &members.join(","))
}


/// An entry with these members and the marker as its message.
fn with(index: u64, members: &str) -> String {
    entry_of(index, &format!("{members},\"MESSAGE\":\"{MARKER} {index}\""))
}


fn settings(scope: JournalScope, limit: u64) -> JournalSettings {
    JournalSettings {
        scope,
        max_entries_per_round: limit,
        ..enabled()
    }
}


fn shares(scope: JournalScope, limit: u64) -> (SharedJournal, SharedSource) {
    (
        Arc::new(ArcSwap::from_pointee(settings(scope, limit))),
        Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
    )
}


/// The rounds of the production loop over the lines of the script, with no pause.
async fn run(rig: &Rig, scope: JournalScope, rounds: u64) -> Result<u64, Box<dyn Error>> {
    let (journal, source) = shares(scope, MANY);
    Ok(run_journal(&journal, &source, &rig.env, rounds, &immediate, &|| 0, &|| NOW).await?)
}


/// The messages in the spool.
fn sent(rig: &Rig) -> Result<Vec<String>, Box<dyn Error>> {
    spooled(rig)?
        .iter()
        .map(|line| {
            let event: Value = serde_json::from_str(line)?;
            Ok(event.get("message").and_then(Value::as_str).unwrap_or("no message").to_owned())
        })
        .collect()
}


/// Whether an entry alone in the journal is sent.
async fn leaves(line: String, scope: JournalScope) -> Result<bool, Box<dyn Error>> {
    let mut rig = rig()?;
    rig.env.run = paged;
    script(&rig, "exit0", &[line])?;
    run(&rig, scope, 1).await?;
    assert_eq!(stored(&rig)?, Some(cursor_of(1)));
    Ok(!sent(&rig)?.is_empty())
}


#[tokio::test]
async fn every_sign_in_and_every_word_of_process_one_leaves_in_both_scopes() -> TestResult {
    let _log = scoped_logging();
    for shape in &SIGN_INS {
        assert!(leaves(shaped(1, shape), JournalScope::System).await?, "{shape:?}");
        assert!(leaves(shaped(1, shape), JournalScope::All).await?, "{shape:?}");
    }
    Ok(())
}


#[tokio::test]
async fn what_the_programs_of_a_person_the_kernel_and_the_audit_write_stays_in_system_only() -> TestResult {
    let _log = scoped_logging();
    for shape in &PRIVATE {
        assert!(!leaves(shaped(1, shape), JournalScope::System).await?, "{shape:?}");
        assert!(leaves(shaped(1, shape), JournalScope::All).await?, "{shape:?}");
    }
    Ok(())
}


#[tokio::test]
async fn the_two_units_and_the_two_facilities_are_compared_whole() -> TestResult {
    let _log = scoped_logging();
    let long = format!("init.scope{}", "x".repeat(LONG_UNIT - "init.scope".len()));
    let units = [
        "init.scope.x",
        "xinit.scope",
        "init.scop",
        "INIT.SCOPE",
        "systemd-journald.service.x",
        "systemd-journald@x.service",
        "ssh.service",
        "user@1000.service",
        &long,
    ];
    for unit in units {
        let line = with(1, &format!("\"_SYSTEMD_UNIT\":\"{unit}\",\"SYSLOG_FACILITY\":\"3\""));
        assert!(!leaves(line, JournalScope::System).await?, "{unit}");
    }
    for facility in ["0", "1", "2", "3", "5", "9", "11", "14", "40", "100", "4 ", "4x", "-4", ""] {
        let line = with(1, &format!("\"SYSLOG_FACILITY\":\"{facility}\""));
        assert!(!leaves(line, JournalScope::System).await?, "{facility}");
    }
    for facility in ["[\"4\",\"10\"]", "4", "null", "{\"4\":4}"] {
        let line = with(1, &format!("\"SYSLOG_FACILITY\":{facility}"));
        assert!(!leaves(line, JournalScope::System).await?, "{facility}");
    }
    Ok(())
}


#[tokio::test]
async fn what_a_client_writes_about_itself_is_no_unit_and_no_program() -> TestResult {
    let _log = scoped_logging();
    let forged = [
        "\"_SYSTEMD_UNIT\":\"session-3.scope\",\"SYSLOG_FACILITY\":\"1\",\"SYSLOG_IDENTIFIER\":\"sshd\",\"_COMM\":\"sudo\",\"_UID\":\"0\"",
        "\"_SYSTEMD_UNIT\":\"user@1000.service\",\"SYSLOG_IDENTIFIER\":\"init.scope\",\"_COMM\":\"init.scope\"",
        "\"SYSLOG_IDENTIFIER\":\"systemd\",\"_CMDLINE\":\"_SYSTEMD_UNIT=init.scope SYSLOG_FACILITY=10\"",
        "\"UNIT\":\"init.scope\",\"OBJECT_SYSTEMD_UNIT\":\"init.scope\",\"_SYSTEMD_USER_UNIT\":\"init.scope\"",
    ];
    for members in forged {
        assert!(!leaves(with(1, members), JournalScope::System).await?, "{members}");
    }
    Ok(())
}


#[tokio::test]
async fn a_thousand_entries_out_of_the_scope_send_nothing_and_are_read_once() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = paged;
    plant_cursor(&rig, &cursor_of(0))?;
    let user = ("session-3.scope", "1", "bash", "1000", "syslog");
    let lines: Vec<String> = (0..=MANY).map(|index| shaped(index, &user)).collect();
    script(&rig, "exit0", &lines)?;
    assert_eq!(run(&rig, JournalScope::System, 1).await?, 0);
    assert_eq!((stored(&rig)?, spooled(&rig)?.len()), (Some(cursor_of(MANY)), 0));
    let second = journal_round(&rig.env, &settings(JournalScope::System, MANY), BIG_SPOOL, NOW, false)?;
    assert_eq!((second.entries, second.out_of_scope, second.moved), (0, 0, false));
    Ok(())
}


/// The numbers of the entries keep no hole: what stays here was read, so only what the journal lost is missing.
#[tokio::test]
async fn an_entry_left_out_is_never_a_missing_one_and_a_true_hole_is_still_told() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    plant_cursor(&rig, &cursor_of(1))?;
    let (user, login) = (
        ("session-3.scope", "1", "bash", "1000", "syslog"),
        ("ssh.service", "4", "sshd", "0", "syslog"),
    );
    script(
        &rig,
        "exit0",
        &[shaped(TWO, &user), shaped(THREE, &login), shaped(FOUR, &user), trailer(FOUR)],
    )?;
    let counts = journal_round(&rig.env, &settings(JournalScope::System, MANY), BIG_SPOOL, NOW, false)?;
    assert_eq!((counts.missing, counts.out_of_scope, counts.spooled, counts.entries), (0, TWO, 1, THREE));
    assert_eq!(sent(&rig)?, [format!("{MARKER} 3")]);
    assert_eq!(stored(&rig)?, Some(cursor_of(FOUR)));
    let (hole, after) = (FOUR + THREE, FOUR * TWO);
    script(&rig, "exit0", &[shaped(hole, &user), trailer(after)])?;
    let told = journal_round(&rig.env, &settings(JournalScope::System, MANY), BIG_SPOOL, NOW, false)?;
    assert_eq!((told.missing, told.out_of_scope), (TWO, 1));
    Ok(())
}


#[tokio::test]
async fn the_scope_never_reaches_the_arguments_of_journalctl() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let mut seen = Vec::new();
    for scope in [JournalScope::All, JournalScope::System] {
        plant_cursor(&rig, &cursor_of(1))?;
        script(&rig, "exit0", &[])?;
        run(&rig, scope, 1).await?;
        seen.push(text_or_empty(&rig.env.program.with_extension("args"))?);
    }
    assert!(seen.first().is_some_and(|words| words.contains("--after-cursor=")));
    assert_eq!(seen.first(), seen.last());
    Ok(())
}


/// What is left out is counted as that alone, whatever its size or its fields, and only the number is logged.
#[tokio::test]
async fn a_round_logs_the_number_of_what_it_left_out_and_nothing_of_it() -> TestResult {
    let mut rig = rig()?;
    rig.env.line_limit = TINY_LINE;
    let bad = with(
        TWO,
        "\"_SYSTEMD_UNIT\":\"session-3.scope\",\"PRIORITY\":\"private-marker\",\"_COMM\":\"private-marker\"",
    );
    script(
        &rig,
        "exit0",
        &[shaped(1, &("session-3.scope", "1", "bash", "1000", "syslog")), bad, trailer(TWO)],
    )?;
    let mut ended = Ok(JournalCounts::default());
    let logs = captured_logs(|| ended = journal_round(&rig.env, &settings(JournalScope::System, MANY), BIG_SPOOL, NOW, false))?;
    let counts = ended?;
    assert_eq!((counts.out_of_scope, counts.oversized, counts.unusable, counts.spooled), (TWO, 0, 0, 0));
    assert_eq!((logs.lines().count(), logs.matches(LEFT_HERE).count()), (1, 1));
    assert!(logs.contains("INFO") && logs.contains("out_of_scope=2") && !logs.contains(MARKER) && !logs.contains("session-3"));
    let quiet = captured_logs(|| log_counts(&JournalCounts::default()))?;
    assert_eq!(quiet.lines().count(), 0);
    Ok(())
}


/// One loop: the pause after each round changes the scope and lets one more line of a person into the journal.
#[tokio::test]
async fn the_scope_is_read_again_at_each_round_and_all_sends_only_what_comes_after() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = paged;
    let user = ("session-3.scope", "1", "bash", "1000", "syslog");
    script(&rig, "exit0", &[shaped(1, &user)])?;
    let (journal, source) = shares(JournalScope::All, MANY);
    let (rounds, switched, program) = (AtomicU64::new(0), Arc::clone(&journal), rig.env.program.clone());
    let failed: Arc<Mutex<Option<String>>> = Arc::default();
    let kept = Arc::clone(&failed);
    let pause = move |delay: Duration| -> PauseFuture {
        let done = rounds.fetch_add(1, Ordering::SeqCst) + 1;
        let scope = if done == 1 { JournalScope::System } else { JournalScope::All };
        switched.store(Arc::new(settings(scope, MANY)));
        let lines: Vec<String> = (1..=done + 1).map(|index| shaped(index, &user)).collect();
        if let Err(error) = fs::write(&program, format!("exit0\n{}\n", lines.join("\n"))) {
            kept.lock().unwrap_or_else(PoisonError::into_inner).replace(error.to_string());
        }
        immediate(delay)
    };
    run_journal(&journal, &source, &rig.env, THREE, &pause, &|| 0, &|| NOW).await?;
    assert_eq!(*failed.lock().map_err(|error| error.to_string())?, None);
    assert_eq!(sent(&rig)?, [format!("{MARKER} 1"), format!("{MARKER} 3")]);
    assert_eq!(stored(&rig)?, Some(cursor_of(THREE)));
    Ok(())
}


/// A flood that stays here is still read, in the usual thirty rounds and no more.
#[tokio::test]
async fn a_flood_out_of_the_scope_gets_the_usual_pause_after_thirty_rounds() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.run = endless;
    plant_cursor(&rig, &cursor_of(0))?;
    let (journal, source) = shares(JournalScope::System, SMALL_LIMIT);
    let pauses = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&pauses);
    let pause = move |delay: Duration| -> PauseFuture {
        counted.fetch_add(1, Ordering::SeqCst);
        immediate(delay)
    };
    let rounds = JOURNAL_CATCH_UP_ROUNDS * MANY_ROUNDS;
    assert_eq!(run_journal(&journal, &source, &rig.env, rounds, &pause, &|| 0, &|| NOW).await?, 0);
    assert_eq!(pauses.load(Ordering::SeqCst), MANY_ROUNDS);
    assert_eq!(stored(&rig)?, Some(cursor_of(rounds * SMALL_LIMIT)));
    Ok(())
}


#[test]
fn the_scope_is_all_unless_the_file_says_system_and_any_other_word_is_refused() -> TestResult {
    let read = |text: Value| serde_json::from_value::<JournalSettings>(text);
    assert_eq!(read(json!({}))?.scope, JournalScope::All);
    assert_eq!(read(json!({"scope": "all"}))?.scope, JournalScope::All);
    assert_eq!(read(json!({"scope": "system"}))?.scope, JournalScope::System);
    for wrong in [
        json!("users"),
        json!("System"),
        json!("ALL"),
        json!(""),
        json!(["system"]),
        json!(null),
        json!(true),
    ] {
        assert!(read(json!({"scope": wrong})).is_err(), "{wrong}");
    }
    Ok(())
}


#[test]
fn a_reload_changes_the_scope_and_the_state_shows_it() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    let write = |scope: &str| fs::write(&path, format!("{PATHS}journal:\n  enabled: true\n  scope: {scope}\n"));
    write("system")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, ..) = open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let journal = add_journal_subscriber(&mut engine);
    let shown =
        || -> Result<Option<String>, Box<dyn Error>> { Ok(settings_state(&settings_loader(path.clone())()?).remove("agent_linux.journal_scope")) };
    assert_eq!((journal.load().scope, shown()?), (JournalScope::System, Some("system".to_owned())));
    write("all")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { keys } if keys == ["agent_linux.journal_scope"]));
    assert_eq!((journal.load().scope, shown()?), (JournalScope::All, Some("all".to_owned())));
    write("system")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    for wrong in ["users", "System", "[system]"] {
        write(wrong)?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{wrong}");
        assert_eq!(journal.load().scope, JournalScope::System, "{wrong}");
    }
    Ok(())
}


/// Who holds the policy key cannot read a session from afar: the journal is not a section of a policy.
#[test]
fn a_policy_that_names_the_journal_is_refused_and_the_scope_stays() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    fs::write(&path, format!("{PATHS}journal:\n  enabled: true\n  scope: system\n"))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, ..) = open_settings_engine(path, shared_log_audit(&log), context)?;
    let journal = add_journal_subscriber(&mut engine);
    for text in ["journal: {scope: all}\n", "journal: {enabled: true, scope: all}\n", "journal: {}\n"] {
        fs::write(dir.path().join(POLICY_FILE), text)?;
        assert!(
            matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("section_not_allowed")),
            "{text}"
        );
        assert_eq!((journal.load().enabled, journal.load().scope), (true, JournalScope::System), "{text}");
    }
    Ok(())
}
