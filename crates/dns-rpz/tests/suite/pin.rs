use crate::clock::now;
use crate::engine::{context, policy_text, replace_file};
use crate::logging::init_logging;
use crate::readback::zone_listing;
use crate::runner::succeeding_runner;
use crate::sample::sample_policy;
use crate::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::load::load_file;
use core_config::types::SharedAuditFn;
use dns_rpz::blocklist::{digest_matches, open_list, read_verified, CAPS};
use dns_rpz::cli::{run_round_with, Session};
use dns_rpz::error::{ListError, PolicyError, ServiceError};
use dns_rpz::heartbeat::{health_of, prepare_heartbeat};
use dns_rpz::limits::MAX_PIN_BYTES;
use dns_rpz::model::{Reloader, RoundOutcome};
use dns_rpz::pin::{is_absent, parse_pin, pin_of};
use dns_rpz::policy::{open_policy, validate_policy, Blocklist, BlocklistFormat, Policy};
use dns_rpz::service::read_service_settings;
use dns_rpz::types::{BlocklistMemory, Opened};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::{self, File, Permissions};
use std::io::{self, Cursor, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tracing::subscriber::with_default;


const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const OTHER_PIN: &str = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const FAILED: &str = "dns-rpz.blocklist_failed";


const WITHDRAWN: &str = "dns-rpz.blocklist_withdrawn";


const UNREADABLE: &str = "pin unreadable; previous names kept";


const MALFORMED: &str = "pin malformed; previous names kept";


const ADS: &str = "ads.example.com IN CNAME .\n";


const NEW: &str = "new.example.com IN CNAME .\n";


const OTHER: &str = "other.example.net IN CNAME .\n";


const ADS_LIST: &[u8] = b"ads.example.com\n";


const NEW_LIST: &[u8] = b"new.example.com\n";


const SPARSE_PIN: u64 = 10_000_000_000;


const WORLD_WRITABLE: u32 = 0o666;


const NAME_TOO_LONG: usize = 300;


const MARKER: &str = "zq9marker";


const NO_ENTRIES: &[(String, String)] = &[];


#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);


impl Write for Captured {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// One household directory: a list with a pin file, a second list pinned in the policy, and the memory of the running service.
struct Rig {
    dir: TempDir,
    policy: Policy,
    memory: BlocklistMemory,
}


/// What one round left: how it ended, the zone, the summary line and every audited action with its result.
struct Seen {
    outcome: RoundOutcome,
    zone: String,
    report: String,
    audited: Vec<(String, String)>,
}


fn digest_line(bytes: &[u8]) -> String {
    format!("{:x}\n", Sha256::digest(bytes))
}


fn list_of(path: &Path, sha256: Option<&str>, sha256_file: Option<&str>) -> Blocklist {
    Blocklist {
        path: path.display().to_string(),
        format: BlocklistFormat::Domains,
        sha256: sha256.map(str::to_owned),
        sha256_file: sha256_file.map(str::to_owned),
    }
}


fn list_file(rig: &Rig) -> PathBuf {
    rig.dir.path().join("lists").join("a.txt")
}


fn pin_file(rig: &Rig) -> PathBuf {
    rig.dir.path().join("pins").join("a.sha256")
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    init_logging();
    let dir = tempdir()?;
    fs::create_dir(dir.path().join("lists"))?;
    fs::create_dir(dir.path().join("pins"))?;
    let second = dir.path().join("lists").join("b.txt");
    fs::write(&second, b"other.example.net\n")?;
    let pin = dir.path().join("pins").join("a.sha256").display().to_string();
    let lists = vec![
        list_of(&dir.path().join("lists").join("a.txt"), None, Some(&pin)),
        list_of(&second, Some(digest_line(b"other.example.net\n").trim()), None),
    ];
    Ok(Rig {
        dir,
        policy: Policy {
            blocklists: lists,
            ..sample_policy()
        },
        memory: BlocklistMemory::new(),
    })
}


fn provided() -> Result<Rig, Box<dyn Error>> {
    let made = rig()?;
    fs::write(list_file(&made), ADS_LIST)?;
    fs::write(pin_file(&made), digest_line(ADS_LIST))?;
    Ok(made)
}


fn recording(entries: &Arc<Mutex<Vec<NewEntry>>>) -> Box<SharedAuditFn> {
    let log = genesis_log(io::sink());
    let seen = Arc::clone(entries);
    Box::new(move |entry| {
        if let Ok(mut list) = seen.lock() {
            list.push(entry.clone());
        }
        append(&log, entry)
    })
}


/// The round the service runs, on the production opener and audit path.
fn round(rig: &mut Rig) -> Result<Seen, Box<dyn Error>> {
    let entries = Arc::new(Mutex::new(Vec::new()));
    let sink = recording(&entries);
    let policy_file = rig.dir.path().join("policy.yaml");
    replace_file(&policy_file, &policy_text(""))?;
    let engine = open_policy(policy_file, crate::engine::audit(), context())?;
    let zone_context = context();
    let zone = rig.dir.path().join("zone.db");
    let mut report = Vec::new();
    let outcome = run_round_with(
        &mut Session {
            split: None,
            blocklists: &mut rig.memory,
            engine: &engine,
            clock: &now,
            open: &|_now: OffsetDateTime| -> io::Result<Opened> { Ok((Box::new(Cursor::new(Vec::new())), None)) },
            rejected: &AtomicU64::new(0),
            counter: &rig.dir.path().join("counter"),
            output: &zone,
            report: &mut report,
            reloader: &Reloader {
                runner: &succeeding_runner,
                readback: &|_: &str, _: &[String], _: Duration| zone_listing(&zone),
                now: &std::time::Instant::now,
                audit: &*sink,
                context: &zone_context,
            },
        },
        &rig.policy,
    )?;
    let audited = entries
        .lock()
        .map_err(|_| "poisoned")?
        .iter()
        .filter(|entry| entry.action.contains("blocklist"))
        .map(|entry| {
            (
                entry.action.clone(),
                entry.parameters.get("result").map_or_else(String::new, Clone::clone),
            )
        })
        .collect();
    Ok(Seen {
        outcome,
        zone: fs::read_to_string(&zone)?,
        report: String::from_utf8(report)?,
        audited,
    })
}


fn one(action: &str, result: &str) -> Vec<(String, String)> {
    vec![(action.to_owned(), result.to_owned())]
}


/// A good round, then the pin replaced: the first list keeps its names under this result, the second still loads.
fn failing_pin(replace: &dyn Fn(&Path) -> TestResult, result: &str) -> TestResult {
    let mut made = provided()?;
    assert!(round(&mut made)?.zone.contains(ADS));
    fs::write(list_file(&made), NEW_LIST)?;
    fs::remove_file(pin_file(&made))?;
    replace(&pin_file(&made))?;
    let seen = round(&mut made)?;
    assert_eq!(seen.audited, one(FAILED, result));
    assert!(
        seen.zone.contains(ADS) && seen.zone.contains(OTHER) && !seen.zone.contains(NEW),
        "{}",
        seen.zone
    );
    assert_eq!(seen.outcome, RoundOutcome::Published);
    Ok(())
}


#[test]
fn each_way_to_give_the_digest_loads_its_list() -> TestResult {
    let mut made = provided()?;
    let seen = round(&mut made)?;
    assert_eq!(seen.audited, NO_ENTRIES);
    assert!(seen.zone.contains(ADS) && seen.zone.contains(OTHER), "{}", seen.zone);
    assert!(seen.report.contains("\"lists_absent\":0"), "{}", seen.report);
    Ok(())
}


#[test]
fn a_pin_file_without_its_line_feed_is_read_too() -> TestResult {
    let mut made = provided()?;
    fs::write(pin_file(&made), digest_line(ADS_LIST).trim())?;
    assert!(round(&mut made)?.zone.contains(ADS));
    Ok(())
}


#[test]
fn a_new_list_with_its_new_pin_replaces_the_names_without_a_policy_change() -> TestResult {
    let mut made = provided()?;
    round(&mut made)?;
    fs::write(list_file(&made), NEW_LIST)?;
    fs::write(pin_file(&made), digest_line(NEW_LIST))?;
    let seen = round(&mut made)?;
    assert!(seen.zone.contains(NEW) && !seen.zone.contains(ADS), "{}", seen.zone);
    assert_eq!(seen.audited, NO_ENTRIES);
    Ok(())
}


#[test]
fn a_pin_changed_without_its_list_keeps_the_last_names_and_is_audited() -> TestResult {
    let mut made = provided()?;
    round(&mut made)?;
    fs::write(pin_file(&made), digest_line(NEW_LIST))?;
    let expected = one(FAILED, "does not match its pinned SHA-256; previous names kept");
    let seen = round(&mut made)?;
    assert_eq!(seen.audited, expected);
    assert!(seen.zone.contains(ADS), "{}", seen.zone);
    let again = round(&mut made)?;
    assert_eq!(again.audited, expected);
    assert!(again.zone.contains(ADS), "{}", again.zone);
    fs::write(list_file(&made), NEW_LIST)?;
    let cured = round(&mut made)?;
    assert!(cured.zone.contains(NEW) && cured.audited.is_empty(), "{}", cured.zone);
    Ok(())
}


#[test]
fn a_pin_that_is_not_64_lowercase_digits_and_a_line_feed_fails_its_list_only() -> TestResult {
    let good = digest_line(NEW_LIST);
    let digits = good.trim().to_owned();
    let malformed = [
        digits.chars().skip(1).collect::<String>(),
        format!("{digits}0"),
        digits.chars().skip(1).chain(['g']).collect(),
        digits.chars().skip(1).chain(['A']).collect(),
        digits.to_uppercase(),
        format!("{digits}\r"),
        format!("\n{digits}"),
        format!(" {}\n", digits.chars().skip(1).collect::<String>()),
        String::new(),
        "\n".to_owned(),
    ];
    malformed
        .iter()
        .try_for_each(|text| failing_pin(&|pin| Ok(fs::write(pin, text)?), MALFORMED))?;
    [format!("{digits}\r\n"), format!("{digits}\n\n"), format!("{digits}00")]
        .iter()
        .try_for_each(|text| failing_pin(&|pin| Ok(fs::write(pin, text)?), UNREADABLE))
}


#[test]
fn a_huge_sparse_pin_is_refused_by_its_bound() -> TestResult {
    failing_pin(&|pin| Ok(File::create(pin)?.set_len(SPARSE_PIN)?), UNREADABLE)
}


#[test]
fn a_pin_that_is_a_link_a_directory_or_a_fifo_is_refused_without_a_wait() -> TestResult {
    failing_pin(
        &|pin| {
            let real = pin.with_extension("real");
            fs::write(&real, digest_line(NEW_LIST))?;
            Ok(symlink(real, pin)?)
        },
        UNREADABLE,
    )?;
    failing_pin(&|pin| Ok(symlink(pin.with_extension("gone"), pin)?), UNREADABLE)?;
    failing_pin(&|pin| Ok(fs::create_dir(pin)?), UNREADABLE)?;
    failing_pin(
        &|pin| {
            assert!(Command::new("mkfifo").arg(pin).status()?.success());
            Ok(())
        },
        UNREADABLE,
    )
}


#[test]
fn a_pin_that_others_can_write_or_that_has_two_names_is_refused() -> TestResult {
    failing_pin(
        &|pin| {
            fs::write(pin, digest_line(NEW_LIST))?;
            Ok(fs::set_permissions(pin, Permissions::from_mode(WORLD_WRITABLE))?)
        },
        UNREADABLE,
    )?;
    failing_pin(
        &|pin| {
            fs::write(pin, digest_line(NEW_LIST))?;
            Ok(fs::hard_link(pin, pin.with_extension("second"))?)
        },
        UNREADABLE,
    )
}


#[test]
fn a_list_not_provided_yet_is_counted_without_an_audit_and_loads_once_it_is() -> TestResult {
    let mut made = rig()?;
    let first = round(&mut made)?;
    assert_eq!(first.outcome, RoundOutcome::Published);
    assert_eq!(first.audited, NO_ENTRIES);
    assert!(first.report.contains("\"lists_absent\":1"), "{}", first.report);
    assert!(first.zone.contains(OTHER) && !first.zone.contains(ADS), "{}", first.zone);
    fs::write(list_file(&made), ADS_LIST)?;
    fs::write(pin_file(&made), digest_line(ADS_LIST))?;
    let second = round(&mut made)?;
    assert!(second.zone.contains(ADS), "{}", second.zone);
    assert!(second.report.contains("\"lists_absent\":0"), "{}", second.report);
    Ok(())
}


#[test]
fn a_withdrawn_list_drops_its_names_and_is_audited_once() -> TestResult {
    let mut made = provided()?;
    round(&mut made)?;
    fs::remove_file(list_file(&made))?;
    fs::remove_file(pin_file(&made))?;
    let seen = round(&mut made)?;
    assert_eq!(
        seen.audited,
        one(WITHDRAWN, "the pin file and the list are both absent; previous names dropped")
    );
    assert!(!seen.zone.contains(ADS) && seen.zone.contains(OTHER), "{}", seen.zone);
    let again = round(&mut made)?;
    assert_eq!(again.audited, NO_ENTRIES);
    assert!(again.report.contains("\"lists_absent\":1"), "{}", again.report);
    Ok(())
}


#[test]
fn a_pin_or_a_list_missing_alone_is_a_failed_list() -> TestResult {
    failing_pin(&|_pin| Ok(()), UNREADABLE)?;
    let mut made = provided()?;
    round(&mut made)?;
    fs::remove_file(list_file(&made))?;
    let seen = round(&mut made)?;
    assert_eq!(seen.audited.len(), 1);
    assert!(
        seen.audited
            .iter()
            .all(|(action, result)| action == FAILED && result.starts_with("cannot be opened") && result.ends_with("previous names kept")),
        "{:?}",
        seen.audited
    );
    assert!(seen.zone.contains(ADS), "{}", seen.zone);
    Ok(())
}


#[test]
fn a_pin_that_cannot_be_looked_up_is_not_an_absence_even_without_its_list() -> TestResult {
    let mut made = provided()?;
    round(&mut made)?;
    fs::remove_file(list_file(&made))?;
    let unreachable = pin_file(&made).with_file_name("p".repeat(NAME_TOO_LONG)).display().to_string();
    if let Some(list) = made.policy.blocklists.first_mut() {
        list.sha256_file = Some(unreachable);
    }
    let seen = round(&mut made)?;
    assert_eq!(seen.audited, one(FAILED, UNREADABLE));
    assert!(seen.zone.contains(ADS), "{}", seen.zone);
    Ok(())
}


#[test]
fn a_missing_directory_is_never_a_withdrawal() -> TestResult {
    ["pins", "lists"].iter().try_for_each(|directory| {
        let mut made = provided()?;
        made.policy.blocklists.truncate(1);
        round(&mut made)?;
        fs::remove_file(list_file(&made))?;
        fs::remove_file(pin_file(&made))?;
        fs::rename(made.dir.path().join(directory), made.dir.path().join("away"))?;
        let seen = round(&mut made)?;
        assert_eq!(seen.audited, one(FAILED, UNREADABLE), "{directory}");
        assert!(seen.zone.contains(ADS), "{}", seen.zone);
        Ok(())
    })
}


#[test]
fn only_a_missing_name_in_a_directory_that_opens_is_absent() -> TestResult {
    let dir = tempdir()?;
    assert!(is_absent(&dir.path().join("none")));
    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("gone"), &dangling)?;
    assert!(!is_absent(&dangling));
    assert!(!is_absent(&dangling.join("none")));
    assert!(!is_absent(Path::new("/")));
    let text = dir.path().join("text");
    fs::write(&text, b"")?;
    assert!(!is_absent(&text));
    assert!(!is_absent(&text.join("none")));
    Ok(())
}


#[test]
fn a_list_pinned_in_the_policy_is_never_withdrawn() -> TestResult {
    let mut made = provided()?;
    round(&mut made)?;
    fs::remove_file(made.dir.path().join("lists").join("b.txt"))?;
    let seen = round(&mut made)?;
    assert!(seen.zone.contains(OTHER), "{}", seen.zone);
    assert!(seen.report.contains("\"lists_absent\":0"), "{}", seen.report);
    assert_eq!(seen.audited.iter().filter(|(action, _)| action == FAILED).count(), 1);
    Ok(())
}


#[test]
fn a_policy_that_switches_the_way_keeps_the_last_names_of_the_path() -> TestResult {
    let mut made = provided()?;
    round(&mut made)?;
    let path = list_file(&made);
    if let Some(list) = made.policy.blocklists.first_mut() {
        *list = list_of(&path, Some(PIN), None);
    }
    let seen = round(&mut made)?;
    assert!(seen.zone.contains(ADS), "{}", seen.zone);
    assert_eq!(seen.audited, one(FAILED, "does not match its pinned SHA-256; previous names kept"));
    Ok(())
}


#[test]
fn after_a_restart_a_failed_pin_publishes_a_zone_without_its_names_and_stays_healthy() -> TestResult {
    let mut made = provided()?;
    round(&mut made)?;
    made.memory = BlocklistMemory::new();
    fs::write(pin_file(&made), "")?;
    let seen = round(&mut made)?;
    assert!(!seen.zone.contains(ADS) && seen.zone.contains(OTHER), "{}", seen.zone);
    assert_eq!(seen.audited, one(FAILED, "pin malformed; no names loaded"));
    assert!(health_of(seen.outcome));
    Ok(())
}


fn chain_of(failure: &ListError) -> String {
    let source = failure.source().map_or_else(String::new, |cause| format!("{cause} {cause:?}"));
    format!("{failure} {failure:?} {source}")
}


#[test]
fn a_marker_in_the_pin_file_reaches_no_log_audit_or_error() -> TestResult {
    [MARKER.to_owned(), MARKER.repeat(PIN.len()), format!("{MARKER}\u{1b}[31m")]
        .iter()
        .try_for_each(|text| {
            let mut made = provided()?;
            fs::write(pin_file(&made), text)?;
            let captured = Captured::default();
            let writer = captured.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish();
            let seen = with_default(subscriber, || round(&mut made))?;
            let logged = String::from_utf8(captured.0.lock().map_err(|_| "poisoned")?.clone())?;
            assert!(logged.contains("blocklist not loaded"), "{logged}");
            let list = made.policy.blocklists.first().ok_or("no list")?;
            let failure = read_verified(&open_list, list, CAPS.bytes).err().ok_or("not refused")?;
            let everything = format!("{logged}{}{:?}{}{}", seen.report, seen.audited, seen.zone, chain_of(&failure));
            assert!(!everything.contains(MARKER), "{everything}");
            Ok(())
        })
}


#[test]
fn a_refused_pin_logs_its_category() -> TestResult {
    let mut made = provided()?;
    fs::set_permissions(pin_file(&made), Permissions::from_mode(WORLD_WRITABLE))?;
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish();
    with_default(subscriber, || round(&mut made))?;
    let logged = String::from_utf8(captured.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logged.contains("cause=\"mode\""), "{logged}");
    Ok(())
}


#[test]
fn the_pin_text_is_exact() -> TestResult {
    assert_eq!(parse_pin(PIN.as_bytes())?, PIN);
    assert_eq!(parse_pin(format!("{PIN}\n").as_bytes())?, PIN);
    assert_eq!(MAX_PIN_BYTES, PIN.len() as u64 + 1);
    assert!(digest_matches(ADS_LIST, &parse_pin(digest_line(ADS_LIST).as_bytes())?));
    Ok(())
}


#[test]
fn an_entry_with_both_or_neither_source_has_no_pin() -> TestResult {
    let path = Path::new("/lists/a.txt");
    assert_eq!(pin_of(&list_of(path, Some(PIN), None))?, PIN);
    assert!(matches!(pin_of(&list_of(path, Some(PIN), Some("/pins/a"))), Err(ListError::PinSource)));
    assert!(matches!(pin_of(&list_of(path, None, None)), Err(ListError::PinSource)));
    Ok(())
}


fn verdict(lists: Vec<Blocklist>) -> Result<(), PolicyError> {
    validate_policy(&Policy {
        blocklists: lists,
        ..sample_policy()
    })
}


fn refused_setting(lists: Vec<Blocklist>, field: &str) -> bool {
    matches!(verdict(lists), Err(PolicyError::Setting(name)) if name == field)
}


#[test]
fn the_policy_takes_exactly_one_source_and_a_pin_path_of_its_own() -> TestResult {
    let first = Path::new("/lists/a.txt");
    let second = Path::new("/lists/b.txt");
    verdict(vec![
        list_of(first, None, Some("/lists/a.sha256")),
        list_of(second, None, Some("/lists/b.sha256")),
    ])?;
    verdict(vec![list_of(first, Some(PIN), None), list_of(second, Some(PIN), None)])?;
    [list_of(first, Some(PIN), Some("/lists/a.sha256")), list_of(first, None, None)]
        .into_iter()
        .for_each(|list| {
            assert!(matches!(verdict(vec![list]), Err(PolicyError::PinSource(name)) if name == "blocklists[0]"));
        });
    ["lists/a.sha256", "", "/lists/a\"b", "/lists/a\nb"].into_iter().for_each(|pin| {
        assert!(
            refused_setting(vec![list_of(first, None, Some(pin))], "blocklists[0].sha256_file"),
            "{pin}"
        );
    });
    let own = vec![list_of(first, None, Some("/lists/a.txt"))];
    assert!(refused_setting(own, "blocklists.sha256_file"));
    let another = vec![list_of(first, None, Some("/lists/b.txt")), list_of(second, Some(OTHER_PIN), None)];
    assert!(refused_setting(another, "blocklists.sha256_file"));
    let shared = vec![list_of(first, None, Some("/lists/pin")), list_of(second, None, Some("/lists/pin"))];
    assert!(refused_setting(shared, "blocklists.sha256_file"));
    Ok(())
}


#[test]
fn a_pin_file_named_in_the_policy_file_is_read_and_unknown_keys_stay_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("policy.yaml");
    let entry = |key: &str| {
        policy_text(&format!(
            "blocklists:\n  - path: /lists/a.txt\n    format: hosts\n    {key}: /lists/a.sha256\n"
        ))
    };
    replace_file(&path, &entry("sha256_file"))?;
    let policy = load_file::<Policy>(&path)?;
    validate_policy(&policy)?;
    let list = policy.blocklists.first().ok_or("no list")?;
    assert_eq!((list.sha256.as_deref(), list.sha256_file.as_deref()), (None, Some("/lists/a.sha256")));
    replace_file(&path, &entry("sha256_path"))?;
    assert!(load_file::<Policy>(&path).is_err());
    Ok(())
}


#[test]
fn a_pin_path_is_refused_as_a_heartbeat_path() -> TestResult {
    init_logging();
    let root = tempdir()?;
    let state = root.path().join("state");
    let run = root.path().join("run");
    fs::create_dir(&state)?;
    fs::create_dir(&run)?;
    let base = state.display();
    let pin = run.join("a.sha256");
    let extra = format!(
        "blocklists:\n  - path: /lists/a.txt\n    format: domains\n    sha256_file: {}\n",
        pin.display()
    );
    replace_file(&state.join("policy.yaml"), &policy_text(&extra))?;
    let settings_file = state.join("service.yaml");
    let prepared = |heartbeat: &Path| -> Result<bool, Box<dyn Error>> {
        fs::write(
            &settings_file,
            format!(
                "policy_file: {base}/policy.yaml\naudit_file: {base}/audit.log\nioc_source: {base}/iocs.jsonl\ncounter_file: {base}/counter\n\
zone_file: {base}/zone.db\ninterval_seconds: 60\nheartbeat_file: {}\n",
                heartbeat.display()
            ),
        )?;
        match prepare_heartbeat(&read_service_settings(&settings_file)?, &settings_file) {
            Ok(_) => Ok(true),
            Err(ServiceError::Invalid(text)) if text.starts_with("heartbeat_file ") => Ok(false),
            Err(other) => Err(other.into()),
        }
    };
    assert!(!prepared(&pin)?);
    assert!(prepared(&run.join("beat"))?);
    Ok(())
}


#[test]
fn a_withdrawal_is_audited_as_a_success_with_its_path() -> TestResult {
    let entries = Arc::new(Mutex::new(Vec::new()));
    let sink = recording(&entries);
    dns_rpz::blocklist::audit_withdrawn(&["/lists/a.txt".to_owned()], &*sink, &context());
    let seen = entries.lock().map_err(|_| "poisoned")?;
    let entry = seen.first().ok_or("no entry")?;
    assert_eq!(
        (entry.action.as_str(), entry.target.as_str(), entry.outcome),
        (WITHDRAWN, "/lists/a.txt", Outcome::Success)
    );
    Ok(())
}
