//! The three settings of the words, live: the table never stops the service nor holds back an alert.

use crate::capture::{Capture, ANCHOR};
use crate::localhost::test_pki;
use crate::sink::{spawn_sink, Sink};
use crate::types::TestResult;
use crate::{
    fake_with, never, notifying, settings_text, write_notify_site, write_site, CLOSED_PORT, DUE_PART, MAX_YIELDS, NOTIFY_STATUS, ONE_ROUND,
    OWED_PART, SLOWER, START_PART, TWO_ROUNDS,
};
use alert_meanings::model::{Language, Meanings};
use core_audit::error::AuditError;
use core_audit::log::open_file_log;
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, ReloadOutcome};
use oncall::meanings::{follow_table, load_table, next_table, LoadedMeanings, MeaningsWatch};
use oncall::serve::{
    boxed_reload_audit, load_service, open_service_settings, service_state, start, start_only_changed, Finish, ServiceSettings, DEBOUNCE, MAX_ROUNDS,
};
use pg_fake::fake::Reply;
use pg_fake::types::Handler;
use std::fs;
use std::future::pending;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;


const POLL: Duration = Duration::from_millis(20);


const LONG_PATH: usize = 121;


const GIBIBYTE: u64 = 1_073_741_824;


#[cfg(unix)]
const FIFO_MODE: u32 = 0o600;


fn table_text(word: &str) -> String {
    let texts = format!("      title: \"{word} title\"\n      meaning: \"{word} meaning.\"\n      action: \"{word} action.\"\n");
    format!("version: 1\nentries:\n  - rule: known.rule\n    keep_title: false\n    en:\n{texts}    fr:\n{texts}")
}


fn words_text(table: &Path) -> String {
    format!(
        "language: fr\nmeanings_file: {}\npublic_url: https://ostyr.example:9443\n",
        table.display()
    )
}


/// A site without a receiver whose settings name `words.yaml`, that file holding `table`.
fn site(table: &str) -> Result<(TempDir, PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let table_file = dir.path().join("words.yaml");
    fs::write(&table_file, table)?;
    fs::write(&settings_file, with_words(dir.path(), 1, &table_file))?;
    Ok((dir, settings_file, table_file))
}


fn with_words(dir: &Path, interval: u64, table: &Path) -> String {
    format!("{}{}", words_text(table), settings_text(dir, "poller-a", interval))
}


fn engine_of(dir: &Path, settings_file: &Path) -> Result<Arc<ReloadEngine<ServiceSettings>>, Box<dyn std::error::Error>> {
    let log = Arc::new(open_file_log(&dir.join("audit.log"))?);
    Ok(Arc::new(open_service_settings(
        settings_file,
        load_service(settings_file)?,
        boxed_reload_audit(&log),
    )?))
}


fn title(engine: &Arc<ReloadEngine<ServiceSettings>>) -> Option<String> {
    current_config(engine)
        .meanings
        .table
        .entries
        .first()
        .and_then(|entry| entry.fr.title.clone())
}


fn audit_of(dir: &Path) -> Result<String, std::io::Error> {
    fs::read_to_string(dir.join("audit.log"))
}


/// The lines of the audit that name the refused table as their target.
fn refused_tables(dir: &Path) -> Result<usize, std::io::Error> {
    let text = audit_of(dir)?;
    Ok(text
        .lines()
        .filter(|line| line.contains("words.yaml\"") && line.contains("denied"))
        .count())
}


#[test]
fn a_new_content_at_the_same_path_is_applied_and_a_refused_one_keeps_the_old_words() -> TestResult {
    let (dir, settings_file, table_file) = site(&table_text("old"))?;
    let engine = engine_of(dir.path(), &settings_file)?;
    assert_eq!(title(&engine).as_deref(), Some("old title"));
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    fs::write(&table_file, table_text("new"))?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec!["meanings_sha256".to_owned()]
        }
    );
    assert_eq!(title(&engine).as_deref(), Some("new title"));
    assert_eq!(refused_tables(dir.path())?, 0);
    fs::write(&table_file, "version: 2\nentries:\n")?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    assert_eq!(title(&engine).as_deref(), Some("new title"));
    assert_eq!(refused_tables(dir.path())?, 1);
    Ok(())
}


#[test]
fn a_refused_table_never_holds_back_a_good_change_of_the_settings() -> TestResult {
    let (dir, settings_file, table_file) = site(&table_text("old"))?;
    let engine = engine_of(dir.path(), &settings_file)?;
    fs::write(&table_file, "nothing")?;
    fs::write(&settings_file, with_words(dir.path(), SLOWER, &table_file))?;
    assert_eq!(
        reload(&engine),
        ReloadOutcome::Applied {
            keys: vec!["interval_seconds".to_owned()]
        }
    );
    assert_eq!(current_config(&engine).source.interval_seconds, SLOWER);
    assert_eq!(title(&engine).as_deref(), Some("old title"));
    assert_eq!(refused_tables(dir.path())?, 1);
    Ok(())
}


#[test]
fn refused_settings_leave_the_new_words_out_too_and_no_path_means_no_words() -> TestResult {
    let (dir, settings_file, table_file) = site(&table_text("old"))?;
    let engine = engine_of(dir.path(), &settings_file)?;
    fs::write(&table_file, table_text("new"))?;
    let good = fs::read_to_string(&settings_file)?;
    fs::write(&settings_file, good.replace("language: fr", "language: de"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let kept = current_config(&engine);
    assert_eq!((title(&engine).as_deref(), kept.language), (Some("old title"), Language::French));
    fs::write(&settings_file, settings_text(dir.path(), "poller-a", 1))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let bare = current_config(&engine);
    assert_eq!((&bare.meanings, bare.language), (&LoadedMeanings::default(), Language::English));
    assert_eq!(bare.public_url, None);
    Ok(())
}


#[test]
fn the_three_settings_are_live_and_each_change_is_named() -> TestResult {
    let (dir, settings_file, _table_file) = site(&table_text("old"))?;
    let baseline = load_service(&settings_file)?;
    fs::write(&settings_file, settings_text(dir.path(), "poller-a", 1))?;
    let mut bare = load_service(&settings_file)?;
    bare.meanings.sha256 = "digest".to_owned();
    assert!(!start_only_changed(&baseline, &bare));
    let (before, after) = (service_state(&baseline), service_state(&bare));
    let changed: Vec<&String> = before
        .iter()
        .filter(|(key, value)| after.get(*key) != Some(*value))
        .map(|(key, _value)| key)
        .collect();
    assert_eq!(changed, ["language", "meanings_file", "meanings_sha256", "public_url"]);
    Ok(())
}


#[test]
fn a_public_address_or_a_path_of_another_form_is_refused_by_name() -> TestResult {
    let (dir, settings_file, table_file) = site(&table_text("old"))?;
    let good = fs::read_to_string(&settings_file)?;
    let host = |length: usize| format!("https://{}.example", "a".repeat(length - "https://.example".len()));
    let (longest, longer) = (host(LONG_PATH - 1), host(LONG_PATH));
    for address in [
        "https://ostyr.example",
        "https://192.0.2.1:9443",
        "https://[2001:db8::1]:9443",
        longest.as_str(),
    ] {
        fs::write(&settings_file, good.replace("https://ostyr.example:9443", &format!("\"{address}\"")))?;
        assert_eq!(load_service(&settings_file)?.public_url.as_deref(), Some(address));
    }
    let refused = [
        "http://ostyr.example",
        "https://ostyr.example/x",
        "https://user@ostyr.example",
        "https://ostyr.example?x",
        "https://ostyr.example#x",
        "https://ostyr\\n.example",
        " https://ostyr.example",
        "https://ostyr\u{e9}.example",
        "ostyr.example",
        "",
        longer.as_str(),
    ];
    for address in refused {
        fs::write(&settings_file, good.replace("https://ostyr.example:9443", &format!("\"{address}\"")))?;
        let refusal = load_service(&settings_file).err().ok_or_else(|| format!("{address:?} was accepted"))?;
        assert!(refusal.to_string().contains("public_url"), "{refusal}");
    }
    fs::write(&settings_file, good.replace(&dir.path().display().to_string(), "relative"))?;
    assert!(load_service(&settings_file).is_err());
    fs::write(&settings_file, good.replace(&table_file.display().to_string(), "words.yaml"))?;
    let relative = load_service(&settings_file).err().ok_or("a relative path was accepted")?;
    assert!(relative.to_string().contains("meanings_file"), "{relative}");
    Ok(())
}


fn denied(_entry: core_audit::model::NewEntry) -> Result<core_audit::model::Record, AuditError> {
    Err(AuditError::Io(std::io::Error::other("closed")))
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: "oncall".to_owned(),
        tenant: "all".to_owned(),
        module: "oncall".to_owned(),
        target: "oncall.yaml".to_owned(),
        origin: "settings".to_owned(),
    }
}


#[cfg(unix)]
#[test]
fn a_huge_file_a_fifo_a_link_and_a_failing_audit_all_keep_the_table_before() -> TestResult {
    let dir = tempdir()?;
    let good = dir.path().join("good.yaml");
    fs::write(&good, table_text("old"))?;
    let before = load_table(&good)?;
    let huge = dir.path().join("huge");
    fs::File::create(&huge)?.set_len(GIBIBYTE)?;
    let fifo = dir.path().join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(FIFO_MODE),
        0,
    )?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&good, &link)?;
    for path in [huge, fifo, link, dir.path().join("absent")] {
        assert_eq!(next_table(Some(&path), &before, &denied, &context()), before, "{}", path.display());
    }
    assert_eq!(next_table(None, &before, &denied, &context()), LoadedMeanings::default());
    assert_ne!(before.table, Meanings::default());
    Ok(())
}


#[test]
fn the_watch_follows_the_path_and_a_missing_folder_is_only_a_warning() -> TestResult {
    let (dir, settings_file, table_file) = site(&table_text("old"))?;
    let engine = engine_of(dir.path(), &settings_file)?;
    let mut watch = MeaningsWatch::default();
    follow_table(&engine, None, &mut watch, DEBOUNCE);
    assert!(watch.guard.is_none() && watch.path.is_none());
    follow_table(&engine, Some(&table_file), &mut watch, DEBOUNCE);
    assert!(watch.guard.is_some() && watch.path.as_deref() == Some(table_file.as_path()));
    let gone = dir.path().join("absent").join("words.yaml");
    follow_table(&engine, Some(&gone), &mut watch, DEBOUNCE);
    assert!(watch.guard.is_none() && watch.path.as_deref() == Some(gone.as_path()));
    Ok(())
}


/// The one body that a service of one round posts, with the log of that round.
async fn posted(table: &str) -> Result<(TempDir, String, String), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let hook = test_pki()?;
    let receiver = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new())])?;
    let (fake, ca_pem) = fake_with(notifying(true, &Arc::default())).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, receiver.port, true)?;
    fs::write(dir.path().join("hook-ca.pem"), &hook.ca_pem)?;
    let table_file = dir.path().join("words.yaml");
    fs::write(&table_file, table)?;
    let text = fs::read_to_string(&settings_file)?;
    fs::write(&settings_file, format!("{}{text}", words_text(&table_file)))?;
    LazyLock::force(&ANCHOR);
    let capture = Capture(Arc::default());
    let sink = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());
    assert_eq!(
        start(&settings_file, ONE_ROUND, never()).with_subscriber(dispatch).await?,
        Finish::RoundCap
    );
    let requests = receiver.seen.join().map_err(|_panic| "the receiver panicked")??;
    let body = requests.first().ok_or("the receiver saw nothing")?.body.clone();
    let log = String::from_utf8(capture.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    Ok((dir, body, log))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_sends_the_words_the_level_and_the_link_of_its_settings() -> TestResult {
    let (_dir, body, log) = posted(&table_text("known")).await?;
    let expected = "known title\\nHeure : 2026-12-24 10:02 UTC (vu à 10:09 UTC)\\nGravité : critique\\nMachine : host-1\\nknown meaning.\\n\
                    À faire : known action.\\n<https://ostyr.example:9443/alerts/abab";
    assert!(body.contains(expected) && body.contains("abab>\""), "{body}");
    assert!(!body.contains("page") && !log.contains("is refused"), "{body} {log}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_table_refused_at_the_start_leaves_the_service_up_and_the_alert_leaves_with_its_title() -> TestResult {
    let (dir, body, log) = posted("version: 9\n").await?;
    assert!(body.contains("Alerte : &lt;!channel&gt; disk\\nHeure : "), "{body}");
    assert!(body.contains("Ostyr n'a pas d'explication pour cette alerte."), "{body}");
    assert_eq!(log.matches("the table of the words is refused").count(), 1, "{log}");
    assert_eq!(refused_tables(dir.path())?, 1);
    Ok(())
}


/// Waits for `ready`, at most 200 s: a hang guard, never a bound on the speed.
async fn until(ready: impl Fn() -> bool) {
    let mut turns = 0;
    while !ready() && turns < MAX_YIELDS {
        tokio::time::sleep(POLL).await;
        turns += 1;
    }
}


/// Nothing is due while `quiet` holds, no count is owed, and no message left before the start: no line about late alerts comes between.
fn due_when(quiet: &Arc<AtomicBool>, base: Handler) -> Handler {
    let held = Arc::clone(quiet);
    Arc::new(move |sql| match base(sql) {
        Reply::Typed { parameters, columns, .. } if sql.contains(OWED_PART) || (held.load(Ordering::SeqCst) && sql.contains(DUE_PART)) => {
            Reply::Typed {
                parameters,
                columns,
                rows: Vec::new(),
            }
        }
        Reply::Typed { parameters, columns, .. } if sql.contains(START_PART) => Reply::Typed {
            parameters,
            rows: vec![columns.iter().map(|_time| None).collect()],
            columns,
        },
        reply => reply,
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn a_table_replaced_while_the_service_runs_gives_the_next_message_its_new_words() -> TestResult {
    let dir = tempdir()?;
    let hook = test_pki()?;
    let receiver = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new())])?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let quiet = Arc::new(AtomicBool::new(false));
    let (fake, ca_pem) = fake_with(due_when(&quiet, notifying(true, &seen))).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, receiver.port, true)?;
    fs::write(dir.path().join("hook-ca.pem"), &hook.ca_pem)?;
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir(&elsewhere)?;
    let table_file = elsewhere.join("words.yaml");
    fs::write(&table_file, table_text("old"))?;
    let text = fs::read_to_string(&settings_file)?;
    fs::write(&settings_file, format!("{}{text}", words_text(&table_file)))?;
    let applied = || audit_of(dir.path()).is_ok_and(|audit| audit.contains("meanings_sha256"));
    let noted = |count: usize| {
        let calls = seen.lock().unwrap_or_else(PoisonError::into_inner);
        calls.iter().filter(|call| call.as_str() == "notify").count() >= count
    };
    let story = async {
        until(|| noted(1)).await;
        quiet.store(true, Ordering::SeqCst);
        fs::write(&table_file, table_text("new"))?;
        until(applied).await;
        let next = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new())])?;
        let channel = dir.path().join("channels").join("hook.yaml");
        let moved = fs::read_to_string(&channel)?.replace(&receiver.port.to_string(), &next.port.to_string());
        fs::write(&channel, moved)?;
        quiet.store(false, Ordering::SeqCst);
        until(|| noted(TWO_ROUNDS)).await;
        Ok::<Sink, Box<dyn std::error::Error>>(next)
    };
    let next = tokio::select! {
        finish = start(&settings_file, MAX_ROUNDS, Box::pin(pending())) => Err(format!("the service ended: {:?}", finish?).into()),
        told = story => told,
    }?;
    let old = receiver.seen.join().map_err(|_panic| "the first receiver panicked")??;
    let new = next.seen.join().map_err(|_panic| "the second receiver panicked")??;
    assert!(old.first().is_some_and(|request| request.body.contains("old title")), "{old:?}");
    assert!(new.first().is_some_and(|request| request.body.contains("new title")), "{new:?}");
    Ok(())
}
