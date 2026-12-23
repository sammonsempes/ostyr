#[cfg(unix)]
#[path = "common/agent.rs"]
mod agent;
#[path = "common/types.rs"]
mod types;


use agent_windows::envelope::OwnLine;
use agent_windows::policy::{
    apply_policy, combined_fingerprint, housekeep, parse_policy, policy_path, policy_start, read_policy, MAX_POLICY_BYTES, POLICY_FILE,
    POLICY_NEW_FILE, POLICY_PREV_FILE, POLICY_REFUSED_FILE,
};
use agent_windows::round::reload_once_per_refusal;
use agent_windows::settings::{
    accept_entries, observed_load, observed_load_with, observed_start_load, open_settings, settings_state, EntryCheck, OpenError, Settings,
    MAX_SETTINGS_BYTES, SETTINGS_FILE,
};
use agent_windows::types::SharedObserved;
use core_audit::log::append;
use core_audit::log::genesis_log;
use core_audit::model::Outcome;
use core_config::error::ConfigError;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_config::reload::{ReloadContext, ReloadEngine};
use core_config::types::SharedAuditFn;
use serde_json::{json, Map, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use sys_windows::types::DirAclError;
use tempfile::TempDir;
use types::TestResult;


const POLL_SEVEN: &str = "poll_interval_seconds: 7\n";


static LOGGING: LazyLock<bool> = LazyLock::new(|| {
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(io::sink)
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    )
    .is_ok()
});


const SEVEN: u64 = 7;


const NINE: u64 = 9;


const DEFAULT_POLL: u64 = 10;


const ALL_KEYS: &str = "channels: [security]\npoll_interval_seconds: 11\nbatch: 12\ndefender_interval_seconds: 400\nupdates_interval_seconds: 7200\n\
                        max_output_bytes: 3000000\ndeadline_seconds: 13\nmax_spool_bytes: 2000000\n";


const ELEVEN: u64 = 11;


const TWELVE: u32 = 12;


const FOUR_HUNDRED: u64 = 400;


const TWO_HOURS: u64 = 7_200;


const OUTPUT_BYTES: usize = 3_000_000;


const THIRTEEN: u64 = 13;


const SPOOL_BYTES: u64 = 2_000_000;


const BASE_BATCH: u32 = 100;


const BASE_DEADLINE: u64 = 5;


const BATCH_SEVEN: u32 = 7;


const FULL_BATCH: u32 = 500;


const DIGEST_HEX_BYTES: usize = 64;


const OVER_THE_CAP: usize = 16_385;


struct Case {
    text: &'static [u8],
    word: &'static str,
}


const REFUSALS: [Case; 17] = [
    Case {
        text: b"interval_seconds: 30\n",
        word: "section_not_allowed",
    },
    Case {
        text: b"audit_file: other\n",
        word: "section_not_allowed",
    },
    Case {
        text: b"poll_interval_seconds: 7\nunknown_key: 1\n",
        word: "section_not_allowed",
    },
    Case {
        text: b"batch: 7\nbatch: 8\n",
        word: "invalid",
    },
    Case {
        text: b"---\nbatch: 7\n",
        word: "charset",
    },
    Case {
        text: b"batch: 7\n---\n",
        word: "charset",
    },
    Case {
        text: b"batch: 7\n...\n",
        word: "charset",
    },
    Case {
        text: b"batch: 7 # note\n",
        word: "charset",
    },
    Case {
        text: b"channels: [\"sysmon\"]\n",
        word: "charset",
    },
    Case {
        text: b"channels: !!seq [sysmon]\n",
        word: "charset",
    },
    Case {
        text: b"batch:\t7\n",
        word: "charset",
    },
    Case {
        text: b"\xef\xbb\xbfbatch: 7\n",
        word: "charset",
    },
    Case { text: b"", word: "charset" },
    Case {
        text: b"batch: 0x7\n",
        word: "charset",
    },
    Case {
        text: b"[sysmon]\n",
        word: "not_mapping",
    },
    Case {
        text: b"channels: 5\n",
        word: "invalid",
    },
    Case {
        text: b"batch: seven\n",
        word: "charset",
    },
];


mod engine {
    use super::{
        append, io, open_settings, Arc, AtomicUsize, OpenError, Ordering, Outcome, Path, ReloadContext, ReloadEngine, Settings, SharedObserved,
    };

    pub fn context() -> ReloadContext {
        ReloadContext {
            actor_id: "agent-windows".to_owned(),
            tenant: "example".to_owned(),
            module: "agent-windows".to_owned(),
            target: "settings.yaml".to_owned(),
            origin: "reload".to_owned(),
        }
    }

    pub fn open_at(path: &Path, denied: Arc<AtomicUsize>, observed: SharedObserved) -> Result<ReloadEngine<Settings>, OpenError> {
        let log = super::genesis_log(io::sink());
        open_settings(
            path.to_owned(),
            Box::new(move |entry| {
                if matches!(entry.outcome, Outcome::Denied) {
                    denied.fetch_add(1, Ordering::SeqCst);
                }
                append(&log, entry)
            }),
            context(),
            observed,
        )
    }
}


fn files() -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = directory.path().join(SETTINGS_FILE);
    fs::write(&path, "audit_file: audit-log\n")?;
    Ok((directory, path))
}


fn word_of(error: &ConfigError) -> String {
    match error {
        ConfigError::WatchedFile { reason, .. } => reason.clone(),
        other => other.to_string(),
    }
}


fn refuse_the_policy_file(paths: &[PathBuf]) -> Result<(), DirAclError> {
    paths
        .iter()
        .find(|path| path.file_name().is_some_and(|name| name == POLICY_FILE))
        .map_or(Ok(()), |path| {
            Err(DirAclError::UntrustedOwner {
                path: path.clone(),
                sid: "S-1-5-21-1".to_owned(),
            })
        })
}


#[test]
fn every_key_of_the_overlay_replaces_the_base_value() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    fs::write(directory.path().join(POLICY_FILE), ALL_KEYS)?;
    let loaded = observed_load(&path, &SharedObserved::default())?;
    assert_eq!(loaded.channels, ["security"]);
    assert_eq!(loaded.poll_interval_seconds, ELEVEN);
    assert_eq!(loaded.batch, TWELVE);
    assert_eq!(loaded.defender_interval_seconds, FOUR_HUNDRED);
    assert_eq!(loaded.updates_interval_seconds, TWO_HOURS);
    assert_eq!(loaded.max_output_bytes, OUTPUT_BYTES);
    assert_eq!(loaded.deadline_seconds, THIRTEEN);
    assert_eq!(loaded.max_spool_bytes, SPOOL_BYTES);
    assert_eq!(loaded.audit_file.as_deref(), Some("audit-log"));
    assert_eq!(loaded.policy_sha256.as_deref().map(str::len), Some(DIGEST_HEX_BYTES));
    Ok(())
}


#[test]
fn a_key_absent_from_the_overlay_keeps_the_base_value() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    fs::write(&path, "audit_file: audit-log\nbatch: 100\npoll_interval_seconds: 20\n")?;
    fs::write(directory.path().join(POLICY_FILE), POLL_SEVEN)?;
    let loaded = observed_load(&path, &SharedObserved::default())?;
    assert_eq!((loaded.poll_interval_seconds, loaded.batch), (SEVEN, BASE_BATCH));
    Ok(())
}


#[test]
fn every_refusal_is_a_closed_word_and_the_live_load_fails() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    REFUSALS.iter().try_for_each(|case| -> TestResult {
        fs::write(directory.path().join(POLICY_FILE), case.text)?;
        let error = observed_load(&path, &SharedObserved::default()).err().ok_or("accepted")?;
        assert_eq!(word_of(&error), case.word, "{:?}", String::from_utf8_lossy(case.text));
        assert!(!error.to_string().contains("seven"));
        Ok(())
    })
}


#[test]
fn the_parse_alone_names_the_same_words() -> TestResult {
    assert!(*LOGGING);
    REFUSALS.iter().for_each(|case| {
        assert_eq!(parse_policy(case.text).err(), Some(case.word), "{:?}", String::from_utf8_lossy(case.text));
    });
    assert!(parse_policy(b"batch: 7\r\npoll_interval_seconds: 7\r\n").is_ok());
    Ok(())
}


#[test]
fn a_file_over_the_cap_is_too_large_before_any_parse() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    let at_cap = format!("{POLL_SEVEN}{}", " ".repeat(usize::try_from(MAX_POLICY_BYTES)? - POLL_SEVEN.len()));
    fs::write(directory.path().join(POLICY_FILE), &at_cap)?;
    assert_eq!(observed_load(&path, &SharedObserved::default())?.poll_interval_seconds, SEVEN);
    fs::write(directory.path().join(POLICY_FILE), " ".repeat(OVER_THE_CAP))?;
    let error = observed_load(&path, &SharedObserved::default()).err().ok_or("accepted")?;
    assert_eq!(word_of(&error), "too_large");
    Ok(())
}


#[test]
fn a_state_the_judge_refuses_is_state_unreadable_and_a_directory_too() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    fs::write(directory.path().join(POLICY_FILE), POLL_SEVEN)?;
    let judged = EntryCheck {
        judge: refuse_the_policy_file,
        paths: Vec::new(),
    };
    let error = observed_load_with(&path, &SharedObserved::default(), &judged).err().ok_or("accepted")?;
    assert_eq!(word_of(&error), "state_unreadable");
    fs::remove_file(directory.path().join(POLICY_FILE))?;
    fs::create_dir(directory.path().join(POLICY_FILE))?;
    let on_directory = observed_load(&path, &SharedObserved::default()).err().ok_or("accepted")?;
    assert_eq!(word_of(&on_directory), "state_unreadable");
    assert_eq!(read_policy(&policy_path(&path), &accept_entries()).err(), Some("state_unreadable"));
    Ok(())
}


#[test]
fn an_overlay_that_breaks_a_bound_only_when_merged_is_invalid() -> TestResult {
    assert!(*LOGGING);
    let base = Settings {
        deadline_seconds: BASE_DEADLINE,
        ..Settings::default()
    };
    assert_eq!(apply_policy(base.clone(), b"deadline_seconds: 301\n").err(), Some("invalid"));
    assert_eq!(apply_policy(base, b"batch: 0\n").err(), Some("invalid"));
    Ok(())
}


#[test]
fn the_fingerprint_cannot_be_split_another_way() -> TestResult {
    assert!(*LOGGING);
    let first = combined_fingerprint(b"ab", &Ok(Some(b"c".to_vec())));
    let second = combined_fingerprint(b"a", &Ok(Some(b"bc".to_vec())));
    assert_ne!(first, second);
    assert_ne!(combined_fingerprint(b"a", &Ok(None)), combined_fingerprint(b"a", &Err("charset")));
    assert_ne!(combined_fingerprint(b"a", &Err("charset")), combined_fingerprint(b"a", &Err("invalid")));
    Ok(())
}


#[test]
fn the_digest_joins_the_state_and_a_changed_overlay_is_a_change() -> TestResult {
    assert!(*LOGGING);
    let absent = settings_state(&Settings::default());
    assert_eq!(absent.get("policy_sha256").map(String::as_str), Some("none"));
    let (directory, path) = files()?;
    fs::write(directory.path().join(POLICY_FILE), POLL_SEVEN)?;
    let first = observed_load(&path, &SharedObserved::default())?;
    fs::write(directory.path().join(POLICY_FILE), "poll_interval_seconds: 7\nbatch: 500\n")?;
    let second = observed_load(&path, &SharedObserved::default())?;
    assert_eq!(first.poll_interval_seconds, second.poll_interval_seconds);
    assert_ne!(settings_state(&first), settings_state(&second));
    Ok(())
}


#[test]
fn the_overlay_is_live_after_a_reload_and_removing_it_returns_the_base() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    let denied = Arc::new(AtomicUsize::new(0));
    let engine = engine::open_at(&path, Arc::clone(&denied), SharedObserved::default())?;
    assert_eq!(current_config(&engine).poll_interval_seconds, DEFAULT_POLL);
    fs::write(directory.path().join(POLICY_FILE), POLL_SEVEN)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).poll_interval_seconds, SEVEN);
    assert!(current_config(&engine).policy_sha256.is_some());
    fs::remove_file(directory.path().join(POLICY_FILE))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).poll_interval_seconds, DEFAULT_POLL);
    assert!(current_config(&engine).policy_sha256.is_none());
    Ok(())
}


#[test]
fn a_refused_live_overlay_keeps_the_previous_settings_and_the_file() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    let denied = Arc::new(AtomicUsize::new(0));
    let observed = SharedObserved::default();
    let engine = engine::open_at(&path, Arc::clone(&denied), Arc::clone(&observed))?;
    fs::write(directory.path().join(POLICY_FILE), POLL_SEVEN)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    fs::write(directory.path().join(POLICY_FILE), "audit_file: x\npoll_interval_seconds: 3\n")?;
    reload_once_per_refusal(&engine, &observed);
    assert_eq!(current_config(&engine).poll_interval_seconds, SEVEN);
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    assert!(directory.path().join(POLICY_FILE).is_file());
    assert!(!directory.path().join(POLICY_REFUSED_FILE).exists());
    reload_once_per_refusal(&engine, &observed);
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    fs::write(directory.path().join(POLICY_FILE), "poll_interval_seconds: 9\n")?;
    reload_once_per_refusal(&engine, &observed);
    assert_eq!(current_config(&engine).poll_interval_seconds, NINE);
    Ok(())
}


#[test]
fn a_swap_between_two_loads_gives_one_version_or_the_other() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    let observed = SharedObserved::default();
    fs::write(directory.path().join(POLICY_FILE), "batch: 7\n")?;
    let first = observed_load(&path, &observed)?;
    fs::write(directory.path().join(POLICY_FILE), "poll_interval_seconds: 7\n")?;
    let second = observed_load(&path, &observed)?;
    assert_eq!((first.batch, first.poll_interval_seconds), (BATCH_SEVEN, DEFAULT_POLL));
    assert_eq!((second.batch, second.poll_interval_seconds), (FULL_BATCH, SEVEN));
    Ok(())
}


#[test]
fn housekeeping_reaps_stale_files_and_logs_every_failure() -> TestResult {
    assert!(*LOGGING);
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    fs::write(directory.path().join(POLICY_NEW_FILE), "x")?;
    fs::write(directory.path().join(POLICY_PREV_FILE), "x")?;
    fs::write(directory.path().join(POLICY_FILE), "x")?;
    fs::write(directory.path().join(POLICY_REFUSED_FILE), "old")?;
    housekeep(directory.path(), true);
    assert!(!directory.path().join(POLICY_NEW_FILE).exists());
    assert!(!directory.path().join(POLICY_PREV_FILE).exists());
    assert!(!directory.path().join(POLICY_FILE).exists());
    assert_eq!(fs::read_to_string(directory.path().join(POLICY_REFUSED_FILE))?, "x");
    housekeep(directory.path(), true);
    fs::create_dir(directory.path().join(POLICY_NEW_FILE))?;
    housekeep(directory.path(), false);
    assert!(directory.path().join(POLICY_NEW_FILE).is_dir());
    Ok(())
}


fn sink_audit() -> Box<SharedAuditFn> {
    let log = genesis_log(io::sink());
    Box::new(move |entry| append(&log, entry))
}


fn down_audit() -> Box<SharedAuditFn> {
    let log = genesis_log(Down);
    Box::new(move |entry| append(&log, entry))
}


struct Down;


impl io::Write for Down {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("audit down"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("audit down"))
    }
}


#[test]
fn a_refusal_at_start_is_audited_and_spooled_and_each_failure_is_only_logged() -> TestResult {
    assert!(*LOGGING);
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let context = engine::context();
    let mut lines: Vec<(OwnLine, Value)> = Vec::new();
    let mut spool = |kind: OwnLine, fields: Map<String, Value>| {
        lines.push((kind, Value::Object(fields)));
        Ok(true)
    };
    policy_start(directory.path(), Some("charset"), &context, &sink_audit(), &mut spool);
    let refusal = json!({"agent": {"policy": {"state": "policy_refused", "reason": "charset"}}});
    assert_eq!(lines, vec![(OwnLine::AgentPolicy, refusal)]);
    let mut none: Vec<OwnLine> = Vec::new();
    let mut quiet = |kind: OwnLine, _fields: Map<String, Value>| {
        none.push(kind);
        Ok(true)
    };
    policy_start(directory.path(), None, &context, &sink_audit(), &mut quiet);
    assert!(none.is_empty());
    let mut tried: Vec<(OwnLine, Value)> = Vec::new();
    let mut failing = |kind: OwnLine, fields: Map<String, Value>| {
        tried.push((kind, Value::Object(fields)));
        Err(io::Error::other("spool down"))
    };
    policy_start(directory.path(), Some("invalid"), &context, &down_audit(), &mut failing);
    let unaudited = json!({"agent": {"policy": {"state": "policy_refused", "reason": "invalid"}}});
    assert_eq!(tried, vec![(OwnLine::AgentPolicy, unaudited)]);
    Ok(())
}


#[test]
fn the_start_load_uses_the_base_alone_for_a_refused_overlay() -> TestResult {
    assert!(*LOGGING);
    let (directory, path) = files()?;
    fs::write(directory.path().join(POLICY_FILE), "audit_file: x\n")?;
    let (settings, word) = observed_start_load(&path, &SharedObserved::default(), &accept_entries())?;
    assert_eq!((settings.poll_interval_seconds, word), (DEFAULT_POLL, Some("section_not_allowed")));
    fs::write(directory.path().join(POLICY_FILE), POLL_SEVEN)?;
    let (good, none) = observed_start_load(&path, &SharedObserved::default(), &accept_entries())?;
    assert_eq!((good.poll_interval_seconds, none), (SEVEN, None));
    fs::write(&path, "x".repeat(usize::try_from(MAX_SETTINGS_BYTES)? + 1))?;
    assert!(observed_start_load(&path, &SharedObserved::default(), &accept_entries()).is_err());
    Ok(())
}


#[cfg(unix)]
mod started {
    use super::{accept_entries, read_policy, DEFAULT_POLL};
    use crate::agent::install_agent_file;
    use crate::types::TestResult;
    use agent_channel::spool_dirs::accept_any_entries;
    use agent_windows::policy::{POLICY_FILE, POLICY_NEW_FILE, POLICY_PREV_FILE, POLICY_REFUSED_FILE};
    use agent_windows::serve::start_site;
    use core_config::reload::current_config;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use sys_windows::types::DirAclError;

    const OWNER_ONLY: u32 = 0o700;

    const START_POLL: u64 = 3;

    struct Site {
        state: PathBuf,
        spool: PathBuf,
    }

    fn site(root: &Path) -> Result<Site, Box<dyn std::error::Error>> {
        let state = root.join("state");
        let spool_dir = root.join("spool");
        [&state, &spool_dir].iter().try_for_each(|directory| {
            fs::create_dir(directory)?;
            fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
        })?;
        fs::write(state.join("settings.yaml"), "audit_file: audit-log\n")?;
        install_agent_file(&state, &spool_dir.join("spool"))?;
        Ok(Site {
            state,
            spool: spool_dir.join("spool"),
        })
    }

    fn refuse_the_overlay(paths: &[PathBuf]) -> Result<(), DirAclError> {
        paths
            .iter()
            .find(|path| path.file_name().is_some_and(|name| name == POLICY_FILE))
            .map_or(Ok(()), |path| {
                Err(DirAclError::UntrustedOwner {
                    path: path.clone(),
                    sid: "S-1-5-21-1".to_owned(),
                })
            })
    }

    #[test]
    fn a_refused_overlay_at_start_is_moved_aside_audited_and_spooled() -> TestResult {
        assert!(*super::LOGGING);
        let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let made = site(root.path())?;
        fs::write(made.state.join(POLICY_FILE), "audit_file: other\npoll_interval_seconds: 3\n")?;
        fs::write(made.state.join(POLICY_NEW_FILE), "stale")?;
        fs::write(made.state.join(POLICY_PREV_FILE), "stale")?;
        let started = start_site(&made.state, &made.spool, accept_any_entries)?;
        assert_eq!(current_config(&started.engine).poll_interval_seconds, DEFAULT_POLL);
        assert!(!made.state.join(POLICY_FILE).exists());
        assert!(made.state.join(POLICY_REFUSED_FILE).is_file());
        assert!(!made.state.join(POLICY_NEW_FILE).exists());
        assert!(!made.state.join(POLICY_PREV_FILE).exists());
        let spooled = fs::read_to_string(&made.spool)?;
        assert!(spooled.contains("policy_refused") && spooled.contains("section_not_allowed"));
        assert!(!spooled.contains("other"));
        let audited = fs::read_to_string(made.state.join("audit-log"))?;
        assert!(audited.contains("policy.refused_at_start") && audited.contains("section_not_allowed"));
        assert!(!audited.contains("other"));
        Ok(())
    }

    #[test]
    fn a_good_overlay_at_start_is_used_and_stays() -> TestResult {
        assert!(*super::LOGGING);
        let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let made = site(root.path())?;
        fs::write(made.state.join(POLICY_FILE), "poll_interval_seconds: 3\n")?;
        let started = start_site(&made.state, &made.spool, accept_any_entries)?;
        assert_eq!(current_config(&started.engine).poll_interval_seconds, START_POLL);
        assert!(made.state.join(POLICY_FILE).is_file());
        assert!(!made.spool.exists() || !fs::read_to_string(&made.spool)?.contains("policy_refused"));
        Ok(())
    }

    #[test]
    fn an_overlay_the_judge_refuses_does_not_stop_the_start() -> TestResult {
        assert!(*super::LOGGING);
        let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let made = site(root.path())?;
        fs::write(made.state.join(POLICY_FILE), "poll_interval_seconds: 3\n")?;
        let started = start_site(&made.state, &made.spool, refuse_the_overlay)?;
        assert_eq!(current_config(&started.engine).poll_interval_seconds, DEFAULT_POLL);
        assert!(made.state.join(POLICY_REFUSED_FILE).is_file());
        assert!(fs::read_to_string(&made.spool)?.contains("state_unreadable"));
        Ok(())
    }

    #[test]
    fn a_path_below_a_file_is_an_io_refusal_not_an_absent_overlay() -> TestResult {
        assert!(*super::LOGGING);
        let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let made = site(root.path())?;
        let below = made.state.join("settings.yaml").join(POLICY_FILE);
        assert_eq!(read_policy(&below, &accept_entries()).err(), Some("state_unreadable"));
        Ok(())
    }
}
