//! Tells the platform whether the antivirus of the machine protects it: one line a round, with a named finding for each thing that is wrong.

use crate::av_scan::{clamav_uid, connect_clamd, under_watch, AvScanEnv, WORD_SOCKET_UNTRUSTED};
use crate::blocking::{on_thread, CLAMAV_STATE_SITE, CLAMAV_STATE_THREAD};
use crate::clamd::{ping, read_ctime, version, ClamdVersion};
use crate::error::{ClamdError, SourceError};
use crate::exec_events::{now_text, with_host};
use crate::follow::file_len;
use crate::model::{ClamavFacts, ClamavMemory, ClamavSettings, ClamdAnswer, OutcomeSink, SYSTEMCTL_PATH};
use crate::policy_change::MILLIS_PER_SECOND;
use crate::quarantine::{Fault, WORD_WORKER_UNAVAILABLE};
use crate::spool::append_within;
use crate::types::UpdateRunFn;
use crate::updates::{command, present};
use agent_channel::types::{ClockFn, PauseFn};
use core_audit::ecs::ECS_VERSION;
use core_config::trusted_dir::open_readable_dir;
use rustix::fs::{statat, AtFlags, FileType};
use serde_json::{json, Value};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;


pub const DATASET_CLAMAV_STATE: &str = "ostyr.linux.clamav";


pub const ACTION_STATE: &str = "antimalware_state";


/// The total time of both exchanges with clamd, counted from before the first connection; the 600 s of a scan never apply.
pub const CLAMAV_STATE_SECONDS: u64 = 10;


/// The settings and the clock are read this often, and a round that is not sure is looked at again after as long.
pub const STATE_POLL_SECONDS: u64 = 60;


/// clamd answers nobody while it loads its base, and a machine that was off needs time to refresh it.
pub const MAX_LOOKS_AGAIN: u32 = 5;


/// A build time further ahead than this says nothing.
pub const SIGNATURE_FUTURE_SECONDS: u64 = 86_400;


pub const SECONDS_PER_HOUR: u64 = 3_600;


pub const DATABASE_DIR: &str = "/var/lib/clamav";


/// clamd starts with one of these only, so it cannot say itself that they are missing.
pub const DATABASE_NAMES: [&str; 2] = ["daily.cvd", "daily.cld"];


pub const FRESHCLAM_UNIT: &str = "clamav-freshclam.service";


pub const FRESHCLAM_DEADLINE_SECONDS: u64 = 5;


/// One word and a line feed; a longer answer is refused whole.
pub const MAX_FRESHCLAM_BYTES: u64 = 64;


/// `systemctl is-active` ends with 0 for active, 3 for any other state and 4 for a unit that is not there.
pub const FRESHCLAM_CODES: [i32; 3] = [0, 3, 4];


pub const FRESHCLAM_ACTIVE: &str = "active";


pub const FRESHCLAM_WORDS: [&str; 4] = [FRESHCLAM_ACTIVE, "inactive", "failed", "activating"];


pub const FRESHCLAM_UNKNOWN: &str = "unknown";


pub const CLAMD_UNREACHABLE: &str = "clamd_unreachable";


pub const CLAMD_SOCKET_UNTRUSTED: &str = "clamd_socket_untrusted";


pub const VERSION_UNREADABLE: &str = "version_unreadable";


pub const SIGNATURE_DATE_REFUSED: &str = "signature_date_refused";


pub const SIGNATURES_STALE: &str = "signatures_stale";


pub const SIGNATURES_MISSING: &str = "signatures_missing";


pub const FRESHCLAM_NOT_ACTIVE: &str = "freshclam_not_active";


/// Where the state is read; the line goes where the outcomes of the scans go.
pub struct ClamavStateEnv {
    pub scan: Arc<AvScanEnv>,
    pub database_dir: PathBuf,
    pub run: UpdateRunFn,
}


/// Why clamd gave no answer: something it is told of, or a thread the agent could not start, which says nothing of clamd.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AskFault {
    NoThread,
    Answer(ClamdAnswer),
}


/// One look before the decision: no room for its line, not made, or what was seen of clamd and of the signature files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClamavLook {
    Full,
    Failed,
    Seen(ClamdAnswer, bool),
}


pub fn production_clamav_state_env(scan: Arc<AvScanEnv>, run: UpdateRunFn) -> ClamavStateEnv {
    ClamavStateEnv {
        scan,
        database_dir: PathBuf::from(DATABASE_DIR),
        run,
    }
}


/// The age of the signatures clamd loaded, its text read as UTC; `None` for a date that is not one, before 1970 or more than a day ahead.
pub fn signature_age(text: &str, wall: u64) -> Option<u64> {
    let built = u64::try_from(read_ctime(text)?.assume_utc().unix_timestamp()).ok()?;
    (built <= wall.saturating_add(SIGNATURE_FUTURE_SECONDS)).then(|| wall.saturating_sub(built))
}


pub fn known_answer(found: ClamdVersion, wall: u64) -> ClamdAnswer {
    match signature_age(&found.database_date_text, wall) {
        Some(age_seconds) => ClamdAnswer::Known { version: found, age_seconds },
        None => ClamdAnswer::DateRefused,
    }
}


/// Anything but `PONG` is a clamd that does not answer.
pub fn no_pong(_error: ClamdError) -> ClamdAnswer {
    ClamdAnswer::Unreachable
}


/// After `PONG`: a connection that ended is a clamd that went away, a reply that is not a version is one that does not say it.
pub fn no_version(error: ClamdError) -> ClamdAnswer {
    match error {
        ClamdError::Write(_) | ClamdError::Read(_) | ClamdError::ReplyCut => ClamdAnswer::Unreachable,
        ClamdError::UnreadableDate => ClamdAnswer::DateRefused,
        _ => ClamdAnswer::NoVersion,
    }
}


pub fn ask_fault(failed: Fault) -> AskFault {
    match failed.word {
        WORD_WORKER_UNAVAILABLE => AskFault::NoThread,
        WORD_SOCKET_UNTRUSTED => AskFault::Answer(ClamdAnswer::Untrusted),
        _ => AskFault::Answer(ClamdAnswer::Unreachable),
    }
}


/// One command on its own judged connection; a reply that came at the deadline or after does not count.
pub fn ask<Output>(
    scan: &AvScanEnv,
    settings: &ClamavSettings,
    started: u64,
    exchange: fn(UnixStream) -> Result<Output, ClamdError>,
    refused: fn(ClamdError) -> ClamdAnswer,
) -> Result<Output, AskFault> {
    let deadline = settings.deadline_seconds.saturating_mul(MILLIS_PER_SECOND);
    let stream = connect_clamd(scan, settings).map_err(ask_fault)?;
    match under_watch(scan, stream, started, deadline, exchange).map_err(ask_fault)? {
        (_, Some(_)) => Err(AskFault::Answer(ClamdAnswer::Unreachable)),
        (reply, None) => reply.map_err(refused).map_err(AskFault::Answer),
    }
}


/// What a round says of clamd; `None` when the agent itself could not ask.
pub fn answer_of(asked: Result<ClamdVersion, AskFault>, wall: u64) -> Option<ClamdAnswer> {
    match asked {
        Ok(found) => Some(known_answer(found, wall)),
        Err(AskFault::Answer(answer)) => Some(answer),
        Err(AskFault::NoThread) => None,
    }
}


/// `PING`, then `VERSION`, each on its own connection, under one deadline.
pub fn ask_clamd(scan: &AvScanEnv, settings: &ClamavSettings, wall: u64) -> Option<ClamdAnswer> {
    let started = (scan.clock)();
    let bounded = ClamavSettings {
        deadline_seconds: CLAMAV_STATE_SECONDS,
        ..settings.clone()
    };
    let asked = ask(scan, &bounded, started, ping, no_pong).and_then(|()| ask(scan, &bounded, started, version, no_version));
    answer_of(asked, wall)
}


/// Whether the directory of the base, judged on its handle, holds a daily base: a regular file with something in it, never a link.
pub fn has_signatures(passwd: &Path, directory: &Path) -> bool {
    let opened = clamav_uid(passwd).ok().and_then(|uid| {
        open_readable_dir(directory, uid)
            .inspect_err(|error| tracing::info!(%error, "directory of the signatures not read"))
            .ok()
    });
    opened.is_some_and(|handle| {
        DATABASE_NAMES.iter().any(|name| {
            statat(&handle, *name, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|found| FileType::from_raw_mode(found.st_mode) == FileType::RegularFile && found.st_size > 0)
        })
    })
}


/// The word of an answer that is exactly one known word and its line feed.
pub fn freshclam_word(output: &[u8]) -> &'static str {
    FRESHCLAM_WORDS
        .into_iter()
        .find(|word| output.strip_suffix(b"\n") == Some(word.as_bytes()))
        .unwrap_or(FRESHCLAM_UNKNOWN)
}


/// What systemd says of freshclam; a command that fails is `unknown`, and nothing of its text is kept.
pub async fn freshclam_state(run: UpdateRunFn) -> &'static str {
    let spec = command(SYSTEMCTL_PATH, &["is-active", FRESHCLAM_UNIT], &FRESHCLAM_CODES, MAX_FRESHCLAM_BYTES);
    run(spec, Duration::from_secs(FRESHCLAM_DEADLINE_SECONDS))
        .await
        .inspect_err(|error| tracing::warn!(%error, "state of freshclam not read"))
        .map_or(FRESHCLAM_UNKNOWN, |output| freshclam_word(&output))
}


/// Whether the signatures of an answer are too old; without an age another finding says why.
pub fn is_stale(clamd: &ClamdAnswer, stale_after_hours: u64) -> bool {
    matches!(clamd, ClamdAnswer::Known { age_seconds, .. } if *age_seconds > stale_after_hours.saturating_mul(SECONDS_PER_HOUR))
}


/// What is wrong, in fixed words and a fixed order; empty only when clamd answers with fresh signatures, the files are there and freshclam runs.
pub fn findings_of(facts: &ClamavFacts, stale_after_hours: u64) -> Vec<&'static str> {
    let clamd = &facts.clamd;
    [
        (CLAMD_UNREACHABLE, *clamd == ClamdAnswer::Unreachable),
        (CLAMD_SOCKET_UNTRUSTED, *clamd == ClamdAnswer::Untrusted),
        (VERSION_UNREADABLE, *clamd == ClamdAnswer::NoVersion),
        (SIGNATURE_DATE_REFUSED, *clamd == ClamdAnswer::DateRefused),
        (SIGNATURES_STALE, is_stale(clamd, stale_after_hours)),
        (SIGNATURES_MISSING, !facts.signatures_present),
        (FRESHCLAM_NOT_ACTIVE, facts.freshclam != FRESHCLAM_ACTIVE),
    ]
    .into_iter()
    .filter_map(|(word, found)| found.then_some(word))
    .collect()
}


/// Whether a round waits for another look before its line: clamd may be loading its base, and old signatures may be on their way.
pub fn is_looked_at_again(findings: &[&str], again: u32) -> bool {
    again < MAX_LOOKS_AGAIN && findings.iter().any(|word| [CLAMD_UNREACHABLE, SIGNATURES_STALE].contains(word))
}


/// The line of a round: fixed words, a number and two versions of a checked grammar; without an age `findings` is never empty.
pub fn state_line(facts: &ClamavFacts, findings: &[&str], timestamp: &str, host: Option<&str>) -> String {
    let known = match &facts.clamd {
        ClamdAnswer::Known { version, age_seconds } => Some((version, *age_seconds)),
        _ => None,
    };
    let clamav = present(vec![
        ("findings", Some(json!(findings))),
        ("engine_version", known.map(|(version, _)| json!(version.engine_version))),
        ("database_version", known.map(|(version, _)| json!(version.database_version))),
        ("signature_age_seconds", known.map(|(_, age)| json!(age))),
        ("freshclam_state", Some(json!(facts.freshclam))),
    ]);
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {
                "kind": "state",
                "category": ["host"],
                "type": ["info"],
                "action": ACTION_STATE,
                "dataset": DATASET_CLAMAV_STATE,
            },
            "ostyr": {"clamav": Value::Object(clamav)},
        }),
        host,
    )
    .to_string()
}


/// Whether the spool is under its whole bound: a share of it could be filled by the lanes of the ordinary users.
pub fn has_room(sink: &OutcomeSink) -> io::Result<bool> {
    let _writer = sink.lock.lock();
    Ok(file_len(&sink.spool)?.saturating_add(file_len(&sink.sending)?) < sink.settings.load().max_spool_bytes)
}


/// The part of a look that blocks: the room first, so a full spool asks clamd nothing, then clamd, then the files.
pub fn look_at_clamd(env: &ClamavStateEnv, settings: &ClamavSettings, wall: u64) -> io::Result<ClamavLook> {
    let scan = &env.scan;
    if has_room(&scan.sink)? {
        Ok(ask_clamd(scan, settings, wall).map_or(ClamavLook::Failed, |clamd| {
            ClamavLook::Seen(clamd, has_signatures(&scan.passwd, &env.database_dir))
        }))
    } else {
        Ok(ClamavLook::Full)
    }
}


/// The memory after a round the spool had no room for: counted, and told once until a line is written.
pub fn after_refusal(memory: ClamavMemory) -> ClamavMemory {
    if memory.refused == 0 {
        tracing::warn!("no room in the spool for the state of the antivirus");
    }
    ClamavMemory {
        refused: memory.refused.saturating_add(1),
        ..memory
    }
}


pub fn after_line(memory: ClamavMemory) -> ClamavMemory {
    let refused = memory.refused;
    if refused > 0 {
        tracing::info!(refused, "room in the spool again for the state of the antivirus");
    }
    ClamavMemory { refused: 0, ..memory }
}


/// Runs one blocking step of a round on its own thread; a refused thread is a failed round, a spool that cannot be used ends the agent.
async fn on_state_thread<Output: Send + 'static>(
    env: &ClamavStateEnv,
    work: impl FnOnce() -> io::Result<Output> + Send + 'static,
) -> Result<Option<Output>, SourceError> {
    on_thread(env.scan.sink.spawn, CLAMAV_STATE_SITE, CLAMAV_STATE_THREAD, work)
        .await
        .inspect_err(|error| tracing::warn!(%error, "look at the antivirus not made"))
        .ok()
        .transpose()
        .inspect_err(|error| tracing::error!(%error, "state of the antivirus not spooled, the agent stops"))
        .map_err(SourceError::from)
}


/// Writes the line of a round under the whole bound of the spool; one that was not written leaves the memory that looks again at the next poll.
pub async fn write_state(env: &Arc<ClamavStateEnv>, line: String, settled: ClamavMemory, retry: ClamavMemory) -> Result<ClamavMemory, SourceError> {
    let sink = Arc::clone(&env.scan.sink);
    let written = on_state_thread(env, move || {
        let max_spool_bytes = sink.settings.load().max_spool_bytes;
        append_within(&sink.lock, &sink.spool, &sink.sending, max_spool_bytes, &[line])
    })
    .await?;
    Ok(match written {
        Some(true) => after_line(settled),
        Some(false) => after_refusal(retry),
        None => retry,
    })
}


/// One look: clamd and the files on a thread, then freshclam, then the line, unless the round must be looked at again; one that failed keeps its place in the round.
pub async fn look(
    env: &Arc<ClamavStateEnv>,
    settings: Arc<ClamavSettings>,
    memory: ClamavMemory,
    now: u64,
    wall: u64,
) -> Result<ClamavMemory, SourceError> {
    let settled = ClamavMemory {
        looked_at: Some(now),
        again: 0,
        ..memory
    };
    let retry = ClamavMemory { looked_at: None, ..memory };
    let (shared, snapshot) = (Arc::clone(env), Arc::clone(&settings));
    let seen = on_state_thread(env, move || look_at_clamd(&shared, &snapshot, wall)).await?;
    match seen {
        Some(ClamavLook::Seen(clamd, signatures_present)) => {
            let facts = ClamavFacts {
                clamd,
                signatures_present,
                freshclam: freshclam_state(env.run).await,
            };
            let findings = findings_of(&facts, settings.stale_after_hours);
            let words = findings.join(",");
            let again = is_looked_at_again(&findings, memory.again);
            tracing::info!(words, again, "state of the antivirus");
            if again {
                Ok(ClamavMemory {
                    again: memory.again + 1,
                    ..settled
                })
            } else {
                let line = state_line(&facts, &findings, &now_text(), env.scan.host.as_deref());
                write_state(env, line, settled, retry).await
            }
        }
        Some(ClamavLook::Full) => Ok(after_refusal(retry)),
        Some(ClamavLook::Failed) | None => Ok(retry),
    }
}


/// Whether this poll looks: a round is under way, none was made yet, or the interval has passed.
pub fn is_look_due(memory: &ClamavMemory, interval: u64, now: u64) -> bool {
    memory.again > 0 || memory.looked_at.is_none_or(|looked_at| now.saturating_sub(looked_at) >= interval)
}


/// Polls `max_polls` times, a minute from start to start; with the section off nothing is asked and what was known is forgotten. A failing spool ends the agent.
pub async fn run_clamav_state(
    env: &Arc<ClamavStateEnv>,
    max_polls: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
    wall: &ClockFn,
) -> Result<(), SourceError> {
    let mut memory = ClamavMemory::default();
    for _ in 0..max_polls {
        let now = monotonic();
        let settings = env.scan.settings.load_full();
        if !settings.enabled {
            memory = ClamavMemory::default();
        } else if is_look_due(&memory, settings.state_interval_seconds, now) {
            memory = look(env, settings, memory, now, wall()).await?;
        }
        let spent = monotonic().saturating_sub(now);
        pause(Duration::from_secs(STATE_POLL_SECONDS.saturating_sub(spent))).await;
    }
    Ok(())
}
