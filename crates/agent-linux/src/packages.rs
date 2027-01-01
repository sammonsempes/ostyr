use crate::blocking::{on_thread, PACKAGES_SITE, PACKAGES_THREAD};
use crate::error::SensorError;
use crate::error::SourceError;
use crate::hostmetrics::read_identity;
use crate::lanes::{append_lane, PACKAGES_LANE};
use crate::model::{
    Failure, HostIdentity, LineCut, Package, PackageEnv, PackageLine, PackageList, PackageSkip, PackagesSettings, SourceSettings, SummaryFacts,
};
use crate::spool::append_locked;
use crate::types::{FoldState, SharedPackages, SharedSource};
use crate::updates::{
    claim_run_id, command, failure_of_command, outcome_name, present, OUTCOME_COUNTER_RESET, OUTCOME_OK, OUTCOME_SPOOL_FULL, SKIP_EVENT_TOO_LONG,
};
use agent_channel::types::{ClockFn, PauseFn};
use core_audit::ecs::ECS_VERSION;
use patch_inventory::validate::{is_dpkg_architecture, is_dpkg_name};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::iter::once;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};


pub const PACKAGES_DPKG_QUERY_PATH: &str = "/usr/bin/dpkg-query";


pub const PACKAGES_LIST_ARGUMENT: &str = "-W";


pub const PACKAGES_SHOWFORMAT: &str = r"--showformat=${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\t${Source}\n";


pub const PACKAGES_COUNTER_SUFFIX: &str = ".packages-run";


pub const DATASET_PACKAGES: &str = "ostyr.packages";


pub const DATASET_PACKAGES_SUMMARY: &str = "ostyr.packages.summary";


pub const MAX_PACKAGES_STREAM_BYTES: u64 = 1_073_741_824;


pub const MAX_PACKAGE_LINE_BYTES: usize = 512;


pub const MAX_PACKAGE_EVENTS_PER_RUN: usize = 20_000;


/// The list of packages may keep `max_spool_bytes / PACKAGES_SPOOL_DIVISOR` in its lane.
pub const PACKAGES_SPOOL_DIVISOR: u64 = 4;


/// A round that finds the inventory disabled looks again after this many seconds, so turning it on never waits for the interval.
pub const PACKAGES_DISABLED_RECHECK_SECONDS: u64 = 60;


pub const PACKAGE_FIELDS: usize = 5;


pub const STATUS_STATE_INDEX: usize = 1;


pub const STILL_ON_DISK_STATES: &str = "iHUFWt";


pub const SKIP_COUNTER_FIRST_USE: usize = 1;


/// The words of the `skipped` object.
pub fn package_skip_name(reason: PackageSkip) -> &'static str {
    match reason {
        PackageSkip::LineTooLong => "line_too_long",
        PackageSkip::Malformed => "malformed",
        PackageSkip::BadName => "bad_name",
        PackageSkip::UnparsableVersion => "unparsable_version",
        PackageSkip::BadSource => "bad_source",
        PackageSkip::MultiLine => "multi_line",
        PackageSkip::NotInstalled => "not_installed",
        PackageSkip::ConfigFiles => "config_files",
        PackageSkip::UnknownStatus => "unknown_status",
    }
}


/// A version dpkg can write: not empty, no leading `-`, only `[A-Za-z0-9.+~:-]`.
pub fn is_package_version(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'~' | b':' | b'-'))
}


/// Refuses a package whose files are gone (`n`, `c`) or whose state dpkg never writes; the others still have files on disk.
pub fn check_status(status: &str) -> Result<(), PackageSkip> {
    match status.chars().nth(STATUS_STATE_INDEX) {
        Some('n') => Err(PackageSkip::NotInstalled),
        Some('c') => Err(PackageSkip::ConfigFiles),
        Some(state) if STILL_ON_DISK_STATES.contains(state) => Ok(()),
        _ => Err(PackageSkip::UnknownStatus),
    }
}


/// The source of a package: empty means the package itself, `NAME` or `NAME (VERSION)` in one exact form, anything else is refused.
pub fn source_of(raw: &str, name: &str, version: &str) -> Result<(String, String), PackageSkip> {
    if raw.is_empty() {
        Ok((name.to_owned(), version.to_owned()))
    } else if is_dpkg_name(raw) {
        Ok((raw.to_owned(), version.to_owned()))
    } else {
        raw.split_once(' ')
            .filter(|(source_name, _)| is_dpkg_name(source_name))
            .and_then(|(source_name, rest)| {
                rest.strip_prefix('(')
                    .and_then(|inner| inner.strip_suffix(')'))
                    .filter(|source_version| is_package_version(source_version))
                    .map(|source_version| (source_name.to_owned(), source_version.to_owned()))
            })
            .ok_or(PackageSkip::BadSource)
    }
}


/// One decoded line: the fields in the order of `PACKAGES_SHOWFORMAT`.
pub fn package_of(fields: &[&str; PACKAGE_FIELDS]) -> Result<Package, PackageSkip> {
    let [name, architecture, version, status, source] = *fields;
    check_status(status)?;
    if !is_dpkg_name(name) || !is_dpkg_architecture(architecture) {
        Err(PackageSkip::BadName)
    } else if !is_package_version(version) {
        Err(PackageSkip::UnparsableVersion)
    } else {
        let (source_name, source_version) = source_of(source, name, version)?;
        Ok(Package {
            name: name.to_owned(),
            architecture: architecture.to_owned(),
            version: version.to_owned(),
            source_name,
            source_version,
        })
    }
}


/// One line without its newline: the byte cap is checked before any decode, the last field keeps any further tab.
pub fn parse_line(line: &[u8]) -> Result<Package, PackageSkip> {
    if line.len() > MAX_PACKAGE_LINE_BYTES {
        Err(PackageSkip::LineTooLong)
    } else {
        let text = std::str::from_utf8(line).map_err(|_| PackageSkip::Malformed)?;
        let fields: Vec<&str> = text.splitn(PACKAGE_FIELDS, '\t').collect();
        match <&[&str; PACKAGE_FIELDS]>::try_from(fields.as_slice()) {
            Ok(five) => package_of(five),
            Err(_) => Err(PackageSkip::Malformed),
        }
    }
}


/// A line that starts with a space or a tab continues the previous record (a multi-line field).
pub fn is_continuation(first: Option<u8>) -> bool {
    matches!(first, Some(b' ' | b'\t'))
}


/// Counts one finished record: kept up to `max_events`, else truncated or skipped under its reason.
pub fn settle(mut list: PackageList, record: Option<Result<Package, PackageSkip>>, max_events: usize) -> PackageList {
    match record {
        Some(Ok(package)) if list.packages.len() < max_events => list.packages.push(package),
        Some(Ok(_)) => list.truncated += 1,
        Some(Err(reason)) => *list.skipped.entry(reason).or_insert(0) += 1,
        None => {}
    }
    list
}


/// The first byte of a finished line.
pub fn first_of(line: &PackageLine) -> Option<u8> {
    match line {
        PackageLine::Kept(bytes) => bytes.first().copied(),
        PackageLine::Long { first } => *first,
    }
}


/// One whole line without its newline as data: its bytes within the cap, else only its first byte.
pub fn line_of(bytes: &[u8]) -> PackageLine {
    if bytes.len() > MAX_PACKAGE_LINE_BYTES {
        PackageLine::Long {
            first: bytes.first().copied(),
        }
    } else {
        PackageLine::Kept(bytes.to_vec())
    }
}


/// The one fold of the listing: a continuation (decided on the first byte, before the length) marks the waiting record multi-line, any other line settles it and waits itself.
pub fn fold_line(state: FoldState, line: &PackageLine, max_events: usize) -> FoldState {
    let (list, pending) = state;
    if is_continuation(first_of(line)) {
        (list, Some(Err(PackageSkip::MultiLine)))
    } else {
        let parsed = match line {
            PackageLine::Kept(bytes) => parse_line(bytes),
            PackageLine::Long { .. } => Err(PackageSkip::LineTooLong),
        };
        (settle(list, pending, max_events), Some(parsed))
    }
}


/// The packages of the listing, at most `max_events` kept while parsing; a refused record is only counted, its text goes nowhere; a record settles once the next line is no continuation.
pub fn parse_packages(output: &[u8], max_events: usize) -> PackageList {
    let (list, last) = output
        .split_inclusive(|byte| *byte == b'\n')
        .fold((PackageList::default(), None), |state, segment| {
            let line = line_of(segment.strip_suffix(b"\n").unwrap_or(segment));
            fold_line(state, &line, max_events)
        });
    settle(list, last, max_events)
}


/// Adds the bytes of one line piece to the cut: at most `MAX_PACKAGE_LINE_BYTES + 1` are kept, the rest is dropped as it arrives.
pub fn absorb(cut: LineCut, piece: &[u8]) -> LineCut {
    let room = (MAX_PACKAGE_LINE_BYTES + 1).saturating_sub(cut.buffer.len());
    let first = cut.first.or_else(|| piece.first().copied());
    let mut buffer = cut.buffer;
    buffer.extend(piece.iter().take(room));
    LineCut { buffer, first }
}


/// The line a cut holds once its newline arrived.
pub fn finish_cut(cut: &LineCut) -> PackageLine {
    if cut.buffer.len() > MAX_PACKAGE_LINE_BYTES {
        PackageLine::Long { first: cut.first }
    } else {
        PackageLine::Kept(cut.buffer.clone())
    }
}


/// Feeds one chunk of the stream: the new cut and the lines the chunk finished; no I/O.
pub fn feed(cut: LineCut, chunk: &[u8]) -> (LineCut, Vec<PackageLine>) {
    chunk
        .split_inclusive(|byte| *byte == b'\n')
        .fold((cut, Vec::new()), |(open, mut done), piece| {
            let (body, terminated) = match piece.strip_suffix(b"\n") {
                Some(body) => (body, true),
                None => (piece, false),
            };
            let grown = absorb(open, body);
            if terminated {
                done.push(finish_cut(&grown));
                (LineCut::default(), done)
            } else {
                (grown, done)
            }
        })
}


/// Reads the listing as a stream, one line at a time: at most `budget` bytes in all (over it `TooLarge`, nothing waited for), a last line with no newline counts, the I/O error keeps its kind only.
pub async fn read_package_lines(reader: &mut (dyn AsyncBufRead + Unpin + Send), budget: u64, max_events: usize) -> Result<PackageList, SensorError> {
    let mut cut = LineCut::default();
    let mut state: FoldState = (PackageList::default(), None);
    let mut total: u64 = 0;
    let mut ended = false;
    while !ended && total <= budget.min(MAX_PACKAGES_STREAM_BYTES) {
        let chunk = reader.fill_buf().await?;
        let length = chunk.len();
        let (next, lines) = feed(std::mem::take(&mut cut), chunk);
        cut = next;
        state = lines.iter().fold(state, |folded, line| fold_line(folded, line, max_events));
        reader.consume(length);
        total += length as u64;
        ended = length == 0;
    }
    if ended {
        let last = cut.first.map(|_| finish_cut(&cut));
        let (list, pending) = last.iter().fold(state, |folded, line| fold_line(folded, line, max_events));
        Ok(settle(list, pending, max_events))
    } else {
        Err(SensorError::TooLarge(budget))
    }
}


pub fn event_line(run_id: u64, package: &Package, timestamp: &str) -> String {
    json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "state", "category": ["package"], "type": ["info"], "dataset": DATASET_PACKAGES},
        "package": {"name": package.name, "architecture": package.architecture, "version": package.version},
        "ostyr": {"package": {"run_id": run_id, "source_name": package.source_name, "source_version": package.source_version}},
    })
    .to_string()
}


pub fn summary_line(facts: &SummaryFacts, skipped: &BTreeMap<PackageSkip, usize>, identity: &HostIdentity, timestamp: &str) -> String {
    let mut reasons: Map<String, Value> = skipped
        .iter()
        .map(|(reason, total)| (package_skip_name(*reason).to_owned(), json!(total)))
        .collect();
    if facts.oversized > 0 {
        reasons.insert(SKIP_EVENT_TOO_LONG.to_owned(), json!(facts.oversized));
    }
    let details = present(vec![
        ("run_id", Some(json!(facts.run_id))),
        ("count", Some(json!(facts.count))),
        ("outcome", Some(json!(facts.outcome))),
        ("exit_code", facts.exit_code.map(|code| json!(code))),
        ("truncated", (facts.truncated > 0).then(|| json!(facts.truncated))),
        ("counter_reset", facts.counter_reset.then_some(Value::Bool(true))),
        ("skipped", Some(Value::Object(reasons))),
    ]);
    let os = present(vec![
        ("platform", identity.os_id.as_ref().map(|found| json!(found))),
        ("version", identity.os_version.as_ref().map(|found| json!(found))),
    ]);
    json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "state", "category": ["package"], "type": ["info"], "dataset": DATASET_PACKAGES_SUMMARY},
        "host": {"os": os},
        "ostyr": {"package": details},
    })
    .to_string()
}


/// The most the list of packages may keep in its lane.
pub fn packages_spool_cap(max_spool_bytes: u64) -> u64 {
    max_spool_bytes / PACKAGES_SPOOL_DIVISOR
}


/// `dpkg-query` over the whole database, through the injected streaming runner: only `child_environment()`, exit 0 only, the byte budget in `max_output`.
pub async fn collect_packages(env: &PackageEnv, deadline: Duration) -> Result<PackageList, Failure> {
    let spec = command(
        PACKAGES_DPKG_QUERY_PATH,
        &[PACKAGES_LIST_ARGUMENT, PACKAGES_SHOWFORMAT],
        &[0],
        MAX_PACKAGES_STREAM_BYTES,
    );
    (env.run)(spec, deadline, env.max_events).await.map_err(failure_of_command)
}


/// The events and the summary in one write checked against a quarter of the spool bound, or only a `spool_full` summary; a failed, reset or full run appends the summary alone.
pub fn append_run(
    env: &PackageEnv,
    source: &SourceSettings,
    collected: &Result<PackageList, Failure>,
    (run_id, reset): (u64, bool),
) -> Result<(), SourceError> {
    let (list, outcome, exit_code) = match (collected, reset) {
        (_, true) => (PackageList::default(), OUTCOME_COUNTER_RESET, None),
        (Ok(found), false) => (found.clone(), OUTCOME_OK, None),
        (Err(failure), false) => (
            PackageList::default(),
            outcome_name(*failure),
            match failure {
                Failure::Exit(code) => *code,
                _ => None,
            },
        ),
    };
    let stamp = (env.stamp)();
    let identity = read_identity(&env.root, env.read);
    let kept: Vec<String> = list
        .packages
        .iter()
        .map(|package| event_line(run_id, package, &stamp))
        .filter(|line| line.len() <= env.line_limit)
        .collect();
    let facts = SummaryFacts {
        run_id,
        outcome,
        count: kept.len(),
        oversized: list.packages.len() - kept.len(),
        truncated: list.truncated,
        exit_code,
        lists_age_seconds: None,
        counter_reset: reset,
    };
    let lines: Vec<String> = kept
        .into_iter()
        .chain(once(summary_line(&facts, &list.skipped, &identity, &stamp)))
        .collect();
    let fitted = append_lane(
        &env.lock,
        &env.spool,
        &env.sending,
        &PACKAGES_LANE,
        packages_spool_cap(source.max_spool_bytes),
        &lines,
    )?;
    if !fitted {
        let full = SummaryFacts {
            outcome: OUTCOME_SPOOL_FULL,
            count: 0,
            ..facts
        };
        append_locked(&env.lock, once(Ok(summary_line(&full, &list.skipped, &identity, &stamp))), &env.spool)?;
    }
    Ok(())
}


/// On a blocking thread: persist the run id, then append. `false` when the run id could not be persisted and nothing was appended.
pub fn publish(env: &PackageEnv, source: &SourceSettings, collected: &Result<PackageList, Failure>, now: u64) -> Result<bool, SourceError> {
    match claim_run_id(&env.state, &env.counter_file, now) {
        Ok(claimed) => append_run(env, source, collected, claimed).map(|()| true),
        Err(error) => {
            tracing::warn!(%error, "package run id not persisted, the run is dropped");
            Ok(false)
        }
    }
}


/// One run with the snapshots it started with: the child, then the blocking append.
pub async fn run_once(env: &PackageEnv, settings: &PackagesSettings, source: &SourceSettings, now: u64) -> Result<bool, SourceError> {
    let collected = collect_packages(env, Duration::from_secs(settings.deadline_seconds)).await;
    if let Err(failure) = &collected {
        tracing::warn!(outcome = outcome_name(*failure), "package inventory run failed");
    }
    let (owned, snapshot) = (env.clone(), source.clone());
    on_thread(env.spawn, PACKAGES_SITE, PACKAGES_THREAD, move || {
        publish(&owned, &snapshot, &collected, now)
    })
    .await
    .inspect_err(|error| tracing::warn!(%error, "package run could not be published, the next round retries"))
    .unwrap_or(Ok(false))
}


/// Seconds to wait after a round: the recheck when it is disabled, else the interval minus the time the run took.
pub fn round_pause(settings: &PackagesSettings, elapsed: u64) -> u64 {
    if settings.enabled {
        settings.interval_seconds.saturating_sub(elapsed)
    } else {
        PACKAGES_DISABLED_RECHECK_SECONDS
    }
}


/// Runs `max_runs` rounds; a disabled round writes nothing and looks again after `PACKAGES_DISABLED_RECHECK_SECONDS`; a failing spool write ends the agent.
pub async fn run_packages(
    packages: &SharedPackages,
    source: &SharedSource,
    env: &PackageEnv,
    max_runs: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
    wall: &ClockFn,
) -> Result<u64, SourceError> {
    let mut published = 0;
    for _ in 0..max_runs {
        let (settings, source_settings) = (packages.load_full(), source.load_full());
        let started = monotonic();
        let done = if settings.enabled {
            run_once(env, &settings, &source_settings, wall())
                .await
                .inspect_err(|error| tracing::error!(%error, "package events not spooled, the agent stops"))?
        } else {
            false
        };
        published += u64::from(done);
        pause(Duration::from_secs(round_pause(&settings, monotonic().saturating_sub(started)))).await;
    }
    Ok(published)
}
