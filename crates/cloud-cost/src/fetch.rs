use crate::fetch_error::{FetchError, Refusal};
use crate::fetch_model::{FetchEnv, FetchReport, FetchSettings, FetchSource, ListedObject, ObjectOutcome, Remembered, SeenWindow, SourceRun};
use crate::fetch_settings::validate_source;
use crate::ledger::{
    latest_backoff, object_state, read_cursor, record_loaded, record_refused, record_transient, sync_seen, waiting, write_cursor, LedgerState,
    INHERIT_FROM_ATTEMPTS, MAX_SEEN_DELETES_PER_SYNC,
};
use crate::listing::{get_body, list_objects, open_bucket, PRESIGN_SECONDS};
use crate::load::LoadError;
use crate::outcome::{load_error_class, refusal_wording};
use crate::source::read_export;
use core_config::secret_file::open_secret;
use flate2::read::GzDecoder;
use rusty_s3::{Credentials, S3Action};
use sha2::{Digest, Sha256};
use siem_ingest::error::InsertClass;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::Path;
use std::time::Duration;
use tracing::{info, warn};


pub const MAX_CREDENTIAL_BYTES: u64 = 1024;


pub const DIGEST_CHARS: usize = 16;


/// Transient refusals per source and round: after them the rest of the listing is deferred, so a round downloads at most `max_objects_per_run` plus this.
pub const TRANSIENT_BUDGET: usize = 10;


pub const GZIP_SUFFIX: &str = ".gz";


/// The first 16 hex characters of the key's SHA-256: a log names an object by it, never by the key text.
pub fn key_digest(key: &str) -> String {
    format!("{:x}", Sha256::digest(key.as_bytes())).chars().take(DIGEST_CHARS).collect()
}


fn credential_line_ok(line: &str) -> bool {
    !line.is_empty() && line.chars().all(|character| character.is_ascii_graphic())
}


/// Two lines, the access key then the secret key, printable ASCII, the whole file within `MAX_CREDENTIAL_BYTES`.
pub fn parse_credentials(text: &str) -> Result<Credentials, FetchError> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    match lines.as_slice() {
        [access, secret] if text.len() as u64 <= MAX_CREDENTIAL_BYTES && credential_line_ok(access) && credential_line_ok(secret) => {
            Ok(Credentials::new(*access, *secret))
        }
        _ => Err(FetchError::BadCredentials),
    }
}


/// Opened by the shared secret reader (regular file, no symlink, owned by the process user or root, no group or other bit), read under a cap.
pub fn read_credentials(path: &Path) -> Result<Credentials, FetchError> {
    let file = open_secret(path).map_err(FetchError::Credentials)?;
    let mut text = String::new();
    file.take(MAX_CREDENTIAL_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| FetchError::CredentialsRead(error.kind()))?;
    parse_credentials(&text)
}


/// The decompressed size is capped like the download: a gzip bomb is that object's refusal, never an allocation.
pub fn gunzip_capped(body: &[u8], max_bytes: u64) -> Result<Vec<u8>, Refusal> {
    let mut decoded = Vec::new();
    GzDecoder::new(body)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut decoded)
        .map_err(|_error| Refusal::BadGzip)?;
    if decoded.len() as u64 > max_bytes {
        Err(Refusal::TooLarge)
    } else {
        Ok(decoded)
    }
}


pub fn object_url(run: &SourceRun<'_>, key: &str) -> String {
    run.bucket
        .get_object(Some(&run.credentials), key)
        .sign(Duration::from_secs(PRESIGN_SECONDS))
        .to_string()
}


/// The download is read under `max_bytes + 1`, so an endless body stops at the cap.
pub fn object_bytes(run: &SourceRun<'_>, object: &ListedObject) -> Result<Vec<u8>, Refusal> {
    let max_bytes = run.env.limits.max_bytes;
    let body = get_body(run.env, run.source, object_url(run, &object.key), max_bytes.saturating_add(1))?;
    if body.len() as u64 > max_bytes {
        Err(Refusal::TooLarge)
    } else if object.key.ends_with(GZIP_SUFFIX) {
        gunzip_capped(&body, max_bytes)
    } else {
        Ok(body)
    }
}


/// The fixed class of a failed load when it has one; a server message is never read, so nothing else is kept.
pub fn load_class(error: &LoadError) -> Option<InsertClass> {
    load_error_class(error)
}


/// A load refusal decided by the file alone is permanent for that ETag; the others are transient.
pub fn load_refusal(error: &LoadError) -> Refusal {
    match error {
        LoadError::NoCoveredDay => Refusal::NoCoveredDay,
        LoadError::TooManyAccounts => Refusal::TooManyAccounts,
        LoadError::AccountTooLong => Refusal::AccountTooLong,
        _other => Refusal::Load(load_class(error)),
    }
}


/// Download, parse, load into ClickHouse, then the ledger row: the ledger is written only after the load succeeded.
pub fn fetch_object(run: &SourceRun<'_>, object: &ListedObject, now: u64) -> Result<(), Refusal> {
    let bytes = object_bytes(run, object)?;
    let export = read_export(Cursor::new(bytes), run.env.limits, &run.source.tenant).map_err(|_error| Refusal::Unreadable)?;
    let outcome = (run.env.load)(&run.source.tenant, &export).map_err(|error| load_refusal(&error))?;
    if let Some(failure) = outcome.failure {
        Err(Refusal::Load(Some(failure.class)))
    } else {
        record_loaded(run.env.exec, &run.source.tenant, &run.source.id, object, &export.source, now).map_err(|_error| Refusal::LedgerUnknown)
    }
}


/// A permanent refusal is only changed by a new version of the object; a transient one is retried after a backoff.
pub fn remembered(refusal: &Refusal) -> Remembered {
    match refusal {
        Refusal::TooLarge => Remembered::Permanent("too-large"),
        Refusal::BadGzip => Remembered::Permanent("bad-gzip"),
        Refusal::Unreadable => Remembered::Permanent("unreadable"),
        Refusal::NoCoveredDay => Remembered::Permanent("no-day"),
        Refusal::TooManyAccounts => Remembered::Permanent("too-many-accounts"),
        Refusal::AccountTooLong => Remembered::Permanent("account-too-long"),
        Refusal::Status(_status) => Remembered::Transient("status"),
        Refusal::Transport(_class) => Remembered::Transient("transport"),
        Refusal::Load(_class) => Remembered::Transient("load"),
        Refusal::Ledger | Refusal::LedgerUnknown => Remembered::Transient("ledger"),
    }
}


/// A failed ledger write is only logged: the object is then fetched again next round, as before.
pub fn remember_refusal(run: &SourceRun<'_>, object: &ListedObject, refusal: &Refusal, attempts: u32, now: u64) {
    let (exec, tenant, id) = (run.env.exec, &run.source.tenant, &run.source.id);
    let written = match remembered(refusal) {
        Remembered::Permanent(reason) => record_refused(exec, tenant, id, object, reason, now),
        Remembered::Transient(reason) => record_transient(exec, tenant, id, object, reason, attempts.saturating_add(1), now),
    };
    if written.is_err() {
        warn!("refusal not recorded: key digest {}", key_digest(&object.key));
    }
}


pub fn attempt_object(run: &SourceRun<'_>, object: &ListedObject, attempts: u32, now: u64) -> ObjectOutcome {
    match fetch_object(run, object, now) {
        Ok(()) => ObjectOutcome::Loaded,
        Err(refusal) => {
            remember_refusal(run, object, &refusal, attempts, now);
            ObjectOutcome::Refused(refusal)
        }
    }
}


pub fn process_object(run: &SourceRun<'_>, object: &ListedObject, now: u64) -> ObjectOutcome {
    match object_state(run.env.exec, &run.source.tenant, &run.source.id, object) {
        Err(_failure) => ObjectOutcome::Refused(Refusal::Ledger),
        Ok(LedgerState::Loaded) => ObjectOutcome::AlreadyLoaded,
        Ok(LedgerState::Refused) => ObjectOutcome::AlreadyRefused,
        Ok(LedgerState::Transient { attempts, next_try }) if waiting(attempts, next_try, now) => ObjectOutcome::InBackoff,
        Ok(LedgerState::Transient { attempts, .. }) => attempt_object(run, object, attempts, now),
        Ok(LedgerState::New) => rewritten_object(run, object, now),
    }
}


/// A new version of a key whose latest version already failed `INHERIT_FROM_ATTEMPTS` times keeps that count and wait: rewriting never buys a free download.
pub fn rewritten_object(run: &SourceRun<'_>, object: &ListedObject, now: u64) -> ObjectOutcome {
    match latest_backoff(run.env.exec, &run.source.tenant, &run.source.id, &object.key) {
        Err(_failure) => ObjectOutcome::Refused(Refusal::Ledger),
        Ok(Some((attempts, next_try))) if attempts >= INHERIT_FROM_ATTEMPTS && waiting(attempts, next_try, now) => ObjectOutcome::InBackoff,
        Ok(Some((attempts, _next_try))) => attempt_object(run, object, attempts, now),
        Ok(None) => attempt_object(run, object, 0, now),
    }
}


/// The log line of one refused object: the key digest and the wording of its outcome, an unknown one never worded as a plain failure.
pub fn refusal_line(digest: &str, refusal: &Refusal) -> String {
    let wording = refusal_wording(refusal);
    format!("object {wording}: key digest {digest}, {refusal:?}")
}


/// Every refused object of the round is named, the budget keeps the list short.
pub fn refuse(mut report: FetchReport, object: &ListedObject, refusal: Refusal) -> FetchReport {
    let digest = key_digest(&object.key);
    match remembered(&refusal) {
        Remembered::Permanent(_reason) => report.permanent_refused += 1,
        Remembered::Transient(_reason) => report.transient_refused += 1,
    }
    let line = refusal_line(&digest, &refusal);
    warn!("{line}");
    report.refused.push((digest, refusal));
    report
}


/// At most `max_objects_per_run` loads or permanent refusals plus `TRANSIENT_BUDGET` transient ones per round; the rest is `deferred`. The stop flag is read only here, before an object starts: an object in flight always finishes its load and its ledger row.
pub fn handle_object(mut report: FetchReport, run: &SourceRun<'_>, object: &ListedObject, now: u64) -> FetchReport {
    if report.loaded + report.permanent_refused >= run.source.max_objects_per_run || report.transient_refused >= TRANSIENT_BUDGET {
        report.deferred += 1;
    } else if (run.env.stop)() {
        report.stopped += 1;
    } else {
        match process_object(run, object, now) {
            ObjectOutcome::Loaded => report.loaded += 1,
            ObjectOutcome::AlreadyLoaded => report.already_loaded += 1,
            ObjectOutcome::AlreadyRefused => report.already_refused += 1,
            ObjectOutcome::InBackoff => report.in_backoff += 1,
            ObjectOutcome::Refused(refusal) => report = refuse(report, object, refusal),
        }
    }
    report
}


/// Objects not in the ledger's order (loaded or refused ones, which cost no download) come first, in listing order; the rest follow the ledger's order.
pub fn order_by_seen(mut objects: Vec<ListedObject>, ordered: &[String]) -> Vec<ListedObject> {
    let ranks: HashMap<&str, usize> = ordered.iter().enumerate().map(|(rank, key)| (key.as_str(), rank + 1)).collect();
    objects.sort_by_key(|object| ranks.get(object.key.as_str()).copied().unwrap_or(0));
    objects
}


/// One source: settings checked, credentials read, listing walked, then each object handled alone.
pub fn fetch_source(settings: &FetchSettings, source: &FetchSource, env: &FetchEnv<'_>, now: u64) -> Result<FetchReport, FetchError> {
    validate_source(source)?;
    let credentials = read_credentials(&settings.secrets_dir.join(&source.credentials))?;
    let bucket = open_bucket(source)?;
    let cursor = read_cursor(env.exec, &source.tenant, &source.id).map_err(|_failure| FetchError::Ledger)?;
    let listing = list_objects(env, source, &bucket, &credentials, cursor.as_deref())?;
    let next_cursor = listing.last_key.as_deref().filter(|_| listing.incomplete);
    write_cursor(env.exec, &source.tenant, &source.id, next_cursor).map_err(|_failure| FetchError::Ledger)?;
    let window = SeenWindow {
        after: cursor.as_deref(),
        until: listing.last_key.as_deref(),
        complete: !listing.incomplete,
    };
    let ordered = sync_seen(env.exec, &source.tenant, &source.id, &listing.objects, &window, MAX_SEEN_DELETES_PER_SYNC)
        .map_err(|_failure| FetchError::Ledger)?;
    let unrecorded = ordered.unrecorded;
    if unrecorded > 0 {
        warn!("source {}: {unrecorded} versions not recorded, the seen ledger is full", source.id);
    }
    let run = SourceRun {
        env,
        source,
        bucket,
        credentials,
    };
    let start = FetchReport {
        listed: listing.objects.len(),
        skipped_key: listing.skipped_key,
        incomplete_listings: usize::from(listing.incomplete),
        seen_full: unrecorded,
        deletes_deferred: ordered.deletes_deferred,
        ..FetchReport::default()
    };
    let report = order_by_seen(listing.objects, &ordered.keys)
        .iter()
        .fold(start, |total, object| handle_object(total, &run, object, now));
    Ok(report)
}


pub fn merge_reports(mut total: FetchReport, found: FetchReport) -> FetchReport {
    total.listed += found.listed;
    total.skipped_key += found.skipped_key;
    total.already_loaded += found.already_loaded;
    total.already_refused += found.already_refused;
    total.loaded += found.loaded;
    total.deferred += found.deferred;
    total.incomplete_listings += found.incomplete_listings;
    total.in_backoff += found.in_backoff;
    total.permanent_refused += found.permanent_refused;
    total.transient_refused += found.transient_refused;
    total.seen_full += found.seen_full;
    total.deletes_deferred += found.deletes_deferred;
    total.stopped += found.stopped;
    total.refused.extend(found.refused);
    total.failed_sources.extend(found.failed_sources);
    total
}


/// A stop asked before the source starts counts the source once in `stopped`.
pub fn fold_source(total: FetchReport, settings: &FetchSettings, source: &FetchSource, env: &FetchEnv<'_>, now: u64) -> FetchReport {
    if (env.stop)() {
        let stopped_source = FetchReport {
            stopped: 1,
            ..FetchReport::default()
        };
        merge_reports(total, stopped_source)
    } else {
        fold_started_source(total, settings, source, env, now)
    }
}


/// A source the stop flag did not skip: its failure is reported, the others go on.
pub fn fold_started_source(total: FetchReport, settings: &FetchSettings, source: &FetchSource, env: &FetchEnv<'_>, now: u64) -> FetchReport {
    match fetch_source(settings, source, env, now) {
        Ok(found) => {
            let (id, loaded, refused) = (&source.id, found.loaded, found.refused.len());
            info!("source {id}: {loaded} loaded, {refused} refused");
            merge_reports(total, found)
        }
        Err(error) => {
            warn!("source {} failed: {error}", source.id);
            merge_reports(
                total,
                FetchReport {
                    failed_sources: vec![(source.id.clone(), error)],
                    ..FetchReport::default()
                },
            )
        }
    }
}


/// One round over the snapshot: a failed source is reported and the others go on; an object that was loaded before is not downloaded again.
pub fn fetch_new(settings: &FetchSettings, env: &FetchEnv<'_>, now: u64) -> FetchReport {
    settings
        .sources
        .iter()
        .fold(FetchReport::default(), |total, source| fold_source(total, settings, source, env, now))
}
