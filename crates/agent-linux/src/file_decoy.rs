//! The decoy files of the file probe: the probe thread resolves the settings paths to kernel identities, keeps each file's handle open, and settles the kernel's per-decoy hit counters against the records it delivered.


use crate::exec_events::STATUS_INTERVAL_SECONDS;
use crate::types::{ResolveFn, SharedDecoyIndex, SharedExecProbe};
use ebpf_probes::decoy::{decoy_key, settle, DecoyHit, Ledger};
use ebpf_probes::decoy_fs::{keys_of, reason_word, resolve_all, DecoyError, DecoyFile, DecoySet, REAL_HOST};
use ebpf_probes::record::FileRecord;
use ebpf_probes::types::DecoyKey;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;


/// The set is read again, and the kernel's hit counters settled, this often.
pub const DECOY_REFRESH_SECONDS: u64 = STATUS_INTERVAL_SECONDS;


/// What the source counted since the delivery last took it: set changes, refused entries, hardlink duplicates, held keys kept through a transient refusal, foreign mountinfo lines skipped.
#[derive(Debug, Default)]
pub struct DecoyCounts {
    pub changed: AtomicU64,
    pub refused: AtomicU64,
    pub duplicates: AtomicU64,
    pub kept: AtomicU64,
    pub skipped_lines: AtomicU64,
}


/// The settings the source reads, the shared index and counts it writes, and the injected resolution.
#[derive(Clone, Debug)]
pub struct DecoyEnv {
    pub settings: SharedExecProbe,
    pub index: SharedDecoyIndex,
    pub counts: Arc<DecoyCounts>,
    pub resolve: ResolveFn,
}


/// What the probe thread's source keeps between two polls: the paths last applied, the second of that refresh, the keys, each decoy's open handle and the refusals last warned.
#[derive(Debug, Default)]
pub struct DecoySource {
    pub applied: Option<Vec<String>>,
    pub last: Option<u64>,
    pub keys: Vec<DecoyKey>,
    pub held: Vec<DecoyFile>,
    pub refusals: Vec<(usize, &'static str)>,
    pub kept: Vec<(usize, &'static str)>,
}


/// The delivery's ledgers, one per decoy the kernel map holds, and the second of the last settle.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DecoyBook {
    pub ledgers: BTreeMap<DecoyKey, Ledger>,
    pub last_settle: Option<u64>,
}


/// The losses no accepted line has told yet: by decoy while it is in the settings, one count for those taken out.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DecoyOwed {
    pub by_key: BTreeMap<DecoyKey, u64>,
    pub gone: u64,
}


/// The production resolution: the real filesystem and procfs.
pub fn real_resolve(paths: &[String], held: &[DecoyFile]) -> Result<DecoySet, DecoyError> {
    resolve_all(paths, &REAL_HOST, held)
}


/// A refresh is due when the paths differ from the applied ones or `DECOY_REFRESH_SECONDS` have passed (the first call is always due).
pub fn refresh_due(source: &DecoySource, paths: &[String], now: u64) -> bool {
    source.applied.as_deref() != Some(paths) || source.last.is_none_or(|last| now.saturating_sub(last) >= DECOY_REFRESH_SECONDS)
}


/// The refusals of a snapshot as `index:word` text: names by position and fixed word, never a path.
pub fn refusal_text(refusals: &[(usize, &'static str)]) -> String {
    refusals
        .iter()
        .map(|(index, word)| format!("{index}:{word}"))
        .collect::<Vec<_>>()
        .join(" ")
}


fn add(counter: &AtomicU64, count: usize) {
    counter.fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
}


/// Takes a resolved snapshot: new handles are held before the old ones are dropped, the index is replaced, a changed key set or a changed refusal list is counted and warned once.
pub fn adopt(source: DecoySource, set: DecoySet, paths: Vec<String>, env: &DecoyEnv, now: u64) -> (DecoySource, Option<Vec<DecoyKey>>) {
    let keys = keys_of(&set);
    let refusals: Vec<(usize, &'static str)> = set.refused.iter().map(|(index, error)| (*index, reason_word(error))).collect();
    let changed = keys != source.keys;
    let refused_changed = refusals != source.refusals;
    let kept: Vec<(usize, &'static str)> = set.kept.iter().map(|(index, error)| (*index, reason_word(error))).collect();
    let kept_changed = kept != source.kept;
    let entries: Vec<(usize, DecoyKey)> = set.files.iter().map(|file| (file.index, file.key)).collect();
    env.index.store(Arc::new(entries));
    add(&env.counts.changed, usize::from(changed));
    add(&env.counts.duplicates, if changed { set.duplicates } else { 0 });
    add(&env.counts.refused, if refused_changed { refusals.len() } else { 0 });
    add(&env.counts.kept, if kept_changed { kept.len() } else { 0 });
    add(&env.counts.skipped_lines, set.skipped_lines);
    let kept_text = refusal_text(&kept);
    let skipped_lines = set.skipped_lines;
    let held_count = keys.len();
    let refused_text = refusal_text(&refusals);
    let duplicates = set.duplicates;
    if changed {
        tracing::info!(held = held_count, duplicates, "decoy set changed");
    }
    if refused_changed && !refusals.is_empty() {
        tracing::warn!(refused = refused_text, "decoy entries skipped (settings index:reason)");
    }
    if kept_changed && !kept.is_empty() {
        tracing::warn!(kept = kept_text, "decoy keys kept after a transient refusal (settings index:reason)");
    }
    if skipped_lines > 0 {
        tracing::warn!(skipped_lines, "foreign mountinfo lines over the cap skipped");
    }
    let next = DecoySource {
        applied: Some(paths),
        last: Some(now),
        keys: keys.clone(),
        held: set.files,
        refusals,
        kept,
    };
    (next, Some(keys))
}


/// One call of the probe thread's source: `Some(keys)` when a refresh is due (the loader turns the kernel map into exactly these keys), else `None`; a refused snapshot keeps the old set and is retried at the next interval.
pub fn refresh(source: DecoySource, env: &DecoyEnv, now: u64) -> (DecoySource, Option<Vec<DecoyKey>>) {
    let settings = env.settings.load();
    if refresh_due(&source, &settings.decoys, now) {
        let paths = settings.decoys.clone();
        match (env.resolve)(&paths, &source.held) {
            Ok(set) => adopt(source, set, paths, env, now),
            Err(error) => {
                let word = reason_word(&error);
                tracing::error!(reason = word, "decoy snapshot refused, the running set is kept");
                (
                    DecoySource {
                        applied: Some(paths),
                        last: Some(now),
                        ..source
                    },
                    None,
                )
            }
        }
    } else {
        (source, None)
    }
}


/// One poll of the book: the kernel's hits replace each ledger's hits (a decoy no longer in the kernel map loses its ledger), every delivered decoy record counts for its key, and when due every ledger is settled; the confirmed losses come back with the decoy's key.
pub fn book_drain(book: DecoyBook, hits: Option<&Vec<DecoyHit>>, records: &[FileRecord], now: u64) -> (DecoyBook, Vec<(DecoyKey, u64)>) {
    match hits {
        None => (book, Vec::new()),
        Some(current) => {
            let mut ledgers: BTreeMap<DecoyKey, Ledger> = current
                .iter()
                .map(|hit| {
                    let held = book.ledgers.get(&hit.key).map_or(Ledger::default(), |ledger| *ledger);
                    (hit.key, Ledger { hits: hit.hits, ..held })
                })
                .collect();
            records
                .iter()
                .filter(|record| record.decoy)
                .map(|record| decoy_key(record.device, record.inode))
                .for_each(|key| {
                    if let Some(ledger) = ledgers.get_mut(&key) {
                        ledger.delivered = ledger.delivered.saturating_add(1);
                    }
                });
            let due = book.last_settle.is_none_or(|last| now.saturating_sub(last) >= DECOY_REFRESH_SECONDS);
            if due {
                let settled: Vec<(DecoyKey, Ledger, u64)> = ledgers
                    .iter()
                    .map(|(key, ledger)| {
                        let (next, confirmed) = settle(*ledger);
                        (*key, next, confirmed)
                    })
                    .collect();
                let lost = settled
                    .iter()
                    .filter(|(_, _, confirmed)| *confirmed > 0)
                    .map(|(key, _, confirmed)| (*key, *confirmed))
                    .collect();
                (
                    DecoyBook {
                        ledgers: settled.into_iter().map(|(key, ledger, _)| (key, ledger)).collect(),
                        last_settle: Some(now),
                    },
                    lost,
                )
            } else {
                (
                    DecoyBook {
                        ledgers,
                        last_settle: book.last_settle,
                    },
                    Vec::new(),
                )
            }
        }
    }
}


fn named_index(index: &[(usize, DecoyKey)], key: &DecoyKey) -> Option<usize> {
    index.iter().find(|(_, held)| held == key).map(|(position, _)| *position)
}


/// Adds the losses just confirmed to the owed ones; a decoy no longer in the index joins the one count of those, so there is never more than an entry a decoy and one.
pub fn owe(owed: DecoyOwed, lost: &[(DecoyKey, u64)], index: &[(usize, DecoyKey)]) -> DecoyOwed {
    let start = DecoyOwed {
        by_key: BTreeMap::new(),
        gone: owed.gone,
    };
    owed.by_key.into_iter().chain(lost.iter().copied()).fold(start, |mut sum, (key, count)| {
        let total = if named_index(index, &key).is_some() {
            sum.by_key.entry(key).or_default()
        } else {
            &mut sum.gone
        };
        *total = total.saturating_add(count);
        sum
    })
}


/// One text for each owed decoy, named by its position in the settings now, and one for all those taken out.
pub fn owed_texts(owed: &DecoyOwed, index: &[(usize, DecoyKey)]) -> Vec<String> {
    let gone = (owed.gone > 0).then_some((None, owed.gone));
    owed.by_key
        .iter()
        .map(|(key, count)| (named_index(index, key), *count))
        .chain(gone)
        .map(|(position, count)| lost_text(position, count))
        .collect()
}


/// The text of a decoy event whose records the ring or the limiter lost; the index is the position in `exec_probe.decoys` (none when the decoy was taken out of the settings meanwhile), never a path.
pub fn lost_text(index: Option<usize>, count: u64) -> String {
    index.map_or_else(
        || format!("decoy no longer in the settings opened {count} times, records lost"),
        |position| format!("decoy index {position} opened {count} times, records lost"),
    )
}
