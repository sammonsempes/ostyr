#![cfg(target_os = "linux")]


use crate::support::captured_logs;
use crate::types::TestResult;
use agent_linux::file_decoy::{
    book_drain, lost_text, owe, owed_texts, real_resolve, refresh, refresh_due, refusal_text, DecoyBook, DecoyEnv, DecoyOwed, DecoySource,
    DECOY_REFRESH_SECONDS,
};
use agent_linux::model::ExecProbeSettings;
use arc_swap::ArcSwap;
use ebpf_probes::decoy::{decoy_key, DecoyHit, MAX_DECOYS};
use ebpf_probes::decoy_fs::{DecoyError, DecoyFile, DecoySet};
use ebpf_probes::record::FileRecord;
use ebpf_probes::types::DecoyKey;
use std::os::fd::AsFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;


const DEVICE: u32 = 31;


const TWO: u64 = 2;


const TWO_INTERVALS: u64 = 2;


const SECRET_PATH: &str = "/root/very-secret-marker/credentials";


const SECOND_INDEX: usize = 1;


const THIRD_INDEX: usize = 2;


const TEN_HITS: u64 = 10;


const FOUR: usize = 4;


const THREE: usize = 3;


const THREE_SECONDS: u64 = 3;


const SIX: u64 = 6;


const FIRST_MOMENT: u64 = 5;


fn key_of(index: usize) -> DecoyKey {
    [DEVICE, u32::try_from(index).unwrap_or(0) + 1, 0, 0]
}


fn twin_key() -> DecoyKey {
    [DEVICE, u32::MAX, 0, 0]
}


fn fake_resolve(paths: &[String], from_before: &[DecoyFile]) -> Result<DecoySet, DecoyError> {
    (paths.len() <= MAX_DECOYS).then_some(()).ok_or(DecoyError::TooMany)?;
    paths.iter().enumerate().try_fold(DecoySet::default(), |set, (index, path)| {
        if path.starts_with("blind") {
            let handle = std::io::stdin().as_fd().try_clone_to_owned().map_err(|_| DecoyError::MountId)?;
            Ok(match from_before.iter().find(|file| file.key == key_of(index)) {
                Some(file) => DecoySet {
                    files: set
                        .files
                        .into_iter()
                        .chain([DecoyFile {
                            index,
                            key: file.key,
                            handle,
                            dev: 0,
                            ino: 1,
                            skipped: 0,
                        }])
                        .collect(),
                    kept: set.kept.into_iter().chain([(index, DecoyError::MountInfo)]).collect(),
                    ..set
                },
                None => DecoySet {
                    refused: set.refused.into_iter().chain([(index, DecoyError::MountInfo)]).collect(),
                    ..set
                },
            })
        } else if path.starts_with("bad") {
            Ok(DecoySet {
                refused: set.refused.into_iter().chain([(index, DecoyError::NotRegular)]).collect(),
                ..set
            })
        } else {
            let key = if path == "twin" { twin_key() } else { key_of(index) };
            if set.files.iter().any(|held| held.key == key) {
                Ok(DecoySet {
                    duplicates: set.duplicates + 1,
                    ..set
                })
            } else {
                let handle = std::io::stdin().as_fd().try_clone_to_owned().map_err(|_| DecoyError::MountId)?;
                let file = DecoyFile {
                    index,
                    key,
                    handle,
                    dev: 0,
                    ino: 0,
                    skipped: if path == "lines" { THREE } else { 0 },
                };
                Ok(DecoySet {
                    skipped_lines: set.skipped_lines + file.skipped,
                    files: set.files.into_iter().chain([file]).collect(),
                    ..set
                })
            }
        }
    })
}


fn environment(paths: &[&str]) -> DecoyEnv {
    DecoyEnv {
        settings: Arc::new(ArcSwap::from_pointee(ExecProbeSettings {
            enabled: true,
            decoys: paths.iter().map(|path| (*path).to_owned()).collect(),
        })),
        index: Arc::new(ArcSwap::from_pointee(Vec::new())),
        counts: Arc::default(),
        resolve: fake_resolve,
    }
}


fn counts(env: &DecoyEnv) -> (u64, u64, u64) {
    (
        env.counts.changed.load(Ordering::Relaxed),
        env.counts.refused.load(Ordering::Relaxed),
        env.counts.duplicates.load(Ordering::Relaxed),
    )
}


fn record_of(key: DecoyKey, decoy: bool) -> FileRecord {
    FileRecord {
        pid: 1,
        uid: 0,
        flags: 0,
        mode: 0,
        too_long: false,
        path_error: false,
        unlinked: false,
        decoy,
        monotonic_ns: 0,
        device: key.first().copied().unwrap_or(0),
        inode: u64::from(key.get(1).copied().unwrap_or(0)),
        mount_namespace: 0,
        path: String::new(),
    }
}


#[test]
fn the_first_call_resolves_and_returns_the_keys_and_the_next_calls_wait_for_the_interval_or_a_path_change() -> TestResult {
    let env = environment(&["/a", "/b"]);
    let (source, wanted) = refresh(DecoySource::default(), &env, 0);
    assert_eq!(wanted, Some(vec![key_of(0), key_of(1)]));
    assert_eq!(**env.index.load(), vec![(0, key_of(0)), (1, key_of(1))]);
    assert_eq!(counts(&env), (1, 0, 0));
    let (quiet, none) = refresh(source, &env, DECOY_REFRESH_SECONDS - 1);
    assert_eq!(none, None);
    let (again, wanted_again) = refresh(quiet, &env, DECOY_REFRESH_SECONDS);
    assert_eq!(wanted_again, Some(vec![key_of(0), key_of(1)]));
    assert_eq!(counts(&env), (1, 0, 0));
    env.settings.store(Arc::new(ExecProbeSettings {
        enabled: true,
        decoys: vec!["/a".to_owned()],
    }));
    let (changed, narrowed) = refresh(again, &env, DECOY_REFRESH_SECONDS + 1);
    assert_eq!(narrowed, Some(vec![key_of(0)]));
    assert_eq!(counts(&env), (TWO, 0, 0));
    assert_eq!(changed.held.len(), 1);
    Ok(())
}


#[test]
fn an_emptied_list_returns_an_empty_key_set_so_the_kernel_map_is_cleared() -> TestResult {
    let env = environment(&["/a"]);
    let (source, _) = refresh(DecoySource::default(), &env, 0);
    env.settings.store(Arc::new(ExecProbeSettings::default()));
    let (emptied, wanted) = refresh(source, &env, 1);
    assert_eq!(wanted, Some(Vec::new()));
    assert!(emptied.held.is_empty() && env.index.load().is_empty());
    Ok(())
}


#[test]
fn a_refused_entry_is_skipped_counted_and_named_by_index_and_word_never_by_path_and_the_others_load() -> TestResult {
    let env = environment(&["/a", "bad-first", "twin", "twin", "bad-second"]);
    let logs = captured_logs(|| {
        let (source, wanted) = refresh(DecoySource::default(), &env, 0);
        assert_eq!(wanted, Some(vec![key_of(0), twin_key()]));
        assert_eq!(source.refusals, [(SECOND_INDEX, "not_regular"), (FOUR, "not_regular")]);
        let (_, _) = refresh(source, &env, DECOY_REFRESH_SECONDS);
    })?;
    assert_eq!(counts(&env), (1, TWO, 1));
    assert!(logs.contains("1:not_regular 4:not_regular"), "{logs}");
    assert_eq!(logs.matches("decoy entries skipped").count(), 1, "{logs}");
    assert!(!logs.contains("bad-first") && !logs.contains("bad-second"), "{logs}");
    assert_eq!(
        refusal_text(&[(SECOND_INDEX, "missing"), (THIRD_INDEX, "grammar")]),
        "1:missing 2:grammar"
    );
    Ok(())
}


#[test]
fn the_decoy_path_text_never_reaches_a_log_line() -> TestResult {
    let env = environment(&[SECRET_PATH, "bad"]);
    let logs = captured_logs(|| {
        refresh(DecoySource::default(), &env, 0);
    })?;
    assert!(!logs.contains("very-secret-marker") && !logs.contains("credentials"), "{logs}");
    Ok(())
}


#[test]
fn a_refused_snapshot_keeps_the_running_set_and_is_retried_at_the_next_interval() -> TestResult {
    let env = environment(&["/a"]);
    let (source, _) = refresh(DecoySource::default(), &env, 0);
    let many: Vec<String> = (0..=MAX_DECOYS).map(|index| format!("/d{index}")).collect();
    env.settings.store(Arc::new(ExecProbeSettings { enabled: true, decoys: many }));
    let logs = captured_logs(|| {
        let (kept, wanted) = refresh(source, &env, 1);
        assert_eq!(wanted, None);
        assert_eq!(kept.keys, [key_of(0)]);
        assert_eq!(kept.held.len(), 1);
        assert_eq!(**env.index.load(), vec![(0, key_of(0))]);
        let (_, silent) = refresh(kept, &env, TWO);
        assert_eq!(silent, None);
    })?;
    assert!(logs.contains("too_many") && logs.contains("running set is kept"), "{logs}");
    Ok(())
}


#[test]
fn a_refresh_is_due_on_the_first_call_a_changed_list_or_an_elapsed_interval_only() -> TestResult {
    let paths = vec!["/a".to_owned()];
    let fresh = DecoySource::default();
    assert!(refresh_due(&fresh, &paths, 0));
    let settled = DecoySource {
        applied: Some(paths.clone()),
        last: Some(FIRST_MOMENT),
        ..DecoySource::default()
    };
    assert!(!refresh_due(&settled, &paths, FIRST_MOMENT + DECOY_REFRESH_SECONDS - 1));
    assert!(refresh_due(&settled, &paths, FIRST_MOMENT + DECOY_REFRESH_SECONDS));
    assert!(refresh_due(&settled, &[], FIRST_MOMENT));
    assert!(!refresh_due(&settled, &paths, 0));
    Ok(())
}


#[test]
fn the_real_resolution_refuses_a_path_outside_the_grammar_by_name() -> TestResult {
    let set = real_resolve(&["relative".to_owned()], &[])?;
    assert_eq!(set.refused, [(0, DecoyError::Grammar)]);
    Ok(())
}


#[test]
fn a_book_without_hits_is_unchanged_and_a_decoy_gone_from_the_kernel_loses_its_ledger() -> TestResult {
    let (book, lost) = book_drain(DecoyBook::default(), None, &[], 0);
    assert_eq!((book, lost), (DecoyBook::default(), Vec::new()));
    let hits = vec![DecoyHit { key: key_of(0), hits: 1 }];
    let (held, _) = book_drain(DecoyBook::default(), Some(&hits), &[], 0);
    assert!(held.ledgers.contains_key(&key_of(0)));
    let (gone, _) = book_drain(held, Some(&Vec::new()), &[], 1);
    assert!(gone.ledgers.is_empty());
    Ok(())
}


#[test]
fn a_shortfall_that_persists_over_two_settles_is_lost_with_its_key_and_never_twice() -> TestResult {
    let key = key_of(THIRD_INDEX);
    let hits = vec![DecoyHit { key, hits: TEN_HITS }];
    let delivered: Vec<FileRecord> = (0..FOUR).map(|_| record_of(key, true)).collect();
    let (first, none) = book_drain(DecoyBook::default(), Some(&hits), &delivered, 0);
    assert!(none.is_empty());
    let (waiting, still_none) = book_drain(first, Some(&hits), &[], DECOY_REFRESH_SECONDS - 1);
    assert!(still_none.is_empty());
    let (second, lost) = book_drain(waiting, Some(&hits), &[], DECOY_REFRESH_SECONDS);
    assert_eq!(lost, [(key, SIX)]);
    let (_, never_twice) = book_drain(second, Some(&hits), &[], DECOY_REFRESH_SECONDS * TWO_INTERVALS);
    assert!(never_twice.is_empty());
    Ok(())
}


#[test]
fn a_non_decoy_record_counts_for_nothing_and_a_decoy_out_of_the_settings_has_no_index() -> TestResult {
    let key = key_of(0);
    let hits = vec![DecoyHit { key, hits: TWO }];
    let ordinary = [record_of(key, false), record_of(twin_key(), true)];
    let (first, _) = book_drain(DecoyBook::default(), Some(&hits), &ordinary, 0);
    let (_, lost) = book_drain(first, Some(&hits), &[], DECOY_REFRESH_SECONDS);
    assert_eq!(lost, [(key, TWO)]);
    assert_eq!(lost_text(None, TWO), "decoy no longer in the settings opened 2 times, records lost");
    assert_eq!(lost_text(Some(THIRD_INDEX), 1), "decoy index 2 opened 1 times, records lost");
    assert_eq!(decoy_key(DEVICE, 1), [DEVICE, 1, 0, 0]);
    Ok(())
}


#[test]
fn a_list_that_stops_being_refused_is_counted_once_and_warns_nothing_more() -> TestResult {
    let env = environment(&["bad", "/a"]);
    let logs = captured_logs(|| {
        let (source, _) = refresh(DecoySource::default(), &env, 0);
        env.settings.store(Arc::new(ExecProbeSettings {
            enabled: true,
            decoys: vec!["/a".to_owned()],
        }));
        let (cleared, wanted) = refresh(source, &env, 1);
        assert_eq!(wanted, Some(vec![key_of(0)]));
        assert!(cleared.refusals.is_empty());
    })?;
    assert_eq!(counts(&env), (TWO, 1, 0));
    assert_eq!(logs.matches("decoy entries skipped").count(), 1, "{logs}");
    Ok(())
}


#[test]
fn a_held_decoy_keeps_its_key_through_a_transient_refusal_counted_and_warned_by_index_and_word() -> TestResult {
    let env = environment(&["/a", "/b"]);
    let (source, _) = refresh(DecoySource::default(), &env, 0);
    env.settings.store(Arc::new(ExecProbeSettings {
        enabled: true,
        decoys: vec!["blind-first".to_owned(), "blind-second".to_owned()],
    }));
    let logs = captured_logs(|| {
        let (kept, wanted) = refresh(source, &env, 1);
        assert_eq!(wanted, Some(vec![key_of(0), key_of(1)]));
        assert_eq!(kept.kept, [(0, "mount_info"), (1, "mount_info")]);
        assert_eq!(kept.keys, [key_of(0), key_of(1)]);
        let (held_on, quiet) = refresh(kept, &env, TWO);
        assert_eq!(quiet, None);
        env.settings.store(Arc::new(ExecProbeSettings {
            enabled: true,
            decoys: vec!["/a".to_owned(), "/b".to_owned()],
        }));
        let (cleared, wanted_again) = refresh(held_on, &env, THREE_SECONDS);
        assert_eq!(wanted_again, Some(vec![key_of(0), key_of(1)]));
        assert!(cleared.kept.is_empty());
    })?;
    assert_eq!(env.counts.kept.load(Ordering::Relaxed), TWO);
    assert_eq!(env.counts.refused.load(Ordering::Relaxed), 0);
    assert_eq!(logs.matches("decoy keys kept").count(), 1, "{logs}");
    assert!(logs.contains("0:mount_info 1:mount_info") && !logs.contains("blind"), "{logs}");
    Ok(())
}


#[test]
fn a_transient_refusal_of_a_decoy_not_held_is_a_plain_refusal_and_the_key_is_not_invented() -> TestResult {
    let env = environment(&["blind-new"]);
    let (source, wanted) = refresh(DecoySource::default(), &env, 0);
    assert_eq!(wanted, Some(Vec::new()));
    assert_eq!(source.refusals, [(0, "mount_info")]);
    assert!(source.kept.is_empty());
    Ok(())
}


#[test]
fn the_decoy_removed_from_the_settings_loses_its_key_even_when_the_others_are_blinded() -> TestResult {
    let env = environment(&["/a", "/b"]);
    let (source, _) = refresh(DecoySource::default(), &env, 0);
    env.settings.store(Arc::new(ExecProbeSettings {
        enabled: true,
        decoys: vec!["blind-first".to_owned()],
    }));
    let (_, wanted) = refresh(source, &env, 1);
    assert_eq!(wanted, Some(vec![key_of(0)]));
    Ok(())
}


#[test]
fn skipped_foreign_mountinfo_lines_are_counted_and_warned_with_the_number_only() -> TestResult {
    let env = environment(&["lines"]);
    let logs = captured_logs(|| {
        refresh(DecoySource::default(), &env, 0);
    })?;
    assert_eq!(env.counts.skipped_lines.load(Ordering::Relaxed), THREE as u64);
    assert!(logs.contains("foreign mountinfo lines over the cap skipped"), "{logs}");
    Ok(())
}


#[test]
fn owed_losses_add_up_by_decoy_and_those_out_of_the_settings_share_one_count() -> TestResult {
    let index: Vec<(usize, DecoyKey)> = (0..MAX_DECOYS).map(|position| (position, key_of(position))).collect();
    let lost: Vec<(DecoyKey, u64)> = index.iter().map(|(_, key)| (*key, TWO)).collect();
    let full = owe(owe(DecoyOwed::default(), &lost, &index), &lost, &index);
    assert_eq!(full.by_key.len(), MAX_DECOYS);
    assert!(full.by_key.values().all(|count| *count == TWO + TWO));
    let next: Vec<(usize, DecoyKey)> = (1..MAX_DECOYS + THREE).map(|position| (MAX_DECOYS - 1, key_of(position))).collect();
    let moved = owe(full.clone(), &[(key_of(MAX_DECOYS), TWO)], &next);
    assert_eq!((moved.by_key.len(), moved.gone), (MAX_DECOYS, TWO + TWO));
    let emptied = owe(moved, &[], &[]);
    let all = u64::try_from(MAX_DECOYS)? * (TWO + TWO) + TWO;
    assert_eq!((emptied.by_key.len(), emptied.gone), (0, all));
    assert_eq!(owed_texts(&emptied, &index), [lost_text(None, all)]);
    let texts = owed_texts(&full, &index);
    assert_eq!(texts.len(), MAX_DECOYS);
    assert_eq!(texts.get(SECOND_INDEX), Some(&lost_text(Some(SECOND_INDEX), TWO + TWO)));
    assert_eq!(owed_texts(&DecoyOwed::default(), &index), Vec::<String>::new());
    Ok(())
}
