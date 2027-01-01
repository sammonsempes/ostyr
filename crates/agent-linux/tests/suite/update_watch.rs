use crate::support::{lines, scoped_logging, wait_for_update_lock};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::{EndHandles, EndReason, StateDir, HEALTH_DEADLINE_SECONDS, MAX_PENDING_STARTS, RESTART_MARGIN_SECONDS};
use agent_linux::stop::end_reason_of;
use agent_linux::update_confirm::{
    confirm, finish, run_verdict, settle_start, settle_verdict, settle_with_lock, settled_line, start_verdict, wait_healthy, Settled, StartOutcome,
    Verdict, WatchEnv, STATE_CONFIRMED, STATE_ROLLBACK_FAILED, STATE_ROLLBACK_IMPOSSIBLE, STATE_ROLLED_BACK,
};
use agent_linux::update_install::{render_pending, take_update_lock, PendingMarker};
use agent_linux::update_rollback::{RollbackReason, REASON_AGE, REASON_STARTS, REASON_VERSION_MISMATCH, REASON_WATCHDOG};
use agent_linux::update_stage::{open_sub, HIGHEST_FILE, PENDING_FILE, ROLLED_BACK_FILE, UPDATE_DIR};
use agent_linux::update_swap::{production_hooks, EXE_NAME, PREVIOUS_NAME};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Notify;


const NEW: &[u8] = b"the-new-and-unhealthy-binary";


const PREVIOUS: &[u8] = b"the-previous-binary";


const VERSION: &str = "0.2.0";


const CREATED: u64 = 1_700_000_000;


const PRIVATE: u32 = 0o700;


const WINDOW: u64 = HEALTH_DEADLINE_SECONDS + RESTART_MARGIN_SECONDS;


const HANG_GUARD: Duration = Duration::from_secs(60);


const QUIET_STATES: usize = 4;


const TIMESTAMP: &str = "2026-12-14T00:00:00Z";


const ENVELOPE_LIMIT: usize = 1_048_576;


struct Rig {
    dir: TempDir,
    root: PathBuf,
    state: Arc<StateDir>,
    update: StateDir,
    marker: PendingMarker,
    healthy: Notify,
    end: EndHandles,
}


fn sha_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("usr/local/bin"))?;
    fs::create_dir_all(root.join("usr/local/lib/ostyr"))?;
    fs::write(root.join("usr/local/bin").join(EXE_NAME), NEW)?;
    fs::write(root.join("usr/local/lib/ostyr").join(PREVIOUS_NAME), PREVIOUS)?;
    fs::create_dir(dir.path().join(UPDATE_DIR))?;
    fs::set_permissions(dir.path().join(UPDATE_DIR), fs::Permissions::from_mode(PRIVATE))?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let update = open_sub(&state, UPDATE_DIR)?;
    let marker = PendingMarker {
        version: VERSION.to_owned(),
        previous_sha256: sha_hex(PREVIOUS),
        new_sha256: sha_hex(NEW),
        starts: 1,
        created: CREATED,
        prior_highest: Some("0.1.0".to_owned()),
    };
    fs::write(dir.path().join(UPDATE_DIR).join(PENDING_FILE), render_pending(&marker))?;
    fs::write(dir.path().join(UPDATE_DIR).join(HIGHEST_FILE), format!("{VERSION}\n"))?;
    let end = EndHandles {
        reason: Arc::new(Mutex::new(EndReason::None)),
        requested: Arc::new(Notify::new()),
    };
    Ok(Rig {
        dir,
        root,
        state: Arc::new(state),
        update,
        marker,
        healthy: Notify::new(),
        end,
    })
}


fn env<'a>(
    rig: &'a Rig,
    deadline: Duration,
    now: fn() -> u64,
    spawn: agent_channel::types::SpawnFn,
) -> Result<WatchEnv<'a>, Box<dyn std::error::Error>> {
    Ok(WatchEnv {
        state: Arc::new(StateDir {
            handle: rig.state.handle.try_clone()?,
        }),
        root: rig.root.clone(),
        hooks: production_hooks(),
        spool: rig.dir.path().join("spool"),
        lock: Arc::default(),
        healthy: &rig.healthy,
        deadline,
        now,
        version: VERSION,
        end: rig.end.clone(),
        spawn,
    })
}


fn just_after_the_install() -> u64 {
    CREATED + 1
}


fn long_after_the_install() -> u64 {
    CREATED + WINDOW + 1
}


fn before_the_install() -> u64 {
    CREATED - 1
}


fn marker_text(rig: &Rig) -> Option<String> {
    fs::read_to_string(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE)).ok()
}


fn spooled(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let spool = rig.dir.path().join("spool");
    if spool.exists() {
        lines(&spool)
    } else {
        Ok(Vec::new())
    }
}


fn at(marker: &PendingMarker, starts: u32) -> PendingMarker {
    PendingMarker { starts, ..marker.clone() }
}


#[test]
fn every_start_time_trigger_has_its_own_reason_and_the_boundaries_hold() -> TestResult {
    let rig = rig()?;
    let marker = &rig.marker;
    let judged_at = |judged: &PendingMarker, now, version| start_verdict(judged, now, None, version);
    let crashes = |booted| Some(RollbackReason::Starts { booted });
    assert_eq!(judged_at(marker, CREATED, VERSION), None);
    assert_eq!(judged_at(marker, CREATED + WINDOW, VERSION), None);
    assert_eq!(judged_at(marker, CREATED + WINDOW + 1, VERSION), Some(RollbackReason::Age));
    assert_eq!(judged_at(marker, before_the_install(), VERSION), None);
    assert_eq!(judged_at(&at(marker, MAX_PENDING_STARTS - 1), CREATED, VERSION), None);
    assert_eq!(judged_at(&at(marker, MAX_PENDING_STARTS), CREATED, VERSION), crashes(false));
    assert_eq!(judged_at(&at(marker, u32::MAX), CREATED, VERSION), crashes(false));
    assert_eq!(judged_at(marker, CREATED, "0.2.1"), Some(RollbackReason::VersionMismatch));
    let capped = at(marker, MAX_PENDING_STARTS);
    let late = CREATED + WINDOW + 1;
    assert_eq!(start_verdict(&capped, late, Some(1), VERSION), crashes(true));
    assert_eq!(start_verdict(&capped, late, Some(WINDOW + 1), VERSION), crashes(false));
    assert_eq!(start_verdict(&capped, late, Some(1), "0.9.9"), Some(RollbackReason::VersionMismatch));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_watchdog_confirms_on_the_signal_and_rolls_back_when_the_clock_runs_out_first() -> TestResult {
    let signalled = Notify::new();
    signalled.notify_one();
    assert_eq!(
        wait_healthy(&signalled, Duration::from_secs(HEALTH_DEADLINE_SECONDS)).await,
        Verdict::Confirm
    );
    let silent = Notify::new();
    assert_eq!(
        wait_healthy(&silent, Duration::from_secs(HEALTH_DEADLINE_SECONDS)).await,
        Verdict::Rollback(RollbackReason::Watchdog)
    );
    Ok(())
}


#[test]
fn a_confirmation_removes_the_marker_keeps_highest_and_a_held_lock_is_corrupt_by_word() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let hooks = production_hooks();
    let held = take_update_lock(&rig.update)?;
    assert_eq!(confirm(&hooks, &rig.update, &rig.marker), Settled::Corrupt("busy"));
    assert!(marker_text(&rig).is_some());
    drop(held);
    wait_for_update_lock(&rig.update)?;
    assert_eq!(confirm(&hooks, &rig.update, &rig.marker), Settled::Confirmed(VERSION.to_owned()));
    assert_eq!(marker_text(&rig), None);
    assert_eq!(
        fs::read_to_string(rig.dir.path().join(UPDATE_DIR).join(HIGHEST_FILE))?,
        format!("{VERSION}\n")
    );
    assert_eq!(fs::read(rig.root.join("usr/local/bin").join(EXE_NAME))?, NEW);
    Ok(())
}


#[test]
fn a_settled_rollback_names_what_happened_on_disk() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let restored = rig()?;
    let settled = settle_verdict(
        &hooks,
        &restored.root,
        &restored.update,
        &restored.marker,
        Verdict::Rollback(RollbackReason::Starts { booted: false }),
    );
    assert_eq!(
        settled,
        Settled::RolledBack {
            version: VERSION.to_owned(),
            reason: REASON_STARTS
        }
    );
    assert_eq!(fs::read(restored.root.join("usr/local/bin").join(EXE_NAME))?, PREVIOUS);
    assert!(fs::read_to_string(restored.dir.path().join(UPDATE_DIR).join(ROLLED_BACK_FILE))?.contains(VERSION));
    let bare = rig()?;
    fs::remove_file(bare.root.join("usr/local/lib/ostyr").join(PREVIOUS_NAME))?;
    assert_eq!(
        settle_verdict(
            &hooks,
            &bare.root,
            &bare.update,
            &bare.marker,
            Verdict::Rollback(RollbackReason::Watchdog)
        ),
        Settled::Impossible {
            version: VERSION.to_owned(),
            reason: REASON_WATCHDOG,
            word: "no_previous"
        }
    );
    assert_eq!(marker_text(&bare), None);
    let homeless = rig()?;
    assert_eq!(
        settle_verdict(
            &hooks,
            &homeless.dir.path().join("elsewhere"),
            &homeless.update,
            &homeless.marker,
            Verdict::Rollback(RollbackReason::Age)
        ),
        Settled::Failed {
            version: VERSION.to_owned(),
            reason: REASON_AGE,
            word: "unexpected_location"
        }
    );
    assert!(marker_text(&homeless).is_some());
    let confirmed = rig()?;
    assert_eq!(
        settle_verdict(&hooks, &confirmed.root, &confirmed.update, &confirmed.marker, Verdict::Confirm),
        Settled::Confirmed(VERSION.to_owned())
    );
    Ok(())
}


#[test]
fn every_settled_line_is_a_valid_event_with_its_state_and_closed_words() -> TestResult {
    let confirmed = settled_line(&Settled::Confirmed(VERSION.to_owned()), TIMESTAMP);
    let corrupt = settled_line(&Settled::Corrupt("busy"), TIMESTAMP);
    let rolled = settled_line(
        &Settled::RolledBack {
            version: VERSION.to_owned(),
            reason: REASON_WATCHDOG,
        },
        TIMESTAMP,
    );
    let impossible = settled_line(
        &Settled::Impossible {
            version: VERSION.to_owned(),
            reason: REASON_AGE,
            word: "no_previous",
        },
        TIMESTAMP,
    );
    let failed = settled_line(
        &Settled::Failed {
            version: VERSION.to_owned(),
            reason: REASON_STARTS,
            word: "permission",
        },
        TIMESTAMP,
    );
    [
        (&confirmed, STATE_CONFIRMED, VERSION),
        (&corrupt, "update_state_corrupt", "busy"),
        (&rolled, STATE_ROLLED_BACK, REASON_WATCHDOG),
        (&impossible, STATE_ROLLBACK_IMPOSSIBLE, "no_previous"),
        (&failed, STATE_ROLLBACK_FAILED, "permission"),
    ]
    .iter()
    .try_for_each(|(line, state, detail)| {
        assert!(line.contains(state) && line.contains(detail), "{line}");
        siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).map(|_checked| ())
    })?;
    Ok(())
}


#[test]
fn only_a_finished_rollback_ends_the_agent_and_every_settled_state_is_spooled() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let watch = env(&rig, Duration::ZERO, just_after_the_install, spawn_named)?;
    [
        Settled::Confirmed(VERSION.to_owned()),
        Settled::Corrupt("busy"),
        Settled::Impossible {
            version: VERSION.to_owned(),
            reason: REASON_AGE,
            word: "no_previous",
        },
        Settled::Failed {
            version: VERSION.to_owned(),
            reason: REASON_AGE,
            word: "permission",
        },
    ]
    .iter()
    .for_each(|settled| finish(&watch, settled));
    assert_eq!(end_reason_of(&rig.end.reason), EndReason::None);
    assert_eq!(spooled(&rig)?.len(), QUIET_STATES);
    finish(
        &watch,
        &Settled::RolledBack {
            version: VERSION.to_owned(),
            reason: REASON_STARTS,
        },
    );
    assert_eq!(end_reason_of(&rig.end.reason), EndReason::Update);
    assert_eq!(spooled(&rig)?.len(), QUIET_STATES + 1);
    Ok(())
}


async fn rolled_back_at_start(rig: &Rig, now: fn() -> u64, marker: PendingMarker, reason: &str) -> TestResult {
    let watch = env(rig, Duration::from_secs(HEALTH_DEADLINE_SECONDS), now, spawn_named)?;
    tokio::time::timeout(HANG_GUARD, settle_start(&watch, &StartOutcome::Pending(marker), None, None)).await?;
    assert_eq!(fs::read(rig.root.join("usr/local/bin").join(EXE_NAME))?, PREVIOUS);
    assert_eq!(marker_text(rig), None);
    assert_eq!(end_reason_of(&rig.end.reason), EndReason::Update);
    assert!(spooled(rig)?.iter().any(|line| line.contains(STATE_ROLLED_BACK) && line.contains(reason)));
    Ok(())
}


#[tokio::test]
async fn a_pending_install_with_a_start_time_reason_rolls_back_at_once_and_ends_the_agent() -> TestResult {
    let _logging = scoped_logging();
    let by_starts = rig()?;
    let capped = at(&by_starts.marker, MAX_PENDING_STARTS);
    rolled_back_at_start(&by_starts, just_after_the_install, capped, REASON_STARTS).await?;
    let by_age = rig()?;
    let old = by_age.marker.clone();
    rolled_back_at_start(&by_age, long_after_the_install, old, REASON_AGE).await
}


#[tokio::test]
async fn a_version_that_is_not_the_markers_rolls_back_even_when_the_heartbeat_was_answered() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    rig.healthy.notify_one();
    let watch = WatchEnv {
        version: "0.2.1",
        ..env(&rig, Duration::from_secs(HEALTH_DEADLINE_SECONDS), just_after_the_install, spawn_named)?
    };
    tokio::time::timeout(HANG_GUARD, settle_start(&watch, &StartOutcome::Pending(rig.marker.clone()), None, None)).await?;
    assert_eq!(fs::read(rig.root.join("usr/local/bin").join(EXE_NAME))?, PREVIOUS);
    assert!(spooled(&rig)?.iter().any(|line| line.contains(REASON_VERSION_MISMATCH)));
    assert_eq!(end_reason_of(&rig.end.reason), EndReason::Update);
    Ok(())
}


#[tokio::test]
async fn an_answered_heartbeat_confirms_and_a_silent_channel_rolls_back_at_the_deadline() -> TestResult {
    let _logging = scoped_logging();
    let healthy = rig()?;
    healthy.healthy.notify_one();
    let watch = env(
        &healthy,
        Duration::from_secs(HEALTH_DEADLINE_SECONDS),
        just_after_the_install,
        spawn_named,
    )?;
    tokio::time::timeout(
        HANG_GUARD,
        settle_start(&watch, &StartOutcome::Pending(healthy.marker.clone()), None, None),
    )
    .await?;
    assert_eq!(marker_text(&healthy), None);
    assert_eq!(fs::read(healthy.root.join("usr/local/bin").join(EXE_NAME))?, NEW);
    assert_eq!(
        fs::read_to_string(healthy.dir.path().join(UPDATE_DIR).join(HIGHEST_FILE))?,
        format!("{VERSION}\n")
    );
    assert_eq!(end_reason_of(&healthy.end.reason), EndReason::None);
    assert!(spooled(&healthy)?.iter().any(|line| line.contains(STATE_CONFIRMED)));
    let silent = rig()?;
    let expired = env(&silent, Duration::ZERO, just_after_the_install, spawn_named)?;
    tokio::time::timeout(
        HANG_GUARD,
        settle_start(&expired, &StartOutcome::Pending(silent.marker.clone()), None, None),
    )
    .await?;
    assert_eq!(fs::read(silent.root.join("usr/local/bin").join(EXE_NAME))?, PREVIOUS);
    assert!(spooled(&silent)?.iter().any(|line| line.contains(REASON_WATCHDOG)));
    assert_eq!(end_reason_of(&silent.end.reason), EndReason::Update);
    Ok(())
}


#[tokio::test]
async fn an_outcome_without_a_pending_install_never_waits_and_never_writes() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let watch = env(&rig, Duration::from_secs(HEALTH_DEADLINE_SECONDS), just_after_the_install, spawn_named)?;
    for outcome in [
        StartOutcome::NoUpdate,
        StartOutcome::Busy,
        StartOutcome::Corrupt("state_unreadable"),
        StartOutcome::Aborted(rig.marker.clone()),
    ] {
        tokio::time::timeout(HANG_GUARD, settle_start(&watch, &outcome, None, None)).await?;
    }
    assert!(marker_text(&rig).is_some());
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_verdict_whose_thread_cannot_start_is_logged_and_changes_nothing() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let watch = env(&rig, Duration::ZERO, just_after_the_install, crate::spawn::refuse)?;
    run_verdict(&watch, &rig.marker, Verdict::Rollback(RollbackReason::Watchdog), None).await;
    assert_eq!(fs::read(rig.root.join("usr/local/bin").join(EXE_NAME))?, NEW);
    assert!(marker_text(&rig).is_some());
    assert!(spooled(&rig)?.is_empty());
    assert_eq!(end_reason_of(&rig.end.reason), EndReason::None);
    Ok(())
}


#[tokio::test]
async fn a_state_directory_without_an_update_directory_settles_as_corrupt_by_word() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    fs::remove_dir_all(rig.dir.path().join(UPDATE_DIR))?;
    let watch = env(&rig, Duration::ZERO, just_after_the_install, spawn_named)?;
    run_verdict(&watch, &rig.marker, Verdict::Confirm, None).await;
    assert!(spooled(&rig)?
        .iter()
        .any(|line| line.contains("update_state_corrupt") && line.contains("state_unreadable")));
    assert_eq!(end_reason_of(&rig.end.reason), EndReason::None);
    Ok(())
}


#[test]
fn a_start_lock_kept_by_the_settlement_survives_a_child_that_inherited_it_while_a_fresh_open_is_busy() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rolled = rig()?;
    let held = take_update_lock(&rolled.update)?;
    let inherited = held.try_clone()?;
    assert_eq!(take_update_lock(&rolled.update).err(), Some("busy"));
    let settled = settle_with_lock(
        &hooks,
        &rolled.root,
        &rolled.update,
        &rolled.marker,
        Verdict::Rollback(RollbackReason::Starts { booted: false }),
        Some(held),
    );
    assert_eq!(
        settled,
        Settled::RolledBack {
            version: VERSION.to_owned(),
            reason: REASON_STARTS
        }
    );
    assert_eq!(fs::read(rolled.root.join("usr/local/bin").join(EXE_NAME))?, PREVIOUS);
    drop(inherited);
    let confirmed = rig()?;
    let kept = take_update_lock(&confirmed.update)?;
    let inherited_again = kept.try_clone()?;
    assert_eq!(
        settle_with_lock(
            &hooks,
            &confirmed.root,
            &confirmed.update,
            &confirmed.marker,
            Verdict::Confirm,
            Some(kept)
        ),
        Settled::Confirmed(VERSION.to_owned())
    );
    drop(inherited_again);
    Ok(())
}


#[tokio::test]
async fn the_settlement_started_with_the_kept_start_lock_rolls_back_and_ends_the_agent_though_a_child_holds_it() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let held = take_update_lock(&rig.update)?;
    let inherited = held.try_clone()?;
    let watch = env(&rig, Duration::ZERO, just_after_the_install, spawn_named)?;
    tokio::time::timeout(
        HANG_GUARD,
        settle_start(&watch, &StartOutcome::Pending(rig.marker.clone()), Some(held), None),
    )
    .await?;
    assert!(spooled(&rig)?.iter().any(|line| line.contains(STATE_ROLLED_BACK)));
    assert_eq!(end_reason_of(&rig.end.reason), EndReason::Update);
    drop(inherited);
    Ok(())
}
