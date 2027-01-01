use crate::isolation_common as isolation;
use crate::rig::{order_for, pe_with, rig_good, stage_names, update_dir, Rig, NEWER, NOW, SEED};
use crate::types::{Start, TestResult};
use agent_windows::agent_file::open_plain;
use agent_windows::envelope::OwnLine;
use agent_windows::lock::open_lock_file;
use agent_windows::update_confirm::{
    gate_image, settle_verdict, watched_marker, ConfirmOps, Gate, RollbackReason, Verdict, BOOT_MARGIN_SECONDS, HEALTH_DEADLINE_SECONDS,
    MAX_PENDING_STARTS, RESTART_MARGIN_SECONDS, STATE_ROLLED_BACK,
};
use agent_windows::update_install::{open_held, HeldImage};
use agent_windows::update_stage::{
    check_version, stage_checked, StageEnv, UpdateOrder, HIGHEST_FILE, PENDING_FILE, ROLLED_BACK_FILE, WORD_NOT_NEWER, WORD_ROLLED_BACK,
};
use agent_windows::update_swap::{install_staged, Sinks, SwapEnv, PROGRAM_FILE};
use serde_json::{Map, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sys_windows::types::{ProtectedDir, UpdateFileError};
use tokio::runtime::Handle;


const NEW_PARTS: [u16; 4] = [0, 2, 0, 0];


const PRIOR: &str = "0.1.5";


const BELOW_PRIOR: &str = "0.1.4";


const MILLIS: u64 = 1_000;


const WAIT: u64 = 60;


const THREE_STARTS: usize = 3;


fn program_path(rig: &Rig) -> PathBuf {
    rig.root.path().join("program").join(PROGRAM_FILE)
}


fn soon() -> u64 {
    NOW + WAIT
}


fn past_the_window() -> u64 {
    NOW + HEALTH_DEADLINE_SECONDS + RESTART_MARGIN_SECONDS + 1
}


/// Up since long before the install.
fn up_all_along() -> u64 {
    soon() * MILLIS
}


/// The boot is one second past the margin, at `soon`.
fn booted_after_the_install() -> u64 {
    (WAIT - BOOT_MARGIN_SECONDS - 1) * MILLIS
}


fn no_image() -> io::Result<HeldImage> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn swap_of(image: Arc<HeldImage>) -> SwapEnv {
    let program = image.path.clone();
    SwapEnv {
        program_dir: program.parent().map_or_else(PathBuf::new, Path::to_path_buf),
        program_path: program,
        image,
        judge: judged,
        create: isolation::create_plain,
        rename: agent_windows::update_install::rename_in,
        free_bytes: agent_windows::update_swap::free_bytes,
        reopen_temp: open_held,
        identity: agent_windows::update_install::held_identity,
        reopen_program: open_held,
    }
}


fn judged(path: &Path) -> Result<ProtectedDir, UpdateFileError> {
    isolation::judge_plain(path)
}


/// The order through the stage and the swap, as the update thread runs them.
fn install(rig: &Rig, order: &UpdateOrder) -> Result<(), &'static str> {
    let (update, stage) = stage_checked(&rig.env, order, &Handle::current())?;
    install_staged(
        &rig.env,
        order,
        (&update, &stage),
        &Sinks {
            intent: &|| Ok(()),
            broken: &|| (),
        },
    )
}


fn started(rig: &Rig, start: Start) -> Result<(Gate, Vec<Value>), Box<dyn std::error::Error>> {
    let (now, uptime) = start;
    let program = program_path(rig);
    let ops = ConfirmOps {
        lock: open_lock_file,
        image: no_image,
        open: open_plain,
        protect: isolation::protect_plain,
        swap: swap_of,
        now,
        uptime,
        program: Box::leak(program.to_string_lossy().into_owned().into_boxed_str()),
    };
    let image = HeldImage {
        file: open_held(&program)?,
        path: program,
    };
    let mut states = Vec::new();
    let mut spool_line = |_kind: OwnLine, fields: Map<String, Value>| {
        states.push(Value::Object(fields));
        Ok(true)
    };
    let gate = gate_image(&ops, rig.root.path(), image, &mut spool_line);
    Ok((gate, states))
}


/// The installed image started until it is rolled back at the last of `starts`.
fn rolled_back_by(rig: &Rig, starts: &[Start]) -> TestResult {
    let (last, before) = starts.split_last().ok_or("no start")?;
    before.iter().try_for_each(|start| -> TestResult {
        assert_eq!(started(rig, *start)?.0, Gate::Go);
        Ok(())
    })?;
    let (gate, states) = started(rig, *last)?;
    assert_eq!(gate, Gate::Restart);
    let state = states
        .first()
        .and_then(|line| line.pointer("/agent/update/state"))
        .and_then(Value::as_str);
    assert_eq!(state, Some(STATE_ROLLED_BACK));
    assert_eq!(fs::read(program_path(rig))?, isolation::OLD_IMAGE);
    Ok(())
}


/// A site with a floor, the order installed once.
fn installed() -> Result<(Rig, UpdateOrder, Vec<u8>), Box<dyn std::error::Error>> {
    let content = pe_with(NEW_PARTS)?;
    let rig = rig_good(&content)?;
    fs::create_dir_all(update_dir(&rig))?;
    fs::write(update_dir(&rig).join(HIGHEST_FILE), format!("{PRIOR}\n"))?;
    let order = order_for(&content, NEWER, SEED)?;
    assert_eq!(install(&rig, &order), Ok(()));
    assert_eq!(fs::read(program_path(&rig))?, content);
    Ok((rig, order, content))
}


fn accepted_again(rig: &Rig, order: &UpdateOrder, content: &[u8]) -> TestResult {
    assert!(!update_dir(rig).join(ROLLED_BACK_FILE).exists());
    assert_eq!(install(rig, order), Ok(()));
    assert_eq!(fs::read(program_path(rig))?, content);
    assert!(update_dir(rig).join(PENDING_FILE).is_file());
    Ok(())
}


fn older_than_the_floor(env: &StageEnv, update: &Path) -> Result<(), &'static str> {
    let older = order_for(b"any", BELOW_PRIOR, SEED).map_err(|_error| "no order")?;
    check_version(env, &older, update)
}


#[tokio::test]
async fn a_pc_switched_off_past_the_window_takes_the_same_order_again_and_never_an_older_version() -> TestResult {
    let (rig, order, content) = installed()?;
    rolled_back_by(&rig, &[(past_the_window, booted_after_the_install)])?;
    assert_eq!(older_than_the_floor(&rig.env, &update_dir(&rig)), Err(WORD_NOT_NEWER));
    accepted_again(&rig, &order, &content)
}


#[tokio::test]
async fn a_pc_switched_off_twice_in_the_window_takes_the_same_order_again() -> TestResult {
    let (rig, order, content) = installed()?;
    let starts: [Start; THREE_STARTS] = [(soon, up_all_along), (soon, booted_after_the_install), (soon, booted_after_the_install)];
    assert_eq!(u32::try_from(starts.len())?, MAX_PENDING_STARTS);
    rolled_back_by(&rig, &starts)?;
    assert_eq!(older_than_the_floor(&rig.env, &update_dir(&rig)), Err(WORD_NOT_NEWER));
    accepted_again(&rig, &order, &content)
}


#[tokio::test]
async fn an_image_that_ends_three_times_without_a_boot_is_refused_for_ever() -> TestResult {
    let (rig, order, content) = installed()?;
    let starts: [Start; THREE_STARTS] = [(soon, up_all_along); THREE_STARTS];
    rolled_back_by(&rig, &starts)?;
    assert_eq!(fs::read_to_string(update_dir(&rig).join(ROLLED_BACK_FILE))?, format!("{NEWER}\n"));
    assert_eq!(install(&rig, &order), Err(WORD_ROLLED_BACK));
    assert_ne!(fs::read(program_path(&rig))?, content);
    assert!(stage_names(&rig).is_empty());
    Ok(())
}


/// The watch of the installed image, on its own environment as after the restart.
fn watched(rig: &Rig, reason: RollbackReason) -> TestResult {
    let program = program_path(rig);
    let mut running = isolation::stage_base(rig.root.path().join("other").as_path())?;
    running.state_dir = rig.root.path().to_path_buf();
    running.swap = swap_of(Arc::new(HeldImage {
        file: open_held(&program)?,
        path: program,
    }));
    let (held, marker) = watched_marker(&running).ok_or("no watch")?;
    let mut spool_line = |_kind: OwnLine, _fields: Map<String, Value>| Ok(true);
    assert_eq!(
        settle_verdict(&running, &held, &marker, Verdict::Rollback(reason), &mut spool_line),
        Gate::Restart
    );
    assert_eq!(fs::read(program_path(rig))?, isolation::OLD_IMAGE);
    Ok(())
}


#[tokio::test]
async fn a_pc_without_network_takes_the_same_order_again_and_an_image_of_another_version_does_not() -> TestResult {
    let (rig, order, content) = installed()?;
    watched(&rig, RollbackReason::Watchdog)?;
    assert_eq!(older_than_the_floor(&rig.env, &update_dir(&rig)), Err(WORD_NOT_NEWER));
    accepted_again(&rig, &order, &content)?;
    watched(&rig, RollbackReason::VersionMismatch)?;
    assert_eq!(install(&rig, &order), Err(WORD_ROLLED_BACK));
    Ok(())
}
