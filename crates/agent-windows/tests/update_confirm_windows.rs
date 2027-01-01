#![cfg(windows)]


#[path = "common/types.rs"]
mod types;


use agent_windows::envelope::OwnLine;
use agent_windows::install::hex_text;
use agent_windows::update_confirm::{gate_image, reap_failed, ConfirmOps, Gate, FAILED_FILE, PRODUCTION_CONFIRM};
use agent_windows::update_install::{open_held, read_pending, render_pending, HeldImage, PendingMarker, PREVIOUS_FILE};
use agent_windows::update_swap::{production_swap, SwapEnv, PROGRAM_FILE};
use serde_json::{Map, Value};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use sys_windows::service_native::create_protected_directory;
use sys_windows::service_plan::executable_digest;
use types::TestResult;


const ICACLS_HOST: &str = "icacls";


const ADMINISTRATORS_OWNER: &str = "*S-1-5-32-544";


const USERS_OWNER: &str = "*S-1-5-32-545";


const REFUSED: &str = "state_unreadable";


const SCRATCH: &str = "C:\\ProgramData\\Ostyr-W13B4A";


const NEW_BYTES: &[u8] = b"the new image";


const OLD_BYTES: &[u8] = b"the previous image";


const CREATED: u64 = 1_700_000_000;


const SECOND_START: u32 = 2;


struct Scratch;


impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(SCRATCH) {
            tracing::warn!(%error, "scratch cleanup failed");
        }
    }
}


fn set_owner(file: &Path, owner: &str) -> TestResult {
    let status = Command::new(ICACLS_HOST).arg(file).args(["/setowner", owner]).status()?;
    assert!(status.success(), "icacls /setowner {owner} {file:?} failed: {status}");
    Ok(())
}


fn digest(bytes: &[u8]) -> String {
    hex_text(&executable_digest(bytes))
}


fn swap_here(image: Arc<HeldImage>) -> SwapEnv {
    let program_path = image.path.clone();
    let program_dir = program_path.parent().map_or_else(Default::default, Path::to_path_buf);
    SwapEnv {
        program_dir,
        program_path,
        ..production_swap(image)
    }
}


fn soon() -> u64 {
    CREATED + 1
}


fn up_all_along() -> u64 {
    CREATED
}


#[test]
fn the_production_uptime_is_the_time_since_the_boot_of_windows() -> TestResult {
    assert!(std::ptr::fn_addr_eq(
        PRODUCTION_CONFIRM.uptime,
        sys_windows::host_metrics_native::uptime_milliseconds as fn() -> u64
    ));
    Ok(())
}


fn marker(starts: u32) -> PendingMarker {
    PendingMarker {
        version: "0.2.0".to_owned(),
        previous_sha256: digest(OLD_BYTES),
        new_sha256: digest(NEW_BYTES),
        starts,
        created: CREATED,
        prior_highest: Some("0.1.5".to_owned()),
    }
}


#[test]
fn the_real_calls_count_two_starts_then_roll_back_the_third_by_two_renames_in_a_judged_directory() -> TestResult {
    assert!(
        fs::symlink_metadata(SCRATCH).is_err(),
        "an entry exists at the scratch directory, run on a scratch machine"
    );
    let scratch = Scratch;
    create_protected_directory(Path::new(SCRATCH))?;
    let program = Path::new(SCRATCH).join("program");
    let update = Path::new(SCRATCH).join("state").join("update");
    create_protected_directory(&program)?;
    create_protected_directory(&Path::new(SCRATCH).join("state"))?;
    create_protected_directory(&update)?;
    let exe = program.join(PROGRAM_FILE);
    fs::write(&exe, NEW_BYTES)?;
    fs::write(program.join(PREVIOUS_FILE), OLD_BYTES)?;
    fs::write(update.join("pending"), render_pending(&marker(0)))?;
    fs::write(update.join("highest"), "0.2.0\n")?;
    [exe.clone(), program.join(PREVIOUS_FILE), update.join("pending"), update.join("highest")]
        .iter()
        .try_for_each(|file| set_owner(file, ADMINISTRATORS_OWNER))?;
    let program_text: &'static str = Box::leak(exe.to_string_lossy().into_owned().into_boxed_str());
    let ops = ConfirmOps {
        swap: swap_here,
        now: soon,
        uptime: up_all_along,
        program: program_text,
        ..PRODUCTION_CONFIRM
    };
    let mut lines = Vec::new();
    let mut spool = |kind: OwnLine, fields: Map<String, Value>| -> io::Result<bool> {
        lines.push((kind, fields));
        Ok(true)
    };
    let held = |path: &Path| -> Result<HeldImage, Box<dyn std::error::Error>> {
        Ok(HeldImage {
            path: path.to_path_buf(),
            file: open_held(path)?,
        })
    };
    assert_eq!(gate_image(&ops, &Path::new(SCRATCH).join("state"), held(&exe)?, &mut spool), Gate::Go);
    let pending = update.join("pending");
    set_owner(&pending, USERS_OWNER)?;
    assert_eq!(read_pending(ops.open, &update), Err(REFUSED));
    set_owner(&pending, ADMINISTRATORS_OWNER)?;
    assert_eq!(read_pending(ops.open, &update)?.map(|found| found.starts), Some(1));
    fs::write(&pending, render_pending(&marker(SECOND_START)))?;
    let image = held(&exe)?;
    assert_eq!(gate_image(&ops, &Path::new(SCRATCH).join("state"), image, &mut spool), Gate::Restart);
    assert_eq!(fs::read(&exe)?, OLD_BYTES);
    assert!(!pending.exists());
    assert_eq!(fs::read_to_string(update.join("highest"))?, "0.1.5\n");
    assert_eq!(fs::read_to_string(update.join("rolled_back"))?, "0.2.0\n");
    assert_eq!(fs::read(program.join(FAILED_FILE))?, NEW_BYTES);
    assert_eq!(reap_failed(program_text), 1);
    assert!(!program.join(FAILED_FILE).exists());
    drop(scratch);
    Ok(())
}
