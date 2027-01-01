//! The directory the service keeps its state in: created owner only, then judged on its handle (service uid, no group or other access).

use crate::error::StateDirError;
use crate::types::StateDir;
use std::path::Path;


pub const STATE_DIR_MODE: u32 = 0o700;


pub const GROUP_OTHER_BITS: u32 = 0o077;


pub const MODE_REFUSED: &str = "it is accessible to group or others";


/// Creates the directory (mode 0700, parents included), then opens it without following a link and refuses another owner or a group or other bit.
#[cfg(unix)]
pub fn open_state_dir(path: &Path) -> Result<StateDir, StateDirError> {
    use core_config::trusted_dir::open_trusted_dir;
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;
    DirBuilder::new()
        .recursive(true)
        .mode(STATE_DIR_MODE)
        .create(path)
        .map_err(StateDirError::Create)?;
    let handle = open_trusted_dir(path, rustix::process::geteuid().as_raw())?;
    let private = rustix::fs::fstat(&handle).is_ok_and(|stat| stat.st_mode & GROUP_OTHER_BITS == 0);
    if private {
        Ok(handle)
    } else {
        Err(StateDirError::Refused(MODE_REFUSED))
    }
}


#[cfg(not(unix))]
pub fn open_state_dir(path: &Path) -> Result<StateDir, StateDirError> {
    std::fs::create_dir_all(path).map_err(StateDirError::Create)?;
    Ok(path.to_path_buf())
}
