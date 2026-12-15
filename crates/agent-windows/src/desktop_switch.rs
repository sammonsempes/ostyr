//! The operator's off button for remote desktop: `desktop.yaml` in the state directory, judged and read fresh per order.

use crate::agent_file::platform_openers;
use crate::desktop_handoff::variant_name;
use crate::model::{DESKTOP_SWITCH_NAME, MAX_SWITCH_BYTES, SWITCH_DISABLED_BYTES, SWITCH_ENABLED_BYTES, WORD_DISABLED, WORD_SWITCH_REFUSED};
use crate::types::OpenFn;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use sys_windows::types::DirAclError;
use tracing::warn;


/// What the switch file says: `Refused` is a file that failed its judge or its read, `Disabled` an absent file or any other text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchVerdict {
    Enabled,
    Disabled,
    Refused,
}


pub fn switch_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DESKTOP_SWITCH_NAME)
}


/// The audit word of a verdict that refuses the order, `None` for `Enabled`.
pub fn switch_word(verdict: SwitchVerdict) -> Option<&'static str> {
    match verdict {
        SwitchVerdict::Enabled => None,
        SwitchVerdict::Disabled => Some(WORD_DISABLED),
        SwitchVerdict::Refused => Some(WORD_SWITCH_REFUSED),
    }
}


/// The production read: the platform's trusted (judged) open on Windows, the one `RD4D` calls per order.
pub fn read_switch_judged(state_dir: &Path) -> SwitchVerdict {
    read_switch(state_dir, platform_openers().trusted)
}


/// Reads the switch through the judged open, once, from the returned handle; never cached, so turning it off applies to the next order.
pub fn read_switch(state_dir: &Path, open: OpenFn) -> SwitchVerdict {
    match open(&switch_path(state_dir)) {
        Ok(mut handle) => read_handle(&mut handle),
        Err(DirAclError::FileOpen {
            kind: ErrorKind::NotFound, ..
        }) => SwitchVerdict::Disabled,
        Err(error) => {
            let reason = variant_name(&error);
            warn!(reason, "desktop switch refused (switch_refused)");
            SwitchVerdict::Refused
        }
    }
}


/// At most `MAX_SWITCH_BYTES` plus one are read; the bytes are never logged.
pub fn read_handle(handle: &mut dyn Read) -> SwitchVerdict {
    let mut bytes = Vec::new();
    match Read::take(handle, MAX_SWITCH_BYTES + 1).read_to_end(&mut bytes) {
        Err(error) => {
            let kind = error.kind();
            warn!(?kind, "desktop switch unreadable (switch_refused)");
            SwitchVerdict::Refused
        }
        Ok(_) if bytes == SWITCH_ENABLED_BYTES => SwitchVerdict::Enabled,
        Ok(_) if bytes == SWITCH_DISABLED_BYTES => SwitchVerdict::Disabled,
        Ok(_) => {
            warn!("desktop switch is not exactly enabled true or false (disabled)");
            SwitchVerdict::Disabled
        }
    }
}
