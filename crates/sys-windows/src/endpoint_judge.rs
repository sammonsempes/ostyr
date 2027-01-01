use crate::service_plan::check_image_field;
use crate::types::{Candidate, ImageKind, ProcessError, Tally};
use std::path::Path;


/// The most endpoint pids returned; one more is `TooManyEndpoints`, never a cut list.
pub const MAX_ENDPOINT_PIDS: usize = 256;


/// The most snapshot rows read in one walk; one more is `TooManyProcesses`, never a cut list.
pub const MAX_SNAPSHOT_ENTRIES: usize = 16_384;


/// The token user the endpoint runs as.
pub const SYSTEM_SID: &str = "S-1-5-18";


const SHORT_NAME_MARK: char = '~';


/// The pinned image path as text: an absolute local `X:\...` path, the same grammar as the installed executable's.
pub fn pinned_image(image: &Path) -> Result<String, ProcessError> {
    let text = image.to_string_lossy().into_owned();
    check_image_field("image", &text)?;
    Ok(text)
}


/// The file name of the pinned path (what the snapshot name is compared with, ASCII case-insensitively).
pub fn pinned_name(pinned: &str) -> &str {
    pinned.rsplit('\\').next().unwrap_or(pinned)
}


/// A snapshot row worth opening: its (untrusted) name is the pinned file name; nothing else is ever opened.
pub fn name_matches(snapshot_name: &str, pinned: &str) -> bool {
    snapshot_name.eq_ignore_ascii_case(pinned_name(pinned))
}


fn win32_form(image: &str) -> bool {
    check_image_field("image", image).is_ok() && !image.contains(SHORT_NAME_MARK)
}


/// An image path against the pinned one: only the Win32 drive form compares (a device path, `\\?\` form or an 8.3 name is `Unusable`), ASCII case-insensitively.
pub fn judge_image(image: Option<&str>, pinned: &str) -> ImageKind {
    match image {
        Some(path) if win32_form(path) => {
            if path.eq_ignore_ascii_case(pinned) {
                ImageKind::Pinned
            } else {
                ImageKind::Other
            }
        }
        Some(_) | None => ImageKind::Unusable,
    }
}


/// The verdict on one process: the token user is read (through `user`) only for the pinned image and must be SYSTEM.
pub fn decide(kind: ImageKind, user: &dyn Fn() -> Option<String>) -> Candidate {
    match kind {
        ImageKind::Pinned => {
            if user().as_deref() == Some(SYSTEM_SID) {
                Candidate::Endpoint
            } else {
                Candidate::Skipped
            }
        }
        ImageKind::Other => Candidate::NotEndpoint,
        ImageKind::Unusable => Candidate::Skipped,
    }
}


/// Counts one snapshot row; the row after `MAX_SNAPSHOT_ENTRIES` is an error.
pub fn count_row(tally: Tally) -> Result<Tally, ProcessError> {
    if tally.scanned >= MAX_SNAPSHOT_ENTRIES {
        Err(ProcessError::TooManyProcesses { max: MAX_SNAPSHOT_ENTRIES })
    } else {
        Ok(Tally {
            scanned: tally.scanned + 1,
            ..tally
        })
    }
}


/// Records a verdict: an endpoint joins the list (the one after `MAX_ENDPOINT_PIDS` is an error), a skipped process is counted outside the cap.
pub fn record(tally: Tally, pid: u32, candidate: Candidate) -> Result<Tally, ProcessError> {
    match candidate {
        Candidate::Endpoint if tally.pids.len() >= MAX_ENDPOINT_PIDS => Err(ProcessError::TooManyEndpoints { max: MAX_ENDPOINT_PIDS }),
        Candidate::Endpoint => Ok(Tally {
            pids: tally.pids.into_iter().chain(std::iter::once(pid)).collect(),
            ..tally
        }),
        Candidate::Skipped => Ok(Tally {
            skipped: tally.skipped + 1,
            ..tally
        }),
        Candidate::NotEndpoint => Ok(tally),
    }
}
