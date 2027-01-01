//! The outcome words this agent writes for a `DeployPackage`: each failure word is one of `agent_command::deploy::DEPLOY_FAILURE_WORDS`.

/// The success: every other word of an outcome line is a failure.
pub const WORD_OK: &str = "ok";


/// In the audit record only: the commanded version was there and healthy, nothing was run. Its outcome line says `ok`.
pub const WORD_ALREADY_INSTALLED: &str = "already_installed";


/// No executor runs the order: a run on the console, never the service.
pub const WORD_UNSUPPORTED: &str = "unsupported";


/// Another deploy holds the slot, or an agent update is in progress.
pub const WORD_BUSY: &str = "busy";


/// The deploy thread did not start (its payload, its intent record or the thread itself failed) or winget was not found; nothing was run.
pub const WORD_APPLY_FAILED: &str = "apply_failed";


/// The round held the winget lock for the whole wait; nothing was run.
pub const WORD_LOCK_BUSY: &str = "lock_busy";


/// The install was still running at its deadline, its job was ended and the machine does not show the version healthy: it may still change.
pub const WORD_INSTALL_DEADLINE: &str = "install_deadline";


/// The order names a package manager this agent does not have.
pub const WORD_WRONG_MANAGER: &str = "wrong_manager";


pub const WORD_PROTECTED_PACKAGE: &str = "protected_package";


/// The service manager could never be asked about this name: refused before anything is run.
pub const WORD_SERVICE_NAME_REFUSED: &str = "service_name_refused";


pub const WORD_UNKNOWN_PACKAGE: &str = "unknown_package";


/// winget does not know the version, or resolves it to another text (`1.0` to `1.0.0`).
pub const WORD_UNKNOWN_VERSION: &str = "unknown_version";


/// `winget show` gave no answer this agent can read whole.
pub const WORD_SHOW_UNREADABLE: &str = "show_unreadable";


/// The installed state is not one a rollback could return to.
pub const WORD_PREVIOUS_UNREADABLE: &str = "previous_unreadable";


/// The state file could not be written, or the one of an earlier run is still there.
pub const WORD_STATE_UNWRITABLE: &str = "state_unwritable";


/// The installer ran and failed, or winget ended with a code this agent does not know: the machine may have changed.
pub const WORD_INSTALL_FAILED: &str = "install_failed";


/// Files of the program wait for the next restart, which can break it, whether the install ended or failed: after that restart the same order repairs it.
pub const WORD_REPAIR_AFTER_RESTART: &str = "repair_after_restart";


/// The installer stopped by itself, most often because the program was open; files can be missing or already new.
pub const WORD_INSTALLER_ABORTED: &str = "installer_aborted";


pub const WORD_NO_APPLICABLE_INSTALLER: &str = "no_applicable_installer";


pub const WORD_DOWNLOAD_FAILED: &str = "download_failed";


/// winget refuses to replace what is installed by the commanded version.
pub const WORD_NEWER_INSTALLED: &str = "newer_installed";


pub const WORD_HEALTH_VERSION: &str = "health_version";


pub const WORD_HEALTH_SERVICE: &str = "health_service";


/// The service ended before the order did; written at the next start.
pub const WORD_INTERRUPTED: &str = "interrupted";


/// In the audit record only: the state file found at the start is not one this agent wrote whole.
pub const WORD_STATE_CORRUPT: &str = "state_corrupt";


/// In the audit record only, for the rollback: the state file names another run than the one in memory.
pub const WORD_STATE_MISMATCH: &str = "state_mismatch";


/// The order failed and the previous version is back, with its service running where the order names one.
pub const WORD_ROLLED_BACK: &str = "rolled_back";


/// The order failed and the machine is not proved to be as before: somebody has to look.
pub const WORD_ROLLBACK_FAILED: &str = "rollback_failed";


/// The order failed and winget no longer offers the previous version with an installer that can go back; nothing was run.
pub const WORD_ROLLBACK_UNAVAILABLE: &str = "rollback_unavailable";


/// In the audit record only: the machine already shows the previous version.
pub const WORD_UNCHANGED: &str = "unchanged";


/// The name of a note in the audit record only: what a failed first install left, never taken back.
pub const NOTE_LEFT_IN_PLACE: &str = "left_in_place";


/// The name of a note in the audit record only: the installer type that has no way back.
pub const NOTE_ROLLBACK_UNSUPPORTED: &str = "rollback_unsupported";


/// The name of a note in the audit record only: the installed version, `absent` or `unreadable`.
pub const NOTE_FOUND: &str = "found";


/// The name of a note in the audit record only: the failure a rollback word stands for.
pub const NOTE_CAUSE: &str = "cause";


/// In the audit record only: a marked package shows its previous version, which nothing proves whole.
pub const WORD_STILL_BROKEN: &str = "still_broken";


/// In the audit record only: the version was there and marked, so it is installed once more with `--force`.
pub const WORD_FORCED: &str = "forced";


/// In an audit record of its own: the marker of a run that settled could not be deleted.
pub const NOTE_MARKER_KEPT: &str = "marker=kept";


/// In the audit record only: the restart key of the package is there, so nothing was run.
pub const NOTE_STILL_WAITING: &str = "still_waiting";


/// In an audit record of its own: the restart key of a run that settled could not be deleted.
pub const NOTE_KEY_KEPT: &str = "restart_key=kept";


/// The name of a note in the audit record only: how many entries wait for the restart, or `unreadable`.
pub const NOTE_PENDING: &str = "pending";


/// The name of a note in the audit record only: the list of before the install could not be read and counts as empty.
pub const NOTE_PENDING_BEFORE: &str = "pending_before";


/// The value of a note: the machine did not answer whole.
pub const WORD_UNREADABLE: &str = "unreadable";


/// Every failure word an outcome line may hold, checked against the shared list by a test.
pub const DEPLOY_WORDS: [&str; 25] = [
    WORD_UNSUPPORTED,
    WORD_BUSY,
    WORD_APPLY_FAILED,
    WORD_LOCK_BUSY,
    WORD_INSTALL_DEADLINE,
    WORD_WRONG_MANAGER,
    WORD_PROTECTED_PACKAGE,
    WORD_SERVICE_NAME_REFUSED,
    WORD_UNKNOWN_PACKAGE,
    WORD_UNKNOWN_VERSION,
    WORD_SHOW_UNREADABLE,
    WORD_PREVIOUS_UNREADABLE,
    WORD_STATE_UNWRITABLE,
    WORD_INSTALL_FAILED,
    WORD_NO_APPLICABLE_INSTALLER,
    WORD_DOWNLOAD_FAILED,
    WORD_NEWER_INSTALLED,
    WORD_HEALTH_VERSION,
    WORD_HEALTH_SERVICE,
    WORD_INTERRUPTED,
    WORD_ROLLED_BACK,
    WORD_ROLLBACK_FAILED,
    WORD_ROLLBACK_UNAVAILABLE,
    WORD_REPAIR_AFTER_RESTART,
    WORD_INSTALLER_ABORTED,
];
