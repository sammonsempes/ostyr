//! The outcome words this agent writes for a `DeployPackage`: each failure word is one of `agent_command::deploy::DEPLOY_FAILURE_WORDS`.

/// The success: every other word of an outcome line is a failure.
pub const WORD_OK: &str = "ok";


/// In the audit record only: the commanded version was there and healthy, nothing was run. Its outcome line says `ok`.
pub const WORD_ALREADY_INSTALLED: &str = "already_installed";


/// A deployment or an update of the agent holds the slot, or an update waits for its confirmation.
pub const WORD_BUSY: &str = "busy";


/// The deploy thread or the installer could not start, or the run ended by a panic before it: nothing was installed.
pub const WORD_APPLY_FAILED: &str = "apply_failed";


/// No executor runs this kind of order.
pub const WORD_UNSUPPORTED: &str = "unsupported";


/// The order names a package manager this agent does not have.
pub const WORD_WRONG_MANAGER: &str = "wrong_manager";


pub const WORD_PROTECTED_PACKAGE: &str = "protected_package";


/// The package list could not be read in full, so the name was neither confirmed nor refuted.
pub const WORD_NAME_UNVERIFIED: &str = "name_unverified";


pub const WORD_UNKNOWN_PACKAGE: &str = "unknown_package";


/// The installed state is not one a rollback could return to.
pub const WORD_PREVIOUS_UNREADABLE: &str = "previous_unreadable";


pub const WORD_STATE_UNWRITABLE: &str = "state_unwritable";


/// A state file of an earlier run is still there; it is never overwritten.
pub const WORD_STATE_PENDING: &str = "state_pending";


/// dpkg reported a failed step: the package may be half configured.
pub const WORD_INSTALL_FAILED: &str = "install_failed";


/// The installer failed with a text this agent does not know, or with one it could not read to its end.
pub const WORD_INSTALL_UNRECOGNISED: &str = "install_unrecognised";


/// The installer was killed at its deadline: the package state is unknown.
pub const WORD_INSTALL_DEADLINE: &str = "install_deadline";


/// The installer, dpkg or this agent's own run ended without a result: the package state is unknown.
pub const WORD_INSTALL_KILLED: &str = "install_killed";


pub const WORD_WOULD_REMOVE: &str = "would_remove";


pub const WORD_WOULD_DOWNGRADE: &str = "would_downgrade";


pub const WORD_HELD_PACKAGE: &str = "held_package";


pub const WORD_LOCK_BUSY: &str = "lock_busy";


pub const WORD_UNKNOWN_VERSION: &str = "unknown_version";


pub const WORD_DPKG_INTERRUPTED: &str = "dpkg_interrupted";


pub const WORD_HEALTH_VERSION: &str = "health_version";


pub const WORD_HEALTH_SERVICE: &str = "health_service";


/// The previous state is back, read in dpkg's records.
pub const WORD_ROLLED_BACK: &str = "rolled_back";


/// The previous state is not back, or nothing was run because the state file does not tell this run.
pub const WORD_ROLLBACK_FAILED: &str = "rollback_failed";


/// No repository offers the previous version any more, or none could be read: nothing was run.
pub const WORD_ROLLBACK_UNAVAILABLE: &str = "rollback_unavailable";


/// The agent ended during the run: the package state is unknown.
pub const WORD_INTERRUPTED: &str = "interrupted";


/// In the audit record only: the state file is missing, refused or malformed.
pub const WORD_STATE_CORRUPT: &str = "state_corrupt";


/// In the audit record only: the state file tells another run than the one in memory.
pub const WORD_STATE_MISMATCH: &str = "state_mismatch";


/// In the audit record only: the version table of the repositories could not be read.
pub const WORD_POLICY_UNREADABLE: &str = "policy_unreadable";


/// In the audit record only: dpkg still records the previous state, so there was nothing to undo.
pub const WORD_UNCHANGED: &str = "unchanged";


/// In the audit record only: dpkg refused to remove a first install because another installed package needs it.
pub const WORD_NEEDED_BY_ANOTHER: &str = "needed_by_another";


/// In the audit record only: dpkg refused to remove a first install because the package says it is essential or protected.
pub const WORD_ESSENTIAL_PACKAGE: &str = "essential_package";


/// In the audit record only: another process held the lock of dpkg, which does not wait for it.
pub const WORD_LOCKED: &str = "locked";


/// In the audit record only: the package stayed, and a later run of apt may remove it with every package that needs it.
pub const WORD_MARKED_FOR_REMOVAL: &str = "marked_for_removal";


/// A protected package was working or damaged before the install and is worse or gone after it, or this could not be read. The record keeps the replaced word.
pub const WORD_PROTECTED_PACKAGE_LOST: &str = "protected_package_lost";


/// The words no outcome line carries.
pub const AUDIT_ONLY_WORDS: [&str; 9] = [
    WORD_ALREADY_INSTALLED,
    WORD_STATE_CORRUPT,
    WORD_STATE_MISMATCH,
    WORD_POLICY_UNREADABLE,
    WORD_UNCHANGED,
    WORD_NEEDED_BY_ANOTHER,
    WORD_ESSENTIAL_PACKAGE,
    WORD_LOCKED,
    WORD_MARKED_FOR_REMOVAL,
];


/// Every failure word an outcome line can carry, checked against the shared list by a test.
pub const DEPLOY_WORDS: [&str; 27] = [
    WORD_UNSUPPORTED,
    WORD_BUSY,
    WORD_APPLY_FAILED,
    WORD_WRONG_MANAGER,
    WORD_PROTECTED_PACKAGE,
    WORD_NAME_UNVERIFIED,
    WORD_UNKNOWN_PACKAGE,
    WORD_PREVIOUS_UNREADABLE,
    WORD_STATE_UNWRITABLE,
    WORD_STATE_PENDING,
    WORD_INSTALL_FAILED,
    WORD_INSTALL_UNRECOGNISED,
    WORD_INSTALL_DEADLINE,
    WORD_INSTALL_KILLED,
    WORD_WOULD_REMOVE,
    WORD_WOULD_DOWNGRADE,
    WORD_HELD_PACKAGE,
    WORD_LOCK_BUSY,
    WORD_UNKNOWN_VERSION,
    WORD_DPKG_INTERRUPTED,
    WORD_HEALTH_VERSION,
    WORD_HEALTH_SERVICE,
    WORD_ROLLED_BACK,
    WORD_ROLLBACK_FAILED,
    WORD_ROLLBACK_UNAVAILABLE,
    WORD_INTERRUPTED,
    WORD_PROTECTED_PACKAGE_LOST,
];
