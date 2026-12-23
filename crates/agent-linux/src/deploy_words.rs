//! The outcome words this agent writes for a `DeployPackage`: each failure word is one of `agent_command::deploy::DEPLOY_FAILURE_WORDS`.

/// The success: every other word of an outcome line is a failure.
pub const WORD_OK: &str = "ok";


/// In the audit record only: the commanded version was there and healthy, nothing was run. Its outcome line says `ok`.
pub const WORD_ALREADY_INSTALLED: &str = "already_installed";


/// Another deploy holds the slot.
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


/// Every failure word above, checked against the shared list by a test.
pub const DEPLOY_WORDS: [&str; 22] = [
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
];
