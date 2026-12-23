//! The outcome words this agent writes for a `DeployPackage`, each one of `agent_command::deploy::DEPLOY_FAILURE_WORDS`.

/// No executor runs the order yet.
pub const WORD_UNSUPPORTED: &str = "unsupported";


/// Another deploy holds the slot.
pub const WORD_BUSY: &str = "busy";


/// The deploy thread did not start (its payload, its intent record or the thread itself failed); nothing was run.
pub const WORD_APPLY_FAILED: &str = "apply_failed";


/// The round held the winget lock for the whole wait; nothing was run.
pub const WORD_LOCK_BUSY: &str = "lock_busy";


/// The install was still running at its deadline and its job was ended.
pub const WORD_INSTALL_DEADLINE: &str = "install_deadline";


/// Every failure word above, checked against the shared list by a test.
pub const DEPLOY_WORDS: [&str; 5] = [WORD_UNSUPPORTED, WORD_BUSY, WORD_APPLY_FAILED, WORD_LOCK_BUSY, WORD_INSTALL_DEADLINE];
