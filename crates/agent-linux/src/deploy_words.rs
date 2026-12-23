//! The outcome words this agent writes for a `DeployPackage`, each one of `agent_command::deploy::DEPLOY_FAILURE_WORDS`.

/// No executor runs the order yet.
pub const WORD_UNSUPPORTED: &str = "unsupported";


/// Another deploy holds the slot.
pub const WORD_BUSY: &str = "busy";


/// The deploy thread could not start; nothing was run.
pub const WORD_APPLY_FAILED: &str = "apply_failed";


/// Every failure word above, checked against the shared list by a test.
pub const DEPLOY_WORDS: [&str; 3] = [WORD_UNSUPPORTED, WORD_BUSY, WORD_APPLY_FAILED];
