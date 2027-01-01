//! Bounds and outcome words of `DeployPackage`, shared by both agents and the platform.

/// Longest wait after the install before the health check.
pub const MAX_SETTLE_SECONDS: u32 = 300;


/// Upper bound on everything an agent does after it receives a `DeployPackage`: install, health check, rollback, every probe and the settle wait.
pub const DEPLOY_MAX_RUN_SECONDS: u64 = 4_500;


/// Every outcome reason of a `deploy_package` success.
pub const DEPLOY_SUCCESS_WORDS: &[&str] = &["ok"];


/// Every outcome reason of a `deploy_package` failure; the platform reads any other word as unreadable.
pub const DEPLOY_FAILURE_WORDS: &[&str] = &[
    "unsupported",
    "busy",
    "reason_invalid",
    "apply_failed",
    "wrong_manager",
    "protected_package",
    "state_unwritable",
    "state_pending",
    "lock_busy",
    "previous_unreadable",
    "unknown_package",
    "unknown_version",
    "name_unverified",
    "install_failed",
    "install_unrecognised",
    "install_deadline",
    "install_killed",
    "would_remove",
    "would_downgrade",
    "held_package",
    "dpkg_interrupted",
    "health_version",
    "health_service",
    "show_unreadable",
    "no_applicable_installer",
    "download_failed",
    "newer_installed",
    "service_name_refused",
    "rolled_back",
    "rollback_failed",
    "rollback_unavailable",
    "rollback_unsupported",
    "interrupted",
    "protected_package_lost",
    "repair_after_restart",
    "installer_aborted",
];


pub const MIN_APT_PACKAGE_BYTES: usize = 2;


pub const MAX_APT_PACKAGE_BYTES: usize = 64;


pub const APT_PACKAGE_PUNCTUATION: &str = "+.-";


pub const MAX_WINGET_ID_BYTES: usize = 128;


pub const MIN_WINGET_ID_PARTS: usize = 2;


pub const MAX_WINGET_ID_PARTS: usize = 4;


pub const WINGET_ID_PUNCTUATION: &str = "_+-";


pub const MAX_DEPLOY_VERSION_BYTES: usize = 64;


pub const APT_VERSION_PUNCTUATION: &str = ".+~:-";


pub const WINGET_VERSION_PUNCTUATION: &str = "._+-";


/// Words winget takes or prints in place of an exact version, refused in any ASCII case.
pub const FLOATING_VERSIONS: [&str; 2] = ["latest", "unknown"];


pub const MAX_SERVICE_BYTES: usize = 64;


pub const SERVICE_PUNCTUATION: &str = "_.@-";
