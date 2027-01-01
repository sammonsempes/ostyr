use crate::codec::{deserialize_signature, serialize_signature};
use crate::types::SaveFn;
use core_config::reload::ReloadEngine;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};


pub const CLOCK_SKEW_SECONDS: u64 = 30;


pub const MAX_LIFETIME_SECONDS: u64 = 600;


/// Largest step one accepted command may add to its class sequence; it only bounds how fast routine numbers can be burnt.
pub const MAX_SEQUENCE_ADVANCE: u64 = 1_000;


/// Largest sequence a verifier adopts after a state loss (F022): the producers' bigint.
pub const MAX_ADOPTED_SEQUENCE: u64 = i64::MAX as u64;


pub const MAX_PACKAGES: usize = 256;


pub const MAX_PACKAGE_NAME_LENGTH: usize = 128;


pub const PACKAGE_NAME_PUNCTUATION: &str = ".+-_:~";


pub const NONCE_LENGTH: usize = 16;


pub const ACTION_NAMES: &[&str] = &[
    "ping",
    "collect_status",
    "isolate",
    "kill",
    "run_script",
    "update",
    "uninstall",
    "change_policy",
    "install_updates",
    "reboot",
    "open_shell",
    "stop",
    "quarantine",
    "restore_quarantine",
    "scan",
    "open_desktop",
    "av_scan",
    "deploy_package",
];


pub const SENSITIVE_ACTION_NAMES: &[&str] = &[
    "isolate",
    "kill",
    "run_script",
    "update",
    "uninstall",
    "change_policy",
    "install_updates",
    "reboot",
    "open_shell",
    "stop",
    "quarantine",
    "restore_quarantine",
    "scan",
    "open_desktop",
    "av_scan",
    "deploy_package",
];


/// Kinds that only a key scoped to exactly that one kind may sign.
pub const EXCLUSIVE_ACTIONS: &[&str] = &["open_shell", "open_desktop", "update", "change_policy", "deploy_package"];


/// Largest agent package an `Update` may name: 128 MiB.
pub const MAX_PACKAGE_BYTES: u64 = 134_217_728;


/// Largest `ChangePolicy` text in bytes.
pub const MAX_POLICY_BYTES: usize = 16_384;


/// Largest `ChangePolicy` version: the platform's bigint.
pub const MAX_POLICY_VERSION: u64 = i64::MAX as u64;


/// An Ed25519 signature, carried raw (no length prefix) in `Update`.
pub const RELEASE_SIGNATURE_BYTES: usize = 64;


/// Half of a release signature: the widest array serde derives.
pub const SIGNATURE_HALF_BYTES: usize = 32;


/// `MAJOR.MINOR.PATCH`.
pub const VERSION_PARTS: usize = 3;


/// 999 999 999 is the largest version part.
pub const MAX_VERSION_DIGITS: usize = 9;


/// Bytes a policy never holds besides tab, CR and non-ASCII: YAML tags, anchors, aliases, block scalars, backslash escapes.
pub const FORBIDDEN_POLICY_BYTES: &[u8] = b"!&*\\|>";


/// Merge key and document markers.
pub const FORBIDDEN_POLICY_SEQUENCES: [&str; 3] = ["<<", "---", "..."];


pub const DESKTOP_SESSION_ID_HEX: usize = 32;


pub const MAX_DESKTOP_SECONDS: u32 = 28_800;


pub const MAX_AGENT_PATH_BYTES: usize = 4_096;


pub const WINDOWS_DRIVE_PREFIX_BYTES: usize = 3;


pub const WINDOWS_COMPONENT_PUNCTUATION: &str = " ._-()~!#$&'+,;=@[]{}^";


pub const WINDOWS_DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "conin$", "conout$", "com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt0", "lpt1",
    "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];


pub const MAX_QUARANTINE_BYTES: u64 = 268_435_456;


pub const MIN_STOP_SECONDS: u32 = 60;


pub const MAX_STOP_SECONDS: u32 = 86_400;


pub const SHA256_HEX_LENGTH: usize = 64;


pub const MAX_SHELL_APPROVERS: usize = 16;


pub const MAX_SHELL_SECONDS: u32 = 43_200;


pub const MAX_SHELL_IDLE_SECONDS: u32 = 3_600;


pub const MAX_SESSION_ID_BYTES: usize = 128;


pub const MAX_REFERENCE_BYTES: usize = 128;


pub const MAX_SUBJECT_BYTES: usize = 255;


pub const BOOT_ID_LENGTH: usize = 36;


pub const BOOT_ID_DASHES: [usize; 4] = [8, 13, 18, 23];


pub const SESSION_ID_PUNCTUATION: &str = "_.-";


pub const REFERENCE_PUNCTUATION: &str = "_.:/-";


pub const SUBJECT_PUNCTUATION: &str = "-_.@:+/=|";


pub const SIGNING_CONTEXT: &[u8] = b"ostyr-agent-command-v1\0";


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub key_id: String,
    pub command: Vec<u8>,
    pub signature: Vec<u8>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Ping,
    CollectStatus,
    Isolate,
    Kill {
        process_id: u32,
        start_ticks: u64,
        boot_id: String,
    },
    RunScript {
        script: String,
    },
    Update {
        version: String,
        sha256: String,
        size: u64,
        #[serde(serialize_with = "serialize_signature", deserialize_with = "deserialize_signature")]
        release_signature: [u8; RELEASE_SIGNATURE_BYTES],
    },
    Uninstall,
    ChangePolicy {
        version: u64,
        policy: String,
    },
    InstallUpdates {
        packages: PackageSelection,
        reboot: RebootPolicy,
    },
    Reboot {
        prompt_user: bool,
        deadline: u64,
    },
    OpenShell {
        session_id: String,
        asset: String,
        ticket: String,
        requester: String,
        approvers: Vec<String>,
        max_seconds: u32,
        idle_seconds: u32,
    },
    Stop {
        resume_after_seconds: u32,
    },
    Quarantine {
        path: String,
        sha256: String,
        size: u64,
    },
    RestoreQuarantine {
        entry: u64,
        sha256: String,
    },
    Scan {
        path: String,
    },
    OpenDesktop {
        session_id: String,
        requester: String,
        max_seconds: u32,
    },
    AvScan {
        path: String,
    },
    DeployPackage {
        manager: PackageManager,
        package: String,
        version: String,
        service: Option<String>,
        settle_seconds: u32,
    },
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageManager {
    Apt,
    Winget,
}


/// `AllAllowed` is every update the patch policy allows; `Named` holds at least one validated package name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageSelection {
    AllAllowed,
    Named(Vec<String>),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RebootPolicy {
    Never,
    InWindow,
    Required,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub key_id: String,
    pub key_class: KeyClass,
    pub agent_id: String,
    pub tenant: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub sequence: u64,
    pub nonce: [u8; NONCE_LENGTH],
    pub action: Action,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyClass {
    Routine,
    Sensitive,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub class: KeyClass,
    pub public_key: VerifyingKey,
    pub not_before: u64,
    pub not_after: u64,
    pub revoked: bool,
    pub actions: Option<BTreeSet<String>>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawKeyFile")]
pub struct TrustedKeys {
    pub keys: BTreeMap<String, TrustedKey>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawKey {
    pub id: String,
    pub class: KeyClass,
    pub public_key: String,
    pub not_before: u64,
    pub not_after: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, deserialize_with = "present_actions")]
    pub actions: Option<Option<Vec<String>>>,
}


/// A present field is `Some` even when it is null, so only an absent field means every action of the class.
pub fn present_actions<'de, Source: Deserializer<'de>>(deserializer: Source) -> Result<Option<Option<Vec<String>>>, Source::Error> {
    Option::<Vec<String>>::deserialize(deserializer).map(Some)
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawKeyFile {
    pub keys: Vec<RawKey>,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sequences {
    pub routine: u64,
    pub sensitive: u64,
    pub floor: u64,
}


/// The newest sequence this process saved per key class; `None` until one was saved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcceptedSequences {
    pub routine: Option<u64>,
    pub sensitive: Option<u64>,
}


/// What one process remembers across the per-cycle verifiers: the first open, the newest accepted `issued_at`, the floor already logged, the saved sequences.
#[derive(Debug, Default)]
pub struct FloorMemory {
    pub accepted_sequences: AcceptedSequences,
    pub first_open: Option<u64>,
    pub accepted_max: Option<u64>,
    pub logged_floor: Option<u64>,
}


/// A keys file the agent judged: the digest of its text and the result written in the audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedKeys {
    pub file_sha256: String,
    pub result: String,
}


/// One per process, shared by every `open_verifier` of its connection cycles; `judged` is the last keys file the audit log names.
#[derive(Debug, Default)]
pub struct ResetMemory {
    pub inner: Mutex<FloorMemory>,
    pub judged: Mutex<Option<JudgedKeys>>,
}


/// `last_sequences` is held during the check and the durable save, so two commands never race.
pub struct Verifier {
    pub agent_id: String,
    pub tenant: String,
    pub keys: Arc<ReloadEngine<TrustedKeys>>,
    pub last_sequences: Mutex<Sequences>,
    pub issued_floor: u64,
    pub absent: bool,
    pub memory: Arc<ResetMemory>,
    pub save: Box<SaveFn>,
}
