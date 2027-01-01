//! The command outcome line: one NDJSON event the agents append to their spool once a command has run (F083A).

use crate::model::CommandKind;
use agent_command::model::{Action, KeyClass};
use core_audit::ecs::ECS_VERSION;
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};


pub const OUTCOME_DATASET: &str = "ostyr.agent.command";


pub const OK_REASON: &str = "ok";


pub const INVALID_REASON: &str = "reason_invalid";


pub const MAX_REASON_BYTES: usize = 64;


pub const MAX_OUTCOME_LINE_BYTES: usize = 420;


pub const EPOCH_TEXT: &str = "1970-01-01T00:00:00Z";


/// The kind of a verified action; total, so a new `Action` variant stops the build here.
pub fn kind_of(action: &Action) -> CommandKind {
    match action {
        Action::Ping => CommandKind::Ping,
        Action::CollectStatus => CommandKind::CollectStatus,
        Action::Isolate => CommandKind::Isolate,
        Action::Kill { .. } => CommandKind::Kill,
        Action::RunScript { .. } => CommandKind::RunScript,
        Action::Update { .. } => CommandKind::Update,
        Action::Uninstall => CommandKind::Uninstall,
        Action::ChangePolicy { .. } => CommandKind::ChangePolicy,
        Action::InstallUpdates { .. } => CommandKind::InstallUpdates,
        Action::Reboot { .. } => CommandKind::Reboot,
        Action::OpenShell { .. } => CommandKind::OpenShell,
        Action::Stop { .. } => CommandKind::Stop,
        Action::Quarantine { .. } => CommandKind::Quarantine,
        Action::RestoreQuarantine { .. } => CommandKind::RestoreQuarantine,
        Action::Scan { .. } => CommandKind::Scan,
        Action::OpenDesktop { .. } => CommandKind::OpenDesktop,
        Action::AvScan { .. } => CommandKind::AvScan,
        Action::DeployPackage { .. } => CommandKind::DeployPackage,
    }
}


/// The word of a kind; a test pins it to `agent_command::verify::action_name` for every variant.
pub fn kind_word(kind: CommandKind) -> &'static str {
    match kind {
        CommandKind::Ping => "ping",
        CommandKind::CollectStatus => "collect_status",
        CommandKind::Isolate => "isolate",
        CommandKind::Kill => "kill",
        CommandKind::RunScript => "run_script",
        CommandKind::Update => "update",
        CommandKind::Uninstall => "uninstall",
        CommandKind::ChangePolicy => "change_policy",
        CommandKind::InstallUpdates => "install_updates",
        CommandKind::Reboot => "reboot",
        CommandKind::OpenShell => "open_shell",
        CommandKind::Stop => "stop",
        CommandKind::Quarantine => "quarantine",
        CommandKind::RestoreQuarantine => "restore_quarantine",
        CommandKind::Scan => "scan",
        CommandKind::OpenDesktop => "open_desktop",
        CommandKind::AvScan => "av_scan",
        CommandKind::DeployPackage => "deploy_package",
    }
}


/// True for a reason word of 1 to `MAX_REASON_BYTES` bytes of `a-z`, `0-9` and `_`.
pub fn valid_reason(reason: &str) -> bool {
    let length = reason.len();
    (1..=MAX_REASON_BYTES).contains(&length)
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}


fn key_class_word(key_class: KeyClass) -> &'static str {
    match key_class {
        KeyClass::Routine => "routine",
        KeyClass::Sensitive => "sensitive",
    }
}


fn failure_reason(kind: CommandKind, sequence: u64, reason: &'static str) -> &'static str {
    if reason != OK_REASON && valid_reason(reason) {
        reason
    } else {
        let kind_name = kind_word(kind);
        let length = reason.len();
        tracing::warn!(kind = kind_name, sequence, length, "outcome reason refused");
        INVALID_REASON
    }
}


/// RFC 3339 UTC text; a time that cannot be written in UTC gives `EPOCH_TEXT`, logged.
pub fn timestamp_text(timestamp: OffsetDateTime) -> String {
    timestamp
        .checked_to_offset(UtcOffset::UTC)
        .and_then(|utc| utc.format(&Rfc3339).ok())
        .unwrap_or_else(|| {
            tracing::warn!("outcome timestamp refused");
            EPOCH_TEXT.to_owned()
        })
}


/// The outcome line of one command, without a trailing newline: `(key_class, kind, sequence, issued_at)` names the command.
pub fn outcome_line(
    kind: CommandKind,
    key_class: KeyClass,
    sequence: u64,
    issued_at: u64,
    result: Result<(), &'static str>,
    timestamp: OffsetDateTime,
) -> String {
    let (outcome, reason) = match result {
        Ok(()) => ("success", OK_REASON),
        Err(word) => ("failure", failure_reason(kind, sequence, word)),
    };
    json!({
        "@timestamp": timestamp_text(timestamp),
        "ecs": { "version": ECS_VERSION },
        "event": { "kind": "event", "category": ["host"], "type": ["info"], "dataset": OUTCOME_DATASET, "outcome": outcome },
        "agent": { "command": {
            "kind": kind_word(kind),
            "key_class": key_class_word(key_class),
            "sequence": sequence,
            "issued_at": issued_at,
            "reason": reason,
        } },
    })
    .to_string()
}
